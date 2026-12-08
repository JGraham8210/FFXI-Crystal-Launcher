//! PlayOnline (`POLP`) Auto-Updater and Parallel File Verifier.
//!
//! Talks directly to Square Enix's binary TCP `POLP` patch servers
//! (`pt008/pt004.pol.com:54000` for PlayOnline Viewer `1000`, `pc001W2U/W20.pol.com:53001`
//! for FINAL FANTASY XI `0001`):
//! - **Hard `patch_locked` guard:** Never touches private-server installations.
//! - **Exact Square Enix signatures:** Single-pass `(len, signed_i8_sum, md5_le_i32)`.
//! - **16-stream adaptive-pipelined `POLP` engine:** Shared 64 KiB chunk queue (largest file
//!   first) stripes large `.DAT`s across up to 16 paced TCP connections (`100 ms` ramp-up),
//!   adaptive in-flight TCP pipelining (up to 16 CMD 3 requests per socket), `TCP_NODELAY` +
//!   Windows `SIO_TCP_SET_ACK_FREQUENCY = 1`, `.olc` delta vs `.slc` direct cost selection,
//!   overlapped disk store + decode/verify, mid-file `.tmp.state` resume, and solo depth-1 retry.
//! - **Atomic staging & cross-region safety:** Stages to `.tmp`/`.tmp2`, verifies `env.dat`
//!   before committing, syncs Viewer `patchfiles/` DLLs, and writes encrypted `patch.ver`.

use crate::config::Installation;
use crate::pol_codecs::{
    apply_olc_file, decode_lzss, decode_patch_ver, decode_slc_wire_file, encode_patch_ver,
    md5_digest, patch_ver_key, read_interface_value, read_pol_contents_wire_tag,
    read_pol_env_region, read_pol_env_value, read_pol_env_value_from_file, Md5Hasher,
};
use crate::util::{join_case_insensitive, rename_with_retry};
use crystal_ipc::Region;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

const POLP_CMD_MANIFEST: u32 = 1;
const POLP_CMD_MANIFEST_DATA: u32 = 2;
const POLP_CMD_RANGE: u32 = 3;
const POLP_CMD_RANGE_DATA: u32 = 4;
const POLP_CMD_VERSION: u32 = 7;
const POLP_CMD_VERSION_DATA: u32 = 8;
const POLP_MAX_RANGE: usize = 0x10000;
const POLP_MAX_FRAME_LEN: usize = 64 * 1024 * 1024;
const POLP_MAX_MANIFEST_LEN: u64 = 256 * 1024 * 1024;
/// Maximum permitted per-file uncompressed / `.slc` / `.olc` byte size (`1 GiB`).
pub const POLP_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const POLP_MAX_CONNECTIONS: usize = 16;
const POLP_MAX_PIPELINE_DEPTH: usize = 16;
const POLP_CONNECT_SPACING: Duration = Duration::from_millis(100);
const POLP_BACKOFF_BASE: Duration = Duration::from_secs(1);
const POLP_IO_TIMEOUT: Duration = Duration::from_secs(30);
const POLP_READ_POLL: Duration = Duration::from_secs(2);
const POLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const POLP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(55);
const POLP_STORE_CHANNEL_CAP: usize = 64;
const POLP_MIN_RESUME_CHUNKS: usize = 4;
const POLP_RESUME_SAVE_STRIDE: usize = 16;
const POLP_MAX_FILE_ATTEMPTS: u8 = 3;
const POLP_MAX_CHUNK_NET_RETRIES: u8 = 4;

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("installation '{0}' is patch-locked (private server safety guard)")]
    PatchLocked(String),
    #[error("installation directory does not exist: {0}")]
    MissingDir(String),
    #[error("update cancelled by user")]
    Cancelled,
    #[error("PlayOnline patch protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Live patch status for one Retail FFXI + PlayOnline installation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InstallUpdateStatus {
    #[default]
    Unknown,
    Checking,
    UpToDate {
        pol_ver: String,
        ffxi_ver: String,
    },
    UpdateAvailable {
        pol_local: Option<String>,
        pol_server: String,
        pol_needs_update: bool,
        ffxi_local: Option<String>,
        ffxi_server: String,
        ffxi_needs_update: bool,
    },
    Error(String),
}

impl InstallUpdateStatus {
    pub fn needs_update(&self) -> bool {
        matches!(self, Self::UpdateAvailable { .. })
    }

    pub fn is_up_to_date(&self) -> bool {
        matches!(self, Self::UpToDate { .. })
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Unknown => "Not checked".into(),
            Self::Checking => "Checking…".into(),
            Self::UpToDate { .. } => "Up to date".into(),
            Self::UpdateAvailable {
                pol_needs_update,
                ffxi_needs_update,
                ..
            } => match (*pol_needs_update, *ffxi_needs_update) {
                (true, true) => "Update available (POL + FFXI)".into(),
                (true, false) => "PlayOnline update available".into(),
                (false, true) => "FFXI update available".into(),
                (false, false) => "Update available".into(),
            },
            Self::Error(_) => "Check failed".into(),
        }
    }
}

/// One entry from PlayOnline's `patch.txt` or `file.txt` (`KEY:SIZE:PATH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchManifestEntry {
    pub download_key: String,
    pub size: u64,
    pub rel_path: String,
}

/// One integrity record parsed from PlayOnline's `patch.cfg` (legacy flat view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchCfgEntry {
    pub name: String,
    pub version: String,
    pub size: u64,
    pub signed_sum: i32,
    pub md5_word: i32,
    pub rel_path: String,
}

/// Exact Square Enix file signature: `(length, signed i8 byte sum, first 4 MD5 bytes LE i32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetrics {
    pub len: u64,
    pub signed_sum: i32,
    pub md5_word: i32,
}

/// Summary report returned after parallel verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub total_checked: usize,
    pub ok_count: usize,
    pub missing_paths: Vec<String>,
    pub mismatch_paths: Vec<String>,
}

/// Live progress snapshot streamed from the background updater/verifier to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateJobProgress {
    pub install_id: String,
    pub install_name: String,
    pub active: bool,
    pub step: String,
    pub current_file: String,
    pub checked: usize,
    pub total: usize,
    pub ok_count: usize,
    pub missing_count: usize,
    pub mismatch_count: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub percent: u8,
    pub succeeded: bool,
    pub summary: Option<String>,
}

// Version & signature primitives

/// Square Enix PlayOnline base-37 wrapping version value (matches `polcore.dll` exactly).
pub fn pol_version_value(version: &str) -> i64 {
    let mut v = 0i64;
    for ch in version.chars() {
        if ch == '\0' || ch == ' ' {
            break;
        }
        let b = ch as u8 as i8;
        if b == b'_' as i8 {
            continue;
        }
        let digit = match b as u8 {
            b'0'..=b'9' => (b as u8 - b'0') as i64,
            b'A'..=b'Z' => (b as u8 - b'A' + 10) as i64,
            _ => 0,
        };
        v = v.wrapping_mul(37).wrapping_add(digit);
    }
    v
}

/// PlayOnline up-to-date test: identical length and base-37 value >= server.
pub fn is_version_up_to_date(local: &str, server: &str) -> bool {
    !server.is_empty()
        && local.len() == server.len()
        && pol_version_value(local) >= pol_version_value(server)
}

/// Compute Square Enix's exact `(len, signed_i8_sum, md5_le_i32)` in a single streaming read.
pub fn compute_file_metrics(path: &Path) -> std::io::Result<FileMetrics> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let mut buf = vec![0u8; 128 * 1024];
    let mut hasher = Md5Hasher::new();
    let mut len = 0u64;
    let mut sum = 0i32;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        hasher.update(slice);
        for &b in slice {
            sum = sum.wrapping_add(b as i8 as i32);
        }
        len = len.saturating_add(n as u64);
    }

    let digest = hasher.finalize();
    let md5_word = i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(FileMetrics {
        len,
        signed_sum: sum,
        md5_word,
    })
}

/// Read the installed version token strictly from `<dir>/patch.ver` (trying Interface-seeded key
/// first, then unseeded product-ID key). Returns `None` when `patch.ver` is absent or undecodable,
/// never falling back to `patch.cfg` (`app.dll.c:242297-242310`).
pub fn read_patch_ver_only(
    dir: &Path,
    region: Region,
    product_id: u32,
    wine_prefix: Option<&str>,
) -> Option<String> {
    let ver_path = dir.join("patch.ver");
    let blob = fs::read(&ver_path).ok()?;
    let iface = read_interface_value(region, product_id, wine_prefix, Some(dir));
    let seeded = patch_ver_key(product_id, iface.as_deref());
    if let Some(v) = decode_patch_ver(&blob, seeded).filter(|s| !s.is_empty()) {
        return Some(v);
    }
    let fallback = patch_ver_key(product_id, None);
    decode_patch_ver(&blob, fallback).filter(|s| !s.is_empty())
}

/// Read the installed version token from `<dir>/patch.ver`, falling back to `<dir>/patch.cfg`
/// for UI display only. Update checks must use [`read_patch_ver_only`].
pub fn read_product_version(
    dir: &Path,
    region: Region,
    product_id: u32,
    wine_prefix: Option<&str>,
) -> Option<String> {
    read_patch_ver_only(dir, region, product_id, wine_prefix)
        .or_else(|| read_installed_version(dir))
}

/// Read `(ffxi_version, pol_version)` for an installation (`patch.ver` preferred over `patch.cfg`).
pub fn read_install_versions(install: &Installation) -> (Option<String>, Option<String>) {
    let pfx = install.wine_prefix.as_deref();
    let ffxi_ver = read_product_version(Path::new(&install.ffxi_dir), install.region, 1, pfx);
    let pol_ver = read_product_version(Path::new(&install.pol_dir), install.region, 1000, pfx);
    (ffxi_ver, pol_ver)
}

/// Returns `true` iff both `ffxi_dir/patch.ver` and `pol_dir/patch.ver` exist on disk.
pub fn has_patch_ver_files(install: &Installation) -> bool {
    Path::new(&install.ffxi_dir).join("patch.ver").is_file()
        && Path::new(&install.pol_dir).join("patch.ver").is_file()
}

/// Read the installed Square Enix version token (e.g. `30261102_0`) from `<dir>/patch.cfg`.
pub fn read_installed_version(dir: &Path) -> Option<String> {
    let file = File::open(dir.join("patch.cfg")).ok()?;
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut head = vec![0u8; 32 * 1024];
    let n = reader.read(&mut head).ok()?;
    let text = String::from_utf8_lossy(&head[..n]);
    let mut in_block = false;
    let mut latest: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("file ") && t.ends_with('{') {
            in_block = true;
            continue;
        }
        if t == "}" && in_block {
            if latest.is_some() {
                break;
            }
            in_block = false;
            continue;
        }
        if in_block {
            let clean = t.trim_matches('"');
            if let Some(ver) = clean.split_whitespace().next()
                && ver.contains('_')
                && ver.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                latest = Some(ver.to_string());
            }
        }
    }
    latest
}

// `patch.cfg` manifest parser & writer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchBlockAttr {
    None,
    Reset,
    Reset2,
    Option,
    Select,
}

impl PatchBlockAttr {
    fn as_cfg_keyword(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Reset => Some("reset"),
            Self::Reset2 => Some("reset2"),
            Self::Option => Some("option"),
            Self::Select => Some("select"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchVersionLine {
    pub stamp: String,
    pub sig: FileMetrics,
    pub slc_path: String,
    pub slc_len: u64,
    pub olc_path: Option<String>,
    pub olc_len: u64,
}

impl PatchVersionLine {
    fn format_cfg(&self) -> String {
        match &self.olc_path {
            Some(olc) => format!(
                "{} {} {} {} {} {} {} {}",
                self.stamp,
                self.sig.len,
                self.sig.signed_sum,
                self.sig.md5_word,
                self.slc_path,
                self.slc_len,
                olc,
                self.olc_len
            ),
            None => format!(
                "{} {} {} {} {} {}",
                self.stamp,
                self.sig.len,
                self.sig.signed_sum,
                self.sig.md5_word,
                self.slc_path,
                self.slc_len
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchFileBlock {
    pub name: String,
    pub attr: PatchBlockAttr,
    pub lines: Vec<PatchVersionLine>,
}

impl PatchFileBlock {
    pub fn latest(&self) -> &PatchVersionLine {
        self.lines.last().expect("PatchFileBlock always non-empty")
    }
}

/// Filter `__XXX__` region markers inside `patch.cfg` filenames against `tag_filter` (`W2U`/`W20`).
/// Scans the entire filename: rejects if any marker disagrees with `tag_filter`, and strips every
/// matching marker (`app.dll.c:21919-21955`).
fn filter_region_marker(name: &str, tag_filter: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.len() < 7 {
        return Some(name.to_string());
    }
    let mut out = String::with_capacity(name.len());
    let mut pos = 0usize;
    let mut i = 0usize;
    while i + 7 <= bytes.len() {
        if &bytes[i..i + 2] == b"__"
            && &bytes[i + 5..i + 7] == b"__"
            && bytes[i + 2..i + 5].iter().all(|b| b.is_ascii_alphanumeric())
        {
            if &name[i + 2..i + 5] != tag_filter {
                return None;
            }
            out.push_str(&name[pos..i]);
            i += 7;
            pos = i;
        } else {
            i += 1;
        }
    }
    if pos == 0 {
        return Some(name.to_string());
    }
    out.push_str(&name[pos..]);
    Some(out)
}

fn parse_patch_version_line(raw: &str) -> Option<PatchVersionLine> {
    let clean = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    let cols: Vec<&str> = clean.split_whitespace().collect();
    if cols.len() < 6 {
        return None;
    }
    let stamp = cols[0].to_string();
    let len = cols[1]
        .parse::<u64>()
        .ok()
        .filter(|&n| n <= POLP_MAX_FILE_BYTES)?;
    let signed_sum = parse_i32_auto(cols[2])?;
    let md5_word = parse_i32_auto(cols[3])?;

    // Find `.slc` token (handles paths without spaces in standard cols[4], plus safe scan if spaces exist)
    let slc_idx = (4..cols.len()).find(|&i| cols[i].ends_with(".slc"))?;
    let slc_path = cols[4..=slc_idx].join(" ");
    let slc_len = cols
        .get(slc_idx + 1)?
        .parse::<u64>()
        .ok()
        .filter(|&n| n <= POLP_MAX_FILE_BYTES)?;

    let (olc_path, olc_len) = if slc_idx + 3 < cols.len() {
        if let Some(olc_idx) = ((slc_idx + 2)..cols.len()).find(|&i| cols[i].ends_with(".olc")) {
            let path = cols[slc_idx + 2..=olc_idx].join(" ");
            let olen = cols
                .get(olc_idx + 1)?
                .parse::<u64>()
                .ok()
                .filter(|&n| n <= POLP_MAX_FILE_BYTES)?;
            (Some(path), olen)
        } else {
            (None, 0)
        }
    } else {
        (None, 0)
    };

    Some(PatchVersionLine {
        stamp,
        sig: FileMetrics {
            len,
            signed_sum,
            md5_word,
        },
        slc_path,
        slc_len,
        olc_path,
        olc_len,
    })
}

/// Parse a complete PlayOnline `patch.cfg` manifest with region filtering (`tag_filter` = `"W2U"` or `"W20"`).
pub fn parse_full_patch_cfg(text: &str, tag_filter: &str) -> Result<Vec<PatchFileBlock>, UpdaterError> {
    let mut files = Vec::new();
    let mut attr = PatchBlockAttr::None;
    let mut cur_name: Option<String> = None;
    let mut cur_lines: Vec<PatchVersionLine> = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ref name) = cur_name {
            if line == "}" {
                if !cur_lines.is_empty()
                    && let Some(filtered) = filter_region_marker(name, tag_filter)
                {
                    files.push(PatchFileBlock {
                        name: filtered,
                        attr,
                        lines: std::mem::take(&mut cur_lines),
                    });
                } else {
                    cur_lines.clear();
                }
                cur_name = None;
                continue;
            }
            let parsed = parse_patch_version_line(line).ok_or_else(|| {
                UpdaterError::Protocol(format!("malformed patch.cfg line for '{name}': {line}"))
            })?;
            cur_lines.push(parsed);
            continue;
        }
        if line.len() > 6
            && line[..5].eq_ignore_ascii_case("file ")
            && line.ends_with('{')
        {
            cur_name = Some(line[5..line.len() - 1].trim().to_string());
            cur_lines.clear();
        } else if line == "}" {
            attr = PatchBlockAttr::None;
        } else if line.eq_ignore_ascii_case("end") {
            break;
        } else if let Some(kw) = line.strip_suffix('{') {
            attr = match kw.trim().to_ascii_lowercase().as_str() {
                "reset" => PatchBlockAttr::Reset,
                "reset2" => PatchBlockAttr::Reset2,
                "option" => PatchBlockAttr::Option,
                "select" => PatchBlockAttr::Select,
                other => {
                    return Err(UpdaterError::Protocol(format!(
                        "unknown patch.cfg block '{other}'"
                    )));
                }
            };
        }
    }
    Ok(files)
}

fn serialize_patch_cfg(files: &[&PatchFileBlock]) -> String {
    let mut out = String::from("\n");
    for f in files {
        if let Some(kw) = f.attr.as_cfg_keyword() {
            out.push_str(kw);
            out.push_str(" {\n");
        }
        out.push_str("file ");
        out.push_str(&f.name);
        out.push_str(" {\n");
        for l in &f.lines {
            out.push_str(&l.format_cfg());
            out.push('\n');
        }
        out.push_str("}\n");
        if f.attr.as_cfg_keyword().is_some() {
            out.push_str("}\n");
        }
        out.push('\n');
    }
    out.push_str("end\n\n");
    out
}

/// Parse PlayOnline `patch.txt` / `file.txt` lines (`KEY:SIZE:PATH`).
pub fn parse_patch_list(text: &str) -> Vec<PatchManifestEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(3, ':');
        let (Some(key), Some(size_str), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(size) = size_str.parse::<u64>() {
            out.push(PatchManifestEntry {
                download_key: key.to_string(),
                size,
                rel_path: path.replace('\\', "/"),
            });
        }
    }
    out
}

/// Parse PlayOnline `patch.cfg` `file <name> { <ver> <size> <sum> <md5w> <path> <len> }` blocks.
pub fn parse_patch_cfg(text: &str) -> Vec<PatchCfgEntry> {
    let mut entries = Vec::new();
    let mut current_name: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("file ") {
            let name = rest.trim_end_matches('{').trim();
            current_name = Some(name.to_string());
        } else if trimmed == "}" {
            current_name = None;
        } else if let Some(ref name) = current_name {
            let clean = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            let cols: Vec<&str> = clean.split_whitespace().collect();
            if cols.len() >= 5 {
                entries.push(PatchCfgEntry {
                    name: name.clone(),
                    version: cols[0].to_string(),
                    size: cols[1].parse::<u64>().unwrap_or(0),
                    signed_sum: parse_i32_auto(cols[2]).unwrap_or(0),
                    md5_word: parse_i32_auto(cols[3]).unwrap_or(0),
                    rel_path: cols[4].replace('\\', "/"),
                });
            }
        }
    }
    entries
}

fn parse_i32_auto(tok: &str) -> Option<i32> {
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok().map(|v| v as i32)
    } else if let Ok(v) = tok.parse::<i32>() {
        Some(v)
    } else if let Ok(v) = tok.parse::<u32>() {
        Some(v as i32)
    } else {
        u32::from_str_radix(tok, 16).ok().map(|v| v as i32)
    }
}

// `POLP` binary TCP protocol client

#[derive(Debug, Clone)]
struct PolpProduct {
    name: &'static str,
    id: u32,
    product_code: &'static str,
    host: String,
    port: u16,
    tag_wire: &'static str,
    tag_filter: &'static str,
    folder: PathBuf,
    pol_dir: PathBuf,
    region: Region,
    wine_prefix: Option<String>,
}

impl PolpProduct {
    fn viewer(install: &Installation) -> Self {
        let pol_dir = PathBuf::from(&install.pol_dir);
        let (default_host, tag) = match install.region {
            Region::Jp => ("pt004.pol.com", "W20"),
            Region::Us | Region::Eu => ("pt008.pol.com", "W2U"),
        };
        let other_host = if install.region == Region::Jp {
            "pt008.pol.com"
        } else {
            "pt004.pol.com"
        };
        let host = read_pol_env_value(&pol_dir, "PATCH_SERVER_DOMAIN")
            .filter(|h| is_pol_host(h) && !h.eq_ignore_ascii_case(other_host))
            .unwrap_or_else(|| default_host.to_string());
        Self {
            name: "PlayOnline Viewer",
            id: 1000,
            product_code: "1000",
            host,
            port: 54000,
            tag_wire: tag,
            tag_filter: tag,
            folder: pol_dir.clone(),
            pol_dir,
            region: install.region,
            wine_prefix: install.wine_prefix.clone(),
        }
    }

    fn ffxi(install: &Installation) -> Self {
        let tag_filter = match install.region {
            Region::Jp => "W20",
            Region::Us | Region::Eu => "W2U",
        };
        Self {
            name: "FINAL FANTASY XI",
            id: 1,
            product_code: "0001",
            host: format!("pc001{tag_filter}.pol.com"),
            port: 53001,
            tag_wire: "W20",
            tag_filter,
            folder: PathBuf::from(&install.ffxi_dir),
            pol_dir: PathBuf::from(&install.pol_dir),
            region: install.region,
            wine_prefix: install.wine_prefix.clone(),
        }
    }

    fn verify_region_stream(&self) -> Result<(), UpdaterError> {
        let want_jp = self.region == Region::Jp;
        if let Some(env_reg) = read_pol_env_region(&self.pol_dir)
            && (env_reg == Region::Jp) != want_jp
        {
            return Err(UpdaterError::Protocol(format!(
                "PlayOnline install is {} but configured as {} — refusing cross-region patch",
                env_reg.label(),
                self.region.label()
            )));
        }
        if let Some(cts_tag) = read_pol_contents_wire_tag(&self.pol_dir, self.id)
            && cts_tag != self.tag_wire
        {
            return Err(UpdaterError::Protocol(format!(
                "sqpolcts.bin wire tag '{cts_tag}' does not match '{}' for {}",
                self.tag_wire, self.name
            )));
        }
        Ok(())
    }

    fn local_version(&self) -> String {
        read_patch_ver_only(&self.folder, self.region, self.id, self.wine_prefix.as_deref())
            .unwrap_or_default()
    }

    fn write_patch_ver(&self, server_version: &str) -> Result<(), UpdaterError> {
        let iface = read_interface_value(
            self.region,
            self.id,
            self.wine_prefix.as_deref(),
            Some(&self.folder),
        );
        let key = patch_ver_key(self.id, iface.as_deref());
        let blob = encode_patch_ver(server_version, key)?;
        stage_and_commit_atomic(&self.folder.join("patch.ver"), &blob)?;
        Ok(())
    }
}

/// Returns `true` iff `host` is strictly `pol.com` or `*.pol.com` (never an arbitrary IP or domain).
pub fn is_pol_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.chars().any(char::is_whitespace) || h.parse::<IpAddr>().is_ok() {
        return false;
    }
    h.eq_ignore_ascii_case("pol.com")
        || (h.len() > ".pol.com".len() && h[h.len() - ".pol.com".len()..].eq_ignore_ascii_case(".pol.com"))
}

fn polp_build_frame(cmd: u32, len: usize) -> Vec<u8> {
    let mut f = vec![0u8; len];
    f[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    f[8..12].copy_from_slice(b"POLP");
    f[12..16].copy_from_slice(&cmd.to_le_bytes());
    f
}

fn polp_write_ids(dst: &mut [u8], tag: &str, product: &str) {
    let tb = tag.as_bytes();
    let tn = tb.len().min(3);
    dst[..tn].copy_from_slice(&tb[..tn]);
    let pb = product.as_bytes();
    let pn = pb.len().min(4);
    dst[4..4 + pn].copy_from_slice(&pb[..pn]);
}

fn polp_seal(mut f: Vec<u8>) -> Vec<u8> {
    let digest = md5_digest(&f[8..]);
    f[4..8].copy_from_slice(&digest[0..4]);
    f
}

pub fn polp_version_request(tag: &str, product: &str, local_ver: &str) -> Vec<u8> {
    let mut f = polp_build_frame(POLP_CMD_VERSION, 0x58);
    polp_write_ids(&mut f[16..24], tag, product);
    let raw: Vec<u8> = local_ver.chars().take(63).map(|c| c as u8).collect();
    f[24..24 + raw.len()].copy_from_slice(&raw);
    polp_seal(f)
}

pub fn polp_manifest_request(tag: &str, product: &str) -> Vec<u8> {
    let mut f = polp_build_frame(POLP_CMD_MANIFEST, 0x18);
    polp_write_ids(&mut f[16..24], tag, product);
    polp_seal(f)
}

pub fn polp_range_request(offset: u64, len: usize, tag: &str, product: &str, path: &str) -> Vec<u8> {
    let unescaped = unescape_pol_path(path);
    let pb: Vec<u8> = unescaped.chars().map(|c| c as u8).collect();
    let mut f = polp_build_frame(POLP_CMD_RANGE, pb.len() + 0x25);
    f[16..20].copy_from_slice(&(offset as u32).to_le_bytes());
    f[20..24].copy_from_slice(&(len as u32).to_le_bytes());
    polp_write_ids(&mut f[24..32], tag, product);
    f[32..36].copy_from_slice(&((pb.len() + 1) as u32).to_le_bytes());
    f[36..36 + pb.len()].copy_from_slice(&pb);
    polp_seal(f)
}

fn polp_verify_frame(f: &[u8], expected_cmd: u32) -> Result<(), UpdaterError> {
    if f.len() < 16 {
        return Err(UpdaterError::Protocol("short POLP frame".into()));
    }
    let declared = u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize;
    if declared != f.len() || &f[8..12] != b"POLP" {
        return Err(UpdaterError::Protocol("damaged POLP frame header".into()));
    }
    let digest = md5_digest(&f[8..]);
    if digest[0..4] != f[4..8] {
        return Err(UpdaterError::Protocol("POLP frame MD5 mismatch".into()));
    }
    let cmd = u32::from_le_bytes([f[12], f[13], f[14], f[15]]);
    if cmd != expected_cmd {
        return Err(UpdaterError::Protocol(format!(
            "unexpected POLP command {cmd} (expected {expected_cmd})"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct PolpVersionReply {
    server: String,
    s0: String,
    s1: String,
}

fn polp_parse_version_reply(f: &[u8]) -> Result<PolpVersionReply, UpdaterError> {
    polp_verify_frame(f, POLP_CMD_VERSION_DATA)?;
    if f.len() < 92 {
        return Err(UpdaterError::Protocol("short VersionData reply".into()));
    }
    let vlen = i32::from_le_bytes([f[88], f[89], f[90], f[91]]);
    if !(0..0x100).contains(&vlen) || 92 + vlen as usize > f.len() {
        return Err(UpdaterError::Protocol("invalid server version length".into()));
    }
    let server: String = f[92..92 + vlen as usize]
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let meta: String = f[24..88].iter().map(|&b| b as char).collect();
    let mut parts = meta.split('\0');
    let s0 = parts.next().unwrap_or("").to_string();
    let s1 = parts.next().unwrap_or("").to_string();
    Ok(PolpVersionReply { server, s0, s1 })
}

#[cfg(windows)]
fn tune_windows_tcp_ack(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    const SIO_TCP_SET_ACK_FREQUENCY: u32 = 0x9800_0017;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *const core::ffi::c_void,
        ) -> i32;
    }
    let freq: u32 = 1;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_TCP_SET_ACK_FREQUENCY,
            (&freq as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
            core::ptr::null_mut(),
            0,
            &mut bytes_returned,
            core::ptr::null_mut(),
            core::ptr::null(),
        );
    }
}

fn parse_polp_range_reply<'a>(
    rep: &'a [u8],
    expected_len: usize,
    expected_wire_path: &str,
) -> Result<&'a [u8], UpdaterError> {
    polp_verify_frame(rep, POLP_CMD_RANGE_DATA)?;
    if rep.len() < 28 {
        return Err(UpdaterError::Protocol("short RangeData reply".into()));
    }
    let rlen = u32::from_le_bytes([rep[20], rep[21], rep[22], rep[23]]) as usize;
    let plen = u32::from_le_bytes([rep[24], rep[25], rep[26], rep[27]]) as usize;
    if rlen != expected_len || 28usize.saturating_add(plen).saturating_add(rlen) > rep.len() {
        return Err(UpdaterError::Protocol(format!(
            "corrupt RangeData bounds (got {rlen}, expected {expected_len})"
        )));
    }
    if plen > 0 {
        let echoed = &rep[28..28 + plen];
        let trimmed = echoed
            .iter()
            .rposition(|&b| b != 0)
            .map_or(&[][..], |end| &echoed[..=end]);
        if trimmed != expected_wire_path.as_bytes() {
            return Err(UpdaterError::Protocol(format!(
                "RangeData echoed path mismatch (expected '{expected_wire_path}')"
            )));
        }
    }
    Ok(&rep[28 + plen..28 + plen + rlen])
}

struct PolpLink {
    stream: TcpStream,
    peer_ip: IpAddr,
    last_io: Instant,
}

impl PolpLink {
    fn connect_host(host: &str, port: u16) -> Result<Self, UpdaterError> {
        let mut addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| UpdaterError::Protocol(format!("DNS resolve '{host}:{port}' failed: {e}")))?
            .collect();
        // Prefer IPv4 first (Square Enix POLP servers are IPv4).
        addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        let mut last_err = None;
        for addr in addrs {
            match Self::connect_addr(addr) {
                Ok(link) => return Ok(link),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            UpdaterError::Protocol(format!("no addresses resolved for '{host}:{port}'"))
        }))
    }

    fn connect_addr(addr: SocketAddr) -> Result<Self, UpdaterError> {
        let stream = TcpStream::connect_timeout(&addr, POLP_CONNECT_TIMEOUT)?;
        let _ = stream.set_nodelay(true);
        #[cfg(windows)]
        tune_windows_tcp_ack(&stream);
        let _ = stream.set_read_timeout(Some(POLP_READ_POLL));
        let _ = stream.set_write_timeout(Some(POLP_IO_TIMEOUT));
        Ok(Self {
            stream,
            peer_ip: addr.ip(),
            last_io: Instant::now(),
        })
    }

    fn send_all(&mut self, bytes: &[u8]) -> Result<(), UpdaterError> {
        self.stream.write_all(bytes)?;
        self.last_io = Instant::now();
        Ok(())
    }

    fn read_exact_cancellable(
        &mut self,
        buf: &mut [u8],
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<(), UpdaterError> {
        let mut filled = 0usize;
        let mut silent_since = Instant::now();
        while filled < buf.len() {
            if cancel.load(Ordering::Relaxed)
                || abort.is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                return Err(UpdaterError::Cancelled);
            }
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(UpdaterError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "PlayOnline patch server closed connection",
                    )));
                }
                Ok(n) => {
                    filled += n;
                    silent_since = Instant::now();
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if silent_since.elapsed() >= POLP_IO_TIMEOUT {
                        return Err(UpdaterError::Io(e));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(UpdaterError::Io(e)),
            }
        }
        self.last_io = Instant::now();
        Ok(())
    }

    fn read_frame_cancellable(
        &mut self,
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, UpdaterError> {
        let mut len_buf = [0u8; 4];
        self.read_exact_cancellable(&mut len_buf, cancel, abort)?;
        let total = u32::from_le_bytes(len_buf) as usize;
        if !(16..=POLP_MAX_FRAME_LEN).contains(&total) {
            return Err(UpdaterError::Protocol(format!(
                "invalid POLP reply length {total}"
            )));
        }
        let mut frame = vec![0u8; total];
        frame[0..4].copy_from_slice(&len_buf);
        self.read_exact_cancellable(&mut frame[4..], cancel, abort)?;
        Ok(frame)
    }

    fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>, UpdaterError> {
        let never = AtomicBool::new(false);
        self.send_all(req)?;
        self.read_frame_cancellable(&never, None)
    }

    fn keepalive_if_idle(
        &mut self,
        product: &PolpProduct,
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<(), UpdaterError> {
        if self.last_io.elapsed() >= POLP_KEEPALIVE_INTERVAL {
            let req = polp_version_request(product.tag_wire, product.product_code, "");
            self.send_all(&req)?;
            let rep = self.read_frame_cancellable(cancel, abort)?;
            let _ = polp_parse_version_reply(&rep)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ProductVersionCheck {
    local: String,
    server: String,
    endpoint: SocketAddr,
}

impl ProductVersionCheck {
    fn up_to_date(&self) -> bool {
        is_version_up_to_date(&self.local, &self.server)
    }
}

fn check_product_version(product: &PolpProduct) -> Result<ProductVersionCheck, UpdaterError> {
    product.verify_region_stream()?;
    let local = product.local_version();
    let mut link = PolpLink::connect_host(&product.host, product.port)?;
    let req = polp_version_request(product.tag_wire, product.product_code, &local);
    let rep_bytes = link.exchange(&req)?;
    let rep = polp_parse_version_reply(&rep_bytes)?;
    if rep.s0 == "unknown" {
        return Err(UpdaterError::Protocol(format!(
            "server rejected product '{}'",
            product.name
        )));
    }
    if rep.server.is_empty() {
        return Err(UpdaterError::Protocol("server returned empty version".into()));
    }
    let mut endpoint = SocketAddr::new(link.peer_ip, product.port);
    if !rep.s1.is_empty() {
        let same_ip = rep.s1 == link.peer_ip.to_string();
        if !same_ip && !is_pol_host(&rep.s1) {
            return Err(UpdaterError::Protocol(format!(
                "refused non-pol.com redirect host '{}'",
                rep.s1
            )));
        }
        if !same_ip {
            drop(link);
            if let Ok(next) = PolpLink::connect_host(&rep.s1, product.port) {
                endpoint = SocketAddr::new(next.peer_ip, product.port);
            }
        }
    }
    Ok(ProductVersionCheck {
        local,
        server: rep.server,
        endpoint,
    })
}

/// Query Square Enix's official `POLP` servers for BOTH PlayOnline Viewer (`1000`) and
/// FINAL FANTASY XI (`0001`) versions without modifying any files on disk.
pub fn check_retail_updates(install: &Installation) -> Result<InstallUpdateStatus, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    if !Path::new(&install.ffxi_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }
    if !Path::new(&install.pol_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.pol_dir.clone()));
    }

    let pol_prod = PolpProduct::viewer(install);
    let ffxi_prod = PolpProduct::ffxi(install);

    let (pol_res, ffxi_res) = std::thread::scope(|s| {
        let h_pol = s.spawn(|| check_product_version(&pol_prod));
        let h_ffxi = s.spawn(|| check_product_version(&ffxi_prod));
        (
            h_pol.join().unwrap_or_else(|_| Err(UpdaterError::Protocol("POL check panicked".into()))),
            h_ffxi.join().unwrap_or_else(|_| Err(UpdaterError::Protocol("FFXI check panicked".into()))),
        )
    });

    let pol = pol_res?;
    let ffxi = ffxi_res?;
    let pol_has_ver = Path::new(&install.pol_dir).join("patch.ver").is_file();
    let ffxi_has_ver = Path::new(&install.ffxi_dir).join("patch.ver").is_file();
    let pol_needs = !pol.up_to_date() || !pol_has_ver;
    let ffxi_needs = !ffxi.up_to_date() || !ffxi_has_ver;

    if !pol_needs && !ffxi_needs {
        Ok(InstallUpdateStatus::UpToDate {
            pol_ver: pol.server,
            ffxi_ver: ffxi.server,
        })
    } else {
        Ok(InstallUpdateStatus::UpdateAvailable {
            pol_local: (!pol.local.is_empty()).then_some(pol.local),
            pol_server: pol.server,
            pol_needs_update: pol_needs,
            ffxi_local: (!ffxi.local.is_empty()).then_some(ffxi.local),
            ffxi_server: ffxi.server,
            ffxi_needs_update: ffxi_needs,
        })
    }
}

// Parallel `POLP` auto-updater

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilePlanKind {
    Skip,
    Current,
    Direct,
    Indirect,
}

#[derive(Debug, Clone, Copy)]
struct FilePlan {
    kind: FilePlanKind,
    from_idx: usize,
    bytes: u64,
    from_tmp2: bool,
}

/// PlayOnline's `patch.cfg` / `patch2.cfg` encodes ASCII spaces inside file paths as `0x07` (BEL).
/// Translate `0x07` -> `' '` for both local filesystem paths and `POLP` cmd-3 range requests
/// (`app.dll.c:24554-24605`, `23051-23055`, `18675-18679`).
#[inline]
fn unescape_pol_path(raw: &str) -> std::borrow::Cow<'_, str> {
    if raw.contains('\x07') {
        std::borrow::Cow::Owned(raw.replace('\x07', " "))
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

/// Resolve a `patch.cfg` relative path safely under `root` (unescaping `0x07` -> `' '`,
/// normalizing `\` -> `/`, rejecting traversal & symlinks at every ancestor component, and
/// matching existing Unix path components case-insensitively so Linux never creates duplicate
/// case-colliding patched files such as `imeuidll.dll` + `ImeUiDll.dll`).
fn resolve_safe_path(root: &Path, rel: &str) -> Result<PathBuf, UpdaterError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(UpdaterError::Protocol("empty or NUL path in manifest".into()));
    }
    let unescaped = unescape_pol_path(rel);
    let normalized = unescaped.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if lower.ends_with(".tmp")
        || lower.ends_with(".tmp1")
        || lower.ends_with(".tmp2")
        || lower.ends_with(".tmp3")
        || lower.ends_with(".state")
        || lower.contains(':')
    {
        return Err(UpdaterError::Protocol(format!(
            "manifest targets reserved or unsafe path '{rel}'"
        )));
    }
    reject_symlink(root)?;
    let mut out = root.to_path_buf();
    let mut saw_normal = false;
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                if seg == "." || seg == ".." {
                    return Err(UpdaterError::Protocol(format!(
                        "unsafe path traversal in manifest: '{rel}'"
                    )));
                }
                saw_normal = true;
                out = join_case_insensitive(&out, seg);
                reject_symlink(&out)?;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(UpdaterError::Protocol(format!(
                    "unsafe path traversal in manifest: '{rel}'"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(UpdaterError::Protocol(format!(
            "manifest path has no normal file component: '{rel}'"
        )));
    }
    Ok(out)
}

fn decide_file_plan(
    root: &Path,
    block: &PatchFileBlock,
    manifest_scan: bool,
    local_ver: &str,
) -> Result<FilePlan, UpdaterError> {
    let latest = block.latest();
    if manifest_scan
        && !local_ver.is_empty()
        && pol_version_value(&latest.stamp) <= pol_version_value(local_ver)
    {
        return Ok(FilePlan {
            kind: FilePlanKind::Skip,
            from_idx: 0,
            bytes: 0,
            from_tmp2: false,
        });
    }
    let target = resolve_safe_path(root, &block.name)?;
    let tmp2 = sibling_with_suffix(&target, ".tmp2");

    loop {
        let from_tmp2 = tmp2.is_file();
        if !from_tmp2 && !target.is_file() {
            return if block.attr == PatchBlockAttr::Option {
                Ok(FilePlan {
                    kind: FilePlanKind::Skip,
                    from_idx: 0,
                    bytes: 0,
                    from_tmp2: false,
                })
            } else {
                Ok(FilePlan {
                    kind: FilePlanKind::Direct,
                    from_idx: 0,
                    bytes: latest.slc_len,
                    from_tmp2: false,
                })
            };
        }
        let probe = if from_tmp2 { &tmp2 } else { &target };
        let sig = match compute_file_metrics(probe) {
            Ok(m) => m,
            Err(_) if from_tmp2 => {
                let _ = fs::remove_file(&tmp2);
                continue;
            }
            Err(_) => {
                return Ok(FilePlan {
                    kind: FilePlanKind::Direct,
                    from_idx: 0,
                    bytes: latest.slc_len,
                    from_tmp2: false,
                });
            }
        };
        let matched = block.lines.iter().rposition(|l| l.sig == sig);
        let Some(k) = matched else {
            if from_tmp2 {
                let _ = fs::remove_file(&tmp2);
                continue;
            }
            return Ok(FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            });
        };
        if k == block.lines.len() - 1 {
            return Ok(FilePlan {
                kind: FilePlanKind::Current,
                from_idx: 0,
                bytes: 0,
                from_tmp2,
            });
        }
        let mut delta_bytes = 0u64;
        let mut all_olc = true;
        for step in &block.lines[k + 1..] {
            if step.olc_path.is_none() || step.olc_len == 0 {
                all_olc = false;
                break;
            }
            delta_bytes = delta_bytes.saturating_add(step.olc_len);
        }
        if !all_olc || local_ver.is_empty() || latest.slc_len <= delta_bytes {
            return Ok(FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            });
        }
        return Ok(FilePlan {
            kind: FilePlanKind::Indirect,
            from_idx: k + 1,
            bytes: delta_bytes,
            from_tmp2,
        });
    }
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn make_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(perms.mode() | 0o200);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        perms.set_readonly(false);
    }
    let _ = fs::set_permissions(path, perms);
}

fn reject_symlink(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to patch through symlink: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Verify that `root` and every path component from `root` down to `target` is free of symlinks.
fn reject_symlink_ancestors(root: &Path, target: &Path) -> std::io::Result<()> {
    reject_symlink(root)?;
    let rel = target.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing patch write outside root '{}': {}",
                root.display(),
                target.display()
            ),
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                reject_symlink(&cur)?;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing traversal in patch path: {}", target.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Create parent directories under `root` while verifying no component from `root` to `target`
/// is a symlink, then atomically replace `target` with `staged`.
fn clear_readonly_and_replace_under(
    root: &Path,
    staged: &Path,
    target: &Path,
) -> std::io::Result<()> {
    reject_symlink(staged)?;
    reject_symlink_ancestors(root, target)?;
    if let Some(parent) = target.parent() {
        if parent.starts_with(root) {
            let rel_parent = parent.strip_prefix(root).unwrap_or(Path::new(""));
            let mut cur = root.to_path_buf();
            for comp in rel_parent.components() {
                if let Component::Normal(seg) = comp {
                    cur.push(seg);
                    reject_symlink(&cur)?;
                    if !cur.exists() {
                        fs::create_dir(&cur)?;
                    }
                    reject_symlink(&cur)?;
                }
            }
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("target parent escaped root '{}'", root.display()),
            ));
        }
    }
    reject_symlink_ancestors(root, target)?;
    make_writable(target);
    rename_with_retry(staged, target)
}

fn clear_readonly_and_replace(staged: &Path, target: &Path) -> std::io::Result<()> {
    reject_symlink(staged)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
        reject_symlink(parent)?;
    }
    reject_symlink(target)?;
    make_writable(target);
    rename_with_retry(staged, target)
}

fn is_viewer_executable_or_dll(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("dll") || e.eq_ignore_ascii_case("exe"))
}

/// Parse and confine a `[Rename]` path from `patch.ini` strictly inside `pol_dir` via
/// `resolve_safe_path`, rejecting `..` traversal, symlinks, and non-`.dll`/`.exe` targets.
fn resolve_patch_ini_rename_entry(pol_dir: &Path, raw_entry: &str) -> Option<PathBuf> {
    let trimmed = raw_entry.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let norm_entry = trimmed.replace('\\', "/");
    // Reject any `..` segment anywhere in the raw path BEFORE prefix stripping!
    if norm_entry
        .split('/')
        .any(|seg| seg == ".." || seg == ".")
    {
        return None;
    }
    let norm_pol = pol_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let rel = if norm_entry.len() > norm_pol.len()
        && norm_entry[..norm_pol.len()].eq_ignore_ascii_case(&norm_pol)
        && norm_entry.as_bytes().get(norm_pol.len()) == Some(&b'/')
    {
        &norm_entry[norm_pol.len() + 1..]
    } else if !Path::new(&norm_entry).is_absolute() && !norm_entry.contains(':') {
        norm_entry.as_str()
    } else {
        return None;
    };
    let resolved = resolve_safe_path(pol_dir, rel).ok()?;
    if !is_viewer_executable_or_dll(&resolved) {
        return None;
    }
    reject_symlink_ancestors(pol_dir, &resolved).ok()?;
    Some(resolved)
}

/// Sync updated Viewer DLLs (`patchfiles/PlayOnlineViewer/viewer/com/*.dll` -> `viewer/com/*.dll`)
/// and apply any leftover `patch.ini` `[Rename]` entries while enforcing strict directory
/// confinement and symlink checks on every ancestor component.
pub fn sync_viewer_boot_copies(pol_dir: &Path) -> std::io::Result<usize> {
    reject_symlink(pol_dir)?;
    let mut copied = 0usize;

    let ini_path = join_case_insensitive(pol_dir, std::ffi::OsStr::new("patch.ini"));
    reject_symlink(&ini_path)?;
    if ini_path.is_file()
        && let Ok(text) = fs::read_to_string(&ini_path)
    {
        let mut in_rename = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                in_rename = line.eq_ignore_ascii_case("[rename]");
                continue;
            }
            if !in_rename {
                continue;
            }
            if let Some((dst_raw, src_raw)) = line.split_once('=')
                && let (Some(dst), Some(src)) = (
                    resolve_patch_ini_rename_entry(pol_dir, dst_raw),
                    resolve_patch_ini_rename_entry(pol_dir, src_raw),
                )
                && src != dst
                && fs::symlink_metadata(&src)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && clear_readonly_and_replace_under(pol_dir, &src, &dst).is_ok()
            {
                copied += 1;
            }
        }
        let _ = fs::remove_file(&ini_path);
    }

    for name in ["app.dll", "appEU.dll", "polcore.dll", "polcoreEU.dll"] {
        let staged_rel = format!("patchfiles/PlayOnlineViewer/viewer/com/{name}");
        let live_rel = format!("viewer/com/{name}");
        let staged = resolve_safe_path(pol_dir, &staged_rel)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        reject_symlink_ancestors(pol_dir, &staged)?;
        if !fs::symlink_metadata(&staged).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
            continue;
        }
        let live = resolve_safe_path(pol_dir, &live_rel)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        reject_symlink_ancestors(pol_dir, &live)?;
        let needs_copy = match (fs::symlink_metadata(&staged), fs::symlink_metadata(&live)) {
            (Ok(sm), Ok(lm)) => {
                sm.len() != lm.len() || sm.modified().ok() != lm.modified().ok()
            }
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if needs_copy {
            if let Some(live_dir) = live.parent() {
                // Ensure every directory from `pol_dir` to `live_dir` is created without traversing symlinks.
                let rel_parent = live_dir.strip_prefix(pol_dir).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Viewer com directory escaped pol_dir",
                    )
                })?;
                let mut cur = pol_dir.to_path_buf();
                for comp in rel_parent.components() {
                    if let Component::Normal(seg) = comp {
                        cur.push(seg);
                        reject_symlink(&cur)?;
                        if !cur.exists() {
                            fs::create_dir(&cur)?;
                        }
                        reject_symlink(&cur)?;
                    }
                }
            }
            let tmp_copy = sibling_with_suffix(&live, ".crystal-bootcopy.tmp");
            reject_symlink(&tmp_copy)?;
            fs::copy(&staged, &tmp_copy)?;
            if let Ok(mtime) = fs::symlink_metadata(&staged).and_then(|m| m.modified())
                && let Ok(f) = File::options().write(true).open(&tmp_copy)
            {
                let _ = f.set_modified(mtime);
            }
            clear_readonly_and_replace_under(pol_dir, &tmp_copy, &live)?;
            copied += 1;
        }
    }
    Ok(copied)
}

fn check_staged_viewer_env(product: &PolpProduct, manifest: &[PatchFileBlock]) -> Result<(), UpdaterError> {
    if product.id != 1000 {
        return Ok(());
    }
    let want_jp = product.region == Region::Jp;
    for rel in ["EU/env.dat", "data/utf/env.dat"] {
        let staged = sibling_with_suffix(&product.folder.join(rel), ".tmp2");
        if !staged.is_file() {
            continue;
        }
        if let Some(area) = read_pol_env_value_from_file(&staged, "POL_UCS_AREA_KBN") {
            let valid = matches!(area.trim(), "00" | "01" | "02")
                && ((area.trim() == "00") == want_jp);
            if !valid {
                for f in manifest {
                    if let Ok(t) = resolve_safe_path(&product.folder, &f.name) {
                        let _ = fs::remove_file(sibling_with_suffix(&t, ".tmp2"));
                    }
                }
                return Err(UpdaterError::Protocol(
                    "PlayOnline server sent env.dat for a different region — update aborted safely"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn send_update_progress(
    tx: &Sender<UpdateJobProgress>,
    install: &Installation,
    pct_base: u8,
    pct_span: u8,
    step: String,
    current_file: String,
    checked: usize,
    total: usize,
    bytes_done: u64,
    bytes_total: u64,
    speed_bps: u64,
    frac: f64,
) {
    let pct = (pct_base as f64 + frac.clamp(0.0, 1.0) * pct_span as f64).round() as u8;
    let _ = tx.send(UpdateJobProgress {
        install_id: install.id.clone(),
        install_name: install.name.clone(),
        active: true,
        step,
        current_file,
        checked,
        total,
        ok_count: checked,
        missing_count: 0,
        mismatch_count: 0,
        bytes_done,
        bytes_total,
        speed_bps,
        percent: pct.min(99),
        succeeded: false,
        summary: None,
    });
}

// Adaptive-pipelined and chunk-striped `POLP` download engine

#[derive(Debug, Clone, Copy)]
struct PolpDownloadConfig {
    max_connections: usize,
    max_pipeline_depth: usize,
    connect_spacing: Duration,
    backoff_base: Duration,
    max_file_attempts: u8,
}

impl Default for PolpDownloadConfig {
    fn default() -> Self {
        Self {
            max_connections: POLP_MAX_CONNECTIONS,
            max_pipeline_depth: POLP_MAX_PIPELINE_DEPTH,
            connect_spacing: POLP_CONNECT_SPACING,
            backoff_base: POLP_BACKOFF_BASE,
            max_file_attempts: POLP_MAX_FILE_ATTEMPTS,
        }
    }
}

fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::fs::FileExt;

    while !buf.is_empty() {
        #[cfg(unix)]
        let n = file.write_at(buf, offset)?;
        #[cfg(windows)]
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write POLP chunk bytes at offset",
            ));
        }
        buf = &buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

fn atomic_sub_saturating(atom: &AtomicU64, amount: u64) {
    let mut cur = atom.load(Ordering::Relaxed);
    while let Err(next) = atom.compare_exchange_weak(
        cur,
        cur.saturating_sub(amount),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = next;
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if hex.len() != expected_bytes * 2 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let raw = hex.as_bytes();
    let mut out = Vec::with_capacity(expected_bytes);
    for pair in raw.as_chunks::<2>().0 {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Compact crash-safe mid-file resume bitmap stored in `<target>.tmp.state` for large POLP files.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolpChunkResume {
    total_size: u64,
    total_chunks: usize,
    remote_path: String,
    bits: Vec<u8>,
    done_count: usize,
}

impl PolpChunkResume {
    fn new(total_size: u64, remote_path: String) -> Self {
        let total_chunks = total_size.div_ceil(POLP_MAX_RANGE as u64) as usize;
        let byte_len = total_chunks.div_ceil(8);
        Self {
            total_size,
            total_chunks,
            remote_path,
            bits: vec![0u8; byte_len],
            done_count: 0,
        }
    }

    fn load_matching(
        tmp_path: &Path,
        state_path: &Path,
        total_size: u64,
        remote_path: &str,
    ) -> Option<Self> {
        if total_size == 0 || total_size > POLP_MAX_FILE_BYTES {
            return None;
        }
        let meta = fs::metadata(tmp_path).ok()?;
        if !meta.is_file() || meta.len() != total_size {
            return None;
        }
        let raw = fs::read_to_string(state_path).ok()?;
        let line = raw.trim_end_matches(['\r', '\n']);
        let mut parts = line.splitn(4, '|');
        if parts.next()? != "v1" {
            return None;
        }
        let saved_size = parts.next()?.parse::<u64>().ok()?;
        let hex_bits = parts.next()?;
        let saved_path = parts.next()?;
        if saved_size != total_size || saved_path != remote_path {
            return None;
        }
        let total_chunks = total_size.div_ceil(POLP_MAX_RANGE as u64) as usize;
        let byte_len = total_chunks.div_ceil(8);
        let bits = decode_hex(hex_bits, byte_len)?;
        let rem = total_chunks & 7;
        if rem != 0 && (bits[byte_len - 1] & !((1u8 << rem) - 1)) != 0 {
            return None;
        }
        let done_count = bits.iter().map(|b| b.count_ones() as usize).sum();
        Some(Self {
            total_size,
            total_chunks,
            remote_path: saved_path.to_string(),
            bits,
            done_count,
        })
    }

    fn save(&self, state_path: &Path) -> std::io::Result<()> {
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = format!(
            "v1|{}|{}|{}\n",
            self.total_size,
            encode_hex(&self.bits),
            self.remote_path
        );
        let tmp = sibling_with_suffix(state_path, ".new");
        fs::write(&tmp, payload)?;
        clear_readonly_and_replace(&tmp, state_path)
    }

    #[inline]
    fn is_done(&self, chunk_idx: usize) -> bool {
        chunk_idx < self.total_chunks
            && (self.bits[chunk_idx >> 3] & (1u8 << (chunk_idx & 7))) != 0
    }

    #[inline]
    fn mark_done(&mut self, chunk_idx: usize) -> bool {
        if chunk_idx >= self.total_chunks {
            return false;
        }
        let slot = &mut self.bits[chunk_idx >> 3];
        let mask = 1u8 << (chunk_idx & 7);
        if (*slot & mask) == 0 {
            *slot |= mask;
            self.done_count += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    fn is_complete(&self) -> bool {
        self.done_count >= self.total_chunks
    }

    #[inline]
    fn chunk_range(&self, chunk_idx: usize) -> (u64, usize) {
        let offset = (chunk_idx as u64).saturating_mul(POLP_MAX_RANGE as u64);
        let len = self
            .total_size
            .saturating_sub(offset)
            .min(POLP_MAX_RANGE as u64) as usize;
        (offset, len)
    }

    fn completed_bytes(&self) -> u64 {
        let mut total = 0u64;
        for idx in 0..self.total_chunks {
            if self.is_done(idx) {
                total = total.saturating_add(self.chunk_range(idx).1 as u64);
            }
        }
        total
    }
}

/// Self-sizing per-connection TCP pipeline controller targeting ~1 second of measured frame delivery.
///
/// Ramps rapidly to `max_depth` (up to 16) on healthy low-latency links for both large 64 KiB
/// chunks and tiny files, and immediately drops to depth 1 whenever Square Enix throttles
/// per-flow throughput (`frame_rtt >= 1.5 s`).
struct PipelineBudget {
    max_depth: usize,
    current_depth: usize,
    ewma_fps: f64,
    window_start: Instant,
    window_frames: usize,
}

impl PipelineBudget {
    fn new(max_depth: usize) -> Self {
        let cap = max_depth.max(1);
        Self {
            max_depth: cap,
            current_depth: 2.min(cap),
            ewma_fps: 0.0,
            window_start: Instant::now(),
            window_frames: 0,
        }
    }

    #[inline]
    fn desired_depth(&self, global_cap: usize) -> usize {
        self.current_depth.min(global_cap.max(1)).max(1)
    }

    fn on_frame(&mut self, frame_rtt: Duration, global_cap: usize) {
        let cap = self.max_depth.min(global_cap.max(1));
        if cap <= 1 {
            self.current_depth = 1;
            return;
        }
        if frame_rtt >= Duration::from_millis(1500) {
            self.ewma_fps = 1.0 / frame_rtt.as_secs_f64().max(0.001);
            self.current_depth = 1;
            self.window_start = Instant::now();
            self.window_frames = 0;
            return;
        }
        self.window_frames += 1;
        let elapsed = self.window_start.elapsed().as_secs_f64();
        if elapsed >= 0.15 || self.window_frames >= self.current_depth {
            let sample_fps = (self.window_frames as f64) / elapsed.max(0.001);
            self.ewma_fps = if self.ewma_fps <= 0.0 {
                sample_fps
            } else {
                self.ewma_fps * 0.65 + sample_fps * 0.35
            };
            let target = (self.ewma_fps.round() as usize).clamp(1, cap);
            if target > self.current_depth {
                self.current_depth = (self.current_depth + 2).min(target);
            } else {
                self.current_depth = target;
            }
            self.window_start = Instant::now();
            self.window_frames = 0;
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveFileJob {
    manifest_idx: usize,
    target_path: PathBuf,
    tmp_path: PathBuf,
    state_path: PathBuf,
    tmp2_path: PathBuf,
    tmp3_path: PathBuf,
    display_name: Arc<str>,
    direct: bool,
    step_idx: usize,
    base_from_tmp2: bool,
    remote_path: String,
    wire_path: Arc<str>,
    wire_size: u64,
    total_chunks: usize,
    generation: u32,
    attempt: u8,
}

#[derive(Debug, Clone)]
struct ChunkTicket {
    job_id: usize,
    generation: u32,
    chunk_idx: usize,
    offset: u64,
    len: usize,
    wire_path: Arc<str>,
    display_name: Arc<str>,
    net_retries: u8,
}

#[derive(Debug, Clone)]
struct SerialFileJob {
    job_id: usize,
    generation: u32,
    wire_path: Arc<str>,
    display_name: Arc<str>,
    wire_size: u64,
    total_chunks: usize,
}

struct InFlightChunk {
    ticket: ChunkTicket,
    sent_at: Instant,
}

struct StoreMsg {
    job_id: usize,
    generation: u32,
    chunk_idx: usize,
    offset: u64,
    data: Vec<u8>,
}

struct DecodeTask {
    job_id: usize,
    generation: u32,
}

struct ChunkScheduler {
    pipelined: VecDeque<ChunkTicket>,
    serial_files: VecDeque<SerialFileJob>,
    files_remaining: usize,
    aborted: bool,
}

struct SpeedTracker<F> {
    samples: VecDeque<(Instant, u64)>,
    last_emit: Instant,
    on_progress: F,
}

impl<F: FnMut(usize, usize, u64, u64, u64, &str)> SpeedTracker<F> {
    fn new(on_progress: F) -> Self {
        let now = Instant::now();
        let mut samples = VecDeque::with_capacity(16);
        samples.push_back((now, 0));
        Self {
            samples,
            last_emit: now - Duration::from_secs(1),
            on_progress,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_emit(
        &mut self,
        force: bool,
        files_done: usize,
        files_total: usize,
        bytes_done: u64,
        total_bytes: u64,
        net_bytes: u64,
        label: &str,
    ) {
        let now = Instant::now();
        if !force && now.duration_since(self.last_emit) < Duration::from_millis(180) {
            return;
        }
        self.last_emit = now;
        self.samples.push_back((now, net_bytes));
        while self.samples.len() > 2
            && self
                .samples
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(2))
        {
            self.samples.pop_front();
        }
        let bps = if let Some(&(t0, b0)) = self.samples.front() {
            let dt = now.duration_since(t0).as_secs_f64();
            if dt >= 0.08 {
                ((net_bytes.saturating_sub(b0) as f64) / dt).round() as u64
            } else {
                0
            }
        } else {
            0
        };
        (self.on_progress)(
            files_done,
            files_total,
            bytes_done.min(total_bytes),
            total_bytes,
            bps,
            label,
        );
    }
}

struct SharedPool<F> {
    scheduler: Mutex<ChunkScheduler>,
    sched_cv: Condvar,
    aborted: AtomicBool,
    global_max_depth: AtomicUsize,
    bytes_done: AtomicU64,
    total_bytes: AtomicU64,
    net_bytes_received: AtomicU64,
    files_done: AtomicUsize,
    files_total: usize,
    last_net_activity: Mutex<Instant>,
    first_err: Mutex<Option<String>>,
    progress: Mutex<SpeedTracker<F>>,
    jobs: Vec<Mutex<ActiveFileJob>>,
}

impl<F: FnMut(usize, usize, u64, u64, u64, &str)> SharedPool<F> {
    #[inline]
    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    fn fail_fatal(&self, msg: String) {
        if let Ok(mut slot) = self.first_err.lock()
            && slot.is_none()
        {
            *slot = Some(msg);
        }
        self.aborted.store(true, Ordering::Release);
        if let Ok(mut s) = self.scheduler.lock() {
            s.aborted = true;
            self.sched_cv.notify_all();
        }
    }

    fn abort_cancelled(&self) {
        self.aborted.store(true, Ordering::Release);
        if let Ok(mut s) = self.scheduler.lock() {
            s.aborted = true;
            self.sched_cv.notify_all();
        }
    }

    fn mark_net_activity(&self) {
        if let Ok(mut t) = self.last_net_activity.try_lock() {
            *t = Instant::now();
        }
    }

    fn net_stalled(&self, window: Duration) -> bool {
        self.last_net_activity
            .lock()
            .map(|t| t.elapsed() >= window)
            .unwrap_or(true)
    }

    fn record_net_bytes(&self, n: u64, label: &str) {
        let done_now = self.bytes_done.fetch_add(n, Ordering::Relaxed) + n;
        let net_now = self.net_bytes_received.fetch_add(n, Ordering::Relaxed) + n;
        self.mark_net_activity();
        if let Ok(mut p) = self.progress.try_lock() {
            let total_now = self.total_bytes.load(Ordering::Relaxed);
            let fdone = self.files_done.load(Ordering::Relaxed);
            p.maybe_emit(
                done_now >= total_now,
                fdone,
                self.files_total,
                done_now,
                total_now,
                net_now,
                label,
            );
        }
    }

    fn emit_file_done(&self, label: &str) {
        if let Ok(mut p) = self.progress.try_lock() {
            let done_now = self.bytes_done.load(Ordering::Relaxed);
            let total_now = self.total_bytes.load(Ordering::Relaxed);
            let net_now = self.net_bytes_received.load(Ordering::Relaxed);
            let fdone = self.files_done.load(Ordering::Relaxed);
            p.maybe_emit(
                fdone >= self.files_total,
                fdone,
                self.files_total,
                done_now,
                total_now,
                net_now,
                label,
            );
        }
    }

    /// Sleep for `delay` on `sched_cv`, waking immediately on cancel, abort, or completion.
    /// Returns `true` if work may still continue after waiting.
    fn wait_backoff(&self, delay: Duration, cancel: &AtomicBool) -> bool {
        let deadline = Instant::now() + delay;
        let Ok(mut guard) = self.scheduler.lock() else {
            return false;
        };
        while !guard.aborted && guard.files_remaining > 0 && !cancel.load(Ordering::Relaxed) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return true;
            };
            let slice = rem.min(Duration::from_millis(50));
            let Ok((next, _)) = self.sched_cv.wait_timeout(guard, slice) else {
                return false;
            };
            guard = next;
        }
        !guard.aborted && guard.files_remaining > 0 && !cancel.load(Ordering::Relaxed)
    }

    fn requeue_in_flight(
        &self,
        in_flight: &mut VecDeque<InFlightChunk>,
        extra: Vec<ChunkTicket>,
        bump_front_retry: Option<&str>,
    ) -> bool {
        let mut items: Vec<ChunkTicket> = Vec::with_capacity(in_flight.len() + extra.len());
        while let Some(f) = in_flight.pop_front() {
            items.push(f.ticket);
        }
        items.extend(extra);
        if let Some(err_reason) = bump_front_retry
            && let Some(first) = items.first_mut()
        {
            first.net_retries = first.net_retries.saturating_add(1);
            if first.net_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                self.fail_fatal(format!("{}: {err_reason}", first.display_name));
                return false;
            }
        }
        if let Ok(mut s) = self.scheduler.lock() {
            for ticket in items.into_iter().rev() {
                s.pipelined.push_front(ticket);
            }
            self.sched_cv.notify_all();
        }
        true
    }
}

struct OpenPartFile {
    generation: u32,
    file: File,
    state_path: PathBuf,
    resume: PolpChunkResume,
    dirty_since_save: usize,
}

fn run_store_thread<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    store_rx: Receiver<StoreMsg>,
    decode_tx: Sender<DecodeTask>,
    shared: &SharedPool<F>,
    mut initial_resumes: HashMap<usize, PolpChunkResume>,
    cancel: &AtomicBool,
) {
    let mut open_parts: HashMap<usize, OpenPartFile> = HashMap::new();

    while let Ok(msg) = store_rx.recv() {
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            // Keep draining channel without blocking workers until all workers drop their senders.
            continue;
        }
        let job_id = msg.job_id;
        if let std::collections::hash_map::Entry::Vacant(vacant) = open_parts.entry(job_id) {
            let meta = {
                let Ok(guard) = shared.jobs[job_id].lock() else {
                    continue;
                };
                if guard.generation != msg.generation {
                    continue;
                }
                (
                    guard.tmp_path.clone(),
                    guard.state_path.clone(),
                    guard.remote_path.clone(),
                    guard.wire_size,
                    guard.display_name.clone(),
                )
            };
            let (tmp_path, state_path, remote_path, wire_size, display_name) = meta;
            let open_res = (|| -> std::io::Result<OpenPartFile> {
                if let Some(parent) = tmp_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let resumed = if msg.generation == 0 {
                    initial_resumes
                        .remove(&job_id)
                        .filter(|r| r.total_size == wire_size && r.remote_path == remote_path)
                } else {
                    None
                };
                let file = fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&tmp_path)?;
                let resume = match resumed {
                    Some(r) if file.metadata()?.len() == wire_size => r,
                    _ => {
                        if file.metadata()?.len() != wire_size {
                            file.set_len(wire_size)?;
                        }
                        PolpChunkResume::new(wire_size, remote_path)
                    }
                };
                Ok(OpenPartFile {
                    generation: msg.generation,
                    file,
                    state_path,
                    resume,
                    dirty_since_save: 0,
                })
            })();
            match open_res {
                Ok(part) => {
                    vacant.insert(part);
                }
                Err(err) => {
                    shared.fail_fatal(format!("{display_name}: failed to open staging file: {err}"));
                    continue;
                }
            }
        }

        let complete = if let Some(part) = open_parts.get_mut(&job_id) {
            if part.generation != msg.generation {
                false
            } else if part.resume.is_done(msg.chunk_idx) {
                part.resume.is_complete()
            } else if msg.offset.saturating_add(msg.data.len() as u64) > part.resume.total_size {
                shared.fail_fatal(format!("chunk offset out of bounds for job {job_id}"));
                false
            } else if let Err(err) = write_all_at(&part.file, &msg.data, msg.offset) {
                shared.fail_fatal(format!("disk write failed: {err}"));
                false
            } else {
                part.resume.mark_done(msg.chunk_idx);
                part.dirty_since_save += 1;
                if part.resume.is_complete() {
                    true
                } else {
                    if part.resume.total_chunks >= POLP_MIN_RESUME_CHUNKS
                        && part.dirty_since_save >= POLP_RESUME_SAVE_STRIDE
                    {
                        let _ = part.resume.save(&part.state_path);
                        part.dirty_since_save = 0;
                    }
                    false
                }
            }
        } else {
            false
        };

        if complete && let Some(part) = open_parts.remove(&job_id) {
            let state_path = part.state_path;
            let generation = part.generation;
            // Close the OS write handle BEFORE decoding (prevents Windows sharing violations).
            drop(part.file);
            let _ = fs::remove_file(&state_path);
            let _ = decode_tx.send(DecodeTask {
                job_id,
                generation,
            });
        }
    }

    // Persist dirty mid-file bitmaps on cancel/interrupt so large files resume without losing progress.
    for (_, part) in open_parts.drain() {
        let should_save =
            part.resume.total_chunks >= POLP_MIN_RESUME_CHUNKS && part.dirty_since_save > 0;
        let state_path = part.state_path;
        let resume = part.resume;
        drop(part.file);
        if should_save {
            let _ = resume.save(&state_path);
        }
    }
    drop(decode_tx);
}

fn run_decode_worker<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    decode_rx: &Mutex<Receiver<DecodeTask>>,
    manifest: &[PatchFileBlock],
    shared: &SharedPool<F>,
    config: PolpDownloadConfig,
    cancel: &AtomicBool,
) {
    loop {
        let task = {
            let Ok(rx) = decode_rx.lock() else {
                break;
            };
            rx.recv().ok()
        };
        let Some(task) = task else {
            break;
        };
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            continue;
        }

        let snapshot = {
            let Ok(guard) = shared.jobs[task.job_id].lock() else {
                continue;
            };
            if guard.generation != task.generation {
                continue;
            }
            guard.clone()
        };

        let block = &manifest[snapshot.manifest_idx];
        let decode_res: Result<(), UpdaterError> = if snapshot.direct {
            let latest = block.latest();
            decode_slc_wire_file(&snapshot.tmp_path, &snapshot.tmp2_path, latest.sig.len, cancel)
                .map_err(UpdaterError::from)
                .and_then(|_| {
                    let _ = fs::remove_file(&snapshot.tmp_path);
                    let actual = compute_file_metrics(&snapshot.tmp2_path)?;
                    if actual != latest.sig {
                        let _ = fs::remove_file(&snapshot.tmp2_path);
                        return Err(UpdaterError::Protocol(format!(
                            "'{}' failed integrity check after download",
                            snapshot.display_name
                        )));
                    }
                    Ok(())
                })
        } else {
            let step = &block.lines[snapshot.step_idx];
            let base = if snapshot.base_from_tmp2 {
                &snapshot.tmp2_path
            } else {
                &snapshot.target_path
            };
            apply_olc_file(&snapshot.tmp_path, base, &snapshot.tmp3_path, step.sig.len, cancel)
                .map_err(UpdaterError::from)
                .and_then(|_| {
                    let _ = fs::remove_file(&snapshot.tmp_path);
                    clear_readonly_and_replace(&snapshot.tmp3_path, &snapshot.tmp2_path)?;
                    let actual = compute_file_metrics(&snapshot.tmp2_path)?;
                    if actual != step.sig {
                        let _ = fs::remove_file(&snapshot.tmp2_path);
                        return Err(UpdaterError::Protocol(format!(
                            "'{}' failed integrity check after delta step",
                            snapshot.display_name
                        )));
                    }
                    Ok(())
                })
        };

        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&snapshot.tmp_path);
            let _ = fs::remove_file(&snapshot.tmp3_path);
            shared.abort_cancelled();
            continue;
        }

        match decode_res {
            Ok(()) => {
                if !snapshot.direct && snapshot.step_idx + 1 < block.lines.len() {
                    // Advance to next `.olc` delta step and push its chunks to the pipelined queue.
                    let next_idx = snapshot.step_idx + 1;
                    let next_step = &block.lines[next_idx];
                    let Some(olc_path) = next_step.olc_path.as_deref() else {
                        shared.fail_fatal(format!(
                            "{}: missing .olc path for delta step",
                            snapshot.display_name
                        ));
                        continue;
                    };
                    if next_step.olc_len == 0 {
                        shared.fail_fatal(format!(
                            "{}: zero-length .olc delta step",
                            snapshot.display_name
                        ));
                        continue;
                    }
                    let wire_path: Arc<str> = Arc::from(unescape_pol_path(olc_path).as_ref());
                    let total_chunks = next_step.olc_len.div_ceil(POLP_MAX_RANGE as u64) as usize;
                    let next_gen = {
                        let Ok(mut guard) = shared.jobs[task.job_id].lock() else {
                            continue;
                        };
                        guard.step_idx = next_idx;
                        guard.base_from_tmp2 = true;
                        guard.remote_path = olc_path.to_string();
                        guard.wire_path = Arc::clone(&wire_path);
                        guard.wire_size = next_step.olc_len;
                        guard.total_chunks = total_chunks;
                        guard.generation = guard.generation.wrapping_add(1);
                        guard.generation
                    };
                    let mut tickets = Vec::with_capacity(total_chunks);
                    for c in 0..total_chunks {
                        let offset = (c as u64).saturating_mul(POLP_MAX_RANGE as u64);
                        let len = next_step
                            .olc_len
                            .saturating_sub(offset)
                            .min(POLP_MAX_RANGE as u64) as usize;
                        tickets.push(ChunkTicket {
                            job_id: task.job_id,
                            generation: next_gen,
                            chunk_idx: c,
                            offset,
                            len,
                            wire_path: Arc::clone(&wire_path),
                            display_name: Arc::clone(&snapshot.display_name),
                            net_retries: 0,
                        });
                    }
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.pipelined.extend(tickets);
                        shared.sched_cv.notify_all();
                    }
                } else {
                    shared.files_done.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.files_remaining = s.files_remaining.saturating_sub(1);
                        shared.sched_cv.notify_all();
                    }
                    shared.emit_file_done(&snapshot.display_name);
                }
            }
            Err(err) => {
                let _ = fs::remove_file(&snapshot.tmp_path);
                let _ = fs::remove_file(&snapshot.state_path);
                let _ = fs::remove_file(&snapshot.tmp2_path);
                let _ = fs::remove_file(&snapshot.tmp3_path);

                let retry_job = {
                    let Ok(mut guard) = shared.jobs[task.job_id].lock() else {
                        continue;
                    };
                    if guard.attempt + 1 < config.max_file_attempts {
                        guard.attempt += 1;
                        guard.generation = guard.generation.wrapping_add(1);
                        atomic_sub_saturating(&shared.bytes_done, snapshot.wire_size);
                        if !guard.direct {
                            // Delta failed: fall back to direct `.slc` for solo retry.
                            let latest = block.latest();
                            if latest.slc_len == 0 {
                                None
                            } else {
                                shared.total_bytes.fetch_add(latest.slc_len, Ordering::Relaxed);
                                guard.direct = true;
                                guard.step_idx = block.lines.len().saturating_sub(1);
                                guard.base_from_tmp2 = false;
                                guard.remote_path = latest.slc_path.clone();
                                guard.wire_path =
                                    Arc::from(unescape_pol_path(&latest.slc_path).as_ref());
                                guard.wire_size = latest.slc_len;
                                guard.total_chunks =
                                    latest.slc_len.div_ceil(POLP_MAX_RANGE as u64) as usize;
                                Some(SerialFileJob {
                                    job_id: task.job_id,
                                    generation: guard.generation,
                                    wire_path: Arc::clone(&guard.wire_path),
                                    display_name: Arc::clone(&guard.display_name),
                                    wire_size: guard.wire_size,
                                    total_chunks: guard.total_chunks,
                                })
                            }
                        } else {
                            Some(SerialFileJob {
                                job_id: task.job_id,
                                generation: guard.generation,
                                wire_path: Arc::clone(&guard.wire_path),
                                display_name: Arc::clone(&guard.display_name),
                                wire_size: guard.wire_size,
                                total_chunks: guard.total_chunks,
                            })
                        }
                    } else {
                        None
                    }
                };

                if let Some(serial) = retry_job {
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.serial_files.push_back(serial);
                        shared.sched_cv.notify_all();
                    }
                } else {
                    shared.fail_fatal(format!("{}: {err}", snapshot.display_name));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_serial_file_job<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    link: &mut Option<PolpLink>,
    job: SerialFileJob,
    endpoint: SocketAddr,
    product: &PolpProduct,
    shared: &SharedPool<F>,
    store_tx: &SyncSender<StoreMsg>,
    cancel: &AtomicBool,
    config: PolpDownloadConfig,
) {
    let mut chunk_idx = 0usize;
    let mut chunk_retries = 0u8;

    while chunk_idx < job.total_chunks {
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            return;
        }
        if link.is_none() {
            match PolpLink::connect_addr(endpoint) {
                Ok(conn) => *link = Some(conn),
                Err(err) => {
                    chunk_retries = chunk_retries.saturating_add(1);
                    if chunk_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                        shared.fail_fatal(format!("{}: {err}", job.display_name));
                        return;
                    }
                    let delay = config
                        .backoff_base
                        .saturating_mul(1u32 << (chunk_retries.saturating_sub(1).min(3)))
                        .min(Duration::from_secs(8));
                    if !shared.wait_backoff(delay, cancel) {
                        return;
                    }
                    continue;
                }
            }
        }

        let offset = (chunk_idx as u64).saturating_mul(POLP_MAX_RANGE as u64);
        let len = job
            .wire_size
            .saturating_sub(offset)
            .min(POLP_MAX_RANGE as u64) as usize;
        let req = polp_range_request(
            offset,
            len,
            product.tag_wire,
            product.product_code,
            &job.wire_path,
        );

        let conn = link.as_mut().unwrap();
        let res = conn
            .keepalive_if_idle(product, cancel, Some(&shared.aborted))
            .and_then(|_| conn.send_all(&req))
            .and_then(|_| conn.read_frame_cancellable(cancel, Some(&shared.aborted)))
            .and_then(|frame| {
                parse_polp_range_reply(&frame, len, &job.wire_path).map(|slice| slice.to_vec())
            });

        match res {
            Ok(data) => {
                chunk_retries = 0;
                shared.record_net_bytes(data.len() as u64, &job.display_name);
                if store_tx
                    .send(StoreMsg {
                        job_id: job.job_id,
                        generation: job.generation,
                        chunk_idx,
                        offset,
                        data,
                    })
                    .is_err()
                {
                    return;
                }
                chunk_idx += 1;
            }
            Err(UpdaterError::Cancelled) => return,
            Err(err) => {
                *link = None;
                chunk_retries = chunk_retries.saturating_add(1);
                if chunk_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                    shared.fail_fatal(format!("{}: {err}", job.display_name));
                    return;
                }
                let delay = config
                    .backoff_base
                    .saturating_mul(1u32 << (chunk_retries.saturating_sub(1).min(3)))
                    .min(Duration::from_secs(8));
                if !shared.wait_backoff(delay, cancel) {
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_net_worker<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    worker_id: usize,
    endpoint: SocketAddr,
    product: &PolpProduct,
    shared: &SharedPool<F>,
    store_tx: SyncSender<StoreMsg>,
    config: PolpDownloadConfig,
    cancel: &AtomicBool,
) {
    // Paced 100 ms connection ramp-up (wakes immediately if tiny updates finish early).
    if worker_id > 0 && !config.connect_spacing.is_zero() {
        let delay = config.connect_spacing.saturating_mul(worker_id as u32);
        if !shared.wait_backoff(delay, cancel) {
            return;
        }
    }

    let mut link: Option<PolpLink> = None;
    let mut budget = PipelineBudget::new(config.max_pipeline_depth);
    let mut in_flight: VecDeque<InFlightChunk> = VecDeque::with_capacity(config.max_pipeline_depth);
    let mut send_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut consec_errs: u32 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            break;
        }

        // 1. Solo depth-1 retries claim priority whenever this worker's pipeline is drained.
        if in_flight.is_empty() {
            let serial = shared
                .scheduler
                .lock()
                .ok()
                .and_then(|mut s| s.serial_files.pop_front());
            if let Some(job) = serial {
                run_serial_file_job(
                    &mut link,
                    job,
                    endpoint,
                    product,
                    shared,
                    &store_tx,
                    cancel,
                    config,
                );
                consec_errs = 0;
                continue;
            }
        }

        // 2. Refill adaptive pipeline up to `budget.desired_depth(global_cap)`.
        let global_cap = shared.global_max_depth.load(Ordering::Acquire);
        let want = budget
            .desired_depth(global_cap)
            .saturating_sub(in_flight.len());
        let batch = if want > 0 {
            shared.scheduler.lock().ok().map(|mut s| {
                let take = want.min(s.pipelined.len());
                let mut v = Vec::with_capacity(take);
                for _ in 0..take {
                    if let Some(t) = s.pipelined.pop_front() {
                        v.push(t);
                    }
                }
                v
            })
        } else {
            None
        };

        if let Some(batch) = batch
            && !batch.is_empty()
        {
            if link.is_none() {
                match PolpLink::connect_addr(endpoint) {
                    Ok(conn) => {
                        link = Some(conn);
                        consec_errs = 0;
                    }
                    Err(err) => {
                        consec_errs = consec_errs.saturating_add(1);
                        let err_s = err.to_string();
                        if !shared.requeue_in_flight(&mut in_flight, batch, None) {
                            break;
                        }
                        let stall_window = config.backoff_base.saturating_mul(6);
                        if consec_errs >= 5 && shared.net_stalled(stall_window) {
                            shared.fail_fatal(format!(
                                "failed to connect to PlayOnline patch server: {err_s}"
                            ));
                            break;
                        }
                        let delay = config
                            .backoff_base
                            .saturating_mul(1u32 << (consec_errs.saturating_sub(1).min(3)))
                            .min(Duration::from_secs(8));
                        if !shared.wait_backoff(delay, cancel) {
                            break;
                        }
                        continue;
                    }
                }
            }

            let conn = link.as_mut().unwrap();
            if in_flight.is_empty()
                && let Err(err) = conn.keepalive_if_idle(product, cancel, Some(&shared.aborted))
            {
                if matches!(err, UpdaterError::Cancelled) {
                    break;
                }
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !shared.requeue_in_flight(&mut in_flight, batch, Some(&err.to_string())) {
                    break;
                }
                let delay = config
                    .backoff_base
                    .saturating_mul(1u32 << (consec_errs.saturating_sub(1).min(3)))
                    .min(Duration::from_secs(8));
                if !shared.wait_backoff(delay, cancel) {
                    break;
                }
                continue;
            }

            // Coalesce all newly popped CMD 3 frames into one TCP write syscall.
            send_buf.clear();
            for t in &batch {
                let frame = polp_range_request(
                    t.offset,
                    t.len,
                    product.tag_wire,
                    product.product_code,
                    &t.wire_path,
                );
                send_buf.extend_from_slice(&frame);
            }

            let sent_at = Instant::now();
            if let Err(err) = conn.send_all(&send_buf) {
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !shared.requeue_in_flight(&mut in_flight, batch, Some(&err.to_string())) {
                    break;
                }
                let delay = config
                    .backoff_base
                    .saturating_mul(1u32 << (consec_errs.saturating_sub(1).min(3)))
                    .min(Duration::from_secs(8));
                if !shared.wait_backoff(delay, cancel) {
                    break;
                }
                continue;
            }

            for ticket in batch {
                in_flight.push_back(InFlightChunk { ticket, sent_at });
            }
        }

        // 3. If nothing is in flight, wait on `sched_cv` until more chunks arrive or done.
        if in_flight.is_empty() {
            if let Some(ref conn) = link
                && conn.last_io.elapsed() >= Duration::from_secs(5)
            {
                link = None;
            }
            let Ok(mut guard) = shared.scheduler.lock() else {
                break;
            };
            if guard.aborted || guard.files_remaining == 0 {
                break;
            }
            if guard.pipelined.is_empty() && guard.serial_files.is_empty() {
                let Ok((next, _)) = shared
                    .sched_cv
                    .wait_timeout(guard, Duration::from_millis(120))
                else {
                    break;
                };
                guard = next;
                if guard.aborted || guard.files_remaining == 0 {
                    break;
                }
            }
            continue;
        }

        // 4. Read the oldest in-flight CMD 4 reply (strict FIFO order).
        let (expected_len, expected_wire_path) = {
            let front = in_flight.front().unwrap();
            (front.ticket.len, Arc::clone(&front.ticket.wire_path))
        };
        let was_pipelined = in_flight.len() > 1;
        let reply = link
            .as_mut()
            .unwrap()
            .read_frame_cancellable(cancel, Some(&shared.aborted));

        match reply {
            Ok(frame) => match parse_polp_range_reply(&frame, expected_len, &expected_wire_path) {
                Ok(payload_slice) => {
                    let completed = in_flight.pop_front().unwrap();
                    consec_errs = 0;
                    let rtt = completed.sent_at.elapsed();
                    budget.on_frame(rtt, shared.global_max_depth.load(Ordering::Acquire));
                    let data = payload_slice.to_vec();
                    shared.record_net_bytes(data.len() as u64, &completed.ticket.display_name);
                    if store_tx
                        .send(StoreMsg {
                            job_id: completed.ticket.job_id,
                            generation: completed.ticket.generation,
                            chunk_idx: completed.ticket.chunk_idx,
                            offset: completed.ticket.offset,
                            data,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Err(proto_err) => {
                    // Protocol mismatch on pipelined stream -> downgrade session safely to depth 1.
                    if was_pipelined || shared.global_max_depth.load(Ordering::Acquire) > 1 {
                        shared.global_max_depth.store(1, Ordering::Release);
                        budget.current_depth = 1;
                    }
                    link = None;
                    consec_errs = consec_errs.saturating_add(1);
                    if !shared.requeue_in_flight(
                        &mut in_flight,
                        Vec::new(),
                        Some(&proto_err.to_string()),
                    ) {
                        break;
                    }
                    let delay = config
                        .backoff_base
                        .saturating_mul(1u32 << (consec_errs.saturating_sub(1).min(3)))
                        .min(Duration::from_secs(8));
                    if !shared.wait_backoff(delay, cancel) {
                        break;
                    }
                }
            },
            Err(UpdaterError::Cancelled) => break,
            Err(io_err) => {
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !shared.requeue_in_flight(
                    &mut in_flight,
                    Vec::new(),
                    Some(&io_err.to_string()),
                ) {
                    break;
                }
                let delay = config
                    .backoff_base
                    .saturating_mul(1u32 << (consec_errs.saturating_sub(1).min(3)))
                    .min(Duration::from_secs(8));
                if !shared.wait_backoff(delay, cancel) {
                    break;
                }
            }
        }
    }
    drop(store_tx);
}

#[allow(clippy::too_many_arguments)]
fn run_polp_download_pool<F>(
    endpoint: SocketAddr,
    product: &PolpProduct,
    manifest: &[PatchFileBlock],
    work: Vec<(usize, FilePlan)>,
    config: PolpDownloadConfig,
    cancel: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<(), UpdaterError>
where
    F: FnMut(usize, usize, u64, u64, u64, &str) + Send,
{
    if work.is_empty() {
        return Ok(());
    }

    let mut jobs: Vec<Mutex<ActiveFileJob>> = Vec::with_capacity(work.len());
    let mut initial_tickets: VecDeque<ChunkTicket> = VecDeque::new();
    let mut initial_resumes: HashMap<usize, PolpChunkResume> = HashMap::new();
    let mut precompleted_decodes: Vec<DecodeTask> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut initial_done_bytes: u64 = 0;

    for (manifest_idx, plan) in work {
        let block = &manifest[manifest_idx];
        let target_path = resolve_safe_path(&product.folder, &block.name)?;
        let tmp_path = sibling_with_suffix(&target_path, ".tmp");
        let state_path = sibling_with_suffix(&tmp_path, ".state");
        let tmp2_path = sibling_with_suffix(&target_path, ".tmp2");
        let tmp3_path = sibling_with_suffix(&target_path, ".tmp3");
        let display_name: Arc<str> = Arc::from(unescape_pol_path(&block.name).as_ref());

        let (direct, step_idx, base_from_tmp2, remote_path, wire_size) = match plan.kind {
            FilePlanKind::Direct => {
                let latest = block.latest();
                (
                    true,
                    block.lines.len().saturating_sub(1),
                    false,
                    latest.slc_path.clone(),
                    latest.slc_len,
                )
            }
            FilePlanKind::Indirect => {
                let step = &block.lines[plan.from_idx];
                let olc = step
                    .olc_path
                    .clone()
                    .ok_or_else(|| UpdaterError::Protocol("missing .olc path".into()))?;
                (false, plan.from_idx, plan.from_tmp2, olc, step.olc_len)
            }
            FilePlanKind::Skip | FilePlanKind::Current => continue,
        };
        let job_id = jobs.len();

        if wire_size == 0 || wire_size > POLP_MAX_FILE_BYTES {
            return Err(UpdaterError::Protocol(format!(
                "invalid or oversized patch payload ({wire_size} B) for '{display_name}'"
            )));
        }

        total_bytes = total_bytes.saturating_add(plan.bytes.max(wire_size));
        let wire_path: Arc<str> = Arc::from(unescape_pol_path(&remote_path).as_ref());
        let total_chunks = wire_size.div_ceil(POLP_MAX_RANGE as u64) as usize;

        // Check for valid mid-file resume state on disk before queuing chunks.
        let existing_resume = if total_chunks >= POLP_MIN_RESUME_CHUNKS {
            PolpChunkResume::load_matching(&tmp_path, &state_path, wire_size, &remote_path)
        } else {
            None
        };

        if let Some(resume) = existing_resume {
            initial_done_bytes = initial_done_bytes.saturating_add(resume.completed_bytes());
            if resume.is_complete() {
                let _ = fs::remove_file(&state_path);
                precompleted_decodes.push(DecodeTask {
                    job_id,
                    generation: 0,
                });
            } else {
                for c in 0..total_chunks {
                    if !resume.is_done(c) {
                        let (offset, len) = resume.chunk_range(c);
                        initial_tickets.push_back(ChunkTicket {
                            job_id,
                            generation: 0,
                            chunk_idx: c,
                            offset,
                            len,
                            wire_path: Arc::clone(&wire_path),
                            display_name: Arc::clone(&display_name),
                            net_retries: 0,
                        });
                    }
                }
                initial_resumes.insert(job_id, resume);
            }
        } else {
            // Remove any stale/partial temp files whose resume metadata doesn't match.
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&state_path);
            for c in 0..total_chunks {
                let offset = (c as u64).saturating_mul(POLP_MAX_RANGE as u64);
                let len = wire_size
                    .saturating_sub(offset)
                    .min(POLP_MAX_RANGE as u64) as usize;
                initial_tickets.push_back(ChunkTicket {
                    job_id,
                    generation: 0,
                    chunk_idx: c,
                    offset,
                    len,
                    wire_path: Arc::clone(&wire_path),
                    display_name: Arc::clone(&display_name),
                    net_retries: 0,
                });
            }
        }

        jobs.push(Mutex::new(ActiveFileJob {
            manifest_idx,
            target_path,
            tmp_path,
            state_path,
            tmp2_path,
            tmp3_path,
            display_name,
            direct,
            step_idx,
            base_from_tmp2,
            remote_path,
            wire_path,
            wire_size,
            total_chunks,
            generation: 0,
            attempt: 0,
        }));
    }

    let files_total = jobs.len();
    if files_total == 0 {
        return Ok(());
    }

    let initial_chunk_count = initial_tickets.len();
    let worker_count = config
        .max_connections
        .clamp(1, POLP_MAX_CONNECTIONS)
        .min(initial_chunk_count.max(1));
    let decode_worker_count = std::thread::available_parallelism()
        .map(|n| (n.get() / 2).clamp(2, 4))
        .unwrap_or(2)
        .min(files_total.max(1));

    let shared = SharedPool {
        scheduler: Mutex::new(ChunkScheduler {
            pipelined: initial_tickets,
            serial_files: VecDeque::new(),
            files_remaining: files_total,
            aborted: false,
        }),
        sched_cv: Condvar::new(),
        aborted: AtomicBool::new(false),
        global_max_depth: AtomicUsize::new(config.max_pipeline_depth.max(1)),
        bytes_done: AtomicU64::new(initial_done_bytes),
        total_bytes: AtomicU64::new(total_bytes),
        net_bytes_received: AtomicU64::new(0),
        files_done: AtomicUsize::new(0),
        files_total,
        last_net_activity: Mutex::new(Instant::now()),
        first_err: Mutex::new(None),
        progress: Mutex::new(SpeedTracker::new(on_progress)),
        jobs,
    };

    let (store_tx, store_rx) = mpsc::sync_channel::<StoreMsg>(POLP_STORE_CHANNEL_CAP);
    let (decode_tx, decode_rx) = mpsc::channel::<DecodeTask>();
    for pre in precompleted_decodes {
        let _ = decode_tx.send(pre);
    }
    let decode_rx = Mutex::new(decode_rx);

    std::thread::scope(|scope| {
        let shared_ref = &shared;
        let decode_rx_ref = &decode_rx;

        for _ in 0..decode_worker_count {
            scope.spawn(move || {
                run_decode_worker(decode_rx_ref, manifest, shared_ref, config, cancel);
            });
        }

        scope.spawn(move || {
            run_store_thread(store_rx, decode_tx, shared_ref, initial_resumes, cancel);
        });

        for worker_id in 0..worker_count {
            let tx_w = store_tx.clone();
            scope.spawn(move || {
                run_net_worker(
                    worker_id, endpoint, product, shared_ref, tx_w, config, cancel,
                );
            });
        }
        // Drop parent sender so `store_rx` disconnects once all net workers exit.
        drop(store_tx);
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(UpdaterError::Cancelled);
    }
    if let Some(err_msg) = shared.first_err.into_inner().ok().flatten() {
        return Err(UpdaterError::Protocol(err_msg));
    }
    let still_left = shared
        .scheduler
        .into_inner()
        .map(|s| s.files_remaining)
        .unwrap_or(0);
    if still_left > 0 {
        return Err(UpdaterError::Protocol(format!(
            "{still_left} {} file(s) could not be downloaded from PlayOnline",
            product.name
        )));
    }
    Ok(())
}

/// Returns `true` if `dir` is an existing, non-symlink directory writable by the current user.
pub fn is_dir_writable(dir: &Path) -> bool {
    if !fs::symlink_metadata(dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        return false;
    }
    let probe = dir.join(format!(".crystal-acl-probe-{:032x}", rand::random::<u128>()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Returns `true` if `path` resides under a Windows `Program Files` or `Program Files (x86)` root.
pub fn is_protected_program_files_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if norm.contains(r"\program files (x86)\")
        || norm.ends_with(r"\program files (x86)")
        || norm.contains(r"\program files\")
        || norm.ends_with(r"\program files")
    {
        return true;
    }
    for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(val) = std::env::var(env_var) {
            let root = val
                .trim()
                .trim_end_matches(['\\', '/'])
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !root.is_empty()
                && (norm == root || norm.starts_with(&format!(r"{root}\")))
            {
                return true;
            }
        }
    }
    false
}

fn format_acl_remediation_message(dir: &Path) -> String {
    if is_protected_program_files_path(dir) {
        format!(
            "Game folder '{}' inside Program Files is write-protected by Windows UAC. Approve the administrator permission prompt (or run `icacls \"{}\" /grant *S-1-5-32-545:(OI)(CI)M` in an Administrator terminal) so Crystal Launcher can patch FINAL FANTASY XI without running as Administrator.",
            dir.display(),
            dir.display()
        )
    } else {
        format!(
            "Game folder '{}' is not writable by the current user. Check folder permissions and try again.",
            dir.display()
        )
    }
}

/// Ensure PlayOnline and FINAL FANTASY XI folders are writable before patching.
/// On Windows, when an installation under `C:\Program Files (x86)\...` is read-only to standard
/// `asInvoker` users, offers a one-time UAC folder-ACL grant (`icacls <dir> /grant *S-1-5-32-545:(OI)(CI)M`).
pub fn ensure_install_dirs_writable(pol_dir: &Path, ffxi_dir: &Path) -> Result<(), UpdaterError> {
    let mut unwritable: Vec<&Path> = Vec::new();
    for dir in [pol_dir, ffxi_dir] {
        reject_symlink(dir)?;
        if !is_dir_writable(dir) && !unwritable.contains(&dir) {
            unwritable.push(dir);
        }
    }
    if unwritable.is_empty() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        if unwritable.iter().all(|d| is_protected_program_files_path(d)) {
            let _ = try_grant_users_modify_acl_windows(&unwritable);
            unwritable.retain(|d| !is_dir_writable(d));
            if unwritable.is_empty() {
                return Ok(());
            }
        }
    }

    Err(UpdaterError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format_acl_remediation_message(unwritable[0]),
    )))
}

#[cfg(windows)]
fn try_grant_users_modify_acl_windows(dirs: &[&Path]) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HWND,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut c_void,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: HANDLE,
        h_process: HANDLE,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let icacls = PathBuf::from(&sys_root).join("System32").join("icacls.exe");
    if !icacls.is_file() {
        return Err("System32\\icacls.exe not found.".into());
    }

    // Prefer granting on the shared `PlayOnline` parent when inside `Program Files (x86)\PlayOnline\...`
    // so a single `icacls` command unlocks both `PlayOnlineViewer` and `FINAL FANTASY XI`.
    let mut targets: Vec<PathBuf> = Vec::new();
    for &d in dirs {
        if fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_symlink() || !m.is_dir()) {
            return Err("Refusing ACL grant on symlink or missing folder.".into());
        }
        let target = d
            .ancestors()
            .find(|anc| {
                anc.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("PlayOnline"))
                    && is_protected_program_files_path(anc)
            })
            .unwrap_or(d)
            .to_path_buf();
        if target.components().count() < 3 {
            return Err("Refusing ACL grant on shallow root directory.".into());
        }
        if !targets.contains(&target) {
            targets.push(target);
        }
    }

    let wide = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    };

    for target in targets {
        let target_str = target
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_string();
        let args = format!("\"{target_str}\" /grant *S-1-5-32-545:(OI)(CI)M /Q");
        let verb = wide("runas");
        let file = wide(&icacls.to_string_lossy());
        let params = wide(&args);
        let mut info = ShellExecuteInfoW {
            cb_size: core::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: core::ptr::null_mut(),
            lp_verb: verb.as_ptr(),
            lp_file: file.as_ptr(),
            lp_parameters: params.as_ptr(),
            lp_directory: core::ptr::null(),
            n_show: SW_HIDE,
            h_inst_app: core::ptr::null_mut(),
            lp_id_list: core::ptr::null_mut(),
            lp_class: core::ptr::null(),
            hkey_class: core::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: core::ptr::null_mut(),
            h_process: core::ptr::null_mut(),
        };
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 || info.h_process.is_null() {
            return Err("UAC permission grant declined.".into());
        }
        let mut code = 1u32;
        unsafe {
            let _ = WaitForSingleObject(info.h_process, INFINITE);
            let _ = GetExitCodeProcess(info.h_process, &mut code);
            CloseHandle(info.h_process);
        }
        if code != 0 {
            return Err(format!("icacls exited with code {code}."));
        }
    }
    Ok(())
}

fn lock_product_roots(install: &Installation) -> Result<Vec<File>, UpdaterError> {
    ensure_install_dirs_writable(Path::new(&install.pol_dir), Path::new(&install.ffxi_dir))?;
    let mut locks = Vec::new();
    for dir in [&install.pol_dir, &install.ffxi_dir] {
        let lock_path = Path::new(dir).join(".crystal-patch.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        file.try_lock().map_err(|_| {
            UpdaterError::Protocol(format!(
                "another Crystal patch process is currently updating {dir}"
            ))
        })?;
        locks.push(file);
    }
    Ok(locks)
}

fn update_one_product(
    install: &Installation,
    product: &PolpProduct,
    force_verify: bool,
    pct_base: u8,
    pct_span: u8,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<UpdateJobProgress>,
) -> Result<(String, usize), UpdaterError> {
    send_update_progress(
        tx,
        install,
        pct_base,
        pct_span,
        format!("Checking {} version…", product.name),
        String::new(),
        0,
        0,
        0,
        0,
        0,
        0.02,
    );
    let check = check_product_version(product)?;
    let has_ver = product.folder.join("patch.ver").is_file();
    if !force_verify && check.up_to_date() && has_ver {
        return Ok((check.server, 0));
    }

    send_update_progress(
        tx,
        install,
        pct_base,
        pct_span,
        format!("Fetching {} manifest…", product.name),
        String::new(),
        0,
        0,
        0,
        0,
        0,
        0.05,
    );
    let mut link = PolpLink::connect_addr(check.endpoint)?;
    let m_req = polp_manifest_request(product.tag_wire, product.product_code);
    let m_rep = link.exchange(&m_req)?;
    polp_verify_frame(&m_rep, POLP_CMD_MANIFEST_DATA)?;
    if m_rep.len() < 21 || m_rep[16] != 0x02 {
        return Err(UpdaterError::Protocol("unknown PlayOnline manifest format".into()));
    }
    drop(link);

    let mut cfg_bytes = Vec::with_capacity(256 * 1024);
    decode_lzss(
        Cursor::new(&m_rep[17..]),
        &mut cfg_bytes,
        POLP_MAX_MANIFEST_LEN,
        cancel,
    )?;
    stage_and_commit_atomic(&product.folder.join("patch.cfg"), &cfg_bytes)?;
    let _ = fs::remove_file(product.folder.join("patch2.cfg"));

    let cfg_text: String = cfg_bytes.iter().map(|&b| b as char).collect();
    let manifest = parse_full_patch_cfg(&cfg_text, product.tag_filter)?;
    let total_files = manifest.len();

    // Parallel local signature scan
    let scan_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let scan_cursor = AtomicUsize::new(0);
    let scan_done = AtomicUsize::new(0);
    let plans: Vec<Mutex<Option<Result<FilePlan, UpdaterError>>>> =
        (0..total_files).map(|_| Mutex::new(None)).collect();
    let stride = (total_files / 60).max(32);

    std::thread::scope(|scope| {
        for _ in 0..scan_workers {
            let m_ref = &manifest;
            let p_ref = &plans;
            let cur_ref = &scan_cursor;
            let done_ref = &scan_done;
            let local_ref = check.local.as_str();
            let root = product.folder.as_path();
            let tx_w = tx.clone();
            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = cur_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(block) = m_ref.get(i) else {
                        break;
                    };
                    let res = decide_file_plan(root, block, true, local_ref);
                    if let Ok(mut slot) = p_ref[i].lock() {
                        *slot = Some(res);
                    }
                    let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                    if d.is_multiple_of(stride) || d == total_files {
                        let frac = 0.05 + 0.15 * (d as f64 / total_files.max(1) as f64);
                        send_update_progress(
                            &tx_w,
                            install,
                            pct_base,
                            pct_span,
                            format!("Scanning {} files ({d} / {total_files})", product.name),
                            unescape_pol_path(&block.name).into_owned(),
                            d,
                            total_files,
                            0,
                            0,
                            0,
                            frac,
                        );
                    }
                }
            });
        }
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(UpdaterError::Cancelled);
    }

    let mut work: Vec<(usize, FilePlan)> = Vec::new();
    let mut any_staged = false;
    let mut seen_targets = HashSet::new();

    for (i, slot) in plans.into_iter().enumerate() {
        let plan = slot
            .into_inner()
            .unwrap_or(None)
            .ok_or(UpdaterError::Cancelled)??;
        match plan.kind {
            FilePlanKind::Direct | FilePlanKind::Indirect => {
                let target = resolve_safe_path(&product.folder, &manifest[i].name)?;
                let target_key = target.to_string_lossy().to_ascii_lowercase();
                if !seen_targets.insert(target_key) {
                    return Err(UpdaterError::Protocol(format!(
                        "duplicate target '{}' in manifest",
                        manifest[i].name
                    )));
                }
                work.push((i, plan));
            }
            FilePlanKind::Current if plan.from_tmp2 => {
                any_staged = true;
            }
            _ => {}
        }
    }

    let work_refs: Vec<&PatchFileBlock> = work.iter().map(|&(i, _)| &manifest[i]).collect();
    let _ = stage_and_commit_atomic(
        &product.folder.join("patch2.cfg"),
        serialize_patch_cfg(&work_refs).as_bytes(),
    );

    if work.is_empty() && !any_staged {
        product.write_patch_ver(&check.server)?;
        return Ok((check.server, 0));
    }

    // Largest-first parallel chunk-striped download across up to 16 adaptive-pipelined POLP streams
    work.sort_by_key(|a| std::cmp::Reverse(a.1.bytes));
    let total_bytes: u64 = work.iter().map(|&(_, p)| p.bytes).sum();
    let work_count = work.len();

    if !work.is_empty() {
        let tx_prog = tx.clone();
        let inst_prog = install.clone();
        let prod_name = product.name;
        run_polp_download_pool(
            check.endpoint,
            product,
            &manifest,
            work,
            PolpDownloadConfig::default(),
            cancel,
            move |fdone, ftotal, done_now, total_now, bps, cur_name| {
                let frac =
                    0.20 + 0.72 * (done_now as f64 / total_now.max(1) as f64).clamp(0.0, 1.0);
                send_update_progress(
                    &tx_prog,
                    &inst_prog,
                    pct_base,
                    pct_span,
                    format!("Updating {prod_name} ({fdone} / {ftotal} files)"),
                    cur_name.to_string(),
                    fdone,
                    ftotal,
                    done_now,
                    total_now,
                    bps,
                    frac,
                );
            },
        )?;
    }

    // Commit staged files atomically after checking cross-region env.dat safety
    send_update_progress(
        tx,
        install,
        pct_base,
        pct_span,
        format!("Applying {} updates…", product.name),
        String::new(),
        work_count,
        work_count,
        total_bytes,
        total_bytes,
        0,
        0.94,
    );
    check_staged_viewer_env(product, &manifest)?;

    let mut applied = 0usize;
    for block in &manifest {
        let target = resolve_safe_path(&product.folder, &block.name)?;
        let tmp2 = sibling_with_suffix(&target, ".tmp2");
        if tmp2.is_file() {
            clear_readonly_and_replace_under(&product.folder, &tmp2, &target)?;
            applied += 1;
        }
    }

    product.write_patch_ver(&check.server)?;
    let _ = fs::remove_file(product.folder.join("patch2.cfg"));
    if product.id == 1000 {
        let _ = sync_viewer_boot_copies(&product.pol_dir);
    }

    Ok((check.server, applied))
}

/// Update BOTH PlayOnline Viewer (`1000`) and FINAL FANTASY XI (`0001`) directly against
/// Square Enix's official `POLP` servers, streaming live progress to `progress_tx`.
pub fn run_retail_polp_update(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    run_retail_polp_job(install, false, cancel, progress_tx)
}

/// Force-verify and repair every mismatched or missing PlayOnline + FFXI file directly against
/// Square Enix's official `POLP` manifest even when `patch.ver` already matches.
pub fn run_retail_polp_repair(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    run_retail_polp_job(install, true, cancel, progress_tx)
}

fn run_retail_polp_job(
    install: &Installation,
    force_verify: bool,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    if !Path::new(&install.ffxi_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }
    if !Path::new(&install.pol_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.pol_dir.clone()));
    }

    let _locks = lock_product_roots(install)?;
    let _ = sync_viewer_boot_copies(Path::new(&install.pol_dir));
    let pol_prod = PolpProduct::viewer(install);
    let ffxi_prod = PolpProduct::ffxi(install);

    let result = (|| -> Result<(String, usize, String, usize), UpdaterError> {
        let (pol_ver, pol_files) = update_one_product(
            install,
            &pol_prod,
            force_verify,
            0,
            20,
            &cancel,
            &progress_tx,
        )?;
        let (ffxi_ver, ffxi_files) = update_one_product(
            install,
            &ffxi_prod,
            force_verify,
            20,
            80,
            &cancel,
            &progress_tx,
        )?;
        Ok((pol_ver, pol_files, ffxi_ver, ffxi_files))
    })();

    match result {
        Ok((pol_ver, pol_files, ffxi_ver, ffxi_files)) => {
            let total_patched = pol_files + ffxi_files;
            let summary = if total_patched == 0 {
                format!("Up to date (POL {pol_ver} · FFXI {ffxi_ver})")
            } else {
                format!(
                    "Updated {total_patched} file(s) · POL {pol_ver} · FFXI {ffxi_ver}"
                )
            };
            let _ = progress_tx.send(UpdateJobProgress {
                install_id: install.id.clone(),
                install_name: install.name.clone(),
                active: false,
                step: "Update complete".into(),
                current_file: String::new(),
                checked: total_patched,
                total: total_patched,
                ok_count: total_patched,
                missing_count: 0,
                mismatch_count: 0,
                bytes_done: 0,
                bytes_total: 0,
                speed_bps: 0,
                percent: 100,
                succeeded: true,
                summary: Some(summary),
            });
            Ok(InstallUpdateStatus::UpToDate { pol_ver, ffxi_ver })
        }
        Err(err) => {
            let cancelled = matches!(err, UpdaterError::Cancelled);
            let _ = progress_tx.send(UpdateJobProgress {
                install_id: install.id.clone(),
                install_name: install.name.clone(),
                active: false,
                step: if cancelled {
                    "Update cancelled".into()
                } else {
                    "Update failed".into()
                },
                current_file: String::new(),
                checked: 0,
                total: 0,
                ok_count: 0,
                missing_count: 0,
                mismatch_count: 0,
                bytes_done: 0,
                bytes_total: 0,
                speed_bps: 0,
                percent: 0,
                succeeded: false,
                summary: Some(err.to_string()),
            });
            Err(err)
        }
    }
}

// Local parallel manifest verification & atomic staging

/// Parallel file verifier over an `Installation` with mandatory `patch_locked` guard.
pub fn verify_installation(
    install: &Installation,
    entries: &[PatchCfgEntry],
    threads: usize,
) -> Result<VerifyReport, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    let root = Path::new(&install.ffxi_dir);
    if !root.exists() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }

    let workers = threads.clamp(1, 16).min(entries.len().max(1));
    let cursor = AtomicUsize::new(0);

    let results: Vec<(usize, Vec<String>, Vec<String>)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let cursor_ref = &cursor;
            handles.push(scope.spawn(move || {
                let mut ok = 0usize;
                let mut missing = Vec::new();
                let mut mismatch = Vec::new();
                loop {
                    let i = cursor_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(entry) = entries.get(i) else {
                        break;
                    };
                    let full = root.join(&entry.rel_path);
                    match compute_file_metrics(&full) {
                        Ok(m) => {
                            if m.len == entry.size
                                && m.signed_sum == entry.signed_sum
                                && m.md5_word == entry.md5_word
                            {
                                ok += 1;
                            } else {
                                mismatch.push(entry.rel_path.clone());
                            }
                        }
                        Err(_) => missing.push(entry.rel_path.clone()),
                    }
                }
                (ok, missing, mismatch)
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut ok_count = 0usize;
    let mut missing_paths = Vec::new();
    let mut mismatch_paths = Vec::new();
    for (ok, mut miss, mut bad) in results {
        ok_count += ok;
        missing_paths.append(&mut miss);
        mismatch_paths.append(&mut bad);
    }

    Ok(VerifyReport {
        total_checked: entries.len(),
        ok_count,
        missing_paths,
        mismatch_paths,
    })
}

/// Stream a parallel, cancellable Retail manifest verification over `patch.cfg` or `patch.txt`.
pub fn run_parallel_retail_verify(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<VerifyReport, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    let ffxi_root = PathBuf::from(&install.ffxi_dir);
    if !ffxi_root.exists() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }

    let mut work: Vec<(PathBuf, PatchManifestEntry)> = Vec::new();
    for manifest_name in ["patch.txt", "file.txt"] {
        let p = ffxi_root.join(manifest_name);
        if let Ok(txt) = fs::read_to_string(&p) {
            for entry in parse_patch_list(&txt) {
                work.push((ffxi_root.clone(), entry));
            }
            if !work.is_empty() {
                break;
            }
        }
    }

    let pol_root = PathBuf::from(&install.pol_dir);
    if pol_root.exists() && pol_root != ffxi_root {
        for manifest_name in ["patch.txt", "file.txt"] {
            let p = pol_root.join(manifest_name);
            if let Ok(txt) = fs::read_to_string(&p) {
                let before = work.len();
                for entry in parse_patch_list(&txt) {
                    if !entry.rel_path.starts_with("patchfiles/") {
                        work.push((pol_root.clone(), entry));
                    }
                }
                if work.len() > before {
                    break;
                }
            }
        }
    }

    let total = work.len();
    let _ = progress_tx.send(UpdateJobProgress {
        install_id: install.id.clone(),
        install_name: install.name.clone(),
        active: true,
        step: if total == 0 {
            "No patch.txt manifest found — run Update to sync from PlayOnline".into()
        } else {
            format!("Verifying {total} Retail FFXI & PlayOnline files in parallel")
        },
        current_file: String::new(),
        checked: 0,
        total,
        ok_count: 0,
        missing_count: 0,
        mismatch_count: 0,
        bytes_done: 0,
        bytes_total: 0,
        speed_bps: 0,
        percent: 0,
        succeeded: false,
        summary: None,
    });

    if total == 0 {
        let _ = progress_tx.send(UpdateJobProgress {
            install_id: install.id.clone(),
            install_name: install.name.clone(),
            active: false,
            step: "Verification finished".into(),
            current_file: String::new(),
            checked: 0,
            total: 0,
            ok_count: 0,
            missing_count: 0,
            mismatch_count: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0,
            percent: 100,
            succeeded: true,
            summary: Some("No local patch.txt found yet — use Update now to fetch official files.".into()),
        });
        return Ok(VerifyReport {
            total_checked: 0,
            ok_count: 0,
            missing_paths: Vec::new(),
            mismatch_paths: Vec::new(),
        });
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 12))
        .unwrap_or(8);
    let cursor = AtomicUsize::new(0);
    let checked_ctr = AtomicUsize::new(0);
    let ok_ctr = AtomicUsize::new(0);
    let miss_ctr = AtomicUsize::new(0);
    let bad_ctr = AtomicUsize::new(0);
    let stride = (total / 120).max(25);

    let results: Vec<(Vec<String>, Vec<String>)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let work_ref = &work;
            let cursor_ref = &cursor;
            let checked_ref = &checked_ctr;
            let ok_ref = &ok_ctr;
            let miss_ref = &miss_ctr;
            let bad_ref = &bad_ctr;
            let cancel_ref = &cancel;
            let tx = progress_tx.clone();
            let inst_id = install.id.clone();
            let inst_name = install.name.clone();
            handles.push(scope.spawn(move || {
                let mut missing = Vec::new();
                let mut mismatch = Vec::new();
                loop {
                    if cancel_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = cursor_ref.fetch_add(1, Ordering::Relaxed);
                    let Some((root, entry)) = work_ref.get(i) else {
                        break;
                    };
                    let full = root.join(&entry.rel_path);
                    match fs::metadata(&full) {
                        Ok(meta) if meta.is_file() => {
                            if meta.len() == entry.size {
                                ok_ref.fetch_add(1, Ordering::Relaxed);
                            } else {
                                bad_ref.fetch_add(1, Ordering::Relaxed);
                                mismatch.push(entry.rel_path.clone());
                            }
                        }
                        _ => {
                            miss_ref.fetch_add(1, Ordering::Relaxed);
                            missing.push(entry.rel_path.clone());
                        }
                    }
                    let done = checked_ref.fetch_add(1, Ordering::Relaxed) + 1;
                    if done.is_multiple_of(stride) || done == total {
                        let pct = ((done * 100) / total).min(100) as u8;
                        let _ = tx.send(UpdateJobProgress {
                            install_id: inst_id.clone(),
                            install_name: inst_name.clone(),
                            active: true,
                            step: format!("Verifying Retail files ({done} / {total})"),
                            current_file: entry.rel_path.clone(),
                            checked: done,
                            total,
                            ok_count: ok_ref.load(Ordering::Relaxed),
                            missing_count: miss_ref.load(Ordering::Relaxed),
                            mismatch_count: bad_ref.load(Ordering::Relaxed),
                            bytes_done: 0,
                            bytes_total: 0,
                            speed_bps: 0,
                            percent: pct,
                            succeeded: false,
                            summary: None,
                        });
                    }
                }
                (missing, mismatch)
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut missing_paths = Vec::new();
    let mut mismatch_paths = Vec::new();
    for (mut miss, mut bad) in results {
        missing_paths.append(&mut miss);
        mismatch_paths.append(&mut bad);
    }
    let cancelled = cancel.load(Ordering::Relaxed);
    let ok_count = ok_ctr.load(Ordering::Relaxed);
    let checked = checked_ctr.load(Ordering::Relaxed);
    let summary = if cancelled {
        format!("Cancelled after checking {checked} / {total} files")
    } else if missing_paths.is_empty() && mismatch_paths.is_empty() {
        format!("All {ok_count} files verified clean — 0 missing, 0 mismatched")
    } else {
        format!(
            "{ok_count} ok · {} missing · {} size mismatched",
            missing_paths.len(),
            mismatch_paths.len()
        )
    };

    let _ = progress_tx.send(UpdateJobProgress {
        install_id: install.id.clone(),
        install_name: install.name.clone(),
        active: false,
        step: if cancelled {
            "Verification cancelled".into()
        } else {
            "Verification complete".into()
        },
        current_file: String::new(),
        checked,
        total,
        ok_count,
        missing_count: missing_paths.len(),
        mismatch_count: mismatch_paths.len(),
        bytes_done: 0,
        bytes_total: 0,
        speed_bps: 0,
        percent: if cancelled {
            ((checked * 100) / total).min(99) as u8
        } else {
            100
        },
        succeeded: !cancelled,
        summary: Some(summary),
    });

    Ok(VerifyReport {
        total_checked: checked,
        ok_count,
        missing_paths,
        mismatch_paths,
    })
}

/// Write a patched file atomically via a sibling `.crystal-stage.tmp` file + rename.
pub fn stage_and_commit_atomic(target: &Path, payload: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = sibling_with_suffix(target, ".crystal-stage.tmp");
    fs::write(&tmp, payload)?;
    clear_readonly_and_replace(&tmp, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::GraphicsWrapper;

    #[test]
    fn refuses_to_verify_or_patch_locked_private_install() {
        let inst = Installation {
            id: "lsb".into(),
            name: "Private LSB".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Games\LSB".into(),
            pol_dir: r"C:\Games\LSB\POL".into(),
            patch_locked: true,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        assert!(matches!(
            verify_installation(&inst, &[], 4).unwrap_err(),
            UpdaterError::PatchLocked(_)
        ));
        assert!(matches!(
            check_retail_updates(&inst).unwrap_err(),
            UpdaterError::PatchLocked(_)
        ));
    }

    #[test]
    fn pol_version_ordering_and_pol_host_validation_match_spec() {
        assert!(is_version_up_to_date("30261102_0", "30261102_0"));
        assert!(is_version_up_to_date("30261102_1", "30261102_0"));
        assert!(!is_version_up_to_date("30261006_0", "30261102_0"));
        assert!(!is_version_up_to_date("", "30261102_0"));

        assert!(is_pol_host("pt008.pol.com"));
        assert!(is_pol_host("pc001W2U.pol.com"));
        assert!(!is_pol_host("evilpol.com"));
        assert!(!is_pol_host("127.0.0.1"));
        assert!(!is_pol_host(""));
    }

    #[test]
    fn polp_frames_seal_and_verify_md5_header() {
        let ver = polp_version_request("W2U", "1000", "30261102_0");
        assert_eq!(ver.len(), 0x58);
        polp_verify_frame(&ver, POLP_CMD_VERSION).unwrap();

        let man = polp_manifest_request("W20", "0001");
        assert_eq!(man.len(), 0x18);
        polp_verify_frame(&man, POLP_CMD_MANIFEST).unwrap();

        let rng = polp_range_request(65536, 4096, "W20", "0001", "a/b.slc");
        polp_verify_frame(&rng, POLP_CMD_RANGE).unwrap();

        let mut tampered = man;
        tampered[20] ^= 1;
        assert!(polp_verify_frame(&tampered, POLP_CMD_MANIFEST).is_err());
    }

    #[test]
    fn parses_full_patch_cfg_with_region_markers_and_verifies_exact_se_signature() {
        let dir = std::env::temp_dir().join(format!("crystal-updater-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let dat = dir.join("ROM/0/1.DAT");
        // Include high bytes (>= 0x80) to verify signed i8 byte-sum matches SE.
        let payload: &[u8] = &[0x01, 0xFF, 0x80, 0x7F, b'X'];
        stage_and_commit_atomic(&dat, payload).unwrap();

        let m = compute_file_metrics(&dat).unwrap();
        assert_eq!(m.len, 5);
        // 1 + (-1) + (-128) + 127 + 88 = 87
        assert_eq!(m.signed_sum, 87);
        let digest = md5_digest(payload);
        assert_eq!(
            m.md5_word,
            i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
        );

        let full_cfg = format!(
            "reset2 {{\n\
             file viewer\\com\\polcore__W2U__.dll {{\n\
             30261102_0 {} {} {} 30261102_0/Direct/a.slc 10 30261102_0/Indirect/a.olc 4\n\
             }}\n\
             }}\n\
             file skip__W20__.dat {{\n\
             30261102_0 1 1 1 30261102_0/Direct/b.slc 2\n\
             }}\n\
             end\n",
            m.len, m.signed_sum, m.md5_word
        );
        let parsed = parse_full_patch_cfg(&full_cfg, "W2U").unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, r"viewer\com\polcore.dll");
        assert_eq!(parsed[0].attr, PatchBlockAttr::Reset2);
        assert_eq!(parsed[0].latest().olc_len, 4);

        let cfg_flat = format!(
            "file 0001 {{\n  \"30261102_0 {} {} {} ROM/0/1.DAT {}\"\n}}\n",
            m.len, m.signed_sum, m.md5_word, m.len
        );
        let entries = parse_patch_cfg(&cfg_flat);
        let inst = Installation {
            id: "retail".into(),
            name: "Retail".into(),
            region: Region::Us,
            ffxi_dir: dir.to_string_lossy().into_owned(),
            pol_dir: dir.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let report = verify_installation(&inst, &entries, 2).unwrap();
        assert_eq!(report.ok_count, 1);
        assert!(report.missing_paths.is_empty());
        assert!(report.mismatch_paths.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_patch_ver_only_ignores_patch_cfg_for_interrupted_first_update_safety() {
        let dir = std::env::temp_dir().join(format!(
            "crystal-updater-patchver-only-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Simulate an interrupted first-time update: server's new `patch.cfg` was already written,
        // while `patch.ver` has NOT been written yet.
        let cfg = "file ROM/0/1.DAT {\n  \"30261102_0 1 1 1 30261102_0/Direct/a.slc 2\"\n}\nend\n";
        fs::write(dir.join("patch.cfg"), cfg).unwrap();

        // UI helper falls back to patch.cfg...
        assert_eq!(
            read_product_version(&dir, Region::Us, 1, None).as_deref(),
            Some("30261102_0")
        );
        // Updater version check must return None so files are not skipped on retry.
        assert_eq!(read_patch_ver_only(&dir, Region::Us, 1, None), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unescapes_bel_spaces_in_local_paths_and_polp_range_requests() {
        let root = Path::new("/tmp/ffxi-bel-test");
        let resolved =
            resolve_safe_path(root, "ToolsUS\\FINAL\x07FANTASY\x07XI\x07Config.exe").unwrap();
        assert_eq!(
            resolved,
            root.join("ToolsUS").join("FINAL FANTASY XI Config.exe")
        );

        let req = polp_range_request(
            0,
            4096,
            "W2U",
            "0001",
            "30261102_0/Direct/FINAL\x07FANTASY\x07XI\x07Config.slc",
        );
        polp_verify_frame(&req, POLP_CMD_RANGE).unwrap();
        let wire_path = &req[36..req.len() - 1];
        assert_eq!(
            wire_path,
            b"30261102_0/Direct/FINAL FANTASY XI Config.slc"
        );
    }

    #[test]
    fn sec_c2_h9_lp1_8_p1_3_rename_confinement_size_caps_case_insensitivity_and_acl_helper() {
        let root = std::env::temp_dir().join(format!(
            "crystal-updater-sec-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&root);
        let pol_dir = root.join("PlayOnlineViewer");
        let outside = root.join("outside-evil.exe");
        fs::create_dir_all(pol_dir.join("viewer/com")).unwrap();

        // 1. `patch.ini` `[Rename]` must allow Viewer `.dll`/`.exe` inside `pol_dir`,
        //    and strictly block `..` lexical prefix-escape, non-executable extensions, and symlinks!
        let staged_src = pol_dir.join("viewer/com/new_polcore.dll");
        let evil_src = pol_dir.join("viewer/com/payload.exe");
        fs::write(&staged_src, b"legit-polcore").unwrap();
        fs::write(&evil_src, b"evil-payload").unwrap();

        let escape_dst = format!("{}/../outside-evil.exe", pol_dir.display());
        let txt_dst = format!("{}/viewer/com/notes.txt", pol_dir.display());
        let legit_dst = format!("{}/viewer/com/polcore.dll", pol_dir.display());
        let ini = format!(
            "[Rename]\n\
             {escape_dst}={}\n\
             {txt_dst}={}\n\
             {legit_dst}={}\n",
            evil_src.display(),
            evil_src.display(),
            staged_src.display()
        );
        fs::write(pol_dir.join("patch.ini"), ini).unwrap();
        let synced = sync_viewer_boot_copies(&pol_dir).unwrap();
        assert_eq!(synced, 1);
        assert!(!outside.exists(), "lexical starts_with .. escape must be blocked!");
        assert!(!pol_dir.join("viewer/com/notes.txt").exists());
        assert_eq!(
            fs::read(pol_dir.join("viewer/com/polcore.dll")).unwrap(),
            b"legit-polcore"
        );

        #[cfg(unix)]
        {
            // Symlink at `viewer/com/app.dll` must be rejected by `sync_viewer_boot_copies`.
            let victim = root.join("victim.dll");
            fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, pol_dir.join("viewer/com/app.dll")).unwrap();
            fs::create_dir_all(pol_dir.join("patchfiles/PlayOnlineViewer/viewer/com")).unwrap();
            fs::write(
                pol_dir.join("patchfiles/PlayOnlineViewer/viewer/com/app.dll"),
                b"overwrite-attempt",
            )
            .unwrap();
            assert!(sync_viewer_boot_copies(&pol_dir).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            let _ = fs::remove_file(pol_dir.join("viewer/com/app.dll"));

            // 2. `resolve_safe_path` resolves existing Unix components case-insensitively!
            let ffxi_dir = root.join("FFXI");
            fs::create_dir_all(ffxi_dir.join("rom/0")).unwrap();
            let existing_dll = ffxi_dir.join("imeuidll.dll");
            fs::write(&existing_dll, b"old-dll").unwrap();
            assert_eq!(
                resolve_safe_path(&ffxi_dir, "ImeUiDll.dll").unwrap(),
                existing_dll
            );
            assert_eq!(
                resolve_safe_path(&ffxi_dir, r"ROM\0\1.DAT").unwrap(),
                ffxi_dir.join("rom/0/1.DAT")
            );
        }

        // 3. `parse_full_patch_cfg` & `PolpChunkResume` cap per-file sizes at 1 GiB.
        let oversized = POLP_MAX_FILE_BYTES + 1;
        let bomb_slc = format!(
            "file ROM/0/1.DAT {{\n30261102_0 100 0 0 30261102_0/Direct/a.slc {oversized}\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_slc, "W2U").is_err());
        let bomb_uncomp = format!(
            "file ROM/0/1.DAT {{\n30261102_0 {oversized} 0 0 30261102_0/Direct/a.slc 10\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_uncomp, "W2U").is_err());
        let bomb_olc = format!(
            "file ROM/0/1.DAT {{\n30261102_0 100 0 0 30261102_0/Direct/a.slc 10 30261102_0/Indirect/a.olc {oversized}\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_olc, "W2U").is_err());
        assert!(PolpChunkResume::load_matching(
            &pol_dir.join("x.tmp"),
            &pol_dir.join("x.tmp.state"),
            oversized,
            "a.slc"
        )
        .is_none());

        // 4. Program Files path detection & actionable UAC icacls diagnostic.
        assert!(is_protected_program_files_path(Path::new(
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
        )));
        assert!(is_protected_program_files_path(Path::new(
            r"C:\Program Files\PlayOnline\SquareEnix\PlayOnlineViewer"
        )));
        assert!(!is_protected_program_files_path(Path::new(
            r"D:\Games\PlayOnline\SquareEnix\FINAL FANTASY XI"
        )));
        let msg = format_acl_remediation_message(Path::new(
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI",
        ));
        assert!(msg.contains("icacls") && msg.contains("*S-1-5-32-545:(OI)(CI)M"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn filter_region_marker_scans_all_markers() {
        assert_eq!(
            filter_region_marker("a__W2U__b__W2U__.dat", "W2U").as_deref(),
            Some("ab.dat")
        );
        assert_eq!(filter_region_marker("a__W2U__b__W20__.dat", "W2U"), None);
        assert_eq!(
            filter_region_marker("ROM/0/1.DAT", "W2U").as_deref(),
            Some("ROM/0/1.DAT")
        );
    }

    #[test]
    fn polp_chunk_resume_roundtrips_and_pipeline_budget_adapts_to_latency() {
        let dir = std::env::temp_dir().join(format!("crystal-polp-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("big.dat.tmp");
        let state = sibling_with_suffix(&tmp, ".state");
        let total_size = 512 * 1024 + 123;
        File::create(&tmp).unwrap().set_len(total_size).unwrap();

        let mut res = PolpChunkResume::new(total_size, "30261102_0/Direct/big.slc".into());
        assert_eq!(res.total_chunks, 9);
        assert!(res.mark_done(0));
        assert!(res.mark_done(3));
        assert!(res.mark_done(8));
        assert!(!res.mark_done(3));
        assert_eq!(res.completed_bytes(), 65536 * 2 + 123);
        res.save(&state).unwrap();

        let loaded = PolpChunkResume::load_matching(
            &tmp,
            &state,
            total_size,
            "30261102_0/Direct/big.slc",
        )
        .unwrap();
        assert_eq!(loaded, res);
        // Mismatched remote path must never reuse old chunks
        assert!(PolpChunkResume::load_matching(
            &tmp,
            &state,
            total_size,
            "30261102_0/Direct/other.slc",
        )
        .is_none());

        // Adaptive pipeline grows on fast replies and immediately backs off to 1 when throttled
        let mut budget = PipelineBudget::new(16);
        assert_eq!(budget.desired_depth(16), 2);
        for _ in 0..24 {
            budget.on_frame(Duration::from_millis(20), 16);
        }
        assert!(budget.desired_depth(16) >= 8);
        budget.on_frame(Duration::from_millis(2000), 16);
        assert_eq!(budget.desired_depth(16), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    fn build_mock_range_reply(offset: u32, path: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut wire_path = path.to_vec();
        if wire_path.last() != Some(&0) {
            wire_path.push(0);
        }
        let total = 28 + wire_path.len() + payload.len();
        let mut f = polp_build_frame(POLP_CMD_RANGE_DATA, total);
        f[16..20].copy_from_slice(&offset.to_le_bytes());
        f[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        f[24..28].copy_from_slice(&(wire_path.len() as u32).to_le_bytes());
        f[28..28 + wire_path.len()].copy_from_slice(&wire_path);
        f[28 + wire_path.len()..].copy_from_slice(payload);
        polp_seal(f)
    }

    fn make_stored_slc_wire(plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len() + 1);
        out.push(1u8); // stored `.slc` codec tag
        out.extend_from_slice(plain);
        out
    }

    fn sig_for_bytes(plain: &[u8]) -> FileMetrics {
        let mut signed_sum = 0i32;
        for &b in plain {
            signed_sum = signed_sum.wrapping_add(b as i8 as i32);
        }
        let d = md5_digest(plain);
        FileMetrics {
            len: plain.len() as u64,
            signed_sum,
            md5_word: i32::from_le_bytes([d[0], d[1], d[2], d[3]]),
        }
    }

    #[test]
    fn pipelined_polp_pool_stripes_resumes_midfile_and_isolates_solo_depth1_retry() {
        use std::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "crystal-polp-pipelined-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Large 512 KiB file (8 chunks) — pre-populate chunks 0..4 to verify mid-file resume
        let big_plain: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let big_wire = make_stored_slc_wire(&big_plain);
        let big_remote = "30261102_0/Direct/big.slc";
        let big_target = dir.join("ROM/0/big.dat");
        let big_tmp = sibling_with_suffix(&big_target, ".tmp");
        let big_state = sibling_with_suffix(&big_tmp, ".state");
        fs::create_dir_all(big_target.parent().unwrap()).unwrap();
        {
            let f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&big_tmp)
                .unwrap();
            f.set_len(big_wire.len() as u64).unwrap();
            let mut resume = PolpChunkResume::new(big_wire.len() as u64, big_remote.into());
            for c in 0..4 {
                let (off, len) = resume.chunk_range(c);
                write_all_at(&f, &big_wire[off as usize..off as usize + len], off).unwrap();
                resume.mark_done(c);
            }
            resume.save(&big_state).unwrap();
        }

        // 2. Corrupt-once file (first chunk-0 request returns corrupt byte -> solo depth-1 retry)
        let flakey_plain = b"CrystalLauncherSoloDepth1RetryPayload!".repeat(40);
        let flakey_wire = make_stored_slc_wire(&flakey_plain);
        let flakey_remote = "30261102_0/Direct/flakey.slc";

        // 3. Batch of 24 small files to exercise pipelining & multi-connection parallelism
        let mut files_map: HashMap<String, Vec<u8>> = HashMap::new();
        files_map.insert(big_remote.into(), big_wire.clone());
        files_map.insert(flakey_remote.into(), flakey_wire.clone());

        let mut manifest = vec![
            PatchFileBlock {
                name: "ROM/0/big.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&big_plain),
                    slc_path: big_remote.into(),
                    slc_len: big_wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
            PatchFileBlock {
                name: "ROM/0/flakey.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&flakey_plain),
                    slc_path: flakey_remote.into(),
                    slc_len: flakey_wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
        ];

        for idx in 0..24usize {
            let plain: Vec<u8> = (0usize..4096)
                .map(|j| ((idx * 17 + j * 13) & 0xFF) as u8)
                .collect();
            let wire = make_stored_slc_wire(&plain);
            let remote = format!("30261102_0/Direct/small_{idx}.slc");
            files_map.insert(remote.clone(), wire.clone());
            manifest.push(PatchFileBlock {
                name: format!("ROM/1/small_{idx}.dat"),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&plain),
                    slc_path: remote,
                    slc_len: wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            });
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let files_arc = Arc::new(files_map);
        let server_done = Arc::new(AtomicBool::new(false));
        let connections_seen = Arc::new(AtomicUsize::new(0));
        let big_offsets_requested = Arc::new(Mutex::new(Vec::<u32>::new()));
        let flakey_hits = Arc::new(AtomicUsize::new(0));
        let max_pipeline_batch = Arc::new(AtomicUsize::new(0));

        let srv_files = Arc::clone(&files_arc);
        let srv_done = Arc::clone(&server_done);
        let srv_conns = Arc::clone(&connections_seen);
        let srv_big_offs = Arc::clone(&big_offsets_requested);
        let srv_flakey = Arc::clone(&flakey_hits);
        let srv_batch = Arc::clone(&max_pipeline_batch);

        listener.set_nonblocking(true).unwrap();
        let server_handle = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            while !srv_done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        srv_conns.fetch_add(1, Ordering::Relaxed);
                        let files = Arc::clone(&srv_files);
                        let done_flag = Arc::clone(&srv_done);
                        let big_offs = Arc::clone(&srv_big_offs);
                        let flakey = Arc::clone(&srv_flakey);
                        let batch_max = Arc::clone(&srv_batch);
                        handlers.push(std::thread::spawn(move || {
                            let mut pending_buf = Vec::<u8>::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match sock.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        pending_buf.extend_from_slice(&tmp[..n]);
                                        let mut frames_in_read = 0usize;
                                        while pending_buf.len() >= 4 {
                                            let flen = u32::from_le_bytes([
                                                pending_buf[0],
                                                pending_buf[1],
                                                pending_buf[2],
                                                pending_buf[3],
                                            ]) as usize;
                                            if pending_buf.len() < flen {
                                                break;
                                            }
                                            let frame: Vec<u8> =
                                                pending_buf.drain(..flen).collect();
                                            frames_in_read += 1;
                                            polp_verify_frame(&frame, POLP_CMD_RANGE).unwrap();
                                            let off = u32::from_le_bytes([
                                                frame[16], frame[17], frame[18], frame[19],
                                            ]);
                                            let rlen = u32::from_le_bytes([
                                                frame[20], frame[21], frame[22], frame[23],
                                            ]) as usize;
                                            let plen = u32::from_le_bytes([
                                                frame[32], frame[33], frame[34], frame[35],
                                            ]) as usize;
                                            let raw_path = &frame[36..36 + plen];
                                            let path_str = String::from_utf8_lossy(
                                                raw_path
                                                    .split(|&b| b == 0)
                                                    .next()
                                                    .unwrap_or_default(),
                                            )
                                            .into_owned();
                                            if path_str == big_remote {
                                                big_offs.lock().unwrap().push(off);
                                            }
                                            let data = files.get(&path_str).unwrap();
                                            let mut slice =
                                                data[off as usize..off as usize + rlen].to_vec();
                                            if path_str == flakey_remote
                                                && flakey.fetch_add(1, Ordering::Relaxed) == 0
                                            {
                                                // Corrupt payload on first attempt to verify solo depth-1 retry
                                                slice[1] ^= 0xFF;
                                            }
                                            let rep =
                                                build_mock_range_reply(off, path_str.as_bytes(), &slice);
                                            if sock.write_all(&rep).is_err() {
                                                return;
                                            }
                                        }
                                        batch_max.fetch_max(frames_in_read, Ordering::Relaxed);
                                    }
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        if done_flag.load(Ordering::Relaxed) {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let product = PolpProduct {
            name: "FINAL FANTASY XI",
            id: 1,
            product_code: "0001",
            host: "127.0.0.1".into(),
            port: addr.port(),
            tag_wire: "W20",
            tag_filter: "W2U",
            folder: dir.clone(),
            pol_dir: dir.clone(),
            region: Region::Us,
            wine_prefix: None,
        };
        let work: Vec<(usize, FilePlan)> = manifest
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    i,
                    FilePlan {
                        kind: FilePlanKind::Direct,
                        from_idx: 0,
                        bytes: b.latest().slc_len,
                        from_tmp2: false,
                    },
                )
            })
            .collect();
        let cancel = Arc::new(AtomicBool::new(false));
        let cfg = PolpDownloadConfig {
            max_connections: 4,
            max_pipeline_depth: 8,
            connect_spacing: Duration::from_millis(1),
            backoff_base: Duration::from_millis(10),
            max_file_attempts: 3,
        };
        run_polp_download_pool(addr, &product, &manifest, work, cfg, &cancel, |_, _, _, _, _, _| {})
            .unwrap();

        server_done.store(true, Ordering::Relaxed);
        server_handle.join().unwrap();

        // Verify all 26 staged `.tmp2` files match exact SE signatures
        for b in &manifest {
            let target = resolve_safe_path(&dir, &b.name).unwrap();
            let tmp2 = sibling_with_suffix(&target, ".tmp2");
            assert!(tmp2.is_file(), "missing staged file for {}", b.name);
            assert_eq!(compute_file_metrics(&tmp2).unwrap(), b.latest().sig);
        }
        // Verify mid-file resume skipped chunks 0..4 on `big.dat`.
        let offs = big_offsets_requested.lock().unwrap();
        assert!(offs.iter().all(|&o| o >= 4 * POLP_MAX_RANGE as u32));
        assert_eq!(offs.len(), 5); // chunks 4,5,6,7,8 (512 KiB + 1 byte tag = 9 chunks total)
        // Verify solo depth-1 retry recovered `flakey.dat`
        assert_eq!(flakey_hits.load(Ordering::Relaxed), 2);
        // Verify true multi-frame TCP pipelining happened
        assert!(max_pipeline_batch.load(Ordering::Relaxed) >= 2);
        assert!(connections_seen.load(Ordering::Relaxed) >= 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
