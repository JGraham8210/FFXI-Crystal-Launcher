//! PlayOnline `patch.cfg` / `patch.txt` / `patch.ver` manifest parsing, exact Square Enix
//! `(len, signed_i8_sum, md5_le_i32)` file signatures, safe path confinement, and Viewer boot sync.

use super::fs_ops::sibling_with_suffix;
use super::{POLP_MAX_FILE_BYTES, UpdaterError};
use crate::config::Installation;
use crate::pol_codecs::{
    Md5Hasher, decode_patch_ver, patch_ver_key, read_interface_value,
};
use crate::util::{join_case_insensitive, reject_if_symlink};
use crystal_ipc::Region;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

/// One entry from PlayOnline's `patch.txt` or `file.txt` (`KEY:SIZE:PATH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchManifestEntry {
    pub download_key: String,
    pub size: u64,
    pub rel_path: String,
}

/// Exact Square Enix file signature: `(length, signed i8 byte sum, first 4 MD5 bytes LE i32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetrics {
    pub len: u64,
    pub signed_sum: i32,
    pub md5_word: i32,
}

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
    let blob = fs::read(dir.join("patch.ver")).ok()?;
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

// ─── `patch.cfg` manifest parser & writer ─────────────────────────────────────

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
pub(super) fn filter_region_marker(name: &str, tag_filter: &str) -> Option<String> {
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
            && line
                .as_bytes()
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"file "))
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

pub(super) fn serialize_patch_cfg(files: &[&PatchFileBlock]) -> String {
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

// ─── File planning, path confinement, atomic commits, Viewer boot sync ───────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FilePlanKind {
    Skip,
    Current,
    Direct,
    Indirect,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FilePlan {
    pub(super) kind: FilePlanKind,
    pub(super) from_idx: usize,
    pub(super) bytes: u64,
    pub(super) from_tmp2: bool,
}

/// PlayOnline's `patch.cfg` / `patch2.cfg` encodes ASCII spaces inside file paths as `0x07` (BEL).
/// Translate `0x07` -> `' '` for both local filesystem paths and `POLP` cmd-3 range requests
/// (`app.dll.c:24554-24605`, `23051-23055`, `18675-18679`).
#[inline]
pub(super) fn unescape_pol_path(raw: &str) -> std::borrow::Cow<'_, str> {
    if raw.contains('\x07') {
        std::borrow::Cow::Owned(raw.replace('\x07', " "))
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

/// Resolve a `patch.cfg` relative path safely under `root` (unescaping `0x07` -> `' '`,
/// normalizing `\` -> `/`, rejecting traversal & symlinks at every ancestor component, and
/// matching existing Unix path components case-insensitively).
pub(super) fn resolve_safe_path(root: &Path, rel: &str) -> Result<PathBuf, UpdaterError> {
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
    reject_if_symlink(root)?;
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
                reject_if_symlink(&out)?;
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

pub(super) fn decide_file_plan(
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

    let plan_for_match = |k: usize, from_tmp2: bool| -> FilePlan {
        if k == block.lines.len() - 1 {
            return FilePlan {
                kind: FilePlanKind::Current,
                from_idx: 0,
                bytes: 0,
                from_tmp2,
            };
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
            FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            }
        } else {
            FilePlan {
                kind: FilePlanKind::Indirect,
                from_idx: k + 1,
                bytes: delta_bytes,
                from_tmp2,
            }
        }
    };

    if tmp2.is_file() {
        if let Ok(sig) = compute_file_metrics(&tmp2)
            && let Some(k) = block.lines.iter().rposition(|l| l.sig == sig)
        {
            return Ok(plan_for_match(k, true));
        }
        super::fs_ops::make_writable(&tmp2);
        if let Err(err) = fs::remove_file(&tmp2)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(UpdaterError::Io(err));
        }
    }

    if !target.is_file() {
        return Ok(if block.attr == PatchBlockAttr::Option {
            FilePlan {
                kind: FilePlanKind::Skip,
                from_idx: 0,
                bytes: 0,
                from_tmp2: false,
            }
        } else {
            FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            }
        });
    }

    let Ok(sig) = compute_file_metrics(&target) else {
        return Ok(FilePlan {
            kind: FilePlanKind::Direct,
            from_idx: 0,
            bytes: latest.slc_len,
            from_tmp2: false,
        });
    };
    let Some(k) = block.lines.iter().rposition(|l| l.sig == sig) else {
        return Ok(FilePlan {
            kind: FilePlanKind::Direct,
            from_idx: 0,
            bytes: latest.slc_len,
            from_tmp2: false,
        });
    };
    Ok(plan_for_match(k, false))
}

