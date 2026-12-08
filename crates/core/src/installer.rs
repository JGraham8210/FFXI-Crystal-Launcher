//! Cross-platform Official FINAL FANTASY XI & PlayOnline Installer (Windows + Linux).
//!
//! Handles the 3-step retail setup workflow:
//! 1. **Download:** Resolves official Square Enix `FFXIFullSetup_*.part*.{exe,rar}`
//!    links from `playonline.com` (domain-allowlisted) and downloads with resume,
//!    MB/s + ETA telemetry, atomic `.crystal-part` commits, and cancellation.
//! 2. **Extract:** Unpacks the multi-volume WinRAR SFX archive using native `unrar`/`7z`/`unar`
//!    on Linux (with Proton/Wine fallback) or SFX on Windows.
//! 3. **Setup:** Runs official `FFXISetup.exe` natively on Windows or inside a managed
//!    Wine/Proton prefix (`~/.local/share/crystal-launcher/prefixes/retail-<region>`) on Linux,
//!    then signals `Engine` to discover and register the installation.

use crystal_ipc::Region;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Estimated fallback size (~7.7 GB) used only if a server omits `Content-Length`.
const ESTIMATED_TOTAL_BYTES: u64 = 7_700_000_000;
/// Concurrent HTTP range streams across all parts to saturate broadband / gigabit links.
const MAX_PARALLEL_STREAMS: usize = 16;
/// 16 MiB byte-range slice size: fast TCP window ramp-up, near-zero tail drag, fine resume granularity.
const RANGE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum file size worth splitting into multi-stream range slices.
const MIN_RANGED_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// 256 KiB streaming read/write buffer per worker thread.
const IO_BUF_BYTES: usize = 256 * 1024;
/// Automatic per-chunk retry budget on transient CDN disconnects.
const MAX_CHUNK_ATTEMPTS: usize = 3;
/// Hard per-file ceiling (8 GiB) on `Content-Length`, `ChunkState`, and single downloads.
const MAX_INSTALLER_PART_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum HTML page scrape response size (512 KiB).
const MAX_PAGE_HTML_BYTES: u64 = 512 * 1024;
/// Maximum total uncompressed size accepted when pre-scanning a ZIP archive.
const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum InstallerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("network error: {0}")]
    Network(String),
    #[error("installer cancelled")]
    Cancelled,
    #[error("archive parts missing in {0} — download step 1 first")]
    MissingArchive(String),
    #[error("FFXISetup.exe not found in {0} — extract step 2 first")]
    MissingSetupExe(String),
    #[error("extraction failed: {0}")]
    Extract(String),
    #[error("setup launch failed: {0}")]
    Setup(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStage {
    Idle,
    Resolving,
    Downloading,
    Extracting,
    RunningSetup,
    Completed,
    Cancelled,
    Error,
}

/// One downloadable official installer archive part (`FFXIFullSetup_US.part1.exe`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerPart {
    pub filename: String,
    pub url: String,
    pub size_bytes: Option<u64>,
}

/// Instant on-disk inspection of the selected region's installer folder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalInstallerStatus {
    pub installer_dir: PathBuf,
    pub linux_prefix: Option<PathBuf>,
    pub parts_downloaded: usize,
    pub partial_files: usize,
    pub downloaded_bytes: u64,
    pub has_part1: bool,
    pub setup_exe: Option<PathBuf>,
    pub part_percents: Vec<u8>,
}

/// Live progress snapshot streamed from background download / extract / setup workers to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallJobProgress {
    pub region: Region,
    pub stage: InstallStage,
    pub active: bool,
    pub percent: u8,
    pub step: String,
    pub detail: String,
    pub parts_done: usize,
    pub parts_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub rescan_installs: bool,
    pub part_percents: Vec<u8>,
}

impl InstallJobProgress {
    fn emit(tx: &Sender<Self>, msg: Self) {
        let _ = tx.send(msg);
    }
}

/// Official Windower 4 homepage (Windower distributes its own interactive bootstrapper there).
pub const WINDOWER_OFFICIAL_URL: &str = "https://www.windower.net/";

/// Official Windower 4 direct executable fallback URLs (strictly allowlisted `windower.net` hosts).
pub const WINDOWER_FALLBACK_URLS: [&str; 4] = [
    "https://update.windower.net/live/Windower.exe",
    "https://www.windower.net/downloads/Windower.exe",
    "https://files.windower.net/4/live/Windower.exe",
    "https://www.windower.net/Windower.exe",
];

/// Official Ashita v4 public GitHub repository (`AshitaXI/Ashita-v4beta`).
pub const ASHITA_OFFICIAL_URL: &str = "https://github.com/AshitaXI/Ashita-v4beta";

/// Direct official GitHub archive URL for the latest Ashita v4 beta `main` branch.
pub const ASHITA_ARCHIVE_URL: &str =
    "https://github.com/AshitaXI/Ashita-v4beta/archive/refs/heads/main.zip";

/// Live progress snapshot streamed from a third-party launch-tool download/extract/setup job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInstallProgress {
    pub tool_name: &'static str,
    pub active: bool,
    pub succeeded: bool,
    pub percent: u8,
    pub step: String,
    pub detail: String,
    pub installed_dll: Option<PathBuf>,
    pub rescan_tools: bool,
}

fn parse_https_host_and_path(url: &str) -> Option<(String, &str)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let split_idx = rest.find(['/', '?', '#']);
    let (authority, tail) = match split_idx {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            h
        }
        None => authority,
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains('[')
        || host.contains(']')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return None;
    }
    let path = if tail.starts_with('/') { tail } else { "/" };
    Some((host.to_ascii_lowercase(), path))
}

fn is_allowed_github_release_download_url(url: &str) -> bool {
    let Some((host, path)) = parse_https_host_and_path(url) else {
        return false;
    };
    let path_low = path.to_ascii_lowercase();
    host == "github.com"
        && (path_low.starts_with("/dege-diosg/dgvoodoo2/releases/download/")
            || path_low.starts_with("/kraturlabs/xiris/releases/download/"))
}

fn is_allowed_github_release_cdn_url(url: &str) -> bool {
    if is_allowed_github_release_download_url(url) {
        return true;
    }
    let Some((host, _)) = parse_https_host_and_path(url) else {
        return false;
    };
    matches!(
        host.as_str(),
        "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlTrustPolicy {
    SquareEnix,
    Windower,
    Ashita,
    GithubRelease,
}

impl UrlTrustPolicy {
    fn from_initial_url(url: &str) -> Result<Self, InstallerError> {
        if is_allowed_square_enix_url(url) {
            Ok(Self::SquareEnix)
        } else if is_allowed_windower_url(url) {
            Ok(Self::Windower)
        } else if is_allowed_ashita_url(url) {
            Ok(Self::Ashita)
        } else if is_allowed_github_release_download_url(url) {
            Ok(Self::GithubRelease)
        } else {
            Err(InstallerError::Network(format!(
                "refused non-allowlisted or non-HTTPS download URL: {url}"
            )))
        }
    }

    fn allows_effective_url(self, effective_url: &str) -> bool {
        match self {
            Self::SquareEnix => is_allowed_square_enix_url(effective_url),
            Self::Windower => is_allowed_windower_url(effective_url),
            Self::Ashita => is_allowed_ashita_url(effective_url),
            Self::GithubRelease => is_allowed_github_release_cdn_url(effective_url),
        }
    }

    #[cfg(not(windows))]
    fn allows_redirect_location(self, location: &str) -> bool {
        let loc = location.trim();
        if loc.is_empty() || loc.contains('\\') || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        if loc.starts_with("http://") {
            return false;
        }
        if loc.starts_with("https://") {
            return self.allows_effective_url(loc);
        }
        if loc.starts_with("//") {
            return self.allows_effective_url(&format!("https:{loc}"));
        }
        // Same-origin relative redirect path (`/...` or `relative`) keeps the already-validated
        // HTTPS host; only Ashita enforces a repository path prefix on same-host redirects.
        match self {
            Self::Ashita => {
                !loc.starts_with('/')
                    || loc.to_ascii_lowercase().starts_with("/ashitaxi/ashita-v4beta/")
            }
            Self::SquareEnix | Self::Windower | Self::GithubRelease => true,
        }
    }
}

fn is_valid_windower_exe_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 64 || filename.contains("..") {
        return false;
    }
    if !filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let lower = filename.to_ascii_lowercase();
    lower.starts_with("windower") && lower.ends_with(".exe")
}

fn is_valid_ffxi_setup_part_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("ffxifullsetup_") else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.len() != 12 {
        return false;
    }
    bytes[0].is_ascii_alphabetic()
        && bytes[1].is_ascii_alphabetic()
        && &rest[2..7] == ".part"
        && (b'1'..=b'9').contains(&bytes[7])
        && bytes[8] == b'.'
        && (&rest[9..12] == "exe" || &rest[9..12] == "rar")
}

fn reject_if_symlink(path: &Path) -> Result<(), InstallerError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(InstallerError::Extract(format!(
            "refusing symbolic link at {}",
            path.display()
        )));
    }
    Ok(())
}

fn reject_symlinks_in_tree(root: &Path) -> Result<(), InstallerError> {
    reject_if_symlink(root)?;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(InstallerError::Extract(format!(
                "archive produced forbidden symbolic link: {}",
                p.display()
            )));
        }
        if ft.is_dir() {
            reject_symlinks_in_tree(&p)?;
        }
    }
    Ok(())
}

/// Inspect `path` as a non-symlink 32-bit x86 Windows PE32 (`IMAGE_FILE_MACHINE_I386`,
/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC`) and return `Some(has_authenticode_cert_table)`.
fn inspect_pe32_file(path: &Path) -> Option<bool> {
    use std::io::Read;

    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 4096];
    let mut n = 0usize;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if n < 0x40 || &buf[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(buf[0x3c..0x40].try_into().ok()?) as usize;
    let opt_off = e_lfanew.checked_add(24)?;
    if e_lfanew < 0x40 || opt_off.checked_add(96)? > n {
        return None;
    }
    if &buf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes(buf[e_lfanew + 4..e_lfanew + 6].try_into().ok()?);
    if machine != 0x014c {
        return None;
    }
    let opt_size = u16::from_le_bytes(buf[e_lfanew + 20..e_lfanew + 22].try_into().ok()?) as usize;
    if opt_size < 96 {
        return None;
    }
    let magic = u16::from_le_bytes(buf[opt_off..opt_off + 2].try_into().ok()?);
    if magic != 0x010b {
        return None;
    }
    let num_dirs = u32::from_le_bytes(buf[opt_off + 92..opt_off + 96].try_into().ok()?) as usize;
    let has_cert = if num_dirs > 4 && opt_size >= 96 + 5 * 8 && opt_off + 96 + 5 * 8 <= n {
        let sec_off = opt_off + 96 + 4 * 8;
        let cert_off = u32::from_le_bytes(buf[sec_off..sec_off + 4].try_into().ok()?);
        let cert_len = u32::from_le_bytes(buf[sec_off + 4..sec_off + 8].try_into().ok()?);
        cert_off > 0 && cert_len > 0
    } else {
        false
    };
    Some(has_cert)
}

fn has_valid_pe32_header(path: &Path) -> bool {
    inspect_pe32_file(path).is_some()
}

fn pe_has_authenticode_cert_table(path: &Path) -> bool {
    inspect_pe32_file(path) == Some(true)
}

/// Strictly verify that a Windower 4 download URL belongs to an official `windower.net` host.
pub fn is_allowed_windower_url(url: &str) -> bool {
    let Some((host, _)) = parse_https_host_and_path(url) else {
        return false;
    };
    host == "windower.net" || host.ends_with(".windower.net")
}

/// Parse an official `Windower.exe` (or `Windower4*.exe`) download link from `windower.net` HTML.
pub fn parse_windower_download_url(html: &str) -> Option<String> {
    let lower_html = html.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(rel) = lower_html[cursor..].find("href=") {
        let after = cursor + rel + 5;
        let bytes = html.as_bytes();
        if after >= bytes.len() {
            break;
        }
        let quote = bytes[after];
        let (raw_href, next_pos) = if quote == b'"' || quote == b'\'' {
            let start = after + 1;
            let Some(end_rel) = html[start..].find(quote as char) else {
                break;
            };
            (&html[start..start + end_rel], start + end_rel + 1)
        } else {
            let end_rel = html[after..]
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .unwrap_or(html.len() - after);
            (&html[after..after + end_rel], after + end_rel)
        };
        cursor = next_pos;

        let trimmed = raw_href.trim();
        if trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            continue;
        }
        let path_part = trimmed.split(['?', '#']).next().unwrap_or("");
        let filename = path_part.rsplit(['/', '\\']).next().unwrap_or("");
        if !is_valid_windower_exe_filename(filename) {
            continue;
        }

        let resolved = if trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            format!("https://{rest}")
        } else if trimmed.starts_with("//") {
            format!("https:{trimmed}")
        } else if trimmed.starts_with('/') {
            format!("https://www.windower.net{trimmed}")
        } else {
            format!("https://www.windower.net/{trimmed}")
        };

        if is_allowed_windower_url(&resolved) {
            return Some(resolved);
        }
    }
    None
}

/// Resolve the destination directory for installing Windower 4 without admin UAC.
pub fn resolve_windower_install_dir(wine_prefix: Option<&str>, data_dir: &Path) -> PathBuf {
    #[cfg(not(target_os = "windows"))]
    if let Some(raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let base = PathBuf::from(raw);
        let drive_c = if base.join("drive_c").is_dir() {
            Some(base.join("drive_c"))
        } else if base.join("pfx/drive_c").is_dir() {
            Some(base.join("pfx/drive_c"))
        } else {
            None
        };
        if let Some(c) = drive_c {
            return c.join("Windower4");
        }
    }
    #[cfg(target_os = "windows")]
    let _ = wine_prefix;

    data_dir.join("Windower4")
}

/// Download official `Windower.exe` directly from `windower.net` into `dest_dir` and verify it is
/// a valid Windows PE binary (`MZ` header) before committing.
pub fn run_download_windower4(
    dest_dir: &Path,
    cancel: Arc<AtomicBool>,
    tx: Sender<ToolInstallProgress>,
) -> Result<PathBuf, InstallerError> {
    std::fs::create_dir_all(dest_dir)?;
    let staging = dest_dir.join(".crystal-Windower.exe.part");
    let final_exe = dest_dir.join("Windower.exe");
    let _ = std::fs::remove_file(&staging);

    let emit = |active: bool,
                succeeded: bool,
                percent: u8,
                step: String,
                detail: String,
                dll: Option<PathBuf>,
                rescan: bool| {
        let _ = tx.send(ToolInstallProgress {
            tool_name: "Windower 4",
            active,
            succeeded,
            percent,
            step,
            detail,
            installed_dll: dll,
            rescan_tools: rescan,
        });
    };

    emit(
        true,
        false,
        5,
        "Resolving official Windower 4 download…".into(),
        "windower.net".into(),
        None,
        false,
    );

    let mut candidates: Vec<String> = Vec::with_capacity(5);
    if let Ok(html) = fetch_page_html(WINDOWER_OFFICIAL_URL)
        && let Some(parsed) = parse_windower_download_url(&html)
    {
        candidates.push(parsed);
    }
    for &fallback in &WINDOWER_FALLBACK_URLS {
        if !candidates.iter().any(|u| u.eq_ignore_ascii_case(fallback)) {
            candidates.push(fallback.to_string());
        }
    }

    let mut last_err = String::new();
    let mut downloaded_from: Option<String> = None;
    for url in candidates {
        if cancel.load(Ordering::Acquire) {
            let _ = std::fs::remove_file(&staging);
            return Err(InstallerError::Cancelled);
        }
        if !is_allowed_windower_url(&url) {
            continue;
        }
        let _ = std::fs::remove_file(&staging);
        emit(
            true,
            false,
            15,
            "Downloading Windower.exe from windower.net…".into(),
            url.clone(),
            None,
            false,
        );
        match download_file_resumable(&url, &staging, None, &cancel, |bytes, bps| {
            let est_total = 3 * 1024 * 1024u64;
            let pct = ((bytes.saturating_mul(75)) / est_total).clamp(15, 90) as u8;
            let detail = if bps > 0 {
                format!("{} downloaded · {}/s", format_bytes(bytes), format_bytes(bps))
            } else {
                format!("{} downloaded", format_bytes(bytes))
            };
            emit(
                true,
                false,
                pct,
                "Downloading Windower.exe from windower.net…".into(),
                detail,
                None,
                false,
            );
        }) {
            Ok(bytes) if bytes >= 32 * 1024 && has_valid_pe32_header(&staging) => {
                #[cfg(windows)]
                if pe_has_authenticode_cert_table(&staging) {
                    let lock_res = crate::util::open_locked_share_read(&staging)
                        .map_err(|e| e.to_string())
                        .and_then(|_lock| crate::util::verify_authenticode(&staging, false));
                    if let Err(sig_err) = lock_res {
                        let _ = std::fs::remove_file(&staging);
                        last_err = format!("Authenticode check failed for {url}: {sig_err}");
                        continue;
                    }
                }
                downloaded_from = Some(url);
                break;
            }
            Ok(bytes) => {
                let _ = std::fs::remove_file(&staging);
                last_err = format!(
                    "Response from {url} was not a valid Windower.exe binary ({bytes} bytes)"
                );
            }
            Err(InstallerError::Cancelled) => {
                let _ = std::fs::remove_file(&staging);
                return Err(InstallerError::Cancelled);
            }
            Err(err) => {
                let _ = std::fs::remove_file(&staging);
                last_err = err.to_string();
            }
        }
    }

    let Some(source_url) = downloaded_from else {
        return Err(InstallerError::Network(format!(
            "Could not download Windower.exe automatically ({last_err}). Use 'Windower.net ↗' to download manually."
        )));
    };

    if let Ok(meta) = std::fs::symlink_metadata(&final_exe) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&staging);
            return Err(InstallerError::Setup(format!(
                "Refusing to overwrite symlink at {}",
                final_exe.display()
            )));
        }
        let _ = std::fs::remove_file(&final_exe);
    }
    crate::util::rename_with_retry(&staging, &final_exe)?;

    let existing_hook = find_named_file_depth(dest_dir, "hook.dll", 1);
    let step = if existing_hook.is_some() {
        "Windower.exe updated"
    } else {
        "Windower.exe downloaded"
    };
    let detail = if existing_hook.is_some() {
        format!("Saved to {} (from {source_url})", final_exe.display())
    } else {
        format!(
            "Saved to {} — click 'Run Windower updater' once to download Hook.dll and plugins.",
            final_exe.display()
        )
    };

    emit(false, true, 100, step.into(), detail, existing_hook, true);
    Ok(final_exe)
}

#[cfg(not(target_os = "windows"))]
fn prefix_drive_c(prefix: &Path) -> Option<PathBuf> {
    let direct = prefix.join("drive_c");
    if direct.is_dir() {
        return Some(direct);
    }
    let nested = prefix.join("pfx").join("drive_c");
    if nested.is_dir() {
        return Some(nested);
    }
    None
}

/// Check whether `.NET Framework 4.8` is installed in the given Linux Wine/Proton prefix
/// (always `true` on Windows). Windower 4's WPF updater (`Windower.exe`) requires `.NET 4.8`.
pub fn prefix_has_dotnet48(wine_prefix: Option<&str>) -> bool {
    #[cfg(target_os = "windows")]
    {
        let _ = wine_prefix;
        true
    }
    #[cfg(not(target_os = "windows"))]
    {
        let Some(raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let Some(drive_c) = prefix_drive_c(Path::new(raw)) else {
            return false;
        };
        drive_c
            .join("windows")
            .join("Microsoft.NET")
            .join("Framework")
            .join("v4.0.30319")
            .join("System.Net.Http.dll")
            .is_file()
    }
}

/// Return the subset of Windower 4 Linux runtime verbs (`dotnet48`, `gdiplus`, `corefonts`) that
/// are not yet installed in `wine_prefix`. Filtering out already-installed verbs is also required
/// by `umu-run winetricks`, which exits non-zero if a verb already appears in `winetricks.log`.
pub fn prefix_missing_windower_linux_verbs(wine_prefix: &Path) -> Vec<&'static str> {
    let mut installed: std::collections::HashSet<String> = std::collections::HashSet::new();
    for log_path in [
        wine_prefix.join("winetricks.log"),
        wine_prefix.join("pfx").join("winetricks.log"),
    ] {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            for line in text.lines() {
                let clean = line.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    installed.insert(clean);
                }
            }
        }
    }
    if prefix_has_dotnet48(wine_prefix.to_str()) {
        installed.insert("dotnet48".into());
    }

    ["dotnet48", "gdiplus", "corefonts"]
        .into_iter()
        .filter(|v| !installed.contains(*v))
        .collect()
}

/// Ensure FFXI's `Documents/My Games/FINAL FANTASY XI/ffxiuser/{allowed,prohibited}.txt` and
/// `screenshots/` directories exist inside a Linux Wine/Proton prefix (avoids missing-file errors).
#[cfg(not(target_os = "windows"))]
fn ensure_linux_ffxi_my_games_files(wine_prefix: &Path) {
    let Some(drive_c) = prefix_drive_c(wine_prefix) else {
        return;
    };
    let users_dir = drive_c.join("users");
    let Ok(entries) = std::fs::read_dir(&users_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let user_dir = entry.path();
        if !user_dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == "public" || name == "default" || name == "default user" {
            continue;
        }
        let base = user_dir
            .join("Documents")
            .join("My Games")
            .join("FINAL FANTASY XI");
        let ffxiuser = base.join("ffxiuser");
        let screenshots = base.join("screenshots");
        let _ = std::fs::create_dir_all(&ffxiuser);
        let _ = std::fs::create_dir_all(&screenshots);
        for file in ["allowed.txt", "prohibited.txt"] {
            let p = ffxiuser.join(file);
            if !p.exists() {
                let _ = std::fs::write(&p, b"");
            }
        }
    }
}

/// Install the Linux Windower 4 runtime prerequisites (`dotnet48`, `gdiplus`, `corefonts`) into
/// `wine_prefix` using `umu-run winetricks` (for GE-Proton/UMU-Proton) or system `winetricks`.
pub fn run_install_windower_linux_deps(
    wine_prefix: &Path,
    proton_path: Option<&str>,
    existing_prefix_active: bool,
    cancel: Arc<AtomicBool>,
    logs: crate::logging::LogRing,
    tx: Sender<ToolInstallProgress>,
) -> Result<(), InstallerError> {
    #[cfg(target_os = "windows")]
    {
        let _ = (wine_prefix, proton_path, existing_prefix_active, cancel, logs, tx);
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        ensure_linux_ffxi_my_games_files(wine_prefix);
        let missing = prefix_missing_windower_linux_verbs(wine_prefix);
        if missing.is_empty() {
            let _ = tx.send(ToolInstallProgress {
                tool_name: "Windower 4",
                active: false,
                succeeded: true,
                percent: 100,
                step: "Linux Windower deps already installed".into(),
                detail: ".NET 4.8, gdiplus, and corefonts are already present — click 'Run Windower updater'.".into(),
                installed_dll: None,
                rescan_tools: true,
            });
            return Ok(());
        }

        let runner = crate::runner::detect_linux_runner(proton_path)
            .ok_or_else(|| InstallerError::Setup("No Wine/Proton/umu-run runner found on PATH".into()))?;
        let sys_winetricks = find_on_path("winetricks");

        // Resolve the actual WINEPREFIX directory containing `drive_c` (honoring Proton `.../pfx`).
        let direct_pfx = resolve_winetricks_prefix_dir(
            wine_prefix,
            matches!(runner, crate::runner::LinuxCompatRunner::Proton { .. }),
        );

        let total = missing.len();
        let mut non_fatal_warnings: Vec<String> = Vec::new();

        for (idx, verb) in missing.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                return Err(InstallerError::Cancelled);
            }
            let base_pct = ((idx * 85) / total).clamp(5, 85) as u8;
            let step_label = format!("Installing {verb} ({}/{total})…", idx + 1);
            logs.info(
                "tools::winetricks",
                format!("Running winetricks verb '{verb}' in {}", wine_prefix.display()),
            );
            let _ = tx.send(ToolInstallProgress {
                tool_name: "Windower 4",
                active: true,
                succeeded: false,
                percent: base_pct,
                step: step_label.clone(),
                detail: if *verb == "dotnet48" {
                    "Installing Microsoft .NET Framework 4.8 (this can take 2–4 minutes)…".into()
                } else {
                    format!("Installing {verb} into Wine prefix…")
                },
                installed_dll: None,
                rescan_tools: false,
            });

            let mut cmd = match &runner {
                crate::runner::LinuxCompatRunner::UmuRun {
                    umu_bin,
                    proton_path: detected_proton,
                } if detected_proton
                    .as_ref()
                    .is_some_and(|p| p.join("protonfixes").is_dir()) =>
                {
                    let mut c = Command::new(umu_bin);
                    if let Some(p) = detected_proton {
                        c.env("PROTONPATH", p);
                    }
                    c.env("GAMEID", "umu-default")
                        .env("WINEPREFIX", &direct_pfx)
                        .env("UMU_LOG", "1")
                        .env(
                            "PROTON_VERB",
                            if existing_prefix_active {
                                "runinprefix"
                            } else {
                                "run"
                            },
                        );
                    // `umu-run winetricks` automatically adds `-q` and rejects leading `-` flags.
                    c.arg("winetricks").arg(*verb);
                    c
                }
                crate::runner::LinuxCompatRunner::UmuRun {
                    proton_path: Some(proton_dir),
                    ..
                } => {
                    let wt = sys_winetricks.as_ref().ok_or_else(|| {
                        InstallerError::Setup(
                            "winetricks not found on PATH (install `winetricks`, e.g. `sudo pacman -S winetricks`)"
                                .into(),
                        )
                    })?;
                    build_direct_proton_winetricks_cmd(wt, &direct_pfx, proton_dir, verb)
                }
                crate::runner::LinuxCompatRunner::Proton { proton_script } => {
                    let wt = sys_winetricks.as_ref().ok_or_else(|| {
                        InstallerError::Setup(
                            "winetricks not found on PATH (install `winetricks`, e.g. `sudo pacman -S winetricks`)"
                                .into(),
                        )
                    })?;
                    let proton_dir = proton_script
                        .parent()
                        .unwrap_or_else(|| Path::new("."));
                    build_direct_proton_winetricks_cmd(wt, &direct_pfx, proton_dir, verb)
                }
                crate::runner::LinuxCompatRunner::Wine { wine_bin } => {
                    let wt = sys_winetricks.as_ref().ok_or_else(|| {
                        InstallerError::Setup(
                            "winetricks not found on PATH (install `winetricks`, e.g. `sudo pacman -S winetricks`)"
                                .into(),
                        )
                    })?;
                    let mut c = Command::new(wt);
                    c.env("WINEPREFIX", &direct_pfx)
                        .env("WINE", wine_bin)
                        .args(["-q", *verb]);
                    c
                }
                crate::runner::LinuxCompatRunner::UmuRun {
                    proton_path: None,
                    ..
                } => {
                    let wt = sys_winetricks.as_ref().ok_or_else(|| {
                        InstallerError::Setup(
                            "winetricks not found on PATH (install `winetricks`, e.g. `sudo pacman -S winetricks`)"
                                .into(),
                        )
                    })?;
                    let mut c = Command::new(wt);
                    c.env("WINEPREFIX", &direct_pfx).args(["-q", *verb]);
                    c
                }
            };

            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .map_err(|e| InstallerError::Setup(format!("winetricks {verb}: {e}")))?;

            let last_line: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
            let drain = |pipe: Option<Box<dyn std::io::Read + Send>>,
                         sink: Arc<Mutex<String>>,
                         log_ring: crate::logging::LogRing,
                         verb_name: &'static str| {
                std::thread::spawn(move || {
                    let Some(pipe) = pipe else { return };
                    let reader = BufReader::new(pipe);
                    for line in reader.lines().map_while(Result::ok) {
                        let clean = line.trim();
                        if clean.is_empty() {
                            continue;
                        }
                        let lower = clean.to_ascii_lowercase();
                        // Filter noisy Wine fixme lines while keeping winetricks progress & real errors.
                        if lower.contains("fixme:") {
                            continue;
                        }
                        let short: String = clean.chars().take(180).collect();
                        if let Ok(mut s) = sink.lock() {
                            *s = short.clone();
                        }
                        if lower.contains("executing")
                            || lower.contains("downloading")
                            || lower.contains("using winetricks")
                            || lower.contains("error")
                            || lower.contains("failed")
                            || lower.contains("warning")
                            || lower.contains("installing")
                            || lower.contains("sha256")
                        {
                            log_ring.info(format!("tools::{verb_name}"), short);
                        }
                    }
                });
            };
            drain(
                child
                    .stdout
                    .take()
                    .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
                Arc::clone(&last_line),
                logs.clone(),
                verb,
            );
            drain(
                child
                    .stderr
                    .take()
                    .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
                Arc::clone(&last_line),
                logs.clone(),
                verb,
            );

            let mut tick_pct = base_pct;
            let mut last_ui_emit = Instant::now();
            let status = loop {
                if cancel.load(Ordering::Acquire) {
                    let _ = child.kill();
                    let _ = child.wait();
                    logs.warn("tools::winetricks", format!("Cancelled winetricks {verb}"));
                    return Err(InstallerError::Cancelled);
                }
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if last_ui_emit.elapsed() >= Duration::from_secs(1) {
                    let max_for_step = (((idx + 1) * 85) / total).min(92) as u8;
                    if tick_pct < max_for_step {
                        tick_pct = tick_pct.saturating_add(1);
                    }
                    let detail = last_line
                        .lock()
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.clone())
                        .unwrap_or_else(|| format!("Installing {verb} into Wine prefix…"));
                    let _ = tx.send(ToolInstallProgress {
                        tool_name: "Windower 4",
                        active: true,
                        succeeded: false,
                        percent: tick_pct,
                        step: step_label.clone(),
                        detail,
                        installed_dll: None,
                        rescan_tools: false,
                    });
                    last_ui_emit = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(200));
            };

            std::thread::sleep(Duration::from_millis(120));
            if !status.success() {
                let tail = last_line
                    .lock()
                    .ok()
                    .map(|s| s.clone())
                    .unwrap_or_default();
                let msg = if tail.is_empty() {
                    format!("winetricks {verb} exited with {status}")
                } else {
                    format!("winetricks {verb} ({status}): {tail}")
                };
                // `dotnet48` sometimes returns non-zero after installing `System.Net.Http.dll`,
                // and `corefonts` can fail on flaky SourceForge mirrors — keep going if .NET 4.8 landed.
                if *verb == "dotnet48" && prefix_has_dotnet48(wine_prefix.to_str()) {
                    logs.warn(
                        "tools::winetricks",
                        format!("{msg} (but .NET 4.8 DLLs are present — continuing)"),
                    );
                } else if *verb == "corefonts" {
                    logs.warn("tools::winetricks", format!("{msg} (non-fatal font warning)"));
                    non_fatal_warnings.push(format!("{verb} skipped"));
                } else {
                    return Err(InstallerError::Setup(msg));
                }
            }
        }

        let dotnet_ok = prefix_has_dotnet48(wine_prefix.to_str());
        let (succeeded, step, detail) = if dotnet_ok {
            let warn_suffix = if non_fatal_warnings.is_empty() {
                String::new()
            } else {
                format!(" ({})", non_fatal_warnings.join(", "))
            };
            (
                true,
                "Linux Windower deps ready".into(),
                format!(
                    ".NET 4.8 installed in prefix{warn_suffix} — click 'Run Windower updater' now."
                ),
            )
        } else {
            (
                false,
                ".NET 4.8 was not detected after winetricks".into(),
                format!(
                    "Check Logs tab for details, or run `WINEPREFIX={} winetricks -q dotnet48 gdiplus corefonts`.",
                    direct_pfx.display()
                ),
            )
        };

        let _ = tx.send(ToolInstallProgress {
            tool_name: "Windower 4",
            active: false,
            succeeded,
            percent: if succeeded { 100 } else { 0 },
            step,
            detail,
            installed_dll: None,
            rescan_tools: true,
        });
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
fn resolve_winetricks_prefix_dir(wine_prefix: &Path, is_direct_proton: bool) -> PathBuf {
    if wine_prefix.join("drive_c").is_dir() {
        wine_prefix.to_path_buf()
    } else if wine_prefix.join("pfx").is_dir()
        || (is_direct_proton && wine_prefix.file_name().is_none_or(|n| n != "pfx"))
    {
        wine_prefix.join("pfx")
    } else {
        wine_prefix.to_path_buf()
    }
}

#[cfg(not(target_os = "windows"))]
fn build_direct_proton_winetricks_cmd(
    winetricks_bin: &Path,
    direct_pfx: &Path,
    proton_dir: &Path,
    verb: &str,
) -> std::process::Command {
    let mut c = std::process::Command::new(winetricks_bin);
    c.env("WINEPREFIX", direct_pfx);
    for sub in ["files/bin", "dist/bin"] {
        let bin_dir = proton_dir.join(sub);
        let wine = bin_dir.join("wine");
        let wine64 = bin_dir.join("wine64");
        let wineserver = bin_dir.join("wineserver");
        if wine.is_file() {
            c.env("WINE", &wine);
            if wine64.is_file() {
                c.env("WINE64", &wine64);
            }
            if wineserver.is_file() {
                c.env("WINESERVER", &wineserver);
            }
            let existing = std::env::var_os("PATH").unwrap_or_default();
            let paths = std::iter::once(bin_dir).chain(std::env::split_paths(&existing));
            if let Ok(joined) = std::env::join_paths(paths) {
                c.env("PATH", joined);
            }
            break;
        }
    }
    c.args(["-q", verb]);
    c
}

/// Launch `Windower.exe` (natively on Windows, or inside the FFXI Wine/Proton prefix on Linux)
/// so Windower's own updater downloads `Hook.dll`, `res/`, `addons/`, and `plugins/`.
pub fn run_windower4_bootstrapper(
    windower_exe: &Path,
    wine_prefix: Option<&str>,
    proton_path: Option<&str>,
    existing_prefix_active: bool,
    cancel: Arc<AtomicBool>,
    logs: crate::logging::LogRing,
    tx: Sender<ToolInstallProgress>,
) -> Result<Option<PathBuf>, InstallerError> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    reject_if_symlink(windower_exe)?;
    if !windower_exe.is_file() {
        return Err(InstallerError::Setup(format!(
            "Windower.exe not found at {}",
            windower_exe.display()
        )));
    }
    if !has_valid_pe32_header(windower_exe) {
        return Err(InstallerError::Setup(format!(
            "Refused invalid 32-bit PE executable at {}",
            windower_exe.display()
        )));
    }
    let windower_dir = windower_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let has_dotnet = prefix_has_dotnet48(wine_prefix);

    #[cfg(target_os = "windows")]
    let _windower_lock = {
        let lock = crate::util::open_locked_share_read(windower_exe)?;
        if pe_has_authenticode_cert_table(windower_exe) {
            crate::util::verify_authenticode(windower_exe, false)
                .map_err(InstallerError::Setup)?;
        }
        lock
    };

    #[cfg(target_os = "windows")]
    let (mut cmd, detail) = {
        let _ = (wine_prefix, proton_path, existing_prefix_active);
        let mut cmd = std::process::Command::new(windower_exe);
        cmd.current_dir(&windower_dir);
        (
            cmd,
            "Let Windower finish downloading Hook.dll and updates, then close Windower.".to_string(),
        )
    };

    #[cfg(not(target_os = "windows"))]
    let (mut cmd, detail) = {
        let prefix = wine_prefix.map(Path::new);
        if let Some(pfx) = prefix {
            ensure_linux_ffxi_my_games_files(pfx);
        }
        if !has_dotnet {
            logs.warn(
                "tools",
                "Wine prefix is missing .NET Framework 4.8 — Windower.exe may exit or hang until 'Install Linux deps (.NET 4.8)' is run.",
            );
        }
        let mut cmd = crate::runner::build_linux_compat_command(
            windower_exe,
            prefix,
            proton_path,
            crystal_ipc::GraphicsWrapper::Native,
            existing_prefix_active,
        )
        .map_err(|e| InstallerError::Setup(e.to_string()))?;
        cmd.current_dir(&windower_dir);
        let msg = if has_dotnet {
            "Running Windower.exe in Wine/Proton prefix — let it download Hook.dll and updates, then close Windower."
                .to_string()
        } else {
            "Running Windower.exe (note: .NET 4.8 not detected in prefix — if it closes or hangs, click 'Install Linux deps (.NET 4.8)')."
                .to_string()
        };
        (cmd, msg)
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| InstallerError::Setup(e.to_string()))?;

    let tail_err: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>,
                 sink: Arc<Mutex<VecDeque<String>>>,
                 log_ring: crate::logging::LogRing| {
        std::thread::spawn(move || {
            let Some(pipe) = pipe else { return };
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let clean = line.trim();
                if clean.is_empty() {
                    continue;
                }
                let lower = clean.to_ascii_lowercase();
                if lower.contains("fixme:") {
                    continue;
                }
                let short: String = clean.chars().take(180).collect();
                if let Ok(mut q) = sink.lock() {
                    if q.len() >= 8 {
                        q.pop_front();
                    }
                    q.push_back(short.clone());
                }
                if lower.contains("err:")
                    || lower.contains("error")
                    || lower.contains("exception")
                    || lower.contains("mscoree")
                    || lower.contains("dotnet")
                    || lower.contains("mono")
                    || lower.contains("umu")
                {
                    log_ring.warn("tools::windower", short);
                }
            }
        });
    };
    // Intentionally detached so wineserver inheriting stdout/stderr FDs never deadlocks.
    drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        Arc::clone(&tail_err),
        logs.clone(),
    );
    drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        Arc::clone(&tail_err),
        logs.clone(),
    );

    let initial_hook = find_named_file_depth(&windower_dir, "hook.dll", 1);
    let _ = tx.send(ToolInstallProgress {
        tool_name: "Windower 4",
        active: true,
        succeeded: false,
        percent: 55,
        step: "Windower 4 updater running…".into(),
        detail: detail.clone(),
        installed_dll: initial_hook.clone(),
        rescan_tools: initial_hook.is_some(),
    });

    let mut notified_hook_appeared = initial_hook.is_some();
    let mut last_hook_check = Instant::now();
    let exit_status = loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            logs.info("tools", "Cancelled Windower 4 updater process");
            return Err(InstallerError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if !notified_hook_appeared && last_hook_check.elapsed() >= Duration::from_secs(1) {
            last_hook_check = Instant::now();
            if let Some(dll) = find_named_file_depth(&windower_dir, "hook.dll", 1) {
                notified_hook_appeared = true;
                logs.info("tools", "Windower 4 downloaded Hook.dll!");
                let _ = tx.send(ToolInstallProgress {
                    tool_name: "Windower 4",
                    active: true,
                    succeeded: false,
                    percent: 85,
                    step: "Hook.dll downloaded — close Windower when finished".into(),
                    detail: "Windower 4 core files are ready and registered; close Windower.exe when finished.".into(),
                    installed_dll: Some(dll),
                    rescan_tools: true,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    };

    std::thread::sleep(Duration::from_millis(100));
    let hook_dll = find_named_file_depth(&windower_dir, "hook.dll", 1);
    let (succeeded, step, done_detail) = if let Some(ref dll) = hook_dll {
        (
            true,
            "Windower 4 ready".into(),
            format!("Detected {}", dll.display()),
        )
    } else {
        let diag = tail_err
            .lock()
            .ok()
            .and_then(|q| q.back().cloned())
            .filter(|s| !s.is_empty());
        let hint = if !has_dotnet {
            "Missing .NET 4.8 in Wine prefix — click 'Install Linux deps (.NET 4.8)' first, then run Windower updater again."
        } else {
            "Hook.dll was not found after Windower closed — check the Logs tab for details."
        };
        let detail = match diag {
            Some(line) => format!("{hint} (exit {exit_status}: {line})"),
            None => format!("{hint} (exit {exit_status})"),
        };
        (
            false,
            "Windower exited before Hook.dll appeared".into(),
            detail,
        )
    };

    let _ = tx.send(ToolInstallProgress {
        tool_name: "Windower 4",
        active: false,
        succeeded,
        percent: if succeeded { 100 } else { 0 },
        step,
        detail: done_detail,
        installed_dll: hook_dll.clone(),
        rescan_tools: true,
    });
    Ok(hook_dll)
}

/// Strictly verify that an Ashita v4 download URL belongs to the official AshitaXI GitHub repo.
pub fn is_allowed_ashita_url(url: &str) -> bool {
    let Some((host_low, path)) = parse_https_host_and_path(url) else {
        return false;
    };
    let path_low = path.to_ascii_lowercase();
    (host_low == "github.com" || host_low == "codeload.github.com")
        && path_low.starts_with("/ashitaxi/ashita-v4beta/")
}

/// Resolve the destination directory for installing Ashita v4 without admin UAC.
///
/// - On Linux: installs directly into `<wine_prefix>/drive_c/Ashita4` when a Wine/Proton prefix
///   is known (so `C:\Ashita4\Ashita.dll` lives inside the prefix and auto-discovers immediately),
///   otherwise `<data_dir>/Ashita4`.
/// - On Windows: installs into `<data_dir>/Ashita4` (always user-writable, zero elevation).
pub fn resolve_ashita_install_dir(wine_prefix: Option<&str>, data_dir: &Path) -> PathBuf {
    #[cfg(not(target_os = "windows"))]
    if let Some(raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let base = PathBuf::from(raw);
        let drive_c = if base.join("drive_c").is_dir() {
            Some(base.join("drive_c"))
        } else if base.join("pfx/drive_c").is_dir() {
            Some(base.join("pfx/drive_c"))
        } else {
            None
        };
        if let Some(c) = drive_c {
            return c.join("Ashita4");
        }
    }
    #[cfg(target_os = "windows")]
    let _ = wine_prefix;

    data_dir.join("Ashita4")
}

/// Download the latest official Ashita v4 beta archive directly from `github.com/AshitaXI/Ashita-v4beta`,
/// extract it into `dest_dir` (preserving any existing user files under `config/`), and return
/// the resolved path to `Ashita.dll`.
pub fn run_install_ashita_v4(
    dest_dir: &Path,
    cancel: Arc<AtomicBool>,
    tx: Sender<ToolInstallProgress>,
) -> Result<PathBuf, InstallerError> {
    if !is_allowed_ashita_url(ASHITA_ARCHIVE_URL) {
        return Err(InstallerError::Network(
            "Refused non-official Ashita download URL".into(),
        ));
    }

    std::fs::create_dir_all(dest_dir)?;
    let staging_zip = dest_dir.join(".crystal-ashita-v4beta.zip.part");
    let staging_dir = dest_dir.join(".crystal-ashita-staging");
    let _ = std::fs::remove_file(&staging_zip);
    let _ = std::fs::remove_dir_all(&staging_dir);

    let emit = |active: bool, succeeded: bool, percent: u8, step: String, detail: String, dll: Option<PathBuf>| {
        let _ = tx.send(ToolInstallProgress {
            tool_name: "Ashita v4",
            active,
            succeeded,
            percent,
            step,
            detail,
            installed_dll: dll,
            rescan_tools: !active && succeeded,
        });
    };

    emit(
        true,
        false,
        5,
        "Downloading Ashita v4 from GitHub…".into(),
        "github.com/AshitaXI/Ashita-v4beta (official archive)".into(),
        None,
    );

    let dl_res = download_file_resumable(ASHITA_ARCHIVE_URL, &staging_zip, None, &cancel, |bytes, bps| {
        // GitHub archive zips do not always expose Content-Length; smoothly advance up to 75%.
        let est_total = 45 * 1024 * 1024u64;
        let pct = ((bytes.saturating_mul(70)) / est_total).clamp(5, 75) as u8;
        let detail = if bps > 0 {
            format!("{} downloaded · {}/s", format_bytes(bytes), format_bytes(bps))
        } else {
            format!("{} downloaded", format_bytes(bytes))
        };
        emit(
            true,
            false,
            pct,
            "Downloading Ashita v4 from GitHub…".into(),
            detail,
            None,
        );
    });

    if let Err(err) = dl_res {
        let _ = std::fs::remove_file(&staging_zip);
        return Err(err);
    }

    if cancel.load(Ordering::Acquire) {
        let _ = std::fs::remove_file(&staging_zip);
        return Err(InstallerError::Cancelled);
    }

    emit(
        true,
        false,
        80,
        "Extracting Ashita v4 archive…".into(),
        dest_dir.display().to_string(),
        None,
    );

    std::fs::create_dir_all(&staging_dir)?;
    if let Err(err) = extract_zip_archive(&staging_zip, &staging_dir) {
        let _ = std::fs::remove_file(&staging_zip);
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let Some(staged_dll) = find_named_file_depth(&staging_dir, "ashita.dll", 4) else {
        let _ = std::fs::remove_file(&staging_zip);
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(InstallerError::Extract(
            "Ashita.dll not found inside downloaded archive".into(),
        ));
    };
    if !has_valid_pe32_header(&staged_dll) {
        let _ = std::fs::remove_file(&staging_zip);
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(InstallerError::Extract(
            "Ashita.dll inside archive is not a valid 32-bit Windows PE binary".into(),
        ));
    }
    let source_root = staged_dll
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| staging_dir.clone());

    emit(
        true,
        false,
        92,
        "Installing Ashita v4 files…".into(),
        format!("Copying into {} (keeping existing config/)", dest_dir.display()),
        None,
    );

    merge_tool_tree_preserving_config(&source_root, dest_dir, true)?;

    let _ = std::fs::remove_file(&staging_zip);
    let _ = std::fs::remove_dir_all(&staging_dir);

    let final_dll = find_named_file_depth(dest_dir, "ashita.dll", 1)
        .unwrap_or_else(|| dest_dir.join("Ashita.dll"));

    emit(
        false,
        true,
        100,
        "Ashita v4 installed".into(),
        format!("Ready at {}", dest_dir.display()),
        Some(final_dll.clone()),
    );
    Ok(final_dll)
}

pub(crate) fn extract_zip_archive(zip_path: &Path, out_dir: &Path) -> Result<(), InstallerError> {
    use std::process::{Command, Stdio};

    reject_if_symlink(zip_path)?;
    if out_dir.exists() {
        reject_if_symlink(out_dir)?;
    }
    crate::util::check_zip_archive_safe(zip_path, MAX_ZIP_UNCOMPRESSED_BYTES)
        .map_err(|e| InstallerError::Extract(e.to_string()))?;

    let mut errors = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        let mut attempts: Vec<(&str, Command)> = Vec::new();
        if let Some(bin) = find_on_path("unzip") {
            let mut c = Command::new(bin);
            c.args(["-qo"]).arg(zip_path).arg("-d").arg(out_dir);
            attempts.push(("unzip", c));
        }
        if let Some(bin) = find_on_path("bsdtar") {
            let mut c = Command::new(bin);
            c.args(["-xf"]).arg(zip_path).arg("-C").arg(out_dir);
            attempts.push(("bsdtar", c));
        }
        if let Some(bin) = find_on_path("7z").or_else(|| find_on_path("7zz")) {
            let mut c = Command::new(bin);
            c.args(["x", "-y"])
                .arg(format!("-o{}", out_dir.display()))
                .arg(zip_path);
            attempts.push(("7z", c));
        }
        if let Some(bin) = find_on_path("python3") {
            let mut c = Command::new(bin);
            c.args(["-m", "zipfile", "-e"]).arg(zip_path).arg(out_dir);
            attempts.push(("python3 zipfile", c));
        }

        for (label, mut cmd) in attempts {
            match cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
            {
                Ok(out) if out.status.success() => {
                    if let Err(err) = reject_symlinks_in_tree(out_dir) {
                        let _ = std::fs::remove_dir_all(out_dir);
                        return Err(err);
                    }
                    return Ok(());
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    errors.push(format!("{label}: {} ({err})", out.status));
                }
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // Windows 10 1803+ & Windows 11 ship native `%SystemRoot%\System32\tar.exe` with ZIP support.
        if let Some(tar_bin) = crate::release::system_tar() {
            let mut tar_cmd = Command::new(tar_bin);
            tar_cmd
                .creation_flags(CREATE_NO_WINDOW)
                .args(["-xf"])
                .arg(zip_path)
                .arg("-C")
                .arg(out_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            match tar_cmd.output() {
                Ok(out) if out.status.success() => {
                    if let Err(err) = reject_symlinks_in_tree(out_dir) {
                        let _ = std::fs::remove_dir_all(out_dir);
                        return Err(err);
                    }
                    return Ok(());
                }
                Ok(out) => errors.push(format!(
                    "tar: {} ({})",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => errors.push(format!("tar: {e}")),
            }
        }

        let ps_script = format!(
            "Expand-Archive -Force -LiteralPath '{}' -DestinationPath '{}'",
            zip_path.display().to_string().replace('\'', "''"),
            out_dir.display().to_string().replace('\'', "''")
        );
        let mut ps_cmd = Command::new(system_powershell());
        ps_cmd
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match ps_cmd.output() {
            Ok(out) if out.status.success() => {
                if let Err(err) = reject_symlinks_in_tree(out_dir) {
                    let _ = std::fs::remove_dir_all(out_dir);
                    return Err(err);
                }
                return Ok(());
            }
            Ok(out) => errors.push(format!(
                "PowerShell Expand-Archive: {} ({})",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("PowerShell: {e}")),
        }
    }

    if errors.is_empty() {
        Err(InstallerError::Extract(
            "No ZIP extractor found (install unzip, bsdtar, 7z, or python3)".into(),
        ))
    } else {
        Err(InstallerError::Extract(errors.join("; ")))
    }
}

#[cfg(target_os = "windows")]
fn system_powershell() -> PathBuf {
    let sysroot = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sysroot
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// Recursively merge `src` into `dst`, preserving existing user files under top-level `config/`.
fn merge_tool_tree_preserving_config(
    src: &Path,
    dst: &Path,
    at_root: bool,
) -> Result<(), InstallerError> {
    reject_if_symlink(src)?;
    if dst.exists() {
        reject_if_symlink(dst)?;
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let preserve_existing = at_root
            && name
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("config"));
        let ftype = entry.file_type()?;
        if ftype.is_symlink() {
            return Err(InstallerError::Extract(format!(
                "refusing symbolic link in archive tree: {}",
                src_path.display()
            )));
        }
        if let Ok(dst_meta) = std::fs::symlink_metadata(&dst_path)
            && dst_meta.file_type().is_symlink()
        {
            return Err(InstallerError::Extract(format!(
                "refusing to overwrite symbolic link destination: {}",
                dst_path.display()
            )));
        }
        if ftype.is_dir() {
            if preserve_existing {
                copy_dir_no_clobber(&src_path, &dst_path)?;
            } else {
                merge_tool_tree_preserving_config(&src_path, &dst_path, false)?;
            }
        } else if ftype.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn copy_dir_no_clobber(src: &Path, dst: &Path) -> Result<(), InstallerError> {
    reject_if_symlink(src)?;
    if dst.exists() {
        reject_if_symlink(dst)?;
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let ftype = entry.file_type()?;
        if ftype.is_symlink() {
            return Err(InstallerError::Extract(format!(
                "refusing symbolic link in archive config tree: {}",
                src_path.display()
            )));
        }
        if let Ok(dst_meta) = std::fs::symlink_metadata(&dst_path)
            && dst_meta.file_type().is_symlink()
        {
            return Err(InstallerError::Extract(format!(
                "refusing to overwrite symbolic link destination: {}",
                dst_path.display()
            )));
        }
        if ftype.is_dir() {
            copy_dir_no_clobber(&src_path, &dst_path)?;
        } else if ftype.is_file() && !dst_path.exists() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Official Square Enix installer download page URL for `region`.
pub const fn official_download_page_url(region: Region) -> &'static str {
    match region {
        Region::Us => "https://www.playonline.com/ff11us/download/media/install_win.html",
        Region::Eu => "https://www.playonline.com/ff11eu/download/media/install_win.html",
        Region::Jp => "https://www.playonline.com/ff11/download/media/install_win.html",
    }
}

/// Cross-platform default folder where official installer parts & extracted files are stored.
pub fn default_installer_dir(region: Region) -> PathBuf {
    let tag = region.label().to_ascii_lowercase();
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("Crystal Launcher")
                .join("official-installer")
                .join(tag);
        }
        PathBuf::from(r"C:\Crystal Launcher\official-installer").join(tag)
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg)
                .join("crystal-launcher")
                .join("official-installer")
                .join(tag);
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local/share/crystal-launcher/official-installer")
                .join(tag);
        }
        PathBuf::from(".crystal-installer").join(tag)
    }
}

/// Default dedicated Linux Wine/Proton prefix for a fresh retail installation of `region`.
pub fn default_linux_prefix_dir(region: Region) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = region;
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let tag = region.label().to_ascii_lowercase();
        let base = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
        Some(base.join("crystal-launcher/prefixes").join(format!("retail-{tag}")))
    }
}

/// Resolve the active installer download/extract directory, honoring an optional user override.
pub fn resolve_installer_dir(region: Region, custom_dir: Option<&str>) -> PathBuf {
    if let Some(raw) = custom_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(raw);
    }
    default_installer_dir(region)
}

/// Resolve the target Linux Wine/Proton prefix directory, honoring an optional user override.
///
/// If the user picks an existing non-empty container folder (such as `/home/user/Games`) that is
/// not already a Wine prefix, we safely scope into `<dir>/ffxi-retail-<region>` so Wine never
/// scatters `dosdevices/` or `system.reg` across their games root.
pub fn resolve_linux_prefix_dir(region: Region, custom_dir: Option<&str>) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = (region, custom_dir);
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(raw) = custom_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let base = PathBuf::from(raw);
            if base.join("drive_c").is_dir() || base.join("pfx/drive_c").is_dir() {
                return Some(base);
            }
            let is_non_empty_dir = base.is_dir()
                && std::fs::read_dir(&base)
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_some();
            if is_non_empty_dir {
                let tag = region.label().to_ascii_lowercase();
                return Some(base.join(format!("ffxi-retail-{tag}")));
            }
            return Some(base);
        }
        default_linux_prefix_dir(region)
    }
}

/// Fast local filesystem inspection (zero network I/O) of downloaded parts and extracted setup exe.
pub fn probe_local_installer(
    region: Region,
    custom_installer_dir: Option<&str>,
    custom_prefix_dir: Option<&str>,
) -> LocalInstallerStatus {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    let linux_prefix = resolve_linux_prefix_dir(region, custom_prefix_dir);
    let mut status = LocalInstallerStatus {
        installer_dir: dir.clone(),
        linux_prefix,
        ..Default::default()
    };

    let mut part_percents = vec![0u8; 5];
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let part_idx = (1..=5).find(|n| lower.contains(&format!("part{n}"))).map(|n| n - 1);
            if lower.ends_with(".crystal-part") {
                status.partial_files += 1;
                let state = ChunkState::load_any(&state_path_for_staging(&p));
                let partial_bytes = state.as_ref().map(ChunkState::completed_bytes).unwrap_or(len);
                status.downloaded_bytes = status.downloaded_bytes.saturating_add(partial_bytes);
                if let Some(i) = part_idx {
                    let pct = state
                        .map(|s| ((s.completed_bytes().saturating_mul(100)) / s.total_size.max(1)).min(99) as u8)
                        .unwrap_or(1);
                    part_percents[i] = part_percents[i].max(pct);
                }
            } else if lower.starts_with("ffxifullsetup")
                && (lower.ends_with(".exe") || lower.ends_with(".rar"))
            {
                status.parts_downloaded += 1;
                status.downloaded_bytes = status.downloaded_bytes.saturating_add(len);
                if lower.contains("part1") && lower.ends_with(".exe") {
                    status.has_part1 = true;
                }
                if let Some(i) = part_idx {
                    part_percents[i] = 100;
                }
            }
        }
    }
    status.part_percents = part_percents;

    status.setup_exe = find_setup_exe(&dir.join("extracted")).or_else(|| find_setup_exe(&dir));
    status
}

/// Strictly verify that an extracted download URL belongs to an official Square Enix HTTPS host.
pub fn is_allowed_square_enix_url(url: &str) -> bool {
    let Some((host, _)) = parse_https_host_and_path(url) else {
        return false;
    };
    const ALLOWED_SUFFIXES: [&str; 3] = [
        "playonline.com",
        "square-enix.com",
        "square-enix-games.com",
    ];
    ALLOWED_SUFFIXES
        .iter()
        .any(|&dom| host == dom || host.ends_with(&format!(".{dom}")))
}

/// Parse official Square Enix `FFXIFullSetup_*.part*.{exe,rar}` links from `install_win.html`.
pub fn parse_official_installer_urls(html: &str, region: Region) -> Vec<InstallerPart> {
    let base_dir = match region {
        Region::Us => "https://www.playonline.com/ff11us/download/media/",
        Region::Eu => "https://www.playonline.com/ff11eu/download/media/",
        Region::Jp => "https://www.playonline.com/ff11/download/media/",
    };

    let mut parts: Vec<InstallerPart> = Vec::new();
    let lower_html = html.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(rel) = lower_html[cursor..].find("href=") {
        let after = cursor + rel + 5;
        let bytes = html.as_bytes();
        if after >= bytes.len() {
            break;
        }
        let quote = bytes[after];
        let (raw_href, next_pos) = if quote == b'"' || quote == b'\'' {
            let start = after + 1;
            let Some(end_rel) = html[start..].find(quote as char) else {
                break;
            };
            (&html[start..start + end_rel], start + end_rel + 1)
        } else {
            let end_rel = html[after..]
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .unwrap_or(html.len() - after);
            (&html[after..after + end_rel], after + end_rel)
        };
        cursor = next_pos;

        let trimmed = raw_href.trim();
        if trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            continue;
        }
        let path_part = trimmed.split(['?', '#']).next().unwrap_or("");
        let filename = path_part.rsplit(['/', '\\']).next().unwrap_or("");
        if !is_valid_ffxi_setup_part_filename(filename) {
            continue;
        }

        let resolved = if trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            format!("https://{rest}")
        } else if trimmed.starts_with("//") {
            format!("https:{trimmed}")
        } else if trimmed.starts_with('/') {
            format!("https://www.playonline.com{trimmed}")
        } else {
            format!("{base_dir}{trimmed}")
        };

        if !is_allowed_square_enix_url(&resolved) {
            continue;
        }
        if !parts
            .iter()
            .any(|p| p.filename.eq_ignore_ascii_case(filename))
        {
            parts.push(InstallerPart {
                filename: filename.to_string(),
                url: resolved,
                size_bytes: None,
            });
        }
    }

    parts.sort_by_key(|p| part_sort_key(&p.filename));
    parts
}

/// Official fallback 5-part URLs matching Square Enix's standard FFXI full Windows setup layout.
pub fn fallback_official_parts(region: Region) -> Vec<InstallerPart> {
    let (seg, code) = match region {
        Region::Us => ("us", "US"),
        Region::Eu => ("eu", "EU"),
        Region::Jp => ("jp", "JP"),
    };
    let exts = ["part1.exe", "part2.rar", "part3.rar", "part4.rar", "part5.rar"];
    exts.into_iter()
        .map(|ext| {
            let filename = format!("FFXIFullSetup_{code}.{ext}");
            let url = format!("https://gdl.square-enix.com/ffxi/download/{seg}/{filename}");
            InstallerPart {
                filename,
                url,
                size_bytes: None,
            }
        })
        .collect()
}

fn part_sort_key(filename: &str) -> (u32, String) {
    let lower = filename.to_ascii_lowercase();
    let num = lower
        .find("part")
        .and_then(|i| {
            let digits: String = lower[i + 4..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse::<u32>().ok()
        })
        .unwrap_or(99);
    (num, lower)
}

/// Recursively locate `FFXISetup.exe` (or `Setup.exe`) up to depth 4 inside `root`.
pub fn find_setup_exe(root: &Path) -> Option<PathBuf> {
    find_named_file_depth(root, "ffxisetup.exe", 4)
        .or_else(|| find_named_file_depth(root, "setup.exe", 3))
}

fn find_named_file_depth(dir: &Path, needle_lower: &str, depth: usize) -> Option<PathBuf> {
    if std::fs::symlink_metadata(dir)
        .ok()
        .is_none_or(|m| m.file_type().is_symlink())
    {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.eq_ignore_ascii_case(needle_lower)
            {
                return Some(path);
            }
        } else if depth > 0 && ft.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_named_file_depth(&sub, needle_lower, depth - 1) {
            return Some(found);
        }
    }
    None
}

/// Format byte sizes (`7.70 GB`, `412 MB`, `840 KB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format remaining download ETA (`~42s left`, `~2m 15s left`, `~1h 05m left`).
fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("~{}h {:02}m left", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("~{}m {:02}s left", secs / 60, secs % 60)
    } else {
        format!("~{}s left", secs.max(1))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RemotePartMeta {
    size_bytes: Option<u64>,
    accepts_ranges: bool,
}

/// Compact crash-safe chunk completion bitmap stored in `<filename>.crystal-state`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChunkState {
    total_size: u64,
    chunk_size: u64,
    done: Vec<bool>,
}

impl ChunkState {
    fn new(total_size: u64, chunk_size: u64) -> Self {
        let count = total_size.div_ceil(chunk_size.max(1)) as usize;
        Self {
            total_size,
            chunk_size: chunk_size.max(1),
            done: vec![false; count],
        }
    }

    fn load_any(path: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(path).ok()?;
        let mut parts = raw.trim().splitn(3, ':');
        let total_size = parts.next()?.parse::<u64>().ok()?;
        let chunk_size = parts.next()?.parse::<u64>().ok()?;
        let bits = parts.next()?;
        if total_size == 0 || total_size > MAX_INSTALLER_PART_BYTES || chunk_size == 0 {
            return None;
        }
        let expected_chunks = total_size.div_ceil(chunk_size) as usize;
        if bits.len() != expected_chunks {
            return None;
        }
        let mut done = Vec::with_capacity(expected_chunks);
        for b in bits.bytes() {
            match b {
                b'1' => done.push(true),
                b'0' => done.push(false),
                _ => return None,
            }
        }
        Some(Self {
            total_size,
            chunk_size,
            done,
        })
    }

    fn load_matching(path: &Path, total_size: u64, chunk_size: u64) -> Option<Self> {
        Self::load_any(path).filter(|s| s.total_size == total_size && s.chunk_size == chunk_size)
    }

    fn save(&self, path: &Path) -> std::io::Result<()> {
        let mut bits = String::with_capacity(self.done.len());
        for &d in &self.done {
            bits.push(if d { '1' } else { '0' });
        }
        let payload = format!("{}:{}:{bits}\n", self.total_size, self.chunk_size);
        let tmp = path.with_extension("crystal-state.tmp");
        std::fs::write(&tmp, payload)?;
        std::fs::rename(&tmp, path)
    }

    fn chunk_range(&self, idx: usize) -> (u64, u64) {
        let start = (idx as u64).saturating_mul(self.chunk_size);
        let end = start
            .saturating_add(self.chunk_size)
            .min(self.total_size)
            .saturating_sub(1);
        (start, end)
    }

    fn chunk_len(&self, idx: usize) -> u64 {
        let (start, end) = self.chunk_range(idx);
        end.saturating_sub(start).saturating_add(1)
    }

    fn completed_bytes(&self) -> u64 {
        self.done
            .iter()
            .enumerate()
            .filter(|&(_, &d)| d)
            .map(|(idx, _)| self.chunk_len(idx))
            .sum()
    }

    fn is_complete(&self) -> bool {
        self.done.iter().all(|&d| d)
    }
}

fn state_path_for_staging(staging_path: &Path) -> PathBuf {
    let name = staging_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let stem = name.strip_suffix(".crystal-part").unwrap_or(&name);
    staging_path.with_file_name(format!("{stem}.crystal-state"))
}

fn write_all_at(file: &std::fs::File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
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
                "failed to write chunk bytes at offset",
            ));
        }
        buf = &buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

struct RangedPartTracker {
    filename: String,
    url: String,
    staging_path: PathBuf,
    state_path: PathBuf,
    final_path: PathBuf,
    state: Mutex<RangedPartInner>,
}

struct RangedPartInner {
    file: Option<Arc<std::fs::File>>,
    chunks: ChunkState,
    finalized: bool,
}

enum DownloadTask {
    RangeChunk {
        tracker: Arc<RangedPartTracker>,
        chunk_idx: usize,
        start: u64,
        end: u64,
    },
    WholePart {
        url: String,
        staging_path: PathBuf,
        final_path: PathBuf,
        expected_size: Option<u64>,
    },
}

struct CoalescedSpan {
    tracker: Arc<RangedPartTracker>,
    chunks: Vec<(usize, u64, u64)>,
}

enum WorkerJob {
    RangeSpan(CoalescedSpan),
    WholePart {
        url: String,
        staging_path: PathBuf,
        final_path: PathBuf,
        expected_size: Option<u64>,
    },
}

/// Choose how many contiguous 16 MiB chunks a worker coalesces into one HTTP/2 range stream:
/// up to 128 MiB when deep in the queue, shrinking to 16 MiB near the end to avoid tail drag.
fn adaptive_span_limit(remaining_after_pop: usize, worker_count: usize) -> usize {
    let w = worker_count.max(1);
    if remaining_after_pop >= w * 4 {
        8
    } else if remaining_after_pop >= w * 2 {
        4
    } else if remaining_after_pop >= w {
        2
    } else {
        1
    }
}

fn pop_coalesced_task(queue: &mut VecDeque<DownloadTask>, worker_count: usize) -> Option<WorkerJob> {
    let first = queue.pop_front()?;
    match first {
        DownloadTask::WholePart {
            url,
            staging_path,
            final_path,
            expected_size,
        } => Some(WorkerJob::WholePart {
            url,
            staging_path,
            final_path,
            expected_size,
        }),
        DownloadTask::RangeChunk {
            tracker,
            chunk_idx,
            start,
            end,
        } => {
            let limit = adaptive_span_limit(queue.len(), worker_count);
            let mut chunks = Vec::with_capacity(limit);
            chunks.push((chunk_idx, start, end));
            let mut cur_end = end;
            while chunks.len() < limit {
                let can_merge = matches!(
                    queue.front(),
                    Some(DownloadTask::RangeChunk {
                        tracker: next_tracker,
                        start: next_start,
                        ..
                    }) if Arc::ptr_eq(next_tracker, &tracker)
                        && *next_start == cur_end.saturating_add(1)
                );
                if !can_merge {
                    break;
                }
                if let Some(DownloadTask::RangeChunk {
                    chunk_idx: next_idx,
                    start: next_start,
                    end: next_end,
                    ..
                }) = queue.pop_front()
                {
                    chunks.push((next_idx, next_start, next_end));
                    cur_end = next_end;
                }
            }
            Some(WorkerJob::RangeSpan(CoalescedSpan { tracker, chunks }))
        }
    }
}

/// Step 1: Resolve official Square Enix parts and download them with up to 16 parallel HTTP range
/// streams, zero-copy offset writes, automatic crash-safe resume, and live MB/s + ETA telemetry.
pub fn run_download_official_installer(
    region: Region,
    custom_installer_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<PathBuf, InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    std::fs::create_dir_all(&dir)?;

    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Resolving,
            active: true,
            percent: 0,
            step: format!("Checking official Square Enix {} download links…", region.label()),
            detail: official_download_page_url(region).into(),
            parts_done: 0,
            parts_total: 5,
            bytes_done: 0,
            bytes_total: ESTIMATED_TOTAL_BYTES,
            part_percents: Vec::new(),
            rescan_installs: false,
        },
    );

    let mut parts = match fetch_page_html(official_download_page_url(region)) {
        Ok(html) => {
            let parsed = parse_official_installer_urls(&html, region);
            if parsed.is_empty() {
                fallback_official_parts(region)
            } else {
                parsed
            }
        }
        Err(_) => fallback_official_parts(region),
    };

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(region, &tx, 0, parts.len());
        return Err(InstallerError::Cancelled);
    }

    // Parallel HEAD probes across all parts simultaneously (~150 ms instead of sequential round-trips)
    let metas: Vec<RemotePartMeta> = std::thread::scope(|s| {
        let handles: Vec<_> = parts
            .iter()
            .map(|p| {
                let url = p.url.as_str();
                s.spawn(move || probe_remote_meta(url))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(region, &tx, 0, parts.len());
        return Err(InstallerError::Cancelled);
    }

    let mut probed_total = 0u64;
    let mut all_known = true;
    for (part, meta) in parts.iter_mut().zip(&metas) {
        match meta.size_bytes {
            Some(sz) if sz > 0 && sz <= MAX_INSTALLER_PART_BYTES => {
                part.size_bytes = Some(sz);
                probed_total = probed_total.saturating_add(sz);
            }
            _ => all_known = false,
        }
    }
    let total_bytes = if all_known && probed_total > 0 {
        probed_total
    } else {
        probed_total.max(ESTIMATED_TOTAL_BYTES)
    };
    let parts_total = parts.len();

    enum PartProgressSource {
        Done,
        Ranged(Arc<RangedPartTracker>),
        Whole { staging: PathBuf, final_path: PathBuf, expected: u64 },
    }
    let mut part_sources: Vec<PartProgressSource> = Vec::with_capacity(parts_total);

    let mut initial_done_bytes = 0u64;
    let mut initial_parts_done = 0usize;
    let mut queue = VecDeque::<DownloadTask>::new();

    for (part, meta) in parts.iter().zip(&metas) {
        if !is_valid_ffxi_setup_part_filename(&part.filename)
            || !is_allowed_square_enix_url(&part.url)
        {
            return Err(InstallerError::Network(format!(
                "refused unsafe installer part entry: {} ({})",
                part.filename, part.url
            )));
        }
        let final_path = dir.join(&part.filename);
        let staging_path = dir.join(format!("{}.crystal-part", part.filename));
        let state_path = state_path_for_staging(&staging_path);

        // Skip already-completed parts whose size matches the server
        if let Ok(m) = std::fs::symlink_metadata(&final_path)
            && !m.file_type().is_symlink()
            && m.is_file()
            && m.len() > 0
            && part.size_bytes.is_none_or(|exp| m.len() == exp)
        {
            initial_done_bytes = initial_done_bytes.saturating_add(m.len());
            initial_parts_done += 1;
            let _ = std::fs::remove_file(&state_path);
            part_sources.push(PartProgressSource::Done);
            continue;
        }

        if let Some(size) = part.size_bytes
            && size <= MAX_INSTALLER_PART_BYTES
            && meta.accepts_ranges
            && size >= MIN_RANGED_FILE_BYTES
        {
            let existing_staging_len = std::fs::metadata(&staging_path)
                .map(|m| m.len())
                .unwrap_or(0);
            let chunks = if existing_staging_len == size
                && let Some(saved) =
                    ChunkState::load_matching(&state_path, size, RANGE_CHUNK_BYTES)
            {
                saved
            } else {
                let mut fresh = ChunkState::new(size, RANGE_CHUNK_BYTES);
                // Preserve completed prefix chunks if upgrading a legacy sequential `.crystal-part`
                if !state_path.exists() && existing_staging_len > 0 && existing_staging_len <= size
                {
                    let full_prefix = (existing_staging_len / RANGE_CHUNK_BYTES) as usize;
                    for slot in fresh.done.iter_mut().take(full_prefix) {
                        *slot = true;
                    }
                }
                fresh
            };

            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&staging_path)?;
            if file.metadata()?.len() != size {
                file.set_len(size)?;
            }
            chunks.save(&state_path)?;

            if chunks.is_complete() {
                drop(file);
                std::fs::rename(&staging_path, &final_path)?;
                let _ = std::fs::remove_file(&state_path);
                initial_done_bytes = initial_done_bytes.saturating_add(size);
                initial_parts_done += 1;
                part_sources.push(PartProgressSource::Done);
                continue;
            }

            initial_done_bytes = initial_done_bytes.saturating_add(chunks.completed_bytes());
            let pending_indices: Vec<(usize, u64, u64)> = chunks
                .done
                .iter()
                .enumerate()
                .filter(|&(_, &d)| !d)
                .map(|(idx, _)| {
                    let (start, end) = chunks.chunk_range(idx);
                    (idx, start, end)
                })
                .collect();

            let tracker = Arc::new(RangedPartTracker {
                filename: part.filename.clone(),
                url: part.url.clone(),
                staging_path,
                state_path,
                final_path,
                state: Mutex::new(RangedPartInner {
                    file: Some(Arc::new(file)),
                    chunks,
                    finalized: false,
                }),
            });
            part_sources.push(PartProgressSource::Ranged(Arc::clone(&tracker)));

            for (chunk_idx, start, end) in pending_indices {
                queue.push_back(DownloadTask::RangeChunk {
                    tracker: Arc::clone(&tracker),
                    chunk_idx,
                    start,
                    end,
                });
            }
        } else {
            // Fallback for servers without Content-Length / Accept-Ranges: parallel whole-file stream
            let existing_len = std::fs::metadata(&staging_path)
                .map(|m| m.len())
                .unwrap_or(0);
            initial_done_bytes = initial_done_bytes.saturating_add(existing_len);
            part_sources.push(PartProgressSource::Whole {
                staging: staging_path.clone(),
                final_path: final_path.clone(),
                expected: part.size_bytes.unwrap_or(ESTIMATED_TOTAL_BYTES / parts_total.max(1) as u64),
            });
            queue.push_back(DownloadTask::WholePart {
                url: part.url.clone(),
                staging_path,
                final_path,
                expected_size: part.size_bytes,
            });
        }
    }

    if queue.is_empty() {
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Completed,
                active: false,
                percent: 100,
                step: format!("All {parts_total} official installer files verified"),
                detail: format!(
                    "{} ready in {} — proceed to Step 2 (Extract)",
                    format_bytes(initial_done_bytes),
                    dir.display()
                ),
                parts_done: initial_parts_done,
                parts_total,
                bytes_done: initial_done_bytes,
                bytes_total: initial_done_bytes,
                rescan_installs: false,
                part_percents: vec![100; parts_total],
            },
        );
        return Ok(dir);
    }

    let worker_count = queue.len().clamp(1, MAX_PARALLEL_STREAMS);
    let queue = Mutex::new(queue);
    let bytes_done = AtomicU64::new(initial_done_bytes);
    let parts_done = AtomicUsize::new(initial_parts_done);
    let active_streams = AtomicUsize::new(0);
    let workers_alive = AtomicUsize::new(worker_count);
    let abort_flag = AtomicBool::new(false);
    let first_err: Mutex<Option<InstallerError>> = Mutex::new(None);
    let active_label: Mutex<String> = Mutex::new(
        parts
            .first()
            .map(|p| p.filename.clone())
            .unwrap_or_default(),
    );

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            let queue_ref = &queue;
            let bytes_ref = &bytes_done;
            let parts_ref = &parts_done;
            let streams_ref = &active_streams;
            let alive_ref = &workers_alive;
            let abort_ref = &abort_flag;
            let cancel_ref = &cancel;
            let err_ref = &first_err;
            let label_ref = &active_label;

            s.spawn(move || {
                let mut transport = RangeTransport::new();
                loop {
                    if cancel_ref.load(Ordering::Acquire) || abort_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let job = queue_ref
                        .lock()
                        .ok()
                        .and_then(|mut q| pop_coalesced_task(&mut q, worker_count));
                    let Some(job) = job else {
                        break;
                    };

                    streams_ref.fetch_add(1, Ordering::Relaxed);
                    let res = match job {
                        WorkerJob::RangeSpan(span) => {
                            if let Ok(mut lbl) = label_ref.lock() {
                                *lbl = span.tracker.filename.clone();
                            }
                            run_ranged_span_task(
                                &span,
                                &mut transport,
                                bytes_ref,
                                parts_ref,
                                cancel_ref,
                                abort_ref,
                            )
                        }
                        WorkerJob::WholePart {
                            url,
                            staging_path,
                            final_path,
                            expected_size,
                        } => {
                            if let Some(name) = final_path.file_name().and_then(|n| n.to_str())
                                && let Ok(mut lbl) = label_ref.lock()
                            {
                                *lbl = name.to_string();
                            }
                            run_whole_part_task(
                                &url,
                                &staging_path,
                                &final_path,
                                expected_size,
                                bytes_ref,
                                parts_ref,
                                cancel_ref,
                            )
                        }
                    };
                    streams_ref.fetch_sub(1, Ordering::Relaxed);

                    if let Err(err) = res {
                        abort_ref.store(true, Ordering::Release);
                        if let Ok(mut slot) = err_ref.lock()
                            && slot.is_none()
                        {
                            *slot = Some(err);
                        }
                        break;
                    }
                }
                alive_ref.fetch_sub(1, Ordering::Release);
            });
        }

        // Smooth rolling 2-second throughput & ETA telemetry loop on caller thread
        let mut samples: VecDeque<(Instant, u64)> = VecDeque::with_capacity(16);
        let now0 = Instant::now();
        samples.push_back((now0, initial_done_bytes));

        while workers_alive.load(Ordering::Acquire) > 0 {
            let now = Instant::now();
            let cur_bytes = bytes_done.load(Ordering::Relaxed);
            samples.push_back((now, cur_bytes));
            while samples.len() > 2
                && samples
                    .front()
                    .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(2))
            {
                samples.pop_front();
            }
            let bps = if let Some(&(t0, b0)) = samples.front() {
                let dt = now.duration_since(t0).as_secs_f64();
                if dt >= 0.25 {
                    ((cur_bytes.saturating_sub(b0) as f64) / dt).round() as u64
                } else {
                    0
                }
            } else {
                0
            };

            let p_done = parts_done.load(Ordering::Relaxed);
            let streams = active_streams.load(Ordering::Relaxed);
            let pct = ((cur_bytes.saturating_mul(100)) / total_bytes.max(1)).min(99) as u8;
            let speed_part = if bps > 0 {
                let rem = total_bytes.saturating_sub(cur_bytes);
                let eta = format_eta(rem / bps.max(1));
                format!(" · {}/s · {eta}", format_bytes(bps))
            } else {
                String::new()
            };
            let stream_part = if streams > 1 {
                format!(" · {streams} streams")
            } else {
                String::new()
            };
            let cur_name = active_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let part_percents: Vec<u8> = part_sources
                .iter()
                .map(|src| match src {
                    PartProgressSource::Done => 100,
                    PartProgressSource::Ranged(t) => t
                        .state
                        .lock()
                        .map(|g| {
                            if g.finalized {
                                100
                            } else {
                                ((g.chunks.completed_bytes().saturating_mul(100))
                                    / g.chunks.total_size.max(1))
                                .min(99) as u8
                            }
                        })
                        .unwrap_or(0),
                    PartProgressSource::Whole {
                        staging,
                        final_path,
                        expected,
                    } => {
                        if final_path.is_file() {
                            100
                        } else {
                            let len = std::fs::metadata(staging).map(|m| m.len()).unwrap_or(0);
                            ((len.saturating_mul(100)) / (*expected).max(1)).min(99) as u8
                        }
                    }
                })
                .collect();

            InstallJobProgress::emit(
                &tx,
                InstallJobProgress {
                    region,
                    stage: InstallStage::Downloading,
                    active: true,
                    percent: pct,
                    step: format!(
                        "Downloading ({p_done}/{parts_total} complete) — {cur_name}"
                    ),
                    detail: format!(
                        "{} / {}{speed_part}{stream_part}",
                        format_bytes(cur_bytes),
                        format_bytes(total_bytes)
                    ),
                    parts_done: p_done,
                    parts_total,
                    bytes_done: cur_bytes,
                    bytes_total: total_bytes,
                    rescan_installs: false,
                    part_percents,
                },
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    });

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(
            region,
            &tx,
            parts_done.load(Ordering::Relaxed),
            parts_total,
        );
        return Err(InstallerError::Cancelled);
    }

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }

    let final_bytes = bytes_done.load(Ordering::Relaxed);
    let final_parts = parts_done.load(Ordering::Relaxed);
    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Completed,
            active: false,
            percent: 100,
            step: format!("Downloaded all {parts_total} official installer files"),
            detail: format!(
                "{} saved to {} — ready for Step 2 (Extract)",
                format_bytes(final_bytes),
                dir.display()
            ),
            parts_done: final_parts,
            parts_total,
            bytes_done: final_bytes,
            bytes_total: final_bytes,
            rescan_installs: false,
            part_percents: vec![100; parts_total],
        },
    );

    Ok(dir)
}

fn run_ranged_span_task(
    span: &CoalescedSpan,
    transport: &mut RangeTransport,
    bytes_done: &AtomicU64,
    parts_done: &AtomicUsize,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
) -> Result<(), InstallerError> {
    let tracker = &span.tracker;
    let file = {
        let guard = tracker
            .state
            .lock()
            .map_err(|_| InstallerError::Network("part tracker poisoned".into()))?;
        guard
            .file
            .clone()
            .ok_or_else(|| InstallerError::Network("staging file already closed".into()))?
    };

    let mut next_uncommitted = 0usize;
    let mut stalled_attempts = 0usize;
    let mut last_err = None;

    while next_uncommitted < span.chunks.len() {
        if cancel.load(Ordering::Acquire) {
            drop(file);
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            drop(file);
            return Ok(());
        }

        let sub_start = span.chunks[next_uncommitted].1;
        let sub_end = span.chunks.last().map(|c| c.2).unwrap_or(sub_start);
        let expected_len = sub_end.saturating_sub(sub_start).saturating_add(1);
        let mut written_this_try = 0u64;
        let mut committed_this_try = 0u64;

        let res = download_range_chunk(
            transport,
            &tracker.url,
            sub_start,
            sub_end,
            cancel,
            abort_flag,
            |buf| {
                let remaining = expected_len.saturating_sub(written_this_try);
                if buf.len() as u64 > remaining {
                    return Err(InstallerError::Network(format!(
                        "server returned more bytes than requested range {sub_start}-{sub_end}"
                    )));
                }
                let write_offset = sub_start.saturating_add(written_this_try);
                write_all_at(&file, buf, write_offset)?;
                let n = buf.len() as u64;
                written_this_try = written_this_try.saturating_add(n);
                bytes_done.fetch_add(n, Ordering::Relaxed);

                // Commit each completed 16 MiB chunk immediately for fine-grained resume safety.
                let abs_end = sub_start.saturating_add(written_this_try);
                let mut newly_done = Vec::new();
                while next_uncommitted < span.chunks.len() {
                    let (c_idx, c_start, c_end) = span.chunks[next_uncommitted];
                    if abs_end >= c_end.saturating_add(1) {
                        newly_done.push(c_idx);
                        committed_this_try = committed_this_try
                            .saturating_add(c_end.saturating_sub(c_start).saturating_add(1));
                        next_uncommitted += 1;
                    } else {
                        break;
                    }
                }
                if !newly_done.is_empty()
                    && let Ok(mut guard) = tracker.state.lock()
                {
                    for c_idx in newly_done {
                        guard.chunks.done[c_idx] = true;
                    }
                    let _ = guard.chunks.save(&tracker.state_path);
                }
                Ok(())
            },
        );

        let rollback = written_this_try.saturating_sub(committed_this_try);
        match res {
            Ok(()) if written_this_try == expected_len => {
                last_err = None;
                break;
            }
            Ok(()) if abort_flag.load(Ordering::Acquire) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                drop(file);
                return Ok(());
            }
            Ok(()) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                last_err = Some(InstallerError::Network(format!(
                    "short range read ({written_this_try}/{expected_len} bytes) for {}",
                    tracker.filename
                )));
            }
            Err(InstallerError::Cancelled) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                drop(file);
                return Err(InstallerError::Cancelled);
            }
            Err(err) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                last_err = Some(err);
            }
        }

        if committed_this_try > 0 {
            stalled_attempts = 0;
        } else {
            stalled_attempts += 1;
            if stalled_attempts >= MAX_CHUNK_ATTEMPTS {
                break;
            }
        }

        if !cancel.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(300 * (stalled_attempts.max(1) as u64)));
        }
    }

    // Release our Arc<File> before acquiring the finalize lock so the last finished chunk closes
    // the OS handle before renaming (required on Windows to prevent ERROR_SHARING_VIOLATION).
    drop(file);

    if next_uncommitted < span.chunks.len()
        && let Some(err) = last_err
    {
        return Err(err);
    }

    let should_finalize = {
        let mut guard = tracker
            .state
            .lock()
            .map_err(|_| InstallerError::Network("part tracker poisoned".into()))?;
        if !guard.finalized && guard.chunks.is_complete() {
            guard.finalized = true;
            guard.file = None;
            true
        } else {
            false
        }
    };

    if should_finalize {
        if let Ok(meta) = std::fs::symlink_metadata(&tracker.final_path)
            && meta.file_type().is_symlink()
        {
            return Err(InstallerError::Extract(format!(
                "refusing to overwrite symbolic link at {}",
                tracker.final_path.display()
            )));
        }
        crate::util::rename_with_retry(&tracker.staging_path, &tracker.final_path)?;
        let _ = std::fs::remove_file(&tracker.state_path);
        parts_done.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

fn run_whole_part_task(
    url: &str,
    staging_path: &Path,
    final_path: &Path,
    expected_size: Option<u64>,
    bytes_done: &AtomicU64,
    parts_done: &AtomicUsize,
    cancel: &AtomicBool,
) -> Result<(), InstallerError> {
    let mut reported = std::fs::metadata(staging_path).map(|m| m.len()).unwrap_or(0);
    let final_len = download_file_resumable(url, staging_path, expected_size, cancel, |cur, _| {
        if cur != reported {
            if cur > reported {
                bytes_done.fetch_add(cur - reported, Ordering::Relaxed);
            } else {
                bytes_done.fetch_sub(reported - cur, Ordering::Relaxed);
            }
            reported = cur;
        }
    })?;
    if final_len > reported {
        bytes_done.fetch_add(final_len - reported, Ordering::Relaxed);
    }
    if let Ok(meta) = std::fs::symlink_metadata(final_path)
        && meta.file_type().is_symlink()
    {
        return Err(InstallerError::Extract(format!(
            "refusing to overwrite symbolic link at {}",
            final_path.display()
        )));
    }
    crate::util::rename_with_retry(staging_path, final_path)?;
    parts_done.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Step 2: Extract downloaded multi-part WinRAR SFX archive (`part1.exe` + `part2..N.rar`).
///
/// Automatically tries native extractors in priority order (`unrar` -> `unar` -> `7z -trar` ->
/// `7z` -> Proton/Wine SFX on Linux; `UnRAR` -> `7z -trar` -> native SFX on Windows), captures
/// stderr/stdout diagnostics, and verifies `FFXISetup.exe` before succeeding.
pub fn run_extract_official_installer(
    region: Region,
    custom_installer_dir: Option<&str>,
    custom_prefix_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<PathBuf, InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    let part1 = find_part1_exe(&dir)
        .ok_or_else(|| InstallerError::MissingArchive(dir.display().to_string()))?;
    reject_if_symlink(&part1)?;
    if !has_valid_pe32_header(&part1) || !pe_has_authenticode_cert_table(&part1) {
        return Err(InstallerError::Extract(format!(
            "{} is not a valid signed Square Enix installer archive — re-download Step 1",
            part1.display()
        )));
    }
    #[cfg(target_os = "windows")]
    let _part1_lock = {
        let lock = crate::util::open_locked_share_read(&part1)?;
        crate::util::verify_authenticode(&part1, false).map_err(InstallerError::Extract)?;
        lock
    };

    let extract_dir = dir.join("extracted");
    if extract_dir.exists() {
        reject_if_symlink(&extract_dir)?;
    }
    std::fs::create_dir_all(&extract_dir)?;

    let candidates =
        build_extractor_candidates(region, &part1, &dir, &extract_dir, custom_prefix_dir);
    if candidates.is_empty() {
        return Err(InstallerError::Extract(
            "no archive extractor (unrar, unar, 7z) or Wine/Proton runner found on PATH".into(),
        ));
    }

    let archive_bytes: u64 = std::fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            (name.starts_with("ffxifullsetup")
                && (name.ends_with(".exe") || name.ends_with(".rar")))
            .then(|| e.metadata().ok().map(|m| m.len()))
            .flatten()
        })
        .sum::<u64>()
        .max(1);

    let mut failures: Vec<String> = Vec::new();
    let mut tick_pct = 5u8;

    for candidate in candidates {
        if cancel.load(Ordering::Acquire) {
            emit_cancelled(region, &tx, 0, 1);
            return Err(InstallerError::Cancelled);
        }

        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Extracting,
                active: true,
                percent: tick_pct,
                step: format!(
                    "Extracting {} via {}…",
                    part1.file_name().unwrap_or_default().to_string_lossy(),
                    candidate.label
                ),
                detail: format!("Target folder: {}", extract_dir.display()),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: archive_bytes,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );

        match run_extractor_candidate(
            candidate,
            region,
            &extract_dir,
            archive_bytes,
            &cancel,
            &tx,
            &mut tick_pct,
        ) {
            Ok(()) => {
                if let Err(sym_err) = reject_symlinks_in_tree(&extract_dir) {
                    let _ = std::fs::remove_dir_all(&extract_dir);
                    return Err(sym_err);
                }
                if let Some(setup_exe) =
                    find_setup_exe(&extract_dir).or_else(|| find_setup_exe(&dir))
                {
                    InstallJobProgress::emit(
                        &tx,
                        InstallJobProgress {
                            region,
                            stage: InstallStage::Completed,
                            active: false,
                            percent: 100,
                            step: "Extraction complete".into(),
                            detail: format!(
                                "Ready: {} — proceed to Step 3 (Run setup)",
                                setup_exe.display()
                            ),
                            parts_done: 1,
                            parts_total: 1,
                            bytes_done: 0,
                            bytes_total: 0,
                            rescan_installs: false,
                            part_percents: Vec::new(),
                        },
                    );
                    return Ok(setup_exe);
                }
                failures.push(
                    "extractor finished without producing FFXISetup.exe (likely unpacked PE stub only)"
                        .into(),
                );
            }
            Err(InstallerError::Cancelled) => {
                emit_cancelled(region, &tx, 0, 1);
                return Err(InstallerError::Cancelled);
            }
            Err(err) => {
                failures.push(err.to_string());
            }
        }
    }

    let summary = failures.join(" | ");
    #[cfg(not(target_os = "windows"))]
    let hint = if find_on_path("unrar").is_none() {
        " — install `unrar` (e.g. `sudo pacman -S unrar`) for fastest native extraction"
    } else {
        ""
    };
    #[cfg(target_os = "windows")]
    let hint = "";

    Err(InstallerError::Extract(format!("{summary}{hint}")))
}

struct ExtractorCandidate {
    label: &'static str,
    cmd: std::process::Command,
}

fn dir_size_bytes(root: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        } else if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        }
    }
    total
}

fn run_extractor_candidate(
    mut candidate: ExtractorCandidate,
    region: Region,
    extract_dir: &Path,
    archive_bytes: u64,
    cancel: &AtomicBool,
    tx: &Sender<InstallJobProgress>,
    tick_pct: &mut u8,
) -> Result<(), InstallerError> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    candidate
        .cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = candidate
        .cmd
        .spawn()
        .map_err(|e| InstallerError::Extract(format!("{}: {e}", candidate.label)))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let tail_out: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));
    let tail_err: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));

    let drain_pipe = |pipe: Option<Box<dyn std::io::Read + Send>>,
                      sink: Arc<Mutex<VecDeque<String>>>| {
        std::thread::spawn(move || {
            let Some(pipe) = pipe else { return };
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let clean = line.trim();
                if clean.is_empty() {
                    continue;
                }
                if let Ok(mut q) = sink.lock() {
                    if q.len() >= 8 {
                        q.pop_front();
                    }
                    q.push_back(clean.chars().take(180).collect());
                }
            }
        });
    };

    // Intentionally detached: Wine/Proton `wineserver` can inherit stdout/stderr FDs after the
    // child exits, so `.join()` on pipe readers would hang forever.
    drain_pipe(
        stdout_pipe.map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        Arc::clone(&tail_out),
    );
    drain_pipe(
        stderr_pipe.map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        Arc::clone(&tail_err),
    );

    let status = loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let unpacked = dir_size_bytes(extract_dir);
        let pct = if unpacked > 0 {
            ((unpacked.saturating_mul(100)) / archive_bytes).clamp(5, 98) as u8
        } else {
            *tick_pct = (*tick_pct + 2).min(92);
            *tick_pct
        };
        *tick_pct = (*tick_pct).max(pct);
        let detail = if unpacked > 0 {
            format!(
                "{} / {} unpacked to {}",
                format_bytes(unpacked),
                format_bytes(archive_bytes),
                extract_dir.display()
            )
        } else {
            extract_dir.display().to_string()
        };
        InstallJobProgress::emit(
            tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Extracting,
                active: true,
                percent: pct,
                step: format!("Unpacking archive via {}…", candidate.label),
                detail,
                parts_done: 0,
                parts_total: 1,
                bytes_done: unpacked,
                bytes_total: archive_bytes,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        std::thread::sleep(Duration::from_millis(350));
    };

    // Brief grace window so any final stderr line flushes into tail_err without blocking on wineserver
    std::thread::sleep(Duration::from_millis(80));

    if status.success() {
        return Ok(());
    }

    let detail = tail_err
        .lock()
        .ok()
        .and_then(|q| q.back().cloned())
        .or_else(|| tail_out.lock().ok().and_then(|q| q.back().cloned()))
        .unwrap_or_else(|| format!("exited with {status}"));
    Err(InstallerError::Extract(format!(
        "{} ({status}): {detail}",
        candidate.label
    )))
}

/// Step 3: Launch official `FFXISetup.exe` (natively on Windows with UAC elevation via
/// `ShellExecuteExW`, or inside a DXVK-ready Proton/Wine prefix on Linux) and trigger automatic
/// installation discovery upon completion.
///
/// If all archive parts are already downloaded (`part1.exe` present) but not yet extracted,
/// automatically runs Step 2 (`run_extract_official_installer`) first so Step 3 never dead-ends.
pub fn run_official_setup(
    region: Region,
    custom_installer_dir: Option<&str>,
    custom_prefix_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<(), InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    let setup_exe = if let Some(found) =
        find_setup_exe(&dir.join("extracted")).or_else(|| find_setup_exe(&dir))
    {
        found
    } else if find_part1_exe(&dir).is_some() {
        run_extract_official_installer(
            region,
            custom_installer_dir,
            custom_prefix_dir,
            cancel,
            tx.clone(),
        )?
    } else {
        return Err(InstallerError::MissingSetupExe(dir.display().to_string()));
    };
    reject_if_symlink(&setup_exe)?;
    if !has_valid_pe32_header(&setup_exe) {
        return Err(InstallerError::Setup(format!(
            "Refused invalid 32-bit PE setup executable at {}",
            setup_exe.display()
        )));
    }
    let setup_dir = setup_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.clone());

    #[cfg(target_os = "windows")]
    let summary = {
        let _ = custom_prefix_dir;
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::RunningSetup,
                active: true,
                percent: 60,
                step: "Official PlayOnline & FFXI setup running…".into(),
                detail: "Approve the UAC prompt, then select PlayOnline Viewer and FINAL FANTASY XI."
                    .into(),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        let code = run_elevated_windows_setup(&setup_exe, &setup_dir, &dir)?;
        if code == 0 {
            "Setup finished — scanning installed PlayOnline & FFXI paths…".to_string()
        } else {
            format!("Setup exited (code {code}) — scanning for detected files…")
        }
    };

    #[cfg(not(target_os = "windows"))]
    let summary = {
        let prefix = resolve_linux_prefix_dir(region, custom_prefix_dir)
            .ok_or_else(|| InstallerError::Setup("could not determine Linux prefix path".into()))?;
        std::fs::create_dir_all(&prefix)?;
        let mut cmd = crate::runner::build_linux_compat_command(
            &setup_exe,
            Some(&prefix),
            None,
            crystal_ipc::GraphicsWrapper::DxvkD3d8,
            false,
        )
        .map_err(|e| InstallerError::Setup(e.to_string()))?;
        cmd.current_dir(&setup_dir);
        let mut child = cmd
            .spawn()
            .map_err(|e| InstallerError::Setup(e.to_string()))?;
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::RunningSetup,
                active: true,
                percent: 60,
                step: "Official PlayOnline & FFXI setup running…".into(),
                detail: format!(
                    "Running FFXISetup.exe inside DXVK prefix {}…",
                    prefix.display()
                ),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        let status = child.wait()?;
        if status.success() {
            "Setup finished — scanning installed PlayOnline & FFXI paths…".to_string()
        } else {
            format!("Setup exited ({status}) — scanning for detected files…")
        }
    };

    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Completed,
            active: false,
            percent: 100,
            step: "Official setup completed".into(),
            detail: summary,
            parts_done: 1,
            parts_total: 1,
            bytes_done: 0,
            bytes_total: 0,
            rescan_installs: true,
            part_percents: Vec::new(),
        },
    );

    Ok(())
}

/// Launch a UAC-requiring Windows installer (`FFXISetup.exe` has `level="requireAdministrator"`)
/// via `ShellExecuteExW("runas")` and wait for the elevated setup process to exit.
#[cfg(target_os = "windows")]
fn run_elevated_windows_setup(
    exe: &Path,
    work_dir: &Path,
    installer_dir: &Path,
) -> Result<u32, InstallerError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    // Hold a share-read-only lock across Authenticode verification and elevation handoff so the
    // binary cannot be swapped or mutated between verification and UAC execution.
    let _setup_lock = crate::util::open_locked_share_read(exe)?;
    let _part1_lock = if pe_has_authenticode_cert_table(exe) {
        crate::util::verify_authenticode(exe, false).map_err(InstallerError::Setup)?;
        None
    } else if let Some(part1) = find_part1_exe(installer_dir) {
        let p1_lock = crate::util::open_locked_share_read(&part1)?;
        crate::util::verify_authenticode(&part1, false).map_err(InstallerError::Setup)?;
        Some(p1_lock)
    } else {
        return Err(InstallerError::Setup(
            "Refused unsigned FFXISetup.exe without verified Square Enix part1.exe archive".into(),
        ));
    };

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut c_void,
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
        h_icon_or_monitor: *mut c_void,
        h_process: *mut c_void,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    fn to_wide_nul(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let verb = to_wide_nul(std::ffi::OsStr::new("runas"));
    let file = to_wide_nul(exe.as_os_str());
    let dir = to_wide_nul(work_dir.as_os_str());

    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: std::ptr::null(),
        lp_directory: dir.as_ptr(),
        n_show: SW_SHOWNORMAL,
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };

    unsafe {
        let com_hr = CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let ok = ShellExecuteExW(&mut info);
        if com_hr >= 0 {
            CoUninitialize();
        }
        if ok == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err(InstallerError::Setup(
                    "Setup cancelled at Windows UAC prompt.".into(),
                ));
            }
            return Err(InstallerError::Setup(format!(
                "ShellExecuteExW failed (win32 error {err})"
            )));
        }
        let mut exit_code = 0u32;
        if !info.h_process.is_null() {
            WaitForSingleObject(info.h_process, INFINITE);
            GetExitCodeProcess(info.h_process, &mut exit_code);
            CloseHandle(info.h_process);
        }
        Ok(exit_code)
    }
}

fn find_part1_exe(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("ffxifullsetup")
                && lower.contains("part1")
                && lower.ends_with(".exe")
            {
                return Some(p);
            }
        }
    }
    None
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        for dir in [
            "/run/current-system/sw/bin",
            "/nix/var/nix/profiles/default/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
        ] {
            let cand = Path::new(dir).join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn build_extractor_candidates(
    region: Region,
    part1: &Path,
    archive_dir: &Path,
    extract_dir: &Path,
    custom_prefix_dir: Option<&str>,
) -> Vec<ExtractorCandidate> {
    use std::process::Command;

    let mut out = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(unrar) = find_on_path("unrar") {
            let mut dest = extract_dir.to_string_lossy().into_owned();
            if !dest.ends_with('/') {
                dest.push('/');
            }
            let mut cmd = Command::new(unrar);
            cmd.args(["x", "-o+", "-y"])
                .arg(part1)
                .arg(dest)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "unrar",
                cmd,
            });
        }
        if let Some(unar) = find_on_path("unar") {
            let mut cmd = Command::new(unar);
            cmd.args(["-f", "-o"])
                .arg(extract_dir)
                .arg(part1)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate { label: "unar", cmd });
        }
        for sevenz in ["7z", "7zz"] {
            if let Some(bin) = find_on_path(sevenz) {
                // Force `-trar` first so 7-Zip skips the PE .exe stub and reads the WinRAR SFX payload
                let mut cmd_rar = Command::new(&bin);
                cmd_rar
                    .args(["x", "-y", "-trar", &format!("-o{}", extract_dir.display())])
                    .arg(part1)
                    .current_dir(archive_dir);
                out.push(ExtractorCandidate {
                    label: "7z (rar)",
                    cmd: cmd_rar,
                });

                let mut cmd_auto = Command::new(bin);
                cmd_auto
                    .args(["x", "-y", &format!("-o{}", extract_dir.display())])
                    .arg(part1)
                    .current_dir(archive_dir);
                out.push(ExtractorCandidate {
                    label: "7z",
                    cmd: cmd_auto,
                });
                break;
            }
        }
        // Fallback: execute the official WinRAR SFX self-extractor natively through Proton / Wine
        let prefix = resolve_linux_prefix_dir(region, custom_prefix_dir);
        if let Some(ref pfx) = prefix {
            let _ = std::fs::create_dir_all(pfx);
        }
        if let Ok(mut cmd) = crate::runner::build_linux_compat_command(
            part1,
            prefix.as_deref(),
            None,
            crystal_ipc::GraphicsWrapper::Native,
            false,
        ) {
            let pfx_str = prefix.as_deref().map(|p| p.to_string_lossy());
            let wine_dest = crate::runner::linux_path_to_wine(
                &extract_dir.to_string_lossy(),
                pfx_str.as_deref(),
            );
            cmd.args(["-s", "-y", &format!("-d{wine_dest}")])
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "Proton/Wine SFX",
                cmd,
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let _ = (region, custom_prefix_dir);
        let unrar_bin = find_on_path("UnRAR.exe").or_else(|| {
            [
                r"C:\Program Files\WinRAR\UnRAR.exe",
                r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        });
        if let Some(unrar) = unrar_bin {
            let mut dest = extract_dir.to_string_lossy().into_owned();
            if !dest.ends_with('\\') {
                dest.push('\\');
            }
            let mut cmd = Command::new(unrar);
            cmd.creation_flags(CREATE_NO_WINDOW)
                .args(["x", "-o+", "-y"])
                .arg(part1)
                .arg(dest)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "UnRAR",
                cmd,
            });
        }
        let sevenz_bin = ["7z.exe", "7zz.exe"]
            .into_iter()
            .find_map(find_on_path)
            .or_else(|| {
                [
                    r"C:\Program Files\7-Zip\7z.exe",
                    r"C:\Program Files (x86)\7-Zip\7z.exe",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
            });
        if let Some(bin) = sevenz_bin {
            let mut cmd_rar = Command::new(&bin);
            cmd_rar
                .creation_flags(CREATE_NO_WINDOW)
                .args(["x", "-y", "-trar", &format!("-o{}", extract_dir.display())])
                .arg(part1)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "7z (rar)",
                cmd: cmd_rar,
            });
        }
        // Native WinRAR SFX self-extractor fallback.
        let mut sfx = Command::new(part1);
        sfx.creation_flags(CREATE_NO_WINDOW)
            .args(["-s", "-y", &format!("-d{}", extract_dir.display())])
            .current_dir(archive_dir);
        out.push(ExtractorCandidate {
            label: "WinRAR SFX",
            cmd: sfx,
        });
    }

    out
}

fn emit_cancelled(region: Region, tx: &Sender<InstallJobProgress>, done: usize, total: usize) {
    InstallJobProgress::emit(
        tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Cancelled,
            active: false,
            percent: 0,
            step: "Cancelled".into(),
            detail: "Partial files kept so you can resume anytime.".into(),
            parts_done: done,
            parts_total: total,
            bytes_done: 0,
            bytes_total: 0,
            rescan_installs: false,
            part_percents: Vec::new(),
        },
    );
}

// Cross-platform HTTP transport (Linux curl / Windows WinHTTP).

#[cfg(not(windows))]
fn require_system_curl() -> Result<PathBuf, InstallerError> {
    crate::release::system_curl()
        .ok_or_else(|| InstallerError::Network("curl binary not found on system".into()))
}

#[cfg(not(windows))]
fn fetch_page_html(url: &str) -> Result<String, InstallerError> {
    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let curl_bin = require_system_curl()?;
    let max_size_str = MAX_PAGE_HTML_BYTES.to_string();
    let out = std::process::Command::new(curl_bin)
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            &max_size_str,
            "--write-out",
            "\nCRYSTAL_EFFECTIVE_URL:%{url_effective}",
            "--",
            url,
        ])
        .output()?;
    if !out.status.success() {
        return Err(InstallerError::Network(format!(
            "curl exited with {}",
            out.status
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some((body, eff)) = text.rsplit_once("\nCRYSTAL_EFFECTIVE_URL:") else {
        return Err(InstallerError::Network(
            "curl did not report effective URL".into(),
        ));
    };
    let eff = eff.trim();
    if !policy.allows_effective_url(eff) {
        return Err(InstallerError::Network(format!(
            "redirected to disallowed host: {eff}"
        )));
    }
    if body.len() as u64 > MAX_PAGE_HTML_BYTES {
        return Err(InstallerError::Network(
            "HTML response exceeded 512 KiB safety ceiling".into(),
        ));
    }
    Ok(body.to_string())
}

#[cfg(not(windows))]
fn probe_remote_meta(url: &str) -> RemotePartMeta {
    let Ok(policy) = UrlTrustPolicy::from_initial_url(url) else {
        return RemotePartMeta::default();
    };
    let Some(curl_bin) = crate::release::system_curl() else {
        return RemotePartMeta::default();
    };
    let Ok(out) = std::process::Command::new(curl_bin)
        .args([
            "-q",
            "-fsSIL",
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-time",
            "10",
            "--write-out",
            "\nCRYSTAL_EFFECTIVE_URL:%{url_effective}\n",
            "--",
            url,
        ])
        .output()
    else {
        return RemotePartMeta::default();
    };
    if !out.status.success() {
        return RemotePartMeta::default();
    }
    let headers = String::from_utf8_lossy(&out.stdout);
    // Keep only the final redirect hop's status code, Content-Length, and Accept-Ranges headers.
    let mut meta = RemotePartMeta::default();
    let mut saw_explicit_none = false;
    let mut final_status: u16 = 0;
    let mut effective_url: Option<&str> = None;
    for line in headers.lines() {
        let trimmed = line.trim();
        if let Some(eff) = trimmed.strip_prefix("CRYSTAL_EFFECTIVE_URL:") {
            effective_url = Some(eff.trim());
            continue;
        }
        if trimmed.starts_with("HTTP/") {
            meta = RemotePartMeta::default();
            saw_explicit_none = false;
            final_status = trimmed
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("location") && !policy.allows_redirect_location(val) {
            return RemotePartMeta::default();
        }
        if key.eq_ignore_ascii_case("content-length") {
            if let Ok(sz) = val.parse::<u64>()
                && sz > 0
                && sz <= MAX_INSTALLER_PART_BYTES
            {
                meta.size_bytes = Some(sz);
            }
        } else if key.eq_ignore_ascii_case("accept-ranges") {
            let low = val.to_ascii_lowercase();
            if low.contains("bytes") {
                meta.accepts_ranges = true;
            } else if low.contains("none") {
                saw_explicit_none = true;
            }
        }
    }
    if final_status != 200
        || !effective_url.is_some_and(|eff| policy.allows_effective_url(eff))
    {
        return RemotePartMeta::default();
    }
    // If the mirror omitted Accept-Ranges (and didn't forbid it), verify 206 with a 1-byte probe.
    if meta.size_bytes.is_some() && !meta.accepts_ranges && !saw_explicit_none {
        meta.accepts_ranges = probe_single_byte_range_linux(url, policy);
    }
    meta
}

#[cfg(not(windows))]
fn probe_single_byte_range_linux(url: &str, policy: UrlTrustPolicy) -> bool {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let Some(curl_bin) = crate::release::system_curl() else {
        return false;
    };
    let Ok(mut child) = Command::new(curl_bin)
        .args([
            "-q",
            "-fsSL",
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-time",
            "8",
            "-r",
            "0-0",
            "-D",
            "-",
            "-o",
            "/dev/null",
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let mut status_code: u16 = 0;
    let mut redirect_ok = true;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let trimmed = line.trim();
            if trimmed.starts_with("HTTP/") {
                status_code = trimmed
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
            } else if let Some((k, v)) = trimmed.split_once(':')
                && k.trim().eq_ignore_ascii_case("location")
                && !policy.allows_redirect_location(v.trim())
            {
                redirect_ok = false;
                break;
            } else if trimmed.is_empty() && status_code != 0 && !(300..400).contains(&status_code) {
                break;
            }
            line.clear();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    redirect_ok && status_code == 206
}

#[cfg(not(windows))]
struct RangeTransport;

#[cfg(not(windows))]
impl RangeTransport {
    fn new() -> Self {
        Self
    }
}

#[cfg(not(windows))]
fn download_range_chunk<F>(
    _transport: &mut RangeTransport,
    url: &str,
    start: u64,
    end: u64,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), InstallerError>
where
    F: FnMut(&[u8]) -> Result<(), InstallerError>,
{
    use std::io::Read;
    use std::process::{Command, Stdio};

    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let expected_span = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .filter(|&len| len > 0 && len <= MAX_INSTALLER_PART_BYTES)
        .ok_or_else(|| InstallerError::Network(format!("invalid byte range {start}-{end}")))?;
    let range_arg = format!("{start}-{end}");
    let max_size_str = expected_span.to_string();
    let mut child = Command::new(require_system_curl()?)
        .args([
            "-q",
            "-fsSL",
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-filesize",
            &max_size_str,
            "--tcp-nodelay",
            "--connect-timeout",
            "15",
            "--speed-time",
            "20",
            "--speed-limit",
            "1024",
            "-r",
            &range_arg,
            "--write-out",
            "%{stderr}\nCRYSTAL_EFFECTIVE_URL:%{url_effective}\n",
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| InstallerError::Network("failed to capture curl stream".into()))?;
    let mut stderr = child.stderr.take();
    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total_read = 0u64;

    loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(());
        }
        let n = stdout.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected_span {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Network(format!(
                "range {range_arg} exceeded requested length ({total_read} > {expected_span})"
            )));
        }
        if let Err(err) = on_chunk(&buf[..n]) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    }

    let status = child.wait()?;
    let mut err_buf = String::new();
    if let Some(ref mut err_pipe) = stderr {
        let _ = err_pipe.take(8192).read_to_string(&mut err_buf);
    }
    if !status.success() {
        return Err(InstallerError::Network(format!(
            "range {range_arg} failed ({status})"
        )));
    }
    let eff = err_buf
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("CRYSTAL_EFFECTIVE_URL:"))
        .map(str::trim)
        .unwrap_or("");
    if !policy.allows_effective_url(eff) {
        return Err(InstallerError::Network(format!(
            "range request redirected to disallowed host: {eff}"
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn download_file_resumable<F>(
    url: &str,
    staging_path: &Path,
    expected_size: Option<u64>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<u64, InstallerError>
where
    F: FnMut(u64, u64),
{
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let policy = UrlTrustPolicy::from_initial_url(url)?;
    if let Some(exp) = expected_size
        && exp > MAX_INSTALLER_PART_BYTES
    {
        return Err(InstallerError::Network(format!(
            "refused download exceeding 8 GiB limit ({exp} bytes)"
        )));
    }
    if staging_path.exists() {
        reject_if_symlink(staging_path)?;
    }

    for attempt in 0..2u8 {
        let existing = if attempt == 0 {
            std::fs::metadata(staging_path).map(|m| m.len()).unwrap_or(0)
        } else {
            let _ = std::fs::remove_file(staging_path);
            0
        };
        if existing > MAX_INSTALLER_PART_BYTES {
            let _ = std::fs::remove_file(staging_path);
            continue;
        }
        if let Some(exp) = expected_size
            && existing == exp
            && exp > 0
        {
            on_progress(existing, 0);
            return Ok(existing);
        }

        let max_size_str = MAX_INSTALLER_PART_BYTES.to_string();
        let mut cmd = Command::new(require_system_curl()?);
        cmd.args([
            "-q",
            "-fsSL",
            "--http2",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--max-filesize",
            &max_size_str,
            "--tcp-nodelay",
            "--retry",
            "3",
            "--connect-timeout",
            "15",
            "-D",
            "-",
            "--write-out",
            "\nCRYSTAL_EFFECTIVE_URL:%{url_effective}\n",
        ]);
        if existing > 0 {
            cmd.args(["-C", "-"]);
        }
        cmd.arg("-o")
            .arg(staging_path)
            .arg("--")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn()?;
        let redirect_violation = Arc::new(AtomicBool::new(false));
        let meta_state: Arc<Mutex<(u16, String)>> = Arc::new(Mutex::new((0, String::new())));
        let hdr_handle = {
            let stdout = child.stdout.take();
            let violation = Arc::clone(&redirect_violation);
            let state = Arc::clone(&meta_state);
            std::thread::spawn(move || {
                let Some(pipe) = stdout else { return };
                let mut reader = BufReader::new(pipe);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let trimmed = line.trim();
                    if let Some(eff) = trimmed.strip_prefix("CRYSTAL_EFFECTIVE_URL:") {
                        if let Ok(mut st) = state.lock() {
                            st.1 = eff.trim().to_string();
                        }
                    } else if trimmed.starts_with("HTTP/") {
                        if let Some(code) = trimmed
                            .split_whitespace()
                            .nth(1)
                            .and_then(|s| s.parse::<u16>().ok())
                            && let Ok(mut st) = state.lock()
                        {
                            st.0 = code;
                        }
                    } else if let Some((k, v)) = trimmed.split_once(':')
                        && k.trim().eq_ignore_ascii_case("location")
                        && !policy.allows_redirect_location(v.trim())
                    {
                        violation.store(true, Ordering::Release);
                        break;
                    }
                    line.clear();
                }
            })
        };

        let mut last_bytes = existing;
        let mut last_tick = Instant::now();
        let wait_res: Result<std::process::ExitStatus, InstallerError> = loop {
            if cancel.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = hdr_handle.join();
                return Err(InstallerError::Cancelled);
            }
            if redirect_violation.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = hdr_handle.join();
                let _ = std::fs::remove_file(staging_path);
                return Err(InstallerError::Network(format!(
                    "refused disallowed redirect while downloading {url}"
                )));
            }
            let cur_bytes = std::fs::metadata(staging_path).map(|m| m.len()).unwrap_or(0);
            if cur_bytes > MAX_INSTALLER_PART_BYTES {
                let _ = child.kill();
                let _ = child.wait();
                let _ = hdr_handle.join();
                let _ = std::fs::remove_file(staging_path);
                return Err(InstallerError::Network(
                    "download exceeded 8 GiB safety cap".into(),
                ));
            }
            let dt = last_tick.elapsed().as_secs_f64();
            if dt >= 0.25 {
                let delta = cur_bytes.saturating_sub(last_bytes);
                let bps = ((delta as f64) / dt).round() as u64;
                on_progress(cur_bytes, bps);
                last_bytes = cur_bytes;
                last_tick = Instant::now();
            }
            if let Some(status) = child.try_wait()? {
                break Ok(status);
            }
            std::thread::sleep(Duration::from_millis(120));
        };

        let status = wait_res?;
        let _ = hdr_handle.join();
        let (http_code, eff_url) = meta_state
            .lock()
            .map(|g| (g.0, g.1.clone()))
            .unwrap_or_default();

        if redirect_violation.load(Ordering::Acquire)
            || (status.success() && !policy.allows_effective_url(&eff_url))
        {
            let _ = std::fs::remove_file(staging_path);
            return Err(InstallerError::Network(format!(
                "download redirected to disallowed URL: {eff_url}"
            )));
        }

        // `curl -C -` exits with code 33 (`CURLE_RANGE_ERROR`) or HTTP 416 when resuming against a
        // server that does not support byte ranges (such as GitHub `codeload` archive endpoints).
        // Truncate/remove the partial staging file and restart cleanly from byte 0.
        if attempt == 0
            && existing > 0
            && !status.success()
            && (status.code() == Some(33) || http_code == 416)
        {
            let _ = std::fs::remove_file(staging_path);
            on_progress(0, 0);
            continue;
        }

        if status.success() {
            let final_bytes = std::fs::metadata(staging_path).map(|m| m.len()).unwrap_or(0);
            if final_bytes > MAX_INSTALLER_PART_BYTES {
                let _ = std::fs::remove_file(staging_path);
                return Err(InstallerError::Network(
                    "completed file exceeded 8 GiB safety cap".into(),
                ));
            }
            on_progress(final_bytes, 0);
            return Ok(final_bytes);
        }

        return Err(InstallerError::Network(format!(
            "download failed ({status}, HTTP {http_code}) for {url}"
        )));
    }

    Err(InstallerError::Network(format!(
        "download failed after range-restart fallback for {url}"
    )))
}

#[cfg(windows)]
fn split_https_url(url: &str) -> Result<(String, u16, String), InstallerError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(InstallerError::Network(
            "URL contains invalid control characters".into(),
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(InstallerError::Network(format!(
            "refused non-HTTPS URL: {url}"
        )));
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() || host_port.contains('@') || host_port.contains('\\') {
        return Err(InstallerError::Network(format!(
            "invalid HTTPS authority in URL: {url}"
        )));
    }
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => {
            let parsed = p
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| InstallerError::Network(format!("invalid port in URL: {url}")))?;
            (h.to_string(), parsed)
        }
        None => (host_port.to_string(), 443),
    };
    if host.is_empty() {
        return Err(InstallerError::Network(format!("empty host in URL: {url}")));
    }
    Ok((host, port, path.to_string()))
}

#[cfg(windows)]
struct WinHttpHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn winhttp_open_request(
    url: &str,
    verb: &str,
) -> Result<(UrlTrustPolicy, WinHttpHandle, WinHttpHandle, WinHttpHandle), InstallerError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpConnect, WinHttpOpenRequest, WINHTTP_FLAG_SECURE,
    };

    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let (host, port, path) = split_https_url(url)?;
    let session = winhttp_open_session()?;
    let wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };

    unsafe {
        let w_host = wide(&host);
        let conn = WinHttpHandle(WinHttpConnect(session.0, w_host.as_ptr(), port, 0));
        if conn.0.is_null() {
            return Err(InstallerError::Network("WinHttpConnect failed".into()));
        }
        let w_verb = wide(verb);
        let w_path = wide(&path);
        let req = WinHttpHandle(WinHttpOpenRequest(
            conn.0,
            w_verb.as_ptr(),
            w_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            WINHTTP_FLAG_SECURE,
        ));
        if req.0.is_null() {
            return Err(InstallerError::Network("WinHttpOpenRequest failed".into()));
        }
        Ok((policy, session, conn, req))
    }
}

#[cfg(windows)]
fn winhttp_query_header_string(req: *mut core::ffi::c_void, query_id: u32) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpQueryHeaders;
    let mut buf = [0u16; 128];
    let mut byte_len = (buf.len() * 2) as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            query_id,
            std::ptr::null(),
            buf.as_mut_ptr() as _,
            &mut byte_len,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let units = (byte_len as usize / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..units])
            .trim_matches('\0')
            .trim()
            .to_string(),
    )
}

#[cfg(windows)]
fn winhttp_query_status_code(req: *mut core::ffi::c_void) -> Option<u16> {
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    winhttp_query_header_string(req, WINHTTP_QUERY_STATUS_CODE)?.parse::<u16>().ok()
}

#[cfg(windows)]
fn winhttp_query_effective_url(req: *mut core::ffi::c_void) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpQueryOption;
    const WINHTTP_OPTION_URL: u32 = 34;

    let mut buf = vec![0u16; 2048];
    let mut byte_len = (buf.len() * 2) as u32;
    let ok = unsafe {
        WinHttpQueryOption(req, WINHTTP_OPTION_URL, buf.as_mut_ptr().cast(), &mut byte_len)
    };
    if ok == 0 {
        let needed_units = (byte_len as usize).div_ceil(2).saturating_add(1);
        if needed_units <= buf.len() || needed_units > 16 * 1024 {
            return None;
        }
        buf.resize(needed_units, 0);
        byte_len = (buf.len() * 2) as u32;
        let retry = unsafe {
            WinHttpQueryOption(req, WINHTTP_OPTION_URL, buf.as_mut_ptr().cast(), &mut byte_len)
        };
        if retry == 0 {
            return None;
        }
    }
    let units = (byte_len as usize / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..units])
            .trim_matches('\0')
            .trim()
            .to_string(),
    )
}

#[cfg(windows)]
enum WinHttpEvent<'a> {
    Status(u16),
    Chunk(&'a [u8]),
}

#[cfg(windows)]
fn fetch_page_html(url: &str) -> Result<String, InstallerError> {
    let mut out = Vec::with_capacity(16 * 1024);
    let (policy, _session, _conn, req) = winhttp_open_request(url, "GET")?;
    winhttp_execute_request_with_status(&req, policy, None, MAX_PAGE_HTML_BYTES, |ev| match ev {
        WinHttpEvent::Status(200) => Ok(()),
        WinHttpEvent::Status(code) => Err(InstallerError::Network(format!(
            "expected HTTP 200 for {url}, got {code}"
        ))),
        WinHttpEvent::Chunk(chunk) => {
            out.extend_from_slice(chunk);
            Ok(())
        }
    })?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(windows)]
fn probe_remote_meta(url: &str) -> RemotePartMeta {
    use windows_sys::Win32::Networking::WinHttp::{WinHttpReceiveResponse, WinHttpSendRequest};
    const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
    const WINHTTP_QUERY_ACCEPT_RANGES: u32 = 42;

    let Ok((policy, _session, _conn, req)) = winhttp_open_request(url, "HEAD") else {
        return RemotePartMeta::default();
    };
    let ok = unsafe {
        WinHttpSendRequest(req.0, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0) != 0
            && WinHttpReceiveResponse(req.0, std::ptr::null_mut()) != 0
    };
    if !ok {
        return RemotePartMeta::default();
    }
    if winhttp_query_status_code(req.0) != Some(200) {
        return RemotePartMeta::default();
    }
    if !winhttp_query_effective_url(req.0).is_some_and(|eff| policy.allows_effective_url(&eff)) {
        return RemotePartMeta::default();
    }

    let size_bytes = winhttp_query_header_string(req.0, WINHTTP_QUERY_CONTENT_LENGTH)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&sz| sz > 0 && sz <= MAX_INSTALLER_PART_BYTES);
    let accept_hdr =
        winhttp_query_header_string(req.0, WINHTTP_QUERY_ACCEPT_RANGES).unwrap_or_default();
    let accept_low = accept_hdr.to_ascii_lowercase();
    let mut accepts_ranges = accept_low.contains("bytes");
    let saw_explicit_none = accept_low.contains("none");
    if size_bytes.is_some() && !accepts_ranges && !saw_explicit_none {
        accepts_ranges = probe_single_byte_range_windows(url, policy);
    }
    RemotePartMeta {
        size_bytes,
        accepts_ranges,
    }
}

#[cfg(windows)]
fn probe_single_byte_range_windows(url: &str, policy: UrlTrustPolicy) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinHttp::{WinHttpReceiveResponse, WinHttpSendRequest};

    let Ok((_p, _session, _conn, req)) = winhttp_open_request(url, "GET") else {
        return false;
    };
    let hdr: Vec<u16> = OsStr::new("Range: bytes=0-0\r\n")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        WinHttpSendRequest(
            req.0,
            hdr.as_ptr(),
            hdr.len().saturating_sub(1) as u32,
            std::ptr::null_mut(),
            0,
            0,
            0,
        ) != 0
            && WinHttpReceiveResponse(req.0, std::ptr::null_mut()) != 0
    };
    if !ok {
        return false;
    }
    winhttp_query_status_code(req.0) == Some(206)
        && winhttp_query_effective_url(req.0).is_some_and(|eff| policy.allows_effective_url(&eff))
}

#[cfg(windows)]
struct RangeTransport {
    session: Option<WinHttpHandle>,
    conns: std::collections::HashMap<(String, u16), WinHttpHandle>,
}

#[cfg(windows)]
impl RangeTransport {
    fn new() -> Self {
        Self {
            session: winhttp_open_session().ok(),
            conns: std::collections::HashMap::new(),
        }
    }

    fn open_request(
        &mut self,
        url: &str,
        verb: &str,
    ) -> Result<(UrlTrustPolicy, String, u16, WinHttpHandle), InstallerError> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Networking::WinHttp::{
            WinHttpConnect, WinHttpOpenRequest, WINHTTP_FLAG_SECURE,
        };

        let policy = UrlTrustPolicy::from_initial_url(url)?;
        let (host, port, path) = split_https_url(url)?;
        if self.session.is_none() {
            self.session = Some(winhttp_open_session()?);
        }
        let session_ptr = self.session.as_ref().unwrap().0;
        let wide = |s: &str| -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
        };

        let key = (host.clone(), port);
        let conn_ptr = match self.conns.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.get().0,
            std::collections::hash_map::Entry::Vacant(vacant) => {
                let w_host = wide(&host);
                let conn = WinHttpHandle(unsafe {
                    WinHttpConnect(session_ptr, w_host.as_ptr(), port, 0)
                });
                if conn.0.is_null() {
                    return Err(InstallerError::Network("WinHttpConnect failed".into()));
                }
                vacant.insert(conn).0
            }
        };
        let w_verb = wide(verb);
        let w_path = wide(&path);
        let req = WinHttpHandle(unsafe {
            WinHttpOpenRequest(
                conn_ptr,
                w_verb.as_ptr(),
                w_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                WINHTTP_FLAG_SECURE,
            )
        });
        if req.0.is_null() {
            self.conns.remove(&key);
            return Err(InstallerError::Network("WinHttpOpenRequest failed".into()));
        }
        Ok((policy, host, port, req))
    }

    fn reset_connection(&mut self, host: &str, port: u16) {
        self.conns.remove(&(host.to_string(), port));
    }
}

#[cfg(windows)]
fn winhttp_open_session() -> Result<WinHttpHandle, InstallerError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpOpen, WinHttpSetOption, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
    };
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP: u32 = 2;
    const WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: u32 = 89;
    const WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL: u32 = 133;
    const WINHTTP_PROTOCOL_FLAG_HTTP2: u32 = 0x1;

    let ua: Vec<u16> = OsStr::new("CrystalLauncher/2.0")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let session = WinHttpHandle(unsafe {
        WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(InstallerError::Network("WinHttpOpen failed".into()));
    }
    let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    let max_redirs: u32 = 5;
    let http2_flag: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
    unsafe {
        if WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redirect_policy as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        ) == 0
        {
            return Err(InstallerError::Network(
                "WinHttpSetOption(DISALLOW_HTTPS_TO_HTTP) failed".into(),
            ));
        }
        let _ = WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
            (&max_redirs as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
            (&http2_flag as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );
    }
    Ok(session)
}

#[cfg(windows)]
fn download_range_chunk<F>(
    transport: &mut RangeTransport,
    url: &str,
    start: u64,
    end: u64,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), InstallerError>
where
    F: FnMut(&[u8]) -> Result<(), InstallerError>,
{
    let expected_span = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .filter(|&len| len > 0 && len <= MAX_INSTALLER_PART_BYTES)
        .ok_or_else(|| InstallerError::Network(format!("invalid byte range {start}-{end}")))?;
    let range_hdr = format!("Range: bytes={start}-{end}\r\n");
    let (policy, host, port, req) = transport.open_request(url, "GET")?;
    let res = winhttp_execute_request_with_status(
        &req,
        policy,
        Some(&range_hdr),
        expected_span,
        |ev| match ev {
            WinHttpEvent::Status(206) => Ok(()),
            WinHttpEvent::Status(code) => Err(InstallerError::Network(format!(
                "expected HTTP 206 for range request, got {code}"
            ))),
            WinHttpEvent::Chunk(chunk) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(InstallerError::Cancelled);
                }
                if abort_flag.load(Ordering::Acquire) {
                    return Ok(());
                }
                on_chunk(chunk)
            }
        },
    );
    if res.is_err() {
        transport.reset_connection(&host, port);
    }
    res
}

#[cfg(windows)]
pub(crate) fn download_file_resumable<F>(
    url: &str,
    staging_path: &Path,
    expected_size: Option<u64>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<u64, InstallerError>
where
    F: FnMut(u64, u64),
{
    use std::io::{Seek, SeekFrom, Write};

    let policy = UrlTrustPolicy::from_initial_url(url)?;
    if let Some(exp) = expected_size
        && exp > MAX_INSTALLER_PART_BYTES
    {
        return Err(InstallerError::Network(format!(
            "refused download exceeding 8 GiB limit ({exp} bytes)"
        )));
    }
    if staging_path.exists() {
        reject_if_symlink(staging_path)?;
    }

    for attempt in 0..2u8 {
        let existing = if attempt == 0 {
            std::fs::metadata(staging_path).map(|m| m.len()).unwrap_or(0)
        } else {
            let _ = std::fs::remove_file(staging_path);
            0
        };
        if existing > MAX_INSTALLER_PART_BYTES {
            let _ = std::fs::remove_file(staging_path);
            continue;
        }
        if let Some(exp) = expected_size
            && existing == exp
            && exp > 0
        {
            on_progress(existing, 0);
            return Ok(existing);
        }

        let range_hdr = (existing > 0).then(|| format!("Range: bytes={existing}-\r\n"));
        // Open without `.append(true)` so a `200 OK` response to a `Range` resume request can
        // cleanly truncate and seek back to byte 0 instead of duplicating the prefix.
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .append(false)
            .truncate(existing == 0)
            .open(staging_path)?;
        if existing > 0 {
            file.seek(SeekFrom::End(0))?;
        }

        let mut written = existing;
        let mut last_bytes = existing;
        let mut last_tick = Instant::now();
        let mut saw_416 = false;

        let (_p, _session, _conn, req) = winhttp_open_request(url, "GET")?;
        let res = winhttp_execute_request_with_status(
            &req,
            policy,
            range_hdr.as_deref(),
            MAX_INSTALLER_PART_BYTES,
            |ev| match ev {
                WinHttpEvent::Status(code) => match (existing > 0, code) {
                    (false, 200) | (true, 206) => Ok(()),
                    (true, 200) => {
                        file.set_len(0)?;
                        file.seek(SeekFrom::Start(0))?;
                        written = 0;
                        last_bytes = 0;
                        on_progress(0, 0);
                        Ok(())
                    }
                    (true, 416) => {
                        saw_416 = true;
                        Err(InstallerError::Network(
                            "HTTP 416 Range Not Satisfiable".into(),
                        ))
                    }
                    _ => Err(InstallerError::Network(format!("HTTP {code} for {url}"))),
                },
                WinHttpEvent::Chunk(chunk) => {
                    if cancel.load(Ordering::Acquire) {
                        return Err(InstallerError::Cancelled);
                    }
                    let next_written = written.saturating_add(chunk.len() as u64);
                    if next_written > MAX_INSTALLER_PART_BYTES {
                        return Err(InstallerError::Network(
                            "download exceeded 8 GiB safety cap".into(),
                        ));
                    }
                    file.write_all(chunk)?;
                    written = next_written;
                    let dt = last_tick.elapsed().as_secs_f64();
                    if dt >= 0.25 {
                        let delta = written.saturating_sub(last_bytes);
                        let bps = ((delta as f64) / dt).round() as u64;
                        on_progress(written, bps);
                        last_bytes = written;
                        last_tick = Instant::now();
                    }
                    Ok(())
                }
            },
        );

        if saw_416 && attempt == 0 {
            drop(file);
            let _ = std::fs::remove_file(staging_path);
            on_progress(0, 0);
            continue;
        }
        res?;

        file.flush()?;
        on_progress(written, 0);
        return Ok(written);
    }

    Err(InstallerError::Network(format!(
        "download failed after HTTP 416 restart for {url}"
    )))
}

#[cfg(windows)]
fn winhttp_execute_request_with_status<F>(
    req: &WinHttpHandle,
    policy: UrlTrustPolicy,
    extra_headers: Option<&str>,
    max_body_bytes: u64,
    mut on_event: F,
) -> Result<(), InstallerError>
where
    F: FnMut(WinHttpEvent<'_>) -> Result<(), InstallerError>,
{
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpQueryDataAvailable, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    };

    let w_hdrs: Option<Vec<u16>> = extra_headers.map(|s| {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let (hdr_ptr, hdr_len) = match &w_hdrs {
        Some(v) => (v.as_ptr(), v.len().saturating_sub(1) as u32),
        None => (std::ptr::null(), 0),
    };

    unsafe {
        let sent = WinHttpSendRequest(req.0, hdr_ptr, hdr_len, std::ptr::null_mut(), 0, 0, 0);
        if sent == 0 || WinHttpReceiveResponse(req.0, std::ptr::null_mut()) == 0 {
            return Err(InstallerError::Network("WinHTTP request failed".into()));
        }

        let eff_url = winhttp_query_effective_url(req.0).ok_or_else(|| {
            InstallerError::Network("WinHttpQueryOption(WINHTTP_OPTION_URL) failed".into())
        })?;
        if !policy.allows_effective_url(&eff_url) {
            return Err(InstallerError::Network(format!(
                "WinHTTP redirected to disallowed URL: {eff_url}"
            )));
        }

        let code = winhttp_query_status_code(req.0).ok_or_else(|| {
            InstallerError::Network("WinHTTP response missing HTTP status code".into())
        })?;
        on_event(WinHttpEvent::Status(code))?;

        let mut buf = vec![0u8; IO_BUF_BYTES];
        let mut total_read = 0u64;
        loop {
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 || avail == 0 {
                break;
            }
            let chunk_len = (avail as usize).min(buf.len());
            let mut read = 0u32;
            if WinHttpReadData(req.0, buf.as_mut_ptr() as _, chunk_len as u32, &mut read) == 0
                || read == 0
            {
                break;
            }
            total_read = total_read.saturating_add(read as u64);
            if total_read > max_body_bytes {
                return Err(InstallerError::Network(format!(
                    "WinHTTP response body exceeded {max_body_bytes} byte limit"
                )));
            }
            on_event(WinHttpEvent::Chunk(&buf[..read as usize]))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_square_enix_official_installer_links_and_enforces_domain_allowlist() {
        let html = r#"
            <a href="http://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part3.rar">Part 3</a>
            <a href="FFXIFullSetup_US.part1.exe">Part 1</a>
            <a href="/ff11us/download/media/FFXIFullSetup_US.part2.rar">Part 2</a>
            <a href="https://evil-playonline.com/FFXIFullSetup_US.part4.rar">Blocked</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part4.rar">Part 4</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part5.rar">Part 5</a>
        "#;
        let parts = parse_official_installer_urls(html, Region::Us);
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].filename, "FFXIFullSetup_US.part1.exe");
        assert_eq!(
            parts[0].url,
            "https://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        );
        assert_eq!(parts[1].filename, "FFXIFullSetup_US.part2.rar");
        assert_eq!(parts[3].url, "https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part4.rar");
        assert!(!is_allowed_square_enix_url("https://evil-playonline.com/foo.rar"));
        assert!(is_allowed_square_enix_url("https://www.playonline.com/ff11us/a.exe"));
        assert!(is_allowed_square_enix_url("https://gdl.square-enix.com/ffxi/a.rar"));
        assert_eq!(format_bytes(7_700_000_000), "7.17 GB");
        assert_eq!(format_bytes(52_428_800), "50.0 MB");
    }

    #[test]
    fn fallback_parts_cover_all_three_regions_cleanly() {
        for region in [Region::Us, Region::Eu, Region::Jp] {
            let parts = fallback_official_parts(region);
            assert_eq!(parts.len(), 5);
            assert!(parts[0].filename.ends_with(".part1.exe"));
            assert!(parts.iter().all(|p| is_allowed_square_enix_url(&p.url)));
        }
    }

    #[test]
    fn resolves_custom_installer_and_safe_linux_prefix_dirs() {
        assert_eq!(
            resolve_installer_dir(Region::Us, Some(" /custom/ffxi-dl ")),
            PathBuf::from("/custom/ffxi-dl")
        );

        #[cfg(not(target_os = "windows"))]
        {
            let tmp = std::env::temp_dir().join(format!("crystal-pfx-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            let games_dir = tmp.join("Games");
            std::fs::create_dir_all(games_dir.join("other-game")).unwrap();

            // Non-empty container folder scopes safely into ffxi-retail-us
            assert_eq!(
                resolve_linux_prefix_dir(Region::Us, games_dir.to_str()),
                Some(games_dir.join("ffxi-retail-us"))
            );

            // Dedicated empty folder is used directly
            let empty_dir = tmp.join("FFXI");
            std::fs::create_dir_all(&empty_dir).unwrap();
            assert_eq!(
                resolve_linux_prefix_dir(Region::Us, empty_dir.to_str()),
                Some(empty_dir.clone())
            );

            // Existing Wine prefix folder is used directly
            let existing_pfx = tmp.join("Existing");
            std::fs::create_dir_all(existing_pfx.join("drive_c")).unwrap();
            assert_eq!(
                resolve_linux_prefix_dir(Region::Eu, existing_pfx.to_str()),
                Some(existing_pfx)
            );

            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn chunk_state_roundtrips_ranges_completed_bytes_and_eta_cleanly() {
        let tmp = std::env::temp_dir().join(format!("crystal-chunk-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let state_path = tmp.join("FFXIFullSetup_US.part1.exe.crystal-state");
        let total = 50_000_000u64; // ~47.7 MiB -> 2 x 16 MiB + 1 tail chunk
        let mut st = ChunkState::new(total, RANGE_CHUNK_BYTES);
        assert_eq!(st.done.len(), 3);
        assert_eq!(st.chunk_range(0), (0, RANGE_CHUNK_BYTES - 1));
        assert_eq!(st.chunk_range(2), (RANGE_CHUNK_BYTES * 2, total - 1));

        st.done[0] = true;
        st.done[2] = true;
        st.save(&state_path).unwrap();

        let loaded = ChunkState::load_matching(&state_path, total, RANGE_CHUNK_BYTES)
            .expect("saved chunk state should reload cleanly");
        assert_eq!(loaded, st);
        assert!(!loaded.is_complete());
        assert_eq!(
            loaded.completed_bytes(),
            RANGE_CHUNK_BYTES + (total - RANGE_CHUNK_BYTES * 2)
        );

        assert_eq!(format_eta(42), "~42s left");
        assert_eq!(format_eta(135), "~2m 15s left");
        assert_eq!(format_eta(3900), "~1h 05m left");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adaptive_span_coalescing_merges_contiguous_chunks_and_splits_on_gaps_and_tail() {
        let mk_tracker = |name: &str| {
            Arc::new(RangedPartTracker {
                filename: name.into(),
                url: format!("https://gdl.square-enix.com/ffxi/{name}"),
                staging_path: PathBuf::from(name),
                state_path: PathBuf::from(name),
                final_path: PathBuf::from(name),
                state: Mutex::new(RangedPartInner {
                    file: None,
                    chunks: ChunkState::new(RANGE_CHUNK_BYTES * 20, RANGE_CHUNK_BYTES),
                    finalized: false,
                }),
            })
        };
        let t1 = mk_tracker("part1.exe");
        let t2 = mk_tracker("part2.rar");

        let mut q = VecDeque::new();
        // 10 contiguous chunks for t1 (0..10) + gap at chunk 10 + chunk 11 + 4 chunks for t2
        for idx in 0..10usize {
            let start = idx as u64 * RANGE_CHUNK_BYTES;
            let end = start + RANGE_CHUNK_BYTES - 1;
            q.push_back(DownloadTask::RangeChunk {
                tracker: Arc::clone(&t1),
                chunk_idx: idx,
                start,
                end,
            });
        }
        // Gap (chunk 10 missing, chunk 11 present)
        q.push_back(DownloadTask::RangeChunk {
            tracker: Arc::clone(&t1),
            chunk_idx: 11,
            start: 11 * RANGE_CHUNK_BYTES,
            end: 12 * RANGE_CHUNK_BYTES - 1,
        });
        for idx in 0..4usize {
            let start = idx as u64 * RANGE_CHUNK_BYTES;
            let end = start + RANGE_CHUNK_BYTES - 1;
            q.push_back(DownloadTask::RangeChunk {
                tracker: Arc::clone(&t2),
                chunk_idx: idx,
                start,
                end,
            });
        }

        // Deep queue (14 remaining after pop >= 2 * 4) -> merges 8 contiguous chunks (128 MiB)
        let WorkerJob::RangeSpan(s1) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s1.chunks.len(), 8);
        assert_eq!(s1.chunks[0].0, 0);
        assert_eq!(s1.chunks[7].0, 7);

        // Next 2 chunks of t1 stop at the resume gap before chunk 11.
        let WorkerJob::RangeSpan(s2) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s2.chunks.len(), 2);
        assert_eq!(s2.chunks[0].0, 8);
        assert_eq!(s2.chunks[1].0, 9);

        // Chunk 11 of t1 does not cross into t2
        let WorkerJob::RangeSpan(s3) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s3.chunks.len(), 1);
        assert_eq!(s3.chunks[0].0, 11);

        // Final tail drops to smaller spans.
        assert_eq!(adaptive_span_limit(1, 16), 1);
        assert_eq!(adaptive_span_limit(16, 16), 2);
        assert_eq!(adaptive_span_limit(32, 16), 4);
        assert_eq!(adaptive_span_limit(64, 16), 8);
    }

    #[test]
    fn ashita_url_allowlist_and_non_destructive_merge_work_cleanly() {
        assert!(is_allowed_ashita_url(ASHITA_ARCHIVE_URL));
        assert!(is_allowed_ashita_url(
            "https://codeload.github.com/AshitaXI/Ashita-v4beta/zip/refs/heads/main"
        ));
        assert!(!is_allowed_ashita_url(
            "http://github.com/AshitaXI/Ashita-v4beta/archive/refs/heads/main.zip"
        ));
        assert!(!is_allowed_ashita_url(
            "https://evil.example/AshitaXI/Ashita-v4beta/main.zip"
        ));
        assert!(!is_allowed_ashita_url(
            "https://github.com/OtherUser/Ashita-v4beta/main.zip"
        ));

        let root = std::env::temp_dir().join(format!("crystal-ashita-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        let dst = root.join("dst");
        std::fs::create_dir_all(src.join("config/boot")).unwrap();
        std::fs::create_dir_all(dst.join("config/boot")).unwrap();
        std::fs::write(src.join("Ashita.dll"), b"new-dll").unwrap();
        std::fs::write(src.join("config/boot/retail.ini"), b"stock-ini").unwrap();
        std::fs::write(src.join("config/boot/new.ini"), b"added-ini").unwrap();
        std::fs::write(dst.join("Ashita.dll"), b"old-dll").unwrap();
        std::fs::write(dst.join("config/boot/retail.ini"), b"user-custom-ini").unwrap();

        merge_tool_tree_preserving_config(&src, &dst, true).unwrap();
        assert_eq!(std::fs::read(dst.join("Ashita.dll")).unwrap(), b"new-dll");
        assert_eq!(
            std::fs::read(dst.join("config/boot/retail.ini")).unwrap(),
            b"user-custom-ini"
        );
        assert_eq!(
            std::fs::read(dst.join("config/boot/new.ini")).unwrap(),
            b"added-ini"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn windower_url_allowlist_and_html_parser_enforce_official_domain() {
        assert!(is_allowed_windower_url(
            "https://www.windower.net/downloads/Windower.exe"
        ));
        assert!(is_allowed_windower_url(
            "https://files.windower.net/4/live/Windower.exe"
        ));
        assert!(!is_allowed_windower_url(
            "http://www.windower.net/downloads/Windower.exe"
        ));
        assert!(!is_allowed_windower_url(
            "https://fake-windower.net/Windower.exe"
        ));

        let html = r#"<a class="btn" href="/downloads/Windower.exe">Download Windower 4</a>"#;
        assert_eq!(
            parse_windower_download_url(html).as_deref(),
            Some("https://www.windower.net/downloads/Windower.exe")
        );

        let evil_html = r#"<a href="https://evil.example/Windower.exe">Bad</a>"#;
        assert_eq!(parse_windower_download_url(evil_html), None);
    }

    #[test]
    fn windower_linux_prefix_verb_and_dotnet48_detection_works_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "crystal-windower-deps-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let drive_c = root.join("drive_c");
        std::fs::create_dir_all(&drive_c).unwrap();

        #[cfg(not(target_os = "windows"))]
        {
            assert_eq!(
                prefix_missing_windower_linux_verbs(&root),
                vec!["dotnet48", "gdiplus", "corefonts"]
            );
            assert!(!prefix_has_dotnet48(root.to_str()));
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                prefix_missing_windower_linux_verbs(&root),
                vec!["gdiplus", "corefonts"]
            );
            assert!(prefix_has_dotnet48(root.to_str()));
        }

        // Partial winetricks.log filters out installed verbs (required by umu-run).
        std::fs::write(root.join("winetricks.log"), "gdiplus\ncorefonts\n").unwrap();
        #[cfg(not(target_os = "windows"))]
        assert_eq!(prefix_missing_windower_linux_verbs(&root), vec!["dotnet48"]);
        #[cfg(target_os = "windows")]
        assert!(prefix_missing_windower_linux_verbs(&root).is_empty());

        // Installing System.Net.Http.dll marks dotnet48 present even without winetricks.log entry
        let net_dir = drive_c.join("windows/Microsoft.NET/Framework/v4.0.30319");
        std::fs::create_dir_all(&net_dir).unwrap();
        std::fs::write(net_dir.join("System.Net.Http.dll"), b"MZ").unwrap();
        assert!(prefix_has_dotnet48(root.to_str()));
        assert!(prefix_missing_windower_linux_verbs(&root).is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sec_c3_enforces_https_only_drops_akamaized_and_blocks_filename_traversal() {
        assert!(!is_allowed_square_enix_url(
            "http://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_square_enix_url(
            "https://attacker-tenant.akamaized.net/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_square_enix_url(
            "https://www.playonline.com@evil.example/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_windower_url(
            "https://www.windower.net@evil.example/Windower.exe"
        ));
        assert!(!is_allowed_ashita_url(
            "https://github.com@evil.example/AshitaXI/Ashita-v4beta/main.zip"
        ));

        let policy_se = UrlTrustPolicy::from_initial_url(
            "https://gdl.square-enix.com/ffxi/download/us/FFXIFullSetup_US.part1.exe",
        )
        .unwrap();
        assert!(policy_se.allows_effective_url(
            "https://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!policy_se.allows_effective_url(
            "https://attacker.akamaized.net/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!policy_se.allows_effective_url(
            "http://gdl.square-enix.com/ffxi/download/us/FFXIFullSetup_US.part1.exe"
        ));

        let policy_gh = UrlTrustPolicy::from_initial_url(
            "https://github.com/KraturLabs/XIris/releases/download/v1.0.3/XIris-1.0.3.zip",
        )
        .unwrap();
        assert!(policy_gh.allows_effective_url(
            "https://objects.githubusercontent.com/github-production-release-asset/XIris-1.0.3.zip"
        ));
        assert!(!policy_gh.allows_effective_url("https://evil.example/XIris-1.0.3.zip"));

        let traversal_html = r#"
            <a href="FFXIFullSetup_US\..\..\..\Startup\FFXIFullSetup_US.part1.exe">WinTraversal</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_evil.exe">BadPattern</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part1.exe?token=abc#frag">Good</a>
        "#;
        let parts = parse_official_installer_urls(traversal_html, Region::Us);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].filename, "FFXIFullSetup_US.part1.exe");

        let bad_windower = r#"<a href="Windower\..\..\evil.exe">Bad</a>"#;
        assert_eq!(parse_windower_download_url(bad_windower), None);
    }

    #[test]
    fn sec_h9_rejects_oversized_chunk_state_above_8_gib() {
        let tmp = std::env::temp_dir().join(format!(
            "crystal-chunk-cap-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let state_path = tmp.join("oversized.crystal-state");
        let over = MAX_INSTALLER_PART_BYTES + RANGE_CHUNK_BYTES;
        let count = over.div_ceil(RANGE_CHUNK_BYTES) as usize;
        let bits = "0".repeat(count);
        std::fs::write(&state_path, format!("{over}:{RANGE_CHUNK_BYTES}:{bits}\n")).unwrap();
        assert!(ChunkState::load_any(&state_path).is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pe32_inspector_validates_x86_headers_and_authenticode_directory() {
        let tmp = std::env::temp_dir().join(format!(
            "crystal-pe32-inspect-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let bare_mz = tmp.join("fake.exe");
        std::fs::write(&bare_mz, b"MZ<html>404 Not Found</html>").unwrap();
        assert!(!has_valid_pe32_header(&bare_mz));

        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
        pe[0x94..0x96].copy_from_slice(&0x00e0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        let unsigned_pe = tmp.join("unsigned.exe");
        std::fs::write(&unsigned_pe, &pe).unwrap();
        assert!(has_valid_pe32_header(&unsigned_pe));
        assert!(!pe_has_authenticode_cert_table(&unsigned_pe));

        let sec_dir = opt + 96 + 4 * 8;
        pe[sec_dir..sec_dir + 4].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_dir + 4..sec_dir + 8].copy_from_slice(&0x400u32.to_le_bytes());
        let signed_pe = tmp.join("signed.exe");
        std::fs::write(&signed_pe, &pe).unwrap();
        assert!(has_valid_pe32_header(&signed_pe));
        assert!(pe_has_authenticode_cert_table(&signed_pe));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn l_p2_2_proton_winetricks_sets_wine64_path_and_pfx_subdir() {
        let tmp = std::env::temp_dir().join(format!(
            "crystal-proton-wt-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let proton_bin = tmp.join("Proton/files/bin");
        std::fs::create_dir_all(&proton_bin).unwrap();
        std::fs::write(proton_bin.join("wine"), b"").unwrap();
        std::fs::write(proton_bin.join("wine64"), b"").unwrap();
        std::fs::write(proton_bin.join("wineserver"), b"").unwrap();

        let compat = tmp.join("compatdata/230330");
        std::fs::create_dir_all(compat.join("pfx")).unwrap();
        let resolved_pfx = resolve_winetricks_prefix_dir(&compat, false);
        assert_eq!(resolved_pfx, compat.join("pfx"));

        let fresh_proton_pfx = resolve_winetricks_prefix_dir(&tmp.join("fresh-compat"), true);
        assert_eq!(fresh_proton_pfx, tmp.join("fresh-compat/pfx"));

        let cmd = build_direct_proton_winetricks_cmd(
            Path::new("/usr/bin/winetricks"),
            &resolved_pfx,
            &tmp.join("Proton"),
            "dotnet48",
        );
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into_owned(), v?.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(envs.get("WINEPREFIX").unwrap(), &resolved_pfx.to_string_lossy().into_owned());
        assert_eq!(envs.get("WINE").unwrap(), &proton_bin.join("wine").to_string_lossy().into_owned());
        assert_eq!(envs.get("WINE64").unwrap(), &proton_bin.join("wine64").to_string_lossy().into_owned());
        assert_eq!(
            envs.get("WINESERVER").unwrap(),
            &proton_bin.join("wineserver").to_string_lossy().into_owned()
        );
        assert!(
            envs.get("PATH")
                .unwrap()
                .starts_with(&format!("{}:", proton_bin.display()))
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
