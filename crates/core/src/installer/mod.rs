//! Cross-platform Official FINAL FANTASY XI & PlayOnline Installer (Windows + Linux).
//!
//! Handles the 3-step retail setup workflow:
//! 1. **Download:** Resolves official Square Enix `manifest_{us,eu,jp}.json` (`FFXI_{US,EU,JP}.p01..p0N`)
//!    from `download.playonline.com` (with legacy `.part1.exe`/`.rar` fallback), downloads with
//!    16-stream adaptive 128 MiB coalesced-span HTTP/2 range transfers, per-part SHA-256 verification,
//!    resume, MB/s + ETA telemetry, and atomic `.crystal-part` commits.
//! 2. **Extract:** Natively verifies `archiveSha256` and unpacks Square Enix's `FXPK` v1 + `LZMS` + `tar`
//!    container in parallel across CPU cores on both Linux and Windows (with legacy WinRAR SFX /
//!    `unrar` / `7z` fallback if older `.part1.exe` files are present).
//! 3. **Setup:** Runs official `FFXISetup.exe` natively on Windows or inside a managed
//!    Wine/Proton prefix (`~/.local/share/crystal-launcher/prefixes/retail-<region>`) on Linux,
//!    then signals `Engine` to discover and register the installation.

pub(crate) mod cab_lzx;
pub(crate) mod cab_pool;
pub(crate) mod cab_stream;
mod cab_writer;
pub(crate) mod cfb;
mod chunk_queue;
pub(crate) mod direct_cli;
pub(crate) mod direct_install;
mod direct_pipelines;
mod direct_stream_sink;
pub(crate) mod direct_reg;
mod direct_reg_apply;
mod download;
mod download_workers;
mod extract;
mod fxpk_tar;
mod http_fxpk_stream;
mod lzms;
pub(crate) mod lzx;
pub(crate) mod msi_cfb;
mod msi_codepage;
mod tar;
#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod stream_tests;
#[cfg(test)]
mod tests;
pub mod tools;
#[cfg(test)]
mod tools_tests;
mod transport;
mod win_accel;
mod wine_tools;

use chunk_queue::{state_path_for_staging, ChunkState};
use crate::http::{
    HttpError, host_matches_any, parse_https_host_and_path,
    validate_redirect_location,
};
use crate::util::inspect_pe32_file;
use crystal_ipc::Region;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use thiserror::Error;

pub use crate::util::format_bytes;
pub use tools::{
    ASHITA_ARCHIVE_URL, ASHITA_OFFICIAL_URL, ToolInstallProgress, WINDOWER_FALLBACK_URLS,
    WINDOWER_OFFICIAL_URL, is_allowed_ashita_url, is_allowed_windower_url,
    parse_windower_download_url, resolve_ashita_install_dir, resolve_windower_install_dir,
    run_download_windower4, run_install_ashita_v4,
};
pub use direct_install::{repair_installation_registration, run_direct_install_cli_from_file};
#[cfg(target_os = "windows")]
pub use direct_install::run_apply_install_reg_cli_from_file;
pub use download::run_download_official_installer;
pub use extract::{run_extract_official_installer, run_official_setup};
pub(crate) use transport::{download_file_resumable, fetch_page_html};
pub use wine_tools::{
    prefix_has_dotnet48, prefix_missing_windower_linux_verbs, run_install_windower_linux_deps,
    run_windower4_bootstrapper,
};
pub(crate) use tools::extract_zip_archive;

/// Estimated fallback size (~7.7 GB) used only if a server omits `Content-Length`.
pub(super) const ESTIMATED_TOTAL_BYTES: u64 = 7_700_000_000;
/// Concurrent HTTP range streams across all parts to saturate broadband / gigabit links.
pub(super) const MAX_PARALLEL_STREAMS: usize = 16;
/// 16 MiB byte-range slice size: fast TCP window ramp-up, near-zero tail drag, fine resume granularity.
pub(super) const RANGE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum file size worth splitting into multi-stream range slices.
pub(super) const MIN_RANGED_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// 256 KiB streaming read/write buffer per worker thread.
pub(super) const IO_BUF_BYTES: usize = 256 * 1024;
/// Automatic per-chunk retry budget on transient CDN disconnects.
pub(super) const MAX_CHUNK_ATTEMPTS: usize = 3;
/// Hard per-file ceiling (8 GiB) on `Content-Length`, `ChunkState`, and single downloads.
pub(super) const MAX_INSTALLER_PART_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum HTML page scrape response size (512 KiB).
pub(super) const MAX_PAGE_HTML_BYTES: u64 = 512 * 1024;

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

impl From<HttpError> for InstallerError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Cancelled => Self::Cancelled,
            HttpError::Io(e) => Self::Io(e),
            other => Self::Network(other.to_string()),
        }
    }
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

/// One downloadable official installer archive part (`FFXI_US.p01` or legacy `FFXIFullSetup_US.part1.exe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerPart {
    pub filename: String,
    pub url: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
}

/// Instant on-disk inspection of the selected region's installer folder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalInstallerStatus {
    pub installer_dir: PathBuf,
    pub linux_prefix: Option<PathBuf>,
    pub parts_downloaded: usize,
    pub parts_expected: usize,
    pub partial_files: usize,
    pub downloaded_bytes: u64,
    pub has_part1: bool,
    pub is_fxpk_format: bool,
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

pub(crate) fn has_valid_pe32_header(path: &Path) -> bool {
    inspect_pe32_file(path).is_some()
}

pub(crate) fn pe_has_authenticode_cert_table(path: &Path) -> bool {
    inspect_pe32_file(path).is_some_and(|h| h.has_cert_table)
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

fn is_allowed_windower_lua_url(url: &str) -> bool {
    let Some((host_low, path)) = parse_https_host_and_path(url) else {
        return false;
    };
    (host_low == "github.com" || host_low == "codeload.github.com")
        && path.to_ascii_lowercase().starts_with("/windower/lua/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlTrustPolicy {
    SquareEnix,
    Windower,
    WindowerLua,
    Ashita,
    GithubRelease,
}

impl UrlTrustPolicy {
    fn from_initial_url(url: &str) -> Result<Self, InstallerError> {
        if is_allowed_square_enix_url(url) {
            Ok(Self::SquareEnix)
        } else if is_allowed_windower_url(url) {
            Ok(Self::Windower)
        } else if is_allowed_windower_lua_url(url) {
            Ok(Self::WindowerLua)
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
            Self::WindowerLua => is_allowed_windower_lua_url(effective_url),
            Self::Ashita => is_allowed_ashita_url(effective_url),
            Self::GithubRelease => is_allowed_github_release_cdn_url(effective_url),
        }
    }

    fn allows_redirect_location(self, location: &str) -> bool {
        validate_redirect_location(
            location,
            |u| self.allows_effective_url(u),
            |rel| match self {
                Self::Ashita => {
                    !rel.starts_with('/')
                        || rel.to_ascii_lowercase().starts_with("/ashitaxi/ashita-v4beta/")
                }
                Self::WindowerLua => {
                    !rel.starts_with('/')
                        || rel.to_ascii_lowercase().starts_with("/windower/lua/")
                }
                Self::SquareEnix | Self::Windower | Self::GithubRelease => true,
            },
        )
    }
}

/// Scan `href=...` attributes in `html`, filtering out traversal/control-char junk and invoking
/// `visit(trimmed_href, filename)` for each candidate. Return `true` from `visit` to stop early.
pub(crate) fn scan_html_hrefs(html: &str, mut visit: impl FnMut(&str, &str) -> bool) {
    let lower_html = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let bytes = html.as_bytes();

    while let Some(rel) = lower_html[cursor..].find("href=") {
        let after = cursor + rel + 5;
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
        if visit(trimmed, filename) {
            break;
        }
    }
}

/// Resolve an `href` value against `origin` and `base_dir`, upgrading `http://` to `https://`.
pub(crate) fn resolve_https_href(trimmed: &str, origin: &str, base_dir: &str) -> String {
    if trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("https://{rest}")
    } else if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if trimmed.starts_with('/') {
        format!("{origin}{trimmed}")
    } else {
        format!("{base_dir}{trimmed}")
    }
}

/// Spawn a detached background reader draining lines from a child stdout/stderr pipe.
/// Intentionally detached so Wine/Proton `wineserver` inheriting FDs never deadlocks `.join()`.
pub(crate) fn spawn_pipe_drainer<R, F>(pipe: Option<R>, mut on_line: F)
where
    R: Read + Send + 'static,
    F: FnMut(&str) + Send + 'static,
{
    let Some(pipe) = pipe else { return };
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines().map_while(Result::ok) {
            let clean = line.trim();
            if !clean.is_empty() {
                on_line(clean);
            }
        }
    });
}

pub(super) fn is_valid_official_part_filename(filename: &str) -> bool {
    fxpk_tar::is_valid_fxpk_part_filename(filename) || is_valid_ffxi_setup_part_filename(filename)
}

pub(super) fn is_valid_ffxi_setup_part_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("ffxifullsetup_") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 12
        && bytes[0].is_ascii_alphabetic()
        && bytes[1].is_ascii_alphabetic()
        && &rest[2..7] == ".part"
        && (b'1'..=b'9').contains(&bytes[7])
        && bytes[8] == b'.'
        && (&rest[9..12] == "exe" || &rest[9..12] == "rar")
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
            if crate::winreg::prefix_drive_c(&base).is_some() {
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
    let local_manifest = fxpk_tar::load_local_manifest(&dir, region);
    let fxpk_expected = local_manifest.as_ref().map(|m| m.parts.len()).unwrap_or(5);

    let mut fxpk_downloaded = 0usize;
    let mut fxpk_partial = 0usize;
    let mut fxpk_bytes = 0u64;
    let mut fxpk_has_p01 = false;
    let mut fxpk_percents = vec![0u8; fxpk_expected.max(1)];
    let mut saw_any_fxpk = local_manifest.is_some();

    let mut leg_downloaded = 0usize;
    let mut leg_partial = 0usize;
    let mut leg_bytes = 0u64;
    let mut leg_has_part1 = false;
    let mut leg_percents = vec![0u8; 5];

    let legacy_prefix = format!("ffxifullsetup_{}", fxpk_tar::region_path_seg(region));
    let mut dir_files: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut completed_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if !lower.ends_with(".crystal-part") && !lower.ends_with(".crystal-state") && len > 0 {
                completed_files.insert(lower.clone());
            }
            dir_files.push((lower, p, len));
        }
    }

    for (lower, p, len) in dir_files {
        if let Some(base_lower) = lower.strip_suffix(".crystal-part")
            && completed_files.contains(base_lower)
        {
            continue;
        }

        if let Some(pnum) = fxpk_tar::parse_fxpk_part_number(region, &lower) {
            saw_any_fxpk = true;
            let idx = pnum - 1;
            if idx >= fxpk_percents.len() {
                fxpk_percents.resize(idx + 1, 0);
            }
            if lower.ends_with(".crystal-part") {
                fxpk_partial += 1;
                let state = ChunkState::load_any(&state_path_for_staging(&p));
                let partial_bytes = state.as_ref().map(ChunkState::completed_bytes).unwrap_or(len);
                fxpk_bytes = fxpk_bytes.saturating_add(partial_bytes);
                let pct = state
                    .map(|s| {
                        ((s.completed_bytes().saturating_mul(100)) / s.total_size.max(1)).min(99)
                            as u8
                    })
                    .unwrap_or(1);
                fxpk_percents[idx] = fxpk_percents[idx].max(pct);
            } else {
                fxpk_downloaded += 1;
                fxpk_bytes = fxpk_bytes.saturating_add(len);
                if pnum == 1 {
                    fxpk_has_p01 = true;
                }
                fxpk_percents[idx] = 100;
            }
            continue;
        }

        let leg_idx = (1..=5).find(|n| lower.contains(&format!("part{n}"))).map(|n| n - 1);
        if lower.ends_with(".crystal-part") && lower.starts_with(&legacy_prefix) {
            leg_partial += 1;
            let state = ChunkState::load_any(&state_path_for_staging(&p));
            let partial_bytes = state.as_ref().map(ChunkState::completed_bytes).unwrap_or(len);
            leg_bytes = leg_bytes.saturating_add(partial_bytes);
            if let Some(i) = leg_idx {
                let pct = state
                    .map(|s| {
                        ((s.completed_bytes().saturating_mul(100)) / s.total_size.max(1)).min(99)
                            as u8
                    })
                    .unwrap_or(1);
                leg_percents[i] = leg_percents[i].max(pct);
            }
        } else if lower.starts_with(&legacy_prefix)
            && (lower.ends_with(".exe") || lower.ends_with(".rar"))
        {
            leg_downloaded += 1;
            leg_bytes = leg_bytes.saturating_add(len);
            if lower.contains("part1") && lower.ends_with(".exe") {
                leg_has_part1 = true;
            }
            if let Some(i) = leg_idx {
                leg_percents[i] = 100;
            }
        }
    }

    let use_fxpk = saw_any_fxpk || (leg_downloaded == 0 && leg_partial == 0);
    let setup_exe = find_setup_exe_for_region(&dir, region);
    if use_fxpk {
        let parts_expected = fxpk_percents.len().max(fxpk_expected);
        LocalInstallerStatus {
            installer_dir: dir,
            linux_prefix,
            parts_downloaded: fxpk_downloaded,
            parts_expected,
            partial_files: fxpk_partial,
            downloaded_bytes: fxpk_bytes,
            has_part1: fxpk_has_p01,
            is_fxpk_format: true,
            setup_exe,
            part_percents: fxpk_percents,
        }
    } else {
        LocalInstallerStatus {
            installer_dir: dir,
            linux_prefix,
            parts_downloaded: leg_downloaded,
            parts_expected: 5,
            partial_files: leg_partial,
            downloaded_bytes: leg_bytes,
            has_part1: leg_has_part1,
            is_fxpk_format: false,
            setup_exe,
            part_percents: leg_percents,
        }
    }
}

/// Strictly verify that an extracted download URL belongs to an official Square Enix HTTPS host.
pub fn is_allowed_square_enix_url(url: &str) -> bool {
    const ALLOWED_SUFFIXES: [&str; 3] = [
        "playonline.com",
        "square-enix.com",
        "square-enix-games.com",
    ];
    parse_https_host_and_path(url).is_some_and(|(host, _)| host_matches_any(&host, &ALLOWED_SUFFIXES))
}

/// Parse official Square Enix `FFXIFullSetup_*.part*.{exe,rar}` links from `install_win.html`.
pub fn parse_official_installer_urls(html: &str, region: Region) -> Vec<InstallerPart> {
    let base_dir = match region {
        Region::Us => "https://www.playonline.com/ff11us/download/media/",
        Region::Eu => "https://www.playonline.com/ff11eu/download/media/",
        Region::Jp => "https://www.playonline.com/ff11/download/media/",
    };

    let mut parts: Vec<InstallerPart> = Vec::new();
    scan_html_hrefs(html, |trimmed, filename| {
        if !is_valid_ffxi_setup_part_filename(filename) {
            return false;
        }
        let resolved = resolve_https_href(trimmed, "https://www.playonline.com", base_dir);
        if is_allowed_square_enix_url(&resolved)
            && !parts.iter().any(|p| p.filename.eq_ignore_ascii_case(filename))
        {
            parts.push(InstallerPart {
                filename: filename.to_string(),
                url: resolved,
                size_bytes: None,
                sha256: None,
            });
        }
        false
    });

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
    ["part1.exe", "part2.rar", "part3.rar", "part4.rar", "part5.rar"]
        .into_iter()
        .map(|ext| {
            let filename = format!("FFXIFullSetup_{code}.{ext}");
            let url = format!("https://gdl.square-enix.com/ffxi/download/{seg}/{filename}");
            InstallerPart {
                filename,
                url,
                size_bytes: None,
                sha256: None,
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

fn find_region_subdir(parent: &Path, region: Region) -> Option<PathBuf> {
    let target = format!("ffxifullsetup_{}", fxpk_tar::region_path_seg(region));
    let entries = std::fs::read_dir(parent).ok()?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(&target))
        {
            return Some(entry.path());
        }
    }
    None
}

fn has_other_region_subdir(parent: &Path, region: Region) -> bool {
    let own = format!("ffxifullsetup_{}", fxpk_tar::region_path_seg(region));
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_symlink() || !ft.is_dir() {
            return false;
        }
        entry.file_name().to_str().is_some_and(|n| {
            let low = n.to_ascii_lowercase();
            matches!(
                low.as_str(),
                "ffxifullsetup_us" | "ffxifullsetup_eu" | "ffxifullsetup_jp"
            ) && low != own
        })
    })
}

/// Locate `FFXISetup.exe` scoped strictly to `region` inside `dir` (isolating US/EU/JP inside
/// shared custom installer directories).
pub(super) fn find_setup_exe_for_region(dir: &Path, region: Region) -> Option<PathBuf> {
    let extracted = dir.join("extracted");
    if let Some(region_sub) = find_region_subdir(&extracted, region)
        && let Some(found) = find_setup_exe(&region_sub)
    {
        return Some(found);
    }
    if let Some(region_sub) = find_region_subdir(dir, region)
        && let Some(found) = find_setup_exe(&region_sub)
    {
        return Some(found);
    }
    // Only fall back to flat top-level `FFXISetup.exe` / `Setup.exe` (depth 0, never recursing
    // into sibling region folders) when no other region's folder is present.
    if !has_other_region_subdir(&extracted, region) && !has_other_region_subdir(dir, region) {
        if let Some(found) = find_named_file_depth(&extracted, "ffxisetup.exe", 0)
            .or_else(|| find_named_file_depth(&extracted, "setup.exe", 0))
        {
            return Some(found);
        }
        if let Some(found) = find_named_file_depth(dir, "ffxisetup.exe", 0)
            .or_else(|| find_named_file_depth(dir, "setup.exe", 0))
        {
            return Some(found);
        }
    }
    None
}

pub(crate) fn find_named_file_depth(dir: &Path, needle_lower: &str, depth: usize) -> Option<PathBuf> {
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
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case(needle_lower))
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

