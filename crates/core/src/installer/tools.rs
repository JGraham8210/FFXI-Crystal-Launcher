//! Third-party launch tool installation (Windower 4 & Ashita v4), Linux `.NET 4.8` prefix
//! setup, and hardened ZIP extraction & config-preserving directory merges.

use super::{
    InstallerError, download_file_resumable, fetch_page_html, find_named_file_depth, format_bytes,
    has_valid_pe32_header, resolve_https_href, scan_html_hrefs,
};
use crate::http::{host_matches_domain, parse_https_host_and_path};
use crate::util::{
    TreeCopyAction, TreeCopyOpts, copy_tree_with, reject_if_symlink, reject_symlinks_in_tree,
    rename_with_retry,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

/// Maximum total uncompressed size accepted when pre-scanning a ZIP archive.
const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;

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

/// Strictly verify that a Windower 4 download URL belongs to an official `windower.net` host.
pub fn is_allowed_windower_url(url: &str) -> bool {
    parse_https_host_and_path(url).is_some_and(|(host, _)| host_matches_domain(&host, "windower.net"))
}

/// Parse an official `Windower.exe` (or `Windower4*.exe`) download link from `windower.net` HTML.
pub fn parse_windower_download_url(html: &str) -> Option<String> {
    let mut found = None;
    scan_html_hrefs(html, |trimmed, filename| {
        if !is_valid_windower_exe_filename(filename) {
            return false;
        }
        let resolved = resolve_https_href(trimmed, "https://www.windower.net", "https://www.windower.net/");
        if is_allowed_windower_url(&resolved) {
            found = Some(resolved);
            return true;
        }
        false
    });
    found
}

pub(super) fn resolve_tool_install_dir(wine_prefix: Option<&str>, data_dir: &Path, folder: &str) -> PathBuf {
    #[cfg(not(target_os = "windows"))]
    if let Some(raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty())
        && let Some(drive_c) = crate::winreg::prefix_drive_c(Path::new(raw))
    {
        return drive_c.join(folder);
    }
    #[cfg(target_os = "windows")]
    let _ = wine_prefix;
    data_dir.join(folder)
}

/// Resolve the destination directory for installing Windower 4 without admin UAC.
pub fn resolve_windower_install_dir(wine_prefix: Option<&str>, data_dir: &Path) -> PathBuf {
    resolve_tool_install_dir(wine_prefix, data_dir, "Windower4")
}

/// Resolve the destination directory for installing Ashita v4 without admin UAC.
pub fn resolve_ashita_install_dir(wine_prefix: Option<&str>, data_dir: &Path) -> PathBuf {
    resolve_tool_install_dir(wine_prefix, data_dir, "Ashita4")
}

/// Download official `Windower.exe` directly from `windower.net` into `dest_dir` and verify it is
/// a valid Windows PE32 binary before committing.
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
                if super::pe_has_authenticode_cert_table(&staging) {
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

    commit_staged_tool_binary(&staging, &final_exe)?;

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

/// Atomically replace `final_exe` with `staging` (clearing read-only attributes inside
/// `rename_with_retry`) without prematurely deleting an existing working binary, and clean up
/// `staging` on any error.
pub(super) fn commit_staged_tool_binary(
    staging: &Path,
    final_exe: &Path,
) -> Result<(), InstallerError> {
    if let Err(e) = reject_if_symlink(final_exe) {
        let _ = std::fs::remove_file(staging);
        return Err(InstallerError::Setup(e.to_string()));
    }
    if let Err(e) = rename_with_retry(staging, final_exe) {
        let _ = std::fs::remove_file(staging);
        return Err(e.into());
    }
    Ok(())
}


pub fn is_allowed_ashita_url(url: &str) -> bool {
    let Some((host_low, path)) = parse_https_host_and_path(url) else {
        return false;
    };
    (host_low == "github.com" || host_low == "codeload.github.com")
        && path.to_ascii_lowercase().starts_with("/ashitaxi/ashita-v4beta/")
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
    // Keep `.zip` extension so Windows PowerShell `Expand-Archive` fallback accepts the file.
    let staging_zip = dest_dir.join(".crystal-ashita-v4beta.part.zip");
    let _ = std::fs::remove_file(&staging_zip);
    let _ = std::fs::remove_file(dest_dir.join(".crystal-ashita-v4beta.zip.part"));

    let emit = |active: bool,
                succeeded: bool,
                percent: u8,
                step: String,
                detail: String,
                dll: Option<PathBuf>| {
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

    let staging_dir = crate::util::ScratchDir::new_in(dest_dir, ".crystal-ashita-staging")?;
    let extract_res = extract_zip_archive(&staging_zip, staging_dir.path());
    let _ = std::fs::remove_file(&staging_zip);
    extract_res?;

    let Some(staged_dll) = find_named_file_depth(staging_dir.path(), "ashita.dll", 4) else {
        return Err(InstallerError::Extract(
            "Ashita.dll not found inside downloaded archive".into(),
        ));
    };
    if !has_valid_pe32_header(&staged_dll) {
        return Err(InstallerError::Extract(
            "Ashita.dll inside archive is not a valid 32-bit Windows PE binary".into(),
        ));
    }
    let source_root = staged_dll
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| staging_dir.path().to_path_buf());

    emit(
        true,
        false,
        92,
        "Installing Ashita v4 files…".into(),
        format!("Copying into {} (keeping existing config/)", dest_dir.display()),
        None,
    );

    merge_tool_tree_preserving_config(&source_root, dest_dir)?;
    drop(staging_dir);

    let final_dll = find_named_file_depth(dest_dir, "ashita.dll", 1)
        .unwrap_or_else(|| dest_dir.join("Ashita.dll"));

    // Record the upstream Ashita commit stamp BEFORE emitting `rescan_tools: true` so the
    // follow-up `CheckHookUpdates` reads the fresh stamp cleanly without racing.
    crate::tool_updates::stamp_ashita_after_install(dest_dir);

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

#[cfg(any(target_os = "windows", test))]
pub(super) fn build_expand_archive_ps_script(zip_path: &Path, out_dir: &Path) -> String {
    let zip_expr = crate::prereqs::ps_b64_utf8_literal(&zip_path.to_string_lossy());
    let out_expr = crate::prereqs::ps_b64_utf8_literal(&out_dir.to_string_lossy());
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $zip = {zip_expr}\n\
         $dst = {out_expr}\n\
         Expand-Archive -Force -LiteralPath $zip -DestinationPath $dst"
    )
}

pub(crate) fn extract_zip_archive(zip_path: &Path, out_dir: &Path) -> Result<(), InstallerError> {
    use std::process::{Command, Stdio};

    reject_if_symlink(zip_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    reject_if_symlink(out_dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
    crate::util::check_zip_archive_safe(zip_path, MAX_ZIP_UNCOMPRESSED_BYTES)
        .map_err(|e| InstallerError::Extract(e.to_string()))?;

    let mut attempts: Vec<(&str, Command)> = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        use crate::util::find_on_path;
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
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if let Some(tar_bin) = crate::util::system_tar() {
            let mut c = Command::new(tar_bin);
            c.creation_flags(CREATE_NO_WINDOW)
                .args(["-xf"])
                .arg(zip_path)
                .arg("-C")
                .arg(out_dir);
            attempts.push(("tar", c));
        }
        let ps_script = build_expand_archive_ps_script(zip_path, out_dir);
        let encoded = crate::prereqs::encode_powershell_encoded_command(&ps_script);
        let mut ps_cmd = Command::new(crate::util::system_powershell());
        ps_cmd
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]);
        attempts.push(("PowerShell Expand-Archive", ps_cmd));
    }

    let mut errors = Vec::new();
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
                    return Err(InstallerError::Extract(err.to_string()));
                }
                return Ok(());
            }
            Ok(out) => errors.push(format!(
                "{label}: {} ({})",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("{label}: {e}")),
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

/// Recursively merge `src` into `dst`, preserving existing user files under top-level `config/`
/// and `scripts/` while still updating Ashita-owned core offset/pointer/DAT-map files
/// (`config/ashita/ashita.*.ini`) and using atomic retries so Windows Defender never truncates DLLs.
pub(crate) fn merge_tool_tree_preserving_config(src: &Path, dst: &Path) -> Result<(), InstallerError> {
    let opts = TreeCopyOpts {
        case_insensitive_dest: true,
        atomic_files: true,
        ..Default::default()
    };
    copy_tree_with(src, dst, &opts, |rel, dst_path, is_dir| {
        if is_dir {
            return TreeCopyAction::Copy;
        }
        let in_preserved = rel
            .first()
            .is_some_and(|top| top == "config" || top == "scripts");
        if !in_preserved {
            return TreeCopyAction::Copy;
        }
        let is_core_ashita_ini = rel.len() == 3
            && rel[0] == "config"
            && rel[1] == "ashita"
            && rel[2].starts_with("ashita.")
            && rel[2].ends_with(".ini");
        if is_core_ashita_ini || std::fs::symlink_metadata(dst_path).is_err() {
            TreeCopyAction::Copy
        } else {
            TreeCopyAction::Skip
        }
    })
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            InstallerError::Extract(e.to_string())
        } else {
            InstallerError::Io(e)
        }
    })
}

