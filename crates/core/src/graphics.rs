//! Managed `dgVoodoo2`, ReShade, and `XIris` staging with SHA-256 verification.
//!
//! Keeps wrapper DLLs (`D3D8.dll`, `dgVoodoo.conf`, ReShade presets, `XIris`) isolated under
//! `<data_dir>/graphics/` alongside a synchronized `pol.exe` copy without modifying FFXI's folder.

use crate::installer::{download_file_resumable, extract_zip_archive};
use crate::util::{sha256_file_hex, sha256_hex, write_private_atomic};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;

const DG_URL: &str =
    "https://github.com/dege-diosg/dgVoodoo2/releases/download/2.87.6/dgVoodoo2_87_6.zip";
const DG_SHA256: &str = "9afa493396feec7108f42a2d97661eef96bbaac5addf0dfb5cfbc3001cd76a0a";
const DG_EXPECTED_BYTES: u64 = 9_244_362;
pub const DG_D3D8_SHA256: &str = "25a0ceeb85fcc4675c6f964442eecc14fedd504effd39c931a627249ad4685e2";
pub const DG_CPL_SHA256: &str = "db43fd68878de5a088897cc2dbabc4b2254cfc32bb29a3d2c2dc60e5512eb9a1";
const DG_CONF_STOCK_SHA256: &str =
    "45cc0eb8e6ed4f067aca1b2e4ac1268dfbd164bbbd06d264c53e8a60642c4dbf";
const MAX_DGVOODOO_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INI_BYTES: u64 = 1024 * 1024;
const MAX_COPY_DEPTH: usize = 16;
const PORTABLE_RESHADE_PRESET_PATH: &str = r".\CrystalPreset.ini";

/// Clean tuned fallback `dgVoodoo.default.conf` used when migrating a user-customized v1
/// `dgVoodoo.conf` that lacks `dgVoodoo.conf.stock`, so "Reset to defaults" never re-applies
/// the user's old custom overrides (`Resolution = 2x`, custom `VRAM`, etc.).
const FALLBACK_TUNED_DG_DEFAULT_CONF: &str = "\
; Crystal Launcher tuned dgVoodoo2 2.87.6 baseline\r\n\
[General]\r\n\
OutputAPI                            = d3d11_fl11_0\r\n\
CaptureMouse                         = false\r\n\
\r\n\
[GeneralExt]\r\n\
FullscreenAttributes                 = fake\r\n\
\r\n\
[DirectX]\r\n\
Resolution                           = unforced\r\n\
VRAM                                 = 1024\r\n\
dgVoodooWatermark                    = false\r\n\
FastVideoMemoryAccess                = true\r\n";

/// Crystal's tuned `dgVoodoo.conf` defaults for FFXI (ported from Crystal Launcher v1.2.9).
const DG_CONF_DEFAULTS: &[(&str, &str, &str)] = &[
    ("General", "OutputAPI", "d3d11_fl11_0"),
    ("General", "CaptureMouse", "false"),
    ("GeneralExt", "FullscreenAttributes", "fake"),
    ("DirectX", "VRAM", "1024"),
    ("DirectX", "dgVoodooWatermark", "false"),
    ("DirectX", "FastVideoMemoryAccess", "true"),
];

/// Crystal 1.0.8 seed: stock `dgVoodoo.conf` with only the watermark turned off.
const DG_CONF_WATERMARK_OFF: &[(&str, &str, &str)] = &[("DirectX", "dgVoodooWatermark", "false")];

/// Stock 2.87.6 values for the non-watermark keys tuned by `DG_CONF_DEFAULTS`.
const DG_CONF_STOCK_VALUES: &[(&str, &str, &str)] = &[
    ("General", "OutputAPI", "bestavailable"),
    ("General", "CaptureMouse", "true"),
    ("GeneralExt", "FullscreenAttributes", ""),
    ("DirectX", "VRAM", "256"),
    ("DirectX", "FastVideoMemoryAccess", "false"),
];

/// SHA-256 hashes of untouched past stock/watermark-off configs seeded by Crystal:
/// 2.87.5 stock with watermark off, and 2.87.6 untouched stock.
const DG_CONF_PAST_SEEDS: &[&str] = &[
    "74931eed2e09702a75343b9aa5fe141c350d14381e3c2db1bcdc9954c57b48e4",
    DG_CONF_STOCK_SHA256,
];

pub const RESHADE_OFFICIAL_URL: &str = "https://reshade.me/";
pub const XIRIS_OFFICIAL_URL: &str = "https://github.com/KraturLabs/XIris";
pub const XIRIS_RELEASES_URL: &str = "https://github.com/KraturLabs/XIris/releases/latest";

const XIRIS_API_LATEST_URL: &str =
    "https://api.github.com/repos/KraturLabs/XIris/releases/latest";
const XIRIS_ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/KraturLabs/XIris/releases/download/";
const XIRIS_ALLOWED_HTML_PREFIX: &str = "https://github.com/KraturLabs/XIris/";
const XIRIS_FALLBACK_TAG: &str = "v1.0.3";
const XIRIS_FALLBACK_ASSET: &str = "XIris-1.0.3.zip";
const XIRIS_FALLBACK_URL: &str =
    "https://github.com/KraturLabs/XIris/releases/download/v1.0.3/XIris-1.0.3.zip";
const XIRIS_FALLBACK_SHA256: &str =
    "8604b69dc18c6d80f06a4ce7744954b211b9a3f709d7ca07278d9cd491798fc9";
const XIRIS_FALLBACK_BYTES: u64 = 113_954_977;
const MAX_XIRIS_RELEASE_JSON_BYTES: u64 = 512 * 1024;
const MAX_XIRIS_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(not(target_os = "windows"))]
const XIRIS_LINUX_D3D12_SHIM32: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/xiris_d3d12_shim32.dll"));

#[cfg(not(target_os = "windows"))]
const XIRIS_LINUX_D3D12_SHIM64: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/xiris_d3d12_shim64.dll"));

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct XIrisReleaseInfo {
    /// GitHub release tag (e.g. `"v1.0.3"`).
    pub tag: String,
    /// Official release zip asset filename (e.g. `"XIris-1.0.3.zip"`).
    pub asset_name: String,
    /// Verified `https://github.com/KraturLabs/XIris/releases/download/...` URL.
    pub download_url: String,
    /// Expected zip byte length from GitHub Releases metadata.
    pub size: u64,
    /// Official GitHub SHA-256 hex digest when published on the release asset.
    pub sha256: Option<String>,
    /// GitHub release notes page URL.
    pub html_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum XIrisUpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        version: String,
    },
    Available(XIrisReleaseInfo),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XIrisInstallOutcome {
    pub dir: PathBuf,
    pub version: String,
    pub refreshed_addons: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XIrisAddonStatus {
    pub windower_installed: bool,
    pub ashita_installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct XIrisManifest {
    version: String,
    asset_name: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DgVoodooProgress {
    pub active: bool,
    pub step: String,
    pub percent: u8,
    pub error: Option<String>,
}

pub fn dgvoodoo_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("graphics").join("dgVoodoo2-2.87.6")
}

pub fn dgvoodoo_installed(dir: &Path) -> bool {
    dir.join("D3D8.dll").is_file()
        && dir.join("pol.exe").is_file()
        && dir.join("dgVoodoo.conf").is_file()
}

pub fn reshade_preset_staged(data_dir: &Path) -> bool {
    let dir = dgvoodoo_dir(data_dir);
    dir.join("CrystalPreset.ini").is_file() || dir.join("ReShade.ini").is_file()
}

/// Inspect on-disk ReShade DLL state inside the managed `dgVoodoo2` directory:
/// - `Some(true)` if an active `dxgi.dll` or `d3d11.dll` is staged (and not a symlink)
/// - `Some(false)` if only disabled `dxgi.dll.disabled` / `d3d11.dll.disabled` exists
/// - `None` if no ReShade DLLs are staged on disk
pub fn detect_reshade_dll_state(data_dir: &Path) -> Option<bool> {
    let dir = dgvoodoo_dir(data_dir);
    if is_regular_non_symlink(&dir.join("dxgi.dll"))
        || is_regular_non_symlink(&dir.join("d3d11.dll"))
    {
        Some(true)
    } else if is_regular_non_symlink(&dir.join("dxgi.dll.disabled"))
        || is_regular_non_symlink(&dir.join("d3d11.dll.disabled"))
    {
        Some(false)
    } else {
        None
    }
}

/// Verify that `dgVoodooCpl.exe` inside `dgvoodoo_dir(data_dir)` is a regular non-symlink file
/// matching the official dgVoodoo2 2.87.6 SHA-256 (`DG_CPL_SHA256`) before launching it.
pub fn verify_dgvoodoo_cpl(data_dir: &Path) -> io::Result<PathBuf> {
    let cpl = dgvoodoo_dir(data_dir).join("dgVoodooCpl.exe");
    let meta = fs::symlink_metadata(&cpl)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dgVoodooCpl.exe is missing or is a symbolic link.",
        ));
    }
    verify_sha256(&cpl, DG_CPL_SHA256)?;
    Ok(cpl)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn verify_sha256(path: &Path, expected_hex: &str) -> io::Result<()> {
    let actual = sha256_file_hex(path)?;
    if actual.eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SHA-256 mismatch (expected {expected_hex}, got {actual})"),
        ))
    }
}

fn entries(conf: &str) -> Vec<(&str, &str, &str)> {
    let mut section = "";
    let mut out = Vec::new();
    for line in conf.lines() {
        let line = line.trim();
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|l| l.split_once(']'))
            .map(|(n, _)| n.trim())
        {
            section = name;
        } else if let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with(';')) {
            out.push((section, key.trim(), value.trim()));
        }
    }
    out
}

fn meaning(conf: &str) -> BTreeMap<(String, String), String> {
    entries(conf)
        .into_iter()
        .map(|(s, k, v)| {
            (
                (s.to_ascii_lowercase(), k.to_ascii_lowercase()),
                v.to_ascii_lowercase(),
            )
        })
        .collect()
}

/// Apply `(section, key, value)` edits in-place while preserving key alignment, comments,
/// and original CRLF/LF line endings.
fn set_values(conf: &str, edits: &[(&str, &str, &str)]) -> String {
    let mut out = String::with_capacity(conf.len() + 64);
    let mut section = String::new();
    for line in conf.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some((name, _)) = trimmed.strip_prefix('[').and_then(|l| l.split_once(']')) {
            section = name.trim().to_owned();
        }
        let edit = line
            .split_once('=')
            .filter(|_| !trimmed.starts_with(';'))
            .and_then(|(head, rest)| {
                let key = head.trim();
                edits
                    .iter()
                    .find(|(s, k, _)| {
                        s.eq_ignore_ascii_case(&section) && k.eq_ignore_ascii_case(key)
                    })
                    .map(|(_, _, value)| (head, rest, *value))
            });
        match edit {
            Some((head, rest, value)) => {
                let ending = if rest.ends_with("\r\n") {
                    "\r\n"
                } else if rest.ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                let body = &rest[..rest.len() - ending.len()];
                let pad = &body[..body.len() - body.trim_start().len()];
                out.push_str(&format!("{head}={pad}{value}{ending}"));
            }
            None => out.push_str(line),
        }
    }
    out
}

/// Crystal's starting `dgVoodoo.conf`: stock config with `DG_CONF_DEFAULTS` applied.
fn baseline(stock: &str) -> String {
    set_values(stock, DG_CONF_DEFAULTS)
}

fn strip_tuned_keys(
    mut map: BTreeMap<(String, String), String>,
) -> BTreeMap<(String, String), String> {
    for &(s, k, _) in DG_CONF_DEFAULTS {
        map.remove(&(s.to_ascii_lowercase(), k.to_ascii_lowercase()));
    }
    map
}

fn is_untouched_stock_conf(conf_bytes: &[u8], reference_conf: Option<&str>) -> bool {
    let digest = sha256_hex(conf_bytes);
    if DG_CONF_PAST_SEEDS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&digest))
    {
        return true;
    }
    let text = String::from_utf8_lossy(conf_bytes);
    let have = meaning(&text);
    if let Some(reference) = reference_conf {
        let ref_stock = meaning(reference);
        let ref_base = meaning(&baseline(reference));
        if ref_stock != ref_base {
            let ref_wm = meaning(&set_values(reference, DG_CONF_WATERMARK_OFF));
            if have == ref_stock || have == ref_wm {
                return true;
            }
        }
    }
    let stock_keys_match = DG_CONF_STOCK_VALUES.iter().all(|&(s, k, v)| {
        have.get(&(s.to_ascii_lowercase(), k.to_ascii_lowercase()))
            .is_some_and(|actual| actual.eq_ignore_ascii_case(v))
    });
    if !stock_keys_match {
        return false;
    }
    if let Some(wm) = have.get(&("directx".into(), "dgvoodoowatermark".into()))
        && !wm.eq_ignore_ascii_case("true")
        && !wm.eq_ignore_ascii_case("false")
    {
        return false;
    }
    if let Some(reference) = reference_conf {
        return strip_tuned_keys(have) == strip_tuned_keys(meaning(reference));
    }
    true
}

fn backup_path(dir: &Path, name: &str) -> PathBuf {
    (0u32..)
        .map(|n| {
            dir.join(if n == 0 {
                format!("{name}.crystal-backup")
            } else {
                format!("{name}.crystal-backup-{n}")
            })
        })
        .find(|p| !p.exists())
        .expect("an unused backup filename")
}

/// Upgrade an untouched stock `dgVoodoo.conf` (and `dgVoodoo.default.conf`) in `dir` to
/// Crystal's tuned `baseline()`, saving a `.crystal-backup` copy first.
fn maybe_upgrade_stock_conf(dir: &Path) -> io::Result<bool> {
    let default_path = dir.join("dgVoodoo.default.conf");
    let default_bytes = fs::read(&default_path).ok();
    let default_text = default_bytes
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).into_owned());

    let mut upgraded = false;
    let conf_path = dir.join("dgVoodoo.conf");
    if let Ok(conf_bytes) = fs::read(&conf_path)
        && is_untouched_stock_conf(&conf_bytes, default_text.as_deref())
    {
        let conf_text = String::from_utf8_lossy(&conf_bytes);
        let tuned = baseline(&conf_text);
        if meaning(&conf_text) != meaning(&tuned) {
            fs::copy(&conf_path, backup_path(dir, "dgVoodoo.conf"))?;
            write_private_atomic(&conf_path, tuned.as_bytes())?;
            upgraded = true;
        }
    }

    if let (Some(bytes), Some(text)) = (default_bytes.as_deref(), default_text.as_deref())
        && is_untouched_stock_conf(bytes, None)
    {
        let tuned = baseline(text);
        if meaning(text) != meaning(&tuned) {
            write_private_atomic(&default_path, tuned.as_bytes())?;
        }
    }

    Ok(upgraded)
}

fn with_temp_stage<T>(dir: &Path, f: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let parent = dir
        .parent()
        .ok_or_else(|| io::Error::other("missing graphics directory parent"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".dg-stage-{:016x}", rand::random::<u64>()));
    fs::create_dir(&tmp)?;
    let res = f(&tmp);
    let _ = fs::remove_dir_all(&tmp);
    res
}

fn set_host_exec_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn is_locked_file_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
}

fn sweep_stale_old_host_binaries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| s.starts_with("pol.exe.old-"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Atomically update `pol.exe` at `dst`, falling back to renaming a Windows-locked in-use
/// `pol.exe` aside to `pol.exe.old-<nonce>` before replacing it (and sweeping retired `.old-*`
/// binaries once their processes have exited).
fn write_host_exe_resilient(dst: &Path, expected: &[u8]) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        sweep_stale_old_host_binaries(parent);
    }
    match write_private_atomic(dst, expected) {
        Ok(()) => {
            set_host_exec_permissions(dst);
            Ok(())
        }
        Err(err) if is_locked_file_error(&err) && dst.exists() => {
            let parent = dst.parent().unwrap_or_else(|| Path::new("."));
            let aside = parent.join(format!("pol.exe.old-{:016x}", rand::random::<u64>()));
            if fs::rename(dst, &aside).is_ok() {
                match write_private_atomic(dst, expected) {
                    Ok(()) => {
                        set_host_exec_permissions(dst);
                        let _ = fs::remove_file(&aside);
                        Ok(())
                    }
                    Err(retry_err) => {
                        let _ = fs::rename(&aside, dst);
                        Err(retry_err)
                    }
                }
            } else {
                Err(err)
            }
        }
        Err(err) => Err(err),
    }
}

fn remove_file_or_rename_aside_if_locked(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err)
            if is_locked_file_error(&err)
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("pol.exe")) =>
        {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let aside = parent.join(format!("pol.exe.old-{:016x}", rand::random::<u64>()));
            fs::rename(path, &aside)?;
            let _ = fs::remove_file(&aside);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Download, SHA-256 verify, and stage `dgVoodoo2` beside a copy of 32-bit `pol.exe`,
/// reporting percentage progress (`0..=100`) to `on_progress`.
pub fn install_dgvoodoo_with_progress(
    data_dir: &Path,
    host_exe: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(&str, u8),
) -> io::Result<PathBuf> {
    let dir = dgvoodoo_dir(data_dir);
    if dgvoodoo_installed(&dir) {
        on_progress("Syncing host binary…", 85);
        let _ = sync_wrapper_host(&dir, host_exe)?;
        on_progress("dgVoodoo2 ready", 100);
        return Ok(dir);
    }
    with_temp_stage(&dir, |tmp| {
        let zip = tmp.join("dgVoodoo2.zip");
        on_progress("Downloading dgVoodoo2 (9.2 MiB)…", 5);
        let mut last_pct = 5u8;
        download_file_resumable(
            DG_URL,
            &zip,
            Some(DG_EXPECTED_BYTES),
            cancel,
            |done, total| {
                let denom = total.max(DG_EXPECTED_BYTES).max(1);
                let pct = 5 + ((done.saturating_mul(75) / denom).min(75) as u8);
                if pct > last_pct {
                    last_pct = pct;
                    on_progress("Downloading dgVoodoo2…", pct);
                }
            },
        )
        .map_err(io::Error::other)?;
        on_progress("Verifying SHA-256…", 84);
        verify_sha256(&zip, DG_SHA256)?;
        crate::util::check_zip_archive_safe(&zip, MAX_DGVOODOO_ARCHIVE_BYTES)?;
        on_progress("Extracting files…", 90);
        let unpacked = tmp.join("unpacked");
        fs::create_dir(&unpacked)?;
        extract_zip_archive(&zip, &unpacked).map_err(io::Error::other)?;
        on_progress("Verifying extracted files…", 95);
        verify_sha256(&unpacked.join("MS/x86/D3D8.dll"), DG_D3D8_SHA256)?;
        verify_sha256(&unpacked.join("dgVoodooCpl.exe"), DG_CPL_SHA256)?;
        verify_sha256(&unpacked.join("dgVoodoo.conf"), DG_CONF_STOCK_SHA256)?;
        stage_dgvoodoo_files(&dir, host_exe, &unpacked, &tmp.join("ready"))?;
        on_progress("dgVoodoo2 ready", 100);
        Ok(())
    })?;
    Ok(dir)
}

/// Download, SHA-256 verify, and stage `dgVoodoo2` beside a copy of 32-bit `pol.exe`.
pub fn install_dgvoodoo(
    data_dir: &Path,
    host_exe: &Path,
    cancel: &AtomicBool,
) -> io::Result<PathBuf> {
    install_dgvoodoo_with_progress(data_dir, host_exe, cancel, |_, _| {})
}

/// Remove managed `dgVoodoo2` binaries without touching FFXI's folder, preserving the user's
/// `dgVoodoo.conf` and any staged ReShade files (`dxgi.dll`, `ReShade.ini`, presets, shaders).
pub fn remove_dgvoodoo(data_dir: &Path) -> io::Result<()> {
    let dir = dgvoodoo_dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    sweep_stale_old_host_binaries(&dir);
    for name in [
        "D3D8.dll",
        "D3DImm.dll",
        "dgVoodooCpl.exe",
        "pol.exe",
        "dgVoodoo.default.conf",
    ] {
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            remove_file_or_rename_aside_if_locked(&path)?;
        }
    }
    let _ = fs::remove_dir(&dir);
    Ok(())
}

/// Enable or disable staged ReShade DLLs (`dxgi.dll` / `d3d11.dll`) inside the managed wrapper dir
/// without deleting the user's preset or `ReShade.ini`.
pub fn set_reshade_enabled(data_dir: &Path, enabled: bool) -> io::Result<()> {
    let dir = dgvoodoo_dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    for base in ["dxgi.dll", "d3d11.dll"] {
        let active = dir.join(base);
        let disabled = dir.join(format!("{base}.disabled"));
        if enabled && !active.exists() && is_regular_non_symlink(&disabled) {
            fs::rename(&disabled, &active)?;
        } else if !enabled && is_regular_non_symlink(&active) {
            if is_regular_non_symlink(&disabled) {
                let _ = fs::remove_file(&disabled);
            }
            fs::rename(&active, &disabled)?;
        }
    }
    Ok(())
}

fn stage_dgvoodoo_files(
    dir: &Path,
    host_exe: &Path,
    unpacked: &Path,
    staged: &Path,
) -> io::Result<()> {
    fs::create_dir_all(staged)?;
    for (src_rel, dst_name) in [
        ("MS/x86/D3D8.dll", "D3D8.dll"),
        ("dgVoodooCpl.exe", "dgVoodooCpl.exe"),
    ] {
        fs::copy(unpacked.join(src_rel), staged.join(dst_name))?;
    }
    let stock_conf = fs::read_to_string(unpacked.join("dgVoodoo.conf"))?;
    let tuned_conf = baseline(&stock_conf);
    fs::write(staged.join("dgVoodoo.conf"), tuned_conf.as_bytes())?;
    fs::write(staged.join("dgVoodoo.default.conf"), tuned_conf.as_bytes())?;
    fs::copy(host_exe, staged.join("pol.exe"))?;
    set_host_exec_permissions(&staged.join("pol.exe"));

    if !dir.exists() {
        match fs::rename(staged, dir) {
            Ok(()) => return Ok(()),
            Err(_) if dgvoodoo_installed(dir) => return Ok(()),
            Err(err) if !dir.is_dir() => return Err(err),
            Err(_) => {}
        }
    }

    // Destination directory already exists (e.g. preserved `dgVoodoo.conf` / ReShade files
    // after a previous uninstall); merge binaries atomically without clobbering user files.
    fs::create_dir_all(dir)?;
    for name in ["D3D8.dll", "dgVoodooCpl.exe", "dgVoodoo.default.conf", "pol.exe"] {
        let bytes = fs::read(staged.join(name))?;
        let dst = dir.join(name);
        if name == "pol.exe" {
            write_host_exe_resilient(&dst, &bytes)?;
        } else {
            write_private_atomic(&dst, &bytes)?;
        }
    }
    let stale_imm = dir.join("D3DImm.dll");
    if stale_imm.is_file() {
        let _ = fs::remove_file(&stale_imm);
    }
    if !dir.join("dgVoodoo.conf").is_file() {
        write_private_atomic(&dir.join("dgVoodoo.conf"), tuned_conf.as_bytes())?;
    } else {
        let _ = maybe_upgrade_stock_conf(dir);
    }
    Ok(())
}

/// Return the synchronized `pol.exe` inside the isolated `dgVoodoo2` folder without overwriting
/// any user-customized `dgVoodoo.conf` or ReShade settings.
///
/// Automatically cleans up stale `D3DImm.dll` and upgrades untouched stock `dgVoodoo.conf` files
/// from earlier builds to Crystal's tuned baseline (backing up the prior file first).
pub fn sync_wrapper_host(dir: &Path, source_host: &Path) -> io::Result<PathBuf> {
    if !dgvoodoo_installed(dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Install dgVoodoo2 in Settings -> Graphics before launching with dgVoodoo2.",
        ));
    }
    let stale_imm = dir.join("D3DImm.dll");
    if stale_imm.is_file() {
        let _ = fs::remove_file(&stale_imm);
    }
    let _ = maybe_upgrade_stock_conf(dir);

    let dst = dir.join("pol.exe");
    sweep_stale_old_host_binaries(dir);
    let expected = fs::read(source_host)?;
    if fs::read(&dst).ok().as_deref() != Some(expected.as_slice()) {
        write_host_exe_resilient(&dst, &expected)?;
    }
    Ok(dst)
}

fn read_text_ini(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(MAX_INI_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_INI_BYTES || text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Selected file is not a valid text INI/configuration file.",
        ));
    }
    Ok(text)
}

/// Replace or reset `dgVoodoo.conf` inside the managed wrapper folder.
pub fn apply_dgvoodoo_config(data_dir: &Path, custom_conf: Option<&Path>) -> io::Result<()> {
    let dir = dgvoodoo_dir(data_dir);
    let dst = dir.join("dgVoodoo.conf");
    let text = match custom_conf {
        Some(path) => read_text_ini(path)?,
        None => {
            let raw = read_text_ini(&dir.join("dgVoodoo.default.conf"))?;
            if is_untouched_stock_conf(raw.as_bytes(), None) {
                baseline(&raw)
            } else {
                raw
            }
        }
    };
    write_private_atomic(&dst, text.as_bytes())
}

fn sanitize_ini_single_line_value(raw: &str) -> String {
    raw.split(['\r', '\n', '\0'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|&c| !c.is_control())
        .collect()
}

fn set_reshade_preset_path(ini_text: &str, preset_value: &str) -> String {
    let safe_preset = sanitize_ini_single_line_value(preset_value);
    let target_line = format!("PresetPath={safe_preset}");
    let cleaned = ini_text.trim_start_matches('\u{feff}');
    let mut lines: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut general_header_idx: Option<usize> = None;
    let mut general_last_content_idx: Option<usize> = None;
    let mut preset_idx_in_general: Option<usize> = None;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if let Some((name, _)) = trimmed.strip_prefix('[').and_then(|l| l.split_once(']')) {
            section = name.trim().to_owned();
            if section.eq_ignore_ascii_case("GENERAL") && general_header_idx.is_none() {
                general_header_idx = Some(lines.len());
                general_last_content_idx = Some(lines.len());
            }
            lines.push(raw_line.to_string());
            continue;
        }
        let is_preset_key = trimmed
            .split_once('=')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("PresetPath"));
        if is_preset_key {
            if section.eq_ignore_ascii_case("GENERAL") {
                if preset_idx_in_general.is_none() {
                    preset_idx_in_general = Some(lines.len());
                    general_last_content_idx = Some(lines.len());
                    lines.push(target_line.clone());
                }
                continue;
            }
            // Drop any stray `PresetPath=` written under `[INPUT]`/`[OVERLAY]` by earlier builds.
            continue;
        }
        if section.eq_ignore_ascii_case("GENERAL") && !trimmed.is_empty() {
            general_last_content_idx = Some(lines.len());
        }
        lines.push(raw_line.to_string());
    }

    if preset_idx_in_general.is_none() {
        if let Some(after_idx) = general_last_content_idx {
            lines.insert(after_idx + 1, target_line);
        } else {
            let mut prefix = vec!["[GENERAL]".to_string(), target_line];
            if !lines.is_empty() {
                prefix.push(String::new());
            }
            prefix.extend(lines);
            lines = prefix;
        }
    }

    format!("{}\n", lines.join("\n"))
}

/// Copy a ReShade `.ini` preset into the managed wrapper directory and point `ReShade.ini`
/// (`[GENERAL] PresetPath=...`) at it.
pub fn apply_reshade_preset(data_dir: &Path, preset_src: &Path) -> io::Result<PathBuf> {
    let dir = dgvoodoo_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let text = read_text_ini(preset_src)?;
    let preset_dst = dir.join("CrystalPreset.ini");
    write_private_atomic(&preset_dst, text.as_bytes())?;

    let reshade_ini = dir.join("ReShade.ini");
    let existing = fs::read_to_string(&reshade_ini).unwrap_or_default();
    let updated = set_reshade_preset_path(&existing, PORTABLE_RESHADE_PRESET_PATH);
    write_private_atomic(&reshade_ini, updated.as_bytes())?;
    Ok(preset_dst)
}

fn is_valid_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    bytes.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0")
}

fn copy_dir_recursive(src: &Path, dst: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Ok(());
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)?.flatten() {
        let src_path = entry.path();
        let Ok(emeta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if emeta.file_type().is_symlink() {
            continue;
        }
        let dst_path = dst.join(entry.file_name());
        if emeta.is_dir() {
            let _ = copy_dir_recursive(&src_path, &dst_path, depth + 1);
        } else if emeta.is_file() && !dst_path.exists() {
            let _ = fs::copy(&src_path, &dst_path);
        }
    }
    Ok(())
}

/// Migrate cached `dgVoodoo2` 2.87.6 and ReShade files read-only from a Crystal Launcher 1.2.x
/// root directory (`<v1_root>/Runtime/dgvoodoo/2.87.6` or `<v1_root>/Data/crystal/dgvoodoo/2.87.6`
/// and `<v1_root>/Runtime/reshade`) into `<data_dir>/graphics/dgVoodoo2-2.87.6`.
///
/// Returns `true` if `dgVoodoo2` was newly migrated and is now installed.
pub fn migrate_v1_dgvoodoo_and_reshade(
    v1_root: &Path,
    data_dir: &Path,
    host_exe: &Path,
    reshade_enabled: bool,
) -> bool {
    migrate_v1_dgvoodoo_and_reshade_inner(
        v1_root,
        data_dir,
        host_exe,
        reshade_enabled,
        DG_D3D8_SHA256,
        DG_CPL_SHA256,
    )
}

fn migrate_v1_dgvoodoo_and_reshade_inner(
    v1_root: &Path,
    data_dir: &Path,
    host_exe: &Path,
    reshade_enabled: bool,
    expected_d3d8_sha256: &str,
    expected_cpl_sha256: &str,
) -> bool {
    let dst = dgvoodoo_dir(data_dir);
    let already_installed = dgvoodoo_installed(&dst);

    if !already_installed {
        let candidates = [
            v1_root.join("Runtime").join("dgvoodoo").join("2.87.6"),
            v1_root
                .join("Data")
                .join("crystal")
                .join("dgvoodoo")
                .join("2.87.6"),
        ];
        for src in candidates {
            let Ok(src_meta) = fs::symlink_metadata(&src) else {
                continue;
            };
            if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
                continue;
            }
            let src_dll = src.join("D3D8.dll");
            let src_conf = src.join("dgVoodoo.conf");
            if !is_regular_non_symlink(&src_dll)
                || !is_regular_non_symlink(&src_conf)
                || !is_regular_non_symlink(host_exe)
            {
                continue;
            }
            let Ok(dll_bytes) = fs::read(&src_dll) else {
                continue;
            };
            if !sha256_hex(&dll_bytes).eq_ignore_ascii_case(expected_d3d8_sha256) {
                continue;
            }
            let Ok(conf_bytes) = fs::read(&src_conf) else {
                continue;
            };
            let Ok(host_bytes) = fs::read(host_exe) else {
                continue;
            };
            if fs::create_dir_all(&dst).is_err() {
                continue;
            }
            if write_private_atomic(&dst.join("D3D8.dll"), &dll_bytes).is_err() {
                continue;
            }
            let src_cpl = src.join("dgVoodooCpl.exe");
            if is_regular_non_symlink(&src_cpl)
                && let Ok(cpl_bytes) = fs::read(&src_cpl)
                && sha256_hex(&cpl_bytes).eq_ignore_ascii_case(expected_cpl_sha256)
            {
                let _ = write_private_atomic(&dst.join("dgVoodooCpl.exe"), &cpl_bytes);
            }
            let src_stock = src.join("dgVoodoo.conf.stock");
            let stock_ref = if is_regular_non_symlink(&src_stock) {
                fs::read_to_string(&src_stock).ok()
            } else {
                None
            };
            let (conf_out, default_out) = {
                let conf_text = String::from_utf8_lossy(&conf_bytes);
                let untouched = is_untouched_stock_conf(&conf_bytes, stock_ref.as_deref());
                let default_out = match stock_ref.as_deref() {
                    Some(stock) => baseline(stock),
                    None if untouched => baseline(&conf_text),
                    None => FALLBACK_TUNED_DG_DEFAULT_CONF.to_string(),
                };
                let conf_out = if untouched {
                    baseline(&conf_text).into_bytes()
                } else {
                    conf_bytes.clone()
                };
                (conf_out, default_out)
            };
            if write_private_atomic(&dst.join("dgVoodoo.conf"), &conf_out).is_err() {
                continue;
            }
            let _ = write_private_atomic(&dst.join("dgVoodoo.default.conf"), default_out.as_bytes());
            let dst_host = dst.join("pol.exe");
            if write_host_exe_resilient(&dst_host, &host_bytes).is_err() {
                continue;
            }
            break;
        }
    }

    let v1_reshade = v1_root.join("Runtime").join("reshade");
    if v1_reshade.is_dir() {
        let src_dxgi = v1_reshade.join("dxgi.dll");
        let src_ini = v1_reshade.join("ReShade.ini");
        let src_shaders = v1_reshade.join("reshade-shaders");
        let has_any = src_dxgi.is_file() || src_ini.is_file() || src_shaders.is_dir();
        if has_any && fs::create_dir_all(&dst).is_ok() {
            if src_dxgi.is_file()
                && !dst.join("dxgi.dll").exists()
                && !dst.join("dxgi.dll.disabled").exists()
                && fs::symlink_metadata(&src_dxgi)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                let _ = fs::copy(&src_dxgi, dst.join("dxgi.dll"));
            }
            if src_ini.is_file()
                && !dst.join("ReShade.ini").exists()
                && fs::symlink_metadata(&src_ini)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                let _ = fs::copy(&src_ini, dst.join("ReShade.ini"));
            }
            if src_shaders.is_dir() && !dst.join("reshade-shaders").exists() {
                let _ = copy_dir_recursive(&src_shaders, &dst.join("reshade-shaders"), 0);
            }
            let _ = set_reshade_enabled(data_dir, reshade_enabled);
        }
    }

    !already_installed && dgvoodoo_installed(&dst)
}

/// Stable isolated directory holding managed `XIris` binaries beside a synchronized `pol.exe`.
pub fn xiris_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("graphics").join("xiris")
}

/// Returns `true` when core `XIris` runtime binaries (`d3d8.dll`, `xiris-helper.exe`) and
/// our synchronized `pol.exe` host are staged inside `dir`.
pub fn xiris_installed(dir: &Path) -> bool {
    dir.join("d3d8.dll").is_file()
        && dir.join("xiris-helper.exe").is_file()
        && dir.join("pol.exe").is_file()
}

/// Return the installed `XIris` version tag recorded in `xiris-manifest.json` (e.g. `"v1.0.3"`).
pub fn xiris_installed_version(data_dir: &Path) -> Option<String> {
    let dir = xiris_dir(data_dir);
    if !xiris_installed(&dir) {
        return None;
    }
    let raw = fs::read_to_string(dir.join("xiris-manifest.json")).ok()?;
    let manifest: XIrisManifest = serde_json::from_str(&raw).ok()?;
    let ver = manifest.version.trim();
    (!ver.is_empty()).then(|| ver.to_string())
}

/// Known-good fallback release metadata used only if the GitHub Releases API is unreachable
/// or rate-limited during a fresh first-time install.
pub fn xiris_fallback_release() -> XIrisReleaseInfo {
    XIrisReleaseInfo {
        tag: XIRIS_FALLBACK_TAG.into(),
        asset_name: XIRIS_FALLBACK_ASSET.into(),
        download_url: XIRIS_FALLBACK_URL.into(),
        size: XIRIS_FALLBACK_BYTES,
        sha256: Some(XIRIS_FALLBACK_SHA256.into()),
        html_url: format!("{XIRIS_ALLOWED_HTML_PREFIX}releases/tag/{XIRIS_FALLBACK_TAG}"),
    }
}

fn is_clean_https_url_under_prefix(url: &str, prefix: &str) -> bool {
    if !url.starts_with(prefix) {
        return false;
    }
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#' | '@'))
    {
        return false;
    }
    let tail = &url[prefix.len()..];
    !tail.is_empty() && !tail.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn is_single_safe_zip_asset_name(name: &str) -> bool {
    if name.is_empty()
        || name.contains(['/', '\\', '\0', ':'])
        || name.chars().any(|c| c.is_control())
        || !name.to_ascii_lowercase().ends_with(".zip")
    {
        return false;
    }
    let p = Path::new(name);
    p.components().count() == 1 && is_safe_relative_path(p)
}

fn validate_xiris_release(info: &XIrisReleaseInfo) -> io::Result<()> {
    let tag = info.tag.trim();
    if tag.is_empty()
        || tag == "."
        || tag == ".."
        || tag.contains(['/', '\\', '\0'])
        || tag.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XIris release metadata carries an invalid or missing version tag.",
        ));
    }
    if !is_single_safe_zip_asset_name(&info.asset_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XIris release metadata carries an unsafe asset filename.",
        ));
    }
    if !is_clean_https_url_under_prefix(&info.download_url, XIRIS_ALLOWED_DOWNLOAD_PREFIX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Refusing XIris download URL outside github.com/KraturLabs/XIris.",
        ));
    }
    if !is_clean_https_url_under_prefix(&info.html_url, XIRIS_ALLOWED_HTML_PREFIX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Refusing XIris release notes URL outside github.com/KraturLabs/XIris.",
        ));
    }
    if info.size == 0 || info.size > MAX_XIRIS_ARCHIVE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unexpected XIris archive size ({} bytes).", info.size),
        ));
    }
    match info.sha256.as_deref() {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {}
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XIris release metadata contains a malformed SHA-256 digest.",
            ));
        }
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XIris release metadata is missing a required SHA-256 digest.",
            ));
        }
    }
    Ok(())
}

/// Parse GitHub's `/repos/KraturLabs/XIris/releases/latest` JSON payload into validated release info.
pub fn parse_xiris_release_json(body: &str) -> io::Result<XIrisReleaseInfo> {
    let root: serde_json::Value = serde_json::from_str(body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid GitHub release JSON for XIris: {e}"),
        )
    })?;
    let tag = root
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XIris latest release JSON is missing tag_name.",
            )
        })?
        .to_string();
    let html_url = root
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|u| is_clean_https_url_under_prefix(u, XIRIS_ALLOWED_HTML_PREFIX))
        .unwrap_or(XIRIS_RELEASES_URL)
        .to_string();
    let assets = root
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XIris latest release JSON is missing assets.",
            )
        })?;

    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("xiris-") || !lower.ends_with(".zip") || lower.contains("vr") {
            continue;
        }
        let Some(download_url) = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .map(str::trim)
        else {
            continue;
        };
        let size = asset
            .get("size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let sha256 = match asset.get("digest").and_then(|v| v.as_str()).map(str::trim) {
            Some(raw) if !raw.is_empty() => {
                let hex = raw
                    .strip_prefix("sha256:")
                    .or_else(|| raw.strip_prefix("SHA256:"))
                    .unwrap_or(raw)
                    .trim();
                if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Some(hex.to_ascii_lowercase())
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XIris release asset carries a malformed digest.",
                    ));
                }
            }
            _ => None,
        };
        let info = XIrisReleaseInfo {
            tag,
            asset_name: name.to_string(),
            download_url: download_url.to_string(),
            size,
            sha256,
            html_url,
        };
        validate_xiris_release(&info)?;
        return Ok(info);
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "No official XIris-*.zip release asset found on GitHub.",
    ))
}

fn parse_dotted_version(tag: &str) -> Option<(Vec<u64>, Option<String>)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p.to_ascii_lowercase())),
        None => (trimmed, None),
    };
    let mut parts = Vec::new();
    for seg in core.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    (!parts.is_empty()).then_some((parts, pre))
}

/// Returns `true` when `latest_tag` is strictly newer than `installed_tag`.
pub fn is_xiris_release_newer(installed_tag: &str, latest_tag: &str) -> bool {
    let inst = installed_tag.trim();
    let lat = latest_tag.trim();
    if inst.eq_ignore_ascii_case(lat) {
        return false;
    }
    match (parse_dotted_version(inst), parse_dotted_version(lat)) {
        (Some((a_nums, a_pre)), Some((b_nums, b_pre))) => {
            let max_len = a_nums.len().max(b_nums.len());
            for i in 0..max_len {
                let a = a_nums.get(i).copied().unwrap_or(0);
                let b = b_nums.get(i).copied().unwrap_or(0);
                if b != a {
                    return b > a;
                }
            }
            match (a_pre, b_pre) {
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(ap), Some(bp)) => bp > ap,
                (None, None) => false,
            }
        }
        _ => true,
    }
}

/// Query GitHub Releases (`KraturLabs/XIris`) for the latest official release metadata.
pub fn fetch_latest_xiris_release() -> io::Result<XIrisReleaseInfo> {
    let curl = crate::release::system_curl().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "System curl is required to check XIris releases.",
        )
    })?;
    let mut cmd = Command::new(curl);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: Crystal-Launcher",
            "--",
            XIRIS_API_LATEST_URL,
        ])
        .spawn()?;
    let mut buf = Vec::new();
    let stdout = child.stdout.take().expect("piped stdout");
    let copied = stdout
        .take(MAX_XIRIS_RELEASE_JSON_BYTES + 1)
        .read_to_end(&mut buf)?;
    if copied as u64 > MAX_XIRIS_RELEASE_JSON_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GitHub release metadata exceeded size limit.",
        ));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            format!("GitHub API request failed (status {})", output.status)
        } else {
            format!("GitHub API request failed: {stderr}")
        };
        return Err(io::Error::other(msg));
    }
    let text = String::from_utf8(buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Non-UTF-8 GitHub response: {e}"),
        )
    })?;
    parse_xiris_release_json(&text)
}

fn find_xiris_unpacked_root(unpacked: &Path) -> Option<PathBuf> {
    if unpacked.join("d3d8.dll").is_file() && unpacked.join("xiris-helper.exe").is_file() {
        return Some(unpacked.to_path_buf());
    }
    for entry in fs::read_dir(unpacked).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir()
            && path.join("d3d8.dll").is_file()
            && path.join("xiris-helper.exe").is_file()
        {
            return Some(path);
        }
    }
    None
}

fn collect_relative_files(
    root: &Path,
    rel_prefix: &Path,
    out: &mut Vec<PathBuf>,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Ok(());
    }
    let cur = if rel_prefix.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    for entry in fs::read_dir(&cur)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = rel_prefix.join(entry.file_name());
        if meta.is_dir() {
            collect_relative_files(root, &rel, out, depth + 1)?;
        } else if meta.is_file() {
            out.push(rel);
        }
    }
    Ok(())
}

fn is_safe_relative_path(rel: &Path) -> bool {
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            _ => return false,
        }
    }
    saw_normal
}

fn normalize_manifest_rel(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Strict allowlist for files extracted from an `XIris-*.zip` archive into `<data_dir>/graphics/xiris`,
/// preventing arbitrary sidecar DLL search-order hijacking (`version.dll`, `winmm.dll`, `dxgi.dll`,
/// `d3d12.dll`, `polcore.dll`, `.bat`/`.cmd`/`.ps1`, etc.) even if an upstream release asset were poisoned.
fn is_allowed_xiris_staged_file(norm_rel: &str) -> bool {
    let lower = norm_rel.to_ascii_lowercase();
    if let Some((dir_part, file_part)) = lower.rsplit_once('/') {
        if file_part.is_empty() || file_part.starts_with('.') {
            return false;
        }
        match dir_part {
            "addons/xiris" | "windower/xiris" => {
                file_part.ends_with(".lua")
                    || file_part.ends_with(".txt")
                    || file_part.ends_with(".md")
                    || file_part.ends_with(".xml")
            }
            "licenses" => file_part.ends_with(".md") || file_part.ends_with(".txt"),
            "shaders" => {
                file_part.ends_with(".cso")
                    || file_part.ends_with(".dxil")
                    || file_part.ends_with(".hlsl")
                    || file_part.ends_with(".hlsli")
            }
            _ => false,
        }
    } else {
        matches!(
            lower.as_str(),
            "d3d8.dll"
                | "xiris-helper.exe"
                | "dxcompiler.dll"
                | "dxil.dll"
                | "readme.md"
                | "readme.txt"
                | "changelog.md"
                | "credits.md"
                | "license"
                | "license.md"
                | "license.txt"
                | "notice"
                | "notice.md"
                | "notice.txt"
        ) || (lower.starts_with("amd_fidelityfx_") && lower.ends_with("_dx12.dll"))
            || (lower.starts_with("nvngx_dlss") && lower.ends_with(".dll"))
    }
}

fn stage_xiris_files(
    dir: &Path,
    host_exe: &Path,
    unpacked: &Path,
    release: &XIrisReleaseInfo,
) -> io::Result<()> {
    let src_root = find_xiris_unpacked_root(unpacked).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Extracted XIris archive is missing d3d8.dll or xiris-helper.exe.",
        )
    })?;
    let d3d8_bytes = fs::read(src_root.join("d3d8.dll"))?;
    let helper_bytes = fs::read(src_root.join("xiris-helper.exe"))?;
    if !is_valid_pe(&d3d8_bytes) || !is_valid_pe(&helper_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Extracted XIris binaries failed PE header validation.",
        ));
    }

    let old_manifest: Option<XIrisManifest> = fs::read_to_string(dir.join("xiris-manifest.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let mut rel_files = Vec::new();
    collect_relative_files(&src_root, Path::new(""), &mut rel_files, 0)?;

    fs::create_dir_all(dir)?;
    let mut staged_rel_set = BTreeSet::new();
    for rel in &rel_files {
        if !is_safe_relative_path(rel) {
            continue;
        }
        let norm = normalize_manifest_rel(rel);
        if !is_allowed_xiris_staged_file(&norm) {
            continue;
        }
        let bytes = fs::read(src_root.join(rel))?;
        let lower = norm.to_ascii_lowercase();
        if (lower.ends_with(".dll") || lower.ends_with(".exe")) && !is_valid_pe(&bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Extracted XIris binary '{norm}' failed PE header validation."),
            ));
        }
        let dst = dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        write_private_atomic(&dst, &bytes)?;
        if norm.eq_ignore_ascii_case("xiris-helper.exe") {
            set_host_exec_permissions(&dst);
        }
        staged_rel_set.insert(norm);
    }

    // Prune files that belonged to an older XIris release and were dropped/renamed in the new
    // release, without touching user logs (`xiris*.log`), `shader-cache.bin`, or settings.
    if let Some(prev) = old_manifest {
        for old_rel in prev.files {
            if staged_rel_set.contains(&old_rel) {
                continue;
            }
            let rel_path = Path::new(&old_rel);
            if !is_safe_relative_path(rel_path) {
                continue;
            }
            let target = dir.join(rel_path);
            if is_regular_non_symlink(&target) {
                let _ = fs::remove_file(&target);
            }
        }
    }

    let host_bytes = fs::read(host_exe)?;
    let dst_host = dir.join("pol.exe");
    write_host_exe_resilient(&dst_host, &host_bytes)?;
    sync_xiris_linux_helper(dir)?;

    let manifest = XIrisManifest {
        version: release.tag.clone(),
        asset_name: release.asset_name.clone(),
        sha256: release.sha256.clone(),
        files: staged_rel_set.into_iter().collect(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
    write_private_atomic(&dir.join("xiris-manifest.json"), &manifest_bytes)?;
    Ok(())
}

fn rescue_linux_helper_logs(dir: &Path) {
    let helper_dir = dir.join("linux-helper");
    let Ok(entries) = fs::read_dir(&helper_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let src = entry.path();
        if !is_regular_non_symlink(&src) {
            continue;
        }
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".log") {
            continue;
        }
        let dst = dir.join(name);
        if fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        if fs::rename(&src, &dst).is_err()
            && let Ok(bytes) = fs::read(&src)
        {
            let _ = write_private_atomic(&dst, &bytes);
        }
    }
}

/// On Linux/Proton, stage our 32-bit `d3d12.dll` shim beside `d3d8.dll` and a companion
/// `linux-helper/` directory containing our 64-bit `d3d12.dll` shim, a synchronized copy of
/// `xiris-helper.exe`, and hardlinks to sibling 64-bit helper DLLs (`amd_fidelityfx_*.dll`,
/// `nvngx_dlss*.dll`) so FSR upscaling, Frame Generation, and cross-process DXR shared buffers
/// all load cleanly without modifying the Wine prefix.
fn sync_xiris_linux_helper(dir: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::MetadataExt;

        let src_helper = dir.join("xiris-helper.exe");
        if !src_helper.is_file() {
            return Ok(());
        }

        // Both 32-bit and 64-bit shims speak the paired `Local\CrystalSBM_*` protocol; never stage
        // a half-installed 32-bit `d3d12.dll` without its 64-bit `linux-helper/d3d12.dll` peer.
        if XIRIS_LINUX_D3D12_SHIM32.is_empty() || XIRIS_LINUX_D3D12_SHIM64.is_empty() {
            let stale_shim32 = dir.join("d3d12.dll");
            if is_regular_non_symlink(&stale_shim32) {
                let _ = fs::remove_file(&stale_shim32);
            }
            let helper_dir = dir.join("linux-helper");
            if helper_dir.is_dir() {
                rescue_linux_helper_logs(dir);
                let _ = fs::remove_dir_all(&helper_dir);
            }
            return Ok(());
        }

        let shim32_dst = dir.join("d3d12.dll");
        if fs::read(&shim32_dst).ok().as_deref() != Some(XIRIS_LINUX_D3D12_SHIM32) {
            write_private_atomic(&shim32_dst, XIRIS_LINUX_D3D12_SHIM32)?;
        }

        let helper_dir = dir.join("linux-helper");
        fs::create_dir_all(&helper_dir)?;

        let shim64_dst = helper_dir.join("d3d12.dll");
        if fs::read(&shim64_dst).ok().as_deref() != Some(XIRIS_LINUX_D3D12_SHIM64) {
            write_private_atomic(&shim64_dst, XIRIS_LINUX_D3D12_SHIM64)?;
        }

        let helper_bytes = fs::read(&src_helper)?;
        let helper_dst = helper_dir.join("xiris-helper.exe");
        if fs::read(&helper_dst).ok().as_deref() != Some(helper_bytes.as_slice()) {
            write_private_atomic(&helper_dst, &helper_bytes)?;
            set_host_exec_permissions(&helper_dst);
        }

        // Mirror sibling helper DLLs (e.g. AMD FidelityFX FSR/FG, NVIDIA DLSS) beside
        // `linux-helper/xiris-helper.exe` via zero-overhead hardlinks (size+hash-checked copy fallback).
        let mut active_helper_dlls = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let src = entry.path();
                let Ok(meta) = fs::symlink_metadata(&src) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if !lower.ends_with(".dll") || lower == "d3d8.dll" || lower == "d3d12.dll" {
                    continue;
                }
                if !is_allowed_xiris_staged_file(name) {
                    continue;
                }
                active_helper_dlls.insert(lower);
                let dst = helper_dir.join(name);
                let dst_meta = fs::symlink_metadata(&dst).ok();
                if dst_meta
                    .as_ref()
                    .is_some_and(|dm| !dm.file_type().is_symlink() && dm.dev() == meta.dev() && dm.ino() == meta.ino())
                {
                    continue;
                }
                let tmp_link =
                    helper_dir.join(format!(".{name}.{:016x}.lnk", rand::random::<u64>()));
                if fs::hard_link(&src, &tmp_link).is_ok() {
                    if fs::rename(&tmp_link, &dst).is_err() {
                        let _ = fs::remove_file(&tmp_link);
                    }
                    continue;
                }
                let _ = fs::remove_file(&tmp_link);
                let already_copied = dst_meta.as_ref().is_some_and(|dm| {
                    !dm.file_type().is_symlink()
                        && dm.is_file()
                        && dm.len() == meta.len()
                        && sha256_file_hex(&dst)
                            .ok()
                            .zip(sha256_file_hex(&src).ok())
                            .is_some_and(|(a, b)| a == b)
                });
                if !already_copied {
                    let bytes = fs::read(&src)?;
                    write_private_atomic(&dst, &bytes)?;
                }
            }
        }

        // Prune stale companion DLLs inside `linux-helper/` removed by an XIris upgrade.
        if let Ok(entries) = fs::read_dir(&helper_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".dll")
                    && lower != "d3d12.dll"
                    && !active_helper_dlls.contains(&lower)
                {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = dir;
    }
    Ok(())
}

/// Synchronize `pol.exe` inside the isolated `XIris` folder without touching any XIris binaries,
/// logs, or shader cache.
pub fn sync_xiris_host(dir: &Path, source_host: &Path) -> io::Result<PathBuf> {
    if !xiris_installed(dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Install XIris in Settings -> Graphics before launching with XIris.",
        ));
    }
    sweep_stale_old_host_binaries(dir);
    sync_xiris_linux_helper(dir)?;
    let dst = dir.join("pol.exe");
    let expected = fs::read(source_host)?;
    if fs::read(&dst).ok().as_deref() != Some(expected.as_slice()) {
        write_host_exe_resilient(&dst, &expected)?;
    }
    Ok(dst)
}

fn copy_lua_files(src_dir: &Path, dst_dir: &Path) -> io::Result<usize> {
    if !src_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("XIris addon files missing at '{}'", src_dir.display()),
        ));
    }
    fs::create_dir_all(dst_dir)?;
    let mut copied = 0usize;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(name) = src_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".lua") {
            continue;
        }
        let bytes = fs::read(&src_path)?;
        write_private_atomic(&dst_dir.join(name), &bytes)?;
        copied += 1;
    }
    if copied == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("No .lua files found in '{}'", src_dir.display()),
        ));
    }
    Ok(copied)
}

/// Probe whether the XIris settings addon (`addons/xiris/xiris.lua`) is already present in the
/// configured Windower 4 and/or Ashita v4 directories.
pub fn xiris_addon_status(
    windower_dir: Option<&Path>,
    ashita_dir: Option<&Path>,
) -> XIrisAddonStatus {
    XIrisAddonStatus {
        windower_installed: windower_dir
            .is_some_and(|d| d.join("addons").join("xiris").join("xiris.lua").is_file()),
        ashita_installed: ashita_dir
            .is_some_and(|d| d.join("addons").join("xiris").join("xiris.lua").is_file()),
    }
}

/// Install or refresh the official XIris Lua settings addon (`//xiris` in Windower 4 and/or
/// `/xiris` in Ashita v4) from the staged XIris folder without overwriting user settings.
pub fn install_xiris_addons(
    data_dir: &Path,
    windower_dir: Option<&Path>,
    ashita_dir: Option<&Path>,
) -> io::Result<Vec<String>> {
    let dir = xiris_dir(data_dir);
    if !xiris_installed(&dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Install XIris first before installing its in-game settings addon.",
        ));
    }
    let mut installed = Vec::new();
    if let Some(wdir) = windower_dir {
        let src = dir.join("windower").join("xiris");
        let dst = wdir.join("addons").join("xiris");
        copy_lua_files(&src, &dst)?;
        installed.push("Windower 4 (//lua load xiris)".to_string());
    }
    if let Some(adir) = ashita_dir {
        let src = dir.join("addons").join("xiris");
        let dst = adir.join("addons").join("xiris");
        copy_lua_files(&src, &dst)?;
        installed.push("Ashita v4 (/addon load xiris)".to_string());
    }
    if installed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Configure Windower 4 or Ashita v4 first to install the XIris settings addon.",
        ));
    }
    Ok(installed)
}

fn refresh_existing_xiris_addons(
    dir: &Path,
    windower_dir: Option<&Path>,
    ashita_dir: Option<&Path>,
) -> Vec<&'static str> {
    let mut refreshed = Vec::new();
    if let Some(wdir) = windower_dir {
        let dst = wdir.join("addons").join("xiris");
        if dst.join("xiris.lua").is_file()
            && copy_lua_files(&dir.join("windower").join("xiris"), &dst).is_ok()
        {
            refreshed.push("Windower 4");
        }
    }
    if let Some(adir) = ashita_dir {
        let dst = adir.join("addons").join("xiris");
        if dst.join("xiris.lua").is_file()
            && copy_lua_files(&dir.join("addons").join("xiris"), &dst).is_ok()
        {
            refreshed.push("Ashita v4");
        }
    }
    refreshed
}

/// Download, SHA-256 verify, and stage the latest official `XIris` release from
/// `github.com/KraturLabs/XIris` beside a synchronized `pol.exe`, automatically refreshing any
/// already-installed Windower 4 / Ashita v4 `/xiris` addons while preserving user settings.
pub fn install_xiris_with_progress(
    data_dir: &Path,
    host_exe: &Path,
    target_release: Option<&XIrisReleaseInfo>,
    windower_dir: Option<&Path>,
    ashita_dir: Option<&Path>,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(&str, u8),
) -> io::Result<XIrisInstallOutcome> {
    let dir = xiris_dir(data_dir);
    let already_installed = xiris_installed(&dir);
    let installed_ver = xiris_installed_version(data_dir);

    let release = match target_release {
        Some(rel) => {
            validate_xiris_release(rel)?;
            rel.clone()
        }
        None => {
            on_progress("Checking latest XIris release on GitHub…", 3);
            match fetch_latest_xiris_release() {
                Ok(rel) => rel,
                Err(_) if !already_installed => xiris_fallback_release(),
                Err(err) => return Err(err),
            }
        }
    };

    if already_installed
        && installed_ver
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(&release.tag))
    {
        on_progress("Syncing host binary…", 85);
        let _ = sync_xiris_host(&dir, host_exe)?;
        let refreshed_addons = refresh_existing_xiris_addons(&dir, windower_dir, ashita_dir);
        on_progress(&format!("XIris {} ready", release.tag), 100);
        return Ok(XIrisInstallOutcome {
            dir,
            version: release.tag,
            refreshed_addons,
        });
    }

    with_temp_stage(&dir, |tmp| {
        let zip = tmp.join(&release.asset_name);
        let mib = (release.size as f64) / (1024.0 * 1024.0);
        let dl_label = format!("Downloading XIris {} ({mib:.1} MiB)…", release.tag);
        on_progress(&dl_label, 5);
        let mut last_pct = 5u8;
        let expected = (release.size > 0).then_some(release.size);
        download_file_resumable(
            &release.download_url,
            &zip,
            expected,
            cancel,
            |done, total| {
                let denom = total.max(release.size).max(1);
                let pct = 5 + ((done.saturating_mul(75) / denom).min(75) as u8);
                if pct > last_pct {
                    last_pct = pct;
                    on_progress(&dl_label, pct);
                }
            },
        )
        .map_err(io::Error::other)?;

        let expected_sha = release.sha256.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XIris release metadata is missing a required SHA-256 digest.",
            )
        })?;
        on_progress("Verifying SHA-256…", 84);
        verify_sha256(&zip, expected_sha)?;
        crate::util::check_zip_archive_safe(&zip, MAX_XIRIS_ARCHIVE_BYTES)?;
        on_progress("Extracting XIris files…", 90);
        let unpacked = tmp.join("unpacked");
        fs::create_dir(&unpacked)?;
        extract_zip_archive(&zip, &unpacked).map_err(io::Error::other)?;
        on_progress("Staging XIris runtime…", 96);
        stage_xiris_files(&dir, host_exe, &unpacked, &release)?;
        Ok(())
    })?;

    let refreshed_addons = refresh_existing_xiris_addons(&dir, windower_dir, ashita_dir);
    on_progress(&format!("XIris {} ready", release.tag), 100);
    Ok(XIrisInstallOutcome {
        dir,
        version: release.tag,
        refreshed_addons,
    })
}

/// Remove managed `XIris` binaries without touching FFXI's folder, preserving user runtime logs
/// and shader caches (`xiris*.log`, `shader-cache.bin`, `vr-settings.ini`) if present.
pub fn remove_xiris(data_dir: &Path) -> io::Result<()> {
    let dir = xiris_dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    sweep_stale_old_host_binaries(&dir);
    rescue_linux_helper_logs(&dir);
    if let Ok(raw) = fs::read_to_string(dir.join("xiris-manifest.json"))
        && let Ok(manifest) = serde_json::from_str::<XIrisManifest>(&raw)
    {
        for rel in manifest.files {
            let p = Path::new(&rel);
            if is_safe_relative_path(p) {
                let full = dir.join(p);
                if is_regular_non_symlink(&full) {
                    let _ = fs::remove_file(&full);
                }
            }
        }
    }
    for name in [
        "d3d8.dll",
        "d3d12.dll",
        "xiris-helper.exe",
        "amd_fidelityfx_loader_dx12.dll",
        "amd_fidelityfx_upscaler_dx12.dll",
        "amd_fidelityfx_framegeneration_dx12.dll",
        "nvngx_dlss.dll",
        "nvngx_dlssg.dll",
        "nvngx_dlssd.dll",
        "dxcompiler.dll",
        "dxil.dll",
        "pol.exe",
        "xiris-manifest.json",
        "README.md",
        "CHANGELOG.md",
        "CREDITS.md",
    ] {
        let p = dir.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            let _ = remove_file_or_rename_aside_if_locked(&p);
        }
    }
    for sub in ["addons", "windower", "licenses", "shaders", "linux-helper"] {
        let p = dir.join(sub);
        if p.is_dir() {
            let _ = fs::remove_dir_all(p);
        }
    }
    let _ = fs::remove_dir(&dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_STOCK_CONF: &str = "\
; Stock dgVoodoo.conf excerpt\r\n\
[General]\r\n\
OutputAPI                            = bestavailable\r\n\
CaptureMouse                         = true\r\n\
\r\n\
[GeneralExt]\r\n\
FullscreenAttributes                 = \r\n\
\r\n\
[DirectX]\r\n\
Resolution                           = unforced\r\n\
VRAM                                 = 256\r\n\
dgVoodooWatermark                    = true\r\n\
FastVideoMemoryAccess                = false\r\n";

    fn fake_pe_bytes() -> Vec<u8> {
        fake_pe_bytes_tagged(b"")
    }

    fn fake_pe_bytes_tagged(tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x90];
        buf[0] = b'M';
        buf[1] = b'Z';
        let copy_len = tag.len().min(0x38);
        buf[2..2 + copy_len].copy_from_slice(&tag[..copy_len]);
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf
    }

    #[test]
    fn baseline_applies_v1_2_9_tuned_ffxi_defaults_preserving_formatting() {
        let tuned = baseline(SAMPLE_STOCK_CONF);
        let m = meaning(&tuned);
        assert_eq!(m.get(&("general".into(), "outputapi".into())).map(String::as_str), Some("d3d11_fl11_0"));
        assert_eq!(m.get(&("general".into(), "capturemouse".into())).map(String::as_str), Some("false"));
        assert_eq!(
            m.get(&("generalext".into(), "fullscreenattributes".into())).map(String::as_str),
            Some("fake")
        );
        assert_eq!(m.get(&("directx".into(), "vram".into())).map(String::as_str), Some("1024"));
        assert_eq!(
            m.get(&("directx".into(), "dgvoodoowatermark".into())).map(String::as_str),
            Some("false")
        );
        assert_eq!(
            m.get(&("directx".into(), "fastvideomemoryaccess".into())).map(String::as_str),
            Some("true")
        );
        assert_eq!(
            m.get(&("directx".into(), "resolution".into())).map(String::as_str),
            Some("unforced")
        );
        // Preserves comments and CRLF line endings.
        assert!(tuned.starts_with("; Stock dgVoodoo.conf excerpt\r\n"));
        assert!(tuned.contains("FastVideoMemoryAccess                = true\r\n"));
        assert!(tuned.contains("VRAM                                 = 1024\r\n"));
    }

    #[test]
    fn wrapper_staging_tunes_conf_drops_d3dimm_preserves_custom_conf_and_handles_remove() {
        let root = std::env::temp_dir().join(format!("crystal-gfx-{}", rand::random::<u64>()));
        let data_dir = root.join("data");
        let unpacked = root.join("unpacked");
        let host_v1 = root.join("pol_v1.exe");
        let host_v2 = root.join("pol_v2.exe");

        fs::create_dir_all(unpacked.join("MS/x86")).unwrap();
        fs::write(unpacked.join("MS/x86/D3D8.dll"), b"fake-d3d8").unwrap();
        fs::write(unpacked.join("MS/x86/D3DImm.dll"), b"fake-d3dimm").unwrap();
        fs::write(unpacked.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();
        fs::write(unpacked.join("dgVoodooCpl.exe"), b"fake-cpl").unwrap();
        fs::write(&host_v1, b"host-v1").unwrap();
        fs::write(&host_v2, b"host-v2-updated").unwrap();

        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        stage_dgvoodoo_files(&dir, &host_v1, &unpacked, &root.join("staged")).unwrap();
        assert!(dgvoodoo_installed(&dir));
        // D3DImm.dll must NOT be staged.
        assert!(!dir.join("D3DImm.dll").exists());
        // Staged conf & default conf are tuned with FastVideoMemoryAccess=true & VRAM=1024.
        let staged_conf = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(staged_conf.contains("FastVideoMemoryAccess                = true"));
        assert!(staged_conf.contains("VRAM                                 = 1024"));

        // dgvoodoo_installed requires dgVoodoo.conf as well as D3D8.dll and pol.exe.
        fs::remove_file(dir.join("dgVoodoo.conf")).unwrap();
        assert!(!dgvoodoo_installed(&dir));
        fs::write(dir.join("dgVoodoo.conf"), b"[DirectX]\nResolution = 2x\n").unwrap();
        assert!(dgvoodoo_installed(&dir));

        // Simulate stale D3DImm.dll from an earlier build; sync_wrapper_host must remove it
        // while preserving the user's customized dgVoodoo.conf.
        fs::write(dir.join("D3DImm.dll"), b"stale-d3dimm").unwrap();
        let synced = sync_wrapper_host(&dir, &host_v2).unwrap();
        assert_eq!(fs::read(&synced).unwrap(), b"host-v2-updated");
        assert!(!dir.join("D3DImm.dll").exists());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 2x\n"
        );
        assert!(!dir.join("dgVoodoo.conf.crystal-backup").exists());

        // Reset restores tuned Crystal defaults (not untuned stock).
        apply_dgvoodoo_config(&data_dir, None).unwrap();
        let reset = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(reset.contains("Resolution                           = unforced"));
        assert!(reset.contains("FastVideoMemoryAccess                = true"));
        assert!(reset.contains("VRAM                                 = 1024"));

        // Stage ReShade files and remove dgVoodoo2: user config & ReShade files MUST survive!
        fs::write(dir.join("dgVoodoo.conf"), b"[DirectX]\nResolution = 4x\n").unwrap();
        fs::write(dir.join("dxgi.dll"), b"reshade-dxgi").unwrap();
        fs::write(dir.join("ReShade.ini"), b"[GENERAL]\n").unwrap();
        fs::create_dir_all(dir.join("reshade-shaders")).unwrap();
        fs::write(dir.join("reshade-shaders/test.fx"), b"// shader").unwrap();

        remove_dgvoodoo(&data_dir).unwrap();
        assert!(!dgvoodoo_installed(&dir));
        assert!(!dir.join("D3D8.dll").exists());
        assert!(!dir.join("dgVoodooCpl.exe").exists());
        assert!(!dir.join("pol.exe").exists());
        assert!(!dir.join("dgVoodoo.default.conf").exists());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 4x\n"
        );
        assert!(dir.join("dxgi.dll").is_file());
        assert!(dir.join("ReShade.ini").is_file());
        assert!(dir.join("reshade-shaders/test.fx").is_file());

        // Reinstalling dgVoodoo2 into the preserved folder must succeed and keep user conf & ReShade.
        stage_dgvoodoo_files(&dir, &host_v2, &unpacked, &root.join("staged2")).unwrap();
        assert!(dgvoodoo_installed(&dir));
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 4x\n"
        );
        assert!(dir.join("dxgi.dll").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_wrapper_host_auto_upgrades_untouched_stock_conf_with_backup() {
        let root = std::env::temp_dir().join(format!("crystal-gfx-upg-{}", rand::random::<u64>()));
        let data_dir = root.join("data");
        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(&dir).unwrap();
        let host = root.join("pol.exe");
        fs::write(&host, b"host-bin").unwrap();

        // Simulate a 1.3.0 install with untouched stock conf + stale D3DImm.dll.
        fs::write(dir.join("D3D8.dll"), b"fake-d3d8").unwrap();
        fs::write(dir.join("D3DImm.dll"), b"stale-d3dimm").unwrap();
        fs::write(dir.join("pol.exe"), b"host-bin").unwrap();
        fs::write(dir.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();
        fs::write(dir.join("dgVoodoo.default.conf"), SAMPLE_STOCK_CONF).unwrap();

        sync_wrapper_host(&dir, &host).unwrap();

        assert!(!dir.join("D3DImm.dll").exists());
        assert!(dir.join("dgVoodoo.conf.crystal-backup").is_file());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf.crystal-backup")).unwrap(),
            SAMPLE_STOCK_CONF
        );
        let upgraded = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(upgraded.contains("FastVideoMemoryAccess                = true"));
        assert!(upgraded.contains("VRAM                                 = 1024"));
        let upgraded_default = fs::read_to_string(dir.join("dgVoodoo.default.conf")).unwrap();
        assert!(upgraded_default.contains("FastVideoMemoryAccess                = true"));

        // Second sync is idempotent (creates no extra backup).
        sync_wrapper_host(&dir, &host).unwrap();
        assert!(!dir.join("dgVoodoo.conf.crystal-backup-1").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_reshade_preset_inserts_preset_path_inside_general_section() {
        let root = std::env::temp_dir().join(format!("crystal-reshade-{}", rand::random::<u64>()));
        let data_dir = root.join("data");
        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(&dir).unwrap();
        let preset_src = root.join("my_preset.ini");
        fs::write(&preset_src, b"Techniques=SMAA\n").unwrap();

        // 1. Existing ReShade.ini with [GENERAL] followed by [INPUT]/[OVERLAY] and no PresetPath.
        fs::write(
            dir.join("ReShade.ini"),
            "[GENERAL]\nPerformanceMode=0\n\n[INPUT]\nKeyOverlay=36,0,0,0\n\n[OVERLAY]\nShowFPS=1\n",
        )
        .unwrap();
        let dst = apply_reshade_preset(&data_dir, &preset_src).unwrap();
        assert!(dst.is_file());
        let ini = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        let general_pos = ini.find("[GENERAL]").unwrap();
        let preset_pos = ini.find(r"PresetPath=.\CrystalPreset.ini").unwrap();
        let input_pos = ini.find("[INPUT]").unwrap();
        assert!(general_pos < preset_pos && preset_pos < input_pos);

        // 2. Existing ReShade.ini WITHOUT [GENERAL] at all -> creates [GENERAL] at the top.
        fs::write(dir.join("ReShade.ini"), "[INPUT]\nKeyOverlay=36,0,0,0\n[OVERLAY]\nShowFPS=1\n")
            .unwrap();
        apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let ini2 = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert!(ini2.starts_with("[GENERAL]\nPresetPath=.\\CrystalPreset.ini\n"));
        assert!(ini2.contains("[OVERLAY]\nShowFPS=1"));

        // 3. Migrates stray PresetPath previously appended under [OVERLAY] back into [GENERAL].
        fs::write(
            dir.join("ReShade.ini"),
            "[GENERAL]\nPerformanceMode=1\n[OVERLAY]\nShowFPS=1\nPresetPath=C:\\wrong.ini\n",
        )
        .unwrap();
        apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let ini3 = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert_eq!(ini3.matches("PresetPath=").count(), 1);
        assert!(ini3.find("PresetPath=").unwrap() < ini3.find("[OVERLAY]").unwrap());

        // 4. Strips CR/LF/NUL injection characters from preset path values.
        let sanitized = set_reshade_preset_path("[GENERAL]\n", ".\\CrystalPreset.ini\r\n[EVIL]\nInjected=1\0");
        assert!(!sanitized.contains("[EVIL]"));
        assert!(!sanitized.contains('\0'));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrates_v1_dgvoodoo_and_reshade_enforcing_sha256_and_clean_default_baseline() {
        let root = std::env::temp_dir().join(format!("crystal-v1-mig-{}", rand::random::<u64>()));
        let v1_root = root.join("v1");
        let data_dir = root.join("v2-data");
        let host_exe = root.join("pol.exe");
        fs::create_dir_all(&v1_root).unwrap();
        fs::write(&host_exe, b"v2-host-exe").unwrap();

        let v1_dg = v1_root.join("Runtime/dgvoodoo/2.87.6");
        fs::create_dir_all(&v1_dg).unwrap();
        let d3d8_pe = fake_pe_bytes_tagged(b"dgvoodoo-d3d8");
        let cpl_pe = fake_pe_bytes_tagged(b"dgvoodoo-cpl");
        let d3d8_hash = sha256_hex(&d3d8_pe);
        let cpl_hash = sha256_hex(&cpl_pe);
        fs::write(v1_dg.join("D3D8.dll"), &d3d8_pe).unwrap();
        fs::write(v1_dg.join("dgVoodooCpl.exe"), &cpl_pe).unwrap();
        fs::write(v1_dg.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();

        // Public `migrate_v1_dgvoodoo_and_reshade` MUST reject valid PE binaries whose
        // SHA-256 does not match official dgVoodoo2 2.87.6 `DG_D3D8_SHA256`.
        assert!(!migrate_v1_dgvoodoo_and_reshade(&v1_root, &data_dir, &host_exe, false));
        assert!(!dgvoodoo_installed(&dgvoodoo_dir(&data_dir)));

        let v1_rs = v1_root.join("Runtime/reshade");
        fs::create_dir_all(v1_rs.join("reshade-shaders/Shaders")).unwrap();
        fs::write(v1_rs.join("dxgi.dll"), b"reshade-dll").unwrap();
        fs::write(v1_rs.join("ReShade.ini"), "[GENERAL]\nPerformanceMode=1\n").unwrap();
        fs::write(v1_rs.join("reshade-shaders/Shaders/bloom.fx"), b"// bloom").unwrap();

        // When exact SHA-256 matches, untouched stock conf is upgraded and reshade toggle applies.
        assert!(migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir,
            &host_exe,
            false,
            &d3d8_hash,
            &cpl_hash,
        ));
        let dst = dgvoodoo_dir(&data_dir);
        assert!(dgvoodoo_installed(&dst));
        assert!(dst.join("dgVoodooCpl.exe").is_file());
        assert!(dst.join("dgVoodoo.default.conf").is_file());
        let conf = fs::read_to_string(dst.join("dgVoodoo.conf")).unwrap();
        assert!(conf.contains("FastVideoMemoryAccess                = true"));
        assert!(conf.contains("VRAM                                 = 1024"));
        assert!(!dst.join("dxgi.dll").exists());
        assert!(dst.join("dxgi.dll.disabled").is_file());
        assert_eq!(detect_reshade_dll_state(&data_dir), Some(false));
        assert!(dst.join("ReShade.ini").is_file());
        assert!(dst.join("reshade-shaders/Shaders/bloom.fx").is_file());

        // Calling again when already installed returns false and does not overwrite.
        assert!(!migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir,
            &host_exe,
            false,
            &d3d8_hash,
            &cpl_hash,
        ));

        // Customized v1 conf is preserved in `dgVoodoo.conf`, while
        // `dgVoodoo.default.conf` receives a clean tuned baseline (NOT the user's `Resolution = 2x`!),
        // and a tampered `dgVoodooCpl.exe` with mismatched SHA-256 is skipped.
        let data_dir2 = root.join("v2-data-custom");
        let custom_conf = "[General]\nOutputAPI = d3d11_fl11_0\n[DirectX]\nResolution = 2x\nVRAM = 2048\n";
        fs::write(v1_dg.join("dgVoodoo.conf"), custom_conf).unwrap();
        fs::write(v1_dg.join("dgVoodooCpl.exe"), b"tampered-cpl").unwrap();
        assert!(migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir2,
            &host_exe,
            true,
            &d3d8_hash,
            &cpl_hash,
        ));
        let dst2 = dgvoodoo_dir(&data_dir2);
        assert_eq!(fs::read_to_string(dst2.join("dgVoodoo.conf")).unwrap(), custom_conf);
        assert!(!dst2.join("dgVoodooCpl.exe").exists(), "mismatched CPL hash must not migrate");
        assert!(dst2.join("dxgi.dll").is_file());
        assert_eq!(detect_reshade_dll_state(&data_dir2), Some(true));
        apply_dgvoodoo_config(&data_dir2, None).unwrap();
        let reset_conf = fs::read_to_string(dst2.join("dgVoodoo.conf")).unwrap();
        assert!(reset_conf.contains("Resolution                           = unforced"));
        assert!(reset_conf.contains("VRAM                                 = 1024"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_xiris_github_release_json_and_compares_versions() {
        let sample = r#"{
            "tag_name": "v1.0.4",
            "html_url": "https://github.com/KraturLabs/XIris/releases/tag/v1.0.4",
            "assets": [
                {
                    "name": "XIris-VR-1.0.4.zip",
                    "size": 9999,
                    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "browser_download_url": "https://github.com/KraturLabs/XIris/releases/download/v1.0.4/XIris-VR-1.0.4.zip"
                },
                {
                    "name": "XIris-1.0.4.zip",
                    "size": 114000000,
                    "digest": "sha256:8604b69dc18c6d80f06a4ce7744954b211b9a3f709d7ca07278d9cd491798fc9",
                    "browser_download_url": "https://github.com/KraturLabs/XIris/releases/download/v1.0.4/XIris-1.0.4.zip"
                }
            ]
        }"#;
        let info = parse_xiris_release_json(sample).unwrap();
        assert_eq!(info.tag, "v1.0.4");
        assert_eq!(info.asset_name, "XIris-1.0.4.zip");
        assert_eq!(info.size, 114_000_000);
        assert_eq!(
            info.sha256.as_deref(),
            Some("8604b69dc18c6d80f06a4ce7744954b211b9a3f709d7ca07278d9cd491798fc9")
        );

        // Rejects untrusted download URL origins, `..` URL traversal, path-separator
        // asset names, and releases missing a SHA-256 digest.
        let evil = sample.replace("https://github.com/KraturLabs/XIris/", "https://evil.example/XIris/");
        assert!(parse_xiris_release_json(&evil).is_err());

        let mut dotdot = info.clone();
        dotdot.download_url =
            "https://github.com/KraturLabs/XIris/releases/download/../../Attacker/Repo/XIris-1.0.4.zip"
                .into();
        assert!(validate_xiris_release(&dotdot).is_err());

        let mut bad_asset = info.clone();
        bad_asset.asset_name = "../XIris-1.0.4.zip".into();
        assert!(validate_xiris_release(&bad_asset).is_err());

        let mut missing_sha = info;
        missing_sha.sha256 = None;
        assert!(validate_xiris_release(&missing_sha).is_err());

        // Version ordering checks.
        assert!(is_xiris_release_newer("v1.0.3", "v1.0.4"));
        assert!(is_xiris_release_newer("v1.0.9", "v1.0.10"));
        assert!(is_xiris_release_newer("v1.0.4-rc1", "v1.0.4"));
        assert!(!is_xiris_release_newer("v1.0.3", "v1.0.3"));
        assert!(!is_xiris_release_newer("v1.0.4", "v1.0.3"));
    }

    #[test]
    fn xiris_staging_updates_prunes_stale_dlls_blocks_sidecars_refreshes_addons_and_preserves_logs() {
        let root = std::env::temp_dir().join(format!("crystal-xiris-{}", rand::random::<u64>()));
        let data_dir = root.join("data");
        let host_v1 = root.join("pol_v1.exe");
        let host_v2 = root.join("pol_v2.exe");
        fs::create_dir_all(&root).unwrap();
        fs::write(&host_v1, b"host-v1").unwrap();
        fs::write(&host_v2, b"host-v2").unwrap();

        let unpacked_v1 = root.join("unpacked_v1");
        fs::create_dir_all(unpacked_v1.join("addons/xiris")).unwrap();
        fs::create_dir_all(unpacked_v1.join("windower/xiris")).unwrap();
        fs::create_dir_all(unpacked_v1.join("licenses")).unwrap();
        let fsr_v1 = fake_pe_bytes_tagged(b"fsr-v1");
        let fsr_v2 = fake_pe_bytes_tagged(b"fsr-v2");
        let dlssg_v1 = fake_pe_bytes_tagged(b"dlssg-v1");
        fs::write(unpacked_v1.join("d3d8.dll"), fake_pe_bytes()).unwrap();
        fs::write(unpacked_v1.join("xiris-helper.exe"), fake_pe_bytes()).unwrap();
        fs::write(unpacked_v1.join("amd_fidelityfx_loader_dx12.dll"), &fsr_v1).unwrap();
        fs::write(unpacked_v1.join("nvngx_dlssg.dll"), &dlssg_v1).unwrap();
        // Unallowlisted sidecar DLL hijacks must NEVER be staged!
        fs::write(unpacked_v1.join("version.dll"), fake_pe_bytes()).unwrap();
        fs::write(unpacked_v1.join("evil.bat"), b"@echo pwn").unwrap();
        fs::write(unpacked_v1.join("addons/xiris/xiris.lua"), b"-- ashita v1").unwrap();
        fs::write(unpacked_v1.join("windower/xiris/xiris.lua"), b"-- windower v1").unwrap();
        fs::write(unpacked_v1.join("licenses/LICENSING.md"), b"GPL-3.0").unwrap();

        let dir = xiris_dir(&data_dir);
        let rel_v1 = xiris_fallback_release();
        stage_xiris_files(&dir, &host_v1, &unpacked_v1, &rel_v1).unwrap();
        assert!(xiris_installed(&dir));
        assert_eq!(xiris_installed_version(&data_dir).as_deref(), Some("v1.0.3"));
        assert!(dir.join("nvngx_dlssg.dll").is_file());
        assert!(!dir.join("version.dll").exists(), "unallowlisted sidecar DLL must be blocked");
        assert!(!dir.join("evil.bat").exists(), "unallowlisted script must be blocked");
        #[cfg(not(target_os = "windows"))]
        if !XIRIS_LINUX_D3D12_SHIM32.is_empty() && !XIRIS_LINUX_D3D12_SHIM64.is_empty() {
            assert!(dir.join("d3d12.dll").is_file());
            assert!(dir.join("linux-helper/d3d12.dll").is_file());
            assert!(dir.join("linux-helper/xiris-helper.exe").is_file());
            assert!(dir.join("linux-helper/amd_fidelityfx_loader_dx12.dll").is_file());
            assert!(dir.join("linux-helper/nvngx_dlssg.dll").is_file());
            assert!(!dir.join("linux-helper/version.dll").exists());
        }

        // Install addons into fake Windower 4 & Ashita v4 directories and seed user settings.
        let windower_dir = root.join("Windower4");
        let ashita_dir = root.join("Ashita4");
        fs::create_dir_all(windower_dir.join("addons/xiris/data")).unwrap();
        fs::write(windower_dir.join("addons/xiris/data/settings.txt"), b"preset=2\n").unwrap();
        fs::create_dir_all(ashita_dir.join("config/addons/xiris")).unwrap();
        fs::write(ashita_dir.join("config/addons/xiris/settings.txt"), b"preset=3\n").unwrap();

        let installed =
            install_xiris_addons(&data_dir, Some(&windower_dir), Some(&ashita_dir)).unwrap();
        assert_eq!(installed.len(), 2);
        let status = xiris_addon_status(Some(&windower_dir), Some(&ashita_dir));
        assert!(status.windower_installed && status.ashita_installed);

        // Simulate runtime user logs (both root `xiris.log` and `linux-helper/xiris-helper.log`) + shader cache.
        fs::write(dir.join("xiris.log"), b"runtime log").unwrap();
        fs::write(dir.join("shader-cache.bin"), b"cached shaders").unwrap();
        fs::create_dir_all(dir.join("linux-helper")).unwrap();
        fs::write(dir.join("linux-helper/xiris-helper.log"), b"helper dxr log").unwrap();

        // Upgrade to v1.0.4 nested under a subfolder without `nvngx_dlssg.dll`.
        let unpacked_v2 = root.join("unpacked_v2/XIris-1.0.4");
        fs::create_dir_all(unpacked_v2.join("addons/xiris")).unwrap();
        fs::create_dir_all(unpacked_v2.join("windower/xiris")).unwrap();
        fs::write(unpacked_v2.join("d3d8.dll"), fake_pe_bytes()).unwrap();
        fs::write(unpacked_v2.join("xiris-helper.exe"), fake_pe_bytes()).unwrap();
        fs::write(unpacked_v2.join("amd_fidelityfx_loader_dx12.dll"), &fsr_v2).unwrap();
        fs::write(unpacked_v2.join("addons/xiris/xiris.lua"), b"-- ashita v2").unwrap();
        fs::write(unpacked_v2.join("windower/xiris/xiris.lua"), b"-- windower v2").unwrap();

        let mut rel_v2 = rel_v1;
        rel_v2.tag = "v1.0.4".into();
        rel_v2.asset_name = "XIris-1.0.4.zip".into();
        stage_xiris_files(&dir, &host_v2, &root.join("unpacked_v2"), &rel_v2).unwrap();
        let refreshed = refresh_existing_xiris_addons(&dir, Some(&windower_dir), Some(&ashita_dir));
        assert_eq!(refreshed, vec!["Windower 4", "Ashita v4"]);

        assert_eq!(xiris_installed_version(&data_dir).as_deref(), Some("v1.0.4"));
        assert!(!dir.join("nvngx_dlssg.dll").exists(), "obsolete release DLL must be pruned");
        #[cfg(not(target_os = "windows"))]
        if !XIRIS_LINUX_D3D12_SHIM32.is_empty() && !XIRIS_LINUX_D3D12_SHIM64.is_empty() {
            assert!(
                !dir.join("linux-helper/nvngx_dlssg.dll").exists(),
                "obsolete companion DLL must be pruned from linux-helper"
            );
            assert_eq!(
                fs::read(dir.join("linux-helper/amd_fidelityfx_loader_dx12.dll")).unwrap(),
                fsr_v2
            );
        }
        assert!(dir.join("xiris.log").is_file(), "runtime logs must survive update");
        assert!(dir.join("shader-cache.bin").is_file(), "shader cache must survive update");
        assert_eq!(
            fs::read_to_string(windower_dir.join("addons/xiris/xiris.lua")).unwrap(),
            "-- windower v2"
        );
        assert_eq!(
            fs::read_to_string(windower_dir.join("addons/xiris/data/settings.txt")).unwrap(),
            "preset=2\n"
        );
        assert_eq!(
            fs::read_to_string(ashita_dir.join("addons/xiris/xiris.lua")).unwrap(),
            "-- ashita v2"
        );
        assert_eq!(
            fs::read_to_string(ashita_dir.join("config/addons/xiris/settings.txt")).unwrap(),
            "preset=3\n"
        );

        // sync_xiris_host updates pol.exe and sweeps stale `pol.exe.old-*` files.
        fs::write(dir.join("pol.exe.old-deadbeef"), b"retired").unwrap();
        let synced = sync_xiris_host(&dir, &host_v1).unwrap();
        assert_eq!(fs::read(synced).unwrap(), b"host-v1");
        assert!(!dir.join("pol.exe.old-deadbeef").exists());

        // remove_xiris removes binaries while rescuing `linux-helper/xiris-helper.log` into `dir/`.
        remove_xiris(&data_dir).unwrap();
        assert!(!xiris_installed(&dir));
        assert!(!dir.join("d3d8.dll").exists());
        assert!(!dir.join("d3d12.dll").exists());
        assert!(!dir.join("xiris-helper.exe").exists());
        assert!(!dir.join("linux-helper").exists());
        assert!(!dir.join("pol.exe").exists());
        assert!(dir.join("xiris.log").is_file());
        assert_eq!(
            fs::read(dir.join("xiris-helper.log")).unwrap(),
            b"helper dxr log",
            "linux-helper logs must be rescued into xiris dir on uninstall"
        );
        assert!(dir.join("shader-cache.bin").is_file());

        let _ = fs::remove_dir_all(&root);
    }
}
