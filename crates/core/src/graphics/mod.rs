//! Managed `dgVoodoo2`, ReShade, `dxvk.conf`, and `XIris` staging with SHA-256 verification.
//!
//! Keeps wrapper DLLs (`D3D8.dll`, `dgVoodoo.conf`, ReShade presets, `XIris`) isolated under
//! `<data_dir>/graphics/` alongside a synchronized `pol.exe` copy without modifying FFXI's folder.

mod reshade;
#[cfg(test)]
mod tests;
mod xiris;
mod xiris_install;
#[cfg(test)]
mod xiris_tests;

pub use reshade::*;
pub use xiris::*;
pub use xiris_install::*;

use crate::installer::{download_file_resumable, extract_zip_archive};
use crate::util::{
    check_zip_archive_safe, is_real_file, sha256_hex,
    verify_file_sha256_hex, write_private_atomic, ScratchDir,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const DG_URL: &str =
    "https://github.com/dege-diosg/dgVoodoo2/releases/download/2.87.6/dgVoodoo2_87_6.zip";
const DG_SHA256: &str = "9afa493396feec7108f42a2d97661eef96bbaac5addf0dfb5cfbc3001cd76a0a";
const DG_EXPECTED_BYTES: u64 = 9_244_362;
pub const DG_D3D8_SHA256: &str = "25a0ceeb85fcc4675c6f964442eecc14fedd504effd39c931a627249ad4685e2";
pub const DG_CPL_SHA256: &str = "db43fd68878de5a088897cc2dbabc4b2254cfc32bb29a3d2c2dc60e5512eb9a1";
pub(super) const DG_CONF_STOCK_SHA256: &str =
    "45cc0eb8e6ed4f067aca1b2e4ac1268dfbd164bbbd06d264c53e8a60642c4dbf";
const MAX_DGVOODOO_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_INI_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_COPY_DEPTH: usize = 16;
pub(super) const PORTABLE_RESHADE_PRESET_PATH: &str = r".\CrystalPreset.ini";

/// Clean tuned fallback `dgVoodoo.default.conf` used when migrating a user-customized v1
/// `dgVoodoo.conf` that lacks `dgVoodoo.conf.stock`, so "Reset to defaults" never re-applies
/// the user's old custom overrides (`Resolution = 2x`, custom `VRAM`, etc.).
pub(super) const FALLBACK_TUNED_DG_DEFAULT_CONF: &str = "\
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DgVoodooProgress {
    pub active: bool,
    pub step: String,
    pub percent: u8,
    pub error: Option<String>,
}

/// Crystal's managed `dxvk.conf` baseline for FINAL FANTASY XI under DXVK D3D8.
///
/// `d3d8.batching = True` is intentionally NOT enabled yet: FFXI updates dynamic vertex buffers
/// mid-frame across vanilla/HD DATs and Windower/Ashita overlays, so batching must remain at
/// DXVK's default until live cross-driver verification confirms zero dynamic-VB corruption.
const MANAGED_DXVK_CONF_DEFAULT: &str = "\
# Crystal Launcher managed DXVK configuration for FINAL FANTASY XI\n\
# User edits are preserved automatically; delete this file to regenerate defaults.\n\
# Note: d3d8.batching is intentionally left at DXVK's default until live dynamic-VB\n\
# safety is verified across vanilla/HD DATs, Windower, and Ashita.\n\
d3d9.maxFrameLatency = 1\n\
dxvk.enableGraphicsPipelineLibrary = Auto\n";

pub fn dxvk_conf_path(data_dir: &Path) -> PathBuf {
    data_dir.join("graphics").join("dxvk.conf")
}

/// Ensure Crystal's managed `<data_dir>/graphics/dxvk.conf` exists without overwriting user edits.
pub fn ensure_managed_dxvk_conf(data_dir: &Path) -> io::Result<PathBuf> {
    let path = dxvk_conf_path(data_dir);
    if is_real_file(&path) {
        return Ok(path);
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dxvk.conf must not be a symbolic link.",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_atomic(&path, MANAGED_DXVK_CONF_DEFAULT.as_bytes())?;
    Ok(path)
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
    if is_real_file(&dir.join("dxgi.dll")) || is_real_file(&dir.join("d3d11.dll")) {
        Some(true)
    } else if is_real_file(&dir.join("dxgi.dll.disabled"))
        || is_real_file(&dir.join("d3d11.dll.disabled"))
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
    verify_file_sha256_hex(&cpl, DG_CPL_SHA256)?;
    Ok(cpl)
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
pub(super) fn baseline(stock: &str) -> String {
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

pub(super) fn is_untouched_stock_conf(conf_bytes: &[u8], reference_conf: Option<&str>) -> bool {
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
    for n in 0u32..10_000 {
        let cand = dir.join(if n == 0 {
            format!("{name}.crystal-backup")
        } else {
            format!("{name}.crystal-backup-{n}")
        });
        if !cand.exists() {
            return cand;
        }
    }
    dir.join(format!("{name}.crystal-backup-{:016x}", rand::random::<u64>()))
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

pub(super) fn make_stage_dir(dir: &Path) -> io::Result<ScratchDir> {
    let parent = dir
        .parent()
        .ok_or_else(|| io::Error::other("missing graphics directory parent"))?;
    fs::create_dir_all(parent)?;
    ScratchDir::new_in(parent, ".dg-stage")
}

pub(super) fn set_host_exec_permissions(path: &Path) {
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

pub(super) fn sweep_stale_old_host_binaries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| {
            let low = s.to_ascii_lowercase();
            low.contains(".exe.old-") || low.contains(".dll.old-")
        }) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Atomically write a binary file (`.exe` / `.dll`) at `dst`, falling back to renaming an in-use
/// Windows-locked binary aside to `<name>.old-<nonce>` before replacing it.
pub(super) fn write_binary_resilient(dst: &Path, expected: &[u8]) -> io::Result<()> {
    match write_private_atomic(dst, expected) {
        Ok(()) => Ok(()),
        Err(err) if is_locked_file_error(&err) && dst.exists() => {
            let parent = dst.parent().unwrap_or_else(|| Path::new("."));
            let fname = dst
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("binary.dll");
            let aside = parent.join(format!("{fname}.old-{:016x}", rand::random::<u64>()));
            if fs::rename(dst, &aside).is_ok() {
                match write_private_atomic(dst, expected) {
                    Ok(()) => {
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

/// Atomically update `pol.exe` at `dst`, falling back to renaming a Windows-locked in-use
/// `pol.exe` aside to `pol.exe.old-<nonce>` before replacing it (and sweeping retired `.old-*`
/// binaries once their processes have exited).
pub(super) fn write_host_exe_resilient(dst: &Path, expected: &[u8]) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        sweep_stale_old_host_binaries(parent);
    }
    write_binary_resilient(dst, expected)?;
    set_host_exec_permissions(dst);
    Ok(())
}

pub(super) fn remove_file_or_rename_aside_if_locked(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err)
            if is_locked_file_error(&err)
                && path.file_name().and_then(|n| n.to_str()).is_some_and(|s| {
                    let low = s.to_ascii_lowercase();
                    low.ends_with(".exe") || low.ends_with(".dll")
                }) =>
        {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("binary.dll");
            let aside = parent.join(format!("{fname}.old-{:016x}", rand::random::<u64>()));
            fs::rename(path, &aside)?;
            let _ = fs::remove_file(&aside);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub(super) fn dgvoodoo_complete_and_verified_with_hashes(
    dir: &Path,
    expected_d3d8_sha256: &str,
    expected_cpl_sha256: &str,
) -> bool {
    let d3d8 = dir.join("D3D8.dll");
    let cpl = dir.join("dgVoodooCpl.exe");
    let default_conf = dir.join("dgVoodoo.default.conf");
    dgvoodoo_installed(dir)
        && is_real_file(&d3d8)
        && is_real_file(&cpl)
        && is_real_file(&default_conf)
        && verify_file_sha256_hex(&d3d8, expected_d3d8_sha256).is_ok()
        && verify_file_sha256_hex(&cpl, expected_cpl_sha256).is_ok()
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
    if dgvoodoo_complete_and_verified_with_hashes(&dir, DG_D3D8_SHA256, DG_CPL_SHA256) {
        on_progress("Syncing host binary…", 85);
        let _ = sync_wrapper_host(&dir, host_exe)?;
        on_progress("dgVoodoo2 ready", 100);
        return Ok(dir);
    }
    let stage = make_stage_dir(&dir)?;
    let tmp = stage.path();
    let zip = tmp.join("dgVoodoo2.zip");
    on_progress("Downloading dgVoodoo2 (9.2 MiB)…", 5);
    let mut last_pct = 5u8;
    download_file_resumable(
        DG_URL,
        &zip,
        Some(DG_EXPECTED_BYTES),
        cancel,
        |done, _bps| {
            let denom = DG_EXPECTED_BYTES.max(1);
            let pct = 5 + ((done.saturating_mul(75) / denom).min(75) as u8);
            if pct > last_pct {
                last_pct = pct;
                on_progress("Downloading dgVoodoo2…", pct);
            }
        },
    )
    .map_err(io::Error::other)?;
    on_progress("Verifying SHA-256…", 84);
    verify_file_sha256_hex(&zip, DG_SHA256)?;
    check_zip_archive_safe(&zip, MAX_DGVOODOO_ARCHIVE_BYTES)?;
    on_progress("Extracting files…", 90);
    let unpacked = tmp.join("unpacked");
    fs::create_dir(&unpacked)?;
    extract_zip_archive(&zip, &unpacked).map_err(io::Error::other)?;
    on_progress("Verifying extracted files…", 95);
    verify_file_sha256_hex(&unpacked.join("MS/x86/D3D8.dll"), DG_D3D8_SHA256)?;
    verify_file_sha256_hex(&unpacked.join("dgVoodooCpl.exe"), DG_CPL_SHA256)?;
    verify_file_sha256_hex(&unpacked.join("dgVoodoo.conf"), DG_CONF_STOCK_SHA256)?;
    stage_dgvoodoo_files(&dir, host_exe, &unpacked, &tmp.join("ready"))?;
    on_progress("dgVoodoo2 ready", 100);
    Ok(dir)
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
    sweep_stale_old_host_binaries(dir);
    for name in ["D3D8.dll", "dgVoodooCpl.exe", "dgVoodoo.default.conf", "pol.exe"] {
        let bytes = fs::read(staged.join(name))?;
        let dst = dir.join(name);
        if name == "pol.exe" {
            write_host_exe_resilient(&dst, &bytes)?;
        } else if name.ends_with(".dll") || name.ends_with(".exe") {
            write_binary_resilient(&dst, &bytes)?;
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
    let expected = fs::read(source_host).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "Cannot read Crystal's host executable '{}' for dgVoodoo2: {err}",
                source_host.display()
            ),
        )
    })?;
    if fs::read(&dst).ok().as_deref() != Some(expected.as_slice()) {
        write_host_exe_resilient(&dst, &expected)?;
    }
    Ok(dst)
}

/// Windows-1252 (`CP1252`) mapping for `0x80..=0x9F` (undefined C1 slots preserve `U+008x`/`U+009x`
/// lossless byte identity so 8-bit Windows ANSI INI paths never degrade to `U+FFFD`).
const CP1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

fn decode_windows_1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        let ch = if (0x80..=0x9F).contains(&b) {
            CP1252_80_9F[(b - 0x80) as usize]
        } else {
            char::from(b)
        };
        out.push(ch);
    }
    out
}

pub(super) fn read_text_ini(path: &Path) -> io::Result<String> {
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take(MAX_INI_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_INI_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Selected file is not a valid text INI/configuration file.",
        ));
    }
    if raw.starts_with(&[0xFF, 0xFE]) && (raw.len() - 2).is_multiple_of(2) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let text = String::from_utf16_lossy(&units);
        if text.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Selected file is not a valid text INI/configuration file.",
            ));
        }
        return Ok(text);
    }
    if raw.starts_with(&[0xFE, 0xFF]) && (raw.len() - 2).is_multiple_of(2) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        let text = String::from_utf16_lossy(&units);
        if text.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Selected file is not a valid text INI/configuration file.",
            ));
        }
        return Ok(text);
    }
    if raw.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Selected file is not a valid text INI/configuration file.",
        ));
    }
    Ok(String::from_utf8(raw).unwrap_or_else(|e| decode_windows_1252(e.as_bytes())))
}

/// Read `[DirectX] Resolution` from managed `dgVoodoo.conf` when explicitly forced
/// (returns `None` when absent, unreadable, or set to `unforced`).
pub fn read_dgvoodoo_forced_resolution(data_dir: &Path) -> Option<String> {
    let conf_path = dgvoodoo_dir(data_dir).join("dgVoodoo.conf");
    if !is_real_file(&conf_path) {
        return None;
    }
    let text = read_text_ini(&conf_path).ok()?;
    for (section, key, value) in entries(&text) {
        if section.eq_ignore_ascii_case("DirectX") && key.eq_ignore_ascii_case("Resolution") {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unforced") {
                return Some(trimmed.to_string());
            }
            return None;
        }
    }
    None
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

