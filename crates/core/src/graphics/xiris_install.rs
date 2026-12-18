//! `XIris` archive staging, Linux/Proton D3D12 shim sync, Windower/Ashita addon sync, and removal.

use super::xiris::{
    collect_xiris_candidate_files, fetch_latest_xiris_release, find_xiris_helper,
    find_xiris_unpacked_root, is_allowed_xiris_staged_file, is_safe_relative_path,
    normalize_manifest_rel, paths_refer_to_same_dir, resolve_manual_xiris_root,
    resolve_real_subdir_ci, validate_xiris_release, xiris_dir, xiris_fallback_release,
    xiris_installed, xiris_installed_version, XIrisAddonStatus, XIrisInstallOutcome,
    XIrisManifest, XIrisReleaseInfo, MAX_XIRIS_ARCHIVE_BYTES,
};
use super::{
    make_stage_dir, remove_file_or_rename_aside_if_locked, set_host_exec_permissions,
    sweep_stale_old_host_binaries, write_binary_resilient, write_host_exe_resilient,
};
use crate::installer::{download_file_resumable, extract_zip_archive};
use crate::util::{
    check_zip_archive_safe, is_real_file, is_valid_pe, join_case_insensitive,
    verify_file_sha256_hex, write_private_atomic,
};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[cfg(not(target_os = "windows"))]
use super::xiris::XIRIS_LINUX_D3D12_SHIM64;
#[cfg(not(target_os = "windows"))]
pub(super) const XIRIS_LINUX_D3D12_SHIM32: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/xiris_d3d12_shim32.dll"));

pub(super) fn stage_xiris_files(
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
    let helper_src = find_xiris_helper(&src_root).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Extracted XIris archive is missing d3d8.dll or xiris-helper.exe.",
        )
    })?;
    let d3d8_src = join_case_insensitive(&src_root, OsStr::new("d3d8.dll"));
    let d3d8_bytes = fs::read(&d3d8_src)?;
    let helper_bytes = fs::read(&helper_src)?;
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
    collect_xiris_candidate_files(&src_root, &mut rel_files)?;

    // Pass 1: Read and PE-validate ALL allowlisted archive payloads BEFORE touching any live file
    // so a corrupt/tampered binary never leaves a mixed-version install on disk.
    let mut validated_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut saw_d3d8 = false;
    let mut saw_helper = false;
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
        if lower == "d3d8.dll" {
            saw_d3d8 = true;
        } else if lower == "xiris-helper.exe" || lower == "xiris/xiris-helper.exe" {
            saw_helper = true;
        }
        validated_files.push((norm, bytes));
    }
    if !saw_d3d8 || !saw_helper {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XIris source is missing a non-symlink d3d8.dll or xiris-helper.exe.",
        ));
    }

    // Pass 2: Stage validated files atomically (renaming locked Windows DLLs/EXEs aside).
    fs::create_dir_all(dir)?;
    sweep_stale_old_host_binaries(dir);
    sweep_stale_old_host_binaries(&dir.join("xiris"));
    let mut staged_rel_set = BTreeSet::new();
    let mut staged_rel_lower_set = BTreeSet::new();
    for (norm, bytes) in validated_files {
        let lower = norm.to_ascii_lowercase();
        let staged_norm = match norm.rsplit_once('/') {
            Some((dir_part, file_part)) => {
                let fname = if file_part.eq_ignore_ascii_case("xiris-helper.exe") {
                    "xiris-helper.exe"
                } else {
                    file_part
                };
                format!("{}/{fname}", dir_part.to_ascii_lowercase())
            }
            None if lower == "d3d8.dll" || lower == "xiris-helper.exe" => lower.clone(),
            None => norm,
        };
        let dst = dir.join(Path::new(&staged_norm));
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if lower.ends_with(".dll") || lower.ends_with(".exe") {
            write_binary_resilient(&dst, &bytes)?;
        } else {
            write_private_atomic(&dst, &bytes)?;
        }
        if lower == "xiris-helper.exe" || lower == "xiris/xiris-helper.exe" {
            set_host_exec_permissions(&dst);
        }
        staged_rel_lower_set.insert(lower);
        staged_rel_set.insert(staged_norm);
    }

    // Prune files that belonged to an older XIris release and were dropped/renamed in the new
    // release, without touching user logs (`xiris*.log`), `shader-cache.bin`, or settings.
    // Match case-insensitively on Windows NTFS so filename-casing changes never delete new files.
    if let Some(prev) = old_manifest {
        for old_rel in prev.files {
            let still_present = if cfg!(windows) {
                staged_rel_lower_set.contains(&old_rel.to_ascii_lowercase())
            } else {
                staged_rel_set.contains(&old_rel)
            };
            if still_present || old_rel.eq_ignore_ascii_case("shader-cache.bin") {
                continue;
            }
            let rel_path = Path::new(&old_rel);
            if !is_safe_relative_path(rel_path) {
                continue;
            }
            let target = dir.join(rel_path);
            if is_real_file(&target) {
                let _ = remove_file_or_rename_aside_if_locked(&target);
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

fn rescue_subdir_logs(dir: &Path, subdir: &str) {
    let helper_dir = dir.join(subdir);
    let Ok(entries) = fs::read_dir(&helper_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let src = entry.path();
        if !is_real_file(&src) {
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

/// On Linux/Proton, stage our 32-bit `d3d12.dll` shim beside `d3d8.dll` and our 64-bit
/// `d3d12.dll` shim beside `xiris-helper.exe`:
/// - Modern `XIris v1.0.9+` layout (`xiris/xiris-helper.exe`): stages 64-bit `d3d12.dll` directly
///   into `xiris/d3d12.dll` beside upstream 64-bit upscaling/denoiser DLLs and removes any legacy
///   `linux-helper/` directory.
/// - Legacy `XIris v1.0.0–v1.0.8` layout (`xiris-helper.exe` at root): stages `linux-helper/`
///   containing 64-bit `d3d12.dll`, `xiris-helper.exe`, and hardlinked sibling 64-bit helper DLLs.
fn sync_xiris_linux_helper(dir: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        use crate::util::sha256_file_hex;
        use std::os::unix::fs::MetadataExt;

        let nested_helper_dir = dir.join("xiris");
        let nested_helper = nested_helper_dir.join("xiris-helper.exe");
        let flat_helper = dir.join("xiris-helper.exe");
        let has_nested = nested_helper.is_file();
        let has_flat = flat_helper.is_file();
        if !has_nested && !has_flat {
            return Ok(());
        }

        // Both 32-bit and 64-bit shims speak the paired `Local\CrystalSBM_*` protocol; never stage
        // a half-installed 32-bit `d3d12.dll` without its 64-bit peer.
        if XIRIS_LINUX_D3D12_SHIM32.is_empty() || XIRIS_LINUX_D3D12_SHIM64.is_empty() {
            for stale in [dir.join("d3d12.dll"), nested_helper_dir.join("d3d12.dll")] {
                if is_real_file(&stale) {
                    let _ = fs::remove_file(&stale);
                }
            }
            let helper_dir = dir.join("linux-helper");
            if helper_dir.is_dir() {
                rescue_subdir_logs(dir, "linux-helper");
                let _ = fs::remove_dir_all(&helper_dir);
            }
            return Ok(());
        }

        let shim32_dst = dir.join("d3d12.dll");
        if fs::read(&shim32_dst).ok().as_deref() != Some(XIRIS_LINUX_D3D12_SHIM32) {
            write_private_atomic(&shim32_dst, XIRIS_LINUX_D3D12_SHIM32)?;
        }

        if has_nested {
            let shim64_dst = nested_helper_dir.join("d3d12.dll");
            if fs::read(&shim64_dst).ok().as_deref() != Some(XIRIS_LINUX_D3D12_SHIM64) {
                write_private_atomic(&shim64_dst, XIRIS_LINUX_D3D12_SHIM64)?;
            }
            let legacy_helper_dir = dir.join("linux-helper");
            if legacy_helper_dir.is_dir() {
                rescue_subdir_logs(dir, "linux-helper");
                let _ = fs::remove_dir_all(&legacy_helper_dir);
            }
            return Ok(());
        }

        let helper_dir = dir.join("linux-helper");
        fs::create_dir_all(&helper_dir)?;

        let shim64_dst = helper_dir.join("d3d12.dll");
        if fs::read(&shim64_dst).ok().as_deref() != Some(XIRIS_LINUX_D3D12_SHIM64) {
            write_private_atomic(&shim64_dst, XIRIS_LINUX_D3D12_SHIM64)?;
        }

        let helper_bytes = fs::read(&flat_helper)?;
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
                if dst_meta.as_ref().is_some_and(|dm| {
                    !dm.file_type().is_symlink()
                        && dm.dev() == meta.dev()
                        && dm.ino() == meta.ino()
                }) {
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
        if !is_real_file(&src_path) {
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
        installed.push("Windower 4 (auto-loaded · //xiris)".to_string());
    }
    if let Some(adir) = ashita_dir {
        let src = dir.join("addons").join("xiris");
        let dst = adir.join("addons").join("xiris");
        copy_lua_files(&src, &dst)?;
        installed.push("Ashita v4 (auto-loaded · /xiris)".to_string());
    }
    if installed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Configure Windower 4 or Ashita v4 first to install the XIris settings addon.",
        ));
    }
    Ok(installed)
}

pub(super) fn refresh_existing_xiris_addons(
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

    let stage = make_stage_dir(&dir)?;
    let tmp = stage.path();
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
        |done, _bps| {
            let denom = if release.size > 0 {
                release.size
            } else {
                done.saturating_mul(2).max(1)
            };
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
    verify_file_sha256_hex(&zip, expected_sha)?;
    check_zip_archive_safe(&zip, MAX_XIRIS_ARCHIVE_BYTES)?;
    on_progress("Extracting XIris files…", 90);
    let unpacked = tmp.join("unpacked");
    fs::create_dir(&unpacked)?;
    extract_zip_archive(&zip, &unpacked).map_err(io::Error::other)?;
    on_progress("Staging XIris runtime…", 96);
    stage_xiris_files(&dir, host_exe, &unpacked, &release)?;
    drop(stage);

    let refreshed_addons = refresh_existing_xiris_addons(&dir, windower_dir, ashita_dir);
    on_progress(&format!("XIris {} ready", release.tag), 100);
    Ok(XIrisInstallOutcome {
        dir,
        version: release.tag,
        refreshed_addons,
    })
}

/// Copy safe non-binary user customizations (`lamp-places.txt`, `vr-settings.ini`,
/// `xiris/settings/*`) from a manual `XIris` directory into Crystal's managed `XIris` folder
/// without modifying the source folder or following symlinks.
fn copy_manual_xiris_user_files(src_root: &Path, dst_dir: &Path) {
    const MAX_USER_TEXT_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_SETTINGS_FILES: usize = 64;

    for name in ["lamp-places.txt", "vr-settings.ini"] {
        let src = join_case_insensitive(src_root, OsStr::new(name));
        if let Ok(meta) = fs::symlink_metadata(&src)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= MAX_USER_TEXT_BYTES
            && let Ok(bytes) = fs::read(&src)
        {
            let _ = write_private_atomic(&dst_dir.join(name), &bytes);
        }
    }

    if let Some((src_settings, _)) = resolve_real_subdir_ci(src_root, &["xiris", "settings"])
        && let Ok(entries) = fs::read_dir(&src_settings)
    {
        let dst_settings = dst_dir.join("xiris").join("settings");
        let _ = fs::create_dir_all(&dst_settings);
        let mut copied = 0usize;
        for entry in entries.flatten() {
            if copied >= MAX_SETTINGS_FILES {
                break;
            }
            let src_file = entry.path();
            let Ok(fmeta) = fs::symlink_metadata(&src_file) else {
                continue;
            };
            if fmeta.file_type().is_symlink()
                || !fmeta.is_file()
                || fmeta.len() > 4 * 1024 * 1024
            {
                continue;
            }
            let Some(name) = src_file.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            let allowed_ext = lower.ends_with(".ini")
                || lower.ends_with(".json")
                || lower.ends_with(".toml")
                || lower.ends_with(".txt")
                || lower.ends_with(".cfg");
            if !allowed_ext || !is_safe_relative_path(Path::new(name)) {
                continue;
            }
            if let Ok(bytes) = fs::read(&src_file) {
                let _ = write_private_atomic(&dst_settings.join(name), &bytes);
                copied += 1;
            }
        }
    }
}

/// Non-destructively import an existing manual `XIris` installation (e.g. from `PlayOnlineViewer`
/// or a custom folder) into Crystal's isolated `<data_dir>/graphics/xiris` directory with full
/// PE validation, preserving `shader-cache.bin`, `lamp-places.txt`, and `xiris/settings/`.
pub fn import_xiris_from_dir(
    src_dir: &Path,
    data_dir: &Path,
    host_exe: &Path,
    windower_dir: Option<&Path>,
    ashita_dir: Option<&Path>,
) -> io::Result<XIrisInstallOutcome> {
    let src_root = resolve_manual_xiris_root(src_dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "No XIris installation found in '{}' (expected d3d8.dll and xiris\\xiris-helper.exe).",
                src_dir.display()
            ),
        )
    })?;
    let dst_dir = xiris_dir(data_dir);
    if paths_refer_to_same_dir(&src_root, &dst_dir) {
        let _ = sync_xiris_host(&dst_dir, host_exe)?;
        let version = xiris_installed_version(data_dir).unwrap_or_else(|| "manual".into());
        let refreshed_addons = refresh_existing_xiris_addons(&dst_dir, windower_dir, ashita_dir);
        return Ok(XIrisInstallOutcome {
            dir: dst_dir,
            version,
            refreshed_addons,
        });
    }

    let manifest_src = src_root.join("xiris-manifest.json");
    let existing_ver = is_real_file(&manifest_src)
        .then(|| fs::read_to_string(&manifest_src).ok())
        .flatten()
        .and_then(|raw| serde_json::from_str::<XIrisManifest>(&raw).ok())
        .map(|m| m.version.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "manual".into());
    let release = XIrisReleaseInfo {
        tag: existing_ver.clone(),
        asset_name: "manual-import".into(),
        download_url: String::new(),
        size: 0,
        sha256: None,
        html_url: String::new(),
    };
    stage_xiris_files(&dst_dir, host_exe, &src_root, &release)?;
    copy_manual_xiris_user_files(&src_root, &dst_dir);
    let refreshed_addons = refresh_existing_xiris_addons(&dst_dir, windower_dir, ashita_dir);
    Ok(XIrisInstallOutcome {
        dir: dst_dir,
        version: existing_ver,
        refreshed_addons,
    })
}

fn remove_empty_dirs_bottom_up(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                remove_empty_dirs_bottom_up(&p);
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

/// Remove managed `XIris` binaries without touching FFXI's folder, preserving user runtime logs,
/// shader caches, and `xiris/settings/` (`xiris*.log`, `shader-cache.bin`, `vr-settings.ini`,
/// `xiris/settings/*`) if present. Returns `Err` if a managed binary cannot be removed or renamed aside.
pub fn remove_xiris(data_dir: &Path) -> io::Result<()> {
    let dir = xiris_dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    sweep_stale_old_host_binaries(&dir);
    sweep_stale_old_host_binaries(&dir.join("xiris"));
    rescue_subdir_logs(&dir, "linux-helper");
    rescue_subdir_logs(&dir, "xiris");
    if let Ok(raw) = fs::read_to_string(dir.join("xiris-manifest.json"))
        && let Ok(manifest) = serde_json::from_str::<XIrisManifest>(&raw)
    {
        for rel in manifest.files {
            let rel_low = rel.replace('\\', "/").to_ascii_lowercase();
            if rel_low == "shader-cache.bin" || rel_low.starts_with("xiris/settings/") {
                continue;
            }
            let p = Path::new(&rel);
            if is_safe_relative_path(p) {
                let full = dir.join(p);
                if is_real_file(&full) {
                    remove_file_or_rename_aside_if_locked(&full)?;
                }
            }
        }
    }
    for name in [
        "d3d8.dll",
        "d3d12.dll",
        "xiris-helper.exe",
        "amd_fidelityfx_denoiser_dx12.dll",
        "amd_fidelityfx_loader_dx12.dll",
        "amd_fidelityfx_upscaler_dx12.dll",
        "amd_fidelityfx_framegeneration_dx12.dll",
        "nvngx_dlss.dll",
        "nvngx_dlssg.dll",
        "nvngx_dlssd.dll",
        "dxcompiler.dll",
        "dxil.dll",
        "material-labels.bin",
        "material-labels-NextHD.bin",
        "pol.exe",
        "xiris-manifest.json",
        "README.md",
        "CHANGELOG.md",
        "CREDITS.md",
        "xiris/d3d12.dll",
        "xiris/xiris-helper.exe",
        "xiris/amd_fidelityfx_denoiser_dx12.dll",
        "xiris/amd_fidelityfx_loader_dx12.dll",
        "xiris/amd_fidelityfx_upscaler_dx12.dll",
        "xiris/amd_fidelityfx_framegeneration_dx12.dll",
        "xiris/nvngx_dlss.dll",
        "xiris/nvngx_dlssg.dll",
        "xiris/nvngx_dlssd.dll",
        "xiris/dxcompiler.dll",
        "xiris/dxil.dll",
    ] {
        let p = dir.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            remove_file_or_rename_aside_if_locked(&p)?;
        }
    }
    let linux_helper = dir.join("linux-helper");
    if linux_helper.is_dir() {
        let _ = fs::remove_dir_all(&linux_helper);
    }
    // Prune ONLY empty directories bottom-up so user settings under `xiris/settings/` and any
    // other user files survive unharmed.
    for sub in ["xiris", "addons", "windower", "licenses", "shaders"] {
        remove_empty_dirs_bottom_up(&dir.join(sub));
    }
    let _ = fs::remove_dir(&dir);
    Ok(())
}

