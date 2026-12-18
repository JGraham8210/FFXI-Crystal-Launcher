//! Release archive extraction, package-root validation, and atomic directory swap with rollback.

use super::ARCHIVE_LIMIT;
use crate::util::{
    check_zip_archive_safe, copy_tree_with, is_real_dir, is_real_file, reject_symlinks_in_tree,
    rename_with_retry, system_tar, TreeCopyAction, TreeCopyOpts,
};
use std::fs;
#[cfg(windows)]
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) fn extract_release_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    if !is_real_file(archive) || !is_real_dir(dest) {
        return Err("Refusing archive extraction with non-regular archive or destination.".into());
    }
    let is_zip = archive
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".zip"));
    if is_zip {
        check_zip_archive_safe(archive, ARCHIVE_LIMIT)
            .map_err(|e| format!("Update archive failed ZIP safety check: {e}"))?;
    }
    let tar =
        system_tar().ok_or_else(|| "System tar utility is required to unpack updates.".to_string())?;
    let mut cmd = Command::new(tar);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let is_tgz = archive
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".tar.gz") || n.ends_with(".tgz"));
    if is_tgz {
        #[cfg(not(windows))]
        cmd.args(["--no-same-owner", "--no-same-permissions"]);
        cmd.arg("-xzf");
    } else {
        cmd.arg("-xf");
    }
    let status = cmd
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("Could not run tar: {e}"))?;
    if !status.success() {
        return Err("Failed to unpack the verified update archive.".into());
    }
    reject_symlinks_in_tree(dest)
        .map_err(|_| "Refused update archive containing symbolic links.".to_string())?;
    Ok(())
}

pub(super) fn find_package_binary(dir: &Path, target_exe: &Path) -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &["Crystal-Launcher.exe", "crystal.exe"]
    } else {
        &["crystal", "Crystal-Launcher"]
    };
    for name in candidates {
        let cand = dir.join(name);
        if is_real_file(&cand) {
            return Some(cand);
        }
    }
    if let Some(name) = target_exe.file_name() {
        let cand = dir.join(name);
        if is_real_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub(super) fn find_extracted_package_root(extracted: &Path, target_exe: &Path) -> Result<PathBuf, String> {
    let has_bin = |dir: &Path| is_real_dir(dir) && find_package_binary(dir, target_exe).is_some();
    if has_bin(extracted) {
        return Ok(extracted.to_path_buf());
    }
    let mut subdirs = Vec::new();
    if let Ok(rd) = fs::read_dir(extracted) {
        for entry in rd.flatten() {
            if entry.file_name().to_str() == Some("__MACOSX") {
                continue;
            }
            let p = entry.path();
            if is_real_dir(&p) {
                if has_bin(&p) {
                    return Ok(p);
                }
                subdirs.push(p);
            }
        }
    }
    for sub in subdirs {
        if let Ok(rd) = fs::read_dir(&sub) {
            for entry in rd.flatten() {
                let p = entry.path();
                if is_real_dir(&p) && has_bin(&p) {
                    return Ok(p);
                }
            }
        }
    }
    Err("Update archive did not contain the expected Crystal Launcher executable.".into())
}

pub(super) fn replace_file_atomic(src_temp: &Path, dst: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("Refusing to overwrite symlink '{}'.", dst.display()));
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;

        const ERROR_ACCESS_DENIED: u32 = 5;
        const ERROR_SHARING_VIOLATION: u32 = 32;
        const ERROR_LOCK_VIOLATION: u32 = 33;
        const ERROR_UNABLE_TO_REMOVE_REPLACED: u32 = 1175;
        const ERROR_UNABLE_TO_MOVE_REPLACEMENT: u32 = 1176;

        let dst_w = crate::util::wide_nul(dst.as_os_str());
        let src_w = crate::util::wide_nul(src_temp.as_os_str());

        for attempt in 0..12u32 {
            if !dst.exists() {
                if src_temp.exists() {
                    return rename_with_retry(src_temp, dst)
                        .map_err(|e| format!("Install rename failed: {e}"));
                }
                return Err(format!("Staged replacement missing for '{}'.", dst.display()));
            }
            let ok = unsafe {
                ReplaceFileW(
                    dst_w.as_ptr(),
                    src_w.as_ptr(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 {
                return Ok(());
            }
            let code = unsafe { GetLastError() };
            // On 1176 (`ERROR_UNABLE_TO_MOVE_REPLACEMENT`), Windows already removed `dst` while
            // leaving `src_temp` intact; complete the move directly with retry.
            if code == ERROR_UNABLE_TO_MOVE_REPLACEMENT || (!dst.exists() && src_temp.exists()) {
                return rename_with_retry(src_temp, dst).map_err(|e| {
                    format!("ReplaceFileW recovery rename failed (after 1176): {e}")
                });
            }
            let retryable = matches!(
                code,
                ERROR_ACCESS_DENIED
                    | ERROR_SHARING_VIOLATION
                    | ERROR_LOCK_VIOLATION
                    | ERROR_UNABLE_TO_REMOVE_REPLACED
            );
            if !retryable || attempt == 11 {
                return Err(format!(
                    "ReplaceFileW failed (win32 error {code}): {}",
                    io::Error::from_raw_os_error(code as i32)
                ));
            }
            let delay_ms = (80 + attempt * 60).min(450) as u64;
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        Err("ReplaceFileW retry budget exhausted.".into())
    }
    #[cfg(not(windows))]
    {
        rename_with_retry(src_temp, dst).map_err(|e| format!("Atomic swap failed: {e}"))
    }
}

/// Atomically swap the launcher executable, optional `pol.exe`, accompanying icon/notices, and
/// optional `assets/` directory from `pkg_root` into `target_exe`'s install directory, rolling
/// back automatically on any error.
pub(super) fn swap_package_dir(pkg_root: &Path, target_exe: &Path) -> Result<(), String> {
    let install_dir = target_exe
        .parent()
        .ok_or_else(|| "Invalid install directory.".to_string())?;
    if !is_real_dir(install_dir) {
        return Err("Install directory must not be a symlink.".into());
    }
    if fs::symlink_metadata(target_exe).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("Refusing to overwrite symlink launcher executable.".into());
    }
    let new_bin = find_package_binary(pkg_root, target_exe)
        .ok_or_else(|| "New launcher binary not found in extracted package.".to_string())?;

    let stamp = format!("{}-{}", std::process::id(), rand::random::<u32>());
    let backup_dir = install_dir.join(format!(".crystal-prev-{stamp}"));
    fs::create_dir_all(&backup_dir).map_err(|e| format!("Cannot create backup folder: {e}"))?;

    // 1. Stage new executable into install_dir so rename/ReplaceFileW is same-volume atomic.
    let staged_bin = install_dir.join(format!(".crystal-next-bin-{stamp}"));
    fs::copy(&new_bin, &staged_bin).map_err(|e| {
        let _ = fs::remove_dir_all(&backup_dir);
        format!("Cannot stage updated launcher: {e}")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755));
    }

    // Backup previous executable first.
    let had_old_bin = is_real_file(target_exe);
    let old_bin_backup = backup_dir.join("old-bin");
    if had_old_bin {
        fs::copy(target_exe, &old_bin_backup).map_err(|e| {
            let _ = fs::remove_file(&staged_bin);
            let _ = fs::remove_dir_all(&backup_dir);
            format!("Cannot back up current launcher: {e}")
        })?;
    }

    // 2. Stage optional `pol.exe` beside the launcher (only if present in package).
    let new_pol = pkg_root.join("pol.exe");
    let dst_pol = install_dir.join("pol.exe");
    if fs::symlink_metadata(&dst_pol).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = fs::remove_file(&staged_bin);
        let _ = fs::remove_dir_all(&backup_dir);
        return Err("Refusing to overwrite symlink pol.exe.".into());
    }
    let staged_pol = install_dir.join(format!(".crystal-next-pol-{stamp}"));
    let old_pol_backup = backup_dir.join("old-pol.exe");
    let updating_pol = is_real_file(&new_pol);
    let had_old_pol = is_real_file(&dst_pol);
    if updating_pol {
        if had_old_pol {
            fs::copy(&dst_pol, &old_pol_backup).map_err(|e| {
                let _ = fs::remove_file(&staged_bin);
                let _ = fs::remove_dir_all(&backup_dir);
                format!("Cannot back up current pol.exe: {e}")
            })?;
        }
        if let Err(e) = fs::copy(&new_pol, &staged_pol) {
            let _ = fs::remove_file(&staged_bin);
            let _ = fs::remove_dir_all(&backup_dir);
            return Err(format!("Cannot stage updated pol.exe: {e}"));
        }
    }

    // 3. Commit main executable swap (restoring `old_bin_backup` if `target_exe` was removed on 1176!).
    if let Err(err) = replace_file_atomic(&staged_bin, target_exe) {
        let _ = fs::remove_file(&staged_bin);
        let _ = fs::remove_file(&staged_pol);
        let mut preserve_backup = false;
        if had_old_bin && !target_exe.exists() {
            let restored = rename_with_retry(&old_bin_backup, target_exe)
                .or_else(|_| fs::copy(&old_bin_backup, target_exe).map(|_| ()));
            if let Err(restore_err) = restored {
                let _ = fs::write(
                    backup_dir.join("restore-failed.txt"),
                    format!("update err: {err}\nrestore err: {restore_err}\n"),
                );
                preserve_backup = true;
            }
        }
        if !preserve_backup {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        return Err(err);
    }

    // 4. Commit `pol.exe` swap (move aside into `.crystal-inuse-<stamp>/pol.exe` so the running
    //    basename stays `pol.exe` for live reattach, or rollback main exe if pol.exe fails).
    if updating_pol && let Err(err) = replace_file_atomic(&staged_pol, &dst_pol) {
        let mut swapped_via_rename_aside = false;
        if dst_pol.exists() {
            let aside_dir = install_dir.join(format!(".crystal-inuse-{stamp}"));
            let aside_pol = aside_dir.join("pol.exe");
            if fs::create_dir(&aside_dir).is_ok() {
                if fs::rename(&dst_pol, &aside_pol).is_ok() {
                    if rename_with_retry(&staged_pol, &dst_pol).is_ok() {
                        swapped_via_rename_aside = true;
                    } else {
                        let _ = fs::rename(&aside_pol, &dst_pol);
                        let _ = fs::remove_dir(&aside_dir);
                    }
                } else {
                    let _ = fs::remove_dir(&aside_dir);
                }
            }
        }
        if !swapped_via_rename_aside {
            let _ = fs::remove_file(&staged_pol);
            let mut preserve_backup = false;
            if had_old_pol && !dst_pol.exists() && is_real_file(&old_pol_backup) {
                let pol_restored = rename_with_retry(&old_pol_backup, &dst_pol)
                    .or_else(|_| fs::copy(&old_pol_backup, &dst_pol).map(|_| ()));
                if let Err(restore_err) = pol_restored {
                    let _ = fs::write(
                        backup_dir.join("restore-failed.txt"),
                        format!("pol swap err: {err}\npol restore err: {restore_err}\n"),
                    );
                    preserve_backup = true;
                }
            }
            if had_old_bin {
                let rollback_tmp = install_dir.join(format!(".crystal-rb-{stamp}"));
                let rolled_back = fs::copy(&old_bin_backup, &rollback_tmp)
                    .ok()
                    .and_then(|_| replace_file_atomic(&rollback_tmp, target_exe).ok());
                if rolled_back.is_none() {
                    let _ = fs::remove_file(&rollback_tmp);
                    if !target_exe.exists() && fs::copy(&old_bin_backup, target_exe).is_err() {
                        let _ = fs::write(
                            backup_dir.join("restore-failed.txt"),
                            format!("pol swap err: {err}\n"),
                        );
                        preserve_backup = true;
                    }
                }
            }
            if !preserve_backup {
                let _ = fs::remove_dir_all(&backup_dir);
            }
            return Err(err);
        }
    }

    // 5. Refresh accompanying icon & notice files if present in package (includes `crystal.png`).
    for extra in [
        "crystal.png",
        "crystal.ico",
        "README.md",
        "LICENSE",
        "THIRD_PARTY.md",
        "THIRD_PARTY_LICENSES.txt",
    ] {
        let src = pkg_root.join(extra);
        let dst = install_dir.join(extra);
        if is_real_file(&src)
            && !fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_symlink())
        {
            let tmp = install_dir.join(format!(".crystal-next-{extra}-{stamp}"));
            if fs::copy(&src, &tmp).is_ok() && replace_file_atomic(&tmp, &dst).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    // 6. Refresh `assets/` directory atomically via sibling swap if present in package.
    let new_assets = pkg_root.join("assets");
    let dst_assets = install_dir.join("assets");
    if is_real_dir(&new_assets)
        && !fs::symlink_metadata(&dst_assets).is_ok_and(|m| m.file_type().is_symlink())
    {
        let staged_assets = install_dir.join(format!(".crystal-next-assets-{stamp}"));
        let old_assets_backup = backup_dir.join("assets");
        let copy_ok = copy_tree_with(&new_assets, &staged_assets, &TreeCopyOpts::default(), |_, _, _| {
            TreeCopyAction::Copy
        })
        .is_ok();
        if copy_ok {
            let moved_old =
                is_real_dir(&dst_assets) && fs::rename(&dst_assets, &old_assets_backup).is_ok();
            if fs::rename(&staged_assets, &dst_assets).is_err() {
                let _ = fs::remove_dir_all(&staged_assets);
                if moved_old {
                    let _ = fs::rename(&old_assets_backup, &dst_assets);
                }
            }
        } else {
            let _ = fs::remove_dir_all(&staged_assets);
        }
    }

    let _ = fs::remove_dir_all(&backup_dir);
    Ok(())
}

