//! Detached self-update helper launcher (`--apply-launcher-update`), staging, and UAC handoff.

#[cfg(windows)]
use super::win_relaunch::{
    is_current_process_elevated, spawn_deelevated_via_shell_token, verify_open_file_sha256,
};
#[cfg(windows)]
use crate::util::quote_win32_arg;
use super::swap::{extract_release_archive, find_extracted_package_root, swap_package_dir};
use super::{
    authenticate_envelope, feed_platform, fetch_https,
    integrity_error, manifest_error, manifest_filename, sig_sidecar_path, signature_error,
    storage_error, ManifestPayload, SemVer,
    ARCHIVE_LIMIT, LAST_VERIFIED_ENVELOPE, METADATA_LIMIT, RELEASES_BASE_URL,
    RELEASES_LATEST_BASE_URL, RELEASE_PUBLIC_KEY_HEX,
};
use crate::util::{
    decode_hex_array, hex_lower, is_real_dir, is_real_file,
    probe_dir_writable,
    sha256_file_bounded, write_private_atomic, ScratchDir,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn cancel_marker_for_ready(ready_path: &Path) -> Option<PathBuf> {
    let name = ready_path.file_name()?.to_str()?;
    let suffix = name.strip_prefix("helper-ready-")?;
    Some(ready_path.parent()?.join(format!("helper-cancel-{suffix}")))
}

fn write_elevated_marker_safe(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::util::reject_ancestor_symlinks(path)?;
    write_private_atomic(path, bytes)
}

fn remove_elevated_marker_safe(path: &Path) -> io::Result<()> {
    crate::util::reject_ancestor_symlinks(path)?;
    fs::remove_file(path)
}

fn verify_file_sha256(path: &Path, expected: &[u8; 32]) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("Archive missing: {e}"))?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 || meta.len() > ARCHIVE_LIMIT
    {
        return Err(integrity_error().to_string());
    }
    let (digest, _) =
        sha256_file_bounded(path, Some(ARCHIVE_LIMIT)).map_err(|e| format!("Archive read error: {e}"))?;
    if digest != *expected {
        return Err(integrity_error().to_string());
    }
    Ok(())
}

pub(super) fn is_dev_cargo_binary(exe: &Path) -> bool {
    // Reject overwriting a Cargo build output inside a source checkout (`<repo>/target/.../crystal`).
    let mut cur = exe.parent();
    for _ in 0..4 {
        let Some(dir) = cur else { break };
        if dir.join("Cargo.toml").is_file() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

pub(super) fn is_allowed_launcher_exe_name(exe: &Path) -> bool {
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case("Crystal-Launcher.exe") || name.eq_ignore_ascii_case("crystal.exe")
    } else {
        name == "crystal" || name == "Crystal-Launcher"
    }
}

pub(super) fn verify_signed_envelope_for_archive(
    envelope_bytes: &[u8],
    expected_sha256: &[u8; 32],
    archive: &Path,
) -> Result<(), String> {
    let pk = decode_hex_array::<32>(RELEASE_PUBLIC_KEY_HEX)
        .ok_or_else(|| signature_error().to_string())?;
    let payload_text =
        authenticate_envelope(envelope_bytes, &pk).map_err(|e| e.to_string())?;
    let payload: ManifestPayload =
        serde_json::from_str(&payload_text).map_err(|_| manifest_error().to_string())?;
    let platform = feed_platform().map_err(|e| e.to_string())?;
    let version = SemVer::parse(&payload.version).ok_or_else(|| manifest_error().to_string())?;
    if version.major == 0
        || !version.build.is_empty()
        || payload.format != 1
        || payload.platform != platform
        || payload.size == 0
        || payload.size > ARCHIVE_LIMIT
        || (version.major == 1 && version.minor < 3)
    {
        return Err(manifest_error().to_string());
    }
    let manifest_sha =
        decode_hex_array::<32>(&payload.sha256).ok_or_else(|| manifest_error().to_string())?;
    if &manifest_sha != expected_sha256 {
        return Err(integrity_error().to_string());
    }
    let meta = fs::symlink_metadata(archive).map_err(|e| format!("Archive missing: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != payload.size {
        return Err(integrity_error().to_string());
    }
    let fname = archive
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| manifest_error().to_string())?;
    let expected_url = format!("{RELEASES_BASE_URL}/v{}/{fname}", payload.version);
    if payload.url != expected_url {
        return Err(manifest_error().to_string());
    }
    Ok(())
}

pub(super) fn ensure_signed_envelope_sidecar(
    archive: &Path,
    expected_sha256: &[u8; 32],
) -> Result<PathBuf, String> {
    let sidecar = sig_sidecar_path(archive);
    if is_real_file(&sidecar)
        && let Ok(bytes) = fs::read(&sidecar)
        && verify_signed_envelope_for_archive(&bytes, expected_sha256, archive).is_ok()
    {
        return Ok(sidecar);
    }
    if let Some(cached) = LAST_VERIFIED_ENVELOPE.lock().ok().and_then(|g| g.clone())
        && verify_signed_envelope_for_archive(&cached, expected_sha256, archive).is_ok()
    {
        write_private_atomic(&sidecar, &cached)
            .map_err(|e| format!("Could not persist signed manifest: {e}"))?;
        return Ok(sidecar);
    }
    let platform = feed_platform().map_err(str::to_string)?;
    let feed = format!("{RELEASES_LATEST_BASE_URL}/{}", manifest_filename(platform));
    let mut fetched = Vec::new();
    if fetch_https(&feed, METADATA_LIMIT, &mut fetched).map_err(str::to_string)?
        && verify_signed_envelope_for_archive(&fetched, expected_sha256, archive).is_ok()
    {
        write_private_atomic(&sidecar, &fetched)
            .map_err(|e| format!("Could not persist signed manifest: {e}"))?;
        return Ok(sidecar);
    }
    Err(signature_error().to_string())
}

/// Stage and spawn a detached copy of this launcher binary to atomically apply a verified
/// release archive once this process exits. Never stops running FFXI processes.
pub fn start_apply_update(
    archive: &Path,
    expected_sha256: &[u8; 32],
    updates_dir: &Path,
) -> Result<(), String> {
    verify_file_sha256(archive, expected_sha256)?;
    let target =
        std::env::current_exe().map_err(|e| format!("Cannot resolve launcher path: {e}"))?;
    let meta = fs::symlink_metadata(&target).map_err(|e| format!("Invalid launcher path: {e}"))?;
    if !target.is_absolute() || !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Launcher executable must be an ordinary installed file.".into());
    }
    if is_dev_cargo_binary(&target) {
        return Err(
            "Install & Restart applies to packaged Crystal Launcher installs. Use Open updates folder in dev builds."
                .into(),
        );
    }
    let install_dir = target
        .parent()
        .ok_or_else(|| "Invalid launcher install directory.".to_string())?;

    fs::create_dir_all(updates_dir).map_err(|e| format!("Could not prepare updates dir: {e}"))?;
    let canon_updates = fs::canonicalize(updates_dir)
        .map_err(|e| format!("Could not resolve updates folder: {e}"))?;
    let canon_archive = fs::canonicalize(archive)
        .map_err(|e| format!("Could not resolve staged archive: {e}"))?;
    if !canon_archive.starts_with(&canon_updates) {
        return Err("Update archive must reside inside Crystal Launcher's updates folder.".into());
    }
    let _sidecar = ensure_signed_envelope_sidecar(archive, expected_sha256)?;

    // Pre-check `install_dir` writability BEFORE spawning the helper or letting the parent exit.
    let needs_elevation = match probe_dir_writable(install_dir) {
        Ok(()) => false,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            #[cfg(windows)]
            {
                true
            }
            #[cfg(not(windows))]
            {
                return Err(format!(
                    "Launcher folder '{}' is read-only. Move Crystal Launcher to a writable user folder or update via your system package manager.",
                    install_dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "Launcher install folder '{}' is not accessible: {e}",
                install_dir.display()
            ));
        }
    };

    let stamp = format!("{}-{:016x}", std::process::id(), rand::random::<u64>());
    let helper_name = if cfg!(windows) {
        format!("apply-helper-{stamp}.exe")
    } else {
        format!("apply-helper-{stamp}")
    };
    let helper_path = updates_dir.join(helper_name);
    let ready_path = updates_dir.join(format!("helper-ready-{stamp}"));
    let err_path = updates_dir.join(format!("apply-error-{stamp}.txt"));
    let _ = fs::remove_file(&ready_path);
    let _ = fs::remove_file(&err_path);

    fs::copy(&target, &helper_path)
        .map_err(|e| format!("Could not stage update helper: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&helper_path, fs::Permissions::from_mode(0o700));
    }

    let background = std::env::args().any(|a| a == "--background");
    let sha_hex = hex_lower(expected_sha256);

    #[cfg(windows)]
    if needs_elevation {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let cancel_path = updates_dir.join(format!("helper-cancel-{stamp}"));
        let _ = remove_elevated_marker_safe(&cancel_path);
        crate::util::reject_ancestor_symlinks(&helper_path)
            .map_err(|e| format!("Unsafe update helper path: {e}"))?;
        let mut parts = vec![
            "--apply-launcher-update".to_string(),
            std::process::id().to_string(),
            quote_win32_arg(&target.to_string_lossy()),
            quote_win32_arg(&archive.to_string_lossy()),
            sha_hex,
            quote_win32_arg(&ready_path.to_string_lossy()),
            quote_win32_arg(&err_path.to_string_lossy()),
        ];
        if background {
            parts.push("--background".into());
        }
        let params = parts.join(" ");
        let proc = match crate::util::spawn_elevated_windows(
            &helper_path,
            Some(&params),
            Some(install_dir),
            false,
            false,
        ) {
            Ok(p) => p,
            Err(1223) => {
                let _ = remove_elevated_marker_safe(&helper_path);
                return Err("Windows permission prompt was declined. Update cancelled.".into());
            }
            Err(code) => {
                let _ = remove_elevated_marker_safe(&helper_path);
                return Err(format!("Could not launch elevated update helper (error {code})."));
            }
        };
        let expected_pid = proc.pid.to_string();
        // Allow generous startup budget for Windows Defender scans on freshly staged helper.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if fs::read_to_string(&ready_path).ok().as_deref() == Some(expected_pid.as_str()) {
                return Ok(());
            }
            let wait_rc = unsafe { WaitForSingleObject(proc.handle, 0) };
            if wait_rc == 0 {
                let msg = fs::read_to_string(&err_path)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Elevated update helper exited before taking over.".into());
                return Err(msg);
            }
            if std::time::Instant::now() >= deadline {
                // Signal cooperative abort marker instead of doomed Medium-integrity TerminateProcess.
                let _ = write_elevated_marker_safe(&cancel_path, b"timeout");
                let grace = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while std::time::Instant::now() < grace {
                    if fs::read_to_string(&ready_path).ok().as_deref()
                        == Some(expected_pid.as_str())
                    {
                        let _ = remove_elevated_marker_safe(&cancel_path);
                        return Ok(());
                    }
                    if unsafe { WaitForSingleObject(proc.handle, 0) } == 0 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                return Err("Elevated update helper timed out waiting for handoff.".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    #[cfg(not(windows))]
    let _ = needs_elevation;

    let mut cmd = Command::new(&helper_path);
    cmd.arg("--apply-launcher-update")
        .arg(std::process::id().to_string())
        .arg(&target)
        .arg(archive)
        .arg(sha_hex)
        .arg(&ready_path)
        .arg(&err_path);
    if background {
        cmd.arg("--background");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&helper_path);
            return Err(format!("Could not launch update helper: {e}"));
        }
    };
    let expected_pid = child.id().to_string();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    loop {
        if fs::read_to_string(&ready_path).ok().as_deref() == Some(expected_pid.as_str()) {
            return Ok(());
        }
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            let msg = fs::read_to_string(&err_path)
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "Update helper exited before taking over.".into());
            return Err(msg);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Update helper timed out waiting for handoff.".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

pub(super) struct ApplyHelperArgs<'a> {
    pub(super) parent_pid: u32,
    pub(super) target_exe: &'a Path,
    pub(super) archive_path: &'a Path,
    pub(super) sha_hex: &'a str,
    pub(super) ready_path: &'a Path,
    pub(super) err_path: &'a Path,
    pub(super) background: bool,
}

#[derive(Default)]
pub(super) struct ApplyHelperState {
    pub(super) confined: bool,
    pub(super) parent_released: bool,
}

/// Entrypoint for `--apply-launcher-update` and internal Windows verification helpers.
/// Call at the very top of `main()` before initializing the GUI toolkit. Returns `Some(exit_code)`
/// when running in helper mode.
pub fn run_apply_helper_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    #[cfg(windows)]
    if matches!(
        args.get(1).map(String::as_str),
        Some("--verify-ms-authenticode" | "--verify-authenticode")
    ) {
        let Some(target) = args.get(2).map(Path::new) else {
            return Some(2);
        };
        return match crate::util::verify_authenticode(target, true) {
            Ok(()) => Some(0),
            Err(_) => Some(0x800B_0100u32 as i32),
        };
    }
    if args.get(1).map(String::as_str) == Some("--direct-install") {
        let Some(spec) = args.get(2).map(Path::new) else {
            return Some(2);
        };
        return match crate::installer::run_direct_install_cli_from_file(spec) {
            Ok(()) => Some(0),
            Err(_) => Some(1),
        };
    }
    #[cfg(target_os = "windows")]
    if args.get(1).map(String::as_str) == Some("--apply-install-reg") {
        let Some(plan) = args.get(2).map(Path::new) else {
            return Some(2);
        };
        return match crate::installer::run_apply_install_reg_cli_from_file(plan) {
            Ok(()) => Some(0),
            Err(_) => Some(1),
        };
    }
    if args.get(1).map(String::as_str) != Some("--apply-launcher-update") {
        return None;
    }
    if args.len() < 8 {
        return Some(2);
    }
    let parent_pid: u32 = args[2].parse().unwrap_or(0);
    let target_exe = PathBuf::from(&args[3]);
    let archive_path = PathBuf::from(&args[4]);
    let ready_path = PathBuf::from(&args[6]);
    let err_path = PathBuf::from(&args[7]);
    let background = args.iter().skip(8).any(|a| a == "--background");

    let helper_args = ApplyHelperArgs {
        parent_pid,
        target_exe: &target_exe,
        archive_path: &archive_path,
        sha_hex: &args[5],
        ready_path: &ready_path,
        err_path: &err_path,
        background,
    };

    let mut state = ApplyHelperState::default();
    let result = apply_helper_main(&helper_args, &mut state);
    match result {
        Ok(()) => Some(0),
        Err(msg) => {
            // Only touch marker files once `apply_helper_main` has proven staging confinement so
            // arbitrary CLI invocations cannot delete or overwrite caller-supplied paths.
            if state.confined {
                let _ = write_elevated_marker_safe(&err_path, msg.as_bytes());
                let _ = remove_elevated_marker_safe(&ready_path);
            }
            // If the parent launcher already exited after seeing `ready_path`, relaunch the
            // preserved/rolled-back `target_exe` so the user is never left with a vanished app.
            if state.parent_released && is_real_file(&target_exe) {
                relaunch_target_exe(&target_exe, background);
            }
            Some(1)
        }
    }
}

fn relaunch_target_exe(target_exe: &Path, background: bool) {
    #[cfg(windows)]
    if is_current_process_elevated() && spawn_deelevated_via_shell_token(target_exe, background) {
        return;
    }

    let mut relaunch = Command::new(target_exe);
    if background {
        relaunch.arg("--background");
    }
    relaunch
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        relaunch.creation_flags(0x0800_0000);
    }
    let _ = relaunch.spawn();
}

pub(super) fn apply_helper_main(
    args: &ApplyHelperArgs<'_>,
    state: &mut ApplyHelperState,
) -> Result<(), String> {
    // Enforce strict staging confinement + Ed25519 `RELEASE_PUBLIC_KEY_HEX` envelope
    // verification BEFORE signaling readiness so arbitrary CLI callers cannot abuse a signed
    // launcher binary as an unauthenticated unpack/overwrite proxy.
    let helper_exe =
        std::env::current_exe().map_err(|e| format!("Cannot resolve helper path: {e}"))?;
    if !is_real_file(&helper_exe) {
        return Err("Update helper must run from a regular file.".into());
    }
    let helper_fname = helper_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !helper_fname.starts_with("apply-helper-") {
        return Err("Refusing --apply-launcher-update outside staged apply-helper binary.".into());
    }
    let updates_root = args
        .ready_path
        .parent()
        .ok_or_else(|| "Invalid ready marker parent.".to_string())?;
    let ready_name = args
        .ready_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let err_name = args
        .err_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if args.err_path.parent() != Some(updates_root)
        || !is_real_dir(updates_root)
        || !ready_name.starts_with("helper-ready-")
        || !err_name.starts_with("apply-error-")
    {
        return Err("Update marker paths must reside inside updates directory.".into());
    }
    let canon_updates = fs::canonicalize(updates_root)
        .map_err(|e| format!("Invalid updates directory: {e}"))?;
    let canon_helper = fs::canonicalize(&helper_exe)
        .map_err(|e| format!("Invalid helper executable path: {e}"))?;
    if canon_helper.parent() != Some(canon_updates.as_path()) {
        return Err("Update helper is not confined inside updates directory.".into());
    }
    state.confined = true;

    if !args.target_exe.is_absolute()
        || !is_real_file(args.target_exe)
        || is_dev_cargo_binary(args.target_exe)
        || !is_allowed_launcher_exe_name(args.target_exe)
    {
        return Err("Refusing invalid launcher target executable path.".into());
    }
    let install_dir = args
        .target_exe
        .parent()
        .ok_or_else(|| "Invalid launcher install directory.".to_string())?;
    if !is_real_dir(install_dir) {
        return Err("Install directory must not be a symlink.".into());
    }
    let canon_archive = fs::canonicalize(args.archive_path)
        .map_err(|e| format!("Invalid update archive path: {e}"))?;
    if !canon_archive.starts_with(&canon_updates) {
        return Err("Refusing update archive outside updates directory.".into());
    }

    let expected_sha =
        decode_hex_array::<32>(args.sha_hex).ok_or_else(|| "Invalid SHA-256 argument.".to_string())?;
    let sidecar = sig_sidecar_path(args.archive_path);
    let sig_bytes = fs::read(&sidecar).map_err(|_| signature_error().to_string())?;
    verify_signed_envelope_for_archive(&sig_bytes, &expected_sha, args.archive_path)?;
    verify_file_sha256(args.archive_path, &expected_sha)?;

    if let Some(cancel_path) = cancel_marker_for_ready(args.ready_path)
        && cancel_path.exists()
    {
        return Err("Update handoff was cancelled after parent timeout.".into());
    }

    // Signal readiness so the parent launcher can quit and release its executable lock.
    write_elevated_marker_safe(args.ready_path, std::process::id().to_string().as_bytes())
        .map_err(|e| format!("Could not write ready marker: {e}"))?;
    state.parent_released = true;

    wait_for_parent_exit(args.parent_pid);

    // Create extraction scratch inside `install_dir` first (which inherits Admin-only write ACLs
    // under `Program Files` during UAC elevation) rather than standard-user-writable `updates_root`.
    let scratch = ScratchDir::new_in(install_dir, ".crystal-release")
        .map_err(|_| storage_error().to_string())?;
    let extract_dir = scratch.path().join("extracted");
    fs::create_dir(&extract_dir).map_err(|_| storage_error().to_string())?;

    // Re-verify signed envelope + archive SHA-256 right after parent exits before extracting.
    // On Windows, stream the verified locked `File` handle directly into an Admin-ACL'd staged
    // copy inside `scratch` so `extract_release_archive` (`check_zip_archive_safe` + `tar.exe`)
    // never re-opens user-writable `%APPDATA%\...\updates` by path (blocking parent junction TOCTOU).
    let sig_bytes_after = fs::read(&sidecar).map_err(|_| signature_error().to_string())?;
    #[cfg(windows)]
    let archive_for_extract = {
        let mut archive_lock = crate::util::open_locked_share_read(args.archive_path)
            .map_err(|e| format!("Cannot lock update archive: {e}"))?;
        verify_signed_envelope_for_archive(&sig_bytes_after, &expected_sha, args.archive_path)?;
        verify_open_file_sha256(&mut archive_lock, &expected_sha)?;
        stage_verified_archive_from_handle(&mut archive_lock, args.archive_path, scratch.path())?
    };
    #[cfg(not(windows))]
    let archive_for_extract = {
        verify_signed_envelope_for_archive(&sig_bytes_after, &expected_sha, args.archive_path)?;
        verify_file_sha256(args.archive_path, &expected_sha)?;
        args.archive_path.to_path_buf()
    };

    extract_release_archive(&archive_for_extract, &extract_dir)?;
    #[cfg(windows)]
    let _ = fs::remove_file(&archive_for_extract);
    let pkg_root = find_extracted_package_root(&extract_dir, args.target_exe)?;
    swap_package_dir(&pkg_root, args.target_exe)?;

    // Relaunch the updated launcher (de-elevated via Explorer shell token if elevated on Windows).
    relaunch_target_exe(args.target_exe, args.background);
    let _ = remove_elevated_marker_safe(args.ready_path);
    Ok(())
}

fn wait_for_parent_exit(parent_pid: u32) {
    if parent_pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid);
            if !handle.is_null() {
                let _ = WaitForSingleObject(handle, 30_000);
                CloseHandle(handle);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{parent_pid}"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while proc_dir.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
}

#[cfg(any(windows, test))]
fn staged_archive_filename(archive_path: &Path) -> &'static str {
    let is_tgz = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            let low = n.to_ascii_lowercase();
            low.ends_with(".tar.gz") || low.ends_with(".tgz")
        });
    if is_tgz {
        "verified-release.tar.gz"
    } else {
        "verified-release.zip"
    }
}

/// Rewind an already-locked and SHA-256-verified archive `File` handle and stream its exact bytes
/// into a fresh staged file inside Admin-ACL'd `scratch_dir`, avoiding any path re-open TOCTOU.
#[cfg(any(windows, test))]
fn stage_verified_archive_from_handle(
    locked_archive: &mut fs::File,
    archive_name_hint: &Path,
    scratch_dir: &Path,
) -> Result<PathBuf, String> {
    use std::io::{Seek, SeekFrom};

    let staged_path = scratch_dir.join(staged_archive_filename(archive_name_hint));
    locked_archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("Cannot rewind locked update archive: {e}"))?;
    let mut staged_file =
        fs::File::create_new(&staged_path).map_err(|_| storage_error().to_string())?;
    let copied = io::copy(locked_archive, &mut staged_file)
        .map_err(|e| format!("Cannot stage verified update archive: {e}"))?;
    if copied == 0 || copied > ARCHIVE_LIMIT {
        let _ = fs::remove_file(&staged_path);
        return Err(integrity_error().to_string());
    }
    staged_file
        .sync_all()
        .map_err(|_| storage_error().to_string())?;
    Ok(staged_path)
}

#[cfg(test)]
mod apply_tests {
    use super::*;
    use crate::util::TestDir;
    use std::io::{Read, Seek, SeekFrom};

    #[test]
    fn stages_verified_archive_from_open_handle_without_reopening_original_path() {
        let root = TestDir::new("release-handle-stage");
        let updates = root.join("updates");
        let scratch = root.join("admin-scratch");
        let extract_dir = scratch.join("extracted");
        fs::create_dir_all(&updates).unwrap();
        fs::create_dir_all(&extract_dir).unwrap();

        let src_zip = updates.join("Crystal-Launcher-1.3.1-Windows-x86_64.zip");
        let payload = b"PK\x03\x04-verified-archive-payload";
        fs::write(&src_zip, payload).unwrap();

        let mut handle = fs::File::open(&src_zip).unwrap();
        // Simulate prior SHA-256 read advancing the file cursor to EOF, and simulate an attacker
        // unlinking/replacing `src_zip` in the user-writable updates directory before staging.
        let mut sink = Vec::new();
        handle.read_to_end(&mut sink).unwrap();
        assert_eq!(handle.stream_position().unwrap(), payload.len() as u64);
        fs::write(&src_zip, b"evil-replaced-bytes").unwrap();

        // `handle` on Unix still references the replaced/open inode if unlinked; test rewinding by
        // opening a dedicated handle whose cursor is at EOF while replacing the path via rename.
        let orig_zip = updates.join("orig.zip");
        fs::write(&orig_zip, payload).unwrap();
        let mut locked = fs::File::open(&orig_zip).unwrap();
        locked.seek(SeekFrom::End(0)).unwrap();
        fs::remove_file(&orig_zip).unwrap();
        fs::write(&orig_zip, b"tampered-after-open").unwrap();

        let staged =
            stage_verified_archive_from_handle(&mut locked, &src_zip, &scratch).unwrap();
        assert_eq!(staged, scratch.join("verified-release.zip"));
        assert_eq!(fs::read(&staged).unwrap(), payload);

        // Staged archive outside `extract_dir` never confuses `find_extracted_package_root`.
        let bin_name = if cfg!(windows) { "crystal.exe" } else { "crystal" };
        let target_exe = root.join("install").join(bin_name);
        fs::write(extract_dir.join(bin_name), b"new-bin").unwrap();
        assert_eq!(
            find_extracted_package_root(&extract_dir, &target_exe).unwrap(),
            extract_dir
        );
        assert_eq!(
            staged_archive_filename(Path::new("Crystal-Launcher-1.3.1-Linux-x86_64.tar.gz")),
            "verified-release.tar.gz"
        );
    }

    #[cfg(unix)]
    #[test]
    fn elevated_marker_helpers_reject_ancestor_symlink_toctou() {
        let root = TestDir::new("release-marker-ancestors");
        let victim_dir = root.join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_err = victim_dir.join("apply-error-1.txt");
        let victim_ready = victim_dir.join("helper-ready-1");
        fs::write(&victim_err, b"keep-err").unwrap();
        fs::write(&victim_ready, b"keep-ready").unwrap();

        let link_updates = root.join("updates-link");
        std::os::unix::fs::symlink(&victim_dir, &link_updates).unwrap();

        assert!(write_elevated_marker_safe(&link_updates.join("apply-error-1.txt"), b"evil").is_err());
        assert!(remove_elevated_marker_safe(&link_updates.join("helper-ready-1")).is_err());
        assert_eq!(fs::read(&victim_err).unwrap(), b"keep-err");
        assert_eq!(fs::read(&victim_ready).unwrap(), b"keep-ready");

        // Regular clean directory succeeds.
        let clean_dir = root.join("clean-updates");
        fs::create_dir_all(&clean_dir).unwrap();
        let clean_marker = clean_dir.join("helper-ready-2");
        write_elevated_marker_safe(&clean_marker, b"1234").unwrap();
        assert_eq!(fs::read(&clean_marker).unwrap(), b"1234");
        remove_elevated_marker_safe(&clean_marker).unwrap();
        assert!(!clean_marker.exists());
    }
}

