//! Signed launcher auto-update channel and atomic self-update helper.
//!
//! Uses in-process RFC 8032 Ed25519 + SHA-512 + SHA-256 verification and SemVer 2.0
//! comparison. Compatible with Crystal Launcher 1.2.9's `launcher-update.json` release asset
//! (Windows) and `launcher-update-linux-x86_64.json` (Linux). Downloaded archives are verified
//! and staged under `<data_dir>/updates/`; clicking **Install & Restart** hands off to a
//! detached copy of this binary (`--apply-launcher-update`) that re-verifies SHA-256, swaps
//! files with rollback, and relaunches without stopping running FFXI processes.

use crate::locale::phrase;
use crate::util::{check_zip_archive_safe, rename_with_retry, write_private_atomic, Sha256};
use serde::Deserialize;
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

pub const RELEASES_BASE_URL: &str =
    "https://github.com/Offset437/FFXI-Crystal-Launcher/releases/download";
pub const RELEASES_LATEST_BASE_URL: &str =
    "https://github.com/Offset437/FFXI-Crystal-Launcher/releases/latest/download";
/// Public Ed25519 verification key published with Crystal Launcher releases.
pub const RELEASE_PUBLIC_KEY_HEX: &str =
    "ba31195ae6c4b8a98d97521adbeb57d0840d2ed9d3f2fed9d86f1c46e6d1d761";

const ARCHIVE_LIMIT: u64 = 256 * 1024 * 1024;
const METADATA_LIMIT: u64 = 32 * 1024;

static LAST_VERIFIED_ENVELOPE: Mutex<Option<Vec<u8>>> = Mutex::new(None);

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn sig_sidecar_path(archive: &Path) -> PathBuf {
    let fname = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "release".into());
    archive.with_file_name(format!("{fname}.sig.json"))
}

pub type ReleaseResult<T> = std::result::Result<T, &'static str>;
type FetchFn = fn(&str, u64, &mut dyn Write) -> ReleaseResult<bool>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCheck {
    Unpublished,
    Current,
    Available(SignedRelease),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    pub version: String,
    pub filename: String,
    pub url: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ReleaseUpdateState {
    #[default]
    Idle,
    Checking,
    Unpublished,
    UpToDate,
    Available(SignedRelease),
    Downloading {
        version: String,
    },
    Downloaded {
        version: String,
        path: PathBuf,
        sha256: [u8; 32],
    },
    Applying {
        version: String,
    },
    Failed(String),
}

impl SignedRelease {
    /// Download and SHA-256-verify this release archive into `<updates_dir>/v<ver>-<os>/<filename>`.
    pub fn download(&self, updates_dir: &Path) -> ReleaseResult<PathBuf> {
        self.stage_with(updates_dir, fetch_https)
    }

    fn stage_with(&self, updates_dir: &Path, get: FetchFn) -> ReleaseResult<PathBuf> {
        fs::create_dir_all(updates_dir).map_err(|_| storage_error())?;
        let release_dir = updates_dir.join(format!("v{}-{}", self.version, std::env::consts::OS));
        let destination = release_dir.join(&self.filename);
        if release_dir.exists() {
            self.verify_file(&destination)?;
            return Ok(destination);
        }
        let scratch = ScratchDir::new(updates_dir)?;
        let staged_path = scratch.0.join(&self.filename);
        let mut file = File::create_new(&staged_path).map_err(|_| storage_error())?;
        if !get(&self.url, self.size, &mut file)? {
            return Err(phrase(
                "The signed archive is missing from the release.",
                "署名されたアーカイブがリリースにありません。",
            ));
        }
        file.sync_all().map_err(|_| storage_error())?;
        drop(file);
        self.verify_file(&staged_path)?;
        if fs::rename(&scratch.0, &release_dir).is_err() {
            self.verify_file(&destination)?;
        }
        let cached_env = LAST_VERIFIED_ENVELOPE
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(env_bytes) = cached_env
            && verify_signed_envelope_for_archive(&env_bytes, &self.sha256, &destination).is_ok()
        {
            let _ = write_private_atomic(&sig_sidecar_path(&destination), &env_bytes);
        }
        Ok(destination)
    }

    fn verify_file(&self, path: &Path) -> ReleaseResult<()> {
        if !fs::symlink_metadata(path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() == self.size)
        {
            return Err(integrity_error());
        }
        let mut hasher = Sha256::new();
        let file = File::open(path).map_err(|_| storage_error())?;
        let mut reader = file.take(self.size + 1);
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|_| storage_error())?;
            if n == 0 {
                break;
            }
            total += n as u64;
            hasher.update(&buf[..n]);
        }
        if total != self.size || hasher.finalize() != self.sha256 {
            return Err(integrity_error());
        }
        Ok(())
    }
}

pub fn updates_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("updates")
}

/// Remove any leftover update-helper binaries or markers left over from a previous upgrade,
/// logging and returning any `apply-error-*.txt` diagnostics before removing them.
pub fn clean_stale_apply_helpers(updates_dir: &Path) -> Vec<String> {
    let mut logged_errors = Vec::new();
    let Ok(entries) = fs::read_dir(updates_dir) else {
        return logged_errors;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let p = entry.path();
        if name_str.starts_with("apply-error-") {
            if is_real_file(&p)
                && let Ok(mut f) = File::open(&p)
            {
                let mut buf = Vec::with_capacity(512);
                let _ = (&mut f).take(4096).read_to_end(&mut buf);
                let msg: String = String::from_utf8_lossy(&buf)
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !msg.is_empty() {
                    append_release_error_to_log(updates_dir, &msg);
                    logged_errors.push(msg);
                }
            }
            let _ = fs::remove_file(&p);
            continue;
        }
        if name_str.starts_with("apply-helper")
            || name_str.starts_with("helper-ready")
            || name_str.starts_with(".crystal-apply-")
            || name_str.starts_with(".crystal-release-")
        {
            if is_real_dir(&p) {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    logged_errors
}

fn append_release_error_to_log(updates_dir: &Path, msg: &str) {
    let Some(data_dir) = updates_dir.parent() else {
        return;
    };
    let log_path = data_dir.join("crystal.log");
    if fs::symlink_metadata(&log_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&log_path) {
        let stamp = chrono::Local::now().format("%H:%M:%S%.3f");
        let _ = writeln!(
            f,
            "[{stamp}] [WARN] [release] Previous launcher self-update failed: {msg}"
        );
    }
}

/// Acknowledge a clean startup to Crystal Launcher 1.2.9's in-place self-updater helper.
///
/// When a 1.2.9 installation auto-updates to 1.3.0+, its helper writes
/// `.crystal-previous-<pid>-<stamp>/awaiting-start` beside the launcher executable and waits
/// for the new version to delete that marker before considering the update successful.
pub fn acknowledge_v1_update_started() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(folder) = exe.parent() else {
        return;
    };
    acknowledge_v1_update_started_in(folder);
}

fn acknowledge_v1_update_started_in(folder: &Path) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".crystal-previous-") {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let awaiting = path.join("awaiting-start");
        if awaiting.exists() {
            let _ = fs::remove_file(&awaiting);
        }
        // Clean up finished backup folders from earlier updates (never delete failed-restore backups).
        if !path.join("restore-failed.txt").exists() && !awaiting.exists() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn verify_file_sha256(path: &Path, expected: &[u8; 32]) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("Archive missing: {e}"))?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 || meta.len() > ARCHIVE_LIMIT {
        return Err(integrity_error().to_string());
    }
    let mut file = File::open(path).map_err(|e| format!("Could not open archive: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Archive read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hasher.finalize() != *expected {
        return Err(integrity_error().to_string());
    }
    Ok(())
}

fn is_dev_cargo_binary(exe: &Path) -> bool {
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

fn is_allowed_launcher_exe_name(exe: &Path) -> bool {
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case("Crystal-Launcher.exe") || name.eq_ignore_ascii_case("crystal.exe")
    } else {
        name == "crystal" || name == "Crystal-Launcher"
    }
}

fn verify_signed_envelope_for_archive(
    envelope_bytes: &[u8],
    expected_sha256: &[u8; 32],
    archive: &Path,
) -> Result<(), String> {
    let pk = decode_hex::<32>(RELEASE_PUBLIC_KEY_HEX).ok_or_else(|| signature_error().to_string())?;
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
        decode_hex::<32>(&payload.sha256).ok_or_else(|| manifest_error().to_string())?;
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

fn ensure_signed_envelope_sidecar(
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

fn probe_dir_writable(dir: &Path) -> io::Result<()> {
    if !is_real_dir(dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "install directory is missing or a symlink",
        ));
    }
    let probe = dir.join(format!(".crystal-write-probe-{:032x}", rand::random::<u128>()));
    let f = OpenOptions::new().write(true).create_new(true).open(&probe)?;
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

#[cfg(windows)]
fn spawn_elevated_helper_windows(
    helper_path: &Path,
    args_str: &str,
    work_dir: &Path,
) -> Result<(windows_sys::Win32::Foundation::HANDLE, u32), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HWND};
    use windows_sys::Win32::System::Threading::GetProcessId;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;
    const ERROR_CANCELLED: u32 = 1223;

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

    let wide = |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
    let verb = wide(std::ffi::OsStr::new("runas"));
    let file = wide(helper_path.as_os_str());
    let params = wide(std::ffi::OsStr::new(args_str));
    let dir_w = wide(work_dir.as_os_str());

    let mut info = ShellExecuteInfoW {
        cb_size: core::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: core::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: dir_w.as_ptr(),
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
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err("Windows permission prompt was declined. Update cancelled.".into());
        }
        return Err(format!("Could not launch elevated update helper (error {err})."));
    }
    if info.h_process.is_null() {
        return Err("Elevated update helper process handle unavailable.".into());
    }
    let pid = unsafe { GetProcessId(info.h_process) };
    if pid == 0 {
        unsafe {
            CloseHandle(info.h_process);
        }
        return Err("Could not read elevated update helper PID.".into());
    }
    Ok((info.h_process, pid))
}

#[cfg(windows)]
fn quote_win32_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Stage and spawn a detached copy of this launcher binary to atomically apply a verified
/// release archive once this process exits. Never stops running FFXI processes.
pub fn start_apply_update(
    archive: &Path,
    expected_sha256: &[u8; 32],
    updates_dir: &Path,
) -> Result<(), String> {
    verify_file_sha256(archive, expected_sha256)?;
    let target = std::env::current_exe().map_err(|e| format!("Cannot resolve launcher path: {e}"))?;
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
    let sha_hex = encode_hex(expected_sha256);

    #[cfg(windows)]
    if needs_elevation {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};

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
        let (h_proc, pid) = match spawn_elevated_helper_windows(&helper_path, &params, updates_dir) {
            Ok(res) => res,
            Err(err) => {
                let _ = fs::remove_file(&helper_path);
                return Err(err);
            }
        };
        let expected_pid = pid.to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            if fs::read_to_string(&ready_path).ok().as_deref() == Some(expected_pid.as_str()) {
                unsafe {
                    CloseHandle(h_proc);
                }
                return Ok(());
            }
            let wait_rc = unsafe { WaitForSingleObject(h_proc, 0) };
            if wait_rc == 0 {
                unsafe {
                    CloseHandle(h_proc);
                }
                let msg = fs::read_to_string(&err_path)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Elevated update helper exited before taking over.".into());
                return Err(msg);
            }
            if std::time::Instant::now() >= deadline {
                unsafe {
                    let _ = TerminateProcess(h_proc, 1);
                    CloseHandle(h_proc);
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

/// Entrypoint for `--apply-launcher-update` helper invocations. Call at the very top of `main()`
/// before initializing the GUI toolkit. Returns `Some(exit_code)` when running in helper mode.
pub fn run_apply_helper_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("--apply-launcher-update") {
        return None;
    }
    if args.len() < 8 {
        return Some(2);
    }
    let parent_pid: u32 = args[2].parse().unwrap_or(0);
    let target_exe = PathBuf::from(&args[3]);
    let archive_path = PathBuf::from(&args[4]);
    let sha_hex = &args[5];
    let ready_path = PathBuf::from(&args[6]);
    let err_path = PathBuf::from(&args[7]);
    let background = args.iter().skip(8).any(|a| a == "--background");

    let mut parent_released = false;
    let result = apply_helper_main(
        parent_pid,
        &target_exe,
        &archive_path,
        sha_hex,
        &ready_path,
        &err_path,
        background,
        &mut parent_released,
    );
    match result {
        Ok(()) => Some(0),
        Err(msg) => {
            if err_path.parent() == ready_path.parent()
                && !fs::symlink_metadata(&err_path).is_ok_and(|m| m.file_type().is_symlink())
            {
                let _ = write_private_atomic(&err_path, msg.as_bytes());
            }
            let _ = fs::remove_file(&ready_path);
            // If the parent launcher already exited after seeing `ready_path`, relaunch the
            // preserved/rolled-back `target_exe` so the user is never left with a vanished app.
            if parent_released && is_real_file(&target_exe) {
                relaunch_target_exe(&target_exe, background);
            }
            Some(1)
        }
    }
}

fn relaunch_target_exe(target_exe: &Path, background: bool) {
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

#[allow(clippy::too_many_arguments)]
fn apply_helper_main(
    parent_pid: u32,
    target_exe: &Path,
    archive_path: &Path,
    sha_hex: &str,
    ready_path: &Path,
    err_path: &Path,
    background: bool,
    parent_released: &mut bool,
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
    let updates_root = ready_path
        .parent()
        .ok_or_else(|| "Invalid ready marker parent.".to_string())?;
    if err_path.parent() != Some(updates_root) || !is_real_dir(updates_root) {
        return Err("Update marker paths must reside inside updates directory.".into());
    }
    let canon_updates = fs::canonicalize(updates_root)
        .map_err(|e| format!("Invalid updates directory: {e}"))?;
    let canon_helper = fs::canonicalize(&helper_exe)
        .map_err(|e| format!("Invalid helper executable path: {e}"))?;
    if canon_helper.parent() != Some(canon_updates.as_path()) {
        return Err("Update helper is not confined inside updates directory.".into());
    }
    if !target_exe.is_absolute()
        || !is_real_file(target_exe)
        || is_dev_cargo_binary(target_exe)
        || !is_allowed_launcher_exe_name(target_exe)
    {
        return Err("Refusing invalid launcher target executable path.".into());
    }
    let canon_archive = fs::canonicalize(archive_path)
        .map_err(|e| format!("Invalid update archive path: {e}"))?;
    if !canon_archive.starts_with(&canon_updates) {
        return Err("Refusing update archive outside updates directory.".into());
    }

    let expected_sha =
        decode_hex::<32>(sha_hex).ok_or_else(|| "Invalid SHA-256 argument.".to_string())?;
    let sidecar = sig_sidecar_path(archive_path);
    let sig_bytes =
        fs::read(&sidecar).map_err(|_| signature_error().to_string())?;
    verify_signed_envelope_for_archive(&sig_bytes, &expected_sha, archive_path)?;
    verify_file_sha256(archive_path, &expected_sha)?;

    // Signal readiness so the parent launcher can quit and release its executable lock.
    write_private_atomic(ready_path, std::process::id().to_string().as_bytes())
        .map_err(|e| format!("Could not write ready marker: {e}"))?;
    *parent_released = true;

    wait_for_parent_exit(parent_pid);

    // Re-verify signed envelope + archive SHA-256 right after parent exits before extracting anything.
    let sig_bytes_after =
        fs::read(&sidecar).map_err(|_| signature_error().to_string())?;
    verify_signed_envelope_for_archive(&sig_bytes_after, &expected_sha, archive_path)?;
    verify_file_sha256(archive_path, &expected_sha)?;

    let scratch = ScratchDir::new(updates_root).map_err(str::to_string)?;
    extract_release_archive(archive_path, &scratch.0)?;
    let pkg_root = find_extracted_package_root(&scratch.0, target_exe)?;
    swap_package_dir(&pkg_root, target_exe)?;

    // Relaunch the updated launcher.
    relaunch_target_exe(target_exe, background);
    let _ = fs::remove_file(ready_path);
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

#[cfg(not(windows))]
fn resolve_unix_system_tool(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for dir in [
        "/usr/bin",
        "/bin",
        "/run/current-system/sw/bin",
        "/nix/var/nix/profiles/default/bin",
        "/usr/local/bin",
    ] {
        let p = Path::new(dir).join(name);
        if is_real_file(&p) {
            return Some(p);
        }
    }
    let path_os = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_os) {
        if !dir.is_absolute() {
            continue;
        }
        let p = dir.join(name);
        if let Ok(meta) = fs::metadata(&p)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(p);
        }
    }
    None
}

pub(crate) fn system_tar() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root = PathBuf::from(std::env::var_os("SystemRoot")?);
        root.is_absolute()
            .then(|| root.join("System32/tar.exe"))
            .filter(|p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        resolve_unix_system_tool("tar")
    }
}

fn reject_symlinks_recursive(dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("Inspect extracted dir: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Read extracted entry: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("Inspect extracted entry type: {e}"))?;
        if ft.is_symlink() {
            return Err("Refused update archive containing symbolic links.".into());
        }
        if ft.is_dir() {
            reject_symlinks_recursive(&entry.path())?;
        }
    }
    Ok(())
}

fn extract_release_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let is_zip = archive
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".zip"));
    if is_zip {
        check_zip_archive_safe(archive, ARCHIVE_LIMIT)
            .map_err(|e| format!("Update archive failed ZIP safety check: {e}"))?;
    }
    let tar = system_tar().ok_or_else(|| "System tar utility is required to unpack updates.".to_string())?;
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
    reject_symlinks_recursive(dest)?;
    Ok(())
}

fn find_package_binary(dir: &Path, target_exe: &Path) -> Option<PathBuf> {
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

fn find_extracted_package_root(extracted: &Path, target_exe: &Path) -> Result<PathBuf, String> {
    let has_bin = |dir: &Path| is_real_dir(dir) && find_package_binary(dir, target_exe).is_some();
    if has_bin(extracted) {
        return Ok(extracted.to_path_buf());
    }
    let mut subdirs = Vec::new();
    if let Ok(rd) = fs::read_dir(extracted) {
        for entry in rd.flatten() {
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

fn replace_file_atomic(src_temp: &Path, dst: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("Refusing to overwrite symlink '{}'.", dst.display()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;

        const ERROR_ACCESS_DENIED: u32 = 5;
        const ERROR_SHARING_VIOLATION: u32 = 32;
        const ERROR_LOCK_VIOLATION: u32 = 33;
        const ERROR_UNABLE_TO_REMOVE_REPLACED: u32 = 1175;
        const ERROR_UNABLE_TO_MOVE_REPLACEMENT: u32 = 1176;

        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let src_w: Vec<u16> = src_temp.as_os_str().encode_wide().chain(Some(0)).collect();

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

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink inside update assets",
            ));
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Atomically swap the launcher executable, optional `pol.exe`, accompanying icon/notices, and
/// optional `assets/` directory from `pkg_root` into `target_exe`'s install directory, rolling
/// back automatically on any error.
fn swap_package_dir(pkg_root: &Path, target_exe: &Path) -> Result<(), String> {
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
            let _ = fs::copy(&dst_pol, &old_pol_backup);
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

    // 4. Commit `pol.exe` swap (rename aside if running, or rollback main exe if pol.exe fails).
    if updating_pol && let Err(err) = replace_file_atomic(&staged_pol, &dst_pol) {
        let mut swapped_via_rename_aside = false;
        if dst_pol.exists() {
            let aside = install_dir.join(format!(".crystal-inuse-pol-{stamp}.exe"));
            if fs::rename(&dst_pol, &aside).is_ok() {
                if rename_with_retry(&staged_pol, &dst_pol).is_ok() {
                    swapped_via_rename_aside = true;
                } else {
                    let _ = fs::rename(&aside, &dst_pol);
                }
            }
        }
        if !swapped_via_rename_aside {
            let _ = fs::remove_file(&staged_pol);
            let mut preserve_backup = false;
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
        if copy_dir_recursive(&new_assets, &staged_assets).is_ok() {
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

/// Check the signed release feed for the current platform and version.
pub fn check_for_update() -> ReleaseResult<ReleaseCheck> {
    let key = decode_hex::<32>(RELEASE_PUBLIC_KEY_HEX).ok_or_else(signature_error)?;
    check_with(fetch_https, &key, feed_platform()?, env!("CARGO_PKG_VERSION"))
}

fn manifest_filename(platform: &str) -> &'static str {
    match platform {
        "windows-x86_64" => "launcher-update.json",
        "linux-x86_64" => "launcher-update-linux-x86_64.json",
        _ => "launcher-update.json",
    }
}

fn check_with(
    get: FetchFn,
    public_key: &[u8; 32],
    platform: &str,
    running_version: &str,
) -> ReleaseResult<ReleaseCheck> {
    let mut bytes = Vec::new();
    let feed = format!("{RELEASES_LATEST_BASE_URL}/{}", manifest_filename(platform));
    if !get(&feed, METADATA_LIMIT, &mut bytes)? {
        return Ok(ReleaseCheck::Unpublished);
    }
    let payload_text = authenticate_envelope(&bytes, public_key)?;
    let check = interpret_signed_payload(&payload_text, platform, running_version)?;
    if matches!(check, ReleaseCheck::Available(_))
        && let Ok(mut slot) = LAST_VERIFIED_ENVELOPE.lock()
    {
        *slot = Some(bytes);
    }
    Ok(check)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestPayload {
    format: u32,
    platform: String,
    version: String,
    url: String,
    size: u64,
    sha256: String,
}

fn authenticate_envelope(bytes: &[u8], public_key: &[u8; 32]) -> ReleaseResult<String> {
    if bytes.len() as u64 > METADATA_LIMIT {
        return Err(manifest_error());
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| signature_error())?;
    let signature = decode_hex::<64>(&envelope.signature).ok_or_else(signature_error)?;
    if !ed25519::verify(public_key, envelope.payload.as_bytes(), &signature) {
        return Err(signature_error());
    }
    Ok(envelope.payload)
}

fn interpret_signed_payload(
    text: &str,
    platform: &str,
    running: &str,
) -> ReleaseResult<ReleaseCheck> {
    let payload: ManifestPayload = serde_json::from_str(text).map_err(|_| manifest_error())?;
    let version = SemVer::parse(&payload.version).ok_or_else(manifest_error)?;
    if version.major == 0
        || !version.build.is_empty()
        || payload.format != 1
        || payload.platform != platform
        || payload.size == 0
        || payload.size > ARCHIVE_LIMIT
    {
        return Err(manifest_error());
    }
    let allowed_filenames: Vec<String> = match platform {
        "windows-x86_64" => vec![
            format!("Crystal-Launcher-{}-Windows-x86_64.zip", payload.version),
            format!("Crystal-Launcher-{}.zip", payload.version),
        ],
        "linux-x86_64" => vec![format!(
            "Crystal-Launcher-{}-Linux-x86_64.tar.gz",
            payload.version
        )],
        _ => return Err(manifest_error()),
    };
    let Some(filename) = allowed_filenames.into_iter().find(|fname| {
        let expected_url = format!("{RELEASES_BASE_URL}/v{}/{fname}", payload.version);
        payload.url == expected_url
    }) else {
        return Err(manifest_error());
    };
    let expected_url = format!("{RELEASES_BASE_URL}/v{}/{filename}", payload.version);
    let sha256 = decode_hex::<32>(&payload.sha256).ok_or_else(manifest_error)?;
    let running_ver = SemVer::parse(running).ok_or_else(manifest_error)?;
    if version.cmp_precedence(&running_ver) != Ordering::Greater {
        return Ok(ReleaseCheck::Current);
    }
    if version.major == 1 && version.minor < 3 {
        return Err(manifest_error());
    }
    Ok(ReleaseCheck::Available(SignedRelease {
        version: payload.version,
        filename,
        url: expected_url,
        size: payload.size,
        sha256,
    }))
}

fn feed_platform() -> ReleaseResult<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("windows-x86_64"),
        ("linux", "x86_64") => Ok("linux-x86_64"),
        _ => Err(phrase(
            "Launcher updates are unavailable for this platform.",
            "この環境用のランチャー更新はありません。",
        )),
    }
}

fn storage_error() -> &'static str {
    phrase(
        "Could not stage the archive in the launcher updates folder.",
        "ランチャーの更新フォルダーにアーカイブを保存できませんでした。",
    )
}

fn integrity_error() -> &'static str {
    phrase(
        "The archive failed its signed size or SHA-256 check.",
        "アーカイブのサイズまたは SHA-256 が署名された値と一致しません。",
    )
}

fn manifest_error() -> &'static str {
    phrase(
        "The signed manifest does not describe a valid Crystal Launcher archive for this platform.",
        "署名されたマニフェストにこの環境用の有効なアーカイブがありません。",
    )
}

fn signature_error() -> &'static str {
    phrase(
        "The release signature could not be verified.",
        "リリースの署名を検証できませんでした。",
    )
}

fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(parent: &Path) -> ReleaseResult<Self> {
        let path = parent.join(format!(".crystal-release-{:032x}", rand::random::<u128>()));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&path);
        created.map_err(|_| storage_error())?;
        Ok(Self(path))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn system_curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root = PathBuf::from(std::env::var_os("SystemRoot")?);
        root.is_absolute()
            .then(|| root.join("System32/curl.exe"))
            .filter(|p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        resolve_unix_system_tool("curl")
    }
}

fn fetch_https(url: &str, limit: u64, target: &mut dyn Write) -> ReleaseResult<bool> {
    let network_err = || {
        phrase(
            "Could not reach the launcher release feed.",
            "ランチャーのリリースに接続できませんでした。",
        )
    };
    let curl = system_curl().ok_or_else(|| {
        phrase(
            "System curl is required for launcher updates.",
            "ランチャー更新にはシステムの curl が必要です。",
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
            "180",
            "--max-filesize",
            &limit.to_string(),
            "--write-out",
            "%{stderr}%{http_code}",
            "--",
            url,
        ])
        .spawn()
        .map_err(|_| network_err())?;
    let stdout = child.stdout.take().expect("piped stdout");
    let copied = io::copy(&mut stdout.take(limit + 1), target);
    if !copied.is_ok_and(|n| n <= limit) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(integrity_error());
    }
    let output = child.wait_with_output().map_err(|_| network_err())?;
    match (output.status.code(), output.stderr.as_slice()) {
        (Some(0), b"200") => Ok(true),
        (Some(22), b"404") => Ok(false),
        (Some(63), _) => Err(integrity_error()),
        _ => Err(network_err()),
    }
}

/// Strict SemVer 2.0 parser and precedence comparator.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
    build: String,
}

impl SemVer {
    fn parse(input: &str) -> Option<Self> {
        let (core_pre, build) = match input.split_once('+') {
            Some((a, b)) if !b.is_empty() && b.split('.').all(is_ident) => (a, b.to_string()),
            Some(_) => return None,
            None => (input, String::new()),
        };
        let (core, pre) = match core_pre.split_once('-') {
            Some((a, p)) => {
                if p.is_empty() {
                    return None;
                }
                let mut parts = Vec::new();
                for part in p.split('.') {
                    if !is_ident(part) {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit())
                        && part.len() > 1
                        && part.starts_with('0')
                    {
                        return None;
                    }
                    parts.push(part.to_string());
                }
                (a, parts)
            }
            None => (core_pre, Vec::new()),
        };
        let mut nums = core.split('.');
        let major = parse_numeric_ident(nums.next()?)?;
        let minor = parse_numeric_ident(nums.next()?)?;
        let patch = parse_numeric_ident(nums.next()?)?;
        if nums.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
            build,
        })
    }

    fn cmp_precedence(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = match (a.parse::<u128>(), b.parse::<u128>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_numeric_ident(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

/// RFC 8032 Ed25519 signature verification and RFC 6234 SHA-512.
mod ed25519 {
    const MASK51: u64 = (1u64 << 51) - 1;

    /// Curve25519 group order `L = 2^252 + 27742317777372353535851937790883648493` (little-endian).
    const ORDER_L: [u64; 4] = [
        0x5812_631a_5cf5_d3ed,
        0x14de_f9de_a2f7_9cd6,
        0x0000_0000_0000_0000,
        0x1000_0000_0000_0000,
    ];

    /// Strictly verify an RFC 8032 Ed25519 signature (`[S]B == R + [k]A`).
    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Some(a_point) = ExtPoint::decompress(public_key) else {
            return false;
        };
        let r_bytes: [u8; 32] = signature[..32].try_into().unwrap();
        let s_bytes: [u8; 32] = signature[32..].try_into().unwrap();
        if !scalar_is_canonical(&s_bytes) {
            return false;
        }
        let Some(r_point) = ExtPoint::decompress(&r_bytes) else {
            return false;
        };
        let digest = sha512_parts(&[&r_bytes, public_key, message]);
        let k = reduce_mod_l(&digest);
        let lhs = ExtPoint::basepoint().scalar_mul(&s_bytes);
        let rhs = r_point.add(&a_point.scalar_mul(&k));
        lhs.eq_projective(&rhs)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Fe([u64; 5]);

    impl Fe {
        const ZERO: Self = Self([0, 0, 0, 0, 0]);
        const ONE: Self = Self([1, 0, 0, 0, 0]);

        const fn from_u64(v: u64) -> Self {
            Self([v & MASK51, v >> 51, 0, 0, 0])
        }

        fn carry(mut h: [u64; 5]) -> Self {
            for _ in 0..2 {
                let c0 = h[0] >> 51;
                h[0] &= MASK51;
                h[1] += c0;
                let c1 = h[1] >> 51;
                h[1] &= MASK51;
                h[2] += c1;
                let c2 = h[2] >> 51;
                h[2] &= MASK51;
                h[3] += c2;
                let c3 = h[3] >> 51;
                h[3] &= MASK51;
                h[4] += c3;
                let c4 = h[4] >> 51;
                h[4] &= MASK51;
                h[0] += c4 * 19;
            }
            Self(h)
        }

        fn add(&self, rhs: &Self) -> Self {
            Self::carry([
                self.0[0] + rhs.0[0],
                self.0[1] + rhs.0[1],
                self.0[2] + rhs.0[2],
                self.0[3] + rhs.0[3],
                self.0[4] + rhs.0[4],
            ])
        }

        fn sub(&self, rhs: &Self) -> Self {
            // Add 2*p before subtracting to stay strictly non-negative.
            const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
            const TWO_P: u64 = 2 * ((1u64 << 51) - 1);
            Self::carry([
                (self.0[0] + TWO_P0) - rhs.0[0],
                (self.0[1] + TWO_P) - rhs.0[1],
                (self.0[2] + TWO_P) - rhs.0[2],
                (self.0[3] + TWO_P) - rhs.0[3],
                (self.0[4] + TWO_P) - rhs.0[4],
            ])
        }

        fn neg(&self) -> Self {
            Self::ZERO.sub(self)
        }

        fn mul(&self, rhs: &Self) -> Self {
            let a = self.0.map(u128::from);
            let b = rhs.0.map(u128::from);
            let b1_19 = b[1] * 19;
            let b2_19 = b[2] * 19;
            let b3_19 = b[3] * 19;
            let b4_19 = b[4] * 19;

            let mut h0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
            let mut h1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
            let mut h2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
            let mut h3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
            let mut h4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

            let m = u128::from(MASK51);
            for _ in 0..2 {
                let c0 = h0 >> 51;
                h0 &= m;
                h1 += c0;
                let c1 = h1 >> 51;
                h1 &= m;
                h2 += c1;
                let c2 = h2 >> 51;
                h2 &= m;
                h3 += c2;
                let c3 = h3 >> 51;
                h3 &= m;
                h4 += c3;
                let c4 = h4 >> 51;
                h4 &= m;
                h0 += c4 * 19;
            }
            Self([h0 as u64, h1 as u64, h2 as u64, h3 as u64, h4 as u64])
        }

        fn sq(&self) -> Self {
            self.mul(self)
        }

        fn sq_n(&self, n: usize) -> Self {
            let mut x = *self;
            for _ in 0..n {
                x = x.sq();
            }
            x
        }

        /// Raise `self` to `2^252 - 3 = (p - 5) / 8`.
        fn pow22523(&self) -> Self {
            let x2 = self.sq().mul(self); // 2^2 - 1
            let x4 = x2.sq_n(2).mul(&x2); // 2^4 - 1
            let x5 = x4.sq().mul(self); // 2^5 - 1
            let x10 = x5.sq_n(5).mul(&x5); // 2^10 - 1
            let x20 = x10.sq_n(10).mul(&x10); // 2^20 - 1
            let x40 = x20.sq_n(20).mul(&x20); // 2^40 - 1
            let x50 = x40.sq_n(10).mul(&x10); // 2^50 - 1
            let x100 = x50.sq_n(50).mul(&x50); // 2^100 - 1
            let x200 = x100.sq_n(100).mul(&x100); // 2^200 - 1
            let x250 = x200.sq_n(50).mul(&x50); // 2^250 - 1
            x250.sq_n(2).mul(self) // 2^252 - 3
        }

        /// Multiplicative inverse `self^(p - 2)` in `GF(2^255 - 19)`.
        fn invert(&self) -> Self {
            // p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3
            let z3 = self.sq().mul(self);
            self.pow22523().sq_n(3).mul(&z3)
        }

        fn from_bytes_canonical(b: &[u8; 32]) -> Option<Self> {
            // Bit 255 must be cleared by caller; verify value < 2^255 - 19.
            if b[31] >= 0x80
                || (b[31] == 0x7f && b[1..31].iter().all(|&x| x == 0xff) && b[0] >= 0xed)
            {
                return None;
            }
            let load = |off: usize| -> u64 {
                u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
            };
            Some(Self([
                load(0) & MASK51,
                (load(6) >> 3) & MASK51,
                (load(12) >> 6) & MASK51,
                (load(19) >> 1) & MASK51,
                (load(24) >> 12) & MASK51,
            ]))
        }

        fn to_bytes(self) -> [u8; 32] {
            let mut h = Self::carry(self.0).0;
            let mut q = (h[0] + 19) >> 51;
            q = (h[1] + q) >> 51;
            q = (h[2] + q) >> 51;
            q = (h[3] + q) >> 51;
            q = (h[4] + q) >> 51;
            h[0] += 19 * q;
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            h[4] &= MASK51;

            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
            out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
            out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
            out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
            out
        }

        fn eq_fe(&self, rhs: &Self) -> bool {
            self.to_bytes() == rhs.to_bytes()
        }

        fn is_zero(&self) -> bool {
            self.to_bytes() == [0u8; 32]
        }

        fn curve_d() -> Self {
            Self::from_u64(121_665)
                .neg()
                .mul(&Self::from_u64(121_666).invert())
        }

        fn sqrt_m1() -> Self {
            // 2^((p - 1) / 4) = 2^(2 * (2^252 - 3) + 1)
            let two = Self::from_u64(2);
            two.pow22523().sq().mul(&two)
        }
    }

    #[derive(Clone, Copy)]
    struct ExtPoint {
        x: Fe,
        y: Fe,
        z: Fe,
        t: Fe,
    }

    impl ExtPoint {
        const IDENTITY: Self = Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        };

        fn basepoint() -> Self {
            let y = Fe::from_u64(4).mul(&Fe::from_u64(5).invert());
            let mut enc = y.to_bytes();
            enc[31] &= 0x7f; // Bx is even (RFC 8032 §5.1)
            Self::decompress(&enc).expect("Ed25519 basepoint must decompress")
        }

        fn decompress(bytes: &[u8; 32]) -> Option<Self> {
            let sign = bytes[31] >> 7;
            let mut y_bytes = *bytes;
            y_bytes[31] &= 0x7f;
            let y = Fe::from_bytes_canonical(&y_bytes)?;
            let y2 = y.sq();
            let u = y2.sub(&Fe::ONE);
            let v = Fe::curve_d().mul(&y2).add(&Fe::ONE);
            let v3 = v.sq().mul(&v);
            let v7 = v3.sq().mul(&v);
            let mut x = u.mul(&v3).mul(&u.mul(&v7).pow22523());
            let vx2 = v.mul(&x.sq());
            if vx2.eq_fe(&u) {
                // Exact square root
            } else if vx2.eq_fe(&u.neg()) {
                x = x.mul(&Fe::sqrt_m1());
            } else {
                return None;
            }
            if x.is_zero() && sign == 1 {
                return None;
            }
            if (x.to_bytes()[0] & 1) != sign {
                x = x.neg();
            }
            Some(Self {
                x,
                y,
                z: Fe::ONE,
                t: x.mul(&y),
            })
        }

        /// Complete unified addition on twisted Edwards curve `a = -1`.
        fn add(&self, q: &Self) -> Self {
            let a = self.y.sub(&self.x).mul(&q.y.sub(&q.x));
            let b = self.y.add(&self.x).mul(&q.y.add(&q.x));
            let c = Fe::curve_d().add(&Fe::curve_d()).mul(&self.t).mul(&q.t);
            let d = self.z.add(&self.z).mul(&q.z);
            let e = b.sub(&a);
            let f = d.sub(&c);
            let g = d.add(&c);
            let h = b.add(&a);
            Self {
                x: e.mul(&f),
                y: g.mul(&h),
                t: e.mul(&h),
                z: f.mul(&g),
            }
        }

        fn scalar_mul(&self, scalar_le: &[u8; 32]) -> Self {
            let mut acc = Self::IDENTITY;
            let mut base = *self;
            for &byte in scalar_le {
                for bit in 0..8 {
                    if ((byte >> bit) & 1) == 1 {
                        acc = acc.add(&base);
                    }
                    base = base.add(&base);
                }
            }
            acc
        }

        fn eq_projective(&self, other: &Self) -> bool {
            self.x.mul(&other.z).eq_fe(&other.x.mul(&self.z))
                && self.y.mul(&other.z).eq_fe(&other.y.mul(&self.z))
        }
    }

    fn scalar_is_canonical(s: &[u8; 32]) -> bool {
        let words = [
            u64::from_le_bytes(s[0..8].try_into().unwrap()),
            u64::from_le_bytes(s[8..16].try_into().unwrap()),
            u64::from_le_bytes(s[16..24].try_into().unwrap()),
            u64::from_le_bytes(s[24..32].try_into().unwrap()),
        ];
        for i in (0..4).rev() {
            if words[i] < ORDER_L[i] {
                return true;
            }
            if words[i] > ORDER_L[i] {
                return false;
            }
        }
        false // equal to L is non-canonical
    }

    fn reduce_mod_l(digest: &[u8; 64]) -> [u8; 32] {
        let mut rem = [0u64; 5];
        for bit in (0..512).rev() {
            let b = u64::from((digest[bit / 8] >> (bit % 8)) & 1);
            let mut carry = b;
            for w in &mut rem {
                let next = *w >> 63;
                *w = (*w << 1) | carry;
                carry = next;
            }
            let ge = rem[4] > 0 || {
                let mut res = true;
                for i in (0..4).rev() {
                    if rem[i] != ORDER_L[i] {
                        res = rem[i] > ORDER_L[i];
                        break;
                    }
                }
                res
            };
            if ge {
                let mut borrow = 0u64;
                for i in 0..4 {
                    let (d1, b1) = rem[i].overflowing_sub(ORDER_L[i]);
                    let (d2, b2) = d1.overflowing_sub(borrow);
                    rem[i] = d2;
                    borrow = u64::from(b1 || b2);
                }
                rem[4] = rem[4].wrapping_sub(borrow);
            }
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&rem[i].to_le_bytes());
        }
        out
    }

    const K512: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];

    pub fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
        let mut h: [u64; 8] = [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ];
        let mut buf = [0u8; 128];
        let mut buf_len = 0usize;
        let mut total_bytes = 0u128;

        for &part in parts {
            total_bytes += part.len() as u128;
            let mut slice = part;
            if buf_len > 0 {
                let take = (128 - buf_len).min(slice.len());
                buf[buf_len..buf_len + take].copy_from_slice(&slice[..take]);
                buf_len += take;
                slice = &slice[take..];
                if buf_len == 128 {
                    compress512(&mut h, &buf);
                    buf_len = 0;
                }
            }
            while slice.len() >= 128 {
                let block: &[u8; 128] = slice[..128].try_into().unwrap();
                compress512(&mut h, block);
                slice = &slice[128..];
            }
            if !slice.is_empty() {
                buf[..slice.len()].copy_from_slice(slice);
                buf_len = slice.len();
            }
        }

        buf[buf_len] = 0x80;
        buf_len += 1;
        if buf_len > 112 {
            buf[buf_len..].fill(0);
            compress512(&mut h, &buf);
            buf.fill(0);
        } else {
            buf[buf_len..112].fill(0);
        }
        buf[112..128].copy_from_slice(&(total_bytes * 8).to_be_bytes());
        compress512(&mut h, &buf);

        let mut out = [0u8; 64];
        for (i, word) in h.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress512(h: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_matches_rfc8032_vectors_without_openssl() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk1 = decode_hex::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let sig1 = decode_hex::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        assert!(ed25519::verify(&pk1, b"", &sig1));
        assert!(!ed25519::verify(&pk1, b"x", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let pk2 = decode_hex::<32>(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .unwrap();
        let sig2 = decode_hex::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(ed25519::verify(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let pk3 = decode_hex::<32>(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        )
        .unwrap();
        let sig3 = decode_hex::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();
        assert!(ed25519::verify(&pk3, &[0xaf, 0x82], &sig3));

        // Reject signature malleability (flipping bit in S or S == L).
        let mut bad_sig = sig3;
        bad_sig[63] ^= 0x01;
        assert!(!ed25519::verify(&pk3, &[0xaf, 0x82], &bad_sig));
    }

    #[test]
    fn real_published_v1_2_9_signature_verifies_natively_and_rejects_pre_1_3_channel() {
        // Real published Crystal Launcher v1.2.9 signed envelope from Offset437/FFXI-Crystal-Launcher.
        let envelope = br#"{
  "payload": "{\"format\":1,\"platform\":\"windows-x86_64\",\"version\":\"1.2.9\",\"url\":\"https://github.com/Offset437/FFXI-Crystal-Launcher/releases/download/v1.2.9/Crystal-Launcher-1.2.9.zip\",\"size\":25796254,\"sha256\":\"220079bbd7f6ea2fdb480d4cd563ab8f5630e4f9bfb3fbbcb40d99f74f7fa760\"}",
  "signature": "a84c04d59fe8f44e03586228406b17f045e1a82bf55a12b64509592d81f973cd6570af01591d6bcb77beaecdc020e0edbe2abe552511b8a04486b3c04e902106"
}"#;
        let pk = decode_hex::<32>(RELEASE_PUBLIC_KEY_HEX).unwrap();
        let payload = authenticate_envelope(envelope, &pk).expect("real Ed25519 sig must verify");
        // Running 1.3.0 against a live published 1.2.9 feed reports Current (up to date), not an error.
        assert_eq!(
            interpret_signed_payload(&payload, "windows-x86_64", "1.3.0").unwrap(),
            ReleaseCheck::Current
        );
        // Offering a pre-1.3.0 release as an upgrade to an older build must still be rejected.
        assert_eq!(
            interpret_signed_payload(&payload, "windows-x86_64", "1.2.8").unwrap_err(),
            manifest_error()
        );
        // Any tamper must fail signature verification.
        let tampered = String::from_utf8(envelope.to_vec())
            .unwrap()
            .replace("1.2.9", "1.2.8");
        assert_eq!(
            authenticate_envelope(tampered.as_bytes(), &pk).unwrap_err(),
            signature_error()
        );
    }

    #[test]
    fn semver_and_manifest_validation_and_staging_integrity() {
        let hash = crate::util::sha256_hex(b"hello-world!");
        let payload = format!(
            "{{\"format\":1,\"platform\":\"linux-x86_64\",\"version\":\"1.3.1\",\
             \"url\":\"{RELEASES_BASE_URL}/v1.3.1/Crystal-Launcher-1.3.1-Linux-x86_64.tar.gz\",\
             \"size\":12,\"sha256\":\"{hash}\"}}"
        );
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.0"),
            Ok(ReleaseCheck::Available(_))
        ));
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.1"),
            Ok(ReleaseCheck::Current)
        ));
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.4.0"),
            Ok(ReleaseCheck::Current)
        ));
        assert!(interpret_signed_payload(&payload, "windows-x86_64", "1.3.0").is_err());

        // Windows accepts both `Crystal-Launcher-<ver>.zip` (1.2.9 compat) and `-Windows-x86_64.zip`.
        for win_file in [
            "Crystal-Launcher-1.3.1.zip",
            "Crystal-Launcher-1.3.1-Windows-x86_64.zip",
        ] {
            let win_payload = format!(
                "{{\"format\":1,\"platform\":\"windows-x86_64\",\"version\":\"1.3.1\",\
                 \"url\":\"{RELEASES_BASE_URL}/v1.3.1/{win_file}\",\
                 \"size\":12,\"sha256\":\"{hash}\"}}"
            );
            assert!(matches!(
                interpret_signed_payload(&win_payload, "windows-x86_64", "1.3.0"),
                Ok(ReleaseCheck::Available(_))
            ));
        }

        for bad in [
            payload.replace("/v1.3.1/", "/other/"),
            payload.replace("github.com/", "evil.example/"),
            payload.replace("tar.gz", "tar.gz?x=1"),
            payload.replace("1.3.1", "0.9.0"),
            payload.replace("\"format\":1", "\"format\":2"),
        ] {
            assert_eq!(
                interpret_signed_payload(&bad, "linux-x86_64", "1.3.0").unwrap_err(),
                manifest_error()
            );
        }

        let ReleaseCheck::Available(rel) =
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.0").unwrap()
        else {
            panic!("expected Available");
        };
        let root = ScratchDir::new(&std::env::temp_dir()).unwrap();
        // Truncated & corrupted payloads must not leave anything behind.
        assert!(rel
            .stage_with(&root.0, |_, _, w| {
                w.write_all(b"short").unwrap();
                Ok(true)
            })
            .is_err());
        assert!(rel
            .stage_with(&root.0, |_, _, w| {
                w.write_all(b"wrong-bytes!").unwrap();
                Ok(true)
            })
            .is_err());
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);

        let staged = rel
            .stage_with(&root.0, |_, _, w| {
                w.write_all(b"hello-world!").unwrap();
                Ok(true)
            })
            .unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"hello-world!");
        // Re-running reuses verified archive without refetching.
        let reused = rel
            .stage_with(&root.0, |_, _, _| panic!("should reuse verified file"))
            .unwrap();
        assert_eq!(reused, staged);
        // Corrupted cached file is caught.
        fs::write(&staged, b"corrupted!!!").unwrap();
        assert_eq!(
            rel.stage_with(&root.0, |_, _, _| panic!("should fail integrity"))
                .unwrap_err(),
            integrity_error()
        );
    }

    #[test]
    fn v1_2_9_update_startup_acknowledgement_clears_marker_and_preserves_failed_restore() {
        let root = ScratchDir::new(&std::env::temp_dir()).unwrap();
        let clean_backup = root.0.join(".crystal-previous-1234-5678");
        fs::create_dir_all(&clean_backup).unwrap();
        fs::write(clean_backup.join("awaiting-start"), b"").unwrap();
        fs::write(clean_backup.join("Crystal-Launcher.exe"), b"old").unwrap();

        let failed_backup = root.0.join(".crystal-previous-9999-1111");
        fs::create_dir_all(&failed_backup).unwrap();
        fs::write(failed_backup.join("restore-failed.txt"), b"").unwrap();
        fs::write(failed_backup.join("Crystal-Launcher.exe"), b"old").unwrap();

        acknowledge_v1_update_started_in(&root.0);
        assert!(!clean_backup.exists(), "clean 1.2.9 backup should be removed after startup ack");
        assert!(failed_backup.exists(), "failed-restore backup must never be deleted");
    }

    #[test]
    fn self_update_swap_replaces_binary_pol_and_assets_cleanly() {
        let root = ScratchDir::new(&std::env::temp_dir()).unwrap();
        let install_dir = root.0.join("install");
        let pkg_dir = root.0.join("pkg").join("Crystal-Launcher-2.0.1");
        fs::create_dir_all(install_dir.join("assets")).unwrap();
        fs::create_dir_all(pkg_dir.join("assets")).unwrap();

        let bin_name = if cfg!(windows) { "crystal.exe" } else { "crystal" };
        let target_exe = install_dir.join(bin_name);
        fs::write(&target_exe, b"old-crystal-v2.0.0").unwrap();
        fs::write(install_dir.join("pol.exe"), b"old-pol").unwrap();
        fs::write(install_dir.join("crystal.png"), b"old-icon").unwrap();
        fs::write(install_dir.join("assets/sky.png"), b"old-sky").unwrap();

        fs::write(pkg_dir.join(bin_name), b"new-crystal-v2.0.1").unwrap();
        fs::write(pkg_dir.join("pol.exe"), b"new-pol").unwrap();
        fs::write(pkg_dir.join("crystal.png"), b"new-icon").unwrap();
        fs::write(pkg_dir.join("assets/sky.png"), b"new-sky").unwrap();

        // Nested archive root discovery
        let found = find_extracted_package_root(&root.0.join("pkg"), &target_exe).unwrap();
        assert_eq!(found, pkg_dir);

        // Atomic swap (syncs `crystal.png` as well)
        swap_package_dir(&found, &target_exe).unwrap();
        assert_eq!(fs::read(&target_exe).unwrap(), b"new-crystal-v2.0.1");
        assert_eq!(fs::read(install_dir.join("pol.exe")).unwrap(), b"new-pol");
        assert_eq!(fs::read(install_dir.join("crystal.png")).unwrap(), b"new-icon");
        assert_eq!(fs::read(install_dir.join("assets/sky.png")).unwrap(), b"new-sky");

        #[cfg(unix)]
        {
            // Symlinks on `target_exe` or inside extracted package must be rejected.
            let victim = root.0.join("victim.bin");
            fs::write(&victim, b"untouched").unwrap();
            let sym_install = root.0.join("sym-install");
            fs::create_dir_all(&sym_install).unwrap();
            let sym_target = sym_install.join(bin_name);
            std::os::unix::fs::symlink(&victim, &sym_target).unwrap();
            assert!(swap_package_dir(&found, &sym_target).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");

            let sym_extract = root.0.join("sym-extract");
            fs::create_dir_all(&sym_extract).unwrap();
            std::os::unix::fs::symlink(&victim, sym_extract.join("evil-link")).unwrap();
            assert!(reject_symlinks_recursive(&sym_extract).is_err());
        }

        // `clean_stale_apply_helpers` logs `apply-error-*.txt` to `crystal.log` before deleting.
        let data_dir = root.0.join("data");
        let upd_dir = updates_dir(&data_dir);
        fs::create_dir_all(&upd_dir).unwrap();
        fs::write(upd_dir.join("apply-error-123.txt"), b"ReplaceFileW failed: sharing violation\n").unwrap();
        fs::write(upd_dir.join("helper-ready-123"), b"123").unwrap();
        let errs = clean_stale_apply_helpers(&upd_dir);
        assert_eq!(errs, vec!["ReplaceFileW failed: sharing violation".to_string()]);
        assert!(!upd_dir.join("apply-error-123.txt").exists());
        assert!(!upd_dir.join("helper-ready-123").exists());
        let log_contents = fs::read_to_string(data_dir.join("crystal.log")).unwrap();
        assert!(log_contents.contains("ReplaceFileW failed: sharing violation"));

        // `apply_helper_main` refuses invocations outside staged `apply-helper-*` or without valid Ed25519 envelope.
        let mut released = false;
        let fake_ready = upd_dir.join("helper-ready-999");
        let fake_err = upd_dir.join("apply-error-999.txt");
        let fake_archive = upd_dir.join("evil.zip");
        fs::write(&fake_archive, b"evil").unwrap();
        let evil_sha = crate::util::sha256_hex(b"evil");
        assert!(apply_helper_main(
            0,
            &target_exe,
            &fake_archive,
            &evil_sha,
            &fake_ready,
            &fake_err,
            false,
            &mut released,
        )
        .is_err());
        assert!(!released);

        // Guard against overwriting dev Cargo source trees
        let dev_dir = root.0.join("repo");
        fs::create_dir_all(dev_dir.join("target/release")).unwrap();
        fs::write(dev_dir.join("Cargo.toml"), b"[workspace]").unwrap();
        assert!(is_dev_cargo_binary(&dev_dir.join("target/release").join(bin_name)));
        assert!(!is_dev_cargo_binary(&target_exe));
    }
}
