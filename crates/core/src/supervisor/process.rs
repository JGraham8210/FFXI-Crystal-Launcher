use super::SupervisorError;
use crate::config::Installation;
#[cfg(not(target_os = "windows"))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
#[cfg(not(target_os = "windows"))]
use std::thread;
#[cfg(not(target_os = "windows"))]
use std::time::{Duration, Instant};

/// Normalize an installation's Linux Wine/Proton prefix root so `existing_prefix_active`
/// (`PROTON_VERB=runinprefix` vs `waitforexitandrun`) is tracked per prefix rather than globally,
/// unifying `<root>` and `<root>/pfx` for Proton layouts.
#[cfg(target_os = "windows")]
pub(super) fn canonical_prefix_key(_install: &Installation) -> Option<PathBuf> {
    None
}

#[cfg(not(target_os = "windows"))]
pub(super) fn canonical_prefix_key(install: &Installation) -> Option<PathBuf> {
    let raw = install
        .wine_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::winreg::find_wine_prefix_root(Path::new(install.ffxi_dir.trim())))
        .or_else(|| crate::winreg::find_wine_prefix_root(Path::new(install.pol_dir.trim())))
        .or_else(|| std::env::var_os("WINEPREFIX").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wine")))?;
    let base = if raw
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("pfx"))
    {
        raw.parent().unwrap_or(&raw)
    } else {
        raw.as_path()
    };
    Some(std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf()))
}

pub(super) fn signal_host_exited(exited: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, cvar) = &**exited;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cvar.notify_all();
    }
}

#[cfg(any(windows, test))]
pub(super) fn is_pol_host_image_basename(base: &str) -> bool {
    if base.eq_ignore_ascii_case("pol.exe") {
        return true;
    }
    let lower = base.to_ascii_lowercase();
    lower.starts_with(".crystal-inuse-pol-") && lower.ends_with(".exe")
}

pub(super) fn force_terminate_host_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if !handle.is_null() {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let allowed = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
            {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                let base = full.rsplit(['\\', '/']).next().unwrap_or("");
                is_pol_host_image_basename(base)
                    || base.eq_ignore_ascii_case("ashita-cli.exe")
                    || base.eq_ignore_ascii_case("xiloader.exe")
            } else {
                false
            };
            if allowed {
                let _ = TerminateProcess(handle, 0);
            }
            let _ = CloseHandle(handle);
        }
    }
    #[cfg(all(unix, target_os = "linux"))]
    {
        let self_pid = std::process::id();
        if crate::discovery::is_safe_ffxi_kill_target_linux(pid, self_pid) {
            let pid_s = pid.to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid_s])
                .status();
            thread::sleep(Duration::from_millis(150));
            if crate::discovery::is_safe_ffxi_kill_target_linux(pid, self_pid) {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", &pid_s])
                    .status();
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = pid;
    }
}

pub(super) fn terminate_spawned_child(child: &mut std::process::Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(unix)]
    {
        let pid_s = child.id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid_s])
            .status();
        for _ in 0..8 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
}

pub(super) fn verify_reattach_target_process(
    expected_pid: u32,
    expected_start_time: u64,
) -> Result<(), SupervisorError> {
    #[cfg(windows)]
    {
        if expected_pid == 0 {
            return Ok(());
        }
        unsafe {
            use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
            use windows_sys::Win32::System::Threading::{
                GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
                PROCESS_QUERY_LIMITED_INFORMATION,
            };
            const STILL_ACTIVE_CODE: u32 = 259;

            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, expected_pid);
            if handle.is_null() {
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("saved host pid {expected_pid} is no longer running"),
                )));
            }
            let mut exit_code: u32 = 0;
            let alive =
                GetExitCodeProcess(handle, &mut exit_code) != 0 && exit_code == STILL_ACTIVE_CODE;
            if !alive {
                let _ = CloseHandle(handle);
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("saved host pid {expected_pid} has already exited"),
                )));
            }

            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let is_pol = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
                && {
                    let full = String::from_utf16_lossy(&buf[..len as usize]);
                    full.rsplit(['\\', '/'])
                        .next()
                        .is_some_and(is_pol_host_image_basename)
                };
            if !is_pol {
                let _ = CloseHandle(handle);
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("saved pid {expected_pid} is not pol.exe (PID reused)"),
                )));
            }

            if expected_start_time > 0 {
                let mut creation = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut exit_ft = creation;
                let mut kernel_ft = creation;
                let mut user_ft = creation;
                if GetProcessTimes(
                    handle,
                    &mut creation,
                    &mut exit_ft,
                    &mut kernel_ft,
                    &mut user_ft,
                ) != 0
                {
                    let actual =
                        ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
                    if actual != 0 && actual != expected_start_time {
                        let _ = CloseHandle(handle);
                        return Err(SupervisorError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("saved pid {expected_pid} creation time mismatch (PID reused)"),
                        )));
                    }
                }
            }

            let _ = CloseHandle(handle);
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        // Under Linux Wine/Proton, `Hello.pid` is a Win32 PID inside the Wine prefix rather
        // than a host `/proc/<pid>`, so reattach relies on the dedicated per-session
        // `reattach_token` mutual HMAC handshake.
        let _ = (expected_pid, expected_start_time);
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub(super) fn reap_child_without_blocking_siblings(
    child_opt: Option<std::process::Child>,
) -> Option<i32> {
    child_opt.and_then(|mut c| c.wait().ok()).and_then(|s| s.code())
}

#[cfg(not(target_os = "windows"))]
pub(super) fn reap_child_without_blocking_siblings(
    child_opt: Option<std::process::Child>,
    has_prefix_sibling: bool,
) -> Option<i32> {
    let mut child = child_opt?;
    // On Linux, anchor hosts spawned through `umu-run` (`PROTON_VERB=waitforexitandrun`) run
    // `wineserver -w` and stay alive until every sibling box in the prefix exits. Poll briefly
    // so direct exits still surface their exit code, then hand any still-running wrapper off to
    // a detached reaper thread so `exited` and `RuntimeStage::Exited` fire immediately.
    let grace = if has_prefix_sibling {
        Duration::from_millis(80)
    } else {
        Duration::from_millis(400)
    };
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = thread::Builder::new()
                        .name("crystal-child-reaper".into())
                        .spawn(move || {
                            let _ = child.wait();
                        });
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}
