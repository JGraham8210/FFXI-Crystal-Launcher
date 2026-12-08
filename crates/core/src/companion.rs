//! Companion program launcher (e.g., parsers / overlays) with POSIX
//! argument splitting, working-directory scoping, and duplicate process checks.

use crate::config::CompanionProgram;
use crate::logging::LogRing;
#[cfg(unix)]
use crate::util::split_posix_args;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn validate_arguments(arguments: &str) -> Result<(), &'static str> {
    if arguments.contains('\0') {
        return Err("Arguments contain an invalid NUL character.");
    }
    #[cfg(unix)]
    split_posix_args(arguments).map(|_| ())?;
    Ok(())
}

pub fn validate_executable(path: &Path) -> Result<PathBuf, &'static str> {
    if !path.is_file() {
        return Err("Selected companion program does not exist.");
    }
    #[cfg(windows)]
    {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default();
        if !ext.eq_ignore_ascii_case("exe")
            && !ext.eq_ignore_ascii_case("bat")
            && !ext.eq_ignore_ascii_case("cmd")
        {
            return Err("Select an executable (.exe, .bat, or .cmd) program.");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map(|m| m.permissions().mode())
            .unwrap_or(0);
        if mode & 0o111 == 0 {
            return Err("Selected companion file is not executable.");
        }
    }
    Ok(path.to_path_buf())
}

pub fn start_companions(programs: &[CompanionProgram], logs: &LogRing) {
    for prog in programs.iter().filter(|p| p.enabled) {
        let name = prog
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("companion");
        let Ok(exe) = validate_executable(&prog.path) else {
            logs.warn(
                "companions",
                format!("Skipped missing or non-executable companion '{}'", prog.path.display()),
            );
            continue;
        };
        if is_already_running(&exe) {
            continue;
        }
        let mut cmd = Command::new(&exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        match split_posix_args(&prog.arguments) {
            Ok(args) => {
                cmd.args(args);
            }
            Err(err) => {
                logs.warn("companions", format!("Invalid args for '{name}': {err}"));
                continue;
            }
        }
        #[cfg(windows)]
        if !prog.arguments.trim().is_empty() {
            use std::os::windows::process::CommandExt;
            cmd.raw_arg(&prog.arguments);
        }
        match cmd.spawn() {
            Ok(child) => logs.info(
                "companions",
                format!("Started companion '{name}' (pid {})", child.id()),
            ),
            Err(err) => logs.warn("companions", format!("Failed to start '{name}': {err}")),
        }
    }
}

#[cfg(target_os = "linux")]
fn is_already_running(exe: &Path) -> bool {
    let Ok(target) = std::fs::canonicalize(exe) else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let self_pid = std::process::id().to_string();
    for entry in entries.flatten() {
        let Some(pid_str) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if pid_str == self_pid || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let proc_dir = entry.path();
        if let Ok(proc_exe) = std::fs::read_link(proc_dir.join("exe"))
            && proc_exe == target
        {
            return true;
        }
        // Script (`#!/usr/bin/env ...`) and FUSE `.AppImage` companions have `/proc/<pid>/exe`
        // pointing to the interpreter or `/tmp/.mount_*`, while `cmdline` holds the real path.
        if let Ok(cmdline) = std::fs::read(proc_dir.join("cmdline"))
            && proc_cmdline_matches_target(&cmdline, exe, &target)
        {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn proc_cmdline_matches_target(cmdline: &[u8], raw_exe: &Path, canonical_target: &Path) -> bool {
    for arg in cmdline.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Ok(arg_str) = std::str::from_utf8(arg) else {
            continue;
        };
        let p = Path::new(arg_str);
        if p == raw_exe || p == canonical_target {
            return true;
        }
        if p.is_absolute()
            && let Ok(canon) = std::fs::canonicalize(p)
            && canon == canonical_target
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn is_already_running(exe: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const MAX_PATH_W: usize = 260;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; MAX_PATH_W],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> HANDLE;
        fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32W) -> i32;
    }

    let Some(target_name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let norm_win = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('/', "\\");
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_ascii_lowercase()
    };
    let target_full = std::fs::canonicalize(exe)
        .map(|p| norm_win(&p))
        .unwrap_or_else(|_| norm_win(exe));
    let self_pid = std::process::id();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut found = false;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32_process_id;
                if pid != 0 && pid != self_pid {
                    let end = entry
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.sz_exe_file.len());
                    let base = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
                    if base.eq_ignore_ascii_case(target_name) {
                        let h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if !h_proc.is_null() {
                            let mut img_buf = [0u16; 1024];
                            let mut img_len = img_buf.len() as u32;
                            let queried = QueryFullProcessImageNameW(
                                h_proc,
                                0,
                                img_buf.as_mut_ptr(),
                                &mut img_len,
                            ) != 0;
                            CloseHandle(h_proc);
                            if queried && img_len > 0 {
                                let img = String::from_utf16_lossy(&img_buf[..img_len as usize]);
                                if norm_win(Path::new(&img)) == target_full {
                                    found = true;
                                    break;
                                }
                            } else {
                                found = true;
                                break;
                            }
                        } else {
                            // Elevated companion running at higher IL: basename matched.
                            found = true;
                            break;
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
fn is_already_running(_exe: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_companion_arguments_without_shell() {
        assert!(validate_arguments(r#"--port 8080 --name "My Parser""#).is_ok());
        assert!(validate_arguments("bad\0arg").is_err());
        #[cfg(unix)]
        assert!(validate_arguments("--unclosed \"quote").is_err());

        let cmdline = b"/usr/bin/python3\0/opt/tools/parser.py\0--overlay\0";
        assert!(proc_cmdline_matches_target(
            cmdline,
            Path::new("/opt/tools/parser.py"),
            Path::new("/opt/tools/parser.py")
        ));
        let appimage_cmdline = b"/home/user/Apps/Overlay.AppImage\0";
        assert!(proc_cmdline_matches_target(
            appimage_cmdline,
            Path::new("/home/user/Apps/Overlay.AppImage"),
            Path::new("/home/user/Apps/Overlay.AppImage")
        ));
        assert!(!proc_cmdline_matches_target(
            cmdline,
            Path::new("/opt/tools/other.py"),
            Path::new("/opt/tools/other.py")
        ));
    }
}
