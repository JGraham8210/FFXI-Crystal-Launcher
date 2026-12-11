//! Windows-only self-update helpers: argument quoting, locked archive SHA-256 verification,
//! and de-elevated relaunch via Explorer's Medium-integrity desktop shell token.

use super::{integrity_error, ARCHIVE_LIMIT};
use crate::util::{hex_lower, wide_nul};
use std::fs;
use std::path::Path;

pub(super) fn quote_win32_arg(s: &str) -> String {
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

pub(super) fn verify_open_file_sha256(file: &mut fs::File, expected: &[u8; 32]) -> Result<(), String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("Archive metadata error: {e}"))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > ARCHIVE_LIMIT {
        return Err(integrity_error().to_string());
    }
    let actual_hex = crate::util::sha256_open_file_hex(file)
        .map_err(|e| format!("Archive read error: {e}"))?;
    if actual_hex != hex_lower(expected) {
        return Err(integrity_error().to_string());
    }
    Ok(())
}

pub(super) fn is_current_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            core::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    info_ok != 0 && elev.TokenIsElevated != 0
}

pub(super) fn spawn_deelevated_via_shell_token(target_exe: &Path, background: bool) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation,
        TokenPrimary, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
        CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    unsafe {
        let mut self_tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut self_tok,
        ) != 0
            && !self_tok.is_null()
        {
            let _self_tok_guard = OwnedHandle(self_tok);
            let priv_name = wide_nul("SeIncreaseQuotaPrivilege");
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            if LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) != 0 {
                let tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                let _ = AdjustTokenPrivileges(
                    self_tok,
                    0,
                    &tp,
                    core::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
            }
        }

        let shell_hwnd = GetShellWindow();
        if shell_hwnd.is_null() {
            return false;
        }
        let mut shell_pid = 0u32;
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        if shell_pid == 0 {
            return false;
        }
        let shell_proc = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
        if shell_proc.is_null() {
            return false;
        }
        let _shell_proc_guard = OwnedHandle(shell_proc);

        let mut shell_tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_tok) == 0
            || shell_tok.is_null()
        {
            return false;
        }
        let _shell_tok_guard = OwnedHandle(shell_tok);

        let mut primary_tok: HANDLE = std::ptr::null_mut();
        let dup_access = TOKEN_ASSIGN_PRIMARY
            | TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        if DuplicateTokenEx(
            shell_tok,
            dup_access,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_tok,
        ) == 0
            || primary_tok.is_null()
        {
            return false;
        }
        let _primary_tok_guard = OwnedHandle(primary_tok);

        let mut env_block: *mut core::ffi::c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env_block, primary_tok, 0) != 0
            && !env_block.is_null();

        let app_w = wide_nul(target_exe.as_os_str());
        let cmdline_str = if background {
            format!(
                "{} --background",
                quote_win32_arg(&target_exe.to_string_lossy())
            )
        } else {
            quote_win32_arg(&target_exe.to_string_lossy())
        };
        let mut cmdline_w = wide_nul(&cmdline_str);
        let work_dir_w = target_exe.parent().map(|d| wide_nul(d.as_os_str()));

        let mut si: STARTUPINFOW = core::mem::zeroed();
        si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = core::mem::zeroed();
        let flags = if has_env { CREATE_UNICODE_ENVIRONMENT } else { 0 };
        let ok = CreateProcessWithTokenW(
            primary_tok,
            0,
            app_w.as_ptr(),
            cmdline_w.as_mut_ptr(),
            flags,
            if has_env {
                env_block.cast_const()
            } else {
                std::ptr::null()
            },
            work_dir_w.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            &si,
            &mut pi,
        );
        if has_env {
            let _ = DestroyEnvironmentBlock(env_block.cast_const());
        }
        if ok != 0 {
            if !pi.hProcess.is_null() {
                CloseHandle(pi.hProcess);
            }
            if !pi.hThread.is_null() {
                CloseHandle(pi.hThread);
            }
            return true;
        }
        false
    }
}
