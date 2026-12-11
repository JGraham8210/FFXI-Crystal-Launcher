//! Windows UTF-16 encoding, UAC elevation (`ShellExecuteExW`), share-read locking, and Authenticode.

use super::Sha256;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

#[cfg(windows)]
pub(crate) fn wide_nul(s: impl AsRef<OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Detect whether the active Windows user display UI language is Japanese (`LANG_JAPANESE = 0x11`).
///
/// Queries `GetUserDefaultUILanguage()` first and returns immediately whenever non-zero so
/// English-Windows users who set their non-Unicode system locale (`CP932`) for Shift-JIS tools
/// remain on English UI; falls back to `GetUserDefaultLocaleName` only if UI language returns `0`.
#[cfg(windows)]
pub(crate) fn detect_windows_is_japanese() -> bool {
    const LANG_JAPANESE: u16 = 0x0011;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
        fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
    }

    let ui_lang = unsafe { GetUserDefaultUILanguage() };
    if ui_lang != 0 {
        return (ui_lang & 0x03FF) == LANG_JAPANESE;
    }

    let mut buf = [0u16; 85];
    let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return false;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let tag = String::from_utf16_lossy(&slice[..nul_pos]);
    crate::locale::is_japanese_locale_tag(&tag)
}

/// Owned handle to a Win32 elevated child process launched via `ShellExecuteExW("runas")`.
#[cfg(windows)]
pub(crate) struct ElevatedProcess {
    pub(crate) handle: windows_sys::Win32::Foundation::HANDLE,
    pub(crate) pid: u32,
}

#[cfg(windows)]
impl Drop for ElevatedProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

/// Spawn an elevated Win32 process via `ShellExecuteExW("runas")`, returning its process handle
/// and PID or the Win32 `GetLastError()` code (e.g. `1223` = `ERROR_CANCELLED`).
#[cfg(windows)]
pub(crate) fn spawn_elevated_windows(
    exe: &Path,
    args: Option<&str>,
    work_dir: Option<&Path>,
    show_window: bool,
    init_com: bool,
) -> Result<ElevatedProcess, u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HWND};
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_sys::Win32::System::Threading::GetProcessId;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;
    const SW_SHOWNORMAL: i32 = 1;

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

    let verb = wide_nul("runas");
    let file = wide_nul(exe.as_os_str());
    let params = args.map(wide_nul);
    let dir_w = work_dir.map(|d| wide_nul(d.as_os_str()));

    let mut info = ShellExecuteInfoW {
        cb_size: core::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: core::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ref().map_or(core::ptr::null(), Vec::as_ptr),
        lp_directory: dir_w.as_ref().map_or(core::ptr::null(), Vec::as_ptr),
        n_show: if show_window { SW_SHOWNORMAL } else { SW_HIDE },
        h_inst_app: core::ptr::null_mut(),
        lp_id_list: core::ptr::null_mut(),
        lp_class: core::ptr::null(),
        hkey_class: core::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: core::ptr::null_mut(),
        h_process: core::ptr::null_mut(),
    };

    let com_hr = if init_com {
        Some(unsafe {
            CoInitializeEx(
                core::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        })
    } else {
        None
    };
    let ok = unsafe { ShellExecuteExW(&mut info) };
    let last_err = if ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    if let Some(hr) = com_hr
        && hr >= 0
    {
        unsafe { CoUninitialize() };
    }
    if ok == 0 {
        return Err(last_err);
    }
    if info.h_process.is_null() {
        return Err(0);
    }
    let pid = unsafe { GetProcessId(info.h_process) };
    if pid == 0 {
        unsafe { CloseHandle(info.h_process) };
        return Err(0);
    }
    Ok(ElevatedProcess {
        handle: info.h_process,
        pid,
    })
}

/// Spawn an elevated Win32 process via `ShellExecuteExW("runas")`, wait for it to finish,
/// and return its exit code (`Ok(exit_code)`) or Win32 launch error (`Err(win32_error)`).
#[cfg(windows)]
pub(crate) fn run_elevated_windows(
    exe: &Path,
    args: Option<&str>,
    work_dir: Option<&Path>,
    show_window: bool,
    init_com: bool,
) -> Result<u32, u32> {
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };

    let proc = spawn_elevated_windows(exe, args, work_dir, show_window, init_com)?;
    let mut exit_code: u32 = 1;
    unsafe {
        let _ = WaitForSingleObject(proc.handle, INFINITE);
        let _ = GetExitCodeProcess(proc.handle, &mut exit_code);
    }
    Ok(exit_code)
}

/// Open `path` with read-only sharing (`FILE_SHARE_READ` without `FILE_SHARE_WRITE` or
/// `FILE_SHARE_DELETE`) on Windows so no other process can modify, replace, or delete the file
/// while its hash and Authenticode signature are verified and executed.
#[cfg(windows)]
pub(crate) fn open_locked_share_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ_ONLY: u32 = 0x0000_0001;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path must be a regular non-symlink file",
        ));
    }
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_ONLY)
        .open(path)
}

/// Compute SHA-256 hex directly from an already-open `File` handle (rewinding to offset 0).
#[cfg(windows)]
pub(crate) fn sha256_open_file_hex(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hasher.finalize_hex())
}

/// Verify Windows Authenticode PE signature via `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)`,
/// optionally enforcing Microsoft Root CA chaining (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`).
#[cfg(windows)]
pub(crate) fn verify_authenticode(path: &Path, require_microsoft_root: bool) -> Result<(), String> {
    use std::ffi::c_void;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[repr(C)]
    struct CryptProviderSgnr {
        cb_struct: u32,
        sft_verify_as_of: FileTime,
        cs_cert_chain: u32,
        pas_cert_chain: *mut c_void,
        dw_signer_type: u32,
        ps_signer: *mut c_void,
        dw_error: u32,
        cs_counter_signers: u32,
        pas_counter_signers: *mut CryptProviderSgnr,
        p_chain_context: *const c_void,
    }

    #[repr(C)]
    struct CertChainPolicyPara {
        cb_size: u32,
        dw_flags: u32,
        pv_extra_policy_para: *mut c_void,
    }

    #[repr(C)]
    struct CertChainPolicyStatus {
        cb_size: u32,
        dw_error: u32,
        l_chain_index: i32,
        l_element_index: i32,
        pv_extra_policy_status: *mut c_void,
    }

    #[link(name = "wintrust")]
    unsafe extern "system" {
        fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *const Guid, p_wvt_data: *mut WintrustData)
            -> i32;
        fn WTHelperProvDataFromStateData(h_state_data: *mut c_void) -> *mut c_void;
        fn WTHelperGetProvSignerFromChain(
            p_prov_data: *mut c_void,
            idx_signer: u32,
            f_counter_signer: i32,
            idx_counter_signer: u32,
        ) -> *mut CryptProviderSgnr;
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertVerifyCertificateChainPolicy(
            psz_policy_oid: *const u8,
            p_chain_context: *const c_void,
            p_policy_para: *const CertChainPolicyPara,
            p_policy_status: *mut CertChainPolicyStatus,
        ) -> i32;
    }

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_SAFER_FLAG: u32 = 0x0100;
    const CERT_CHAIN_POLICY_MICROSOFT_ROOT: *const u8 = 7usize as *const u8;

    let action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let wide_path = wide_nul(path.as_os_str());
    let mut file_info = WintrustFileInfo {
        cb_struct: core::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: core::ptr::null_mut(),
        pg_known_subject: core::ptr::null(),
    };
    let mut wtd = WintrustData {
        cb_struct: core::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: core::ptr::null_mut(),
        p_sip_client_data: core::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: core::ptr::null_mut(),
        pwsz_url_reference: core::ptr::null(),
        dw_prov_flags: WTD_SAFER_FLAG,
        dw_ui_context: 0,
        p_signature_settings: core::ptr::null_mut(),
    };

    let invalid_hwnd = (-1isize) as *mut c_void;
    let status = unsafe { WinVerifyTrust(invalid_hwnd, &action_guid, &mut wtd) };

    let ms_root_check = if status == 0 && require_microsoft_root {
        unsafe {
            let prov = WTHelperProvDataFromStateData(wtd.h_wvt_state_data);
            if prov.is_null() {
                Err("Authenticode provider state unavailable.".to_string())
            } else {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                if sgnr.is_null() || (*sgnr).p_chain_context.is_null() {
                    Err("Authenticode signer certificate chain unavailable.".to_string())
                } else {
                    let para = CertChainPolicyPara {
                        cb_size: core::mem::size_of::<CertChainPolicyPara>() as u32,
                        dw_flags: 0,
                        pv_extra_policy_para: core::ptr::null_mut(),
                    };
                    let mut pol_status = CertChainPolicyStatus {
                        cb_size: core::mem::size_of::<CertChainPolicyStatus>() as u32,
                        dw_error: 1,
                        l_chain_index: 0,
                        l_element_index: 0,
                        pv_extra_policy_status: core::ptr::null_mut(),
                    };
                    let ok = CertVerifyCertificateChainPolicy(
                        CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                        (*sgnr).p_chain_context,
                        &para,
                        &mut pol_status,
                    );
                    if ok != 0 && pol_status.dw_error == 0 {
                        Ok(())
                    } else {
                        Err(format!(
                            "Executable is not chained to a Microsoft root CA (policy error 0x{:08X}).",
                            pol_status.dw_error
                        ))
                    }
                }
            }
        }
    } else {
        Ok(())
    };

    wtd.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(invalid_hwnd, &action_guid, &mut wtd);
    }

    if status != 0 {
        return Err(format!(
            "Authenticode signature verification failed for '{}' (0x{:08X}).",
            path.display(),
            status as u32
        ));
    }
    ms_root_check
}

