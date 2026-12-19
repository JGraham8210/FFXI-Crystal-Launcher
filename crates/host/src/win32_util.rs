//! Shared path/string helpers and safe Win32 FFI utilities used across `crystal-host`.

/// Ensure a non-empty Windows directory path ends with `\` (or `/`).
pub fn ensure_trailing_backslash(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with('\\') || trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}\\")
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.as_bytes()
        .get(..prefix.len())?
        .eq_ignore_ascii_case(prefix.as_bytes())
        .then(|| &s[prefix.len()..])
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Detect Wine/Proton once per process via `ntdll!wine_get_version`.
pub fn detect_wine_version() -> Option<String> {
    #[cfg(windows)]
    {
        use std::ffi::CStr;
        use std::sync::OnceLock;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

        static WINE_VERSION: OnceLock<Option<String>> = OnceLock::new();
        WINE_VERSION
            .get_or_init(|| unsafe {
                let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
                if ntdll.is_null() {
                    return None;
                }
                let proc = GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast())?;
                let get_ver: unsafe extern "C" fn() -> *const std::ffi::c_char =
                    std::mem::transmute(proc);
                let ptr = get_ver();
                if ptr.is_null() {
                    return None;
                }
                Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
            })
            .clone()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
pub mod win {
    use std::ffi::{c_void, CStr, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GENERIC_ALL, HANDLE, HMODULE};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidSid, SetSecurityDescriptorDacl, TokenUser, ACL,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleA, GetModuleHandleExA, GetProcAddress, LoadLibraryExA,
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcessToken,
    };

    const ACL_REVISION: u32 = 2;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    /// Encode a Rust `&str` as a NUL-terminated UTF-16 `Vec<u16>`.
    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Encode an OS `&Path` as a NUL-terminated UTF-16 `Vec<u16>`.
    pub fn path_to_wide_nul(p: &Path) -> Vec<u16> {
        OsStr::new(p).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Resolve a system DLL strictly from `System32` (`GetModuleHandleA` fast-path +
    /// `LoadLibraryExA(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` fallback) to prevent CWD hijacking.
    pub unsafe fn load_system_dll(name: &CStr) -> HMODULE {
        unsafe {
            let h = GetModuleHandleA(name.as_ptr().cast());
            if !h.is_null() {
                return h;
            }
            LoadLibraryExA(
                name.as_ptr().cast(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
    }

    /// Resolve an exported function from a system DLL strictly in `System32`.
    pub unsafe fn resolve_system_proc(
        dll: &CStr,
        proc_name: &CStr,
    ) -> Option<unsafe extern "system" fn() -> isize> {
        unsafe {
            let h = load_system_dll(dll);
            if h.is_null() {
                return None;
            }
            GetProcAddress(h, proc_name.as_ptr().cast())
        }
    }

    /// Resolve the `HMODULE` containing `addr` without incrementing its reference count.
    pub unsafe fn module_from_address(addr: usize) -> HMODULE {
        if addr < 0x10000 {
            return std::ptr::null_mut();
        }
        let mut hmod: HMODULE = std::ptr::null_mut();
        let ok = unsafe {
            GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                addr as *const u8,
                &mut hmod,
            )
        };
        if ok != 0 { hmod } else { std::ptr::null_mut() }
    }

    /// Cached check for Wine/Proton (`ntdll!wine_get_version`).
    #[inline]
    pub fn is_running_under_wine() -> bool {
        super::detect_wine_version().is_some()
    }

    /// Cached check for Wine running on native Wayland (`WAYLAND_DISPLAY` set).
    #[inline]
    pub fn is_wine_wayland() -> bool {
        static IS_WINE_WAYLAND: OnceLock<bool> = OnceLock::new();
        *IS_WINE_WAYLAND.get_or_init(|| {
            is_running_under_wine()
                && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        })
    }

    /// Query `(full_path, basename)` of a loaded module via `GetModuleFileNameW`.
    pub unsafe fn module_path_and_basename(module: HMODULE) -> Option<(String, String)> {
        if module.is_null() {
            return None;
        }
        unsafe {
            let mut buf = [0u16; 1024];
            let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
            if n == 0 || n >= buf.len() {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..n]);
            let base = full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string();
            Some((full, base))
        }
    }

    /// Query `(creation_time_100ns, kernel_plus_user_cpu_100ns)` via `GetProcessTimes`.
    pub unsafe fn query_process_times() -> Option<(u64, u64)> {
        unsafe {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) == 0
            {
                return None;
            }
            let to_u64 =
                |ft: FILETIME| ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
            Some((to_u64(creation), to_u64(kernel).saturating_add(to_u64(user))))
        }
    }

    /// Self-contained current-user-SID-only `SECURITY_ATTRIBUTES` builder for Win32 named objects
    /// and private files (`CreateMutex*`, `CreateFileMapping*`, `CreateFileW`), preventing
    /// cross-user or untrusted SID access/squatting.
    pub struct OwnerOnlySecurity {
        _token_buf: Vec<u8>,
        _acl_buf: Vec<u8>,
        _sd: Box<SECURITY_DESCRIPTOR>,
        pub attrs: SECURITY_ATTRIBUTES,
    }

    impl OwnerOnlySecurity {
        pub unsafe fn current_user() -> Option<Self> {
            unsafe {
                let mut token: HANDLE = std::ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                    || token.is_null()
                {
                    return None;
                }
                let mut needed = 0u32;
                let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
                if needed == 0 || needed > 4096 {
                    CloseHandle(token);
                    return None;
                }
                let mut token_buf = vec![0u8; needed as usize];
                let ok = GetTokenInformation(
                    token,
                    TokenUser,
                    token_buf.as_mut_ptr() as *mut c_void,
                    needed,
                    &mut needed,
                );
                CloseHandle(token);
                if ok == 0 {
                    return None;
                }
                let tu = &*(token_buf.as_ptr() as *const TOKEN_USER);
                let sid = tu.User.Sid;
                if sid.is_null() || IsValidSid(sid) == 0 {
                    return None;
                }
                let sid_len = GetLengthSid(sid) as usize;
                let acl_len = (std::mem::size_of::<ACL>() + 16 + sid_len + 7) & !7;
                let mut acl_buf = vec![0u8; acl_len];
                let acl_ptr = acl_buf.as_mut_ptr() as *mut ACL;
                if InitializeAcl(acl_ptr, acl_len as u32, ACL_REVISION) == 0
                    || AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, sid) == 0
                {
                    return None;
                }
                let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(std::mem::zeroed());
                let sd_ptr = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
                if InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) == 0
                    || SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) == 0
                {
                    return None;
                }
                let attrs = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd_ptr,
                    bInheritHandle: 0,
                };
                Some(Self {
                    _token_buf: token_buf,
                    _acl_buf: acl_buf,
                    _sd: sd,
                    attrs,
                })
            }
        }

        pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
            &self.attrs as *const SECURITY_ATTRIBUTES
        }
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod x86 {
    pub use super::win::OwnerOnlySecurity;
    use super::win::path_to_wide_nul;
    use std::ffi::{c_void, CStr};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{BOOL, HANDLE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleA, GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
    };

    const CP_ACP: u32 = 0;

    /// Load a DLL by explicit path with `LOAD_WITH_ALTERED_SEARCH_PATH`.
    pub unsafe fn load_dll_altered_search(path: &Path) -> *mut c_void {
        let wide = path_to_wide_nul(path);
        unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) }
    }

    /// Resolve a batch of export addresses from `primary_dll` (typically `KERNELBASE.dll`) with
    /// fallback to `fallback_dll` (`KERNEL32.dll` / `ADVAPI32.dll`) into `AtomicUsize` slots.
    pub unsafe fn resolve_originals(
        primary_dll: &CStr,
        fallback_dll: &CStr,
        pairs: &[(&CStr, &AtomicUsize)],
    ) {
        unsafe {
            let primary = GetModuleHandleA(primary_dll.as_ptr().cast());
            let fallback = GetModuleHandleA(fallback_dll.as_ptr().cast());
            for &(name, slot) in pairs {
                if slot.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                let proc = (!primary.is_null())
                    .then(|| GetProcAddress(primary, name.as_ptr().cast()))
                    .flatten()
                    .or_else(|| {
                        (!fallback.is_null())
                            .then(|| GetProcAddress(fallback, name.as_ptr().cast()))
                            .flatten()
                    });
                if let Some(p) = proc {
                    let _ = slot.compare_exchange(0, p as usize, Ordering::SeqCst, Ordering::SeqCst);
                }
            }
        }
    }

    #[inline]
    fn utf8_nul_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() + 1);
        out.extend_from_slice(s.as_bytes());
        out.push(0);
        out
    }

    /// Encode a Rust UTF-8 `&str` into the active Windows ANSI code page (`CP_ACP`, e.g. CP932
    /// Shift-JIS on Japanese Windows) with a trailing NUL byte for `*A` Win32/registry APIs.
    pub fn encode_utf8_to_acp_nul(s: &str) -> Vec<u8> {
        if s.is_ascii() {
            return utf8_nul_bytes(s);
        }
        let wide: Vec<u16> = s.encode_utf16().collect();
        if let Ok(wide_len) = i32::try_from(wide.len()) {
            let needed = unsafe {
                WideCharToMultiByte(
                    CP_ACP,
                    0,
                    wide.as_ptr(),
                    wide_len,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                )
            };
            if needed > 0 {
                let mut out = vec![0u8; (needed as usize) + 1];
                let written = unsafe {
                    WideCharToMultiByte(
                        CP_ACP,
                        0,
                        wide.as_ptr(),
                        wide_len,
                        out.as_mut_ptr(),
                        needed,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                    )
                };
                if written > 0 {
                    out.truncate((written as usize).min(needed as usize));
                    out.push(0);
                    return out;
                }
            }
        }
        utf8_nul_bytes(s)
    }

    /// Read a bounded NUL-terminated ANSI (`CP_ACP`) string pointer safely into a Rust `String`.
    pub unsafe fn ansi_ptr_to_string_bounded(ptr: *const u8, max_bytes: usize) -> String {
        if ptr.is_null() || max_bytes == 0 {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while len < max_bytes && *ptr.add(len) != 0 {
                len += 1;
            }
            if len == 0 {
                return String::new();
            }
            let bytes = std::slice::from_raw_parts(ptr, len);
            if bytes.is_ascii() {
                return String::from_utf8_lossy(bytes).into_owned();
            }
            if let Ok(src_len) = i32::try_from(bytes.len()) {
                let needed = MultiByteToWideChar(
                    CP_ACP,
                    0,
                    bytes.as_ptr(),
                    src_len,
                    std::ptr::null_mut(),
                    0,
                );
                if needed > 0 {
                    let mut wide = vec![0u16; needed as usize];
                    let written = MultiByteToWideChar(
                        CP_ACP,
                        0,
                        bytes.as_ptr(),
                        src_len,
                        wide.as_mut_ptr(),
                        needed,
                    );
                    if written > 0 {
                        return String::from_utf16_lossy(
                            &wide[..(written as usize).min(wide.len())],
                        );
                    }
                }
            }
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    /// Read a bounded NUL-terminated UTF-16 string pointer (unaligned-safe) into a Rust `String`.
    pub unsafe fn wide_ptr_to_string_bounded(ptr: *const u16, max_units: usize) -> String {
        if ptr.is_null() || max_units == 0 {
            return String::new();
        }
        unsafe {
            let mut units = Vec::new();
            let mut i = 0usize;
            while i < max_units {
                let cu = ptr.add(i).read_unaligned();
                if cu == 0 {
                    break;
                }
                units.push(cu);
                i += 1;
            }
            String::from_utf16_lossy(&units)
        }
    }

    /// Read a NUL-terminated UTF-16 pointer (up to 32,768 code units), returning `None` if null.
    pub unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        Some(unsafe { wide_ptr_to_string_bounded(ptr, 32_768) })
    }

    // Kernel32 functions whose `windows-sys` feature flags are not enabled in root `Cargo.toml`.

    #[repr(C)]
    pub struct RawOverlapped {
        pub internal: usize,
        pub internal_high: usize,
        pub offset: u32,
        pub offset_high: u32,
        pub h_event: HANDLE,
    }

    #[repr(C)]
    pub struct RawSystemInfo {
        pub oem_id: u32,
        pub page_size: u32,
        pub min_app_addr: *mut c_void,
        pub max_app_addr: *mut c_void,
        pub active_proc_mask: usize,
        pub num_procs: u32,
        pub proc_type: u32,
        pub alloc_granularity: u32,
        pub proc_level: u16,
        pub proc_revision: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn LockFileEx(
            h_file: HANDLE,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut RawOverlapped,
        ) -> BOOL;
        pub fn UnlockFileEx(
            h_file: HANDLE,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut RawOverlapped,
        ) -> BOOL;
        pub fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            src: *const u8,
            src_len: i32,
            dst: *mut u16,
            dst_cap: i32,
        ) -> i32;
        pub fn WideCharToMultiByte(
            code_page: u32,
            flags: u32,
            src: *const u16,
            src_len: i32,
            dst: *mut u8,
            dst_cap: i32,
            default_char: *const u8,
            used_default_char: *mut BOOL,
        ) -> i32;
        pub fn GetSystemInfo(lp_system_info: *mut RawSystemInfo);
    }
}
