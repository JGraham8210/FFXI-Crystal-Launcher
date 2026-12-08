//! 32-bit PE Import Address Table (IAT) hook helpers.
//!
//! Works on Windows and Wine/Proton without instruction disassembly or inline detours, using
//! page-checked raw pointer bounds (`VirtualQuery` + `read_unaligned`) so packed or malformed
//! third-party plugins never trigger slice UB or out-of-bounds memory accesses.

#[cfg(all(windows, target_arch = "x86"))]
use std::ffi::c_void;

#[cfg(all(windows, target_arch = "x86"))]
use windows_sys::Win32::System::Memory::{
    VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};

#[cfg(all(windows, target_arch = "x86"))]
const READABLE_PAGE_MASK: u32 = PAGE_READONLY
    | PAGE_READWRITE
    | PAGE_WRITECOPY
    | PAGE_EXECUTE_READ
    | PAGE_EXECUTE_READWRITE
    | PAGE_EXECUTE_WRITECOPY;

#[cfg(all(windows, target_arch = "x86"))]
const EXEC_PAGE_MASK: u32 =
    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// Verify `[ptr, ptr + len)` is backed entirely by committed, non-guard readable pages.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn is_readable_range(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() || (ptr as usize) < 0x0001_0000 {
        return false;
    }
    if len == 0 {
        return true;
    }
    let Some(end_addr) = (ptr as usize).checked_add(len) else {
        return false;
    };
    let mut cur = ptr as usize;
    while cur < end_addr {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                cur as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0
            || mbi.State != MEM_COMMIT
            || (mbi.Protect & PAGE_GUARD) != 0
            || (mbi.Protect & READABLE_PAGE_MASK) == 0
        {
            return false;
        }
        let region_base = mbi.BaseAddress as usize;
        let Some(region_end) = region_base.checked_add(mbi.RegionSize) else {
            return false;
        };
        if region_end <= cur {
            return false;
        }
        cur = region_end;
    }
    true
}

/// Validate a 32-bit PE module header and return `(base_ptr, size_of_image)` without creating
/// a `&'static [u8]` reference across potentially non-readable or mutable section pages.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn module_image_bounds(module: *mut c_void) -> Option<(*const u8, usize)> {
    if module.is_null() {
        return None;
    }
    unsafe {
        let base = module as *const u8;
        if !is_readable_range(base, 0x40) {
            return None;
        }
        if *base != b'M' || *base.add(1) != b'Z' {
            return None;
        }
        let e_lfanew = (base.add(0x3C) as *const u32).read_unaligned() as usize;
        if !(0x40..=0x0010_0000).contains(&e_lfanew) {
            return None;
        }
        let nt_end = e_lfanew.checked_add(0x98)?;
        if nt_end > isize::MAX as usize || (base as usize).checked_add(nt_end).is_none() {
            return None;
        }
        let nt = base.add(e_lfanew);
        if !is_readable_range(nt, 0x98) {
            return None;
        }
        if (nt as *const u32).read_unaligned() != 0x0000_4550 {
            return None;
        }
        let opt = nt.add(0x18);
        let magic = (opt as *const u16).read_unaligned();
        if magic != 0x010B {
            return None;
        }
        let size_of_image = (opt.add(0x38) as *const u32).read_unaligned() as usize;
        if size_of_image <= nt_end
            || size_of_image > isize::MAX as usize
            || (base as usize).checked_add(size_of_image).is_none()
        {
            return None;
        }
        Some((base, size_of_image))
    }
}

/// Return a contiguous committed, readable byte slice from `module` base for signature scanning
/// (clamping at the first unmapped/guard page if a packed PE leaves virtual gaps).
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn module_image_slice(module: *mut c_void) -> Option<&'static [u8]> {
    unsafe {
        let (base, size_of_image) = module_image_bounds(module)?;
        let base_addr = base as usize;
        let target_end = base_addr.checked_add(size_of_image)?;
        let mut cur = base_addr;
        while cur < target_end {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                cur as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0
                || mbi.State != MEM_COMMIT
                || (mbi.Protect & PAGE_GUARD) != 0
                || (mbi.Protect & READABLE_PAGE_MASK) == 0
            {
                break;
            }
            let region_end = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize)?;
            if region_end <= cur {
                break;
            }
            cur = region_end.min(target_end);
        }
        let readable_len = cur.saturating_sub(base_addr);
        if readable_len < 0x100 {
            return None;
        }
        Some(std::slice::from_raw_parts(base, readable_len))
    }
}

/// Bounded NUL-terminated ASCII string matcher within `[ptr, end_ptr)` (never reads past `end_ptr`
/// or across non-readable pages).
#[cfg(all(windows, target_arch = "x86"))]
unsafe fn cstr_matches_bounded(
    ptr: *const u8,
    end_ptr: *const u8,
    expected: &str,
    ignore_ascii_case: bool,
) -> bool {
    let exp = expected.as_bytes();
    let avail = (end_ptr as usize).saturating_sub(ptr as usize);
    if avail <= exp.len() {
        return false;
    }
    let check_len = exp.len() + 1;
    unsafe {
        if !is_readable_range(ptr, check_len) {
            return false;
        }
        if *ptr.add(exp.len()) != 0 {
            return false;
        }
        let actual = std::slice::from_raw_parts(ptr, exp.len());
        if ignore_ascii_case {
            actual.eq_ignore_ascii_case(exp)
        } else {
            actual == exp
        }
    }
}

/// Overwrite one IAT thunk entry, preserving `PAGE_EXECUTE_*` if the target page is executable.
#[cfg(all(windows, target_arch = "x86"))]
unsafe fn overwrite_iat_slot(
    iat: *mut usize,
    replacement: *const c_void,
) -> Option<*const c_void> {
    unsafe {
        if !is_readable_range(iat as *const u8, std::mem::size_of::<usize>()) {
            return None;
        }
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let temp_prot = if VirtualQuery(
            iat as *const c_void,
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) != 0
            && (mbi.Protect & EXEC_PAGE_MASK) != 0
        {
            PAGE_EXECUTE_READWRITE
        } else {
            PAGE_READWRITE
        };

        let mut old_prot = 0u32;
        if VirtualProtect(
            iat as *const c_void,
            std::mem::size_of::<usize>(),
            temp_prot,
            &mut old_prot,
        ) == 0
        {
            return None;
        }
        let prev = iat.read_unaligned() as *const c_void;
        iat.write_unaligned(replacement as usize);
        let _ = VirtualProtect(
            iat as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut old_prot,
        );
        Some(prev)
    }
}

/// Patch one imported function in a single 32-bit PE module's IAT by ASCII import name.
///
/// Returns the previous function pointer if the import entry was found and replaced.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn patch_iat_in_module(
    module: *mut c_void,
    dll_name: &str,
    fn_name: &str,
    replacement: *const c_void,
) -> Option<*const c_void> {
    const MAX_DESCRIPTORS: usize = 1024;
    const MAX_THUNKS: usize = 16_384;

    unsafe {
        let (base, image_size) = module_image_bounds(module)?;
        let end_ptr = base.add(image_size);
        let e_lfanew = (base.add(0x3C) as *const u32).read_unaligned() as usize;
        let opt = base.add(e_lfanew + 0x18);

        let import_rva = (opt.add(0x68) as *const u32).read_unaligned() as usize;
        let import_size = (opt.add(0x6C) as *const u32).read_unaligned() as usize;
        if import_rva == 0 || import_size == 0 || import_rva.saturating_add(20) > image_size {
            return None;
        }

        let mut desc = base.add(import_rva);
        for _ in 0..MAX_DESCRIPTORS {
            if (desc as usize).saturating_add(20) > (end_ptr as usize)
                || !is_readable_range(desc, 20)
            {
                break;
            }
            let orig_first_thunk = (desc as *const u32).read_unaligned() as usize;
            let name_rva = (desc.add(0x0C) as *const u32).read_unaligned() as usize;
            let first_thunk = (desc.add(0x10) as *const u32).read_unaligned() as usize;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva < image_size
                && cstr_matches_bounded(base.add(name_rva), end_ptr, dll_name, true)
            {
                let ilt_rva = if orig_first_thunk != 0 {
                    orig_first_thunk
                } else {
                    first_thunk
                };
                if ilt_rva.saturating_add(4) > image_size
                    || first_thunk.saturating_add(4) > image_size
                {
                    desc = desc.add(20);
                    continue;
                }
                let mut ilt = base.add(ilt_rva) as *const u32;
                let mut iat = base.add(first_thunk) as *mut usize;
                for _ in 0..MAX_THUNKS {
                    if (ilt as usize).saturating_add(4) > (end_ptr as usize)
                        || (iat as usize).saturating_add(4) > (end_ptr as usize)
                        || !is_readable_range(ilt as *const u8, 4)
                        || !is_readable_range(iat as *const u8, 4)
                    {
                        break;
                    }
                    let thunk = ilt.read_unaligned();
                    if thunk == 0 {
                        break;
                    }
                    if (thunk & 0x8000_0000) == 0
                        && let Some(name_ptr_rva) = (thunk as usize).checked_add(2)
                        && name_ptr_rva < image_size
                        && cstr_matches_bounded(base.add(name_ptr_rva), end_ptr, fn_name, false)
                        && let Some(prev) = overwrite_iat_slot(iat, replacement)
                    {
                        return Some(prev);
                    }
                    ilt = ilt.add(1);
                    iat = iat.add(1);
                }
            }
            desc = desc.add(20);
        }

        None
    }
}

/// Patch every IAT entry inside `module` under `dll_name` whose resolved address equals
/// `target_addr`. Works identically for imports resolved by name OR by ordinal (e.g.
/// `ws2_32.dll` ordinal `#4` for `connect` or `XINPUT1_3.dll` ordinal `#2` for `XInputGetState`).
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn patch_iat_by_target_in_module(
    module: *mut c_void,
    dll_name: &str,
    target_addr: *const c_void,
    replacement: *const c_void,
) -> Option<*const c_void> {
    if target_addr.is_null() {
        return None;
    }
    const MAX_DESCRIPTORS: usize = 1024;
    const MAX_THUNKS: usize = 16_384;

    unsafe {
        let (base, image_size) = module_image_bounds(module)?;
        let end_ptr = base.add(image_size);
        let e_lfanew = (base.add(0x3C) as *const u32).read_unaligned() as usize;
        let opt = base.add(e_lfanew + 0x18);

        let import_rva = (opt.add(0x68) as *const u32).read_unaligned() as usize;
        let import_size = (opt.add(0x6C) as *const u32).read_unaligned() as usize;
        if import_rva == 0 || import_size == 0 || import_rva.saturating_add(20) > image_size {
            return None;
        }

        let target = target_addr as usize;
        let mut desc = base.add(import_rva);
        let mut first_prev = None;

        for _ in 0..MAX_DESCRIPTORS {
            if (desc as usize).saturating_add(20) > (end_ptr as usize)
                || !is_readable_range(desc, 20)
            {
                break;
            }
            let name_rva = (desc.add(0x0C) as *const u32).read_unaligned() as usize;
            let first_thunk = (desc.add(0x10) as *const u32).read_unaligned() as usize;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva < image_size
                && first_thunk.saturating_add(4) <= image_size
                && cstr_matches_bounded(base.add(name_rva), end_ptr, dll_name, true)
            {
                let mut iat = base.add(first_thunk) as *mut usize;
                for _ in 0..MAX_THUNKS {
                    if (iat as usize).saturating_add(4) > (end_ptr as usize)
                        || !is_readable_range(iat as *const u8, 4)
                    {
                        break;
                    }
                    let cur = iat.read_unaligned();
                    if cur == 0 {
                        break;
                    }
                    if cur == target
                        && let Some(prev) = overwrite_iat_slot(iat, replacement)
                        && first_prev.is_none()
                    {
                        first_prev = Some(prev);
                    }
                    iat = iat.add(1);
                }
            }
            desc = desc.add(20);
        }

        first_prev
    }
}

/// Enumerate all loaded modules in the current 32-bit process, dynamically growing past 256 DLLs.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn loaded_modules() -> Vec<*mut c_void> {
    use windows_sys::Win32::System::ProcessStatus::EnumProcessModules;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const MAX_MODULES: usize = 8192;
    let ptr_sz = std::mem::size_of::<*mut c_void>();

    unsafe {
        let proc = GetCurrentProcess();
        let mut handles = vec![std::ptr::null_mut(); 256];
        let mut needed = 0u32;
        let ok = EnumProcessModules(
            proc,
            handles.as_mut_ptr(),
            (handles.len() * ptr_sz) as u32,
            &mut needed,
        );
        if ok == 0 {
            return Vec::new();
        }
        let mut count = (needed as usize) / ptr_sz;
        if count > handles.len() {
            let new_cap = (count + 32).min(MAX_MODULES);
            handles.resize(new_cap, std::ptr::null_mut());
            needed = 0;
            if EnumProcessModules(
                proc,
                handles.as_mut_ptr(),
                (handles.len() * ptr_sz) as u32,
                &mut needed,
            ) == 0
            {
                return Vec::new();
            }
            count = (needed as usize) / ptr_sz;
        }
        handles.truncate(count.min(handles.len()));
        handles
    }
}

/// Patch one imported function across every currently loaded non-kernel module (excluding our own host binary).
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn patch_iat_all_modules(
    dll_name: &str,
    fn_name: &str,
    replacement: *const c_void,
) -> Option<*const c_void> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleA};

    unsafe {
        let self_mod = GetModuleHandleA(std::ptr::null());
        let mut buf = [0u16; 512];
        let mut first_orig = None;
        for module in loaded_modules() {
            if module == self_mod {
                continue;
            }
            let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
            if n > 0 && n < buf.len() {
                let path = String::from_utf16_lossy(&buf[..n]);
                let base = path.rsplit(['\\', '/']).next().unwrap_or("");
                if base.eq_ignore_ascii_case("kernel32.dll")
                    || base.eq_ignore_ascii_case("kernelbase.dll")
                    || base.eq_ignore_ascii_case("ntdll.dll")
                {
                    continue;
                }
            }
            if let Some(orig) = patch_iat_in_module(module, dll_name, fn_name, replacement)
                && first_orig.is_none()
            {
                first_orig = Some(orig);
            }
        }
        first_orig
    }
}
