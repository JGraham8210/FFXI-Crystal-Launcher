//! 32-bit PE Import Address Table (IAT), PE32 header/section inspection, and COM vtable hook helpers.
//!
//! Works on Windows and Wine/Proton without instruction disassembly or inline detours, using
//! multi-region page-checked raw pointer bounds (`VirtualQuery` + `read_unaligned`) so packed or
//! malformed third-party plugins never trigger slice UB or out-of-bounds memory accesses.

use crate::win32_util::win::module_path_and_basename;
use std::ffi::c_void;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;
use windows_sys::Win32::System::Memory::{
    VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::ProcessStatus::EnumProcessModules;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const READABLE_PAGE_MASK: u32 = PAGE_READONLY
    | PAGE_READWRITE
    | PAGE_WRITECOPY
    | PAGE_EXECUTE_READ
    | PAGE_EXECUTE_READWRITE
    | PAGE_EXECUTE_WRITECOPY;

const WRITABLE_PAGE_MASK: u32 =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

const EXEC_PAGE_MASK: u32 = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;

/// Validated PE32 image header metadata.
#[derive(Debug, Clone, Copy)]
pub struct Pe32Header {
    pub base: *const u8,
    pub image_size: usize,
    pub e_lfanew: usize,
    pub characteristics: u16,
    pub num_sections: usize,
    pub opt_header_size: usize,
}

unsafe fn committed_prefix_len(ptr: *const u8, max_len: usize, protect_mask: u32) -> usize {
    let base = ptr as usize;
    if base < 0x0001_0000 || max_len == 0 {
        return 0;
    }
    let Some(target_end) = base.checked_add(max_len) else {
        return 0;
    };
    let mut cur = base;
    while cur < target_end {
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
            || (mbi.Protect & protect_mask) == 0
        {
            break;
        }
        let Some(region_end) = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) else {
            break;
        };
        if region_end <= cur {
            break;
        }
        cur = region_end.min(target_end);
    }
    cur.saturating_sub(base)
}

/// Verify `[ptr, ptr + len)` is backed entirely by committed, non-guard readable pages
/// (walking across adjacent VM regions).
pub unsafe fn is_readable_range(ptr: *const u8, len: usize) -> bool {
    (ptr as usize) >= 0x0001_0000
        && (len == 0 || unsafe { committed_prefix_len(ptr, len, READABLE_PAGE_MASK) } >= len)
}

/// Verify `[ptr, ptr + len)` is backed entirely by committed, non-guard writable pages
/// (walking across adjacent VM regions).
pub unsafe fn is_writable_range(ptr: *const u8, len: usize) -> bool {
    (ptr as usize) >= 0x0001_0000
        && (len == 0 || unsafe { committed_prefix_len(ptr, len, WRITABLE_PAGE_MASK) } >= len)
}

/// Validate a 32-bit PE module header without creating a slice across unmapped section gaps.
pub unsafe fn parse_pe32_header(module: *mut c_void) -> Option<Pe32Header> {
    if module.is_null() {
        return None;
    }
    unsafe {
        let base = module as *const u8;
        if !is_readable_range(base, 0x40) || *base != b'M' || *base.add(1) != b'Z' {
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
        if !is_readable_range(nt, 0x98)
            || (nt as *const u32).read_unaligned() != 0x0000_4550
            || (nt.add(4) as *const u16).read_unaligned() != IMAGE_FILE_MACHINE_I386
        {
            return None;
        }
        let num_sections = (nt.add(6) as *const u16).read_unaligned() as usize;
        let opt_header_size = (nt.add(20) as *const u16).read_unaligned() as usize;
        let characteristics = (nt.add(22) as *const u16).read_unaligned();
        let opt = nt.add(0x18);
        if (opt as *const u16).read_unaligned() != IMAGE_NT_OPTIONAL_HDR32_MAGIC {
            return None;
        }
        let image_size = (opt.add(0x38) as *const u32).read_unaligned() as usize;
        if image_size <= nt_end
            || image_size > isize::MAX as usize
            || (base as usize).checked_add(image_size).is_none()
        {
            return None;
        }
        Some(Pe32Header {
            base,
            image_size,
            e_lfanew,
            characteristics,
            num_sections,
            opt_header_size,
        })
    }
}

/// Parse PE32 section virtual ranges `(rva_range, characteristics)` from a validated header.
pub unsafe fn parse_pe32_sections(hdr: &Pe32Header) -> Option<Vec<(Range<usize>, u32)>> {
    if hdr.num_sections == 0 || hdr.num_sections > 96 {
        return None;
    }
    let table_rva = hdr.e_lfanew.checked_add(24)?.checked_add(hdr.opt_header_size)?;
    let table_bytes = hdr.num_sections.checked_mul(40)?;
    if table_rva.checked_add(table_bytes)? > hdr.image_size {
        return None;
    }
    unsafe {
        let table = hdr.base.add(table_rva);
        if !is_readable_range(table, table_bytes) {
            return None;
        }
        let mut sections = Vec::with_capacity(hdr.num_sections);
        for idx in 0..hdr.num_sections {
            let sec = table.add(idx * 40);
            let vsize = (sec.add(8) as *const u32).read_unaligned() as usize;
            let vaddr = (sec.add(12) as *const u32).read_unaligned() as usize;
            let flags = (sec.add(36) as *const u32).read_unaligned();
            let end = vaddr.checked_add(vsize).filter(|&e| e <= hdr.image_size)?;
            sections.push((vaddr..end, flags));
        }
        Some(sections)
    }
}

/// Return a contiguous committed, readable byte slice from `module` base for signature scanning
/// (clamping at the first unmapped/guard page if a packed PE leaves virtual gaps).
pub unsafe fn module_image_slice(module: *mut c_void) -> Option<&'static [u8]> {
    unsafe {
        let hdr = parse_pe32_header(module)?;
        let readable_len = committed_prefix_len(hdr.base, hdr.image_size, READABLE_PAGE_MASK);
        (readable_len >= 0x100).then(|| std::slice::from_raw_parts(hdr.base, readable_len))
    }
}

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
    unsafe {
        if !is_readable_range(ptr, exp.len() + 1) || *ptr.add(exp.len()) != 0 {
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

static IAT_PROTECT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Temporarily mark a pointer-sized slot writable (preserving `PAGE_EXECUTE_*`), run `write`,
/// and restore its prior page protection under a global mutex so concurrent `LoadLibrary` hooks
/// on the same 4 KiB page cannot restore `PAGE_READONLY` mid-write.
unsafe fn with_writable_slot<R>(slot: *mut usize, write: impl FnOnce() -> R) -> Option<R> {
    let _guard = IAT_PROTECT_LOCK.lock().ok();
    unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got = VirtualQuery(
            slot as *const c_void,
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        let temp_prot = if got != 0 && (mbi.Protect & EXEC_PAGE_MASK) != 0 {
            PAGE_EXECUTE_READWRITE
        } else {
            PAGE_READWRITE
        };
        let mut old_prot = 0u32;
        if VirtualProtect(
            slot as *const c_void,
            std::mem::size_of::<usize>(),
            temp_prot,
            &mut old_prot,
        ) == 0
        {
            return None;
        }
        let out = write();
        let _ = VirtualProtect(
            slot as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut old_prot,
        );
        Some(out)
    }
}

/// Overwrite one pointer-sized IAT slot and return its previous value.
unsafe fn overwrite_ptr_slot(slot: *mut usize, replacement: *const c_void) -> Option<*const c_void> {
    unsafe {
        if !is_readable_range(slot as *const u8, std::mem::size_of::<usize>()) {
            return None;
        }
        with_writable_slot(slot, || {
            let old = slot.read_unaligned() as *const c_void;
            slot.write_unaligned(replacement as usize);
            old
        })
    }
}

/// Patch one COM vtable slot in place, storing the previous function pointer in `orig_store`
/// BEFORE updating the slot unless `should_skip(current)` returns `true`.
pub unsafe fn patch_vtable_slot<FSkip>(
    com_obj: *mut c_void,
    slot_idx: usize,
    replacement: *const c_void,
    orig_store: &AtomicUsize,
    should_skip: FSkip,
) where
    FSkip: Fn(usize) -> bool,
{
    let obj_addr = com_obj as usize;
    if obj_addr < 0x10000 || (obj_addr & 3) != 0 {
        return;
    }
    unsafe {
        if !is_readable_range(com_obj as *const u8, std::mem::size_of::<usize>()) {
            return;
        }
        let vtable = (com_obj as *const *mut usize).read_unaligned();
        let vt_addr = vtable as usize;
        let Some(slot_addr) = slot_idx
            .checked_mul(std::mem::size_of::<usize>())
            .and_then(|off| vt_addr.checked_add(off))
        else {
            return;
        };
        if vt_addr < 0x10000
            || (vt_addr & 3) != 0
            || !is_readable_range(slot_addr as *const u8, std::mem::size_of::<usize>())
        {
            return;
        }
        let slot = slot_addr as *mut usize;
        let cell = &*(slot as *const AtomicUsize);
        let current = cell.load(Ordering::Acquire);
        if current == replacement as usize || should_skip(current) {
            return;
        }
        let _ = with_writable_slot(slot, || {
            orig_store.store(current, Ordering::SeqCst);
            cell.store(replacement as usize, Ordering::Release);
        });
    }
}

/// Iterate every import descriptor in `module` matching `dll_name` (ASCII case-insensitive),
/// stopping early when `visit` returns `true`.
unsafe fn for_each_import_descriptor<F>(module: *mut c_void, dll_name: &str, mut visit: F)
where
    F: FnMut(*const u8, usize, *const u8, usize, usize) -> bool,
{
    const MAX_DESCRIPTORS: usize = 1024;
    unsafe {
        let Some(hdr) = parse_pe32_header(module) else {
            return;
        };
        let base = hdr.base;
        let image_size = hdr.image_size;
        let end_ptr = base.add(image_size);
        let opt = base.add(hdr.e_lfanew + 0x18);
        let import_rva = (opt.add(0x68) as *const u32).read_unaligned() as usize;
        let import_size = (opt.add(0x6C) as *const u32).read_unaligned() as usize;
        if import_rva == 0 || import_size == 0 || import_rva.saturating_add(20) > image_size {
            return;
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
                && visit(base, image_size, end_ptr, orig_first_thunk, first_thunk)
            {
                break;
            }
            desc = desc.add(20);
        }
    }
}

/// Patch one imported function in a single 32-bit PE module's IAT by ASCII import name.
pub unsafe fn patch_iat_in_module(
    module: *mut c_void,
    dll_name: &str,
    fn_name: &str,
    replacement: *const c_void,
) -> Option<*const c_void> {
    const MAX_THUNKS: usize = 16_384;
    let rep_addr = replacement as usize;
    let mut found = None;
    unsafe {
        for_each_import_descriptor(
            module,
            dll_name,
            |base, image_size, end_ptr, orig_first_thunk, first_thunk| {
                let ilt_rva = if orig_first_thunk != 0 {
                    orig_first_thunk
                } else {
                    first_thunk
                };
                if ilt_rva.saturating_add(4) > image_size
                    || first_thunk.saturating_add(4) > image_size
                {
                    return false;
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
                        && iat.read_unaligned() != rep_addr
                        && let Some(prev) = overwrite_ptr_slot(iat, replacement)
                        && found.is_none()
                    {
                        found = Some(prev);
                    }
                    ilt = ilt.add(1);
                    iat = iat.add(1);
                }
                false
            },
        );
    }
    found
}

/// Patch every IAT entry inside `module` under `dll_name` whose resolved address equals
/// `target_addr` (works for both name imports and ordinal imports).
pub unsafe fn patch_iat_by_target_in_module(
    module: *mut c_void,
    dll_name: &str,
    target_addr: *const c_void,
    replacement: *const c_void,
) -> Option<*const c_void> {
    if target_addr.is_null() {
        return None;
    }
    const MAX_THUNKS: usize = 16_384;
    let target = target_addr as usize;
    let mut first_prev = None;
    unsafe {
        for_each_import_descriptor(
            module,
            dll_name,
            |base, image_size, end_ptr, _orig_first_thunk, first_thunk| {
                if first_thunk.saturating_add(4) > image_size {
                    return false;
                }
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
                        && let Some(prev) = overwrite_ptr_slot(iat, replacement)
                        && first_prev.is_none()
                    {
                        first_prev = Some(prev);
                    }
                    iat = iat.add(1);
                }
                false
            },
        );
    }
    first_prev
}

/// Patch every IAT entry inside `module` under `dll_name` whose Import Lookup Table (ILT) entry
/// imports by `ordinal` (`thunk & 0x8000_0000 != 0 && (thunk & 0xFFFF) == ordinal`), regardless of
/// whether another hook already modified the resolved IAT slot.
pub unsafe fn patch_iat_by_ordinal_in_module(
    module: *mut c_void,
    dll_name: &str,
    ordinal: u16,
    replacement: *const c_void,
) -> Option<*const c_void> {
    const MAX_THUNKS: usize = 16_384;
    let rep_addr = replacement as usize;
    let mut first_prev = None;
    unsafe {
        for_each_import_descriptor(
            module,
            dll_name,
            |base, image_size, end_ptr, orig_first_thunk, first_thunk| {
                if orig_first_thunk == 0
                    || orig_first_thunk.saturating_add(4) > image_size
                    || first_thunk.saturating_add(4) > image_size
                {
                    return false;
                }
                let mut ilt = base.add(orig_first_thunk) as *const u32;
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
                    if (thunk & 0x8000_0000) != 0
                        && (thunk & 0xFFFF) as u16 == ordinal
                        && iat.read_unaligned() != rep_addr
                        && let Some(prev) = overwrite_ptr_slot(iat, replacement)
                        && first_prev.is_none()
                    {
                        first_prev = Some(prev);
                    }
                    ilt = ilt.add(1);
                    iat = iat.add(1);
                }
                false
            },
        );
    }
    first_prev
}

/// Enumerate all loaded modules in the current 32-bit process, dynamically growing past 256 DLLs.
pub unsafe fn loaded_modules() -> Vec<*mut c_void> {
    const MAX_MODULES: usize = 8192;
    let ptr_sz = std::mem::size_of::<*mut c_void>();
    unsafe {
        let proc = GetCurrentProcess();
        let mut handles = vec![std::ptr::null_mut(); 256];
        for attempt in 0..2 {
            let mut needed = 0u32;
            if EnumProcessModules(
                proc,
                handles.as_mut_ptr(),
                (handles.len() * ptr_sz) as u32,
                &mut needed,
            ) == 0
            {
                return Vec::new();
            }
            let count = (needed as usize) / ptr_sz;
            if count <= handles.len() || attempt == 1 {
                handles.truncate(count.min(handles.len()));
                return handles;
            }
            handles.resize((count + 32).min(MAX_MODULES), std::ptr::null_mut());
        }
        handles
    }
}

/// Record the first non-null original function address into an atomic slot.
#[inline]
pub fn store_orig_once(slot: &AtomicUsize, orig: *const c_void) {
    let addr = orig as usize;
    if addr != 0 {
        let _ = slot.compare_exchange(0, addr, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// Visit every currently loaded non-kernel module in the current process (excluding our own host binary).
pub unsafe fn for_each_user_module(mut visit: impl FnMut(*mut c_void)) {
    unsafe {
        let self_mod = GetModuleHandleA(std::ptr::null());
        for module in loaded_modules() {
            if module == self_mod {
                continue;
            }
            if let Some((_, base)) = module_path_and_basename(module)
                && (base.eq_ignore_ascii_case("kernel32.dll")
                    || base.eq_ignore_ascii_case("kernelbase.dll")
                    || base.eq_ignore_ascii_case("ntdll.dll"))
            {
                continue;
            }
            visit(module);
        }
    }
}

/// Patch one imported function across every currently loaded non-kernel module (excluding our own host binary).
pub unsafe fn patch_iat_all_modules(
    dll_name: &str,
    fn_name: &str,
    replacement: *const c_void,
) -> Option<*const c_void> {
    unsafe {
        let mut first_orig = None;
        for_each_user_module(|module| {
            if let Some(orig) = patch_iat_in_module(module, dll_name, fn_name, replacement)
                && first_orig.is_none()
            {
                first_orig = Some(orig);
            }
        });
        first_orig
    }
}
