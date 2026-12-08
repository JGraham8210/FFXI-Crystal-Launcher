//! Unhandled exception reporter for 32-bit `pol.exe` (Windows + Wine/Proton).
//!
//! Uses `SetUnhandledExceptionFilter` ONLY (never `AddVectoredContinueHandler`, which fires on
//! benign handled SEH/VEH exceptions like MSVC `0x406D1388` thread naming, `OutputDebugStringA`,
//! and LuaJIT/CLR guard pages) and hooks `KERNEL32.dll!SetUnhandledExceptionFilter` across child
//! DLLs (`polcore.dll`, `FFXiMain.dll`, `Hook.dll`, `Ashita.dll`) so child CRT startups chain
//! behind our fatal-exception reporter rather than overwriting it.

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(windows)]
use std::sync::OnceLock;

#[cfg(windows)]
type CrashCallback = Box<dyn Fn(String) + Send + Sync + 'static>;

#[cfg(windows)]
type FnUnhandledExceptionFilter = unsafe extern "system" fn(
    *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32;

#[cfg(windows)]
static CRASH_CALLBACK: OnceLock<CrashCallback> = OnceLock::new();
#[cfg(windows)]
static REPORTED: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static CHILD_UNHANDLED_FILTER: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(windows, target_arch = "x86"))]
static ORIG_SET_UNHANDLED_FILTER: AtomicUsize = AtomicUsize::new(0);

/// Return `true` only for fatal NT error exception codes (`0xC000_0000` severity bits set),
/// strictly ignoring informational/warning codes (`0x406D_1388` thread-name, `0x4001_0006`
/// `OutputDebugStringA`, `0x8000_0001` guard-page probes).
pub const fn is_fatal_exception_code(code: u32) -> bool {
    (code & 0xC000_0000) == 0xC000_0000
}

/// Install the process-wide unhandled exception filter that sends a structured crash notice over IPC.
pub fn install_crash_handler<F>(on_crash: F)
where
    F: Fn(String) + Send + Sync + 'static,
{
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter;
        let _ = CRASH_CALLBACK.set(Box::new(on_crash));
        let prev = SetUnhandledExceptionFilter(Some(unhandled_filter));
        if let Some(prev_fn) = prev {
            let prev_addr = prev_fn as usize;
            if prev_addr != unhandled_filter as *const () as usize {
                let _ = CHILD_UNHANDLED_FILTER.compare_exchange(
                    0,
                    prev_addr,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = on_crash;
    }
}

/// Hook `KERNEL32.dll!SetUnhandledExceptionFilter` in one loaded module so child CRTs/hooks
/// chain behind `unhandled_filter` instead of replacing it.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn install_filter_hook_in_module(module: *mut std::ffi::c_void) {
    unsafe {
        if let Some(orig) = crate::iat::patch_iat_in_module(
            module,
            "KERNEL32.dll",
            "SetUnhandledExceptionFilter",
            hook_set_unhandled_exception_filter as *const std::ffi::c_void,
        ) {
            let _ = ORIG_SET_UNHANDLED_FILTER.compare_exchange(
                0,
                orig as usize,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }
}

/// Hook `KERNEL32.dll!SetUnhandledExceptionFilter` across all currently loaded non-kernel modules.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn install_filter_hook_all() {
    unsafe {
        if let Some(orig) = crate::iat::patch_iat_all_modules(
            "KERNEL32.dll",
            "SetUnhandledExceptionFilter",
            hook_set_unhandled_exception_filter as *const std::ffi::c_void,
        ) {
            let _ = ORIG_SET_UNHANDLED_FILTER.compare_exchange(
                0,
                orig as usize,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }
}

#[cfg(all(windows, target_arch = "x86"))]
unsafe extern "system" fn hook_set_unhandled_exception_filter(
    new_filter: Option<FnUnhandledExceptionFilter>,
) -> Option<FnUnhandledExceptionFilter> {
    let new_addr = new_filter.map(|f| f as usize).unwrap_or(0);
    let our_addr = unhandled_filter as *const () as usize;
    let prev_addr = if new_addr == our_addr {
        CHILD_UNHANDLED_FILTER.load(Ordering::Acquire)
    } else {
        CHILD_UNHANDLED_FILTER.swap(new_addr, Ordering::AcqRel)
    };

    // Always keep our top-level filter registered with kernel32 so fatal faults report first.
    let orig = ORIG_SET_UNHANDLED_FILTER.load(Ordering::Relaxed);
    if orig != 0 {
        unsafe {
            type FnSetFilter = unsafe extern "system" fn(
                Option<FnUnhandledExceptionFilter>,
            ) -> Option<FnUnhandledExceptionFilter>;
            let f: FnSetFilter = std::mem::transmute(orig);
            let _ = f(Some(unhandled_filter));
        }
    }

    if prev_addr == 0 {
        None
    } else {
        Some(unsafe { std::mem::transmute::<usize, FnUnhandledExceptionFilter>(prev_addr) })
    }
}

#[cfg(windows)]
unsafe fn format_exception_summary(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> String {
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameA, GetModuleHandleExA, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };

    unsafe {
        if info.is_null() || (*info).ExceptionRecord.is_null() {
            return "Unhandled exception (no record)".to_string();
        }
        let rec = &*(*info).ExceptionRecord;
        let code = rec.ExceptionCode as u32;
        let addr = rec.ExceptionAddress as usize;

        // Resolve `<module>+0x<rva>` without loading dbghelp.dll.
        let mut hmod: *mut std::ffi::c_void = std::ptr::null_mut();
        let loc = if GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const u8,
            &mut hmod,
        ) != 0
            && !hmod.is_null()
        {
            let mut path_buf = [0u8; 512];
            let len = (GetModuleFileNameA(hmod, path_buf.as_mut_ptr(), path_buf.len() as u32)
                as usize)
                .min(path_buf.len());
            let full = String::from_utf8_lossy(&path_buf[..len]);
            let basename = full.rsplit(['\\', '/']).next().unwrap_or(&full);
            let rva = addr.saturating_sub(hmod as usize);
            format!("{basename}+0x{rva:X} (0x{addr:08X})")
        } else {
            format!("0x{addr:08X}")
        };

        if code == 0xC000_0005 && rec.NumberParameters >= 2 {
            let op = match rec.ExceptionInformation[0] {
                0 => "read",
                1 => "write",
                8 => "exec",
                _ => "access",
            };
            let target = rec.ExceptionInformation[1];
            format!("Unhandled AV 0x{code:08X} at {loc} ({op} 0x{target:08X})")
        } else {
            format!("Unhandled exception 0x{code:08X} at {loc}")
        }
    }
}

#[cfg(windows)]
fn emit_once(info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS) {
    unsafe {
        if info.is_null() || (*info).ExceptionRecord.is_null() {
            return;
        }
        let code = (*(*info).ExceptionRecord).ExceptionCode as u32;
        if !is_fatal_exception_code(code) {
            return;
        }
    }
    if REPORTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        let summary = unsafe { format_exception_summary(info) };
        if let Some(cb) = CRASH_CALLBACK.get() {
            cb(summary);
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn unhandled_filter(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32 {
    emit_once(info);
    let child_addr = CHILD_UNHANDLED_FILTER.load(Ordering::Acquire);
    if child_addr != 0 && child_addr != unhandled_filter as *const () as usize {
        unsafe {
            let child_fn: FnUnhandledExceptionFilter = std::mem::transmute(child_addr);
            return child_fn(info);
        }
    }
    // EXCEPTION_EXECUTE_HANDLER (1) — exit after notifying supervisor.
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatal_exception_classifier_ignores_benign_seh_and_catches_crashes() {
        assert!(is_fatal_exception_code(0xC000_0005)); // STATUS_ACCESS_VIOLATION
        assert!(is_fatal_exception_code(0xC000_0409)); // STATUS_STACK_BUFFER_OVERRUN
        assert!(is_fatal_exception_code(0xC000_0374)); // STATUS_HEAP_CORRUPTION
        assert!(is_fatal_exception_code(0xE06D_7363)); // Unhandled C++ EH (`0xE` has top two bits set)

        assert!(!is_fatal_exception_code(0x406D_1388)); // MSVC SetThreadName
        assert!(!is_fatal_exception_code(0x4001_0006)); // DBG_PRINTEXCEPTION_C (OutputDebugStringA)
        assert!(!is_fatal_exception_code(0x8000_0001)); // STATUS_GUARD_PAGE_VIOLATION
        assert!(!is_fatal_exception_code(0x8000_0003)); // STATUS_BREAKPOINT
    }
}
