//! Actionable crash forensics engine for 32-bit `pol.exe` (Windows + Wine/Proton).
//!
//! Uses `SetUnhandledExceptionFilter` ONLY (never `AddVectoredContinueHandler`, which fires on
//! benign handled SEH/VEH exceptions like MSVC `0x406D1388` thread naming, `OutputDebugStringA`,
//! and LuaJIT/CLR guard pages) and hooks `KERNEL32.dll!SetUnhandledExceptionFilter` across child
//! DLLs (`polcore.dll`, `FFXiMain.dll`, `Hook.dll`, `Ashita.dll`) so child CRT startups chain
//! behind our fatal-exception reporter rather than overwriting it.
//!
//! Diagnostics captured on fatal faults:
//! - 32-bit virtual address space scan (`total_free_mib`, `largest_contiguous_free_mib`).
//! - `VirtualQuery`-guarded MSVC `0xE06D7363` `_ThrowInfo` type extraction and `GnNMemException`
//!   `{flag, requested_bytes, block_size}` decoding (`FFXiMain!sub_101085B0`).
//! - TEB/stack-bounded x86 `EBP` frame walk (up to 16 frames) with `GetModuleHandleExW`
//!   `<module>+0x<rva>` resolution and component blame classification.
//! - Opt-in lazy-loaded `dbghelp.dll!MiniDumpWriteDump` with a rolling 5-file cap.

#[cfg(any(test, windows))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[cfg(windows)]
use std::sync::atomic::AtomicUsize;
#[cfg(windows)]
use std::sync::OnceLock;

/// Rolling maximum number of minidump files retained in the configured crash directory.
#[cfg(any(test, windows))]
pub const MAX_ROLLING_MINIDUMPS: usize = 5;

static MINIDUMPS_ENABLED: AtomicBool = AtomicBool::new(false);
static CRASH_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

#[cfg(windows)]
type CrashCallback = Box<dyn Fn(String, Option<String>) + Send + Sync + 'static>;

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

/// Summary of free 32-bit virtual address space at the time of a crash.
#[cfg(any(test, windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaSpaceStats {
    pub total_free_mib: u32,
    pub largest_contiguous_free_mib: u32,
}

/// Decoded `FFXiMain` `GnNMemException` payload (`sub_101085B0`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnNMemExceptionInfo {
    /// `0` = OS pool block expansion failed; `1` = sub-block allocation failed.
    pub flag: i32,
    pub requested_bytes: u32,
    pub block_size: u32,
}

/// High-level component blame inferred from the faulting instruction and stack frames.
#[cfg(any(test, windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashBlame {
    FfxiMain,
    GraphicsWrapper,
    WindowerOrAshita,
    Audio,
    Input,
    CrystalHost,
    SystemOrUnknown,
}

#[cfg(windows)]
impl CrashBlame {
    pub const fn label(self) -> &'static str {
        match self {
            Self::FfxiMain => "FFXiMain",
            Self::GraphicsWrapper => "Graphics Wrapper",
            Self::WindowerOrAshita => "Windower/Ashita",
            Self::Audio => "Audio",
            Self::Input => "Input",
            Self::CrystalHost => "Crystal Host",
            Self::SystemOrUnknown => "System/Unknown",
        }
    }
}

/// One resolved stack frame captured during crash analysis.
#[cfg(any(test, windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrameInfo {
    pub addr: usize,
    pub module: Option<String>,
    pub full_path: Option<String>,
    pub rva: Option<usize>,
}

#[cfg(windows)]
impl StackFrameInfo {
    pub fn format_short(&self) -> String {
        match (&self.module, self.rva) {
            (Some(m), Some(rva)) => format!("{m}+0x{rva:X}"),
            _ => format!("0x{:08X}", self.addr),
        }
    }
}

/// Return `true` only for fatal NT error exception codes (`0xC000_0000` severity bits set),
/// strictly ignoring informational/warning codes (`0x406D_1388` thread-name, `0x4001_0006`
/// `OutputDebugStringA`, `0x8000_0001` guard-page probes).
#[cfg(any(test, windows))]
pub const fn is_fatal_exception_code(code: u32) -> bool {
    (code & 0xC000_0000) == 0xC000_0000
}

/// Configure opt-in lazy `dbghelp.dll!MiniDumpWriteDump` capture and target directory.
pub fn configure_minidumps(enabled: bool, crash_dir: Option<&str>) {
    MINIDUMPS_ENABLED.store(enabled, Ordering::Release);
    if let Ok(mut guard) = CRASH_DIR.lock() {
        *guard = crash_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
    }
}

/// Format 32-bit VA space headroom and highlight fragmentation / OOM exhaustion.
#[cfg(any(test, windows))]
pub fn format_va_space_summary(stats: VaSpaceStats) -> String {
    let tag = if stats.largest_contiguous_free_mib < 64 || stats.total_free_mib < 256 {
        " [LOW VA / FRAGMENTED]"
    } else {
        ""
    };
    format!(
        "VA free={} MiB (max contiguous={} MiB){tag}",
        stats.total_free_mib, stats.largest_contiguous_free_mib
    )
}

/// Format decoded `GnNMemException` fields into an actionable OOM diagnostic line.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn format_gnn_mem_exception(info: &GnNMemExceptionInfo) -> String {
    let reason = match info.flag {
        0 => "pool block expansion failed",
        1 => "sub-block allocation failed",
        _ => "memory allocator fault",
    };
    format!(
        "GnNMemException ({reason}: flag={}, requested={} B, block={} B — check Asset Pool size or HD DAT memory pressure)",
        info.flag, info.requested_bytes, info.block_size
    )
}

/// Demangle common 32-bit MSVC RTTI `TypeDescriptor::name` strings
/// (e.g., `.?AVGnNMemException@@` -> `GnNMemException`, `.?AVbad_alloc@std@@` -> `std::bad_alloc`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn demangle_msvc_rtti_name(raw: &str) -> String {
    let trimmed = raw.trim_matches('\0').trim();
    let body = trimmed
        .strip_prefix(".?AV")
        .or_else(|| trimmed.strip_prefix(".?AU"))
        .or_else(|| trimmed.strip_prefix(".?AW"))
        .unwrap_or(trimmed);
    let body = body.strip_suffix("@@").unwrap_or(body);
    let parts: Vec<&str> = body.split('@').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        trimmed.to_string()
    } else {
        parts.into_iter().rev().collect::<Vec<_>>().join("::")
    }
}

/// Classify a single module basename + optional full path into a blame bucket, returning `None`
/// for generic OS/CRT exception-dispatch modules so stack-walk blame identifies the actual caller.
#[cfg(any(test, windows))]
pub fn classify_module_blame(module_name: &str, full_path: Option<&str>) -> Option<CrashBlame> {
    let base = module_name.trim().to_ascii_lowercase();
    if base.is_empty() {
        return None;
    }

    // Skip OS/CRT exception-dispatch frames so `RaiseException` inside kernelbase/ntdll
    // attributes blame to the calling game/plugin/wrapper module.
    if matches!(
        base.as_str(),
        "ntdll.dll"
            | "kernel32.dll"
            | "kernelbase.dll"
            | "ucrtbase.dll"
            | "msvcrt.dll"
            | "rpcrt4.dll"
            | "user32.dll"
            | "win32u.dll"
            | "gdi32.dll"
    ) || base.starts_with("vcruntime")
        || base.starts_with("msvcr")
        || base.starts_with("msvcp")
        || base.starts_with("api-ms-win-")
    {
        return None;
    }

    if let Some(path) = full_path {
        let lower_path = path.to_ascii_lowercase();
        if (lower_path.contains("\\windower")
            || lower_path.contains("/windower")
            || lower_path.contains("\\ashita")
            || lower_path.contains("/ashita"))
            && !matches!(base.as_str(), "d3d8.dll" | "d3d9.dll" | "d3d11.dll" | "dxgi.dll")
        {
            return Some(CrashBlame::WindowerOrAshita);
        }
    }

    if matches!(
        base.as_str(),
        "hook.dll"
            | "ashita.dll"
            | "luacore.dll"
            | "sandbox.dll"
            | "ffxidb.dll"
            | "packetflow.dll"
            | "xipivot.dll"
            | "config.dll"
            | "fps.dll"
    ) || base.starts_with("ashita")
    {
        return Some(CrashBlame::WindowerOrAshita);
    }

    if matches!(
        base.as_str(),
        "ffximain.dll" | "ffxi.dll" | "ffxiuser.dll" | "polcore.dll" | "polcoreeu.dll"
    ) {
        return Some(CrashBlame::FfxiMain);
    }

    if matches!(
        base.as_str(),
        "d3d8.dll"
            | "d3d9.dll"
            | "d3d11.dll"
            | "d3d12.dll"
            | "dxgi.dll"
            | "d3dcompiler_47.dll"
            | "opengl32.dll"
            | "vulkan-1.dll"
    ) || base.starts_with("dgvoodoo")
        || base.starts_with("xiris")
        || base.starts_with("dxvk")
        || base.starts_with("reshade")
        || base.starts_with("nv")
        || base.starts_with("amd")
        || base.starts_with("ati")
        || base.starts_with("igd")
    {
        return Some(CrashBlame::GraphicsWrapper);
    }

    if matches!(
        base.as_str(),
        "dsound.dll"
            | "mmdevapi.dll"
            | "audioses.dll"
            | "winmm.dll"
            | "wdmaud.drv"
            | "winepulse.drv"
            | "winealsa.drv"
    ) || base.starts_with("xaudio")
    {
        return Some(CrashBlame::Audio);
    }

    if matches!(
        base.as_str(),
        "dinput8.dll" | "dinput.dll" | "xinputdll.dll" | "hid.dll"
    ) || base.starts_with("xinput")
        || base.starts_with("gameinput")
    {
        return Some(CrashBlame::Input);
    }

    if base == "pol.exe" || base.starts_with("crystal") {
        return Some(CrashBlame::CrystalHost);
    }

    None
}

/// Assign component blame across a resolved call stack (top frame first).
#[cfg(any(test, windows))]
pub fn classify_crash_blame(frames: &[StackFrameInfo]) -> CrashBlame {
    for frame in frames {
        if let Some(ref module) = frame.module
            && let Some(blame) = classify_module_blame(module, frame.full_path.as_deref())
        {
            return blame;
        }
    }
    CrashBlame::SystemOrUnknown
}

/// Prune `crystal-crash-*.dmp` files in `crash_dir` so at most `max_files` newest dumps remain.
#[cfg(any(test, windows))]
pub fn prune_old_minidumps(crash_dir: &Path, max_files: usize) {
    let Ok(read_dir) = std::fs::read_dir(crash_dir) else {
        return;
    };
    let mut dumps: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("crystal-crash-") || !lower.ends_with(".dmp") {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        dumps.push((modified, name.to_string(), path));
    }
    if dumps.len() <= max_files {
        return;
    }
    // Sort newest-first by filename (contains sortable unix timestamp) and modification time.
    dumps.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    for (_, _, old_path) in dumps.into_iter().skip(max_files) {
        let _ = std::fs::remove_file(old_path);
    }
}

/// Install the process-wide unhandled exception filter receiving `(summary, optional_minidump_path)`.
pub fn install_crash_handler_with_dump<F>(on_crash: F)
where
    F: Fn(String, Option<String>) + Send + Sync + 'static,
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

#[cfg(all(windows, target_arch = "x86"))]
unsafe fn install_filter_hook_with(
    patch: impl FnOnce(*const std::ffi::c_void) -> Option<*const std::ffi::c_void>,
) {
    if let Some(orig) = patch(hook_set_unhandled_exception_filter as *const std::ffi::c_void) {
        crate::iat::store_orig_once(&ORIG_SET_UNHANDLED_FILTER, orig);
    }
}

/// Clear any chained child `SetUnhandledExceptionFilter` pointer when `FFXiMain.dll` unloads
/// between Keep-Signed-In cycles so a later fault can never jump into an unmapped module.
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn clear_child_unhandled_filter() {
    CHILD_UNHANDLED_FILTER.store(0, Ordering::Release);
}

/// Hook `KERNEL32.dll` and `KERNELBASE.dll` `SetUnhandledExceptionFilter` in one loaded module so
/// child CRTs/hooks chain behind `unhandled_filter` instead of replacing it.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn install_filter_hook_in_module(module: *mut std::ffi::c_void) {
    unsafe {
        for dll in ["KERNEL32.dll", "KERNELBASE.dll"] {
            install_filter_hook_with(|h| {
                crate::iat::patch_iat_in_module(module, dll, "SetUnhandledExceptionFilter", h)
            });
        }
    }
}

/// Hook `KERNEL32.dll` and `KERNELBASE.dll` `SetUnhandledExceptionFilter` across all currently
/// loaded non-kernel modules.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn install_filter_hook_all() {
    unsafe {
        for dll in ["KERNEL32.dll", "KERNELBASE.dll"] {
            install_filter_hook_with(|h| {
                crate::iat::patch_iat_all_modules(dll, "SetUnhandledExceptionFilter", h)
            });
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
unsafe fn scan_va_space() -> VaSpaceStats {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_FREE};

    let mut addr: usize = 0x0001_0000;
    let max_addr: usize = 0xFFFF_0000;
    let mut total_free_bytes: u64 = 0;
    let mut largest_free_bytes: u64 = 0;

    for _ in 0..65_536 {
        if addr >= max_addr {
            break;
        }
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 || mbi.RegionSize == 0 {
            break;
        }
        if mbi.State == MEM_FREE {
            let sz = mbi.RegionSize as u64;
            total_free_bytes = total_free_bytes.saturating_add(sz);
            largest_free_bytes = largest_free_bytes.max(sz);
        }
        let Some(next) = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) else {
            break;
        };
        if next <= addr {
            break;
        }
        addr = next;
    }

    VaSpaceStats {
        total_free_mib: (total_free_bytes / (1024 * 1024)) as u32,
        largest_contiguous_free_mib: (largest_free_bytes / (1024 * 1024)) as u32,
    }
}

#[cfg(windows)]
unsafe fn resolve_frame(addr: usize) -> StackFrameInfo {
    let hmod = unsafe { crate::win32_util::win::module_from_address(addr) };
    if !hmod.is_null() {
        let (full_path, module) = unsafe { crate::win32_util::win::module_path_and_basename(hmod) }
            .map(|(f, b)| (Some(f), Some(b)))
            .unwrap_or((None, None));
        return StackFrameInfo {
            addr,
            module,
            full_path,
            rva: Some(addr.saturating_sub(hmod as usize)),
        };
    }
    StackFrameInfo { addr, module: None, full_path: None, rva: None }
}

#[cfg(all(windows, target_arch = "x86"))]
unsafe fn walk_x86_frames(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> Vec<StackFrameInfo> {
    const MAX_FRAMES: usize = 16;
    let mut frames = Vec::with_capacity(MAX_FRAMES);

    unsafe {
        let exc_addr = (*(*info).ExceptionRecord).ExceptionAddress as usize;
        let ctx = (*info).ContextRecord;
        let first_ip = if !ctx.is_null() && (*ctx).Eip != 0 {
            (*ctx).Eip as usize
        } else {
            exc_addr
        };
        frames.push(resolve_frame(first_ip));

        if ctx.is_null() {
            return frames;
        }

        // Read current thread's TEB StackBase (fs:[4]) and StackLimit (fs:[8]).
        let stack_base: usize;
        let stack_limit: usize;
        std::arch::asm!(
            "mov {base}, fs:[4]",
            "mov {limit}, fs:[8]",
            base = out(reg) stack_base,
            limit = out(reg) stack_limit,
            options(nostack, readonly, preserves_flags),
        );

        let mut ebp = (*ctx).Ebp as usize;
        for _ in 1..MAX_FRAMES {
            if ebp < stack_limit
                || ebp.checked_add(8).is_none_or(|end| end > stack_base)
                || (ebp & 3) != 0
            {
                break;
            }
            if !crate::iat::is_readable_range(ebp as *const u8, 8) {
                break;
            }
            let next_ebp = (ebp as *const u32).read_unaligned() as usize;
            let ret_addr = ((ebp + 4) as *const u32).read_unaligned() as usize;
            if ret_addr < 0x0001_0000 {
                break;
            }
            frames.push(resolve_frame(ret_addr));
            if next_ebp <= ebp {
                break;
            }
            ebp = next_ebp;
        }
    }

    frames
}

#[cfg(all(windows, not(target_arch = "x86")))]
unsafe fn walk_x86_frames(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> Vec<StackFrameInfo> {
    let exc_addr = unsafe { (*(*info).ExceptionRecord).ExceptionAddress as usize };
    vec![unsafe { resolve_frame(exc_addr) }]
}

#[cfg(all(windows, target_arch = "x86"))]
unsafe fn decode_msvc_cpp_exception(
    rec: &windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD,
) -> Option<String> {
    const MSVC_EH_CODE: u32 = 0xE06D_7363;
    const MSVC_EH_MAGIC: usize = 0x1993_0520;

    if (rec.ExceptionCode as u32) != MSVC_EH_CODE || rec.NumberParameters < 3 {
        return None;
    }
    if rec.ExceptionInformation[0] != MSVC_EH_MAGIC {
        return None;
    }

    let obj_ptr = rec.ExceptionInformation[1];
    let throw_info_ptr = rec.ExceptionInformation[2];
    if throw_info_ptr < 0x0001_0000 {
        return None;
    }

    unsafe {
        let read_ptr = |base: usize, off: usize, need: usize| -> Option<usize> {
            let p = ((base + off) as *const u32).read_unaligned() as usize;
            (p >= 0x0001_0000 && crate::iat::is_readable_range(p as *const u8, need)).then_some(p)
        };
        // 32-bit x86 MSVC `ThrowInfo`: +0x0C = `pCatchableTypeArray`.
        if !crate::iat::is_readable_range(throw_info_ptr as *const u8, 16) {
            return None;
        }
        let cta_ptr = read_ptr(throw_info_ptr, 0x0C, 8)?;
        if (cta_ptr as *const i32).read_unaligned() <= 0 {
            return None;
        }
        let ct_ptr = read_ptr(cta_ptr, 4, 8)?;
        // `CatchableType`: +0x04 = `pType` (`TypeDescriptor*`), `name` starts at +0x08.
        let td_ptr = read_ptr(ct_ptr, 4, 16)?;
        let mut raw_name = Vec::with_capacity(64);
        for offset in 0..128usize {
            let p = (td_ptr + 8 + offset) as *const u8;
            if !crate::iat::is_readable_range(p, 1) {
                break;
            }
            let b = p.read_unaligned();
            if b == 0 || !(b.is_ascii_graphic() || b == b' ') {
                break;
            }
            raw_name.push(b);
        }
        if raw_name.is_empty() {
            return None;
        }
        let mangled = String::from_utf8_lossy(&raw_name);
        let type_name = demangle_msvc_rtti_name(&mangled);

        if type_name.contains("GnNMemException")
            && obj_ptr >= 0x0001_0000
            && crate::iat::is_readable_range(obj_ptr as *const u8, 12)
        {
            let flag = (obj_ptr as *const i32).read_unaligned();
            let requested_bytes = ((obj_ptr + 4) as *const u32).read_unaligned();
            let block_size = ((obj_ptr + 8) as *const u32).read_unaligned();
            return Some(format_gnn_mem_exception(&GnNMemExceptionInfo {
                flag,
                requested_bytes,
                block_size,
            }));
        }

        Some(format!("C++ exception `{type_name}`"))
    }
}

#[cfg(all(windows, not(target_arch = "x86")))]
unsafe fn decode_msvc_cpp_exception(
    _rec: &windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD,
) -> Option<String> {
    None
}

#[cfg(windows)]
unsafe fn maybe_write_minidump(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> Option<String> {
    use crate::win32_util::win::{path_to_wide_nul, resolve_system_proc};
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, SetEndOfFile, SetFilePointer, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
        FILE_BEGIN,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
    };

    if !MINIDUMPS_ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let crash_dir = CRASH_DIR.try_lock().ok()?.clone()?;
    std::fs::create_dir_all(&crash_dir).ok()?;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pid = unsafe { GetCurrentProcessId() };
    let dump_path = crash_dir.join(format!("crystal-crash-{ts:011}-pid{pid}.dmp"));
    let wide_path = path_to_wide_nul(&dump_path);

    #[repr(C, packed(4))]
    struct MinidumpExceptionInformation {
        thread_id: u32,
        exception_pointers:
            *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
        client_pointers: i32,
    }
    type FnMiniDumpWriteDump = unsafe extern "system" fn(
        HANDLE, u32, HANDLE, u32, *const MinidumpExceptionInformation, *const c_void, *const c_void,
    ) -> i32;

    const MINIDUMP_NORMAL: u32 = 0x0000_0000;
    const MINIDUMP_RICH: u32 = 0x0000_0040 | 0x0000_1000; // IndirectlyReferencedMemory | ThreadInfo

    unsafe {
        let p_write = resolve_system_proc(c"dbghelp.dll", c"MiniDumpWriteDump")?;
        let write_dump: FnMiniDumpWriteDump = std::mem::transmute(p_write);
        let file = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if file.is_null() || file == INVALID_HANDLE_VALUE {
            return None;
        }

        let exc_info = MinidumpExceptionInformation {
            thread_id: GetCurrentThreadId(),
            exception_pointers: info,
            client_pointers: 0,
        };
        let proc = GetCurrentProcess();
        let mut ok = false;
        for (attempt, flags) in [MINIDUMP_RICH, MINIDUMP_NORMAL].into_iter().enumerate() {
            if attempt > 0 {
                // Rewind and truncate before MINIDUMP_NORMAL retry.
                let _ = SetFilePointer(file, 0, std::ptr::null_mut(), FILE_BEGIN);
                let _ = SetEndOfFile(file);
            }
            if write_dump(proc, pid, file, flags, &exc_info, std::ptr::null(), std::ptr::null()) != 0
            {
                ok = true;
                break;
            }
        }
        CloseHandle(file);

        if ok {
            prune_old_minidumps(&crash_dir, MAX_ROLLING_MINIDUMPS);
            Some(dump_path.to_string_lossy().into_owned())
        } else {
            let _ = std::fs::remove_file(&dump_path);
            None
        }
    }
}

#[cfg(windows)]
unsafe fn format_exception_summary(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> String {
    unsafe {
        if info.is_null() || (*info).ExceptionRecord.is_null() {
            return "Unhandled exception (no record)".to_string();
        }
        let rec = &*(*info).ExceptionRecord;
        let code = rec.ExceptionCode as u32;
        let addr = rec.ExceptionAddress as usize;

        let frames = walk_x86_frames(info);
        let blame = classify_crash_blame(&frames);
        let loc = frames
            .first()
            .map(|f| format!("{} (0x{addr:08X})", f.format_short()))
            .unwrap_or_else(|| format!("0x{addr:08X}"));

        let head = if code == 0xC000_0005 && rec.NumberParameters >= 2 {
            let op = match rec.ExceptionInformation[0] {
                0 => "read",
                1 => "write",
                8 => "exec",
                _ => "access",
            };
            let target = rec.ExceptionInformation[1];
            format!(
                "[Blame: {}] Unhandled AV 0x{code:08X} at {loc} ({op} 0x{target:08X})",
                blame.label()
            )
        } else if let Some(cpp_detail) = decode_msvc_cpp_exception(rec) {
            format!(
                "[Blame: {}] Unhandled {cpp_detail} (0x{code:08X}) at {loc}",
                blame.label()
            )
        } else {
            format!(
                "[Blame: {}] Unhandled exception 0x{code:08X} at {loc}",
                blame.label()
            )
        };

        let va_summary = format_va_space_summary(scan_va_space());
        let stack_trace: Vec<String> = frames.iter().take(8).map(StackFrameInfo::format_short).collect();
        if stack_trace.len() > 1 {
            format!("{head} | {va_summary} | stack: {}", stack_trace.join(" <- "))
        } else {
            format!("{head} | {va_summary}")
        }
    }
}

#[cfg(windows)]
fn emit_once(info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS) {
    let exc_code = unsafe {
        if info.is_null() || (*info).ExceptionRecord.is_null() {
            return;
        }
        let code = (*(*info).ExceptionRecord).ExceptionCode as u32;
        if !is_fatal_exception_code(code) {
            return;
        }
        code
    };
    if REPORTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        // On stack overflow (0xC00000FD) avoid calling into dbghelp.dll which needs substantial
        // stack space and would double-fault before IPC notification is delivered.
        let summary = if exc_code == 0xC000_00FD {
            "[Blame: Unknown] Unhandled STATUS_STACK_OVERFLOW (0xC00000FD)".to_string()
        } else {
            unsafe { format_exception_summary(info) }
        };
        let dump_path = if exc_code == 0xC000_00FD {
            None
        } else {
            unsafe { maybe_write_minidump(info) }
        };
        if let Some(cb) = CRASH_CALLBACK.get() {
            cb(summary, dump_path);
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

    #[test]
    fn blame_classifier_skips_os_frames_and_identifies_faulting_component() {
        let frames_ffxi = vec![
            StackFrameInfo {
                addr: 0x7600_1234,
                module: Some("KERNELBASE.dll".into()),
                full_path: Some(r"C:\Windows\SysWOW64\KERNELBASE.dll".into()),
                rva: Some(0x1234),
            },
            StackFrameInfo {
                addr: 0x1010_85B0,
                module: Some("FFXiMain.dll".into()),
                full_path: Some(r"C:\Games\FFXI\FFXiMain.dll".into()),
                rva: Some(0x1085B0),
            },
        ];
        assert_eq!(classify_crash_blame(&frames_ffxi), CrashBlame::FfxiMain);

        assert_eq!(
            classify_module_blame("d3d8.dll", Some(r"C:\Games\POL\d3d8.dll")),
            Some(CrashBlame::GraphicsWrapper)
        );
        assert_eq!(
            classify_module_blame("Hook.dll", Some(r"C:\Windower4\Hook.dll")),
            Some(CrashBlame::WindowerOrAshita)
        );
        assert_eq!(
            classify_module_blame("custom.dll", Some(r"C:\Ashita4\plugins\custom.dll")),
            Some(CrashBlame::WindowerOrAshita)
        );
        assert_eq!(
            classify_module_blame("dsound.dll", None),
            Some(CrashBlame::Audio)
        );
        assert_eq!(
            classify_module_blame("xinput1_3.dll", None),
            Some(CrashBlame::Input)
        );
        assert_eq!(
            classify_module_blame("pol.exe", None),
            Some(CrashBlame::CrystalHost)
        );
        assert_eq!(classify_module_blame("ntdll.dll", None), None);
    }

    #[test]
    fn gnn_mem_exception_and_msvc_rtti_formatting_are_actionable() {
        assert_eq!(
            demangle_msvc_rtti_name(".?AVGnNMemException@@"),
            "GnNMemException"
        );
        assert_eq!(
            demangle_msvc_rtti_name(".?AVbad_alloc@std@@"),
            "std::bad_alloc"
        );

        let oom = format_gnn_mem_exception(&GnNMemExceptionInfo {
            flag: 0,
            requested_bytes: 65536,
            block_size: 4096,
        });
        assert!(oom.contains("GnNMemException"));
        assert!(oom.contains("pool block expansion failed"));
        assert!(oom.contains("requested=65536 B"));
        assert!(oom.contains("block=4096 B"));

        let sub_oom = format_gnn_mem_exception(&GnNMemExceptionInfo {
            flag: 1,
            requested_bytes: 128,
            block_size: 2048,
        });
        assert!(sub_oom.contains("sub-block allocation failed"));

        let healthy_va = format_va_space_summary(VaSpaceStats {
            total_free_mib: 1850,
            largest_contiguous_free_mib: 640,
        });
        assert!(!healthy_va.contains("LOW VA"));

        let frag_va = format_va_space_summary(VaSpaceStats {
            total_free_mib: 420,
            largest_contiguous_free_mib: 24,
        });
        assert!(frag_va.contains("LOW VA / FRAGMENTED"));
    }

    #[test]
    fn rolling_minidump_pruning_keeps_five_newest_dumps_and_leaves_other_files_intact() {
        let dir = std::env::temp_dir().join(format!("crystal-crash-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for i in 1..=8u64 {
            let name = format!("crystal-crash-{:011}-pid1000.dmp", 1_700_000_000 + i);
            std::fs::write(dir.join(name), b"MDMP").unwrap();
        }
        // Unrelated file in the same folder must never be deleted.
        let keep_note = dir.join("notes.txt");
        std::fs::write(&keep_note, b"keep").unwrap();

        prune_old_minidumps(&dir, MAX_ROLLING_MINIDUMPS);

        let mut remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        remaining.sort();

        assert_eq!(
            remaining,
            vec![
                "crystal-crash-01700000004-pid1000.dmp",
                "crystal-crash-01700000005-pid1000.dmp",
                "crystal-crash-01700000006-pid1000.dmp",
                "crystal-crash-01700000007-pid1000.dmp",
                "crystal-crash-01700000008-pid1000.dmp",
                "notes.txt",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
