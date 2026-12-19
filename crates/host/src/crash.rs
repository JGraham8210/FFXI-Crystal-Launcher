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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

#[cfg(windows)]
use std::sync::OnceLock;

/// Rolling maximum number of minidump files retained in the configured crash directory.
#[cfg(any(test, windows))]
pub const MAX_ROLLING_MINIDUMPS: usize = 5;

/// Standard minimal minidump (`MiniDumpNormal`).
#[cfg(any(test, windows))]
pub(crate) const MINIDUMP_NORMAL: u32 = 0x0000_0000;
/// Minidump with thread metadata (`MiniDumpWithThreadInfo` = `0x1000` ONLY — strictly excludes
/// `MiniDumpWithIndirectlyReferencedMemory` = `0x40` so heap/pointer-reachable secrets are not swept).
#[cfg(any(test, windows))]
pub(crate) const MINIDUMP_THREAD_INFO: u32 = 0x0000_1000;

const MAX_PRE_DUMP_SCRUBBERS: usize = 8;
static PRE_DUMP_SCRUBBERS: [AtomicUsize; MAX_PRE_DUMP_SCRUBBERS] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

static MINIDUMPS_ENABLED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_TEARDOWN: AtomicBool = AtomicBool::new(false);
static KEEP_SIGNED_IN_HINT: AtomicBool = AtomicBool::new(false);
#[cfg(all(windows, target_arch = "x86"))]
static WM_CLOSE_WATCHDOG_ARMED: AtomicBool = AtomicBool::new(false);
static CRASH_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

#[cfg(windows)]
type CrashCallback = Box<dyn Fn(&str, Option<&str>) + Send + Sync + 'static>;
#[cfg(windows)]
type ShutdownFaultCallback = Box<dyn Fn(&str) + Send + Sync + 'static>;

#[cfg(windows)]
type FnUnhandledExceptionFilter = unsafe extern "system" fn(
    *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32;

#[cfg(windows)]
static CRASH_CALLBACK: OnceLock<CrashCallback> = OnceLock::new();
#[cfg(windows)]
static SHUTDOWN_FAULT_CALLBACK: OnceLock<ShutdownFaultCallback> = OnceLock::new();
#[cfg(windows)]
static REPORTED: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static CHILD_UNHANDLED_FILTER: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(windows, target_arch = "x86"))]
static ORIG_SET_UNHANDLED_FILTER: AtomicUsize = AtomicUsize::new(0);

#[cfg(any(test, windows))]
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
#[cfg(any(test, windows))]
const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
#[cfg(any(test, windows))]
const MSVC_CPP_EH_CODE: u32 = 0xE06D_7363;
#[cfg(any(test, windows))]
const STATUS_STACK_OVERFLOW: u32 = 0xC000_00FD;
#[cfg(any(test, windows))]
const STATUS_HEAP_CORRUPTION: u32 = 0xC000_0374;

/// Fixed-capacity stack string builder implementing `fmt::Write` with zero heap allocation
/// so crash/shutdown exception filters never acquire the process heap lock or `LdrpLoaderLock`.
pub(crate) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    pub const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    #[cfg(any(test, windows))]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn push_str_trunc(&mut self, s: &str) {
        self.push_str_trunc_reserved(s, 0);
    }

    fn push_str_trunc_reserved(&mut self, s: &str, reserve_tail: usize) {
        let cap = N.saturating_sub(reserve_tail);
        let avail = cap.saturating_sub(self.len);
        if avail == 0 {
            return;
        }
        let mut take = s.len().min(avail);
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
    }

    /// Append `s` escaped for a JSON string literal (without surrounding quotes), reserving
    /// `reserve_tail` bytes so the caller's closing `"}` always fits and JSON stays valid.
    pub fn push_json_escaped_reserved(&mut self, s: &str, reserve_tail: usize) {
        let cap = N.saturating_sub(reserve_tail);
        for ch in s.chars() {
            let mut tmp = [0u8; 4];
            let chunk: &str = match ch {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                c if (c as u32) < 0x20 => " ",
                c => c.encode_utf8(&mut tmp),
            };
            if self.len.saturating_add(chunk.len()) > cap {
                break;
            }
            self.buf[self.len..self.len + chunk.len()].copy_from_slice(chunk.as_bytes());
            self.len += chunk.len();
        }
    }
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str_trunc(s);
        Ok(())
    }
}

/// True when the exception code indicates a compromised stack or process heap where heap
/// allocation, `GetModuleHandleExA` (`LdrpLoaderLock`), or `MiniDumpWriteDump` could deadlock.
#[cfg(any(test, windows))]
pub(crate) const fn is_heap_or_stack_unsafe_exception(code: u32) -> bool {
    matches!(code, STATUS_STACK_OVERFLOW | STATUS_HEAP_CORRUPTION)
}

/// Format a fatal fault code + instruction address into a fixed stack buffer with zero heap
/// allocations and zero `GetModuleHandleExA` (`LdrpLoaderLock`) calls.
#[cfg(any(test, windows))]
pub(crate) fn format_stack_fault_summary(
    buf: &mut StackBuf<256>,
    code: u32,
    addr: usize,
    av_info: Option<(usize, usize)>,
) {
    use std::fmt::Write as _;
    if code == 0 {
        let _ = buf.write_str("exception (no record)");
        return;
    }
    if code == STATUS_STACK_OVERFLOW {
        let _ = write!(
            buf,
            "[Blame: Unknown] Unhandled STATUS_STACK_OVERFLOW (0x{code:08X}) at 0x{addr:08X}"
        );
        return;
    }
    if code == STATUS_HEAP_CORRUPTION {
        let _ = write!(
            buf,
            "[Blame: Unknown] Unhandled STATUS_HEAP_CORRUPTION (0x{code:08X}) at 0x{addr:08X}"
        );
        return;
    }
    if let Some((op_code, target)) = av_info {
        let op = match op_code {
            0 => "read",
            1 => "write",
            8 => "exec",
            _ => "access",
        };
        let _ = write!(buf, "0x{code:08X} at 0x{addr:08X} ({op} 0x{target:08X})");
    } else {
        let _ = write!(buf, "0x{code:08X} at 0x{addr:08X}");
    }
}

/// Mark whether `pol.exe` is currently tearing down a live game session via graceful shutdown
/// (`HostCommand::Shutdown`/`SignOut`, `WM_CLOSE`, or unreattached IPC EOF). Secondary plugin
/// faults (e.g. Windower's `LuaCore.dll` worker thread racing `FFXiMain` heap decommit during
/// D3D12 teardown) are logged as warnings and exited cleanly with code `0` without touching heap
/// or `LdrpLoaderLock`, writing minidumps, or stalling in WER.
pub fn set_shutdown_teardown(active: bool) {
    SHUTDOWN_TEARDOWN.store(active, Ordering::Release);
}

/// Mirror the active `keep_signed_in` policy so `WM_CLOSE` knows whether `pol.exe` is exiting
/// permanently (safe to arm a bounded fallback watchdog) or returning to `SignedIn` idle.
pub fn set_keep_signed_in_hint(enabled: bool) {
    KEEP_SIGNED_IN_HINT.store(enabled, Ordering::Release);
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn reset_wm_close_watchdog() {
    WM_CLOSE_WATCHDOG_ARMED.store(false, Ordering::Release);
}

/// Arm a bounded 6 s fallback watchdog when the user closes the FFXI window via `WM_CLOSE`
/// (`X` / `Alt+F4`) and `Keep Signed In` is off, so a silent `_Thrd_join` teardown deadlock
/// never leaves `pol.exe` hanging indefinitely.
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn arm_wm_close_fallback_watchdog() {
    if KEEP_SIGNED_IN_HINT.load(Ordering::Acquire) {
        return;
    }
    if WM_CLOSE_WATCHDOG_ARMED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("crystal-wmclose-watchdog".into())
        .spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(6));
            if SHUTDOWN_TEARDOWN.load(Ordering::Acquire)
                && !KEEP_SIGNED_IN_HINT.load(Ordering::Acquire)
            {
                if REPORTED
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    if let Some(cb) = SHUTDOWN_FAULT_CALLBACK.get() {
                        cb("WM_CLOSE teardown timed out after 6s");
                    }
                } else {
                    unsafe {
                        windows_sys::Win32::System::Threading::Sleep(250);
                    }
                }
                crate::com::force_exit();
            }
        });
}

#[cfg(test)]
pub(crate) fn is_shutdown_teardown() -> bool {
    SHUTDOWN_TEARDOWN.load(Ordering::Acquire)
}

/// Only chain a child DLL's `SetUnhandledExceptionFilter` for MSVC C++ exceptions (`0xE06D_7363`)
/// when the filter address still resolves to a mapped module.
#[cfg(any(test, windows))]
pub(crate) const fn should_chain_child_filter(
    exc_code: u32,
    child_addr: usize,
    our_addr: usize,
    child_module_mapped: bool,
) -> bool {
    exc_code == MSVC_CPP_EH_CODE
        && child_addr != 0
        && child_addr != our_addr
        && child_module_mapped
}

/// Normalize `EXCEPTION_CONTINUE_SEARCH` (`0`) to `EXCEPTION_EXECUTE_HANDLER` (`1`) so child
/// exception filters (such as `FFXiMain!TopLevelExceptionFilter`) never stall crashes in
/// `WerFault.exe`.
#[cfg(any(test, windows))]
pub(crate) const fn normalize_filter_disposition(raw: i32) -> i32 {
    if raw == EXCEPTION_CONTINUE_SEARCH {
        EXCEPTION_EXECUTE_HANDLER
    } else {
        raw
    }
}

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

#[cfg(test)]
pub(crate) fn is_minidumps_enabled() -> bool {
    MINIDUMPS_ENABLED.load(Ordering::Acquire)
}

/// Register a non-blocking, zero-allocation secret scrubber invoked immediately before
/// `MiniDumpWriteDump` captures process memory.
pub fn register_pre_dump_scrubber(scrubber: fn()) {
    let addr = scrubber as *const () as usize;
    if addr == 0 {
        return;
    }
    for slot in &PRE_DUMP_SCRUBBERS {
        let cur = slot.load(Ordering::Acquire);
        if cur == addr {
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, addr, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return;
        }
    }
}

/// Invoke all registered secret scrubbers before writing a minidump.
#[cfg(any(test, windows))]
pub(crate) fn run_pre_dump_scrubbers() {
    for slot in &PRE_DUMP_SCRUBBERS {
        let addr = slot.load(Ordering::Acquire);
        if addr != 0 {
            let f: fn() = unsafe { std::mem::transmute(addr) };
            f();
        }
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

/// Install the process-wide unhandled exception filter receiving `(summary, optional_minidump_path)`
/// for live-session crashes and `summary` for suppressed shutdown-teardown faults.
pub fn install_crash_handler_with_dump<F, G>(on_crash: F, on_shutdown_fault: G)
where
    F: Fn(&str, Option<&str>) + Send + Sync + 'static,
    G: Fn(&str) + Send + Sync + 'static,
{
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter;
        let _ = CRASH_CALLBACK.set(Box::new(on_crash));
        let _ = SHUTDOWN_FAULT_CALLBACK.set(Box::new(on_shutdown_fault));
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
        let _ = (on_crash, on_shutdown_fault);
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

/// Clear `CHILD_UNHANDLED_FILTER` if its target module has just been unloaded via `FreeLibrary`.
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) unsafe fn clear_child_unhandled_filter_if_unmapped() {
    let child_addr = CHILD_UNHANDLED_FILTER.load(Ordering::Acquire);
    if child_addr == 0 {
        return;
    }
    if unsafe { crate::win32_util::win::module_from_address(child_addr) }.is_null() {
        let _ = CHILD_UNHANDLED_FILTER.compare_exchange(
            child_addr,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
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
    use crate::win32_util::win::{path_to_wide_nul, resolve_system_proc, OwnerOnlySecurity};
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, SetEndOfFile, SetFilePointer, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
    };

    if !MINIDUMPS_ENABLED.load(Ordering::Acquire) {
        return None;
    }
    // Scrub in-process secret tokens strictly BEFORE `MiniDumpWriteDump` captures memory.
    run_pre_dump_scrubbers();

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

    unsafe {
        let p_write = resolve_system_proc(c"dbghelp.dll", c"MiniDumpWriteDump")?;
        let write_dump: FnMiniDumpWriteDump = std::mem::transmute(p_write);
        let owner_sec = OwnerOnlySecurity::current_user()?;
        let file = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            0,
            owner_sec.as_ptr(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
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
        for (attempt, flags) in [MINIDUMP_THREAD_INFO, MINIDUMP_NORMAL].into_iter().enumerate() {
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
unsafe fn extract_exception_basics(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> (u32, usize, Option<(usize, usize)>) {
    unsafe {
        if info.is_null() || (*info).ExceptionRecord.is_null() {
            return (0, 0, None);
        }
        let rec = &*(*info).ExceptionRecord;
        let code = rec.ExceptionCode as u32;
        let addr = rec.ExceptionAddress as usize;
        let av_info = if code == 0xC000_0005 && rec.NumberParameters >= 2 {
            Some((rec.ExceptionInformation[0], rec.ExceptionInformation[1]))
        } else {
            None
        };
        (code, addr, av_info)
    }
}

#[cfg(windows)]
fn emit_once(info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS) {
    let (exc_code, exc_addr, av_info) = unsafe { extract_exception_basics(info) };
    if exc_code == 0 || !is_fatal_exception_code(exc_code) {
        return;
    }
    if REPORTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        // On stack overflow (0xC00000FD) or heap corruption (0xC0000374), format strictly into a
        // fixed stack buffer without touching heap allocations, `GetModuleHandleExA`
        // (`LdrpLoaderLock`), or `dbghelp.dll` so IPC reporting cannot deadlock or double-fault.
        if is_heap_or_stack_unsafe_exception(exc_code) {
            let mut stack_buf = StackBuf::<256>::new();
            format_stack_fault_summary(&mut stack_buf, exc_code, exc_addr, av_info);
            if let Some(cb) = CRASH_CALLBACK.get() {
                cb(stack_buf.as_str(), None);
            }
        } else {
            let summary = unsafe { format_exception_summary(info) };
            let dump_path = unsafe { maybe_write_minidump(info) };
            if let Some(cb) = CRASH_CALLBACK.get() {
                cb(&summary, dump_path.as_deref());
            }
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn unhandled_filter(
    info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32 {
    let (exc_code, exc_addr, av_info) = unsafe { extract_exception_basics(info) };

    if SHUTDOWN_TEARDOWN.load(Ordering::Acquire) {
        if exc_code == 0 || is_fatal_exception_code(exc_code) {
            if REPORTED
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let mut stack_buf = StackBuf::<256>::new();
                format_stack_fault_summary(&mut stack_buf, exc_code, exc_addr, av_info);
                if let Some(cb) = SHUTDOWN_FAULT_CALLBACK.get() {
                    cb(stack_buf.as_str());
                }
            } else {
                // Give the winning fault thread a short window to flush `Exited { code: 0 }` over
                // IPC before terminating the process.
                unsafe {
                    windows_sys::Win32::System::Threading::Sleep(250);
                }
            }
            crate::com::force_exit();
        }
        return EXCEPTION_EXECUTE_HANDLER;
    }

    emit_once(info);
    let child_addr = CHILD_UNHANDLED_FILTER.load(Ordering::Acquire);
    let our_addr = unhandled_filter as *const () as usize;
    if exc_code == MSVC_CPP_EH_CODE && child_addr != 0 && child_addr != our_addr {
        let mapped =
            !unsafe { crate::win32_util::win::module_from_address(child_addr) }.is_null();
        if should_chain_child_filter(exc_code, child_addr, our_addr, mapped) {
            unsafe {
                let child_fn: FnUnhandledExceptionFilter = std::mem::transmute(child_addr);
                return normalize_filter_disposition(child_fn(info));
            }
        }
    }
    // EXCEPTION_EXECUTE_HANDLER (1) — exit after notifying supervisor (never stall in WerFault.exe).
    EXCEPTION_EXECUTE_HANDLER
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
    fn child_filter_chaining_requires_cpp_eh_and_mapped_module_and_normalizes_zero() {
        let our = 0x0040_1000;
        let child = 0x1005_2000;
        // Only chain for MSVC C++ EH (0xE06D7363) when child is distinct and mapped.
        assert!(should_chain_child_filter(0xE06D_7363, child, our, true));
        assert!(!should_chain_child_filter(0xC000_0005, child, our, true));
        assert!(!should_chain_child_filter(0xE06D_7363, child, our, false));
        assert!(!should_chain_child_filter(0xE06D_7363, 0, our, true));
        assert!(!should_chain_child_filter(0xE06D_7363, our, our, true));

        // Never return EXCEPTION_CONTINUE_SEARCH (0) to trigger WerFault.exe.
        assert_eq!(normalize_filter_disposition(0), 1);
        assert_eq!(normalize_filter_disposition(1), 1);
        assert_eq!(normalize_filter_disposition(-1), -1);

        set_shutdown_teardown(true);
        assert!(is_shutdown_teardown());
        set_shutdown_teardown(false);
        assert!(!is_shutdown_teardown());

        assert!(is_heap_or_stack_unsafe_exception(STATUS_HEAP_CORRUPTION));
        assert!(is_heap_or_stack_unsafe_exception(STATUS_STACK_OVERFLOW));
        assert!(!is_heap_or_stack_unsafe_exception(0xC000_0005));

        let mut heap_buf = StackBuf::<256>::new();
        format_stack_fault_summary(&mut heap_buf, STATUS_HEAP_CORRUPTION, 0x7712_3456, None);
        assert!(heap_buf.as_str().contains("STATUS_HEAP_CORRUPTION"));
        assert!(heap_buf.as_str().contains("0x77123456"));

        let mut av_buf = StackBuf::<256>::new();
        format_stack_fault_summary(&mut av_buf, 0xC000_0005, 0x1008_2B2F, Some((0, 0x330A_0091)));
        assert_eq!(
            av_buf.as_str(),
            "0xC0000005 at 0x10082B2F (read 0x330A0091)"
        );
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

    #[test]
    fn minidump_flags_exclude_indirectly_referenced_memory_and_pre_dump_scrubbers_run() {
        const MINI_DUMP_WITH_INDIRECTLY_REFERENCED_MEMORY: u32 = 0x0000_0040;
        assert_eq!(MINIDUMP_THREAD_INFO, 0x0000_1000);
        assert_eq!(MINIDUMP_THREAD_INFO & MINI_DUMP_WITH_INDIRECTLY_REFERENCED_MEMORY, 0);
        assert_eq!(MINIDUMP_NORMAL, 0);

        static SCRUB_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn test_scrubber() {
            SCRUB_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        // Duplicate registration must deduplicate cleanly.
        register_pre_dump_scrubber(test_scrubber);
        register_pre_dump_scrubber(test_scrubber);
        let before = SCRUB_CALLS.load(Ordering::SeqCst);
        run_pre_dump_scrubbers();
        assert_eq!(SCRUB_CALLS.load(Ordering::SeqCst), before + 1);
    }
}
