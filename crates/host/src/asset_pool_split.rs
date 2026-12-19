//! Split-pool `GnN::MemManager::Init` trampoline (`< 0x8000_0000` game-object pools + high-VA
//! Class-0 asset pool) and optional process-wide `< 2 GiB` VA guard for signed-32-bit tools.
//!
//! RE ground truth (`FFXiMain.dll` `sub_10029290` / `sub_10029260`):
//! - `sub_10029290` (`char __thiscall GnN::MemManager::Init(u32* this)`) allocates Class 0
//!   (textures/models/zones) + Classes 1/5/4/6 (`26 MiB + 8 KiB`, where Class 4 = 16 MiB C++
//!   `operator new` game objects) and initializes all 5 via independent `cdecl` wrappers taking
//!   `(base, usable_size)`.
//! - `sub_10029260` (`~MemManager`) only calls `free(*(this + 3))` if non-null; nothing else in
//!   `FFXiMain.dll` reads `*(this + 2)` or `*(this + 3)`.
//! - Splitting Classes 1/5/4/6 below `0x8000_0000` while preferring `>= 0x8000_0000` for Class 0
//!   keeps every `GnN` `operator new` object pointer positive signed `i32` AND leaves maximum
//!   `< 2 GiB` VA free for `FFXiMain`'s CRT heap, Windower, and LuaCore.

use crystal_ipc::AssetPoolSize;

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const MIB: u32 = 1024 * 1024;
/// Combined byte size of `GnN` Classes 1 (10 MiB), 5 (4 KiB), 4 (16 MiB), and 6 (4 KiB).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const OTHER_POOLS_BYTES: u32 = 26 * MIB + 8192;
/// Signed 32-bit boundary (`2 GiB`); addresses below this have bit 31 clear (`i32 >= 0`).
pub const LOW_VA_LIMIT: u32 = 0x8000_0000;
/// Start of the `< 2 GiB` VA guard reservation (64 KiB guard margin below `0x8000_0000`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const LOW_VA_GUARD_START: u64 = 0x7FFF_0000;
/// Upper bound of the `< 2 GiB` VA guard reservation walk in 32-bit LAA processes.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const LOW_VA_GUARD_END: u64 = 0xFFFF_0000;
/// Windows `VirtualAlloc` reservation granularity (64 KiB).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const ALLOC_GRANULARITY: u64 = 0x0001_0000;
/// First 5 bytes of stock `sub_10029290` (`sub esp, 0x20; push esi; push edi`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const ORIG_ENTRY_BYTES: [u8; 5] = [0x83, 0xEC, 0x20, 0x56, 0x57];

/// Live verification outcome reported once after `FFXiMain` runs `GnN::MemManager::Init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolVerification {
    pub requested: AssetPoolSize,
    pub measured_bytes: u32,
    pub measured_mib: u16,
    pub verified: bool,
    pub class0_start_va: u32,
    pub class0_end_va: u32,
    pub class1_start_va: u32,
    pub class4_start_va: u32,
    pub class4_end_va: u32,
    pub class6_end_va: u32,
    pub split_active: bool,
    pub low_va_fallback: bool,
}

impl PoolVerification {
    /// True when `GnN` Classes 1/4/5/6 (notably Class 4 C++ `operator new` game objects) all
    /// live strictly below `0x8000_0000` (signed positive `Int32` for external 32-bit tools).
    pub const fn object_pools_below_2gb(&self) -> bool {
        self.class1_start_va != 0
            && self.class4_start_va != 0
            && self.class1_start_va < LOW_VA_LIMIT
            && self.class4_start_va < LOW_VA_LIMIT
            && self.class4_end_va <= LOW_VA_LIMIT
            && self.class6_end_va <= LOW_VA_LIMIT
    }
}

/// Exact `(base, usable_bytes)` parameters passed to `FFXiMain.dll`'s 5 `cdecl` pool wrappers.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitPoolLayout {
    pub class0_base: u32,
    pub class0_usable: u32,
    pub class1_base: u32,
    pub class1_usable: u32,
    pub class5_base: u32,
    pub class5_usable: u32,
    pub class4_base: u32,
    pub class4_usable: u32,
    pub class6_base: u32,
    pub class6_usable: u32,
}

/// Compute exact wrapper call arguments matching `sub_10029290` (`FFXiMain.fixed.dll.c:31933-31937`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn compute_split_layout(
    class0_base: u32,
    class0_bytes: u32,
    low_base: u32,
) -> SplitPoolLayout {
    let c0_aligned = (class0_base.wrapping_add(15)) & !0xF;
    let low_aligned = (low_base.wrapping_add(15)) & !0xF;
    SplitPoolLayout {
        class0_base: c0_aligned,
        class0_usable: class0_bytes.saturating_sub(128),
        class1_base: low_aligned,
        class1_usable: 10 * MIB - 128,
        class5_base: low_aligned.wrapping_add(10 * MIB),
        class5_usable: 4096 - 128,
        class4_base: low_aligned.wrapping_add(10 * MIB + 4096),
        class4_usable: 16 * MIB - 128,
        class6_base: low_aligned.wrapping_add(26 * MIB + 4096),
        class6_usable: 4096 - 128,
    }
}

/// Clamp `Mb512`/`Gb1` down to `Mb384` when the hard `< 2 GiB` VA guard is enabled so the
/// single-block pool fits comfortably below `0x8000_0000`. Returns `(effective, was_clamped)`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn effective_pool_for_low_va_compat(
    requested: AssetPoolSize,
    low_va_compat: bool,
) -> (AssetPoolSize, bool) {
    if low_va_compat && matches!(requested, AssetPoolSize::Mb512 | AssetPoolSize::Gb1) {
        (AssetPoolSize::Mb384, true)
    } else {
        (requested, false)
    }
}

/// True when `GnN::MemManager::Init` should use the split-pool trampoline instead of the
/// single-block 10-byte immediate patch.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn is_split_pool_mode(effective: AssetPoolSize, low_va_compat: bool) -> bool {
    effective.is_extended() && !low_va_compat
}

/// Encode a 5-byte 32-bit x86 near relative jump (`E9 <rel32>`) from `from_addr` to `to_addr`.
///
/// In 32-bit mode, `EIP = (from + 5 + rel32) mod 2^32`, so wrapping 32-bit displacement reaches
/// the entire 4 GiB `/LARGEADDRESSAWARE` address space (including `>= 2 GiB` spans).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn encode_jmp_rel32(from_addr: usize, to_addr: usize) -> Option<[u8; 5]> {
    let from = u32::try_from(from_addr).ok()?;
    let to = u32::try_from(to_addr).ok()?;
    let next_ip = from.checked_add(5)?;
    let disp = to.wrapping_sub(next_ip) as i32;
    let mut out = [0u8; 5];
    out[0] = 0xE9;
    out[1..5].copy_from_slice(&disp.to_le_bytes());
    Some(out)
}

/// Decode a 5-byte 32-bit x86 `E9 <rel32>` jump at `from_addr` back into its target VA.
#[cfg(test)]
pub fn decode_jmp_rel32(from_addr: usize, bytes: &[u8; 5]) -> Option<usize> {
    if bytes[0] != 0xE9 {
        return None;
    }
    let from = u32::try_from(from_addr).ok()?;
    let next_ip = from.checked_add(5)?;
    let rel32 = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    Some(next_ip.wrapping_add_signed(rel32) as usize)
}

/// Round `addr` up to the next 64 KiB Windows `VirtualAlloc` reservation granularity boundary.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn align_up_64k(addr: u64) -> Option<u64> {
    match addr.checked_add(ALLOC_GRANULARITY - 1) {
        Some(v) => Some(v & !(ALLOC_GRANULARITY - 1)),
        None => None,
    }
}

/// Round `addr` down to a 64 KiB boundary.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn align_down_64k(addr: u64) -> u64 {
    addr & !(ALLOC_GRANULARITY - 1)
}

/// Pick a 64 KiB-aligned candidate address inside `(reg_start, reg_end)` clamped to
/// `[min_va, max_va)` that can hold `size` bytes. When `top_down` is true, places the block at
/// the highest 64 KiB boundary in the region so lower VA stays unfragmented.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn fit_aligned_region(
    reg_start: u64,
    reg_end: u64,
    size: u64,
    min_va: u64,
    max_va: u64,
    top_down: bool,
) -> Option<u32> {
    if size == 0 || reg_end <= reg_start {
        return None;
    }
    let aligned_start = align_up_64k(reg_start.max(min_va))?;
    let clamped_end = reg_end.min(max_va);
    if clamped_end <= aligned_start || clamped_end - aligned_start < size {
        return None;
    }
    let chosen = if top_down {
        align_down_64k(clamped_end - size).max(aligned_start)
    } else {
        aligned_start
    };
    (chosen.checked_add(size)? <= clamped_end)
        .then(|| u32::try_from(chosen).ok())
        .flatten()
}

/// Summary returned by [`win32::arm_low_va_compat_guard`].
#[cfg(all(windows, target_arch = "x86"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowVaGuardStats {
    pub reserved_bytes: u64,
    pub regions: u32,
    pub already_armed: bool,
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) mod win32 {
    use super::*;
    use crate::win32_util::x86::{GetSystemInfo, RawSystemInfo};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{FlushInstructionCache, ReadProcessMemory},
        LibraryLoader::{
            GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        },
        Memory::{
            VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
            MEM_COMMIT, MEM_FREE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS,
            PAGE_READWRITE,
        },
        Threading::GetCurrentProcess,
    };

    #[derive(Debug, Clone, Copy)]
    struct SplitRuntimeConfig {
        target: AssetPoolSize,
        wrappers: [usize; 5],
    }

    #[derive(Debug, Clone, Copy)]
    struct InstalledTrampoline {
        module_base: usize,
        init_va: usize,
        orig_bytes: [u8; 5],
        jmp_bytes: [u8; 5],
    }

    #[derive(Debug, Clone, Copy)]
    struct SplitAllocs {
        class0_ptr: usize,
        low_ptr: usize,
        low_va_fallback: bool,
    }

    static LOW_VA_GUARD_ARMED: AtomicBool = AtomicBool::new(false);
    static SPLIT_INIT_COMPLETE: AtomicBool = AtomicBool::new(false);
    static ACTIVE_SPLIT_CFG: Mutex<Option<SplitRuntimeConfig>> = Mutex::new(None);
    static INSTALLED_TRAMPOLINE: Mutex<Option<InstalledTrampoline>> = Mutex::new(None);
    static SPLIT_ALLOCS: Mutex<Option<SplitAllocs>> = Mutex::new(None);

    /// True once [`split_mem_manager_init`] has finished invoking all 5 pool wrappers for this
    /// session (`Release`/`Acquire` fence guarding `globals[0..10]` against torn telemetry reads).
    pub(crate) fn is_split_init_complete() -> bool {
        SPLIT_INIT_COMPLETE.load(Ordering::Acquire)
    }

    /// Reset the split-pool initialization completion fence before entering `GameStart` or on teardown.
    pub(crate) fn reset_split_init_complete() {
        SPLIT_INIT_COMPLETE.store(false, Ordering::Release);
    }

    fn max_app_va() -> u64 {
        unsafe {
            let mut info: RawSystemInfo = std::mem::zeroed();
            GetSystemInfo(&mut info);
            let max = info.max_app_addr as usize as u64;
            if max > 0x0001_0000 {
                max.saturating_add(1).min(LOW_VA_GUARD_END)
            } else {
                LOW_VA_GUARD_END
            }
        }
    }

    /// Walk `MEM_FREE` virtual memory regions within `[start, limit)`. Stops early if `visit` returns `true`.
    unsafe fn walk_free_regions(start: u64, limit: u64, mut visit: impl FnMut(u64, u64) -> bool) {
        let mut cur = start;
        unsafe {
            while cur < limit {
                let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let got = VirtualQuery(
                    cur as usize as *const c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );
                if got == 0 || mbi.RegionSize == 0 {
                    break;
                }
                let reg_start = mbi.BaseAddress as usize as u64;
                let reg_end = reg_start.saturating_add(mbi.RegionSize as u64);
                if mbi.State == MEM_FREE && visit(cur.max(reg_start), reg_end.min(limit)) {
                    break;
                }
                if reg_end <= cur {
                    break;
                }
                cur = reg_end;
            }
        }
    }

    /// Reserve all free virtual address space in `0x7FFF_0000..0xFFFF_0000` with `MEM_RESERVE` +
    /// `PAGE_NOACCESS` (0 RAM commit cost), guaranteeing zero allocations `>= 0x8000_0000`
    /// process-wide for signed-32-bit external tools. Idempotent once per host process.
    pub(crate) fn arm_low_va_compat_guard() -> LowVaGuardStats {
        if LOW_VA_GUARD_ARMED.swap(true, Ordering::AcqRel) {
            return LowVaGuardStats { reserved_bytes: 0, regions: 0, already_armed: true };
        }
        let limit = max_app_va();
        let (mut reserved_bytes, mut regions) = (0u64, 0u32);
        unsafe {
            walk_free_regions(LOW_VA_GUARD_START, limit, |reg_start, reg_end| {
                if let Some(start) = align_up_64k(reg_start) {
                    let end = reg_end & !0xFFF;
                    if end > start {
                        let size = (end - start) as usize;
                        if !VirtualAlloc(
                            start as usize as *const c_void,
                            size,
                            MEM_RESERVE,
                            PAGE_NOACCESS,
                        )
                        .is_null()
                        {
                            reserved_bytes = reserved_bytes.saturating_add(size as u64);
                            regions = regions.saturating_add(1);
                        }
                    }
                }
                false
            });
        }
        LowVaGuardStats { reserved_bytes, regions, already_armed: false }
    }

    /// True if the active split-pool allocation had to fall back off the `< 2 GiB` low slab.
    pub(crate) fn split_used_low_va_fallback() -> bool {
        SPLIT_ALLOCS.lock().ok().and_then(|g| *g).is_some_and(|a| a.low_va_fallback)
    }

    /// Commit `size` bytes strictly below `0x7FFF_0000` (preferring the highest fitting hole to
    /// leave low CRT heap unfragmented, with a bottom-up retry on race).
    unsafe fn alloc_below_2gb(size: usize) -> *mut c_void {
        if size == 0 {
            return std::ptr::null_mut();
        }
        let size_u64 = size as u64;
        let mut best_high: Option<u32> = None;
        unsafe {
            walk_free_regions(0x0001_0000, LOW_VA_GUARD_START, |s, e| {
                if let Some(c) = fit_aligned_region(s, e, size_u64, 0x0001_0000, LOW_VA_GUARD_START, true) {
                    best_high = Some(c);
                }
                false
            });
            if let Some(addr) = best_high {
                let p = VirtualAlloc(addr as usize as *const c_void, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if !p.is_null() {
                    return p;
                }
            }
            let mut found = std::ptr::null_mut();
            walk_free_regions(0x0001_0000, LOW_VA_GUARD_START, |s, e| {
                if let Some(c) = fit_aligned_region(s, e, size_u64, 0x0001_0000, LOW_VA_GUARD_START, false) {
                    let p = VirtualAlloc(c as usize as *const c_void, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if !p.is_null() {
                        found = p;
                        return true;
                    }
                }
                false
            });
            found
        }
    }

    /// Commit `size` bytes preferring free regions `>= 0x8000_0000` first, falling back to OS default.
    unsafe fn alloc_prefer_high_va(size: usize) -> *mut c_void {
        if size == 0 {
            return std::ptr::null_mut();
        }
        let size_u64 = size as u64;
        let limit = max_app_va();
        let mut found = std::ptr::null_mut();
        unsafe {
            walk_free_regions(LOW_VA_LIMIT as u64, limit, |s, e| {
                if let Some(c) = fit_aligned_region(s, e, size_u64, LOW_VA_LIMIT as u64, limit, false) {
                    let p = VirtualAlloc(c as usize as *const c_void, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if !p.is_null() {
                        found = p;
                        return true;
                    }
                }
                false
            });
            if !found.is_null() {
                return found;
            }
            VirtualAlloc(std::ptr::null(), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        }
    }

    unsafe fn free_split_allocs() {
        if let Some(allocs) = SPLIT_ALLOCS.lock().ok().and_then(|mut g| g.take()) {
            unsafe {
                if allocs.class0_ptr != 0 {
                    let _ = VirtualFree(allocs.class0_ptr as *mut c_void, 0, MEM_RELEASE);
                }
                if allocs.low_ptr != 0 {
                    let _ = VirtualFree(allocs.low_ptr as *mut c_void, 0, MEM_RELEASE);
                }
            }
        }
    }

    /// Replacement for `GnN::MemManager::Init` (`char __thiscall sub_10029290(u32* this)`).
    unsafe extern "thiscall" fn split_mem_manager_init(this: *mut u32) -> u8 {
        if this.is_null() {
            return 0;
        }
        let Some(cfg) = ACTIVE_SPLIT_CFG.lock().ok().and_then(|g| *g) else {
            return 0;
        };
        SPLIT_INIT_COMPLETE.store(false, Ordering::Release);
        unsafe { free_split_allocs() };

        let target_bytes = cfg.target.target_mib() * MIB;
        let (mut low_va_fallback, mut alloc_class0, mut alloc_low) = (false, 0usize, 0usize);
        let (mut class0_base, mut class0_bytes, mut low_base) = (0u32, 0u32, 0u32);

        let low_ptr = unsafe { alloc_below_2gb(OTHER_POOLS_BYTES as usize) };
        if !low_ptr.is_null() {
            alloc_low = low_ptr as usize;
            low_base = low_ptr as u32;
            let candidates: &[u32] = if target_bytes > 192 * MIB {
                &[target_bytes, 192 * MIB, 64 * MIB]
            } else {
                &[target_bytes, 64 * MIB]
            };
            for &bytes in candidates {
                let ptr = unsafe { alloc_prefer_high_va(bytes as usize) };
                if !ptr.is_null() {
                    alloc_class0 = ptr as usize;
                    class0_base = ptr as u32;
                    class0_bytes = bytes;
                    break;
                }
            }
        }

        // Safety fallback: release any partial split alloc and fall back to single-block 192/64 MiB.
        if class0_base == 0 || low_base == 0 {
            unsafe {
                if alloc_class0 != 0 {
                    let _ = VirtualFree(alloc_class0 as *mut c_void, 0, MEM_RELEASE);
                    alloc_class0 = 0;
                }
                if alloc_low != 0 {
                    let _ = VirtualFree(alloc_low as *mut c_void, 0, MEM_RELEASE);
                    alloc_low = 0;
                }
            }
            low_va_fallback = true;
            for &bytes in &[192 * MIB, 64 * MIB] {
                let total = (bytes + OTHER_POOLS_BYTES) as usize;
                let mut ptr = unsafe { alloc_below_2gb(total) };
                if ptr.is_null() {
                    ptr = unsafe { VirtualAlloc(std::ptr::null(), total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
                }
                if !ptr.is_null() {
                    alloc_class0 = ptr as usize;
                    class0_base = ptr as u32;
                    class0_bytes = bytes;
                    low_base = class0_base.wrapping_add(bytes);
                    break;
                }
            }
        }
        if class0_base == 0 || low_base == 0 {
            return 0;
        }

        unsafe {
            this.add(1).write(256);
            this.add(2).write(class0_base);
            this.add(3).write(0); // `~MemManager` safely skips `free(NULL)`
        }
        if let Ok(mut slot) = SPLIT_ALLOCS.lock() {
            *slot = Some(SplitAllocs { class0_ptr: alloc_class0, low_ptr: alloc_low, low_va_fallback });
        }

        let layout = compute_split_layout(class0_base, class0_bytes, low_base);
        let calls = [
            (cfg.wrappers[0], layout.class0_base, layout.class0_usable),
            (cfg.wrappers[1], layout.class1_base, layout.class1_usable),
            (cfg.wrappers[2], layout.class5_base, layout.class5_usable),
            (cfg.wrappers[3], layout.class4_base, layout.class4_usable),
            (cfg.wrappers[4], layout.class6_base, layout.class6_usable),
        ];
        unsafe {
            for (fn_va, base, usable) in calls {
                let f: unsafe extern "C" fn(u32, u32) = std::mem::transmute(fn_va);
                f(base, usable);
            }
        }
        SPLIT_INIT_COMPLETE.store(true, Ordering::Release);
        1
    }

    pub(crate) fn read_slice<T: Copy>(address: usize, out: &mut [T]) -> bool {
        let size = std::mem::size_of_val(out);
        let mut done = 0usize;
        unsafe {
            ReadProcessMemory(GetCurrentProcess(), address as *const c_void, out.as_mut_ptr().cast(), size, &mut done) != 0
                && done == size
        }
    }

    pub(crate) fn read_val<T: Copy>(address: usize) -> Option<T> {
        let mut val = std::mem::MaybeUninit::<T>::uninit();
        let size = std::mem::size_of::<T>();
        let mut done = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                address as *const c_void,
                val.as_mut_ptr().cast::<c_void>(),
                size,
                &mut done,
            ) != 0
                && done == size
        };
        ok.then(|| unsafe { val.assume_init() })
    }

    /// Safely overwrite `N` code bytes at `addr` with rollback on verify failure,
    /// flushing the instruction cache and restoring page protection.
    pub(crate) fn write_verified_code<const N: usize>(
        addr: usize,
        before: &[u8; N],
        after: &[u8; N],
    ) -> bool {
        let (mut old_prot, mut ignored) = (0u32, 0u32);
        unsafe {
            if VirtualProtect(addr as *const c_void, N, PAGE_EXECUTE_READWRITE, &mut old_prot) == 0 {
                return false;
            }
            std::ptr::copy_nonoverlapping(after.as_ptr(), addr as *mut u8, N);
            let verified = read_val::<[u8; N]>(addr) == Some(*after);
            if !verified {
                std::ptr::copy_nonoverlapping(before.as_ptr(), addr as *mut u8, N);
            }
            let flushed = FlushInstructionCache(GetCurrentProcess(), addr as *const c_void, N) != 0;
            let restored = VirtualProtect(addr as *const c_void, N, old_prot, &mut ignored) != 0;
            verified && flushed && restored
        }
    }

    fn module_still_mapped_at(base: usize) -> bool {
        if base == 0 {
            return false;
        }
        let mut check: *mut c_void = std::ptr::null_mut();
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                base as *const u16,
                &mut check,
            ) != 0
                && check as usize == base
        }
    }

    /// Install the 5-byte `E9 <rel32>` trampoline at `init_va` pointing to [`split_mem_manager_init`].
    pub(crate) fn install_trampoline(
        module_base: usize,
        init_va: usize,
        target: AssetPoolSize,
        wrappers: [usize; 5],
    ) -> Result<(), String> {
        let orig = read_val::<[u8; 5]>(init_va)
            .ok_or_else(|| "cannot read GnN::MemManager::Init entry bytes".to_string())?;
        if orig != ORIG_ENTRY_BYTES {
            return Err("unexpected GnN::MemManager::Init entry prologue".into());
        }
        let jmp = encode_jmp_rel32(init_va, split_mem_manager_init as *const () as usize)
            .ok_or_else(|| "split-pool trampoline jump out of 32-bit range".to_string())?;
        reset_split_init_complete();
        if let Ok(mut cfg) = ACTIVE_SPLIT_CFG.lock() {
            *cfg = Some(SplitRuntimeConfig { target, wrappers });
        }
        if !write_verified_code(init_va, &orig, &jmp) {
            if let Ok(mut cfg) = ACTIVE_SPLIT_CFG.lock() {
                *cfg = None;
            }
            return Err("failed to install split-pool trampoline at GnN::MemManager::Init".into());
        }
        if let Ok(mut slot) = INSTALLED_TRAMPOLINE.lock() {
            *slot = Some(InstalledTrampoline { module_base, init_va, orig_bytes: orig, jmp_bytes: jmp });
        }
        Ok(())
    }

    /// Restore the saved 5-byte entry prologue if a split-pool trampoline is currently installed.
    pub(crate) fn restore_trampoline_if_installed(module_base: usize) {
        let taken = INSTALLED_TRAMPOLINE.lock().ok().and_then(|mut g| {
            let matches = (*g).is_some_and(|t| module_base == 0 || t.module_base == module_base);
            if matches { g.take() } else { None }
        });
        if let Some(t) = taken
            && module_still_mapped_at(t.module_base)
            && read_val::<[u8; 5]>(t.init_va) == Some(t.jmp_bytes)
        {
            let _ = write_verified_code(t.init_va, &t.jmp_bytes, &t.orig_bytes);
        }
    }

    /// Teardown invoked from `SessionAssetPoolGuard::drop` after `GameStart` returns.
    pub(crate) fn cleanup_session() {
        reset_split_init_complete();
        restore_trampoline_if_installed(0);
        if let Ok(mut cfg) = ACTIVE_SPLIT_CFG.lock() {
            *cfg = None;
        }
        unsafe { free_split_allocs() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_layout_matches_ffxi_memmanager_init_exact_byte_offsets() {
        let low_base = 0x7E00_0000u32;
        let layout = compute_split_layout(0x9000_0000, AssetPoolSize::Gb1.target_mib() * MIB, low_base);
        assert_eq!(layout.class0_base, 0x9000_0000);
        assert_eq!(layout.class0_usable, 1024 * MIB - 128);
        assert_eq!(layout.class1_base, low_base);
        assert_eq!(layout.class1_usable, 10_485_632);
        assert_eq!(layout.class5_base, low_base + 10_485_760);
        assert_eq!(layout.class5_usable, 3_968);
        assert_eq!(layout.class4_base, low_base + 10_489_856);
        assert_eq!(layout.class4_usable, 16_777_088);
        assert_eq!(layout.class6_base, low_base + 27_267_072);
        assert_eq!(layout.class6_usable, 3_968);
        assert_eq!(layout.class6_base + 4096 - low_base, OTHER_POOLS_BYTES);
        assert!(layout.class6_base + 4096 <= LOW_VA_LIMIT);

        let unaligned = compute_split_layout(0x8000_0003, 512 * MIB, 0x4000_0001);
        assert_eq!((unaligned.class0_base, unaligned.class1_base), (0x8000_0010, 0x4000_0010));
    }

    #[test]
    fn trampoline_encode_decode_roundtrips_positive_negative_and_laa_wrapping_spans() {
        let from = 0x1002_9290usize;
        for target in [0x1045_1234usize, 0x0041_2340usize] {
            let jmp = encode_jmp_rel32(from, target).expect("rel32");
            assert_eq!(jmp[0], 0xE9);
            assert_eq!(decode_jmp_rel32(from, &jmp), Some(target));
        }
        // 32-bit `/LARGEADDRESSAWARE` spans >= 2 GiB wrap modulo 2^32 and must succeed both ways.
        for (src, dst) in [(0x0400_0000usize, 0x9000_0000usize), (0x9000_0000usize, 0x0400_0000usize)] {
            let jmp = encode_jmp_rel32(src, dst).expect("LAA wrapping rel32");
            assert_eq!(jmp[0], 0xE9);
            assert_eq!(decode_jmp_rel32(src, &jmp), Some(dst));
        }
        assert_eq!(encode_jmp_rel32(0xFFFF_FFFE, 0x0040_1000), None);
        assert_eq!(decode_jmp_rel32(from, &ORIG_ENTRY_BYTES), None);
    }

    #[test]
    fn low_va_compat_clamps_512_and_1g_to_384_and_selects_mode_correctly() {
        assert_eq!(effective_pool_for_low_va_compat(AssetPoolSize::Stock, true), (AssetPoolSize::Stock, false));
        assert_eq!(effective_pool_for_low_va_compat(AssetPoolSize::Mb384, true), (AssetPoolSize::Mb384, false));
        assert_eq!(effective_pool_for_low_va_compat(AssetPoolSize::Mb512, true), (AssetPoolSize::Mb384, true));
        assert_eq!(effective_pool_for_low_va_compat(AssetPoolSize::Gb1, true), (AssetPoolSize::Mb384, true));
        assert_eq!(effective_pool_for_low_va_compat(AssetPoolSize::Gb1, false), (AssetPoolSize::Gb1, false));

        assert!(!is_split_pool_mode(AssetPoolSize::Stock, false));
        assert!(is_split_pool_mode(AssetPoolSize::Mb384, false));
        assert!(is_split_pool_mode(AssetPoolSize::Mb512, false));
        assert!(is_split_pool_mode(AssetPoolSize::Gb1, false));
        assert!(!is_split_pool_mode(AssetPoolSize::Mb384, true));
    }

    #[test]
    fn fit_aligned_region_and_pool_verification_enforce_2gb_boundary() {
        let size = OTHER_POOLS_BYTES as u64;
        let low = fit_aligned_region(0x7000_1000, 0x8200_0000, size, 0x0001_0000, LOW_VA_GUARD_START, true)
            .expect("should fit below 0x7FFF_0000");
        assert_eq!(low & 0xFFFF, 0);
        assert!((low as u64) + size <= LOW_VA_GUARD_START);
        assert_eq!(fit_aligned_region(0x8000_0000, 0xC000_0000, size, 0x0001_0000, LOW_VA_GUARD_START, true), None);
        assert_eq!(
            fit_aligned_region(0x7800_0000, 0xD000_0000, (512 * MIB) as u64, LOW_VA_LIMIT as u64, LOW_VA_GUARD_END, false),
            Some(0x8000_0000)
        );

        let split_ok = PoolVerification {
            requested: AssetPoolSize::Gb1,
            measured_bytes: AssetPoolSize::Gb1.expected_arena_bytes(),
            measured_mib: 1024,
            verified: true,
            class0_start_va: 0x9000_0000,
            class0_end_va: 0xD000_0000,
            class1_start_va: 0x7E00_0000,
            class4_start_va: 0x7EA0_1000,
            class4_end_va: 0x7FA0_1000,
            class6_end_va: 0x7FA0_2000,
            split_active: true,
            low_va_fallback: false,
        };
        assert!(split_ok.object_pools_below_2gb());
        let high_objects = PoolVerification {
            class4_start_va: LOW_VA_LIMIT,
            class4_end_va: LOW_VA_LIMIT + 16 * MIB,
            class6_end_va: LOW_VA_LIMIT + 16 * MIB + 4096,
            ..split_ok
        };
        assert!(!high_objects.object_pools_below_2gb());
    }
}
