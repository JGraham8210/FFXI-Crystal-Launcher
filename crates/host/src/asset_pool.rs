//! Native in-process FFXI asset-pool expansion (`GnN::MemManager::Init` inside `FFXiMain.dll`).
//!
//! Retail `FFXiMain.dll` detects physical RAM with `GlobalMemoryStatus`, caps it at 256 MiB, and
//! allocates `((ram_mb - 128) MiB) + 64 MiB = 192 MiB` for its Class-0 asset pool (textures,
//! models, zone geometry) plus `26 MiB + 8 KiB` for Classes 1, 4, 5, and 6. With Crystal's
//! `/LARGEADDRESSAWARE` 32-bit `pol.exe` host (4 GiB VA space), expanding the two displacement
//! immediates in `GnN::MemManager::Init` lifts the Class-0 pool to 512 MiB or 1024 MiB (1 GiB)
//! without any Lua addons, helper DLLs, or on-disk file modifications.
//!
//! Safety invariants:
//! - Verifies Crystal's `pol.exe` host is linked with `IMAGE_FILE_LARGE_ADDRESS_AWARE` (`0x0020`).
//! - Verifies all 253 bytes of `GnN::MemManager::Init` (relocation-aware), all 5 pool wrapper
//!   thunks, and all 109 bytes of the shared boundary-tag pool initializer (`sub_10028740`).
//! - Patches only while `FFXiMain`'s arena is uninitialized on the game thread before `GameStart`.
//! - Non-fatal on unrecognized builds: logs a warning and lets FFXI launch with its stock pool.
//! - Natively verifies the live Class-0 boundary-tag chain after `FFXiMain` initializes so any
//!   `malloc` fallback to 64 MiB is immediately surfaced in logs and telemetry.

pub use crate::asset_pool_split::PoolVerification;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::asset_pool_split::{MIB, OTHER_POOLS_BYTES};
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crystal_ipc::AssetPoolSize;
/// Offset of `cmp eax, 0x100` (`0x42`) through the end of `lea ecx, [eax + total_base]` (`0x67`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
const VERIFY_SPAN_OFFSET: usize = 0x42;
#[cfg(any(test, all(windows, target_arch = "x86")))]
const VERIFY_SPAN_LEN: usize = 37;
/// Offset of `disp32` in `8D B8 <disp32>` (`lea edi, [eax + main_base]`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
const DISP_MAIN_OFFSET: usize = 0x5D;
/// Offset of `disp32` in `8D 88 <disp32>` (`lea ecx, [eax + total_base]`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
const DISP_TOTAL_OFFSET: usize = 0x63;
/// Contiguous 10-byte write span: `[main_base: 4][0x8D, 0x88][total_base: 4]`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
const PATCH_WRITE_OFFSET: usize = DISP_MAIN_OFFSET;
#[cfg(any(test, all(windows, target_arch = "x86")))]
const PATCH_WRITE_LEN: usize = 10;

/// Unpacked `GnN::MemManager::Init` (`sub_10029290`, 253 bytes) from `FFXiMain.dll`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
const INITIALIZER_TEMPLATE: [u8; 253] = [
    0x83, 0xEC, 0x20, 0x56, 0x57, 0x8B, 0xF1, 0xB9, 0x08, 0x00, 0x00, 0x00, 0x33, 0xC0, 0x8D, 0x7C,
    0x24, 0x08, 0xF3, 0xAB, 0x8D, 0x44, 0x24, 0x08, 0xC7, 0x44, 0x24, 0x08, 0x20, 0x00, 0x00, 0x00,
    0x50, 0xFF, 0x15, 0xB4, 0x91, 0x32, 0x10, 0x8B, 0x44, 0x24, 0x10, 0xB9, 0x00, 0x20, 0xA0, 0x05,
    0xC1, 0xE8, 0x14, 0x3D, 0x80, 0x00, 0x00, 0x00, 0x89, 0x46, 0x04, 0xBF, 0x00, 0x00, 0x00, 0x04,
    0x7E, 0x25, 0x3D, 0x00, 0x01, 0x00, 0x00, 0x7E, 0x07, 0xC7, 0x46, 0x04, 0x00, 0x01, 0x00, 0x00,
    0x8B, 0x46, 0x04, 0x2D, 0x80, 0x00, 0x00, 0x00, 0xC1, 0xE0, 0x14, 0x8D, 0xB8, 0x00, 0x00, 0x00,
    0x04, 0x8D, 0x88, 0x00, 0x20, 0xA0, 0x05, 0x51, 0xE8, 0xFE, 0x88, 0x2E, 0x00, 0x83, 0xC4, 0x04,
    0x89, 0x46, 0x0C, 0x85, 0xC0, 0x75, 0x15, 0x68, 0x00, 0x20, 0xA0, 0x05, 0xBF, 0x00, 0x00, 0x00,
    0x04, 0xE8, 0xE5, 0x88, 0x2E, 0x00, 0x83, 0xC4, 0x04, 0x89, 0x46, 0x0C, 0x8B, 0x46, 0x0C, 0x85,
    0xC0, 0x75, 0x08, 0x5F, 0x32, 0xC0, 0x5E, 0x83, 0xC4, 0x20, 0xC3, 0x83, 0xC0, 0x0F, 0x53, 0x24,
    0xF0, 0x55, 0x89, 0x46, 0x08, 0x8D, 0x34, 0x38, 0x83, 0xC7, 0x80, 0x57, 0x50, 0x8D, 0x9E, 0x00,
    0x00, 0xA0, 0x00, 0x8D, 0xAB, 0x00, 0x10, 0x00, 0x00, 0xE8, 0x62, 0xF4, 0xFF, 0xFF, 0x68, 0x80,
    0xFF, 0x9F, 0x00, 0x56, 0xE8, 0x77, 0xF4, 0xFF, 0xFF, 0x68, 0x80, 0x0F, 0x00, 0x00, 0x53, 0xE8,
    0xAC, 0xF4, 0xFF, 0xFF, 0x68, 0x80, 0xFF, 0xFF, 0x00, 0x55, 0xE8, 0x81, 0xF4, 0xFF, 0xFF, 0x81,
    0xC5, 0x00, 0x00, 0x00, 0x01, 0x68, 0x80, 0x0F, 0x00, 0x00, 0x55, 0xE8, 0xB0, 0xF4, 0xFF, 0xFF,
    0x83, 0xC4, 0x28, 0xB0, 0x01, 0x5D, 0x5B, 0x5F, 0x5E, 0x83, 0xC4, 0x20, 0xC3,
];

/// Shared boundary-tag pool region initializer (`sub_10028740`, 109 bytes).
#[cfg(all(windows, target_arch = "x86"))]
const POOL_INIT_TEMPLATE: [u8; 109] = [
    0x8B, 0x54, 0x24, 0x08, 0x8B, 0x4C, 0x24, 0x0C, 0x8B, 0x44, 0x24, 0x04, 0x83, 0xE2, 0xF0, 0x89,
    0x01, 0x53, 0x8D, 0x44, 0x02, 0xF0, 0x8B, 0x54, 0x24, 0x14, 0x56, 0x33, 0xF6, 0x89, 0x02, 0x8B,
    0x01, 0x57, 0x8B, 0x58, 0x18, 0x89, 0x70, 0x0C, 0x8B, 0x3A, 0x89, 0x70, 0x14, 0x89, 0x78, 0x08,
    0x8B, 0x3A, 0x89, 0x78, 0x10, 0xBF, 0xFC, 0xFF, 0xFF, 0xFF, 0x23, 0xDF, 0x89, 0x70, 0x04, 0x89,
    0x58, 0x18, 0x89, 0x70, 0x1C, 0x8B, 0x02, 0x8B, 0x11, 0x89, 0x50, 0x0C, 0x89, 0x70, 0x08, 0x8B,
    0x09, 0x89, 0x70, 0x10, 0x89, 0x48, 0x14, 0x8B, 0x48, 0x18, 0x23, 0xCF, 0x89, 0x70, 0x1C, 0x5F,
    0x5E, 0xC7, 0x40, 0x04, 0x01, 0x00, 0x00, 0x00, 0x89, 0x48, 0x18, 0x5B, 0xC3,
];

/// Class pool wrapper thunk (`sub_100287B0`..`sub_10028830`, 29 bytes).
#[cfg(any(test, all(windows, target_arch = "x86")))]
const WRAPPER_TEMPLATE: [u8; 29] = [
    0x8B, 0x44, 0x24, 0x08, 0x8B, 0x4C, 0x24, 0x04, 0x68, 0xB8, 0x70, 0x45, 0x10, 0x68, 0xB4, 0x70,
    0x45, 0x10, 0x50, 0x51, 0xE8, 0x77, 0xFF, 0xFF, 0xFF, 0x83, 0xC4, 0x10, 0xC3,
];

/// Call-site offsets in `INITIALIZER_TEMPLATE` whose 4-byte targets vary across builds/relocations.
#[cfg(any(test, all(windows, target_arch = "x86")))]
const INITIALIZER_RELOC_OFFSETS: &[usize] = &[
    35, 36, 37, 38, // GlobalMemoryStatus IAT slot
    105, 106, 107, 108, // primary malloc rel32
    130, 131, 132, 133, // fallback malloc rel32
    186, 187, 188, 189, // class 0 wrapper rel32
    197, 198, 199, 200, // class 1 wrapper rel32
    208, 209, 210, 211, // class 5 wrapper rel32
    219, 220, 221, 222, // class 4 wrapper rel32
    236, 237, 238, 239, // class 6 wrapper rel32
];

/// `(call_operand_offset, byte_offset_from_class0_global)` for the 5 pool wrappers.
#[cfg(all(windows, target_arch = "x86"))]
const WRAPPER_SLOTS: [(usize, usize); 5] = [
    (0xBA, 0),  // class 0 (main asset pool: v5 - 128)
    (0xC5, 8),  // class 1 (10 MiB)
    (0xD0, 24), // class 5 (4 KiB slab)
    (0xDB, 16), // class 4 (16 MiB default objects)
    (0xEC, 32), // class 6 (4 KiB slab)
];

/// Displacement immediate added to `(256 - 128) MiB` (`128 MiB`) to yield `pool.target_mib()`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn main_base_for(pool: AssetPoolSize) -> u32 {
    (pool.target_mib() - 128) * MIB
}

/// Displacement immediate added to `128 MiB` for the full 5-class arena `malloc` request.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn total_base_for(pool: AssetPoolSize) -> u32 {
    main_base_for(pool) + OTHER_POOLS_BYTES
}

/// Recognize stock (`192 MiB`) or previously patched (`512 MiB` / `1 GiB`) immediate pairs.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn recognize_pool_immediates(disp_main: u32, disp_total: u32) -> Option<AssetPoolSize> {
    AssetPoolSize::ALL
        .into_iter()
        .find(|&p| main_base_for(p) == disp_main && total_base_for(p) == disp_total)
}

/// Synthesize the 10-byte write buffer at `init + 0x5D` (`[main_base][8D 88][total_base]`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn build_patch_span(pool: AssetPoolSize) -> [u8; PATCH_WRITE_LEN] {
    let mut out = [0u8; PATCH_WRITE_LEN];
    out[0..4].copy_from_slice(&main_base_for(pool).to_le_bytes());
    out[4] = 0x8D;
    out[5] = 0x88;
    out[6..10].copy_from_slice(&total_base_for(pool).to_le_bytes());
    out
}

/// Synthesize the full 37-byte verify span at `init + 0x42..0x67` for a given pool size.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn build_verify_span(pool: AssetPoolSize) -> [u8; VERIFY_SPAN_LEN] {
    let mut out: [u8; VERIFY_SPAN_LEN] =
        INITIALIZER_TEMPLATE[VERIFY_SPAN_OFFSET..VERIFY_SPAN_OFFSET + VERIFY_SPAN_LEN]
            .try_into()
            .unwrap();
    let patch_rel = PATCH_WRITE_OFFSET - VERIFY_SPAN_OFFSET;
    out[patch_rel..patch_rel + PATCH_WRITE_LEN].copy_from_slice(&build_patch_span(pool));
    out
}

/// Check whether a 253-byte window matches `GnN::MemManager::Init` (either stock or a known
/// Crystal-patched pool size) and return its currently configured `AssetPoolSize`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn match_initializer_candidate(candidate: &[u8]) -> Option<AssetPoolSize> {
    if candidate.len() != INITIALIZER_TEMPLATE.len() || candidate[..8] != INITIALIZER_TEMPLATE[..8]
    {
        return None;
    }
    for (idx, (&actual, &expected)) in candidate.iter().zip(INITIALIZER_TEMPLATE.iter()).enumerate()
    {
        if (DISP_MAIN_OFFSET..DISP_MAIN_OFFSET + 4).contains(&idx)
            || (DISP_TOTAL_OFFSET..DISP_TOTAL_OFFSET + 4).contains(&idx)
            || INITIALIZER_RELOC_OFFSETS.contains(&idx)
        {
            continue;
        }
        if actual != expected {
            return None;
        }
    }
    let disp_main = u32::from_le_bytes(
        candidate[DISP_MAIN_OFFSET..DISP_MAIN_OFFSET + 4]
            .try_into()
            .ok()?,
    );
    let disp_total = u32::from_le_bytes(
        candidate[DISP_TOTAL_OFFSET..DISP_TOTAL_OFFSET + 4]
            .try_into()
            .ok()?,
    );
    recognize_pool_immediates(disp_main, disp_total)
}

/// Check whether a 29-byte slice matches a `GnN` pool wrapper thunk (`sub_100287B0`..`8830`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn match_wrapper_thunk(bytes: &[u8; 29]) -> bool {
    bytes
        .iter()
        .zip(WRAPPER_TEMPLATE.iter())
        .enumerate()
        .all(|(i, (&a, &b))| {
            (9..13).contains(&i) || (14..18).contains(&i) || (21..25).contains(&i) || a == b
        })
}

/// Validate the live Class-0 boundary-tag head and tail sentinels initialized by `sub_10028740`
/// and return the measured arena span in bytes (`(tail - head) + 16`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn measure_live_class0_arena(
    head: u32,
    tail: u32,
    head_hdr: &[u32; 8],
    tail_hdr: &[u32; 8],
) -> Option<u32> {
    if head == 0 || tail == 0 || tail <= head || (head & 0xF) != 0 || (tail & 0xF) != 0 {
        return None;
    }
    // `sub_10028740` invariants that persist for the entire arena lifetime:
    //   head[3] == 0 (prev == NULL), head[2] in (head..=tail] aligned to 16
    //   tail[1] == 1 (sentinel in-use), tail[2] == 0 (next == NULL), tail[4] == 0 (fd == NULL)
    //   tail[3] in [head..tail) aligned to 16
    if head_hdr[3] != 0
        || head_hdr[2] <= head
        || head_hdr[2] > tail
        || (head_hdr[2] & 0xF) != 0
    {
        return None;
    }
    if tail_hdr[1] != 1
        || tail_hdr[2] != 0
        || tail_hdr[4] != 0
        || tail_hdr[3] < head
        || tail_hdr[3] >= tail
        || (tail_hdr[3] & 0xF) != 0
    {
        return None;
    }
    tail.checked_sub(head)?.checked_add(16)
}

/// Convert measured Class-0 bytes (`target_mib * 1 MiB - 128`) into rounded MiB.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn arena_bytes_to_mib(measured_bytes: u32) -> u16 {
    let mib = (measured_bytes as u64).saturating_add(128) / (MIB as u64);
    mib.min(u16::MAX as u64) as u16
}

/// True when non-zero `GnN::MemManager` globals belong to a pinned `FFXiMain.dll` module that
/// already completed a prior Crystal session (`GnN::MemManager::~MemManager` frees its arena
/// without zeroing `dword_10458264..88`), allowing `Stock <-> 512 MiB / 1 GiB` Keep-Signed-In reuse.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const fn can_reuse_pinned_module(
    base: usize,
    ever_seen_base: usize,
    session_active: bool,
) -> bool {
    base != 0 && ever_seen_base == base && !session_active
}

/// True when live Class-0 `(head, tail)` pointers are ready for boundary-tag verification:
/// accepts an unchanged `pre_init_pair` once the new session has rendered at least one frame
/// (resolving same-VA `VirtualAlloc` reuse on Keep-Signed-In relaunches).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const fn can_verify_pool_pair(
    head: u32,
    tail: u32,
    pre_init_pair: (u32, u32),
    game_rendered: bool,
) -> bool {
    head != 0 && tail != 0 && (game_rendered || head != pre_init_pair.0 || tail != pre_init_pair.1)
}

/// True when all 5 `(head, tail)` class pairs in `globals[0..10]` (Class 0 `[0,1]`, Class 1
/// `[2,3]`, Class 4 `[4,5]`, Class 5 `[6,7]`, Class 6 `[8,9]`) are populated and safe to verify
/// without catching a torn read mid-`GnN::MemManager::Init`:
/// - In split-pool mode, requires `split_init_complete` (`SPLIT_INIT_COMPLETE` released after all
///   5 wrappers complete in `split_mem_manager_init`).
/// - In all modes, requires every slot in `globals[0..10]` to be non-zero.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn can_verify_pool_globals(
    globals: &[u32; 10],
    pre_init_pair: (u32, u32),
    game_rendered: bool,
    split_mode: bool,
    split_init_complete: bool,
) -> bool {
    if split_mode && !split_init_complete {
        return false;
    }
    if globals.contains(&0) {
        return false;
    }
    can_verify_pool_pair(globals[0], globals[1], pre_init_pair, game_rendered || split_mode)
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) mod win32_pool {
    use super::*;
    use crate::asset_pool_split::win32::{read_slice, read_val};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    /// Last `FFXiMain.dll` module base patched to an extended pool (for `Extended -> Stock` restore).
    static LAST_PATCHED_BASE: AtomicUsize = AtomicUsize::new(0);
    /// `FFXiMain.dll` base currently executing a `GameStart` session (promoted on session exit).
    static ACTIVE_SESSION_BASE: AtomicUsize = AtomicUsize::new(0);
    /// `FFXiMain.dll` base that has completed at least one prior session in this host process
    /// (enables pinned-module Keep-Signed-In reuse across `Stock -> Extended` and `1G -> Stock -> 1G`).
    static EVER_SEEN_BASE: AtomicUsize = AtomicUsize::new(0);
    /// True while a `PoolProbeGuard` is active across `IFFXiEntry::GameStart`.
    static SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
    /// Lock-free fast flag polled by the 1 Hz telemetry loop until verification completes.
    static PROBE_PENDING: AtomicBool = AtomicBool::new(false);
    static ACTIVE_PROBE: Mutex<Option<ActivePoolProbe>> = Mutex::new(None);

    #[derive(Debug, Clone, Copy)]
    struct ActivePoolProbe {
        pool_first_va: usize,
        pre_init_pair: (u32, u32),
        requested: AssetPoolSize,
        split_mode: bool,
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) struct PreparedPool {
        pub init_rva: usize,
        pub pool_first_va: usize,
        pub pre_init_pair: (u32, u32),
        pub target: AssetPoolSize,
        pub already_applied: bool,
        pub split_mode: bool,
    }

    pub(crate) fn was_module_patched(base: usize) -> bool {
        base != 0 && LAST_PATCHED_BASE.load(Ordering::Acquire) == base
    }

    /// Record the `FFXiMain.dll` module base entering `GameStart` (even for `Stock` launches) so
    /// pinned-module Keep-Signed-In relaunches recognize stale `dword_10458264..88` globals.
    pub(crate) fn note_session_module(base: usize) {
        if base != 0 {
            ACTIVE_SESSION_BASE.store(base, Ordering::Release);
        }
    }

    pub(crate) fn disarm_probe() {
        PROBE_PENDING.store(false, Ordering::Release);
        if let Ok(mut guard) = ACTIVE_PROBE.lock() {
            *guard = None;
        }
        let finished_base = ACTIVE_SESSION_BASE.swap(0, Ordering::AcqRel);
        if finished_base != 0 {
            EVER_SEEN_BASE.store(finished_base, Ordering::Release);
        }
        SESSION_ACTIVE.store(false, Ordering::Release);
    }

    pub(crate) fn arm_probe(prepared: PreparedPool) {
        SESSION_ACTIVE.store(true, Ordering::Release);
        if let Ok(mut guard) = ACTIVE_PROBE.lock() {
            *guard = Some(ActivePoolProbe {
                pool_first_va: prepared.pool_first_va,
                pre_init_pair: prepared.pre_init_pair,
                requested: prepared.target,
                split_mode: prepared.split_mode,
            });
            PROBE_PENDING.store(true, Ordering::Release);
        }
    }

    /// Poll once from the background telemetry thread until `FFXiMain` initializes its Class-0 pool.
    pub(crate) fn poll_live_verification(game_rendered: bool) -> Option<PoolVerification> {
        if !PROBE_PENDING.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = ACTIVE_PROBE.lock().ok()?;
        let probe = (*guard)?;
        let split_complete =
            !probe.split_mode || crate::asset_pool_split::win32::is_split_init_complete();
        if !split_complete {
            return None;
        }
        let globals = read_val::<[u32; 10]>(probe.pool_first_va)?;
        if !can_verify_pool_globals(
            &globals,
            probe.pre_init_pair,
            game_rendered,
            probe.split_mode,
            split_complete,
        ) {
            return None;
        }
        let (head, tail) = (globals[0], globals[1]);
        let head_hdr = read_val::<[u32; 8]>(head as usize)?;
        let tail_hdr = read_val::<[u32; 8]>(tail as usize)?;
        let measured_bytes = measure_live_class0_arena(head, tail, &head_hdr, &tail_hdr)?;
        if !probe.split_mode {
            // Confirm the 5th and final wrapper (Class 6, `globals[8..10]`) finished its tail
            // sentinel write so a Keep-Signed-In relaunch cannot read stale `globals[2..10]`.
            let c6_tail_hdr = read_val::<[u32; 8]>(globals[9] as usize)?;
            if c6_tail_hdr[1] != 1 || c6_tail_hdr[2] != 0 {
                return None;
            }
        }
        let measured_mib = arena_bytes_to_mib(measured_bytes);
        let verified = measured_bytes == probe.requested.expected_arena_bytes();
        let low_va_fallback =
            probe.split_mode && crate::asset_pool_split::win32::split_used_low_va_fallback();
        *guard = None;
        PROBE_PENDING.store(false, Ordering::Release);
        Some(PoolVerification {
            requested: probe.requested,
            measured_bytes,
            measured_mib,
            verified,
            class0_start_va: head,
            class0_end_va: tail.saturating_add(16),
            class1_start_va: globals[2],
            class4_start_va: globals[4],
            class4_end_va: globals[5].saturating_add(16),
            class6_end_va: globals[9].saturating_add(16),
            split_active: probe.split_mode,
            low_va_fallback,
        })
    }

    fn write_immediate_patch(
        patch_addr: usize,
        from_pool: AssetPoolSize,
        to_pool: AssetPoolSize,
    ) -> Result<(), String> {
        let (before, after) = (build_patch_span(from_pool), build_patch_span(to_pool));
        if crate::asset_pool_split::win32::write_verified_code(patch_addr, &before, &after) {
            Ok(())
        } else {
            Err("FFXiMain allocator write could not be verified".into())
        }
    }

    /// Inspect `FFXiMain.dll` mapped at `base`, verify allocator structure and pre-init state, and
    /// apply (or restore) the requested `AssetPoolSize` (using the split-pool trampoline when
    /// `target.is_extended() && !low_va_compat`, or the verified 10-byte immediate patch under
    /// `low_va_compat` / stock restore).
    pub(crate) fn prepare(
        base: usize,
        requested: AssetPoolSize,
        low_va_compat: bool,
    ) -> Result<PreparedPool, String> {
        if base == 0 {
            return Err("missing FFXiMain module base".into());
        }
        let (target, _) =
            crate::asset_pool_split::effective_pool_for_low_va_compat(requested, low_va_compat);
        if target.is_extended() && !host_is_large_address_aware() {
            return Err("32-bit host is missing LARGEADDRESSAWARE".into());
        }
        // Restore any previously installed split-pool trampoline before scanning `.text`.
        crate::asset_pool_split::win32::restore_trampoline_if_installed(base);

        let hdr = unsafe { crate::iat::parse_pe32_header(base as *mut c_void) }
            .ok_or_else(|| "invalid FFXiMain PE32 image".to_string())?;
        let sections = unsafe { crate::iat::parse_pe32_sections(&hdr) }
            .ok_or_else(|| "invalid FFXiMain PE sections".to_string())?;

        let in_section = |rva: usize, len: usize, req_flag: u32| -> bool {
            sections.iter().any(|(range, flags)| {
                (flags & req_flag) != 0 && range.contains(&rva) && len <= range.end - rva
            })
        };

        // Locate `GnN::MemManager::Init` uniquely across executable sections.
        let mut found: Option<(usize, AssetPoolSize)> = None;
        for (range, flags) in &sections {
            if (flags & IMAGE_SCN_MEM_EXECUTE) == 0 || range.len() < INITIALIZER_TEMPLATE.len() {
                continue;
            }
            let mut buf = vec![0u8; range.len()];
            if !read_slice(base + range.start, &mut buf) {
                return Err("cannot read executable FFXiMain section".into());
            }
            for (off, window) in buf.windows(INITIALIZER_TEMPLATE.len()).enumerate() {
                if let Some(cur_pool) = match_initializer_candidate(window)
                    && found.replace((range.start + off, cur_pool)).is_some()
                {
                    return Err("ambiguous FFXiMain allocator signature".into());
                }
            }
        }
        let (init_rva, current_pool) =
            found.ok_or_else(|| "unrecognized FFXiMain allocator signature".to_string())?;

        // Verify all 5 pool wrapper thunks, contiguous global pointer pairs, and shared `sub_10028740`.
        let mut pool_first_va = 0usize;
        let mut pool_init_rva = 0usize;
        let mut wrapper_vas = [0usize; 5];
        for (idx, (call_slot, global_off)) in WRAPPER_SLOTS.into_iter().enumerate() {
            let wrapper_rva = decode_rel32_rva(base, init_rva + call_slot)
                .filter(|&rva| in_section(rva, WRAPPER_TEMPLATE.len(), IMAGE_SCN_MEM_EXECUTE))
                .ok_or_else(|| "invalid FFXiMain pool wrapper call".to_string())?;
            let wrapper_bytes = read_val::<[u8; WRAPPER_TEMPLATE.len()]>(base + wrapper_rva)
                .ok_or_else(|| "unreadable FFXiMain pool wrapper".to_string())?;
            if !match_wrapper_thunk(&wrapper_bytes) {
                return Err("unexpected FFXiMain pool wrapper layout".into());
            }
            let start_va = u32::from_le_bytes(wrapper_bytes[14..18].try_into().unwrap()) as usize;
            let end_va = u32::from_le_bytes(wrapper_bytes[9..13].try_into().unwrap()) as usize;
            let target_rva = decode_rel32_rva(base, wrapper_rva + 21)
                .ok_or_else(|| "invalid FFXiMain pool init target".to_string())?;
            wrapper_vas[idx] = base + wrapper_rva;
            if idx == 0 {
                pool_first_va = start_va;
                pool_init_rva = target_rva;
            }
            if pool_first_va.checked_add(global_off) != Some(start_va)
                || start_va.checked_add(4) != Some(end_va)
                || target_rva != pool_init_rva
            {
                return Err("FFXiMain pool global references disagree".into());
            }
        }

        if !in_section(pool_init_rva, POOL_INIT_TEMPLATE.len(), IMAGE_SCN_MEM_EXECUTE)
            || read_val::<[u8; POOL_INIT_TEMPLATE.len()]>(base + pool_init_rva)
                != Some(POOL_INIT_TEMPLATE)
        {
            return Err("FFXiMain pool initializer bytes differ".into());
        }
        if !pool_first_va
            .checked_sub(base)
            .is_some_and(|rva| in_section(rva, 40, IMAGE_SCN_MEM_WRITE))
        {
            return Err("FFXiMain pool globals lie outside writable data".into());
        }

        let globals = read_val::<[u32; 10]>(pool_first_va)
            .ok_or_else(|| "unreadable FFXiMain pool globals".to_string())?;
        let session_active = SESSION_ACTIVE.load(Ordering::Acquire);
        let reusable_after_shutdown =
            can_reuse_pinned_module(base, EVER_SEEN_BASE.load(Ordering::Acquire), session_active)
                || (was_module_patched(base) && !session_active);
        if globals != [0u32; 10] && !reusable_after_shutdown {
            return Err("FFXiMain asset pool is already initialized".into());
        }

        let verify_addr = base + init_rva + VERIFY_SPAN_OFFSET;
        let expected_before = build_verify_span(current_pool);
        if read_val::<[u8; VERIFY_SPAN_LEN]>(verify_addr) != Some(expected_before) {
            return Err("FFXiMain allocator bytes changed during inspection".into());
        }

        let split_mode = crate::asset_pool_split::is_split_pool_mode(target, low_va_compat);
        let patch_addr = base + init_rva + PATCH_WRITE_OFFSET;
        let already_applied = if split_mode {
            if current_pool != AssetPoolSize::Stock {
                write_immediate_patch(patch_addr, current_pool, AssetPoolSize::Stock)?;
            }
            crate::asset_pool_split::win32::install_trampoline(
                base,
                base + init_rva,
                target,
                wrapper_vas,
            )?;
            false
        } else {
            let unchanged = current_pool == target;
            if !unchanged {
                write_immediate_patch(patch_addr, current_pool, target)?;
            }
            unchanged
        };

        if target.is_extended() {
            LAST_PATCHED_BASE.store(base, Ordering::Release);
        } else if LAST_PATCHED_BASE.load(Ordering::Acquire) == base {
            LAST_PATCHED_BASE.store(0, Ordering::Release);
        }

        // After `~MemManager` frees a previous session's `VirtualAlloc` arena, the stale pointers
        // in `globals[0..2]` are typically unmapped; clearing `pre_init_pair` when unmapped lets
        // same-VA re-init verify immediately without waiting for `game_rendered`.
        let stale_still_live = globals[0] != 0
            && globals[1] != 0
            && read_val::<[u32; 8]>(globals[0] as usize)
                .zip(read_val::<[u32; 8]>(globals[1] as usize))
                .and_then(|(h, t)| measure_live_class0_arena(globals[0], globals[1], &h, &t))
                .is_some();
        let pre_init_pair = if stale_still_live {
            (globals[0], globals[1])
        } else {
            (0, 0)
        };

        Ok(PreparedPool {
            init_rva,
            pool_first_va,
            pre_init_pair,
            target,
            already_applied,
            split_mode,
        })
    }

    fn decode_rel32_rva(base: usize, operand_rva: usize) -> Option<usize> {
        let disp = read_val::<i32>(base.checked_add(operand_rva)?)?;
        operand_rva.checked_add(4)?.checked_add_signed(disp as isize)
    }

    fn host_is_large_address_aware() -> bool {
        unsafe {
            crate::iat::parse_pe32_header(GetModuleHandleW(std::ptr::null()))
                .is_some_and(|hdr| (hdr.characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0)
        }
    }
}

/// Poll native live Class-0 asset pool verification once `FFXiMain` initializes its arena.
pub(crate) fn poll_live_verification(game_rendered: bool) -> Option<PoolVerification> {
    #[cfg(all(windows, target_arch = "x86"))]
    {
        win32_pool::poll_live_verification(game_rendered)
    }
    #[cfg(not(all(windows, target_arch = "x86")))]
    {
        let _ = game_rendered;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializer_matching_and_patch_roundtrip_all_sizes() {
        assert_eq!(
            match_initializer_candidate(&INITIALIZER_TEMPLATE),
            Some(AssetPoolSize::Stock)
        );

        for pool in [
            AssetPoolSize::Mb384,
            AssetPoolSize::Mb512,
            AssetPoolSize::Gb1,
            AssetPoolSize::Stock,
        ] {
            let mut patched = INITIALIZER_TEMPLATE;
            let span = build_patch_span(pool);
            patched[PATCH_WRITE_OFFSET..PATCH_WRITE_OFFSET + PATCH_WRITE_LEN]
                .copy_from_slice(&span);
            assert_eq!(match_initializer_candidate(&patched), Some(pool));
            assert_eq!(
                &patched[VERIFY_SPAN_OFFSET..VERIFY_SPAN_OFFSET + VERIFY_SPAN_LEN],
                &build_verify_span(pool)[..]
            );
        }
        assert_eq!(main_base_for(AssetPoolSize::Mb384), 256 * MIB);
        assert_eq!(
            total_base_for(AssetPoolSize::Mb384),
            256 * MIB + OTHER_POOLS_BYTES
        );
    }

    #[test]
    fn initializer_rejects_mismatched_immediates_and_code_changes() {
        // Corrupt only total_base without matching main_base
        let mut bad_pair = INITIALIZER_TEMPLATE;
        bad_pair[DISP_TOTAL_OFFSET..DISP_TOTAL_OFFSET + 4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(match_initializer_candidate(&bad_pair), None);

        // Corrupt a non-relocation instruction byte
        let mut bad_opcode = INITIALIZER_TEMPLATE;
        bad_opcode[0x42] ^= 0xFF;
        assert_eq!(match_initializer_candidate(&bad_opcode), None);

        // Relocation bytes may vary freely
        let mut relocated = INITIALIZER_TEMPLATE;
        relocated[35..39].copy_from_slice(&0x2233_4455u32.to_le_bytes());
        relocated[105..109].copy_from_slice(&0x0011_2233u32.to_le_bytes());
        assert_eq!(
            match_initializer_candidate(&relocated),
            Some(AssetPoolSize::Stock)
        );
    }

    #[test]
    fn wrapper_matcher_accepts_relocated_globals_and_rejects_bad_opcodes() {
        let mut w = WRAPPER_TEMPLATE;
        w[9..13].copy_from_slice(&0x1078_1E96u32.to_le_bytes());
        w[14..18].copy_from_slice(&0x1078_1E92u32.to_le_bytes());
        w[21..25].copy_from_slice(&0xFFFF_FF11u32.to_le_bytes());
        assert!(match_wrapper_thunk(&w));

        w[0] = 0x90;
        assert!(!match_wrapper_thunk(&w));
    }

    #[test]
    fn live_class0_boundary_tag_measurement_matches_ffxi_math() {
        // Simulate `sub_10028740(head, 1024 MiB - 128)`
        let head = 0x4000_0000u32;
        let requested_size = AssetPoolSize::Gb1.expected_arena_bytes();
        let tail = head + (requested_size & 0xFFFF_FFF0) - 16;
        let head_hdr = [0, 0, tail, 0, tail, 0, 0, 0];
        let tail_hdr = [0, 1, 0, head, 0, head, 0, 0];

        let measured = measure_live_class0_arena(head, tail, &head_hdr, &tail_hdr).unwrap();
        assert_eq!(measured, 1_073_741_696);
        assert_eq!(measured, AssetPoolSize::Gb1.expected_arena_bytes());
        assert_eq!(arena_bytes_to_mib(measured), 1024);

        // 384 MiB check (fits comfortably below 2 GiB under `low_va_compat`)
        let tail_384 = head + (AssetPoolSize::Mb384.expected_arena_bytes() & 0xFFFF_FFF0) - 16;
        let head_hdr_384 = [0, 0, tail_384, 0, tail_384, 0, 0, 0];
        let tail_hdr_384 = [0, 1, 0, head, 0, head, 0, 0];
        let measured_384 =
            measure_live_class0_arena(head, tail_384, &head_hdr_384, &tail_hdr_384).unwrap();
        assert_eq!(measured_384, AssetPoolSize::Mb384.expected_arena_bytes());
        assert_eq!(arena_bytes_to_mib(measured_384), 384);

        // 512 MiB check
        let tail_512 = head + (AssetPoolSize::Mb512.expected_arena_bytes() & 0xFFFF_FFF0) - 16;
        let head_hdr_512 = [0, 0, head + 0x1000, 0, tail_512, 0, 0, 0];
        let tail_hdr_512 = [0, 1, 0, tail_512 - 0x400, 0, head, 0, 0];
        let measured_512 =
            measure_live_class0_arena(head, tail_512, &head_hdr_512, &tail_hdr_512).unwrap();
        assert_eq!(measured_512, AssetPoolSize::Mb512.expected_arena_bytes());
        assert_eq!(arena_bytes_to_mib(measured_512), 512);

        // Mid-initialization sentinel (tail_hdr[1] != 1) must be rejected so poller retries
        let incomplete_tail = [0, 0, 0, head, 0, head, 0, 0];
        assert_eq!(
            measure_live_class0_arena(head, tail, &head_hdr, &incomplete_tail),
            None
        );

        // Stock 64 MiB fallback detection
        let tail_64 = head + (64 * MIB - 128) - 16;
        let head_hdr_64 = [0, 0, tail_64, 0, tail_64, 0, 0, 0];
        let tail_hdr_64 = [0, 1, 0, head, 0, head, 0, 0];
        let measured_64 =
            measure_live_class0_arena(head, tail_64, &head_hdr_64, &tail_hdr_64).unwrap();
        assert_eq!(arena_bytes_to_mib(measured_64), 64);
        assert_ne!(measured_64, AssetPoolSize::Gb1.expected_arena_bytes());

        // Unsigned 32-bit math must hold when the 1 GiB arena spans the 2 GiB (0x8000_0000) mark
        let high_head = 0x7000_0000u32;
        let high_tail = high_head.wrapping_add(requested_size & 0xFFFF_FFF0) - 16;
        assert!(high_tail > 0x8000_0000);
        let high_head_hdr = [0, 0, high_tail, 0, high_tail, 0, 0, 0];
        let high_tail_hdr = [0, 1, 0, high_head, 0, high_head, 0, 0];
        let measured_high =
            measure_live_class0_arena(high_head, high_tail, &high_head_hdr, &high_tail_hdr)
                .unwrap();
        assert_eq!(measured_high, AssetPoolSize::Gb1.expected_arena_bytes());
        assert_eq!(arena_bytes_to_mib(measured_high), 1024);
    }

    #[test]
    fn pinned_module_reuse_and_same_va_verification_helpers() {
        assert!(!can_reuse_pinned_module(0x1000_0000, 0, false));
        assert!(!can_reuse_pinned_module(0x1000_0000, 0x2000_0000, false));
        assert!(!can_reuse_pinned_module(0x1000_0000, 0x1000_0000, true));
        assert!(can_reuse_pinned_module(0x1000_0000, 0x1000_0000, false));

        // Unmapped stale pair normalized to `(0, 0)` verifies immediately even at the same VA.
        assert!(can_verify_pool_pair(0x4000_0000, 0x7FFF_FF70, (0, 0), false));
        // Still-mapped stale pair waits until either VA changes or first frame renders.
        assert!(!can_verify_pool_pair(
            0x4000_0000,
            0x7FFF_FF70,
            (0x4000_0000, 0x7FFF_FF70),
            false
        ));
        assert!(can_verify_pool_pair(
            0x4000_0000,
            0x7FFF_FF70,
            (0x4000_0000, 0x7FFF_FF70),
            true
        ));
        assert!(!can_verify_pool_pair(0, 0x7FFF_FF70, (0, 0), true));

        let full_globals = [
            0x9000_0000, 0xCFFF_FF70, // Class 0
            0x7E00_0000, 0x7E9F_FF70, // Class 1
            0x7EA0_1000, 0x7FA0_0F70, // Class 4
            0x7EA0_0000, 0x7EA0_0F70, // Class 5
            0x7FA0_1000, 0x7FA0_1F70, // Class 6
        ];
        // Split mode waits for `split_init_complete == true` even if all 10 dwords are non-zero.
        assert!(!can_verify_pool_globals(&full_globals, (0, 0), true, true, false));
        assert!(can_verify_pool_globals(&full_globals, (0, 0), false, true, true));
        // Split mode accepts same-VA reuse immediately once `split_init_complete` is signaled.
        assert!(can_verify_pool_globals(
            &full_globals,
            (full_globals[0], full_globals[1]),
            false,
            true,
            true
        ));
        // Any zero slot in `globals[0..10]` (torn read mid-Init) is rejected in both modes.
        for idx in 0..10 {
            let mut partial = full_globals;
            partial[idx] = 0;
            assert!(!can_verify_pool_globals(&partial, (0, 0), true, true, true));
            assert!(!can_verify_pool_globals(&partial, (0, 0), true, false, false));
        }
        // Non-split mode verifies once all 10 dwords are populated and `pre_init_pair` allows it.
        assert!(can_verify_pool_globals(&full_globals, (0, 0), false, false, false));
        assert!(!can_verify_pool_globals(
            &full_globals,
            (full_globals[0], full_globals[1]),
            false,
            false,
            false
        ));
        assert!(can_verify_pool_globals(
            &full_globals,
            (full_globals[0], full_globals[1]),
            true,
            false,
            false
        ));
    }
}
