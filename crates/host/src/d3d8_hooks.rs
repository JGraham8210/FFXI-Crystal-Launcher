//! 32-bit x86 Direct3D 8 IAT & COM vtable hooks (`Direct3DCreate8`, `IDirect3D8::CreateDevice`,
//! outer proxy + inner real `IDirect3DDevice8` vtable slots).
//!
//! Frame-present orchestration, runtime probes, AF, and ultrawide projection live in
//! [`crate::d3d8_present`].

use crate::d3d8::gfx_state;
use crate::d3d8_policy::should_skip_d3d8_iat_module;
pub use crate::d3d8_present::arm_ffxi_runtime_probes;
use crate::d3d8_present::{
    dispatch_set_texture_stage_state, dispatch_set_transform, dispatch_set_vertex_shader,
    frame_skip_active, hook_present, hook_test_cooperative_level, inner_hook_present,
    reset_present_state,
};
use crate::iat::{
    is_readable_range, loaded_modules, module_image_slice, patch_iat_in_module, patch_vtable_slot,
};
use crate::win32_util::win::{module_from_address, module_path_and_basename};
use crate::window::{apply_desired_placement, x86_window};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{HMODULE, HWND};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

const ID3D8_SLOT_CREATE_DEVICE: usize = 0x3C / 4; // 15
const DEV8_SLOT_TEST_COOP: usize = 0x0C / 4; // 3
pub(crate) const DEV8_SLOT_RESOURCE_MANAGER_DISCARD_BYTES: usize = 0x14 / 4; // 5
const DEV8_SLOT_PRESENT: usize = 0x3C / 4; // 15
const DEV8_SLOT_COPY_RECTS: usize = 0x70 / 4; // 28
const DEV8_SLOT_BEGIN_SCENE: usize = 0x88 / 4; // 34
const DEV8_SLOT_END_SCENE: usize = 0x8C / 4; // 35
const DEV8_SLOT_CLEAR: usize = 0x90 / 4; // 36
const DEV8_SLOT_SET_TRANSFORM: usize = 0x94 / 4; // 37
const DEV8_SLOT_SET_TEXTURE_STAGE_STATE: usize = 0xFC / 4; // 63
const DEV8_SLOT_DRAW_PRIMITIVE: usize = 0x118 / 4; // 70
const DEV8_SLOT_DRAW_INDEXED_PRIMITIVE: usize = 0x11C / 4; // 71
const DEV8_SLOT_DRAW_PRIMITIVE_UP: usize = 0x120 / 4; // 72
const DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP: usize = 0x124 / 4; // 73
const DEV8_SLOT_SET_VERTEX_SHADER: usize = 0x130 / 4; // 76

type FnDirect3DCreate8 = unsafe extern "system" fn(u32) -> *mut c_void;
type FnCreateDevice = unsafe extern "system" fn(
    *mut c_void,
    u32,
    u32,
    HWND,
    u32,
    *mut c_void,
    *mut *mut c_void,
) -> i32;
type FnScene = unsafe extern "system" fn(*mut c_void) -> i32;

macro_rules! atomic_slots {
    ($($vis:vis $name:ident),* $(,)?) => {
        $($vis static $name: AtomicUsize = AtomicUsize::new(0);)*
    };
}

atomic_slots!(
    ORIG_D3D_CREATE8, HOOK_LAYER_D3D_CREATE8, EXPECTED_D3D8_MOD, EXPECTED_D3D_CREATE8,
    ORIG_CREATE_DEVICE,
    // Outer device originals (FFXiMain's IDirect3DDevice8 — real d3d8.dll or Ashita/Windower proxy)
    pub(crate) ORIG_TEST_COOP, pub(crate) ORIG_PRESENT, ORIG_COPY_RECTS, ORIG_BEGIN_SCENE,
    ORIG_END_SCENE, pub(crate) ORIG_CLEAR, ORIG_SET_TRANSFORM, ORIG_SET_TEXTURE_STAGE_STATE,
    ORIG_DRAW_PRIM, ORIG_DRAW_IDX_PRIM, ORIG_DRAW_PRIM_UP, ORIG_DRAW_IDX_PRIM_UP,
    ORIG_SET_VERTEX_SHADER,
    // Inner real d3d8.dll device originals (when Ashita/Windower wraps the real device)
    pub(crate) INNER_REAL_DEVICE, pub(crate) INNER_ORIG_PRESENT, INNER_ORIG_COPY_RECTS,
    INNER_ORIG_BEGIN_SCENE, INNER_ORIG_END_SCENE, pub(crate) INNER_ORIG_CLEAR,
    INNER_ORIG_SET_TRANSFORM, INNER_ORIG_SET_TEXTURE_STAGE_STATE, INNER_ORIG_DRAW_PRIM,
    INNER_ORIG_DRAW_IDX_PRIM, INNER_ORIG_DRAW_PRIM_UP, INNER_ORIG_DRAW_IDX_PRIM_UP,
    INNER_ORIG_SET_VERTEX_SHADER,
);

static OUTER_SCENE_OPEN: AtomicBool = AtomicBool::new(false);
static INNER_SCENE_OPEN: AtomicBool = AtomicBool::new(false);
pub(crate) static FAST_FRAME_SKIP: AtomicBool = AtomicBool::new(false);
pub(crate) static FAST_ALLOW_BLACK_CLEAR: AtomicBool = AtomicBool::new(false);
pub(crate) static CUR_FRAME_PRESENT_SKIP: AtomicBool = AtomicBool::new(false);
pub(crate) static CUR_FRAME_ALLOW_BLACK: AtomicBool = AtomicBool::new(false);
pub(crate) static DEVICE_LOST_VIRTUALIZED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IN_D3D_CREATE8: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

type SlotHookEntry = (usize, *const c_void, &'static AtomicUsize);

fn inner_device_hooks() -> [SlotHookEntry; 12] {
    [
        (DEV8_SLOT_PRESENT, inner_hook_present as *const c_void, &INNER_ORIG_PRESENT),
        (DEV8_SLOT_COPY_RECTS, inner_hook_copy_rects as *const c_void, &INNER_ORIG_COPY_RECTS),
        (DEV8_SLOT_BEGIN_SCENE, inner_hook_begin_scene as *const c_void, &INNER_ORIG_BEGIN_SCENE),
        (DEV8_SLOT_END_SCENE, inner_hook_end_scene as *const c_void, &INNER_ORIG_END_SCENE),
        (DEV8_SLOT_CLEAR, inner_hook_clear as *const c_void, &INNER_ORIG_CLEAR),
        (DEV8_SLOT_DRAW_PRIMITIVE, inner_hook_draw_primitive as *const c_void, &INNER_ORIG_DRAW_PRIM),
        (DEV8_SLOT_DRAW_INDEXED_PRIMITIVE, inner_hook_draw_indexed_primitive as *const c_void, &INNER_ORIG_DRAW_IDX_PRIM),
        (DEV8_SLOT_DRAW_PRIMITIVE_UP, inner_hook_draw_primitive_up as *const c_void, &INNER_ORIG_DRAW_PRIM_UP),
        (DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP, inner_hook_draw_indexed_primitive_up as *const c_void, &INNER_ORIG_DRAW_IDX_PRIM_UP),
        (DEV8_SLOT_SET_TRANSFORM, inner_hook_set_transform as *const c_void, &INNER_ORIG_SET_TRANSFORM),
        (DEV8_SLOT_SET_TEXTURE_STAGE_STATE, inner_hook_set_texture_stage_state as *const c_void, &INNER_ORIG_SET_TEXTURE_STAGE_STATE),
        (DEV8_SLOT_SET_VERTEX_SHADER, inner_hook_set_vertex_shader as *const c_void, &INNER_ORIG_SET_VERTEX_SHADER),
    ]
}

fn outer_always_hooks() -> [SlotHookEntry; 2] {
    [
        (DEV8_SLOT_TEST_COOP, hook_test_cooperative_level as *const c_void, &ORIG_TEST_COOP),
        (DEV8_SLOT_PRESENT, hook_present as *const c_void, &ORIG_PRESENT),
    ]
}

fn outer_draw_skip_hooks() -> [SlotHookEntry; 6] {
    [
        (DEV8_SLOT_COPY_RECTS, hook_copy_rects as *const c_void, &ORIG_COPY_RECTS),
        (DEV8_SLOT_CLEAR, hook_clear as *const c_void, &ORIG_CLEAR),
        (DEV8_SLOT_DRAW_PRIMITIVE, hook_draw_primitive as *const c_void, &ORIG_DRAW_PRIM),
        (DEV8_SLOT_DRAW_INDEXED_PRIMITIVE, hook_draw_indexed_primitive as *const c_void, &ORIG_DRAW_IDX_PRIM),
        (DEV8_SLOT_DRAW_PRIMITIVE_UP, hook_draw_primitive_up as *const c_void, &ORIG_DRAW_PRIM_UP),
        (DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP, hook_draw_indexed_primitive_up as *const c_void, &ORIG_DRAW_IDX_PRIM_UP),
    ]
}

fn outer_direct_only_hooks() -> [SlotHookEntry; 5] {
    [
        (DEV8_SLOT_BEGIN_SCENE, hook_begin_scene as *const c_void, &ORIG_BEGIN_SCENE),
        (DEV8_SLOT_END_SCENE, hook_end_scene as *const c_void, &ORIG_END_SCENE),
        (DEV8_SLOT_SET_TRANSFORM, hook_set_transform as *const c_void, &ORIG_SET_TRANSFORM),
        (DEV8_SLOT_SET_TEXTURE_STAGE_STATE, hook_set_texture_stage_state as *const c_void, &ORIG_SET_TEXTURE_STAGE_STATE),
        (DEV8_SLOT_SET_VERTEX_SHADER, hook_set_vertex_shader as *const c_void, &ORIG_SET_VERTEX_SHADER),
    ]
}

#[inline]
fn is_our_device_slot_hook(slot: usize, addr: usize) -> bool {
    let matches = |list: &[SlotHookEntry]| list.iter().any(|&(s, f, _)| s == slot && f as usize == addr);
    matches(&outer_always_hooks())
        || matches(&outer_draw_skip_hooks())
        || matches(&outer_direct_only_hooks())
        || matches(&inner_device_hooks())
}

#[inline]
fn is_our_d3d8_hook_fn(addr: usize) -> bool {
    let matches = |list: &[SlotHookEntry]| list.iter().any(|&(_, f, _)| f as usize == addr);
    addr == hook_direct3d_create8 as *const c_void as usize
        || addr == hook_create_device as *const c_void as usize
        || matches(&outer_always_hooks())
        || matches(&outer_draw_skip_hooks())
        || matches(&outer_direct_only_hooks())
        || matches(&inner_device_hooks())
}

unsafe fn patch_device_table(dev: *mut c_void, hooks: &[SlotHookEntry]) {
    for &(slot, func, orig) in hooks {
        unsafe {
            patch_vtable_slot(dev, slot, func, orig, is_our_d3d8_hook_fn);
        }
    }
}

pub fn set_expected_wrapper_module(h: *mut c_void) {
    if h.is_null() {
        EXPECTED_D3D8_MOD.store(0, Ordering::SeqCst);
        EXPECTED_D3D_CREATE8.store(0, Ordering::SeqCst);
        return;
    }
    unsafe {
        if module_image_slice(h).is_none() {
            return;
        }
        let create_addr =
            GetProcAddress(h, c"Direct3DCreate8".as_ptr().cast()).map_or(0, |f| f as usize);
        EXPECTED_D3D8_MOD.store(h as usize, Ordering::SeqCst);
        if create_addr != 0 && !is_our_d3d8_hook_fn(create_addr) {
            EXPECTED_D3D_CREATE8.store(create_addr, Ordering::SeqCst);
        }
    }
}

/// Reset transient per-game scene & frame-pacing state between Keep-Signed-In `GameStart` cycles.
/// Never clear `ORIG_*` or `INNER_ORIG_*` because hooked DLL vtables stay patched across cycles.
pub fn reset_hook_state() {
    FAST_FRAME_SKIP.store(false, Ordering::Release);
    FAST_ALLOW_BLACK_CLEAR.store(false, Ordering::Release);
    CUR_FRAME_PRESENT_SKIP.store(false, Ordering::Release);
    CUR_FRAME_ALLOW_BLACK.store(false, Ordering::Release);
    DEVICE_LOST_VIRTUALIZED.store(false, Ordering::Release);
    INNER_REAL_DEVICE.store(0, Ordering::Release);
    x86_window::reset_subclass_state();
    OUTER_SCENE_OPEN.store(false, Ordering::Release);
    INNER_SCENE_OPEN.store(false, Ordering::Release);
    reset_present_state();
}

#[inline]
pub(crate) unsafe fn readable(addr: usize, len: usize) -> bool {
    unsafe { is_readable_range(addr as *const u8, len) }
}

#[inline]
pub(crate) unsafe fn read_usize_at(addr: usize) -> Option<usize> {
    unsafe { (addr != 0 && readable(addr, 4)).then(|| (addr as *const usize).read_unaligned()) }
}

unsafe fn record_orig_d3d_create8(orig: *const c_void) {
    let addr = orig as usize;
    if addr == 0 || is_our_d3d8_hook_fn(addr) {
        return;
    }
    unsafe {
        let hmod = module_from_address(addr);
        let is_d3d8 = module_path_and_basename(hmod)
            .is_some_and(|(_, base)| base.eq_ignore_ascii_case("d3d8.dll"));
        if is_d3d8 {
            ORIG_D3D_CREATE8.store(addr, Ordering::SeqCst);
        } else {
            HOOK_LAYER_D3D_CREATE8.store(addr, Ordering::SeqCst);
            let _ = ORIG_D3D_CREATE8.compare_exchange(0, addr, Ordering::SeqCst, Ordering::SeqCst);
        }
    }
}

unsafe fn install_d3d_create8_with(
    patch: impl FnOnce(*const c_void) -> Option<*const c_void>,
) {
    let replacement = hook_direct3d_create8 as *const c_void;
    if let Some(orig) = patch(replacement)
        && orig != replacement
    {
        unsafe {
            record_orig_d3d_create8(orig);
        }
    }
}

pub unsafe fn install_in_module(module: *mut c_void) {
    unsafe {
        if module_path_and_basename(module)
            .is_some_and(|(_, base)| should_skip_d3d8_iat_module(&base))
        {
            return;
        }
        install_d3d_create8_with(|r| patch_iat_in_module(module, "d3d8.dll", "Direct3DCreate8", r));
    }
}

/// Patch `d3d8.dll!Direct3DCreate8` across loaded non-kernel modules while skipping `Ashita.dll`
/// and `Hook.dll` so hook layers' own `DetourAttach` / proxy init always detours `d3d8.dll` cleanly.
pub unsafe fn install_all() {
    unsafe {
        let self_mod = GetModuleHandleA(std::ptr::null());
        for module in loaded_modules() {
            if module == self_mod {
                continue;
            }
            if module_path_and_basename(module)
                .is_some_and(|(_, base)| should_skip_d3d8_iat_module(&base))
            {
                continue;
            }
            install_d3d_create8_with(|r| {
                patch_iat_in_module(module, "d3d8.dll", "Direct3DCreate8", r)
            });
        }
    }
}

unsafe fn looks_like_real_d3d8_device(
    cand: *mut c_void,
    d3d8_base: usize,
    d3d8_end: usize,
) -> bool {
    let p = cand as usize;
    if p < 0x10000 || (p & 3) != 0 {
        return false;
    }
    unsafe {
        if !readable(p, 4) {
            return false;
        }
        let vtbl = *(p as *const usize);
        if vtbl < d3d8_base
            || (vtbl & 3) != 0
            || vtbl.saturating_add(77 * 4) > d3d8_end
            || !readable(vtbl, 77 * 4)
        {
            return false;
        }
        let vptr = vtbl as *const usize;
        for slot in [0usize, 1, 2, 5] {
            let fn_addr = *vptr.add(slot);
            if fn_addr < d3d8_base || fn_addr >= d3d8_end {
                return false;
            }
        }
        for slot in [3usize, 15, 28, 34, 35, 36, 37, 63, 70, 71, 72, 73, 76] {
            let fn_addr = *vptr.add(slot);
            if !(fn_addr >= d3d8_base && fn_addr < d3d8_end) && !is_our_device_slot_hook(slot, fn_addr)
            {
                return false;
            }
        }
        let (p_present, p_begin, p_end, p_clear, p_draw) = (
            *vptr.add(DEV8_SLOT_PRESENT),
            *vptr.add(DEV8_SLOT_BEGIN_SCENE),
            *vptr.add(DEV8_SLOT_END_SCENE),
            *vptr.add(DEV8_SLOT_CLEAR),
            *vptr.add(DEV8_SLOT_DRAW_PRIMITIVE),
        );
        p_present != p_begin
            && p_present != p_end
            && p_present != p_clear
            && p_present != p_draw
            && p_begin != p_end
    }
}

unsafe fn find_wrapped_real_d3d8_device(
    proxy_dev: *mut c_void,
    d3d8_mod: HMODULE,
) -> Option<*mut c_void> {
    if proxy_dev.is_null() || d3d8_mod.is_null() {
        return None;
    }
    unsafe {
        let slice = module_image_slice(d3d8_mod)?;
        let d3d8_base = slice.as_ptr() as usize;
        let d3d8_end = d3d8_base.saturating_add(slice.len());
        let scan_obj = |obj_base: usize, start_off: usize, max_off: usize| -> Option<*mut c_void> {
            for off in (start_off..=max_off).step_by(4) {
                let addr = obj_base.checked_add(off)?;
                if !readable(addr, 4) {
                    break;
                }
                let cand = *(addr as *const *mut c_void);
                if cand != proxy_dev && looks_like_real_d3d8_device(cand, d3d8_base, d3d8_end) {
                    return Some(cand);
                }
            }
            None
        };
        let base = proxy_dev as usize;
        if let Some(found) = scan_obj(base, 4, 256) {
            return Some(found);
        }
        for off in (4..=64).step_by(4) {
            let addr = base.checked_add(off)?;
            if !readable(addr, 4) {
                break;
            }
            let sub = *(addr as *const usize);
            if sub >= 0x10000
                && (sub & 3) == 0
                && sub != base
                && let Some(found) = scan_obj(sub, 0, 64)
            {
                return Some(found);
            }
        }
        None
    }
}

unsafe extern "system" fn hook_direct3d_create8(sdk_version: u32) -> *mut c_void {
    let reentered = IN_D3D_CREATE8.with(|c| c.replace(true));
    struct ReentryGuard(bool);
    impl Drop for ReentryGuard {
        fn drop(&mut self) {
            if !self.0 {
                IN_D3D_CREATE8.with(|c| c.set(false));
            }
        }
    }
    let _guard = ReentryGuard(reentered);

    let expected = EXPECTED_D3D_CREATE8.load(Ordering::Acquire);
    let real_d3d8 = if expected != 0 {
        expected
    } else {
        ORIG_D3D_CREATE8.load(Ordering::Acquire)
    };
    let hook_layer = HOOK_LAYER_D3D_CREATE8.load(Ordering::Acquire);
    let target = if !reentered && hook_layer != 0 {
        hook_layer
    } else {
        real_d3d8
    };
    if target == 0 {
        return std::ptr::null_mut();
    }
    unsafe {
        let f: FnDirect3DCreate8 = std::mem::transmute(target);
        let d3d8 = f(sdk_version);
        if !reentered && !d3d8.is_null() {
            patch_vtable_slot(
                d3d8,
                ID3D8_SLOT_CREATE_DEVICE,
                hook_create_device as *const c_void,
                &ORIG_CREATE_DEVICE,
                is_our_d3d8_hook_fn,
            );
        }
        d3d8
    }
}

unsafe extern "system" fn hook_create_device(
    this: *mut c_void,
    adapter: u32,
    device_type: u32,
    focus_window: HWND,
    behavior_flags: u32,
    present_params: *mut c_void,
    out_device: *mut *mut c_void,
) -> i32 {
    let orig = ORIG_CREATE_DEVICE.load(Ordering::Relaxed);
    if orig == 0 {
        return -1;
    }
    unsafe {
        let f: FnCreateDevice = std::mem::transmute(orig);
        let hr = f(
            this,
            adapter,
            device_type,
            focus_window,
            behavior_flags,
            present_params,
            out_device,
        );
        if hr < 0
            || out_device.is_null()
            || !readable(out_device as usize, std::mem::size_of::<usize>())
            || (*out_device).is_null()
        {
            return hr;
        }

        if !present_params.is_null()
            && readable(present_params as usize, 32)
            && let Some(state) = gfx_state()
        {
            let pp = present_params as *const u32;
            state.set_d3d_present_info(
                std::ptr::read_unaligned(pp),
                std::ptr::read_unaligned(pp.add(1)),
                std::ptr::read_unaligned(pp.add(7)) != 0,
            );
        }
        if let Some(state) = gfx_state() {
            state.game_hwnd.store(focus_window as isize, Ordering::Release);
        }
        if !focus_window.is_null() {
            x86_window::subclass_game_window(focus_window);
            x86_window::ensure_window_big_icon(focus_window);
            let (desired_pos, desired_sz) = match gfx_state() {
                Some(state) => {
                    state.reset_initial_pos_settled();
                    (state.desired_window_pos(), state.desired_window_size())
                }
                None => (None, None),
            };
            if desired_pos.is_some() || desired_sz.is_some() {
                apply_desired_placement(focus_window, desired_pos, desired_sz, false);
            }
            if desired_pos.is_none() {
                x86_window::snap_borderless_fullscreen_to_monitor(focus_window);
            }
        }

        let dev = *out_device;
        let dev_addr = dev as usize;
        if dev_addr < 0x10000
            || (dev_addr & 3) != 0
            || !readable(dev_addr, std::mem::size_of::<usize>())
        {
            return hr;
        }
        let outer_vtbl = *(dev as *const usize);
        let outer_mod = module_from_address(outer_vtbl);
        let expected_mod = EXPECTED_D3D8_MOD.load(Ordering::Acquire) as HMODULE;
        let d3d8_mod = if !expected_mod.is_null() {
            expected_mod
        } else {
            GetModuleHandleA(c"d3d8.dll".as_ptr().cast())
        };
        let outer_mod_name = module_path_and_basename(outer_mod)
            .map(|(_, b)| b)
            .unwrap_or_else(|| "unknown".into());
        let passthrough = gfx_state().is_some_and(|s| s.is_passthrough_only());
        let is_proxy = !passthrough && !d3d8_mod.is_null() && outer_mod != d3d8_mod;

        let mut hooked_inner = false;
        if is_proxy
            && let Some(real_dev) = find_wrapped_real_d3d8_device(dev, d3d8_mod)
            && *(real_dev as *const usize) != outer_vtbl
        {
            patch_device_table(real_dev, &inner_device_hooks());
            INNER_REAL_DEVICE.store(real_dev as usize, Ordering::Release);
            hooked_inner = true;
        }
        if !hooked_inner {
            INNER_REAL_DEVICE.store(0, Ordering::Release);
        }

        if let Some(state) = gfx_state() {
            state.set_hook_metadata(hooked_inner, outer_mod_name);
        }

        patch_device_table(dev, &outer_always_hooks());
        if passthrough {
            FAST_FRAME_SKIP.store(false, Ordering::Release);
            FAST_ALLOW_BLACK_CLEAR.store(false, Ordering::Release);
        } else {
            patch_device_table(dev, &outer_draw_skip_hooks());
            if !hooked_inner {
                patch_device_table(dev, &outer_direct_only_hooks());
            }
        }
        hr
    }
}

macro_rules! d3d8_scene_hooks {
    ($begin_fn:ident, $end_fn:ident, $orig_begin:ident, $orig_end:ident, $open_flag:ident) => {
        unsafe extern "system" fn $begin_fn(this: *mut c_void) -> i32 {
            if frame_skip_active() {
                return 0;
            }
            let orig = $orig_begin.load(Ordering::Relaxed);
            if orig == 0 {
                return 0;
            }
            unsafe {
                let f: FnScene = std::mem::transmute(orig);
                let hr = f(this);
                if hr >= 0 {
                    $open_flag.store(true, Ordering::Relaxed);
                }
                hr
            }
        }

        unsafe extern "system" fn $end_fn(this: *mut c_void) -> i32 {
            if !$open_flag.load(Ordering::Relaxed) {
                return 0;
            }
            $open_flag.store(false, Ordering::Relaxed);
            let orig = $orig_end.load(Ordering::Relaxed);
            if orig == 0 {
                return 0;
            }
            unsafe {
                let f: FnScene = std::mem::transmute(orig);
                f(this)
            }
        }
    };
}

macro_rules! d3d8_skip_hook {
    ($fn_name:ident, $orig_slot:ident, ($($arg:ident : $ty:ty),+ $(,)?)) => {
        unsafe extern "system" fn $fn_name(this: *mut c_void, $($arg: $ty),+) -> i32 {
            if frame_skip_active() {
                return 0;
            }
            let orig = $orig_slot.load(Ordering::Relaxed);
            if orig == 0 {
                return 0;
            }
            unsafe {
                let f: unsafe extern "system" fn(*mut c_void, $($ty),+) -> i32 =
                    std::mem::transmute(orig);
                f(this, $($arg),+)
            }
        }
    };
}

macro_rules! d3d8_state_hooks {
    ($st_fn:ident, $stss_fn:ident, $svs_fn:ident, $orig_st:ident, $orig_stss:ident, $orig_svs:ident) => {
        unsafe extern "system" fn $st_fn(
            this: *mut c_void,
            state_type: u32,
            matrix: *const c_void,
        ) -> i32 {
            unsafe {
                dispatch_set_transform($orig_st.load(Ordering::Relaxed), this, state_type, matrix)
            }
        }

        unsafe extern "system" fn $stss_fn(
            this: *mut c_void,
            stage: u32,
            state_type: u32,
            value: u32,
        ) -> i32 {
            unsafe {
                dispatch_set_texture_stage_state(
                    $orig_stss.load(Ordering::Relaxed),
                    this,
                    stage,
                    state_type,
                    value,
                )
            }
        }

        unsafe extern "system" fn $svs_fn(this: *mut c_void, handle: u32) -> i32 {
            unsafe {
                dispatch_set_vertex_shader(
                    $orig_svs.load(Ordering::Relaxed),
                    $orig_stss.load(Ordering::Relaxed),
                    this,
                    handle,
                )
            }
        }
    };
}

macro_rules! d3d8_skip_hook_pair {
    ($outer:ident, $orig_outer:ident, $inner:ident, $orig_inner:ident, ($($arg:ident : $ty:ty),+ $(,)?)) => {
        d3d8_skip_hook!($outer, $orig_outer, ($($arg: $ty),+));
        d3d8_skip_hook!($inner, $orig_inner, ($($arg: $ty),+));
    };
}

d3d8_scene_hooks!(hook_begin_scene, hook_end_scene, ORIG_BEGIN_SCENE, ORIG_END_SCENE, OUTER_SCENE_OPEN);
d3d8_scene_hooks!(inner_hook_begin_scene, inner_hook_end_scene, INNER_ORIG_BEGIN_SCENE, INNER_ORIG_END_SCENE, INNER_SCENE_OPEN);

d3d8_skip_hook_pair!(hook_copy_rects, ORIG_COPY_RECTS, inner_hook_copy_rects, INNER_ORIG_COPY_RECTS, (src_surf: *mut c_void, src_rects: *const c_void, count: u32, dst_surf: *mut c_void, dst_pts: *const c_void));
d3d8_skip_hook_pair!(hook_clear, ORIG_CLEAR, inner_hook_clear, INNER_ORIG_CLEAR, (count: u32, rects: *const c_void, flags: u32, color: u32, z: f32, stencil: u32));
d3d8_skip_hook_pair!(hook_draw_primitive, ORIG_DRAW_PRIM, inner_hook_draw_primitive, INNER_ORIG_DRAW_PRIM, (prim_type: u32, start_vertex: u32, prim_count: u32));
d3d8_skip_hook_pair!(hook_draw_indexed_primitive, ORIG_DRAW_IDX_PRIM, inner_hook_draw_indexed_primitive, INNER_ORIG_DRAW_IDX_PRIM, (prim_type: u32, min_index: u32, num_vertices: u32, start_index: u32, prim_count: u32));
d3d8_skip_hook_pair!(hook_draw_primitive_up, ORIG_DRAW_PRIM_UP, inner_hook_draw_primitive_up, INNER_ORIG_DRAW_PRIM_UP, (prim_type: u32, prim_count: u32, vertex_data: *const c_void, stride: u32));
d3d8_skip_hook_pair!(hook_draw_indexed_primitive_up, ORIG_DRAW_IDX_PRIM_UP, inner_hook_draw_indexed_primitive_up, INNER_ORIG_DRAW_IDX_PRIM_UP, (prim_type: u32, min_vertex_index: u32, num_vertices: u32, prim_count: u32, index_data: *const c_void, index_format: u32, vertex_data: *const c_void, stride: u32));

d3d8_state_hooks!(hook_set_transform, hook_set_texture_stage_state, hook_set_vertex_shader, ORIG_SET_TRANSFORM, ORIG_SET_TEXTURE_STAGE_STATE, ORIG_SET_VERTEX_SHADER);
d3d8_state_hooks!(inner_hook_set_transform, inner_hook_set_texture_stage_state, inner_hook_set_vertex_shader, INNER_ORIG_SET_TRANSFORM, INNER_ORIG_SET_TEXTURE_STAGE_STATE, INNER_ORIG_SET_VERTEX_SHADER);
