//! 32-bit x86 D3D8 frame-present orchestration, device-lost survival, `FFXiMain` runtime
//! cutscene/zone/FPS probes, 3D-only anisotropic filtering, and ultrawide projection scaling.

use crate::d3d8::{
    classify_coop_level_hr, classify_texture_stage_aniso, effective_skip_gpu_draw, gfx_state,
    is_2d_ui_vertex_shader, scale_ultrawide_projection, should_virtualize_hr, DeviceLostGuard,
    FrameRateDivisorTracker, GfxRuntimeState, D3DTEXF_ANISOTROPIC, D3DTEXF_LINEAR,
    D3DTS_PROJECTION, D3DTSS_MAXANISOTROPY, D3DTSS_MINFILTER, D3D_OK, S_PRESENT_MODE_CHANGED,
};
use crate::d3d8_hooks::{
    read_usize_at, readable, CUR_FRAME_ALLOW_BLACK, CUR_FRAME_PRESENT_SKIP,
    DEV8_SLOT_RESOURCE_MANAGER_DISCARD_BYTES, DEVICE_LOST_VIRTUALIZED, FAST_ALLOW_BLACK_CLEAR,
    FAST_FRAME_SKIP, INNER_ORIG_CLEAR, INNER_ORIG_PRESENT, INNER_REAL_DEVICE, ORIG_CLEAR,
    ORIG_PRESENT, ORIG_TEST_COOP,
};
use crate::eco::monotonic_now_ms;
use crate::iat::is_writable_range;
use crate::layout::FfxiRuntimeProbes;
use crate::win32_util::win::is_running_under_wine;
use crate::window::{apply_desired_placement, x86_window};
use crystal_ipc::NativeFpsMode;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GetForegroundWindow, GetWindowTextW, IsIconic, IsWindowVisible,
    SetForegroundWindow,
};

const D3DCLEAR_TARGET: u32 = 0x0000_0001;

type FnTestCoop = unsafe extern "system" fn(*mut c_void) -> i32;
type FnResourceManagerDiscardBytes = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnPresent =
    unsafe extern "system" fn(*mut c_void, *const c_void, *const c_void, HWND, *const c_void) -> i32;
type FnClear =
    unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32, u32, f32, u32) -> i32;
type FnSetTransform = unsafe extern "system" fn(*mut c_void, u32, *const c_void) -> i32;
type FnSetTextureStageState = unsafe extern "system" fn(*mut c_void, u32, u32, u32) -> i32;
type FnSetVertexShader = unsafe extern "system" fn(*mut c_void, u32) -> i32;

static PROBE_EVENT_LOCK_BYTE: AtomicUsize = AtomicUsize::new(0);
static PROBE_PLAYER_IDX_PTR: AtomicUsize = AtomicUsize::new(0);
static PROBE_ENTITY_TABLE_PTR: AtomicUsize = AtomicUsize::new(0);
static PROBE_WORLD_MODE_PTR: AtomicUsize = AtomicUsize::new(0);
static PROBE_CHDUMMY_MENU_PTR: AtomicUsize = AtomicUsize::new(0);
static PROBE_FRAME_RATE_DIVISOR_VA: AtomicUsize = AtomicUsize::new(0);

static DEVICE_LOST_GUARD: Mutex<DeviceLostGuard> = Mutex::new(DeviceLostGuard::new());
static IN_2D_UI: AtomicBool = AtomicBool::new(false);
static STAGE_LINEAR_MASK: AtomicU8 = AtomicU8::new(0);
static DIVISOR_TRACKER: Mutex<FrameRateDivisorTracker> =
    Mutex::new(FrameRateDivisorTracker::new());

thread_local! {
    static LAST_FRAME_START: std::cell::Cell<Option<(Instant, Instant)>> =
        const { std::cell::Cell::new(None) };
}

fn set_probe_ptrs(probes: FfxiRuntimeProbes) {
    PROBE_EVENT_LOCK_BYTE.store(probes.event_lock_byte, Ordering::Release);
    PROBE_PLAYER_IDX_PTR.store(probes.player_idx_ptr, Ordering::Release);
    PROBE_ENTITY_TABLE_PTR.store(probes.entity_table_ptr, Ordering::Release);
    PROBE_WORLD_MODE_PTR.store(probes.world_mode_ptr, Ordering::Release);
    PROBE_CHDUMMY_MENU_PTR.store(probes.chdummy_menu_ptr, Ordering::Release);
    PROBE_FRAME_RATE_DIVISOR_VA.store(probes.frame_rate_divisor_va, Ordering::Release);
    if let Ok(mut tracker) = DIVISOR_TRACKER.lock() {
        tracker.reset();
    }
}

/// RAII guard clearing runtime probe pointers before `FFXiMain.dll` unloads.
pub struct RuntimeProbeGuard {
    _armed: (),
}

impl Drop for RuntimeProbeGuard {
    fn drop(&mut self) {
        set_probe_ptrs(FfxiRuntimeProbes::default());
        if let Some(state) = gfx_state() {
            state.eco.set_game_context(false, false);
        }
    }
}

pub unsafe fn arm_ffxi_runtime_probes(probes: FfxiRuntimeProbes) -> RuntimeProbeGuard {
    set_probe_ptrs(probes);
    RuntimeProbeGuard { _armed: () }
}

static LAST_TITLE_POLL_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static XIRIS_PAD_WAKE_SENT: AtomicBool = AtomicBool::new(false);

#[inline]
fn should_refresh_window_title(now_ms: u64) -> bool {
    let prev = LAST_TITLE_POLL_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) >= 500 {
        LAST_TITLE_POLL_MS.store(now_ms, Ordering::Relaxed);
        true
    } else {
        false
    }
}

pub(crate) fn reset_present_state() {
    if let Ok(mut guard) = DEVICE_LOST_GUARD.lock() {
        guard.reset();
    }
    IN_2D_UI.store(false, Ordering::Release);
    STAGE_LINEAR_MASK.store(0, Ordering::Release);
    LAST_TITLE_POLL_MS.store(0, Ordering::Relaxed);
    XIRIS_PAD_WAKE_SENT.store(false, Ordering::Release);
    if let Ok(mut tracker) = DIVISOR_TRACKER.lock() {
        tracker.reset();
    }
    LAST_FRAME_START.with(|c| c.set(None));
}

#[inline(always)]
pub(crate) fn frame_skip_active() -> bool {
    FAST_FRAME_SKIP.load(Ordering::Relaxed)
}

unsafe fn poll_ffxi_game_context(state: &GfxRuntimeState) {
    let wm_ptr = PROBE_WORLD_MODE_PTR.load(Ordering::Acquire);
    let chdummy_ptr = PROBE_CHDUMMY_MENU_PTR.load(Ordering::Acquire);
    let ev_byte = PROBE_EVENT_LOCK_BYTE.load(Ordering::Acquire);
    let pidx_ptr = PROBE_PLAYER_IDX_PTR.load(Ordering::Acquire);
    let etbl_ptr = PROBE_ENTITY_TABLE_PTR.load(Ordering::Acquire);
    if wm_ptr == 0 && chdummy_ptr == 0 && ev_byte == 0 && pidx_ptr == 0 {
        return;
    }

    unsafe {
        let world_mode = read_usize_at(wm_ptr).and_then(|obj| read_usize_at(obj)).map(|v| v as u32);
        let chdummy_open = read_usize_at(chdummy_ptr)
            .and_then(|obj| obj.checked_add(8))
            .and_then(|p8| read_usize_at(p8))
            .is_some_and(|v| v >= 0x10000);

        let in_zone_load = world_mode == Some(112) || chdummy_open;
        let mut in_cutscene = false;
        if !in_zone_load && world_mode.is_none_or(|m| m == 96) {
            if ev_byte != 0 && readable(ev_byte, 1) && *(ev_byte as *const u8) != 0 {
                in_cutscene = true;
            } else if pidx_ptr != 0 && etbl_ptr != 0 && readable(pidx_ptr, 2) {
                let idx = (pidx_ptr as *const u16).read_unaligned() as usize;
                if (1..2304).contains(&idx)
                    && let Some(ent) = etbl_ptr.checked_add(idx * 4).and_then(|s| read_usize_at(s))
                    && let Some(flags_va) = ent.checked_add(0x128)
                    && readable(flags_va, 8)
                {
                    let f0 = (flags_va as *const u32).read_unaligned();
                    let f1 = ((flags_va + 4) as *const u32).read_unaligned();
                    in_cutscene = (f0 & 0x8000) != 0 || (f1 & 0x2000) != 0;
                }
            }
        }
        state.eco.set_game_context(in_cutscene, in_zone_load);
    }
}

unsafe fn sync_frame_rate_divisor(state: &GfxRuntimeState) {
    let mode = state.native_fps();
    let Ok(mut tracker) = DIVISOR_TRACKER.try_lock() else {
        return;
    };
    if mode == NativeFpsMode::Off && !tracker.has_written_divisor() {
        return;
    }
    let ptr_va = PROBE_FRAME_RATE_DIVISOR_VA.load(Ordering::Acquire);
    if ptr_va == 0 {
        if mode == NativeFpsMode::Off {
            tracker.reset();
        }
        return;
    }
    unsafe {
        if !readable(ptr_va, std::mem::size_of::<usize>()) {
            return;
        }
        let obj = (ptr_va as *const usize).read_unaligned();
        let Some(div_addr) = obj.checked_add(48) else {
            return;
        };
        if !is_writable_range(div_addr as *const u8, std::mem::size_of::<u32>()) {
            return;
        }
        let current = (div_addr as *const u32).read_unaligned();
        let (write_val, ext_zero) =
            tracker.sync_divisor(mode, state.in_cutscene(), Some(current));
        if ext_zero {
            state.note_divisor_externally_zeroed();
        }
        if let Some(target) = write_val {
            (div_addr as *mut u32).write_unaligned(target);
        }
    }
}

fn handle_present_hr(real_hr: i32, state: Option<&GfxRuntimeState>) -> i32 {
    if real_hr == D3D_OK || real_hr == S_PRESENT_MODE_CHANGED {
        return D3D_OK;
    }
    if !should_virtualize_hr(real_hr) {
        return real_hr;
    }
    let passthrough = state.is_some_and(GfxRuntimeState::is_passthrough_only);
    let masked = DEVICE_LOST_GUARD
        .lock()
        .map_or(D3D_OK, |mut guard| guard.on_present(real_hr, monotonic_now_ms()));
    DEVICE_LOST_VIRTUALIZED.store(true, Ordering::Release);
    FAST_FRAME_SKIP.store(effective_skip_gpu_draw(passthrough, true, false), Ordering::Relaxed);
    FAST_ALLOW_BLACK_CLEAR.store(false, Ordering::Relaxed);
    if let Some(s) = state {
        s.set_device_lost_virtualized(true);
    }
    masked
}

unsafe fn discard_managed_vram(dev: *mut c_void) {
    let dev_addr = dev as usize;
    if dev_addr < 0x10000 || (dev_addr & 3) != 0 {
        return;
    }
    unsafe {
        if !readable(dev_addr, std::mem::size_of::<usize>()) {
            return;
        }
        let vtable = *(dev as *const *const usize);
        let vt_addr = vtable as usize;
        let Some(slot_addr) = vt_addr.checked_add(
            DEV8_SLOT_RESOURCE_MANAGER_DISCARD_BYTES * std::mem::size_of::<usize>(),
        ) else {
            return;
        };
        if vt_addr < 0x10000
            || (vt_addr & 3) != 0
            || !readable(slot_addr, std::mem::size_of::<usize>())
        {
            return;
        }
        let fn_addr = *(slot_addr as *const usize);
        if fn_addr >= 0x10000 {
            let f: FnResourceManagerDiscardBytes = std::mem::transmute(fn_addr);
            let _ = f(dev, 0);
        }
    }
}

pub(crate) unsafe extern "system" fn hook_test_cooperative_level(this: *mut c_void) -> i32 {
    let orig = ORIG_TEST_COOP.load(Ordering::Relaxed);
    if orig == 0 {
        return D3D_OK;
    }
    let now_ms = monotonic_now_ms();
    if !DEVICE_LOST_GUARD
        .lock()
        .map_or(true, |guard| guard.should_poll_real_coop(now_ms))
    {
        return D3D_OK;
    }
    let real_hr = unsafe {
        let f: FnTestCoop = std::mem::transmute(orig);
        f(this)
    };
    let prev_virt = DEVICE_LOST_VIRTUALIZED.load(Ordering::Acquire);
    let action = DEVICE_LOST_GUARD.lock().map_or_else(
        |_| classify_coop_level_hr(real_hr, prev_virt),
        |mut guard| guard.on_test_cooperative_level(real_hr, now_ms),
    );
    if action.virtualized != prev_virt {
        DEVICE_LOST_VIRTUALIZED.store(action.virtualized, Ordering::Release);
        if action.virtualized {
            FAST_ALLOW_BLACK_CLEAR.store(false, Ordering::Relaxed);
        }
        if let Some(state) = gfx_state() {
            state.set_device_lost_virtualized(action.virtualized);
            let skip = effective_skip_gpu_draw(
                state.is_passthrough_only(),
                action.virtualized,
                state.eco.should_skip_gpu_draw(),
            );
            FAST_FRAME_SKIP.store(skip, Ordering::Relaxed);
        } else {
            FAST_FRAME_SKIP.store(action.virtualized, Ordering::Relaxed);
        }
    }
    action.return_hr
}

struct PresentArgs {
    src_rect: *const c_void,
    dst_rect: *const c_void,
    dst_hwnd: HWND,
    dirty_region: *const c_void,
}

unsafe fn maybe_present_single_black_clear(
    this: *mut c_void,
    state: &GfxRuntimeState,
    clear_fn_addr: usize,
    present_fn_addr: usize,
    args: PresentArgs,
) {
    if !state.consume_black_clear_budget() {
        return;
    }
    unsafe {
        if clear_fn_addr != 0 {
            let clear_fn: FnClear = std::mem::transmute(clear_fn_addr);
            let _ = clear_fn(this, 0, std::ptr::null(), D3DCLEAR_TARGET, 0xFF00_0000, 1.0, 0);
        }
        if present_fn_addr != 0 {
            let present_fn: FnPresent = std::mem::transmute(present_fn_addr);
            let _ = present_fn(this, args.src_rect, args.dst_rect, args.dst_hwnd, args.dirty_region);
        }
    }
}

pub(crate) unsafe extern "system" fn hook_present(
    this: *mut c_void,
    src_rect: *const c_void,
    dst_rect: *const c_void,
    dst_hwnd: HWND,
    dirty_region: *const c_void,
) -> i32 {
    unsafe {
        let Some(state) = gfx_state() else {
            let orig = ORIG_PRESENT.load(Ordering::Relaxed);
            if orig == 0 {
                return 0;
            }
            let f: FnPresent = std::mem::transmute(orig);
            return f(this, src_rect, dst_rect, dst_hwnd, dirty_region);
        };

        let passthrough = state.is_passthrough_only();
        let dev_lost_before = DEVICE_LOST_VIRTUALIZED.load(Ordering::Acquire);
        let inner_hooked = !passthrough && state.is_inner_real_hooked();
        let cur_skip_gpu = effective_skip_gpu_draw(
            passthrough,
            dev_lost_before,
            FAST_FRAME_SKIP.load(Ordering::Relaxed),
        );
        let cur_allow_black =
            !dev_lost_before && !passthrough && FAST_ALLOW_BLACK_CLEAR.load(Ordering::Relaxed);

        CUR_FRAME_PRESENT_SKIP.store(cur_skip_gpu, Ordering::Relaxed);
        CUR_FRAME_ALLOW_BLACK.store(cur_allow_black, Ordering::Relaxed);
        if !cur_skip_gpu {
            state.draw_frame_count.fetch_add(1, Ordering::Relaxed);
        }

        let hr = if cur_skip_gpu && !inner_hooked {
            if cur_allow_black {
                maybe_present_single_black_clear(
                    this,
                    state,
                    ORIG_CLEAR.load(Ordering::Relaxed),
                    ORIG_PRESENT.load(Ordering::Relaxed),
                    PresentArgs { src_rect, dst_rect, dst_hwnd, dirty_region },
                );
            }
            D3D_OK
        } else {
            let orig = ORIG_PRESENT.load(Ordering::Relaxed);
            let raw_hr = if orig == 0 {
                D3D_OK
            } else {
                let f: FnPresent = std::mem::transmute(orig);
                f(this, src_rect, dst_rect, dst_hwnd, dirty_region)
            };
            if dev_lost_before {
                D3D_OK
            } else {
                handle_present_hr(raw_hr, Some(state))
            }
        };

        let frames = state.frame_count.fetch_add(1, Ordering::Relaxed) + 1;
        let is_fast_full = passthrough || state.eco.is_full_mode();
        let hwnd = state.game_hwnd.load(Ordering::Acquire) as HWND;

        if !hwnd.is_null() {
            if state.has_pending_foreground()
                && IsWindowVisible(hwnd) != 0
                && IsIconic(hwnd) == 0
                && state.take_pending_foreground()
            {
                BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
            }
            let fg = GetForegroundWindow();
            let visible = IsWindowVisible(hwnd) != 0;
            let iconic = IsIconic(hwnd) != 0;
            let focused = visible
                && !iconic
                && fg == hwnd
                && (!is_running_under_wine() || state.wm_focused());
            state.eco.set_focused(focused);
            if !passthrough && state.eco.hover_to_peek_enabled() {
                x86_window::poll_hover_to_peek(hwnd, state);
            } else if !passthrough {
                state.eco.set_hovered(false);
            }
            if frames == 1 || should_refresh_window_title(monotonic_now_ms()) {
                let mut title_buf = [0u16; 256];
                let n = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) as usize;
                if n > 0 && n < title_buf.len() {
                    let s = String::from_utf16_lossy(&title_buf[..n]).trim().to_string();
                    state.cache_window_title((!s.is_empty()).then_some(s));
                }
            }
            if !passthrough && (!is_fast_full || state.window_hidden.load(Ordering::Relaxed)) {
                state.sync_window_visibility();
            }
            if frames == 12 && state.claim_initial_pos_settlement() {
                apply_desired_placement(
                    hwnd,
                    state.desired_window_pos(),
                    state.desired_window_size(),
                    false,
                );
            }
            if passthrough
                && frames >= 120
                && !XIRIS_PAD_WAKE_SENT.load(Ordering::Relaxed)
                && !crate::runtime::is_gamepad_enum_skipped()
                && !XIRIS_PAD_WAKE_SENT.swap(true, Ordering::AcqRel)
            {
                let _ = crate::window::post_device_change(hwnd as isize);
            }
        }

        if state.should_poll_game_context(frames) {
            poll_ffxi_game_context(state);
        }
        if !passthrough {
            sync_frame_rate_divisor(state);
        }

        let decision = state.eco.decide_next_frame();
        let dev_lost_now = DEVICE_LOST_VIRTUALIZED.load(Ordering::Acquire);
        FAST_FRAME_SKIP.store(
            effective_skip_gpu_draw(passthrough, dev_lost_now, decision.skip_gpu_draw),
            Ordering::Relaxed,
        );
        FAST_ALLOW_BLACK_CLEAR.store(
            !passthrough && !dev_lost_now && decision.allow_black_clear,
            Ordering::Relaxed,
        );
        state.set_eco_state(decision.state);
        if dev_lost_now || !decision.skip_gpu_draw || !decision.allow_black_clear {
            state.reset_black_clear_budget();
        }

        if !dev_lost_now && state.try_claim_ghost_vram_eviction_at(monotonic_now_ms(), decision) {
            let target_dev = if inner_hooked {
                let inner = INNER_REAL_DEVICE.load(Ordering::Acquire) as *mut c_void;
                if !inner.is_null() { inner } else { this }
            } else {
                this
            };
            discard_managed_vram(target_dev);
            if state.eco.try_claim_ghost_ram_trim() {
                state.mark_pending_ram_trim();
            }
        }

        let pacing_cap = if dev_lost_now {
            decision.fps_cap.or(Some(20))
        } else {
            decision.fps_cap
        };
        let now = Instant::now();
        LAST_FRAME_START.with(|cell| {
            if let Some((prev_wall, prev_anchor)) = cell.get() {
                let (frame_end, next_anchor) = state.eco.pace_frame_deadline_for_decision(
                    prev_wall,
                    prev_anchor,
                    now,
                    pacing_cap,
                );
                cell.set(Some((frame_end, next_anchor)));
            } else {
                cell.set(Some((now, now)));
            }
        });

        hr
    }
}

pub(crate) unsafe extern "system" fn inner_hook_present(
    this: *mut c_void,
    src_rect: *const c_void,
    dst_rect: *const c_void,
    dst_hwnd: HWND,
    dirty_region: *const c_void,
) -> i32 {
    if DEVICE_LOST_VIRTUALIZED.load(Ordering::Acquire) {
        return D3D_OK;
    }
    if CUR_FRAME_PRESENT_SKIP.load(Ordering::Relaxed)
        && let Some(state) = gfx_state()
    {
        if CUR_FRAME_ALLOW_BLACK.load(Ordering::Relaxed) {
            unsafe {
                maybe_present_single_black_clear(
                    this,
                    state,
                    INNER_ORIG_CLEAR.load(Ordering::Relaxed),
                    INNER_ORIG_PRESENT.load(Ordering::Relaxed),
                    PresentArgs { src_rect, dst_rect, dst_hwnd, dirty_region },
                );
            }
        }
        return D3D_OK;
    }
    let orig = INNER_ORIG_PRESENT.load(Ordering::Relaxed);
    if orig == 0 {
        return D3D_OK;
    }
    unsafe {
        let f: FnPresent = std::mem::transmute(orig);
        let hr = f(this, src_rect, dst_rect, dst_hwnd, dirty_region);
        handle_present_hr(hr, gfx_state().map(|s| s.as_ref()))
    }
}

pub(crate) unsafe fn dispatch_set_transform(
    orig_addr: usize,
    this: *mut c_void,
    state_type: u32,
    matrix: *const c_void,
) -> i32 {
    if orig_addr == 0 {
        return D3D_OK;
    }
    unsafe {
        let f: FnSetTransform = std::mem::transmute(orig_addr);
        if state_type == D3DTS_PROJECTION
            && !matrix.is_null()
            && let Some(state) = gfx_state()
            && state.ultrawide_aspect()
            && !state.is_passthrough_only()
        {
            let (bb_w, bb_h) = state.backbuffer_dims();
            if bb_w >= 320 && bb_h >= 240 && readable(matrix as usize, 64) {
                let raw = (matrix as *const [f32; 16]).read_unaligned();
                if let Some(scaled) = scale_ultrawide_projection(&raw, bb_w, bb_h) {
                    return f(this, state_type, scaled.as_ptr().cast());
                }
            }
        }
        f(this, state_type, matrix)
    }
}

pub(crate) unsafe fn dispatch_set_texture_stage_state(
    orig_addr: usize,
    this: *mut c_void,
    stage: u32,
    state_type: u32,
    value: u32,
) -> i32 {
    if orig_addr == 0 {
        return D3D_OK;
    }
    unsafe {
        let f: FnSetTextureStageState = std::mem::transmute(orig_addr);
        if (state_type == D3DTSS_MINFILTER || state_type == D3DTSS_MAXANISOTROPY)
            && stage < 8
            && let Some(state) = gfx_state()
            && !state.is_passthrough_only()
        {
            let aniso_level = state.anisotropic_filtering().level();
            if aniso_level > 0 {
                let in_2d = IN_2D_UI.load(Ordering::Relaxed);
                let mut mask = STAGE_LINEAR_MASK.load(Ordering::Relaxed);
                let (extra_aniso, eff_val) = classify_texture_stage_aniso(
                    stage,
                    state_type,
                    value,
                    aniso_level,
                    in_2d,
                    &mut mask,
                );
                STAGE_LINEAR_MASK.store(mask, Ordering::Relaxed);
                if let Some(max_aniso) = extra_aniso {
                    let _ = f(this, stage, D3DTSS_MAXANISOTROPY, max_aniso);
                }
                return f(this, stage, state_type, eff_val);
            }
        }
        f(this, stage, state_type, value)
    }
}

pub(crate) unsafe fn dispatch_set_vertex_shader(
    orig_svs_addr: usize,
    orig_stss_addr: usize,
    this: *mut c_void,
    handle: u32,
) -> i32 {
    if orig_svs_addr == 0 {
        return D3D_OK;
    }
    unsafe {
        let f: FnSetVertexShader = std::mem::transmute(orig_svs_addr);
        let hr = f(this, handle);
        let now_2d = is_2d_ui_vertex_shader(handle);
        let prev_2d = IN_2D_UI.swap(now_2d, Ordering::Relaxed);
        if now_2d != prev_2d
            && orig_stss_addr != 0
            && let Some(state) = gfx_state()
            && !state.is_passthrough_only()
        {
            let aniso_level = state.anisotropic_filtering().level();
            let mask = STAGE_LINEAR_MASK.load(Ordering::Relaxed);
            if aniso_level > 0 && mask != 0 {
                let stss: FnSetTextureStageState = std::mem::transmute(orig_stss_addr);
                for stage in 0u32..8 {
                    if (mask & (1u8 << stage)) != 0 {
                        let (max_aniso, min_filter) = if now_2d {
                            (1, D3DTEXF_LINEAR)
                        } else {
                            (aniso_level, D3DTEXF_ANISOTROPIC)
                        };
                        let _ = stss(this, stage, D3DTSS_MAXANISOTROPY, max_aniso);
                        let _ = stss(this, stage, D3DTSS_MINFILTER, min_filter);
                    }
                }
            }
        }
        hr
    }
}
