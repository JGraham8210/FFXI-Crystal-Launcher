//! 3-Tier Eco / Zero-GPU / Ghost Box, Device-Lost Survival, Native 60 FPS,
//! 3D-Only Anisotropic Filtering, and Ultrawide Auto-Aspect runtime state (`GfxRuntimeState`).
//!
//! Pure policy state machines live in [`crate::d3d8_policy`], window management in
//! [`crate::window`], and 32-bit x86 D3D8 vtable/IAT hooks in [`crate::d3d8_hooks`].

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub use crate::d3d8_policy::*;
#[cfg(not(any(test, all(windows, target_arch = "x86"))))]
use crate::d3d8_policy::encode_aniso_mode;
use crate::eco::EcoController;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::eco::FrameDecision;
use crystal_ipc::{AnisoMode, EcoRuntimeState, NativeFpsMode, Telemetry};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicIsize, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering,
};
use std::sync::{Arc, Mutex, OnceLock};

const ECO_STATES: [EcoRuntimeState; 10] = [
    EcoRuntimeState::Full,
    EcoRuntimeState::ForegroundCap,
    EcoRuntimeState::EcoFps,
    EcoRuntimeState::ZeroGpuBlack,
    EcoRuntimeState::ZeroGpuPeek,
    EcoRuntimeState::HoverPeek,
    EcoRuntimeState::Ghost,
    EcoRuntimeState::CutsceneBoost,
    EcoRuntimeState::ZoneSafeCap,
    EcoRuntimeState::Passthrough,
];

fn encode_eco_state(s: EcoRuntimeState) -> u8 {
    ECO_STATES.iter().position(|&v| v == s).unwrap_or(0) as u8
}

fn decode_eco_state(raw: u8) -> EcoRuntimeState {
    ECO_STATES.get(raw as usize).copied().unwrap_or(EcoRuntimeState::Full)
}

/// Shared runtime state observed by both the D3D8 render thread and IPC command thread.
pub struct GfxRuntimeState {
    pub eco: Arc<EcoController>,
    pub game_hwnd: AtomicIsize,
    pub window_hidden: AtomicBool,
    pub frame_count: AtomicU64,
    pub draw_frame_count: AtomicU64,
    pub last_fps_x10: AtomicU64,
    pub last_draw_fps_x10: AtomicU64,
    pub cpu_percent_x10: AtomicU32,
    pub ram_mb: AtomicU32,
    last_eco_state: AtomicU8,
    audio_muted: AtomicBool,
    asset_pool_mib: AtomicU16,
    asset_pool_verified: AtomicBool,
    pending_ram_trim: AtomicBool,
    wm_focused: AtomicBool,
    passthrough_only: AtomicBool,
    cleared_black_for_skip: AtomicBool,
    reveal_black_clears_left: AtomicU32,
    inner_real_hooked: AtomicBool,
    vtable_module_name: Mutex<String>,
    window_title: Mutex<Option<String>>,
    backbuffer_w: AtomicU32,
    backbuffer_h: AtomicU32,
    d3d_windowed: AtomicBool,
    has_desired_pos: AtomicBool,
    desired_x: AtomicI32,
    desired_y: AtomicI32,
    has_desired_size: AtomicBool,
    desired_w: AtomicU32,
    desired_h: AtomicU32,
    settled_initial_pos: AtomicBool,
    anisotropic_filtering: AtomicU8,
    ultrawide_aspect: AtomicBool,
    ghost_hidden_since_ms: AtomicU64,
    ghost_vram_evicted: AtomicBool,
    device_lost_virtualized: AtomicBool,
    pending_foreground: AtomicBool,
    divisor_externally_zeroed: AtomicBool,
}

impl GfxRuntimeState {
    pub fn new(eco: Arc<EcoController>) -> Self {
        Self {
            eco,
            game_hwnd: AtomicIsize::new(0),
            window_hidden: AtomicBool::new(false),
            frame_count: AtomicU64::new(0),
            draw_frame_count: AtomicU64::new(0),
            last_fps_x10: AtomicU64::new(0),
            last_draw_fps_x10: AtomicU64::new(0),
            cpu_percent_x10: AtomicU32::new(0),
            ram_mb: AtomicU32::new(0),
            last_eco_state: AtomicU8::new(0),
            audio_muted: AtomicBool::new(false),
            asset_pool_mib: AtomicU16::new(0),
            asset_pool_verified: AtomicBool::new(false),
            pending_ram_trim: AtomicBool::new(false),
            wm_focused: AtomicBool::new(true),
            passthrough_only: AtomicBool::new(false),
            cleared_black_for_skip: AtomicBool::new(false),
            reveal_black_clears_left: AtomicU32::new(0),
            inner_real_hooked: AtomicBool::new(false),
            vtable_module_name: Mutex::new(String::new()),
            window_title: Mutex::new(None),
            backbuffer_w: AtomicU32::new(0),
            backbuffer_h: AtomicU32::new(0),
            d3d_windowed: AtomicBool::new(false),
            has_desired_pos: AtomicBool::new(false),
            desired_x: AtomicI32::new(0),
            desired_y: AtomicI32::new(0),
            has_desired_size: AtomicBool::new(false),
            desired_w: AtomicU32::new(0),
            desired_h: AtomicU32::new(0),
            settled_initial_pos: AtomicBool::new(false),
            anisotropic_filtering: AtomicU8::new(0),
            ultrawide_aspect: AtomicBool::new(false),
            ghost_hidden_since_ms: AtomicU64::new(0),
            ghost_vram_evicted: AtomicBool::new(false),
            device_lost_virtualized: AtomicBool::new(false),
            pending_foreground: AtomicBool::new(false),
            divisor_externally_zeroed: AtomicBool::new(false),
        }
    }

    pub fn set_eco_state(&self, state: EcoRuntimeState) { self.last_eco_state.store(encode_eco_state(state), Ordering::Release); }
    pub fn set_audio_muted(&self, muted: bool) { self.audio_muted.store(muted, Ordering::Release); }
    pub fn set_asset_pool_status(&self, measured_mib: u16, verified: bool) {
        self.asset_pool_mib.store(measured_mib, Ordering::Release);
        self.asset_pool_verified.store(verified, Ordering::Release);
    }
    pub fn set_process_metrics(&self, cpu_percent: f32, ram_mb: u32) {
        self.cpu_percent_x10.store((cpu_percent.clamp(0.0, 100.0) * 10.0).round() as u32, Ordering::Relaxed);
        self.ram_mb.store(ram_mb, Ordering::Relaxed);
    }
    pub fn set_smoothed_fps(&self, game_fps: f32, draw_fps: f32) {
        self.last_fps_x10.store((game_fps.clamp(0.0, 600.0) * 10.0).round() as u64, Ordering::Relaxed);
        self.last_draw_fps_x10.store((draw_fps.clamp(0.0, 600.0) * 10.0).round() as u64, Ordering::Relaxed);
    }
    pub(crate) fn mark_pending_ram_trim(&self) { self.pending_ram_trim.store(true, Ordering::Release); }
    pub fn take_pending_ram_trim(&self) -> bool { self.pending_ram_trim.swap(false, Ordering::AcqRel) }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn note_divisor_externally_zeroed(&self) {
        self.divisor_externally_zeroed.store(true, Ordering::Release);
    }
    pub fn take_divisor_externally_zeroed(&self) -> bool {
        self.divisor_externally_zeroed.swap(false, Ordering::AcqRel)
    }
    pub(crate) fn set_pending_foreground(&self, pending: bool) { self.pending_foreground.store(pending, Ordering::Release); }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub(crate) fn has_pending_foreground(&self) -> bool { self.pending_foreground.load(Ordering::Acquire) }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub(crate) fn take_pending_foreground(&self) -> bool { self.pending_foreground.swap(false, Ordering::AcqRel) }
    pub fn note_wm_focus(&self, focused: bool) { self.wm_focused.store(focused, Ordering::Release); }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn wm_focused(&self) -> bool { self.wm_focused.load(Ordering::Acquire) }

    pub fn set_passthrough_only(&self, enabled: bool) {
        self.passthrough_only.store(enabled, Ordering::Release);
        self.eco.set_passthrough_only(enabled);
        if enabled {
            self.set_eco_state(EcoRuntimeState::Passthrough);
        }
    }
    pub fn is_passthrough_only(&self) -> bool { self.passthrough_only.load(Ordering::Acquire) }
    pub fn set_native_fps(&self, mode: NativeFpsMode) { self.eco.set_native_fps(mode); }
    #[inline]
    pub fn native_fps(&self) -> NativeFpsMode { self.eco.native_fps() }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn in_cutscene(&self) -> bool { self.eco.in_cutscene() }
    pub fn set_anisotropic_filtering(&self, mode: AnisoMode) { self.anisotropic_filtering.store(encode_aniso_mode(mode), Ordering::Release); }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn anisotropic_filtering(&self) -> AnisoMode { decode_aniso_mode(self.anisotropic_filtering.load(Ordering::Acquire)) }
    pub fn set_ultrawide_aspect(&self, enabled: bool) { self.ultrawide_aspect.store(enabled, Ordering::Release); }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn ultrawide_aspect(&self) -> bool { self.ultrawide_aspect.load(Ordering::Acquire) }
    #[inline]
    pub fn is_device_lost_virtualized(&self) -> bool { self.device_lost_virtualized.load(Ordering::Acquire) }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn set_device_lost_virtualized(&self, virt: bool) { self.device_lost_virtualized.store(virt, Ordering::Release); }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn is_inner_real_hooked(&self) -> bool { self.inner_real_hooked.load(Ordering::Acquire) }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn set_hook_metadata(&self, inner_hooked: bool, mod_name: String) {
        self.inner_real_hooked.store(inner_hooked, Ordering::Release);
        if let Ok(mut g) = self.vtable_module_name.lock() {
            *g = mod_name;
        }
    }
    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn set_d3d_present_info(&self, w: u32, h: u32, windowed: bool) {
        self.d3d_windowed.store(windowed, Ordering::Relaxed);
        self.backbuffer_h.store(h, Ordering::Relaxed);
        self.backbuffer_w.store(w, Ordering::Release);
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn backbuffer_dims(&self) -> (u32, u32) {
        (
            self.backbuffer_w.load(Ordering::Relaxed),
            self.backbuffer_h.load(Ordering::Relaxed),
        )
    }

    /// True when `hook_present` should poll lightweight `FFXiMain` cutscene/zone probes.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn should_poll_game_context(&self, frames: u64) -> bool {
        (!self.is_passthrough_only()
            || self.native_fps().is_enabled()
            || self.eco.should_mute_audio())
            && (frames == 1 || frames.is_multiple_of(2))
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn try_claim_ghost_vram_eviction_at(
        &self,
        now_ms: u64,
        decision: FrameDecision,
    ) -> bool {
        if self.is_passthrough_only()
            || !self.window_hidden.load(Ordering::Acquire)
            || !self.eco.should_hide_window()
            || !decision.skip_gpu_draw
            || decision.state != EcoRuntimeState::Ghost
        {
            return false;
        }
        let hidden_since = self.ghost_hidden_since_ms.load(Ordering::Acquire);
        if hidden_since == 0 || now_ms.saturating_sub(hidden_since) < GHOST_VRAM_EVICT_GRACE_MS {
            return false;
        }
        !self.ghost_vram_evicted.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn note_ghost_hidden_at(&self, now_ms: u64) {
        self.ghost_vram_evicted.store(false, Ordering::Release);
        self.ghost_hidden_since_ms
            .store(now_ms.max(1), Ordering::Release);
    }

    pub(crate) fn clear_ghost_hidden_tracking(&self) {
        self.ghost_hidden_since_ms.store(0, Ordering::Release);
        self.ghost_vram_evicted.store(false, Ordering::Release);
    }

    pub fn d3d_hook_summary(&self) -> String {
        let outer_mod = self
            .vtable_module_name
            .lock()
            .ok()
            .map(|g| g.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        let passthrough = self.is_passthrough_only();
        let inner_hooked = self.inner_real_hooked.load(Ordering::Acquire);
        let mode_tag = if passthrough {
            "passthrough/XIris"
        } else if inner_hooked {
            "inner_d3d8=hooked"
        } else {
            "direct"
        };
        let fg_cap = self
            .eco
            .foreground_fps_cap()
            .map_or_else(|| "none".into(), |c| c.to_string());
        format!(
            "outer_mod={outer_mod} ({mode_tag}), inner_hooked={inner_hooked}, passthrough={passthrough}, eco={}, fg_cap={fg_cap}, native_fps={}",
            self.eco.mode_summary(),
            self.native_fps().short_label(),
        )
    }

    pub fn set_desired_window_pos(&self, pos: Option<(i32, i32)>) {
        match pos {
            Some((x, y)) => {
                self.desired_x.store(x, Ordering::Relaxed);
                self.desired_y.store(y, Ordering::Relaxed);
                self.has_desired_pos.store(true, Ordering::Release);
            }
            None => self.has_desired_pos.store(false, Ordering::Release),
        }
    }

    pub fn set_desired_window_size(&self, size: Option<(u32, u32)>) {
        match size {
            Some((w, h)) if w >= 320 && h >= 240 => {
                self.desired_w.store(w, Ordering::Relaxed);
                self.desired_h.store(h, Ordering::Relaxed);
                self.has_desired_size.store(true, Ordering::Release);
            }
            _ => self.has_desired_size.store(false, Ordering::Release),
        }
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub fn desired_window_pos(&self) -> Option<(i32, i32)> {
        self.has_desired_pos
            .load(Ordering::Acquire)
            .then(|| (self.desired_x.load(Ordering::Relaxed), self.desired_y.load(Ordering::Relaxed)))
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub fn desired_window_size(&self) -> Option<(u32, u32)> {
        self.has_desired_size
            .load(Ordering::Acquire)
            .then(|| (self.desired_w.load(Ordering::Relaxed), self.desired_h.load(Ordering::Relaxed)))
    }

    pub(crate) fn mark_initial_pos_settled(&self) {
        self.settled_initial_pos.store(true, Ordering::Release);
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn reset_initial_pos_settled(&self) {
        self.settled_initial_pos.store(false, Ordering::Release);
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn claim_initial_pos_settlement(&self) -> bool {
        !self.settled_initial_pos.swap(true, Ordering::AcqRel)
    }

    pub fn d3d_present_info(&self) -> Option<(u32, u32, bool)> {
        let w = self.backbuffer_w.load(Ordering::Acquire);
        let h = self.backbuffer_h.load(Ordering::Acquire);
        (w > 0 && h > 0).then(|| (w, h, self.d3d_windowed.load(Ordering::Relaxed)))
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub fn reset_for_next_game(&self) {
        self.game_hwnd.store(0, Ordering::Release);
        self.window_hidden.store(false, Ordering::Release);
        self.frame_count.store(0, Ordering::Release);
        self.draw_frame_count.store(0, Ordering::Release);
        self.last_fps_x10.store(0, Ordering::Release);
        self.last_draw_fps_x10.store(0, Ordering::Release);
        self.cpu_percent_x10.store(0, Ordering::Release);
        self.ram_mb.store(0, Ordering::Release);
        self.last_eco_state.store(0, Ordering::Release);
        self.asset_pool_mib.store(0, Ordering::Release);
        self.asset_pool_verified.store(false, Ordering::Release);
        self.pending_ram_trim.store(false, Ordering::Release);
        self.wm_focused.store(true, Ordering::Release);
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(0, Ordering::Release);
        self.inner_real_hooked.store(false, Ordering::Release);
        if let Ok(mut g) = self.vtable_module_name.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.window_title.lock() {
            *g = None;
        }
        self.backbuffer_w.store(0, Ordering::Release);
        self.backbuffer_h.store(0, Ordering::Release);
        self.d3d_windowed.store(false, Ordering::Release);
        self.settled_initial_pos.store(false, Ordering::Release);
        self.clear_ghost_hidden_tracking();
        self.device_lost_virtualized.store(false, Ordering::Release);
        self.pending_foreground.store(false, Ordering::Release);
        self.divisor_externally_zeroed.store(false, Ordering::Release);
        self.eco.clear_summon_grace();
        self.eco.set_focused(true);
        self.eco.set_external_focus(None);
        self.eco.set_hovered(false);
        self.eco.set_game_context(false, false);
        self.eco.set_auto_login_active(false);
        crate::d3d8_hooks::reset_hook_state();
    }

    #[inline]
    pub(crate) fn arm_reveal_black_clears(&self) {
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(3, Ordering::Release);
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub(crate) fn reset_black_clear_budget(&self) {
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(0, Ordering::Release);
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub(crate) fn consume_black_clear_budget(&self) -> bool {
        if self.window_hidden.load(Ordering::Acquire) {
            return false;
        }
        let mut left = self.reveal_black_clears_left.load(Ordering::Acquire);
        while left > 0 {
            match self.reveal_black_clears_left.compare_exchange_weak(
                left,
                left - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.cleared_black_for_skip.store(true, Ordering::Release);
                    return true;
                }
                Err(actual) => left = actual,
            }
        }
        !self.cleared_black_for_skip.swap(true, Ordering::AcqRel)
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn cache_window_title(&self, title: Option<String>) {
        if let Ok(mut g) = self.window_title.lock() {
            *g = title;
        }
    }

    pub fn snapshot_telemetry(&self) -> Telemetry {
        #[cfg(windows)]
        let window_rect = unsafe {
            crate::window::query_window_rect(self.game_hwnd.load(Ordering::Relaxed))
        };
        #[cfg(not(windows))]
        let window_rect = None;

        let cached_title = self.window_title.lock().ok().and_then(|g| g.clone());
        #[cfg(windows)]
        let window_title = cached_title.or_else(|| {
            let s = unsafe {
                crate::window::query_window_title_timeout(self.game_hwnd.load(Ordering::Relaxed))
            }?;
            if let Ok(mut g) = self.window_title.lock() {
                *g = Some(s.clone());
            }
            Some(s)
        });
        #[cfg(not(windows))]
        let window_title = cached_title;

        let eco_state = if self.is_passthrough_only() {
            EcoRuntimeState::Passthrough
        } else {
            decode_eco_state(self.last_eco_state.load(Ordering::Acquire))
        };

        Telemetry {
            fps: (self.last_fps_x10.load(Ordering::Relaxed) as f32) / 10.0,
            gpu_draw_skipped: !self.is_passthrough_only()
                && (self.is_device_lost_virtualized() || self.eco.should_skip_gpu_draw()),
            window_hidden: self.window_hidden.load(Ordering::Acquire),
            focused: self.eco.is_focused(),
            frame_count: self.frame_count.load(Ordering::Relaxed),
            window_rect,
            window_title,
            draw_fps: (self.last_draw_fps_x10.load(Ordering::Relaxed) as f32) / 10.0,
            cpu_percent: (self.cpu_percent_x10.load(Ordering::Relaxed) as f32) / 10.0,
            ram_mb: self.ram_mb.load(Ordering::Relaxed),
            eco_state,
            cpu_skip_active: false,
            audio_muted: self.audio_muted.load(Ordering::Acquire),
            asset_pool_mib: self.asset_pool_mib.load(Ordering::Acquire),
            asset_pool_verified: self.asset_pool_verified.load(Ordering::Acquire),
        }
    }
}

static GFX_STATE: OnceLock<Arc<GfxRuntimeState>> = OnceLock::new();

pub fn init_gfx_state(eco: Arc<EcoController>) -> Arc<GfxRuntimeState> {
    GFX_STATE
        .get_or_init(|| Arc::new(GfxRuntimeState::new(eco)))
        .clone()
}

#[cfg(all(windows, target_arch = "x86"))]
pub fn gfx_state() -> Option<&'static Arc<GfxRuntimeState>> {
    GFX_STATE.get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::EcoMode;

    #[test]
    fn passthrough_mode_disables_draw_skipping_and_window_hiding() {
        let eco = Arc::new(EcoController::new());
        eco.set_mode(EcoMode::default_ghost());
        eco.set_focused(false);
        let state = GfxRuntimeState::new(eco);

        assert!(state.snapshot_telemetry().gpu_draw_skipped);
        state.sync_window_visibility();
        #[cfg(not(windows))]
        assert!(state.window_hidden.load(Ordering::Acquire));

        state.window_hidden.store(false, Ordering::Release);
        state.set_passthrough_only(true);
        assert!(!state.snapshot_telemetry().gpu_draw_skipped);
        state.sync_window_visibility();
        assert!(!state.window_hidden.load(Ordering::Acquire));
        assert!(state.d3d_hook_summary().contains("passthrough/XIris"));
    }

    #[test]
    fn black_clear_budget_emits_single_clear_on_focus_loss_and_three_on_ghost_reveal() {
        let eco = Arc::new(EcoController::new());
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        eco.set_focused(false);
        let state = GfxRuntimeState::new(eco.clone());

        assert!(state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());

        state.reset_black_clear_budget();
        assert!(state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());

        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        state.sync_window_visibility();
        #[cfg(not(windows))]
        {
            assert!(state.window_hidden.load(Ordering::Acquire));
            assert!(!state.consume_black_clear_budget());

            eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
            state.sync_window_visibility();
            assert!(!state.window_hidden.load(Ordering::Acquire));
            assert!(state.consume_black_clear_budget());
            assert!(state.consume_black_clear_budget());
            assert!(state.consume_black_clear_budget());
            assert!(!state.consume_black_clear_budget());
        }
    }

    #[test]
    fn ghost_vram_eviction_honors_grace_period_non_peek_and_non_passthrough() {
        let eco = Arc::new(EcoController::new());
        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        eco.set_focused(false);
        let state = GfxRuntimeState::new(eco.clone());
        state.window_hidden.store(true, Ordering::Release);
        state.note_ghost_hidden_at(1_000);

        let ghost_decision = eco.decide_next_frame_at(2_000);
        assert_eq!(ghost_decision.state, EcoRuntimeState::Ghost);

        assert!(!state.try_claim_ghost_vram_eviction_at(2_500, ghost_decision));

        assert!(state.try_claim_ghost_vram_eviction_at(3_000, ghost_decision));
        assert!(!state.try_claim_ghost_vram_eviction_at(4_000, ghost_decision));

        state.summon_window();
        state.eco.clear_summon_grace();
        state.eco.set_focused(false);
        state.window_hidden.store(true, Ordering::Release);
        state.note_ghost_hidden_at(5_000);

        state.set_passthrough_only(true);
        assert!(!state.try_claim_ghost_vram_eviction_at(8_000, ghost_decision));
        state.set_passthrough_only(false);
        assert!(state.try_claim_ghost_vram_eviction_at(8_000, ghost_decision));
    }

    #[test]
    fn gfx_runtime_state_defaults_and_live_setters_match_opt_in_contract() {
        let eco = Arc::new(EcoController::new());
        let state = GfxRuntimeState::new(eco);
        assert_eq!(state.native_fps(), NativeFpsMode::Off);
        assert_eq!(state.anisotropic_filtering(), AnisoMode::Off);
        assert!(!state.ultrawide_aspect());
        assert!(!state.in_cutscene());
        assert!(!state.is_device_lost_virtualized());

        state.set_native_fps(NativeFpsMode::Fps60SafeCutscenes);
        state.set_anisotropic_filtering(AnisoMode::X16);
        state.set_ultrawide_aspect(true);
        state.eco.set_game_context(true, false);

        assert_eq!(state.native_fps(), NativeFpsMode::Fps60SafeCutscenes);
        assert_eq!(state.anisotropic_filtering(), AnisoMode::X16);
        assert!(state.ultrawide_aspect());
        assert!(state.in_cutscene());
    }

    #[test]
    fn xiris_passthrough_polls_game_context_when_native_fps_or_background_mute_active() {
        let eco = Arc::new(EcoController::new());
        let state = GfxRuntimeState::new(eco);

        assert!(state.should_poll_game_context(1));
        assert!(state.should_poll_game_context(2));
        assert!(!state.should_poll_game_context(3));

        state.set_passthrough_only(true);
        assert!(!state.should_poll_game_context(1));
        assert!(!state.should_poll_game_context(2));

        state.eco.set_mute_in_background(true);
        state.eco.set_focused(true);
        assert!(!state.should_poll_game_context(2));
        state.eco.set_focused(false);
        assert!(state.should_poll_game_context(1));
        assert!(state.should_poll_game_context(2));
        assert!(!state.should_poll_game_context(3));

        state.eco.set_focused(true);
        assert!(!state.should_poll_game_context(2));
        state.set_native_fps(NativeFpsMode::Fps60SafeCutscenes);
        assert!(state.should_poll_game_context(2));
    }

    #[test]
    fn passthrough_never_skips_present_even_under_device_lost_and_summon_arms_pending_foreground() {
        assert!(!effective_skip_gpu_draw(true, true, true));
        assert!(!effective_skip_gpu_draw(true, true, false));
        assert!(!effective_skip_gpu_draw(true, false, true));
        assert!(effective_skip_gpu_draw(false, true, false));
        assert!(effective_skip_gpu_draw(false, false, true));
        assert!(!effective_skip_gpu_draw(false, false, false));

        let eco = Arc::new(EcoController::new());
        let state = GfxRuntimeState::new(eco);
        state.device_lost_virtualized.store(true, Ordering::Release);
        assert!(state.snapshot_telemetry().gpu_draw_skipped);
        state.set_passthrough_only(true);
        assert!(
            !state.snapshot_telemetry().gpu_draw_skipped,
            "XIris passthrough must never report or perform GPU draw skipping during device-lost"
        );

        assert!(!state.has_pending_foreground());
        state.summon_window();
        #[cfg(not(windows))]
        {
            assert!(state.has_pending_foreground());
            assert!(state.take_pending_foreground());
            assert!(!state.has_pending_foreground());
        }
        #[cfg(windows)]
        {
            state.set_pending_foreground(true);
            assert!(state.has_pending_foreground());
            assert!(state.take_pending_foreground());
            assert!(!state.has_pending_foreground());
        }
    }
}
