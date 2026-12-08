use crystal_ipc::EcoMode;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MODE_FULL: u8 = 0;
const MODE_ECO: u8 = 1;
const MODE_ZERO_GPU: u8 = 2;
const MODE_GHOST: u8 = 3;

const EXT_FOCUS_UNSET: u8 = 0;
const EXT_FOCUS_FALSE: u8 = 1;
const EXT_FOCUS_TRUE: u8 = 2;

static PROCESS_EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
fn monotonic_now_ms() -> u64 {
    PROCESS_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Lock-free 3-tier Background Eco / Zero-GPU / Ghost Box state queried on every D3D8 draw & frame tick.
pub struct EcoController {
    mode: AtomicU8,
    target_fps: AtomicU8,
    win32_focused: AtomicBool,
    external_focus: AtomicU8,
    summon_grace_until_ms: AtomicU64,
    auto_login_active: AtomicBool,
    prevent_idle_priority: AtomicBool,
}

impl Default for EcoController {
    fn default() -> Self {
        Self::new()
    }
}

impl EcoController {
    pub const fn new() -> Self {
        Self {
            mode: AtomicU8::new(MODE_FULL),
            target_fps: AtomicU8::new(60),
            win32_focused: AtomicBool::new(true),
            external_focus: AtomicU8::new(EXT_FOCUS_UNSET),
            summon_grace_until_ms: AtomicU64::new(0),
            auto_login_active: AtomicBool::new(false),
            prevent_idle_priority: AtomicBool::new(true),
        }
    }

    pub fn set_mode(&self, eco: EcoMode) {
        let (code, fps) = match eco {
            EcoMode::Full => (MODE_FULL, 60),
            EcoMode::EcoFps { target_fps } => (MODE_ECO, target_fps.clamp(5, 60)),
            EcoMode::ZeroGpu { target_fps } => (MODE_ZERO_GPU, target_fps.clamp(5, 60)),
            EcoMode::Ghost { target_fps } => (MODE_GHOST, target_fps.clamp(5, 60)),
        };
        self.target_fps.store(fps, Ordering::Release);
        self.mode.store(code, Ordering::Release);
    }

    pub fn set_focused(&self, focused: bool) {
        self.win32_focused.store(focused, Ordering::Release);
    }

    /// Override focus with an authoritative external source (e.g. Linux Wayland compositor IPC),
    /// or pass `None` to fall back to Win32 foreground/focus detection.
    pub fn set_external_focus(&self, focused: Option<bool>) {
        let raw = match focused {
            None => EXT_FOCUS_UNSET,
            Some(false) => EXT_FOCUS_FALSE,
            Some(true) => EXT_FOCUS_TRUE,
        };
        self.external_focus.store(raw, Ordering::Release);
    }

    /// Hold focus active briefly after an explicit Summon / FocusWindow request so a freshly
    /// un-hidden Ghost window finishes mapping and receiving compositor focus before re-hiding.
    pub fn arm_summon_grace(&self, duration: Duration) {
        let until = monotonic_now_ms().saturating_add(duration.as_millis() as u64);
        self.summon_grace_until_ms.store(until, Ordering::Release);
        self.win32_focused.store(true, Ordering::Release);
    }

    pub fn clear_summon_grace(&self) {
        self.summon_grace_until_ms.store(0, Ordering::Release);
    }

    #[inline]
    fn in_summon_grace(&self) -> bool {
        let until = self.summon_grace_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return false;
        }
        if monotonic_now_ms() < until {
            true
        } else {
            self.summon_grace_until_ms.store(0, Ordering::Relaxed);
            false
        }
    }

    #[inline]
    pub fn is_focused(&self) -> bool {
        if self.in_summon_grace() {
            return true;
        }
        match self.external_focus.load(Ordering::Acquire) {
            EXT_FOCUS_TRUE => true,
            EXT_FOCUS_FALSE => false,
            _ => self.win32_focused.load(Ordering::Acquire),
        }
    }

    pub fn set_auto_login_active(&self, active: bool) {
        self.auto_login_active.store(active, Ordering::Release);
    }

    pub fn is_auto_login_active(&self) -> bool {
        self.auto_login_active.load(Ordering::Acquire)
    }

    pub fn set_prevent_idle_priority(&self, prevent: bool) {
        self.prevent_idle_priority.store(prevent, Ordering::Release);
    }

    pub fn prevent_idle_priority(&self) -> bool {
        self.prevent_idle_priority.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_full_mode(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == MODE_FULL
    }

    /// True when D3D8 `BeginScene`/`EndScene`/`Clear`/`CopyRects`/`Draw*`/`Present` should be
    /// skipped completely (~0% GPU). Always returns `false` while focused or auto-logging in so
    /// wake-up is <16 ms.
    #[inline]
    pub fn should_skip_gpu_draw(&self) -> bool {
        if self.is_focused() || self.auto_login_active.load(Ordering::Acquire) {
            return false;
        }
        matches!(self.mode.load(Ordering::Acquire), MODE_ZERO_GPU | MODE_GHOST)
    }

    /// True when the window should remain hidden off-taskbar (Ghost Box mode while unfocused).
    #[inline]
    pub fn should_hide_window(&self) -> bool {
        !self.is_focused()
            && !self.auto_login_active.load(Ordering::Acquire)
            && self.mode.load(Ordering::Acquire) == MODE_GHOST
    }

    /// Returns the active unfocused eco frame budget (`1_000_000 µs / target_fps`), or `None`
    /// when focused, auto-logging in, or running in `EcoMode::Full`.
    #[inline]
    pub fn active_frame_budget(&self) -> Option<Duration> {
        if self.is_focused() || self.auto_login_active.load(Ordering::Acquire) {
            return None;
        }
        if self.mode.load(Ordering::Acquire) == MODE_FULL {
            return None;
        }
        let fps = self.target_fps.load(Ordering::Acquire).max(5) as u64;
        Some(Duration::from_micros(1_000_000 / fps))
    }

    /// Advance the monotonic frame-pacing deadline anchor after waking at `woke`.
    ///
    /// Preserves `target` across normal OS timer overshoot (`woke < target + budget`) so wakeup
    /// jitter does not accumulate monotonically across frames, while re-anchoring to `woke` after
    /// stalls >= 1 full frame budget so zone loads never burst catch-up frames.
    #[inline]
    fn advance_deadline_anchor(target: Instant, budget: Duration, woke: Instant) -> Instant {
        if woke < target + budget {
            target
        } else {
            woke
        }
    }

    /// Pace the current frame against monotonic `deadline_anchor` using an already-captured `now`
    /// timestamp, returning `(actual_wakeup, next_deadline_anchor)`.
    ///
    /// Replaces `FFXiMain`'s `Sleep(1)/_mm_pause()` busy-wait with real OS sleep while absorbing
    /// Linux/Wine scheduler wakeup slack.
    pub fn pace_frame_deadline(&self, deadline_anchor: Instant, now: Instant) -> (Instant, Instant) {
        let Some(budget) = self.active_frame_budget() else {
            return (now, now);
        };
        let target = deadline_anchor + budget;
        let woke = if let Some(sleep_for) = target.checked_duration_since(now) {
            std::thread::sleep(sleep_for);
            Instant::now()
        } else {
            now
        };
        let next_anchor = Self::advance_deadline_anchor(target, budget, woke);
        (woke, next_anchor)
    }

    #[cfg(test)]
    pub fn frame_sleep_duration(&self, frame_elapsed: Duration) -> Option<Duration> {
        self.active_frame_budget()?.checked_sub(frame_elapsed)
    }

    #[cfg(test)]
    pub fn pace_frame_at(&self, frame_start: Instant, now: Instant) -> Instant {
        self.pace_frame_deadline(frame_start, now).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_gpu_activates_only_when_unfocused_and_not_logging_in() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });

        // Focused -> never skips GPU draw.
        eco.set_focused(true);
        assert!(!eco.should_skip_gpu_draw());
        assert!(eco.frame_sleep_duration(Duration::from_millis(2)).is_none());

        // Unfocused -> skips GPU draw and sleeps to ~12 FPS (~83 ms budget).
        eco.set_focused(false);
        assert!(eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());
        let sleep = eco.frame_sleep_duration(Duration::from_millis(3)).unwrap();
        assert!(sleep >= Duration::from_millis(75));

        // Auto-login active -> pauses eco even when unfocused so login stays fast.
        eco.set_auto_login_active(true);
        assert!(!eco.should_skip_gpu_draw());
        assert!(eco.frame_sleep_duration(Duration::from_millis(2)).is_none());
    }

    #[test]
    fn external_focus_overrides_stale_wine_foreground_for_zero_gpu_and_ghost() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        // Simulate Wine reporting GetForegroundWindow() == hwnd while a native Wayland app has focus.
        eco.set_focused(true);
        assert!(!eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());

        // Authoritative compositor says FFXI is unfocused -> Ghost hides & stops GPU drawing.
        eco.set_external_focus(Some(false));
        assert!(!eco.is_focused());
        assert!(eco.should_skip_gpu_draw());
        assert!(eco.should_hide_window());

        // Switching to ZeroGpu while still unfocused keeps GPU drawing skipped, but shows window.
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        assert!(eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());

        // Authoritative compositor says FFXI gained focus -> full drawing resumes immediately.
        eco.set_external_focus(Some(true));
        assert!(eco.is_focused());
        assert!(!eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());
    }

    #[test]
    fn summon_grace_holds_ghost_visible_until_cleared() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        eco.set_external_focus(Some(false));
        assert!(eco.should_hide_window());
        assert!(eco.should_skip_gpu_draw());

        eco.arm_summon_grace(Duration::from_secs(2));
        assert!(eco.is_focused());
        assert!(!eco.should_hide_window());
        assert!(!eco.should_skip_gpu_draw());

        eco.clear_summon_grace();
        assert!(!eco.is_focused());
        assert!(eco.should_hide_window());
        assert!(eco.should_hide_window());
        assert!(eco.should_skip_gpu_draw());
    }

    #[test]
    fn full_mode_reports_fast_path_and_reuses_now_timestamp() {
        let eco = EcoController::new();
        assert!(eco.is_full_mode());
        let start = Instant::now();
        let now = start + Duration::from_millis(4);
        assert_eq!(eco.pace_frame_at(start, now), now);
        assert_eq!(eco.pace_frame_deadline(start, now), (now, now));

        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        assert!(!eco.is_full_mode());
    }

    #[test]
    fn deadline_anchor_absorbs_overshoot_without_bursting_after_stalls() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::EcoFps { target_fps: 20 }); // 50 ms budget
        eco.set_focused(false);
        let budget = eco.active_frame_budget().unwrap();
        assert_eq!(budget, Duration::from_millis(50));

        let t0 = Instant::now();
        let target1 = t0 + budget;
        // +3 ms scheduler wakeup overshoot -> anchor stays locked to `target1`, not `t0 + 53 ms`.
        let woke_overshoot = target1 + Duration::from_millis(3);
        let anchor1 = EcoController::advance_deadline_anchor(target1, budget, woke_overshoot);
        assert_eq!(anchor1, target1);

        // Next target is `t0 + 100 ms` (zero cumulative drift), leaving 45 ms sleep after 2 ms work.
        let target2 = anchor1 + budget;
        assert_eq!(target2, t0 + Duration::from_millis(100));
        let now2 = woke_overshoot + Duration::from_millis(2);
        assert_eq!(
            target2.checked_duration_since(now2),
            Some(Duration::from_millis(45))
        );

        // Long 400 ms stall (>= target + budget) -> re-anchors to `woke_stall` (no catch-up burst).
        let woke_stall = target2 + Duration::from_millis(400);
        let anchor_after_stall =
            EcoController::advance_deadline_anchor(target2, budget, woke_stall);
        assert_eq!(anchor_after_stall, woke_stall);
    }
}
