#[cfg(any(test, all(windows, target_arch = "x86")))]
use crystal_ipc::EcoRuntimeState;
use crystal_ipc::{EcoMode, EcoPolicy, NativeFpsMode};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MODE_FULL: u8 = 0;
const MODE_ECO: u8 = 1;
const MODE_ZERO_GPU: u8 = 2;
const MODE_GHOST: u8 = 3;

const NATIVE_FPS_OFF: u8 = 0;
const NATIVE_FPS_30: u8 = 1;
const NATIVE_FPS_SAFE_CS: u8 = 2;
const NATIVE_FPS_ALL: u8 = 3;

const EXT_FOCUS_UNSET: u8 = 0;
const EXT_FOCUS_FALSE: u8 = 1;
const EXT_FOCUS_TRUE: u8 = 2;

/// Minimum cooldown between automatic Ghost working-set trims so rapid Alt-Tabbing never thrashes.
const GHOST_RAM_TRIM_COOLDOWN_MS: u64 = 30_000;

/// Zero-spin frame budget for native 60 FPS (`FrameRateDivisor = 1`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const NATIVE_60_FRAME_BUDGET: Duration = Duration::from_micros(17_050);

/// Zero-spin frame budget for cutscene-safe 30 FPS (`FrameRateDivisor = 2`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const NATIVE_30_FRAME_BUDGET: Duration = Duration::from_micros(34_050);

fn encode_native_fps(mode: NativeFpsMode) -> u8 {
    match mode {
        NativeFpsMode::Off => NATIVE_FPS_OFF,
        NativeFpsMode::Fps30 => NATIVE_FPS_30,
        NativeFpsMode::Fps60SafeCutscenes => NATIVE_FPS_SAFE_CS,
        NativeFpsMode::Fps60All => NATIVE_FPS_ALL,
    }
}

fn decode_native_fps(raw: u8) -> NativeFpsMode {
    match raw {
        NATIVE_FPS_30 => NativeFpsMode::Fps30,
        NATIVE_FPS_SAFE_CS => NativeFpsMode::Fps60SafeCutscenes,
        NATIVE_FPS_ALL => NativeFpsMode::Fps60All,
        _ => NativeFpsMode::Off,
    }
}

static PROCESS_EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
pub fn monotonic_now_ms() -> u64 {
    PROCESS_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Complete per-frame render & pacing decision computed once at each frame boundary.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDecision {
    /// Skip D3D8 `BeginScene`/`EndScene`/`Clear`/`CopyRects`/`Draw*`/`Present` for the upcoming frame.
    pub skip_gpu_draw: bool,
    /// Allow emitting a single solid-black clear transition frame (pure-black `0-GPU` mode only).
    pub allow_black_clear: bool,
    /// Effective FPS ceiling for monotonic frame pacing (`None` = uncapped).
    pub fps_cap: Option<u16>,
    /// Live runtime badge state for UI telemetry.
    pub state: EcoRuntimeState,
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
impl FrameDecision {
    #[inline]
    const fn new(
        skip_gpu_draw: bool,
        allow_black_clear: bool,
        fps_cap: Option<u16>,
        state: EcoRuntimeState,
    ) -> Self {
        Self { skip_gpu_draw, allow_black_clear, fps_cap, state }
    }
}

/// Lock-free multibox frame-pacing, 0-GPU Peek, Hover-to-Peek, Cutscene/Zone smart-cap,
/// Ghost Box, and live audio-mute state queried on every D3D8 frame boundary.
pub struct EcoController {
    mode: AtomicU8,
    target_fps: AtomicU8,
    foreground_fps_cap: AtomicU16,
    zero_gpu_peek_x10: AtomicU8,
    uncap_cutscenes: AtomicBool,
    zone_fps_cap: AtomicU16,
    hover_to_peek: AtomicBool,
    trim_ghost_memory: AtomicBool,
    passthrough_only: AtomicBool,
    win32_focused: AtomicBool,
    external_focus: AtomicU8,
    hovered: AtomicBool,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    in_cutscene: AtomicBool,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    in_zone_load: AtomicBool,
    mute_in_background: AtomicBool,
    summon_grace_until_ms: AtomicU64,
    next_peek_draw_ms: AtomicU64,
    last_ram_trim_ms: AtomicU64,
    auto_login_active: AtomicBool,
    prevent_idle_priority: AtomicBool,
    native_fps: AtomicU8,
    pace_wake_lock: Mutex<bool>,
    pace_wake_cvar: Condvar,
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
            foreground_fps_cap: AtomicU16::new(0),
            zero_gpu_peek_x10: AtomicU8::new(10),
            uncap_cutscenes: AtomicBool::new(true),
            zone_fps_cap: AtomicU16::new(60),
            hover_to_peek: AtomicBool::new(true),
            trim_ghost_memory: AtomicBool::new(true),
            passthrough_only: AtomicBool::new(false),
            win32_focused: AtomicBool::new(true),
            external_focus: AtomicU8::new(EXT_FOCUS_UNSET),
            hovered: AtomicBool::new(false),
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            in_cutscene: AtomicBool::new(false),
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            in_zone_load: AtomicBool::new(false),
            mute_in_background: AtomicBool::new(false),
            summon_grace_until_ms: AtomicU64::new(0),
            next_peek_draw_ms: AtomicU64::new(0),
            last_ram_trim_ms: AtomicU64::new(0),
            auto_login_active: AtomicBool::new(false),
            prevent_idle_priority: AtomicBool::new(true),
            native_fps: AtomicU8::new(NATIVE_FPS_OFF),
            pace_wake_lock: Mutex::new(false),
            pace_wake_cvar: Condvar::new(),
        }
    }

    /// Interrupt any in-flight Eco/Ghost frame-pacing sleep immediately (on summon, mode change,
    /// focus gain, or graceful shutdown).
    pub fn wake_pacer(&self) {
        if let Ok(mut woken) = self.pace_wake_lock.lock() {
            *woken = true;
            self.pace_wake_cvar.notify_all();
        }
    }

    /// Sleep until `target`, waking immediately if [`Self::wake_pacer`] is called.
    /// Returns `true` when interrupted early by a wake signal, `false` when `target` elapsed.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    fn sleep_interruptible(&self, target: Instant) -> bool {
        let Ok(mut woken) = self.pace_wake_lock.lock() else {
            if let Some(rem) = target.checked_duration_since(Instant::now()) {
                std::thread::sleep(rem);
            }
            return false;
        };
        loop {
            if *woken {
                *woken = false;
                return true;
            }
            let Some(rem) = target.checked_duration_since(Instant::now()) else {
                return false;
            };
            let Ok((next, wait_res)) = self.pace_wake_cvar.wait_timeout(woken, rem) else {
                return false;
            };
            woken = next;
            if *woken {
                *woken = false;
                return true;
            }
            if wait_res.timed_out() {
                return false;
            }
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
        // Reset Peek schedule so mode changes take effect immediately on the next frame.
        self.next_peek_draw_ms.store(0, Ordering::Release);
        self.wake_pacer();
    }

    pub fn set_policy(&self, policy: EcoPolicy) {
        let fg = policy.foreground_fps_cap.map_or(0, |v| v.clamp(15, 360));
        let zone = policy.zone_fps_cap.map_or(0, |v| v.clamp(15, 120));
        let peek = if policy.zero_gpu_peek_x10 == 0 {
            0
        } else {
            policy.zero_gpu_peek_x10.clamp(1, 100)
        };
        self.foreground_fps_cap.store(fg, Ordering::Release);
        self.zero_gpu_peek_x10.store(peek, Ordering::Release);
        self.uncap_cutscenes
            .store(policy.uncap_cutscenes, Ordering::Release);
        self.zone_fps_cap.store(zone, Ordering::Release);
        self.hover_to_peek
            .store(policy.hover_to_peek, Ordering::Release);
        self.trim_ghost_memory
            .store(policy.trim_ghost_memory, Ordering::Release);
        self.next_peek_draw_ms.store(0, Ordering::Release);
        self.wake_pacer();
    }

    pub fn set_passthrough_only(&self, enabled: bool) { self.passthrough_only.store(enabled, Ordering::Release); }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_focused(&self, focused: bool) {
        let prev = self.win32_focused.swap(focused, Ordering::AcqRel);
        if focused && !prev {
            self.wake_pacer();
        }
    }

    /// Override focus with an authoritative external source (e.g. Linux Wayland compositor IPC),
    /// or pass `None` to fall back to Win32 foreground/focus detection.
    pub fn set_external_focus(&self, focused: Option<bool>) {
        let raw = match focused {
            None => EXT_FOCUS_UNSET,
            Some(false) => EXT_FOCUS_FALSE,
            Some(true) => EXT_FOCUS_TRUE,
        };
        if self.external_focus.swap(raw, Ordering::AcqRel) != raw {
            self.wake_pacer();
        }
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_hovered(&self, hovered: bool) { self.hovered.store(hovered, Ordering::Release); }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_game_context(&self, in_cutscene: bool, in_zone_load: bool) {
        self.in_cutscene.store(in_cutscene, Ordering::Release);
        self.in_zone_load.store(in_zone_load, Ordering::Release);
    }
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn in_cutscene(&self) -> bool { self.in_cutscene.load(Ordering::Acquire) }

    /// Human-readable active Eco mode summary for D3D8 diagnostics.
    pub fn mode_summary(&self) -> String {
        let fps = self.target_fps.load(Ordering::Acquire);
        match self.mode.load(Ordering::Acquire) {
            MODE_ECO => format!("Eco({fps})"),
            MODE_ZERO_GPU => format!("0-GPU({fps})"),
            MODE_GHOST => format!("Ghost({fps})"),
            _ => "Full".into(),
        }
    }

    /// Configured foreground FPS ceiling (`None` when uncapped).
    #[inline]
    pub fn foreground_fps_cap(&self) -> Option<u16> {
        let raw = self.foreground_fps_cap.load(Ordering::Acquire);
        (raw > 0).then_some(raw)
    }

    /// Update native game-tick (`FrameRateDivisor`) and zero-spin pacer mode live, immediately
    /// waking any sleeping frame pacer so changes take effect on the next frame.
    /// Defaults to `NativeFpsMode::Off` so stock timing or addon FPS plugins remain untouched.
    pub fn set_native_fps(&self, mode: NativeFpsMode) {
        self.native_fps
            .store(encode_native_fps(mode), Ordering::Release);
        self.wake_pacer();
    }

    #[inline]
    pub fn native_fps(&self) -> NativeFpsMode {
        decode_native_fps(self.native_fps.load(Ordering::Acquire))
    }

    /// Desired `FFXiMain` `FrameRateDivisor` (`1` = 60 FPS, `2` = 30 FPS), or `None` when
    /// `NativeFpsMode::Off` (meaning Crystal must leave the divisor untouched).
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn native_fps_target_divisor(&self) -> Option<u32> {
        match self.native_fps() {
            NativeFpsMode::Off => None,
            NativeFpsMode::Fps30 => Some(2),
            NativeFpsMode::Fps60SafeCutscenes => Some(if self.in_cutscene() { 2 } else { 1 }),
            NativeFpsMode::Fps60All => Some(1),
        }
    }

    /// Minimum zero-spin inter-frame duration required for `FFXiMain`'s 1 ms `timeGetTime()` loop
    /// to pass iteration 0 without spinning (`17.05 ms` for `divisor=1`, `34.05 ms` for `divisor=2`).
    /// Returns `None` under XIris passthrough so Crystal never fights `xiris/d3d8.dll`.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn native_fps_frame_budget(&self) -> Option<Duration> {
        if self.passthrough_only.load(Ordering::Acquire) {
            return None;
        }
        match self.native_fps_target_divisor()? {
            1 => Some(NATIVE_60_FRAME_BUDGET),
            _ => Some(NATIVE_30_FRAME_BUDGET),
        }
    }

    /// Combine any active Eco/Foreground/Zone FPS cap with the native zero-spin minimum budget.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn effective_frame_budget(&self, fps_cap: Option<u16>) -> Option<Duration> {
        match (Self::frame_budget_for_cap(fps_cap), self.native_fps_frame_budget()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub fn set_mute_in_background(&self, enabled: bool) {
        self.mute_in_background.store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn should_mute_audio(&self) -> bool {
        self.mute_in_background.load(Ordering::Acquire)
            && !self.is_focused()
            && !self.auto_login_active.load(Ordering::Acquire)
    }

    #[cfg(all(windows, target_arch = "x86"))]
    #[inline]
    pub fn hover_to_peek_enabled(&self) -> bool {
        self.hover_to_peek.load(Ordering::Acquire)
            && self.mode.load(Ordering::Acquire) == MODE_ZERO_GPU
            && !self.passthrough_only.load(Ordering::Acquire)
    }

    /// Rate-limited claim for automatic working-set RAM trimming upon entering Ghost hide.
    pub fn try_claim_ghost_ram_trim(&self) -> bool {
        self.try_claim_ghost_ram_trim_at(monotonic_now_ms())
    }

    pub fn try_claim_ghost_ram_trim_at(&self, now_ms: u64) -> bool {
        if !self.trim_ghost_memory.load(Ordering::Acquire) {
            return false;
        }
        let prev = self.last_ram_trim_ms.load(Ordering::Acquire);
        if prev != 0 && now_ms.saturating_sub(prev) < GHOST_RAM_TRIM_COOLDOWN_MS {
            return false;
        }
        let stamp = now_ms.max(1);
        self.last_ram_trim_ms
            .compare_exchange(prev, stamp, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Hold focus active briefly after an explicit Summon / FocusWindow request so a freshly
    /// un-hidden Ghost window finishes mapping and receiving compositor focus before re-hiding.
    pub fn arm_summon_grace(&self, duration: Duration) {
        let until = monotonic_now_ms().saturating_add(duration.as_millis() as u64);
        self.summon_grace_until_ms.store(until, Ordering::Release);
        self.win32_focused.store(true, Ordering::Release);
        self.wake_pacer();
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

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_auto_login_active(&self, active: bool) { self.auto_login_active.store(active, Ordering::Release); }
    pub fn is_auto_login_active(&self) -> bool { self.auto_login_active.load(Ordering::Acquire) }
    pub fn set_prevent_idle_priority(&self, prevent: bool) { self.prevent_idle_priority.store(prevent, Ordering::Release); }
    #[cfg(all(windows, target_arch = "x86"))]
    pub fn prevent_idle_priority(&self) -> bool { self.prevent_idle_priority.load(Ordering::Acquire) }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn is_full_mode(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == MODE_FULL
            && self.foreground_fps_cap.load(Ordering::Relaxed) == 0
            && self.zone_fps_cap.load(Ordering::Relaxed) == 0
            && self.native_fps.load(Ordering::Relaxed) == NATIVE_FPS_OFF
    }

    /// True when the configured policy expects GPU draw skipping while unfocused (used for
    /// telemetry summaries and unit tests).
    #[inline]
    pub fn should_skip_gpu_draw(&self) -> bool {
        if self.passthrough_only.load(Ordering::Acquire)
            || self.is_focused()
            || self.auto_login_active.load(Ordering::Acquire)
        {
            return false;
        }
        let mode = self.mode.load(Ordering::Acquire);
        if mode == MODE_ZERO_GPU
            && self.hover_to_peek.load(Ordering::Acquire)
            && self.hovered.load(Ordering::Acquire)
        {
            return false;
        }
        matches!(mode, MODE_ZERO_GPU | MODE_GHOST)
    }

    /// True when the window should remain hidden off-taskbar (Ghost Box mode while unfocused).
    #[inline]
    pub fn should_hide_window(&self) -> bool {
        !self.passthrough_only.load(Ordering::Acquire)
            && !self.is_focused()
            && !self.auto_login_active.load(Ordering::Acquire)
            && self.mode.load(Ordering::Acquire) == MODE_GHOST
    }

    /// Decide render skipping, 0-GPU Peek cadence, smart caps, and active runtime badge for
    /// the upcoming frame using the process monotonic clock.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn decide_next_frame(&self) -> FrameDecision {
        self.decide_next_frame_at(monotonic_now_ms())
    }

    /// Pure deterministic frame decision given monotonic `now_ms`.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn decide_next_frame_at(&self, now_ms: u64) -> FrameDecision {
        if self.passthrough_only.load(Ordering::Acquire) {
            return FrameDecision::new(false, false, None, EcoRuntimeState::Passthrough);
        }

        let focused = self.is_focused();
        let auto_login = self.auto_login_active.load(Ordering::Acquire);
        let mode = self.mode.load(Ordering::Acquire);
        let bg_fps = self.target_fps.load(Ordering::Acquire).max(5) as u16;
        let fg_raw = self.foreground_fps_cap.load(Ordering::Acquire);
        let fg_cap = (fg_raw > 0).then_some(fg_raw);
        let zone_raw = self.zone_fps_cap.load(Ordering::Acquire);
        let zone_cap = (zone_raw > 0).then_some(zone_raw);
        let in_zone = self.in_zone_load.load(Ordering::Acquire);
        let in_cs = self.in_cutscene.load(Ordering::Acquire);
        let cs_30_cap = in_cs
            && matches!(
                self.native_fps(),
                NativeFpsMode::Fps60SafeCutscenes | NativeFpsMode::Fps30
            );
        let cs_boost = in_cs && self.uncap_cutscenes.load(Ordering::Acquire);

        // 1. Zone loading safety cap: protects against high-FPS zone disconnects when focused
        //    and lifts slow background alts up to safe `zone_cap` (default 60 FPS).
        if in_zone && let Some(zcap) = zone_cap {
            let eff_cap = fg_cap.map_or(zcap, |fc| fc.min(zcap));
            let ghost_hidden = !focused && !auto_login && mode == MODE_GHOST;
            return FrameDecision::new(ghost_hidden, false, Some(eff_cap), EcoRuntimeState::ZoneSafeCap);
        }

        // 2 & 3. Auto-Login, focused window, or Full mode: render normally, honoring any fg_cap.
        if auto_login || focused || mode == MODE_FULL {
            self.next_peek_draw_ms.store(0, Ordering::Relaxed);
            let st = if fg_cap.is_some() { EcoRuntimeState::ForegroundCap } else { EcoRuntimeState::Full };
            return FrameDecision::new(false, false, fg_cap, st);
        }

        // 4. Unfocused Eco FPS mode: draw every frame at `bg_fps` (or safely cap cutscenes to
        //    `fg_cap.or(Some(60))`, or `30` when `Fps60SafeCutscenes`/`Fps30` is active).
        if mode == MODE_ECO {
            self.next_peek_draw_ms.store(0, Ordering::Relaxed);
            let eco_cs_cap = if cs_30_cap {
                Some(fg_cap.map_or(30, |c| c.min(30)))
            } else {
                fg_cap.or(Some(60))
            };
            return FrameDecision::new(
                false,
                false,
                if cs_boost { eco_cs_cap } else { Some(bg_fps) },
                if cs_boost { EcoRuntimeState::CutsceneBoost } else { EcoRuntimeState::EcoFps },
            );
        }

        // Unfocused cutscene boost safely lifts background FPS to 60 (or 30 in cutscene-safe native
        // 60 FPS / native 30 FPS, or lower fg_cap) instead of spinning uncapped while `Present` is skipped.
        let cs_ceiling = if cs_30_cap { 30 } else { 60 };
        let unfocused_cs_cap = Some(fg_cap.map_or(cs_ceiling, |c| c.min(cs_ceiling)));
        let bg_or_cs_cap = if cs_boost { unfocused_cs_cap } else { Some(bg_fps) };

        // 5. Unfocused Zero-GPU mode: supports Hover-to-Peek, periodic Peek redraw, or pure black.
        if mode == MODE_ZERO_GPU {
            if self.hover_to_peek.load(Ordering::Acquire) && self.hovered.load(Ordering::Acquire) {
                self.next_peek_draw_ms.store(0, Ordering::Relaxed);
                let cap = if cs_boost { unfocused_cs_cap } else { Some(bg_fps.max(30)) };
                return FrameDecision::new(false, false, cap, EcoRuntimeState::HoverPeek);
            }

            let peek_x10 = self.zero_gpu_peek_x10.load(Ordering::Acquire);
            if peek_x10 == 0 {
                let st = if cs_boost { EcoRuntimeState::CutsceneBoost } else { EcoRuntimeState::ZeroGpuBlack };
                return FrameDecision::new(true, true, bg_or_cs_cap, st);
            }

            let interval_ms = (10_000u64 / u64::from(peek_x10)).max(100);
            let due = self.next_peek_draw_ms.load(Ordering::Acquire);
            let draw_peek_now = due != 0 && now_ms >= due;
            if due == 0 || draw_peek_now {
                self.next_peek_draw_ms.store(now_ms.saturating_add(interval_ms).max(1), Ordering::Release);
            }
            let st = if cs_boost { EcoRuntimeState::CutsceneBoost } else { EcoRuntimeState::ZeroGpuPeek };
            return FrameDecision::new(!draw_peek_now, false, bg_or_cs_cap, st);
        }

        // 6. Unfocused Ghost mode: window hidden, always skip 100% of GPU draws.
        self.next_peek_draw_ms.store(0, Ordering::Relaxed);
        let st = if cs_boost { EcoRuntimeState::CutsceneBoost } else { EcoRuntimeState::Ghost };
        FrameDecision::new(true, false, bg_or_cs_cap, st)
    }

    /// Returns the active unfocused eco frame budget (`1_000_000 µs / fps_cap`), or `None`
    /// when uncapped.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    pub fn frame_budget_for_cap(fps_cap: Option<u16>) -> Option<Duration> {
        let fps = fps_cap? as u64;
        if fps == 0 {
            return None;
        }
        Some(Duration::from_micros(1_000_000 / fps))
    }

    /// Advance the monotonic frame-pacing deadline anchor after waking at `woke`.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    fn advance_deadline_anchor(target: Instant, budget: Duration, woke: Instant) -> Instant {
        if woke < target + budget {
            target
        } else {
            woke
        }
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    #[inline]
    fn compute_paced_target(
        prev_wall: Instant,
        deadline_anchor: Instant,
        budget: Duration,
        native_min: Option<Duration>,
    ) -> Instant {
        let anchored = deadline_anchor + budget;
        match native_min {
            Some(min_dt) => anchored.max(prev_wall + min_dt),
            None => anchored,
        }
    }

    /// Pace the frame against monotonic `deadline_anchor` and `prev_wall`, combining any
    /// Eco/Foreground/Zone `fps_cap` with native zero-spin pacing when `NativeFpsMode` is enabled.
    ///
    /// - When native zero-spin pacing is active (`>= 17.05 ms` / `>= 34.05 ms`), guarantees
    ///   `target >= prev_wall + native_min` even after OS timer overshoot so `FFXiMain`'s 1 ms
    ///   `timeGetTime()` check exits on iteration 0 with pure OS sleep (`0%` busy-wait CPU).
    /// - For non-native high-refresh foreground caps (`>= 90 FPS`), sleeps until ~1.5 ms before
    ///   the deadline and finishes the final sub-millisecond with `spin_loop` for flat frametimes.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn pace_frame_deadline_for_decision(
        &self,
        prev_wall: Instant,
        deadline_anchor: Instant,
        now: Instant,
        fps_cap: Option<u16>,
    ) -> (Instant, Instant) {
        let native_min = self.native_fps_frame_budget();
        let Some(budget) = self.effective_frame_budget(fps_cap) else {
            return (now, now);
        };
        let high_refresh_fg =
            native_min.is_none() && self.is_focused() && fps_cap.is_some_and(|c| c >= 90);
        let target = Self::compute_paced_target(prev_wall, deadline_anchor, budget, native_min);
        let (woke, woken_early) = if let Some(remaining) = target.checked_duration_since(now) {
            if high_refresh_fg {
                const SPIN_TAIL: Duration = Duration::from_micros(1_500);
                let early = if let Some(sleep_part) = remaining.checked_sub(SPIN_TAIL) {
                    self.sleep_interruptible(now + sleep_part)
                } else {
                    false
                };
                if !early {
                    while Instant::now() < target {
                        std::hint::spin_loop();
                    }
                }
                (Instant::now(), early)
            } else {
                let early = self.sleep_interruptible(target);
                (Instant::now(), early)
            }
        } else {
            (now, false)
        };
        let next_anchor = if woken_early {
            woke
        } else {
            Self::advance_deadline_anchor(target, budget, woke)
        };
        (woke, next_anchor)
    }

    /// Pace the frame against monotonic `deadline_anchor` using `fps_cap`.
    ///
    /// - For low/background caps (`< 90 FPS`), uses pure OS sleep (`0%` busy-wait CPU).
    /// - For high-refresh foreground caps (`>= 90 FPS`), sleeps until ~1.5 ms before the deadline
    ///   and finishes the final sub-millisecond with `spin_loop` for flat frametimes.
    #[cfg(test)]
    pub fn pace_frame_deadline_with_cap(
        &self,
        deadline_anchor: Instant,
        now: Instant,
        fps_cap: Option<u16>,
    ) -> (Instant, Instant) {
        self.pace_frame_deadline_for_decision(deadline_anchor, deadline_anchor, now, fps_cap)
    }

    #[cfg(test)]
    pub fn active_frame_budget(&self) -> Option<Duration> {
        Self::frame_budget_for_cap(self.decide_next_frame().fps_cap)
    }

    #[cfg(test)]
    pub fn frame_sleep_duration(&self, frame_elapsed: Duration) -> Option<Duration> {
        self.active_frame_budget()?.checked_sub(frame_elapsed)
    }

    #[cfg(test)]
    pub fn pace_frame_deadline(&self, deadline_anchor: Instant, now: Instant) -> (Instant, Instant) {
        let cap = self.decide_next_frame().fps_cap;
        self.pace_frame_deadline_with_cap(deadline_anchor, now, cap)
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
        eco.set_focused(true);
        assert!(!eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());

        eco.set_external_focus(Some(false));
        assert!(!eco.is_focused());
        assert!(eco.should_skip_gpu_draw());
        assert!(eco.should_hide_window());

        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        assert!(eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());

        eco.set_external_focus(Some(true));
        assert!(eco.is_focused());
        assert!(!eco.should_skip_gpu_draw());
        assert!(!eco.should_hide_window());
    }

    #[test]
    fn zero_gpu_peek_decouples_draw_cadence_from_logic_fps_without_black_flash() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 15 });
        eco.set_policy(EcoPolicy {
            zero_gpu_peek_x10: 10, // 1 draw/sec (1000 ms interval)
            ..EcoPolicy::default()
        });
        eco.set_focused(false);

        // t=1000: first unfocused frame skips GPU draw, schedules Peek at t=2000, no black flash.
        let d0 = eco.decide_next_frame_at(1_000);
        assert!(d0.skip_gpu_draw);
        assert!(!d0.allow_black_clear);
        assert_eq!(d0.fps_cap, Some(15));
        assert_eq!(d0.state, EcoRuntimeState::ZeroGpuPeek);

        // t=1500: still skipping.
        let d1 = eco.decide_next_frame_at(1_500);
        assert!(d1.skip_gpu_draw);

        // t=2000: Peek due! Full GPU render executes cleanly once, next due at t=3000.
        let d2 = eco.decide_next_frame_at(2_000);
        assert!(!d2.skip_gpu_draw);
        assert!(!d2.allow_black_clear);
        assert_eq!(d2.state, EcoRuntimeState::ZeroGpuPeek);

        // t=2066: back to skipping until t=3000.
        let d3 = eco.decide_next_frame_at(2_066);
        assert!(d3.skip_gpu_draw);

        // Switching peek to 0 -> Pure Black 0-GPU allows single black-clear frame.
        eco.set_policy(EcoPolicy {
            zero_gpu_peek_x10: 0,
            ..EcoPolicy::default()
        });
        let db = eco.decide_next_frame_at(3_000);
        assert!(db.skip_gpu_draw);
        assert!(db.allow_black_clear);
        assert_eq!(db.state, EcoRuntimeState::ZeroGpuBlack);
    }

    #[test]
    fn cutscene_uncap_zone_safe_cap_foreground_cap_and_hover_peek_priorities() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        eco.set_policy(EcoPolicy {
            foreground_fps_cap: Some(144),
            zero_gpu_peek_x10: 10,
            uncap_cutscenes: true,
            zone_fps_cap: Some(60),
            hover_to_peek: true,
            trim_ghost_memory: true,
        });

        // Focused -> respects 144 FPS foreground cap.
        eco.set_focused(true);
        let fg = eco.decide_next_frame_at(100);
        assert!(!fg.skip_gpu_draw);
        assert_eq!(fg.fps_cap, Some(144));
        assert_eq!(fg.state, EcoRuntimeState::ForegroundCap);

        // Focused + Zoning -> clamps safely to 60 FPS!
        eco.set_game_context(false, true);
        let zn = eco.decide_next_frame_at(200);
        assert!(!zn.skip_gpu_draw);
        assert_eq!(zn.fps_cap, Some(60));
        assert_eq!(zn.state, EcoRuntimeState::ZoneSafeCap);

        // Unfocused + Cutscene -> lifts background 12 FPS cap safely to 60 FPS (never uncapped
        // while Present is skipped) while keeping GPU skip!
        eco.set_focused(false);
        eco.set_game_context(true, false);
        let cs = eco.decide_next_frame_at(300);
        assert!(cs.skip_gpu_draw);
        assert_eq!(cs.fps_cap, Some(60));
        assert_eq!(cs.state, EcoRuntimeState::CutsceneBoost);

        // Unfocused + Hover-to-Peek -> wakes 0-GPU window to live 30 FPS preview without focus steal!
        eco.set_game_context(false, false);
        eco.set_hovered(true);
        let hv = eco.decide_next_frame_at(400);
        assert!(!hv.skip_gpu_draw);
        assert_eq!(hv.fps_cap, Some(30));
        assert_eq!(hv.state, EcoRuntimeState::HoverPeek);

        // Moving cursor off immediately returns to ZeroGpuPeek at 12 FPS.
        eco.set_hovered(false);
        let off = eco.decide_next_frame_at(500);
        assert!(off.skip_gpu_draw);
        assert_eq!(off.fps_cap, Some(12));
        assert_eq!(off.state, EcoRuntimeState::ZeroGpuPeek);
    }

    #[test]
    fn ghost_ram_trim_is_rate_limited_and_live_audio_mute_tracks_focus() {
        let eco = EcoController::new();
        eco.set_policy(EcoPolicy {
            trim_ghost_memory: true,
            ..EcoPolicy::default()
        });
        assert!(eco.try_claim_ghost_ram_trim_at(1_000));
        assert!(!eco.try_claim_ghost_ram_trim_at(15_000));
        assert!(eco.try_claim_ghost_ram_trim_at(31_000));

        eco.set_mute_in_background(true);
        eco.set_focused(true);
        assert!(!eco.should_mute_audio());
        eco.set_focused(false);
        assert!(eco.should_mute_audio());
        eco.set_auto_login_active(true);
        assert!(!eco.should_mute_audio());
        eco.set_auto_login_active(false);
        assert!(eco.should_mute_audio());
        eco.set_mute_in_background(false);
        assert!(!eco.should_mute_audio());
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
        assert!(eco.should_skip_gpu_draw());
    }

    #[test]
    fn full_mode_reports_fast_path_and_reuses_now_timestamp() {
        let eco = EcoController::new();
        eco.set_policy(EcoPolicy {
            foreground_fps_cap: None,
            zone_fps_cap: None,
            ..EcoPolicy::default()
        });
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
        let woke_overshoot = target1 + Duration::from_millis(3);
        let anchor1 = EcoController::advance_deadline_anchor(target1, budget, woke_overshoot);
        assert_eq!(anchor1, target1);

        let target2 = anchor1 + budget;
        assert_eq!(target2, t0 + Duration::from_millis(100));
        let now2 = woke_overshoot + Duration::from_millis(2);
        assert_eq!(
            target2.checked_duration_since(now2),
            Some(Duration::from_millis(45))
        );

        let woke_stall = target2 + Duration::from_millis(400);
        let anchor_after_stall =
            EcoController::advance_deadline_anchor(target2, budget, woke_stall);
        assert_eq!(anchor_after_stall, woke_stall);
    }

    #[test]
    fn native_fps_defaults_off_and_paces_for_1ms_timegettime_without_spin() {
        let eco = EcoController::new();
        assert_eq!(eco.native_fps(), NativeFpsMode::Off);
        assert_eq!(eco.native_fps_target_divisor(), None);
        assert_eq!(eco.native_fps_frame_budget(), None);
        assert!(!eco.in_cutscene());

        // Safe-cutscenes mode: gameplay divisor=1 (>=17.05 ms), cutscene divisor=2 (>=33.4 ms).
        eco.set_native_fps(NativeFpsMode::Fps60SafeCutscenes);
        assert!(!eco.is_full_mode());
        assert_eq!(eco.native_fps_target_divisor(), Some(1));
        assert_eq!(eco.native_fps_frame_budget(), Some(NATIVE_60_FRAME_BUDGET));
        assert!(NATIVE_60_FRAME_BUDGET >= Duration::from_micros(17_050));
        assert_eq!(eco.effective_frame_budget(None), Some(NATIVE_60_FRAME_BUDGET));
        // Higher foreground cap (144 FPS) never undermines the 17.05 ms zero-spin floor.
        assert_eq!(
            eco.effective_frame_budget(Some(144)),
            Some(NATIVE_60_FRAME_BUDGET)
        );
        // Slower background/eco cap (12 FPS = 83.3 ms) still governs unfocused power savings.
        assert_eq!(
            eco.effective_frame_budget(Some(12)),
            Some(Duration::from_micros(1_000_000 / 12))
        );

        // Entering a cutscene drops divisor to 2 and raises budget >= 33.4 ms (34.05 ms).
        eco.set_game_context(true, false);
        assert!(eco.in_cutscene());
        assert_eq!(eco.native_fps_target_divisor(), Some(2));
        assert_eq!(eco.native_fps_frame_budget(), Some(NATIVE_30_FRAME_BUDGET));
        assert!(NATIVE_30_FRAME_BUDGET >= Duration::from_micros(33_400));

        // Fps60All keeps divisor=1 even during cutscenes.
        eco.set_native_fps(NativeFpsMode::Fps60All);
        assert_eq!(eco.native_fps_target_divisor(), Some(1));
        assert_eq!(eco.native_fps_frame_budget(), Some(NATIVE_60_FRAME_BUDGET));

        // Fps30 enforces divisor=2 (30 FPS) everywhere.
        eco.set_game_context(false, false);
        eco.set_native_fps(NativeFpsMode::Fps30);
        assert_eq!(eco.native_fps(), NativeFpsMode::Fps30);
        assert!(!eco.is_full_mode());
        assert_eq!(eco.native_fps_target_divisor(), Some(2));
        assert_eq!(eco.native_fps_frame_budget(), Some(NATIVE_30_FRAME_BUDGET));

        // XIris passthrough disables native_fps_frame_budget so Crystal never fights xiris/d3d8.dll.
        eco.set_passthrough_only(true);
        assert_eq!(eco.native_fps_frame_budget(), None);
        assert_eq!(eco.effective_frame_budget(None), None);
    }

    #[test]
    fn eco_fps_cutscene_auto_uncap_never_returns_uncapped_none() {
        let eco = EcoController::new();
        eco.set_mode(EcoMode::EcoFps { target_fps: 15 });
        eco.set_policy(EcoPolicy {
            foreground_fps_cap: None,
            uncap_cutscenes: true,
            ..EcoPolicy::default()
        });
        eco.set_focused(false);
        eco.set_game_context(true, false);

        // With `fg_cap = None` and `NativeFpsMode::Off`, EcoFps cutscene boost caps at 60 FPS (not None!).
        let d_off = eco.decide_next_frame_at(100);
        assert_eq!(d_off.state, EcoRuntimeState::CutsceneBoost);
        assert_eq!(d_off.fps_cap, Some(60));

        // With `NativeFpsMode::Fps30`, EcoFps cutscene boost caps at 30 FPS.
        eco.set_native_fps(NativeFpsMode::Fps30);
        let d_30 = eco.decide_next_frame_at(200);
        assert_eq!(d_30.fps_cap, Some(30));

        // With explicit `fg_cap = Some(144)` and `NativeFpsMode::Off`, honors 144 FPS cap.
        eco.set_native_fps(NativeFpsMode::Off);
        eco.set_policy(EcoPolicy {
            foreground_fps_cap: Some(144),
            uncap_cutscenes: true,
            ..EcoPolicy::default()
        });
        let d_fg = eco.decide_next_frame_at(300);
        assert_eq!(d_fg.fps_cap, Some(144));
    }

    #[test]
    fn native_fps_safe_cutscenes_reconciles_with_unfocused_cutscene_boost() {
        let eco = EcoController::new();
        eco.set_policy(EcoPolicy {
            uncap_cutscenes: true,
            foreground_fps_cap: Some(120),
            ..EcoPolicy::default()
        });
        eco.set_native_fps(NativeFpsMode::Fps60SafeCutscenes);
        eco.set_focused(false);
        eco.set_game_context(true, false);

        // EcoFps unfocused cutscene boost must cap at 30 FPS (not 120 / uncapped).
        eco.set_mode(EcoMode::EcoFps { target_fps: 15 });
        let eco_cs = eco.decide_next_frame_at(1_000);
        assert_eq!(eco_cs.state, EcoRuntimeState::CutsceneBoost);
        assert_eq!(eco_cs.fps_cap, Some(30));

        // ZeroGpu unfocused cutscene boost must cap at 30 FPS (not 60).
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        let zg_cs = eco.decide_next_frame_at(1_100);
        assert_eq!(zg_cs.state, EcoRuntimeState::CutsceneBoost);
        assert_eq!(zg_cs.fps_cap, Some(30));

        // Ghost unfocused cutscene boost must cap at 30 FPS (not 60).
        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        let ghost_cs = eco.decide_next_frame_at(1_200);
        assert_eq!(ghost_cs.state, EcoRuntimeState::CutsceneBoost);
        assert_eq!(ghost_cs.fps_cap, Some(30));

        // Switching to Fps60All restores normal 60 FPS unfocused CutsceneBoost.
        eco.set_native_fps(NativeFpsMode::Fps60All);
        let all_cs = eco.decide_next_frame_at(1_300);
        assert_eq!(all_cs.fps_cap, Some(60));
    }

    #[test]
    fn native_fps_target_never_compresses_inter_frame_interval_after_overshoot() {
        let t0 = Instant::now();
        let budget = NATIVE_60_FRAME_BUDGET;
        // Simulate frame N waking 1.5 ms late after OS sleep overshoot.
        let prev_anchor = t0 + budget;
        let prev_wall = prev_anchor + Duration::from_micros(1_500);
        let next_target =
            EcoController::compute_paced_target(prev_wall, prev_anchor, budget, Some(budget));
        // Even though `prev_anchor + budget` is only `15.55 ms` after `prev_wall`, native floor
        // guarantees `next_target - prev_wall >= 17.05 ms` so `timeGetTime()` never drops to 16 ms.
        assert!(next_target.duration_since(prev_wall) >= NATIVE_60_FRAME_BUDGET);
    }

    #[test]
    fn interruptible_pacer_wakes_immediately_on_summon_and_resets_anchor() {
        let eco = std::sync::Arc::new(EcoController::new());
        eco.set_mode(EcoMode::Ghost { target_fps: 5 }); // 200 ms budget
        eco.set_focused(false);
        // Drain any pending wake flag from set_mode before starting the long sleep test.
        let _ = eco.sleep_interruptible(Instant::now());

        let sleeper = eco.clone();
        let t0 = Instant::now();
        let handle = std::thread::spawn(move || {
            let now = Instant::now();
            sleeper.pace_frame_deadline_with_cap(now, now, Some(5))
        });

        std::thread::sleep(Duration::from_millis(15));
        eco.arm_summon_grace(Duration::from_millis(1600));

        let (woke, next_anchor) = handle.join().expect("pacer join");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(150),
            "pacer should wake immediately on summon instead of sleeping 200ms (elapsed={elapsed:?})"
        );
        assert_eq!(next_anchor, woke, "early wake must reset anchor to woke time");

        // Changing NativeFpsMode must also wake a sleeping pacer immediately.
        let _ = eco.sleep_interruptible(Instant::now());
        let sleeper2 = eco.clone();
        let t1 = Instant::now();
        let handle2 = std::thread::spawn(move || {
            let now = Instant::now();
            sleeper2.pace_frame_deadline_with_cap(now, now, Some(5))
        });
        std::thread::sleep(Duration::from_millis(15));
        eco.set_native_fps(NativeFpsMode::Fps30);
        let (woke2, next_anchor2) = handle2.join().expect("pacer2 join");
        assert!(
            t1.elapsed() < Duration::from_millis(150),
            "set_native_fps must wake sleeping pacer immediately"
        );
        assert_eq!(next_anchor2, woke2);
    }
}
