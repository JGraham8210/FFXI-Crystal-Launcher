//! Frame-counted hands-free Auto-Login state machine + synchronous DirectInput8 keyboard injector.
//!
//! Runs directly on `FFXiMain.dll`'s own game thread inside `IDirectInputDevice8A::GetDeviceState`
//! (with `GetDeviceData` error/overflow suppression while active) so background / unfocused multibox
//! windows log straight into Vana'diel without stealing OS focus, sending global `SendInput`, or
//! spawning polling threads.

#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::eco::monotonic_now_ms;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crystal_ipc::RuntimeStage;
use std::sync::Mutex;

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32_input;

/// DirectInput `DIJOYSTATE` payload size in bytes.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const DIJOYSTATE_BYTES: u32 = 80;
/// DirectInput `DIJOYSTATE2` payload size in bytes.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const DIJOYSTATE2_BYTES: u32 = 272;

/// Discrete key inputs injected synchronously on `FFXiMain`'s main thread inside `PollInput`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKey {
    Enter,
    Up,
    Down,
    Left,
    Right,
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
impl GameKey {
    /// DirectInput scan code (`DIK_*`) matching `FFXiMain.dll`'s 256-byte `GetDeviceState` table.
    pub const fn dik_code(self) -> usize {
        match self {
            Self::Enter => 0x1C, // DIK_RETURN
            Self::Up => 0xC8,    // DIK_UP
            Self::Down => 0xD0,  // DIK_DOWN
            Self::Left => 0xCB,  // DIK_LEFT
            Self::Right => 0xCD, // DIK_RIGHT
        }
    }
}

/// Snapshot of `FFXiMain` menu/game state read deterministically on the game thread once per frame.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Loading,
    Lobby { cursor: u8 },
    License { cursor: u8 },
    Characters { cursor: u8, total: u8 },
    Confirm { cursor: u8 },
    StillLoggedInDialog,
    InGame,
}

/// Return `true` when a `CTkMenuPrimitive` is genuinely open and not animating closed
/// (`FFXiMain` `sub_1015F920`/`sub_1015FB00`: closing menus set `*(prim + 16) == 14` or
/// `*(prim + 110) != 0` for 25 frames while `*(obj + 8)` remains non-null).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const fn is_menu_primitive_open(state: u32, closing_flag: u8) -> bool {
    state != 14 && closing_flag == 0
}

/// Decode a 1-based `CTkMenuPrimitive` button index (`*(u16*)(prim + 76)`) into a 0-based cursor,
/// treating `0` and `0xFFFF` (0-button / uninitialized) safely as `0`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) const fn decode_menu_cursor(raw_button: u16) -> u8 {
    if raw_button == 0 || raw_button == u16::MAX {
        0
    } else {
        let idx = raw_button.saturating_sub(1);
        if idx > 31 { 31 } else { idx as u8 }
    }
}

/// Resolve the true navigable list length for `dbnamese` (`FFXiMain` `sub_1023F1C0`):
/// - Returns `0` when `active_count == 0` so Auto-Login disarms instead of looping on deactivated
///   or missing characters.
/// - Otherwise returns the highest occupied row (`*(obj + 176*i + 104) != 0`, covering both
///   deactivated and active Content ID rows) so a deactivated slot before an active character
///   never clamps `target_slot` down onto the deactivated row.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn resolve_dbnamese_total(active_count: u32, slot_occupied: &[bool; 16]) -> u8 {
    if active_count == 0 {
        return 0;
    }
    let highest_occupied = slot_occupied
        .iter()
        .rposition(|&occ| occ)
        .map_or(0, |idx| (idx + 1) as u8);
    highest_occupied.max(active_count.min(16) as u8)
}

/// Neutralize a DirectInput `DIJOYSTATE` (80 B) or `DIJOYSTATE2` (272 B) buffer when unfocused:
/// zeroes all axes/sliders/buttons and sets `rgdwPOV[0..4]` (bytes `32..48`) to `0xFFFF_FFFF`
/// because `FFXiMain` (`sub_100059C0` / `sub_10005A00`) decodes `0` as D-pad Up (0 degrees) and
/// only treats `-1` (`u32::MAX`) as centered.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn neutralize_dinput_joy_state(buf: &mut [u8]) {
    buf.fill(0);
    if buf.len() >= 48 {
        buf[32..48].fill(0xFF);
    }
}

/// Single-frame, frame-counted Auto-Login state machine (zero background polling threads, zero wall-clock guesses).
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug)]
pub struct AutoLoginMachine {
    target_slot: u8,
    done: bool,
    timed_out: bool,
    confirmed: bool,
    cooldown_frames: u32,
    same_screen_frames: u32,
    total_frames: u32,
    last_screen: Screen,
    retry_attempts: u32,
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
impl AutoLoginMachine {
    /// Minimum rendered frames between key presses so 6-box ReShade startup never drops or doubles a tap.
    const TAP_COOLDOWN_FRAMES: u32 = 8;
    /// Frames to wait past `dbnamese`'s 8-frame fade-in (`sub_1023FB20`) before injecting navigation/Enter.
    pub const CHAR_FADE_IN_FRAMES: u32 = 10;
    /// Frames to wait before re-pressing `Enter` if a local menu (`Lobby`/`Characters`/`Confirm`) did not close.
    const REPRESS_WAIT_FRAMES: u32 = 30;
    /// Frames between `StillLoggedIn` / error modal retries (~5 s at 30 FPS).
    const RETRY_WAIT_FRAMES: u32 = 150;
    /// Safety auto-disarm cap if the machine remains stuck on one screen without transitioning
    /// (~60 s at 60 FPS / ~120 s at 30 FPS) so `AUTO_LOGIN_ACTIVE` can never lock permanently.
    pub const MAX_STALLED_FRAMES: u32 = 3_600;
    /// Safety auto-disarm cap across all frames if `InGame` is never reached (e.g. oscillating modals).
    pub const MAX_TOTAL_FRAMES: u32 = 10_800;

    pub fn new(target_slot_1_based: u8) -> Self {
        Self {
            target_slot: target_slot_1_based.saturating_sub(1),
            done: false,
            timed_out: false,
            confirmed: false,
            cooldown_frames: 0,
            same_screen_frames: 0,
            total_frames: 0,
            last_screen: Screen::Loading,
            retry_attempts: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        !self.done
    }

    /// True when the machine disarmed via `MAX_STALLED_FRAMES` / `MAX_TOTAL_FRAMES` or an empty
    /// character list without reaching `Screen::InGame`.
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }

    /// Execute one deterministic tick on `FFXiMain`'s own frame thread.
    /// Returns `(optional key to inject this frame, optional stage change to report over IPC)`.
    pub fn on_frame(&mut self, screen: Screen) -> (Option<GameKey>, Option<RuntimeStage>) {
        if self.done {
            return (None, None);
        }

        self.total_frames = self.total_frames.saturating_add(1);

        let stage_change = if screen != self.last_screen {
            self.last_screen = screen;
            self.same_screen_frames = 0;
            self.cooldown_frames = 2; // 2-frame settle after any screen transition
            match screen {
                Screen::Lobby { .. } | Screen::License { .. } if !self.confirmed => {
                    Some(RuntimeStage::Lobby)
                }
                Screen::Characters { cursor, total } if !self.confirmed && total > 0 => {
                    Some(RuntimeStage::Characters {
                        slot: cursor + 1,
                        total,
                    })
                }
                Screen::Lobby { .. } | Screen::License { .. } | Screen::Characters { .. } => None,
                Screen::Confirm { .. } => {
                    self.confirmed = false;
                    Some(RuntimeStage::Confirm)
                }
                Screen::StillLoggedInDialog => {
                    self.confirmed = false;
                    self.retry_attempts += 1;
                    Some(RuntimeStage::StillLoggedInRetry {
                        attempt: self.retry_attempts,
                    })
                }
                Screen::InGame => {
                    self.done = true;
                    self.timed_out = false;
                    Some(RuntimeStage::InGame { zone: None })
                }
                Screen::Loading => None,
            }
        } else {
            self.same_screen_frames = self.same_screen_frames.saturating_add(1);
            None
        };

        if self.done {
            return (None, stage_change);
        }

        if self.same_screen_frames >= Self::MAX_STALLED_FRAMES
            || self.total_frames >= Self::MAX_TOTAL_FRAMES
        {
            self.done = true;
            self.timed_out = true;
            return (None, stage_change);
        }

        if self.cooldown_frames > 0 {
            self.cooldown_frames -= 1;
            return (None, stage_change);
        }

        let should_enter = self.same_screen_frames == 2
            || self.same_screen_frames.is_multiple_of(Self::REPRESS_WAIT_FRAMES);
        let horizontal_dialog_key = |cursor: u8| {
            if cursor != 0 {
                // `ptc6yesn` (Yes/No) and `ptc8lice` (Accept/Decline) are horizontal 2-button
                // dialogs (`LEFT`/`RIGHT` only; `UP`/`DOWN` are no-ops in `ROM/176/74.DAT`).
                let use_right = self.same_screen_frames >= Self::REPRESS_WAIT_FRAMES
                    && !(self.same_screen_frames / Self::REPRESS_WAIT_FRAMES).is_multiple_of(2);
                Some(if use_right {
                    GameKey::Right
                } else {
                    GameKey::Left
                })
            } else if should_enter {
                Some(GameKey::Enter)
            } else {
                None
            }
        };
        let key = match screen {
            Screen::Lobby { cursor } if !self.confirmed => {
                if cursor != 0 {
                    Some(GameKey::Up)
                } else if should_enter {
                    Some(GameKey::Enter)
                } else {
                    None
                }
            }
            Screen::License { cursor } if !self.confirmed => horizontal_dialog_key(cursor),
            Screen::Confirm { cursor } => {
                let k = horizontal_dialog_key(cursor);
                if cursor == 0 && k == Some(GameKey::Enter) {
                    self.confirmed = true;
                }
                k
            }
            Screen::Characters { cursor, total } if !self.confirmed => {
                if total == 0 {
                    if self.same_screen_frames >= Self::CHAR_FADE_IN_FRAMES {
                        self.done = true;
                        self.timed_out = true;
                    }
                    return (None, stage_change);
                }
                if self.same_screen_frames < Self::CHAR_FADE_IN_FRAMES {
                    None
                } else {
                    let target = self.target_slot.min(total.saturating_sub(1));
                    let since_ready = self.same_screen_frames - Self::CHAR_FADE_IN_FRAMES;
                    let should_char_enter = since_ready.is_multiple_of(Self::REPRESS_WAIT_FRAMES);
                    match cursor.cmp(&target) {
                        std::cmp::Ordering::Less => Some(GameKey::Down),
                        std::cmp::Ordering::Greater => Some(GameKey::Up),
                        std::cmp::Ordering::Equal if should_char_enter => Some(GameKey::Enter),
                        std::cmp::Ordering::Equal => None,
                    }
                }
            }
            Screen::StillLoggedInDialog
                if self.same_screen_frames >= Self::RETRY_WAIT_FRAMES
                    && self.same_screen_frames.is_multiple_of(Self::RETRY_WAIT_FRAMES) =>
            {
                Some(GameKey::Enter)
            }
            Screen::Lobby { .. }
            | Screen::License { .. }
            | Screen::Characters { .. }
            | Screen::StillLoggedInDialog
            | Screen::Loading
            | Screen::InGame => None,
        };
        if key.is_some() {
            self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
        }
        (key, stage_change)
    }
}

/// Event-driven controller enumeration and `xinputdll.dll` reload gate.
#[derive(Debug, Default)]
pub struct ControllerEnumGate {
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    skip_gamepad_enum: bool,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    bypass_poll_gate: bool,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    boot_scan_done: bool,
    rescan_dirty: bool,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    last_scan_ms: Option<u64>,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    active_scan_until_ms: Option<u64>,
}

impl ControllerEnumGate {
    /// Fallback periodic rescan interval when `WM_DEVICECHANGE` is unavailable (Wine/Proton BT wake).
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub const FALLBACK_RESCAN_INTERVAL_MS: u64 = 30_000;
    /// Boot/hotplug burst window so `xinputdll.dll` probe + load + `EnumDevices(0x101)` +
    /// `EnumDevices(0x001)` complete together as one logical scan even on slow USB/BT hubs.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub const SCAN_BURST_WINDOW_MS: u64 = 2_000;

    pub const fn new() -> Self {
        Self {
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            skip_gamepad_enum: false,
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            bypass_poll_gate: false,
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            boot_scan_done: false,
            rescan_dirty: false,
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            last_scan_ms: None,
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            active_scan_until_ms: None,
        }
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_skip_gamepad_enum(&mut self, skip: bool) {
        self.skip_gamepad_enum = skip;
        self.boot_scan_done = false;
        self.rescan_dirty = false;
        self.last_scan_ms = None;
        self.active_scan_until_ms = None;
    }

    /// Bypass Crystal's periodic poll gate when an external wrapper (such as XIris) already patches
    /// FFXI's 90-frame controller poll loop and manages `WM_DEVICECHANGE` rescans itself.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_bypass_poll_gate(&mut self, bypass: bool) {
        self.bypass_poll_gate = bypass;
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub const fn is_gamepad_enum_skipped(&self) -> bool {
        self.skip_gamepad_enum
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn notify_device_change(&mut self) {
        self.rescan_dirty = true;
    }

    pub fn request_reconnect(&mut self) {
        self.rescan_dirty = true;
    }

    #[cfg(test)]
    pub const fn is_rescan_dirty(&self) -> bool {
        self.rescan_dirty
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    fn try_allow_scan_burst(&mut self, now_ms: u64) -> bool {
        if self.skip_gamepad_enum {
            return false;
        }
        if self.bypass_poll_gate {
            return true;
        }
        if self
            .active_scan_until_ms
            .is_some_and(|until| now_ms <= until)
        {
            return true;
        }
        let fallback_due = self.last_scan_ms.is_some_and(|last| {
            now_ms.saturating_sub(last) >= Self::FALLBACK_RESCAN_INTERVAL_MS
        });
        if !self.boot_scan_done || self.rescan_dirty || fallback_due {
            self.boot_scan_done = true;
            self.rescan_dirty = false;
            self.last_scan_ms = Some(now_ms);
            self.active_scan_until_ms = Some(now_ms.saturating_add(Self::SCAN_BURST_WINDOW_MS));
            return true;
        }
        false
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn should_allow_enum_devices_at(&mut self, now_ms: u64) -> bool {
        self.try_allow_scan_burst(now_ms)
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn should_allow_xinput_reload_at(&mut self, now_ms: u64) -> bool {
        self.try_allow_scan_burst(now_ms)
    }
}

static CONTROLLER_GATE: Mutex<ControllerEnumGate> = Mutex::new(ControllerEnumGate::new());

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn set_skip_gamepad_enum(skip: bool) {
    if let Ok(mut gate) = CONTROLLER_GATE.lock() {
        gate.set_skip_gamepad_enum(skip);
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn set_bypass_poll_gate(bypass: bool) {
    if let Ok(mut gate) = CONTROLLER_GATE.lock() {
        gate.set_bypass_poll_gate(bypass);
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn is_gamepad_enum_skipped() -> bool {
    CONTROLLER_GATE
        .lock()
        .is_ok_and(|gate| gate.is_gamepad_enum_skipped())
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn notify_device_change() {
    if let Ok(mut gate) = CONTROLLER_GATE.lock() {
        gate.notify_device_change();
    }
}

pub fn request_controller_reconnect() {
    if let Ok(mut gate) = CONTROLLER_GATE.lock() {
        gate.request_reconnect();
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn should_allow_xinput_reload() -> bool {
    CONTROLLER_GATE
        .lock()
        .map_or(true, |mut gate| gate.should_allow_xinput_reload_at(monotonic_now_ms()))
}

#[cfg(all(windows, target_arch = "x86"))]
pub fn should_allow_gamepad_enum() -> bool {
    CONTROLLER_GATE
        .lock()
        .map_or(true, |mut gate| gate.should_allow_enum_devices_at(monotonic_now_ms()))
}

/// True when Auto-Login disarmed due to a lobby stall/timeout without yet entering Vana'diel,
/// suppressing `ipc_loop`'s fallback `frame_count > 0 -> RuntimeStage::InGame` synthesis.
pub fn is_auto_login_stalled() -> bool {
    #[cfg(all(windows, target_arch = "x86"))]
    {
        win32_input::is_stalled_outside_game()
    }
    #[cfg(not(all(windows, target_arch = "x86")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_uses_left_right_and_characters_wait_past_fade_in() {
        assert_eq!(GameKey::Left.dik_code(), 0xCB);
        assert_eq!(GameKey::Right.dik_code(), 0xCD);

        let mut m = AutoLoginMachine::new(3); // 0-based target = 2

        // Horizontal license/terms dialog (`ptc8lice`): emits Lobby (not Confirm), injects Left (never Up).
        assert_eq!(
            m.on_frame(Screen::License { cursor: 1 }),
            (None, Some(RuntimeStage::Lobby))
        );
        assert_eq!(m.on_frame(Screen::License { cursor: 1 }).0, None);
        assert_eq!(m.on_frame(Screen::License { cursor: 1 }).0, Some(GameKey::Left));
        m.on_frame(Screen::License { cursor: 0 });
        m.on_frame(Screen::License { cursor: 0 });
        assert_eq!(m.on_frame(Screen::License { cursor: 0 }).0, Some(GameKey::Enter));

        // Lobby still uses Up/Enter.
        let (k, s) = m.on_frame(Screen::Lobby { cursor: 0 });
        assert!(k.is_none());
        assert_eq!(s, Some(RuntimeStage::Lobby));
        assert_eq!(m.on_frame(Screen::Lobby { cursor: 0 }).0, None);
        assert_eq!(m.on_frame(Screen::Lobby { cursor: 0 }).0, Some(GameKey::Enter));

        // `dbnamese` waits past 8-frame fade-in (`CHAR_FADE_IN_FRAMES == 10`) before navigating.
        let (k, s) = m.on_frame(Screen::Characters { cursor: 0, total: 5 });
        assert!(k.is_none());
        assert_eq!(s, Some(RuntimeStage::Characters { slot: 1, total: 5 }));
        for _ in 1..AutoLoginMachine::CHAR_FADE_IN_FRAMES {
            assert_eq!(m.on_frame(Screen::Characters { cursor: 0, total: 5 }).0, None);
        }
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 0, total: 5 }).0,
            Some(GameKey::Down)
        );

        // Overshoot self-heal: cursor 3 -> Up after settle.
        for _ in 0..AutoLoginMachine::CHAR_FADE_IN_FRAMES {
            assert_eq!(m.on_frame(Screen::Characters { cursor: 3, total: 5 }).0, None);
        }
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 3, total: 5 }).0,
            Some(GameKey::Up)
        );

        // Target slot 2 -> Enter right on frame `CHAR_FADE_IN_FRAMES`.
        for _ in 0..AutoLoginMachine::CHAR_FADE_IN_FRAMES {
            assert_eq!(m.on_frame(Screen::Characters { cursor: 2, total: 5 }).0, None);
        }
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 2, total: 5 }).0,
            Some(GameKey::Enter)
        );

        m.on_frame(Screen::Confirm { cursor: 0 });
        m.on_frame(Screen::Confirm { cursor: 0 });
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 0 }).0, Some(GameKey::Enter));

        let (_, stage) = m.on_frame(Screen::StillLoggedInDialog);
        assert_eq!(stage, Some(RuntimeStage::StillLoggedInRetry { attempt: 1 }));
        for _ in 0..149 {
            assert_eq!(m.on_frame(Screen::StillLoggedInDialog).0, None);
        }
        assert_eq!(m.on_frame(Screen::StillLoggedInDialog).0, Some(GameKey::Enter));

        let (_, stage) = m.on_frame(Screen::InGame);
        assert_eq!(stage, Some(RuntimeStage::InGame { zone: None }));
        assert!(!m.is_active());
        assert!(!m.timed_out());
    }

    #[test]
    fn confirm_latch_suppresses_closing_dbnamese_bounce_and_clears_on_retry_or_reopen() {
        let mut m = AutoLoginMachine::new(1);

        // `ptc8lice` (License) reports Lobby and never latches `confirmed`.
        assert_eq!(
            m.on_frame(Screen::License { cursor: 0 }),
            (None, Some(RuntimeStage::Lobby))
        );
        assert_eq!(m.on_frame(Screen::License { cursor: 0 }), (None, None));
        assert_eq!(
            m.on_frame(Screen::License { cursor: 0 }),
            (Some(GameKey::Enter), None)
        );
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 0, total: 2 }),
            (None, Some(RuntimeStage::Characters { slot: 1, total: 2 }))
        );

        // Enter Confirm (`ptc6yesn`) -> emits Confirm -> presses Enter at frame 2 and latches `confirmed`.
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 0 }),
            (None, Some(RuntimeStage::Confirm))
        );
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 0 }), (None, None));
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 0 }),
            (Some(GameKey::Enter), None)
        );

        // `ptc6yesn` closes BEFORE `dbnamese` across 40 fade frames: must NOT bounce to Characters
        // and must NOT inject a stray Enter at frame 10 or disarm if `total` drops to 0 during teardown.
        for _ in 0..40 {
            assert_eq!(
                m.on_frame(Screen::Characters { cursor: 0, total: 2 }),
                (None, None)
            );
        }
        for _ in 0..15 {
            assert_eq!(
                m.on_frame(Screen::Characters { cursor: 0, total: 0 }),
                (None, None)
            );
            assert!(m.is_active());
            assert!(!m.timed_out());
        }
        assert_eq!(m.on_frame(Screen::Loading), (None, None));

        // `StillLoggedInDialog` clears the confirm latch so subsequent Characters selection works again.
        assert_eq!(
            m.on_frame(Screen::StillLoggedInDialog),
            (None, Some(RuntimeStage::StillLoggedInRetry { attempt: 1 }))
        );
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 0, total: 2 }),
            (None, Some(RuntimeStage::Characters { slot: 1, total: 2 }))
        );

        // Re-opening `ptc6yesn` also clears the confirm latch and presses Enter again.
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 0 }),
            (None, Some(RuntimeStage::Confirm))
        );
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 0 }), (None, None));
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 0 }),
            (Some(GameKey::Enter), None)
        );
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 0, total: 2 }),
            (None, None)
        );
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 1 }),
            (None, Some(RuntimeStage::Confirm))
        );
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 1 }), (None, None));
        assert_eq!(
            m.on_frame(Screen::Confirm { cursor: 1 }),
            (Some(GameKey::Left), None)
        );

        // Finally reaching InGame completes cleanly.
        assert_eq!(
            m.on_frame(Screen::InGame),
            (None, Some(RuntimeStage::InGame { zone: None }))
        );
        assert!(!m.is_active());
        assert!(!m.timed_out());
    }

    #[test]
    fn confirm_alternates_to_right_if_stuck_on_nonzero_cursor() {
        let mut m = AutoLoginMachine::new(1);
        let mut saw_left = false;
        let mut saw_right = false;
        for _ in 0..70 {
            match m.on_frame(Screen::Confirm { cursor: 1 }).0 {
                Some(GameKey::Left) => saw_left = true,
                Some(GameKey::Right) => saw_right = true,
                Some(other) => panic!("unexpected key on Confirm: {other:?}"),
                None => {}
            }
        }
        assert!(saw_left);
        assert!(saw_right);
    }

    #[test]
    fn dbnamese_count_handles_deactivated_leading_slot_and_zero_active_disarms() {
        let mut occupied = [false; 16];
        // Slot 0 deactivated, slot 1 active -> active_count == 1, occupied == [true, true, ...]
        occupied[0] = true;
        occupied[1] = true;
        assert_eq!(resolve_dbnamese_total(1, &occupied), 2);
        // Zero active characters (even if deactivated rows exist) -> 0 (never clamp 0 -> 1!)
        assert_eq!(resolve_dbnamese_total(0, &occupied), 0);
        assert_eq!(resolve_dbnamese_total(0, &[false; 16]), 0);

        // `AutoLoginMachine` disarms cleanly on `total == 0` after fade-in without pressing Enter.
        let mut m = AutoLoginMachine::new(1);
        for frame in 0..AutoLoginMachine::CHAR_FADE_IN_FRAMES {
            let (k, st) = m.on_frame(Screen::Characters { cursor: 0, total: 0 });
            assert_eq!(k, None, "must never press Enter on empty character list (frame {frame})");
            assert_eq!(st, None);
            assert!(m.is_active());
        }
        let (k, _) = m.on_frame(Screen::Characters { cursor: 0, total: 0 });
        assert_eq!(k, None);
        assert!(!m.is_active());
        assert!(m.timed_out());
    }

    #[test]
    fn menu_primitive_closing_filter_cursor_decode_and_dinput_pad_neutralize() {
        assert!(is_menu_primitive_open(0, 0));
        assert!(!is_menu_primitive_open(14, 0));
        assert!(!is_menu_primitive_open(0, 1));
        assert!(!is_menu_primitive_open(14, 1));

        assert_eq!(decode_menu_cursor(1), 0);
        assert_eq!(decode_menu_cursor(2), 1);
        assert_eq!(decode_menu_cursor(0), 0);
        assert_eq!(decode_menu_cursor(u16::MAX), 0);

        for len in [DIJOYSTATE_BYTES as usize, DIJOYSTATE2_BYTES as usize] {
            let mut buf = vec![0x55u8; len];
            neutralize_dinput_joy_state(&mut buf);
            assert!(buf[..32].iter().all(|&b| b == 0));
            assert!(buf[32..48].iter().all(|&b| b == 0xFF));
            assert!(buf[48..].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn safety_disarm_caps_prevent_permanent_auto_login_lock_and_flag_timeout() {
        let mut stalled = AutoLoginMachine::new(1);
        for _ in 0..AutoLoginMachine::MAX_STALLED_FRAMES - 1 {
            let _ = stalled.on_frame(Screen::Loading);
            assert!(stalled.is_active());
        }
        let (k, s) = stalled.on_frame(Screen::Loading);
        assert!(k.is_none());
        assert!(s.is_none());
        assert!(!stalled.is_active());
        assert!(stalled.timed_out());

        let mut oscillating = AutoLoginMachine::new(1);
        for i in 0..AutoLoginMachine::MAX_TOTAL_FRAMES {
            let scr = if i % 2 == 0 {
                Screen::Loading
            } else {
                Screen::Lobby { cursor: 0 }
            };
            let _ = oscillating.on_frame(scr);
        }
        assert!(!oscillating.is_active());
        assert!(oscillating.timed_out());
        assert_eq!(oscillating.on_frame(Screen::Lobby { cursor: 0 }), (None, None));
    }

    #[test]
    fn controller_gate_allows_boot_burst_blocks_90_frame_polls_and_honors_hotplug_reconnect_and_30s_fallback() {
        let mut gate = ControllerEnumGate::new();

        assert!(gate.should_allow_xinput_reload_at(100));
        assert!(gate.should_allow_xinput_reload_at(105));
        assert!(gate.should_allow_enum_devices_at(110));
        assert!(gate.should_allow_enum_devices_at(1_600));

        assert!(!gate.should_allow_xinput_reload_at(2_200));
        assert!(!gate.should_allow_enum_devices_at(2_200));
        assert!(!gate.should_allow_enum_devices_at(15_000));

        gate.notify_device_change();
        assert!(gate.is_rescan_dirty());
        assert!(gate.should_allow_enum_devices_at(16_000));
        assert!(!gate.is_rescan_dirty());
        assert!(gate.should_allow_xinput_reload_at(16_050));
        assert!(!gate.should_allow_enum_devices_at(18_500));

        gate.request_reconnect();
        assert!(gate.is_rescan_dirty());
        assert!(gate.should_allow_xinput_reload_at(19_000));
        assert!(gate.should_allow_enum_devices_at(19_020));
        assert!(!gate.should_allow_xinput_reload_at(21_500));

        assert!(!gate.should_allow_enum_devices_at(48_999));
        assert!(gate.should_allow_enum_devices_at(49_000));
        assert!(gate.should_allow_xinput_reload_at(49_050));
        assert!(!gate.should_allow_enum_devices_at(51_500));
    }

    #[test]
    fn controller_gate_blocks_all_scans_when_pad_disabled_and_honors_xiris_bypass() {
        let mut gate = ControllerEnumGate::new();
        gate.set_bypass_poll_gate(true);
        assert!(gate.should_allow_enum_devices_at(0));
        assert!(gate.should_allow_enum_devices_at(10_000));
        assert!(gate.should_allow_xinput_reload_at(15_000));

        // Explicit `padmode000 = 0` must still disable controller enumeration even under XIris.
        gate.set_skip_gamepad_enum(true);
        gate.notify_device_change();
        gate.request_reconnect();
        assert!(gate.is_gamepad_enum_skipped());
        assert!(!gate.should_allow_enum_devices_at(0));
        assert!(!gate.should_allow_xinput_reload_at(60_000));

        gate.set_bypass_poll_gate(false);
        gate.set_skip_gamepad_enum(false);
        assert!(!gate.is_gamepad_enum_skipped());
        assert!(gate.should_allow_enum_devices_at(65_000));
        assert!(!gate.should_allow_enum_devices_at(67_500));

        set_bypass_poll_gate(false);
        set_skip_gamepad_enum(false);
        assert!(!is_gamepad_enum_skipped());
        assert!(should_allow_xinput_reload());
        notify_device_change();
        request_controller_reconnect();
    }
}
