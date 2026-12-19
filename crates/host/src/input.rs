#[cfg(any(test, all(windows, target_arch = "x86")))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};

/// Virtual left trigger bit (`1 << 16`, matching `crystal_core::gamepad::PAD_LT`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const PAD_LT_BIT: u32 = 1 << 16;
/// Virtual right trigger bit (`1 << 17`, matching `crystal_core::gamepad::PAD_RT`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const PAD_RT_BIT: u32 = 1 << 17;
/// Valid 18-bit gamepad latch mask (`wButtons` bits `0..=15` + `PAD_LT` bit 16 + `PAD_RT` bit 17).
pub const PAD_MASK_ALL: u32 = 0x0003_FFFF;
/// Standard Win32 `XINPUT_GAMEPAD_TRIGGER_THRESHOLD` (`30` / 255): triggers at or above this
/// threshold keep their release latch active and stay zeroed until released strictly below it.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const XINPUT_TRIGGER_THRESHOLD: u8 = 30;

/// Per-slot XInput button & trigger release latch (`[AtomicU32; 4]`, bits `0..=17`).
///
/// Any button or trigger (`PAD_LT`/`PAD_RT`) consumed by a launcher hotkey (or withheld while
/// unfocused) is latched until physically released on that slot — preventing modifier-first
/// release or focus-switch bleed-through into `FFXiMain.dll`.
#[derive(Debug, Default)]
pub struct LatchedPadFilter {
    latched: [AtomicU32; 4],
}

impl LatchedPadFilter {
    pub const fn new() -> Self {
        Self {
            latched: [
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
            ],
        }
    }

    /// Mark a set of button/trigger bits (`0..=17`) as consumed by a hotkey so they stay hidden
    /// until physically released.
    pub fn consume_hotkey(&self, slot: usize, buttons: u32) {
        let masked = buttons & PAD_MASK_ALL;
        if masked != 0
            && let Some(cell) = self.latched.get(slot)
        {
            cell.fetch_or(masked, Ordering::AcqRel);
        }
    }

    /// Suppress a hotkey button/trigger chord (`0..=17`) across all 4 XInput slots until released.
    pub fn consume_all_slots(&self, buttons: u32) {
        let masked = buttons & PAD_MASK_ALL;
        if masked == 0 {
            return;
        }
        for slot in 0..4 {
            self.consume_hotkey(slot, masked);
        }
    }

    /// Filter a raw 18-bit button/trigger mask (`0..=15` `wButtons` + `PAD_LT` + `PAD_RT`) read
    /// from XInput for `slot`. Must be called on EVERY XInput read (including unfocused reads) so
    /// latches clear on release.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn filter_read(&self, slot: usize, raw_buttons: u32, block_all: bool) -> u32 {
        let raw = raw_buttons & PAD_MASK_ALL;
        let Some(cell) = self.latched.get(slot) else {
            return if block_all { 0 } else { raw };
        };

        if block_all {
            // While unfocused/blocked, atomically clear any physically-released bits and latch
            // every currently held button/trigger so tabbing back in mid-press never injects a
            // stray input into the newly focused game window (without clobbering concurrent RMWs).
            cell.fetch_and(raw, Ordering::AcqRel);
            if raw != 0 {
                cell.fetch_or(raw, Ordering::AcqRel);
            }
            return 0;
        }

        // Atomically clear any latched bits whose physical inputs are no longer held without
        // clobbering concurrent `consume_hotkey` `fetch_or` updates on another thread.
        let prev = if cell.load(Ordering::Acquire) != 0 {
            cell.fetch_and(raw, Ordering::AcqRel)
        } else {
            0
        };
        let still_held = prev & raw;

        raw & !still_held
    }

    /// Filter raw XInput `(w_buttons, b_left_trigger, b_right_trigger)` for `slot`, zeroing
    /// latched triggers until they drop below [`XINPUT_TRIGGER_THRESHOLD`].
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn filter_xinput_gamepad(
        &self,
        slot: usize,
        raw_buttons: u16,
        raw_lt: u8,
        raw_rt: u8,
        block_all: bool,
    ) -> (u16, u8, u8) {
        let mut raw_mask = u32::from(raw_buttons);
        if raw_lt >= XINPUT_TRIGGER_THRESHOLD {
            raw_mask |= PAD_LT_BIT;
        }
        if raw_rt >= XINPUT_TRIGGER_THRESHOLD {
            raw_mask |= PAD_RT_BIT;
        }
        let filtered = self.filter_read(slot, raw_mask, block_all);
        if block_all {
            return (0, 0, 0);
        }
        let out_buttons = (filtered & 0xFFFF) as u16;
        let out_lt = if (raw_mask & PAD_LT_BIT) != 0 && (filtered & PAD_LT_BIT) == 0 {
            0
        } else {
            raw_lt
        };
        let out_rt = if (raw_mask & PAD_RT_BIT) != 0 && (filtered & PAD_RT_BIT) == 0 {
            0
        } else {
            raw_rt
        };
        (out_buttons, out_lt, out_rt)
    }
}

/// XInput functions intercepted via `FFXiMain.dll!GetProcAddress`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum XInputProcKind {
    /// `xinputdll.dll!XInputGetState_` (`extern "C"` / cdecl).
    GetStateC = 0,
    /// `xinputdll.dll!XInputSetState_` (`extern "C"` / cdecl).
    SetStateC = 1,
    /// `XInputGetState` (`extern "system"` / stdcall).
    GetStateStd = 2,
    /// `XInputSetState` (`extern "system"` / stdcall).
    SetStateStd = 3,
    /// Ordinal `100` (`XInputGetStateEx`, `extern "system"` / stdcall).
    GetStateExStd = 4,
}

/// Classify a `GetProcAddress(module, name_or_ordinal)` lookup. Returns `Some(kind)` only when
/// `module_basename` starts with `"xinput"` (case-insensitive) and `lookup` matches one of the
/// 5 XInput state/vibration entrypoints.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn classify_xinput_proc_lookup(
    module_basename: &str,
    lookup: Result<&[u8], u16>,
) -> Option<XInputProcKind> {
    if !module_basename
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xinput"))
    {
        return None;
    }
    match lookup {
        Ok(b"XInputGetState_") => Some(XInputProcKind::GetStateC),
        Ok(b"XInputSetState_") => Some(XInputProcKind::SetStateC),
        Ok(b"XInputGetState") => Some(XInputProcKind::GetStateStd),
        Ok(b"XInputSetState") => Some(XInputProcKind::SetStateStd),
        Err(100) => Some(XInputProcKind::GetStateExStd),
        _ => None,
    }
}

/// Resolve the effective XInput slot for `XInputSetState`, preferring an active Bluetooth
/// failover slot (`0..4`) cached by `XInputGetState` over the caller's `user_index`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn resolve_xinput_rumble_slot(user_index: u32, cached_slot: u8) -> u32 {
    if cached_slot < 4 {
        cached_slot as u32
    } else {
        user_index
    }
}

/// Filter an `XInputSetState` / `XInputSetState_` vibration update:
/// - When unfocused (`block_unfocused == true`): suppress rumble completely without touching the
///   motors unless THIS instance was previously rumbling, in which case send ONE `[0, 0]` stop
///   so background instances never cancel the focused box's vibration.
/// - When focused: forward unchanged and mark `rumbling = true` ONLY when `call_real(speeds) == 0`
///   with non-zero motor speeds.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn filter_xinput_rumble<F>(
    vibration: Option<[u16; 2]>,
    block_unfocused: bool,
    rumbling: &AtomicBool,
    call_real: F,
) -> u32
where
    F: FnOnce([u16; 2]) -> u32,
{
    if block_unfocused {
        return if rumbling.swap(false, Ordering::AcqRel) {
            call_real([0, 0])
        } else {
            0
        };
    }
    let speeds = vibration.unwrap_or([0, 0]);
    let rc = call_real(speeds);
    rumbling.store(rc == 0 && speeds != [0, 0], Ordering::Release);
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifier_first_release_never_leaks_trigger() {
        let filter = LatchedPadFilter::new();
        const LB: u32 = 0x0100;
        const A: u32 = 0x1000;

        // Hotkey LB+A fires and latches both buttons.
        filter.consume_hotkey(0, LB | A);
        assert_eq!(filter.filter_read(0, LB | A, false), 0);

        // User releases LB first while still holding A -> A MUST stay suppressed.
        assert_eq!(filter.filter_read(0, A, false), 0);

        // User releases A -> latch clears.
        assert_eq!(filter.filter_read(0, 0, false), 0);

        // Next fresh press of A passes through.
        assert_eq!(filter.filter_read(0, A, false), A);
    }

    #[test]
    fn focus_switch_mid_press_never_bleeds_into_game() {
        let filter = LatchedPadFilter::new();
        const A: u32 = 0x1000;

        // Window unfocused while A is held.
        assert_eq!(filter.filter_read(0, A, true), 0);
        // Window regains focus while A is STILL held -> suppressed until release.
        assert_eq!(filter.filter_read(0, A, false), 0);
        // User releases A, then presses A fresh.
        assert_eq!(filter.filter_read(0, 0, false), 0);
        assert_eq!(filter.filter_read(0, A, false), A);
    }

    #[test]
    fn latched_pad_filter_preserves_lt_rt_bits_and_zeroes_triggers_until_below_threshold() {
        let filter = LatchedPadFilter::new();
        const RB: u16 = 0x0200;
        const A: u16 = 0x1000;

        // Hotkey `LT + RB` consumed across all slots preserves bit 16 (`PAD_LT_BIT`).
        filter.consume_all_slots(PAD_LT_BIT | u32::from(RB) | (1 << 30));

        // While LT + RB are held, both `w_buttons` and `b_left_trigger` are zeroed; RT passes through.
        assert_eq!(filter.filter_xinput_gamepad(2, RB, 220, 180, false), (0, 0, 180));
        // User releases RB while holding LT above/at threshold -> LT stays zeroed.
        assert_eq!(filter.filter_xinput_gamepad(2, 0, 95, 0, false), (0, 0, 0));
        assert_eq!(
            filter.filter_xinput_gamepad(2, 0, XINPUT_TRIGGER_THRESHOLD, 0, false),
            (0, 0, 0)
        );
        // LT drops strictly below threshold -> latch clears.
        assert_eq!(
            filter.filter_xinput_gamepad(2, 0, XINPUT_TRIGGER_THRESHOLD - 1, 0, false),
            (0, XINPUT_TRIGGER_THRESHOLD - 1, 0)
        );
        // Next fresh LT press passes through.
        assert_eq!(filter.filter_xinput_gamepad(2, 0, 200, 0, false), (0, 200, 0));

        // `consume_all_slots` also latched slot 1 until slot 1 observes release.
        assert_eq!(filter.filter_xinput_gamepad(1, RB, 160, 0, false), (0, 0, 0));
        assert_eq!(filter.filter_xinput_gamepad(1, 0, 0, 0, false), (0, 0, 0));

        // Symmetric check for `RT + A` (`PAD_RT_BIT`) on slot 1 (LT passes through unaffected).
        filter.consume_hotkey(1, PAD_RT_BIT | u32::from(A));
        assert_eq!(filter.filter_xinput_gamepad(1, A, 160, 240, false), (0, 160, 0));
        assert_eq!(filter.filter_xinput_gamepad(1, 0, 0, 45, false), (0, 0, 0));
        assert_eq!(filter.filter_xinput_gamepad(1, 0, 0, 0, false), (0, 0, 0));
        assert_eq!(filter.filter_xinput_gamepad(1, 0, 0, 210, false), (0, 0, 210));

        // Unfocused (`block_all = true`) latches held triggers so regaining focus mid-pull never bleeds.
        let focus_filter = LatchedPadFilter::new();
        assert_eq!(focus_filter.filter_xinput_gamepad(0, RB, 200, 150, true), (0, 0, 0));
        assert_eq!(focus_filter.filter_xinput_gamepad(0, RB, 200, 150, false), (0, 0, 0));
        assert_eq!(focus_filter.filter_xinput_gamepad(0, 0, 0, 0, false), (0, 0, 0));
        assert_eq!(focus_filter.filter_xinput_gamepad(0, RB, 200, 150, false), (RB, 200, 150));
    }

    #[test]
    fn xinput_proc_lookup_matches_only_xinput_modules_and_five_entrypoints() {
        for module in ["xinputdll.dll", "XINPUT1_3.dll", "xinput1_4.dll", "xinput9_1_0.dll"] {
            assert_eq!(
                classify_xinput_proc_lookup(module, Ok(b"XInputGetState_")),
                Some(XInputProcKind::GetStateC)
            );
            assert_eq!(
                classify_xinput_proc_lookup(module, Ok(b"XInputSetState_")),
                Some(XInputProcKind::SetStateC)
            );
            assert_eq!(
                classify_xinput_proc_lookup(module, Ok(b"XInputGetState")),
                Some(XInputProcKind::GetStateStd)
            );
            assert_eq!(
                classify_xinput_proc_lookup(module, Ok(b"XInputSetState")),
                Some(XInputProcKind::SetStateStd)
            );
            assert_eq!(
                classify_xinput_proc_lookup(module, Err(100)),
                Some(XInputProcKind::GetStateExStd)
            );
            assert_eq!(classify_xinput_proc_lookup(module, Ok(b"XInputEnable_")), None);
            assert_eq!(classify_xinput_proc_lookup(module, Err(2)), None);
        }
        assert_eq!(classify_xinput_proc_lookup("kernel32.dll", Err(100)), None);
        assert_eq!(classify_xinput_proc_lookup("other.dll", Ok(b"XInputGetState")), None);
        assert_eq!(classify_xinput_proc_lookup("xinp", Ok(b"XInputGetState")), None);
    }

    #[test]
    fn unfocused_rumble_filter_sends_single_stop_only_when_this_instance_was_rumbling() {
        let rumbling = AtomicBool::new(false);
        let mut sent = Vec::new();

        // Unfocused while never rumbling -> sends nothing (does not cancel focused box's rumble).
        assert_eq!(filter_xinput_rumble(Some([1000, 2000]), true, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert_eq!(filter_xinput_rumble(Some([0, 0]), true, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert!(sent.is_empty());

        // Failed focused XInputSetState (e.g. ERROR_DEVICE_NOT_CONNECTED = 1167) must NOT set
        // `rumbling = true`, so a subsequent unfocused call sends NO spurious `[0, 0]` stop.
        assert_eq!(
            filter_xinput_rumble(Some([5000, 3000]), false, &rumbling, |v| { sent.push(v); 1167 }),
            1167
        );
        assert!(!rumbling.load(Ordering::Acquire));
        assert_eq!(filter_xinput_rumble(Some([5000, 3000]), true, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert_eq!(sent, vec![[5000, 3000]]);
        sent.clear();

        // Focused rumble succeeding (`0`) -> recorded; subsequent unfocused call sends ONE [0, 0] stop.
        assert_eq!(filter_xinput_rumble(Some([5000, 3000]), false, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert!(rumbling.load(Ordering::Acquire));
        assert_eq!(filter_xinput_rumble(Some([5000, 3000]), true, &rumbling, |v| { sent.push(v); 7 }), 7);
        assert!(!rumbling.load(Ordering::Acquire));
        assert_eq!(filter_xinput_rumble(Some([5000, 3000]), true, &rumbling, |v| { sent.push(v); 7 }), 0);
        assert_eq!(sent, vec![[5000, 3000], [0, 0]]);

        // Focused rumble turned off by game before losing focus -> no extra stop sent.
        assert_eq!(filter_xinput_rumble(Some([2000, 0]), false, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert_eq!(filter_xinput_rumble(Some([0, 0]), false, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert_eq!(filter_xinput_rumble(Some([2000, 0]), true, &rumbling, |v| { sent.push(v); 0 }), 0);
        assert_eq!(sent.len(), 4);
    }

    #[test]
    fn xinput_rumble_slot_prefers_active_failover_slot_and_falls_back_to_user_index() {
        assert_eq!(resolve_xinput_rumble_slot(0, u8::MAX), 0);
        assert_eq!(resolve_xinput_rumble_slot(1, 4), 1);
        assert_eq!(resolve_xinput_rumble_slot(0, 2), 2);
        assert_eq!(resolve_xinput_rumble_slot(0, 0), 0);
        assert_eq!(resolve_xinput_rumble_slot(1, 3), 3);
    }
}
