use std::sync::atomic::{AtomicU32, Ordering};

/// Per-slot XInput button release latch (`[AtomicU32; 4]`).
///
/// Any button consumed by a launcher hotkey (or withheld while unfocused) is latched
/// until the physical button is observed released on that slot — preventing modifier-first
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

    /// Mark a set of `wButtons` bits as consumed by a hotkey so they stay hidden until released.
    pub fn consume_hotkey(&self, slot: usize, buttons: u16) {
        if let Some(cell) = self.latched.get(slot) {
            cell.fetch_or(u32::from(buttons), Ordering::AcqRel);
        }
    }

    /// Suppress a hotkey button chord across all 4 XInput slots until physically released.
    pub fn consume_all_slots(&self, buttons: u16) {
        if buttons == 0 {
            return;
        }
        for slot in 0..4 {
            self.consume_hotkey(slot, buttons);
        }
    }

    /// Filter raw `wButtons` read from XInput for `slot`.
    /// Must be called on EVERY XInput read (including unfocused reads) so latches clear on release.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn filter_read(&self, slot: usize, raw_buttons: u16, block_all: bool) -> u16 {
        let Some(cell) = self.latched.get(slot) else {
            return if block_all { 0 } else { raw_buttons };
        };
        let raw = u32::from(raw_buttons);

        if block_all {
            // While unfocused/blocked, atomically clear any physically-released bits and latch
            // every currently held button so tabbing back in mid-press never injects a stray
            // button into the newly focused game window (without clobbering concurrent hotkey RMWs).
            cell.fetch_and(raw, Ordering::AcqRel);
            if raw != 0 {
                cell.fetch_or(raw, Ordering::AcqRel);
            }
            return 0;
        }

        // Atomically clear any latched bits whose physical buttons are no longer held without
        // clobbering concurrent `consume_hotkey` `fetch_or` updates on another thread.
        let prev = if cell.load(Ordering::Acquire) != 0 {
            cell.fetch_and(raw, Ordering::AcqRel)
        } else {
            0
        };
        let still_held = prev & raw;

        (raw & !still_held) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifier_first_release_never_leaks_trigger() {
        let filter = LatchedPadFilter::new();
        const LB: u16 = 0x0100;
        const A: u16 = 0x1000;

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
        const A: u16 = 0x1000;

        // Window unfocused while A is held.
        assert_eq!(filter.filter_read(0, A, true), 0);
        // Window regains focus while A is STILL held -> suppressed until release.
        assert_eq!(filter.filter_read(0, A, false), 0);
        // User releases A, then presses A fresh.
        assert_eq!(filter.filter_read(0, 0, false), 0);
        assert_eq!(filter.filter_read(0, A, false), A);
    }
}
