//! Pure cross-platform low-level keyboard chord matcher and numpad VK canonicalizer.
//!
//! Used by `hotkeys_win`'s scoped `WH_KEYBOARD_LL` thread on Windows and unit-tested directly
//! on every platform with zero OS syscalls on non-chord keys.

/// Numpad digits and decimal: `(scan_code, vk_numlock_off, vk_numlock_on)`.
#[cfg(any(windows, test))]
const NUMPAD_SCAN_MAP: [(u16, u16, u16); 11] = [
    (0x52, 0x2D, 0x60),
    (0x4F, 0x23, 0x61),
    (0x50, 0x28, 0x62),
    (0x51, 0x22, 0x63),
    (0x4B, 0x25, 0x64),
    (0x4C, 0x0C, 0x65),
    (0x4D, 0x27, 0x66),
    (0x47, 0x24, 0x67),
    (0x48, 0x26, 0x68),
    (0x49, 0x21, 0x69),
    (0x53, 0x2E, 0x6E),
];

/// A held key repeats at least every ~1 s on Windows; a gap larger than this means its release
/// occurred while the hook was disarmed.
#[cfg(any(windows, test))]
pub(crate) const RELEASE_MISSED_AFTER_MS: u64 = 1500;

/// Canonicalize a keyboard event's virtual key so numpad chords fire regardless of Num Lock state.
#[cfg(any(windows, test))]
pub(crate) fn canonical_vk(vk: u16, scan: u16, extended: bool) -> u16 {
    if extended {
        return vk;
    }
    NUMPAD_SCAN_MAP
        .iter()
        .find(|(s, off, on)| *s == scan && (vk == *off || vk == *on))
        .map_or(vk, |(_, _, on)| *on)
}

/// Virtual key codes Windows may report a canonical chord key down under (`[vk, numlock_off_vk]`).
#[cfg(any(windows, test))]
pub(crate) fn virtual_keys_for(key: u16) -> [u16; 2] {
    let vk = key & 0xFF;
    [
        vk,
        NUMPAD_SCAN_MAP
            .iter()
            .find(|(_, _, on)| *on == vk)
            .map_or(vk, |(_, off, _)| *off),
    ]
}

/// Decision returned by `LlChordMatcher` for a single low-level keyboard event.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LlVerdict {
    Pass,
    Swallow,
    Fire(i32),
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy)]
struct HeldKey {
    key: u16,
    vk: u16,
    fired: bool,
    last_ms: u64,
}

/// Pure, zero-syscall-on-non-chord low-level chord matcher.
#[cfg(any(windows, test))]
#[derive(Debug, Default)]
pub(crate) struct LlChordMatcher {
    entries: Vec<(i32, u8, u16)>,
    held: Vec<HeldKey>,
}

#[cfg(any(windows, test))]
impl LlChordMatcher {
    pub(crate) fn set_keys(&mut self, keys: Vec<(i32, u8, u16)>) {
        self.entries = keys;
    }

    pub(crate) fn tracks_key(&self, key: u16) -> bool {
        self.entries.iter().any(|(_, _, k)| *k == key)
    }

    pub(crate) fn on_disarmed(&mut self) {
        self.held.clear();
    }

    pub(crate) fn on_armed(&mut self, now_ms: u64, is_vk_down: impl Fn(u16) -> bool) {
        self.held.clear();
        let keys: Vec<u16> = self.entries.iter().map(|(_, _, k)| *k).collect();
        for key in keys {
            if self.held.iter().any(|h| h.key == key) {
                continue;
            }
            for vk in virtual_keys_for(key) {
                if is_vk_down(vk) {
                    self.held.push(HeldKey {
                        key,
                        vk,
                        fired: false,
                        last_ms: now_ms,
                    });
                    break;
                }
            }
        }
    }

    pub(crate) fn event(
        &mut self,
        key: u16,
        vk: u16,
        down: bool,
        now_ms: u64,
        modifiers: impl FnOnce() -> u8,
        game_in_front: impl FnOnce() -> bool,
    ) -> LlVerdict {
        if !down {
            if let Some(pos) = self.held.iter().position(|h| h.key == key || h.vk == vk) {
                let held = self.held.swap_remove(pos);
                return if held.fired {
                    LlVerdict::Swallow
                } else {
                    LlVerdict::Pass
                };
            }
            return LlVerdict::Pass;
        }

        if !self.tracks_key(key) {
            return LlVerdict::Pass;
        }

        if let Some(pos) = self.held.iter().position(|h| h.key == key) {
            if now_ms.saturating_sub(self.held[pos].last_ms) < RELEASE_MISSED_AFTER_MS {
                self.held[pos].last_ms = now_ms;
                return if self.held[pos].fired {
                    LlVerdict::Swallow
                } else {
                    LlVerdict::Pass
                };
            }
            self.held.swap_remove(pos);
        }

        if !game_in_front() {
            return LlVerdict::Pass;
        }

        let mods = modifiers();
        if let Some((id, _, _)) = self
            .entries
            .iter()
            .find(|(_, m, k)| *k == key && *m == mods)
        {
            self.held.push(HeldKey {
                key,
                vk,
                fired: true,
                last_ms: now_ms,
            });
            LlVerdict::Fire(*id)
        } else {
            self.held.push(HeldKey {
                key,
                vk,
                fired: false,
                last_ms: now_ms,
            });
            LlVerdict::Pass
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hotkeys::{MOD_MASK_ALT, MOD_MASK_CTRL};

    #[test]
    fn canonical_vk_normalizes_numpad_regardless_of_numlock_and_preserves_extended_keys() {
        assert_eq!(canonical_vk(0x2D, 0x52, false), 0x60);
        assert_eq!(canonical_vk(0x60, 0x52, false), 0x60);
        assert_eq!(canonical_vk(0x2D, 0x52, true), 0x2D);
        assert_eq!(canonical_vk(0x2E, 0x53, false), 0x6E);
        assert_eq!(canonical_vk(0x2E, 0x53, true), 0x2E);
        assert_eq!(virtual_keys_for(0x60), [0x60, 0x2D]);
        assert_eq!(virtual_keys_for(b'A' as u16), [b'A' as u16, b'A' as u16]);
    }

    #[test]
    fn ll_chord_matcher_passes_non_chords_without_syscalls_and_swallows_repeats_and_release() {
        let mut m = LlChordMatcher::default();
        let mods = (MOD_MASK_CTRL | MOD_MASK_ALT) as u8;
        m.set_keys(vec![(1, mods, 0xDD)]);

        assert_eq!(
            m.event(
                b'W' as u16,
                b'W' as u16,
                true,
                100,
                || panic!("modifiers must not be queried for non-chord keys"),
                || panic!("foreground must not be queried for non-chord keys"),
            ),
            LlVerdict::Pass
        );
        assert_eq!(
            m.event(0xDD, 0xDD, true, 120, || mods, || false),
            LlVerdict::Pass
        );
        assert_eq!(
            m.event(0xDD, 0xDD, true, 200, || mods, || true),
            LlVerdict::Fire(1)
        );
        assert_eq!(
            m.event(0xDD, 0xDD, true, 250, || mods, || true),
            LlVerdict::Swallow
        );
        assert_eq!(
            m.event(0xDD, 0xDD, false, 310, || mods, || true),
            LlVerdict::Swallow
        );
        assert_eq!(
            m.event(0xDD, 0xDD, true, 400, || mods, || true),
            LlVerdict::Fire(1)
        );
        assert_eq!(
            m.event(
                0xDD,
                0xDD,
                true,
                400 + RELEASE_MISSED_AFTER_MS + 10,
                || mods,
                || true,
            ),
            LlVerdict::Fire(1)
        );
    }

    #[test]
    fn ll_chord_matcher_ignores_already_held_key_when_armed() {
        let mut m = LlChordMatcher::default();
        let mods = MOD_MASK_ALT as u8;
        m.set_keys(vec![(7, mods, 0x61)]);
        m.on_armed(500, |vk| vk == 0x23);
        assert_eq!(
            m.event(0x61, 0x23, true, 600, || mods, || true),
            LlVerdict::Pass
        );
        assert_eq!(
            m.event(0x61, 0x23, false, 650, || mods, || true),
            LlVerdict::Pass
        );
        assert_eq!(
            m.event(0x61, 0x23, true, 700, || mods, || true),
            LlVerdict::Fire(7)
        );
    }

    #[test]
    fn ll_chord_matcher_clears_stale_held_keys_across_disarm_and_rearm() {
        const VK_TAB: u16 = 0x09;
        let ctrl = MOD_MASK_CTRL as u8;
        let alt = MOD_MASK_ALT as u8;
        let mut m = LlChordMatcher::default();
        m.set_keys(vec![(42, ctrl, VK_TAB)]);

        // User presses Alt+Tab out of FFXI: Tab is recorded as held (fired = false).
        assert_eq!(
            m.event(VK_TAB, VK_TAB, true, 100, || alt, || true),
            LlVerdict::Pass
        );
        // Hook disarms while focus is away from FFXI, so key-up for Tab is never seen.
        m.on_disarmed();
        // Refocus FFXI 200ms later (< RELEASE_MISSED_AFTER_MS) with Tab released.
        m.on_armed(300, |_| false);
        assert_eq!(
            m.event(VK_TAB, VK_TAB, true, 400, || ctrl, || true),
            LlVerdict::Fire(42)
        );

        // Even if on_armed is called directly without on_disarmed while Tab was previously held,
        // on_armed clears stale entries before seeding currently down keys.
        assert_eq!(
            m.event(VK_TAB, VK_TAB, true, 500, || alt, || true),
            LlVerdict::Swallow
        );
        m.on_armed(600, |_| false);
        assert_eq!(
            m.event(VK_TAB, VK_TAB, true, 700, || ctrl, || true),
            LlVerdict::Fire(42)
        );
    }
}
