//! DirectSound8 COM proxy (`DSOUND.dll!DirectSoundCreate8`) for `FFXiMain.dll`.
//!
//! Provides:
//! 1. **`DSERR_BUFFERLOST` (`0x8878_0096` / `-2005401450`) immunity:** automatically calls
//!    `Restore()` + PCM silence-fill and retries transparently so FFXI never terminates its
//!    BGM or SE streaming threads.
//! 2. **Windows audio hotplug recovery:** registers `IMMNotificationClient::OnDefaultDeviceChanged`
//!    (skipped on Wine/Proton where PipeWire/Pulse handles device routing seamlessly) and
//!    recreates the backing `IDirectSound8` + clones active `DSBUFFERDESC` buffers synchronized
//!    against `Lock`/`Unlock`. Also provides a virtual silent fallback if no audio device is
//!    available at boot.
//! 3. **Safe Zero-DSP Mute:**
//!    - **BGM buffers** (`buffer_bytes >= 512 KiB`, FFXI's 786,432 B ring buffers) when
//!      `zero_dsp_mute && eco.should_mute_audio() && !eco.in_cutscene()`: `Stop()`s the backing
//!      buffer, sleeps 50 ms (interruptible on unmute) inside `GetCurrentPosition`, and ALWAYS
//!      returns `play == write == last_write_end` (preventing `FFXiMain:480880`'s underrun
//!      infinite-decode loop), then calls `Play()` on unmute.
//!    - **SE buffers** (`buffer_bytes < 512 KiB`, FFXI's 196,608 B buffers) while muted: NEVER
//!      freezes inside `GetCurrentPosition`; returns `E_FAIL` (`0x8000_4005`) from `Lock()` so
//!      the SE thread exits cleanly at `FFXiMain:481421`.

use crate::eco::EcoController;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

#[cfg(all(windows, target_arch = "x86"))]
pub const DS_OK: i32 = 0;
/// `DSERR_BUFFERLOST` (`MAKE_DSHRESULT(150)` = `0x8878_0096` = `-2005401450`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const DSERR_BUFFERLOST: i32 = 0x8878_0096u32 as i32;
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const E_FAIL: i32 = 0x8000_4005u32 as i32;
#[cfg(all(windows, target_arch = "x86"))]
pub const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
#[cfg(all(windows, target_arch = "x86"))]
pub const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
#[cfg(all(windows, target_arch = "x86"))]
pub const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

/// Primary buffer flag (`DSBUFFERDESC::dwFlags`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const DSBCAPS_PRIMARYBUFFER: u32 = 0x0000_0001;
#[cfg(all(windows, target_arch = "x86"))]
pub const DSBPLAY_LOOPING: u32 = 0x0000_0001;
#[cfg(all(windows, target_arch = "x86"))]
pub const DSBSTATUS_PLAYING: u32 = 0x0000_0001;
#[cfg(all(windows, target_arch = "x86"))]
pub const DSBSTATUS_BUFFERLOST: u32 = 0x0000_0002;
#[cfg(all(windows, target_arch = "x86"))]
pub const DSBSTATUS_LOOPING: u32 = 0x0000_0004;
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const DSBLOCK_ENTIREBUFFER: u32 = 0x0000_0002;

/// Threshold separating FFXI BGM ring buffers (`786,432` B) from SE ring buffers (`196,608` B).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const BGM_BUFFER_THRESHOLD_BYTES: u32 = 512 * 1024;
/// Interruptible sleep slice used by frozen BGM threads while Zero-DSP Mute is active.
#[cfg(all(windows, target_arch = "x86"))]
pub const BGM_MUTE_SLEEP_MS: u64 = 50;

static ECO_CTRL: OnceLock<Arc<EcoController>> = OnceLock::new();
static ZERO_DSP_MUTE: AtomicBool = AtomicBool::new(true);
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) static IS_WINE: AtomicBool = AtomicBool::new(false);
#[cfg(not(all(windows, target_arch = "x86")))]
static IS_WINE: AtomicBool = AtomicBool::new(false);
static AUDIO_WAKE: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();

#[inline]
pub(crate) fn audio_wake_pair() -> &'static (Mutex<u64>, Condvar) {
    AUDIO_WAKE.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

/// Install the host runtime context used by the `DirectSoundCreate8` COM proxy.
pub fn install_dsound_proxy_context(eco: Arc<EcoController>, zero_dsp_mute: bool, is_wine: bool) {
    let _ = ECO_CTRL.set(eco);
    IS_WINE.store(is_wine, Ordering::Release);
    set_zero_dsp_mute(zero_dsp_mute);
}

/// Update the Zero-DSP Mute toggle live (waking any frozen BGM threads immediately).
pub fn set_zero_dsp_mute(enabled: bool) {
    ZERO_DSP_MUTE.store(enabled, Ordering::Release);
    notify_audio_state_changed();
}

/// Wake any BGM streaming thread currently sleeping in a 50 ms Zero-DSP Mute slice so unmute
/// or device hotplug takes effect immediately.
pub fn notify_audio_state_changed() {
    let (lock, cv) = audio_wake_pair();
    if let Ok(mut seq) = lock.lock() {
        *seq = seq.wrapping_add(1);
        cv.notify_all();
    }
}

/// Classification of DirectSound buffers created by `FFXiMain.dll`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferKind {
    Primary,
    Bgm,
    SoundEffect,
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
impl BufferKind {
    /// Classify a `DSBUFFERDESC` into primary, BGM (`>= 512 KiB`), or SE (`< 512 KiB`).
    pub const fn classify(desc_flags: u32, buffer_bytes: u32) -> Self {
        if (desc_flags & DSBCAPS_PRIMARYBUFFER) != 0 {
            Self::Primary
        } else if buffer_bytes >= BGM_BUFFER_THRESHOLD_BYTES {
            Self::Bgm
        } else {
            Self::SoundEffect
        }
    }
}

/// Return `true` only when Zero-DSP Mute is enabled, the window should be muted, and FFXI is not
/// currently inside a cutscene (cutscene audio can be non-looping / timing-sensitive).
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn should_zero_dsp_mute(
    zero_dsp_mute: bool,
    should_mute_audio: bool,
    in_cutscene: bool,
) -> bool {
    zero_dsp_mute && should_mute_audio && !in_cutscene
}

/// Read live Zero-DSP Mute state from the installed `EcoController`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub fn is_zero_dsp_mute_active() -> bool {
    if !ZERO_DSP_MUTE.load(Ordering::Acquire) {
        return false;
    }
    let Some(eco) = ECO_CTRL.get() else {
        return false;
    };
    should_zero_dsp_mute(true, eco.should_mute_audio(), eco.in_cutscene())
}

/// Pure decision returned for `IDirectSoundBuffer8::GetCurrentPosition`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetPositionAction {
    PassThrough,
    FreezeBgm { cursor: u32 },
    ResumeBgmThenPassThrough,
}

/// Decide how `GetCurrentPosition` should handle one buffer under current mute state.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn decide_get_position_action(
    kind: BufferKind,
    mute_active: bool,
    already_frozen: bool,
    last_write_end: u32,
    buffer_bytes: u32,
) -> GetPositionAction {
    if !matches!(kind, BufferKind::Bgm) {
        return GetPositionAction::PassThrough;
    }
    if mute_active {
        let cursor = if buffer_bytes > 0 {
            last_write_end % buffer_bytes
        } else {
            0
        };
        GetPositionAction::FreezeBgm { cursor }
    } else if already_frozen {
        GetPositionAction::ResumeBgmThenPassThrough
    } else {
        GetPositionAction::PassThrough
    }
}

/// Decide whether `Lock()` should fast-fail with `E_FAIL` so muted SE threads exit cleanly.
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn should_fast_fail_se_lock(kind: BufferKind, mute_active: bool) -> bool {
    matches!(kind, BufferKind::SoundEffect) && mute_active
}

/// Track `FFXiMain`'s ring-buffer write cursor after a `Lock()`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn next_last_write_end(offset: u32, bytes: u32, flags: u32, buffer_bytes: u32) -> u32 {
    if buffer_bytes == 0 || (flags & DSBLOCK_ENTIREBUFFER) != 0 || bytes >= buffer_bytes {
        0
    } else {
        offset.wrapping_add(bytes) % buffer_bytes
    }
}

/// PCM silence byte (`0x80` for unsigned 8-bit PCM, `0x00` for signed 16/24/32-bit PCM).
#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
pub const fn silence_fill_byte(bits_per_sample: u16) -> u8 {
    if bits_per_sample == 8 { 0x80 } else { 0x00 }
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) use crate::dsound_device as win32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dserr_bufferlost_matches_exact_directsound_hresult() {
        assert_eq!(DSERR_BUFFERLOST, -2_005_401_450);
        assert_eq!(DSERR_BUFFERLOST as u32, 0x8878_0096);
        assert_ne!(DSERR_BUFFERLOST as u32, 0x8878_000A); // DSERR_ALLOCATED
        assert_eq!(E_FAIL as u32, 0x8000_4005);
    }

    #[test]
    fn buffer_classification_distinguishes_primary_bgm_and_se() {
        assert_eq!(
            BufferKind::classify(DSBCAPS_PRIMARYBUFFER, 0),
            BufferKind::Primary
        );
        assert_eq!(
            BufferKind::classify(DSBCAPS_PRIMARYBUFFER, 786_432),
            BufferKind::Primary
        );
        // FFXI BGM ring buffer (786,432 bytes)
        assert_eq!(BufferKind::classify(0x500C0, 786_432), BufferKind::Bgm);
        assert_eq!(
            BufferKind::classify(0, BGM_BUFFER_THRESHOLD_BYTES),
            BufferKind::Bgm
        );
        // FFXI SE ring buffer (196,608 bytes)
        assert_eq!(
            BufferKind::classify(0x500C0, 196_608),
            BufferKind::SoundEffect
        );
    }

    #[test]
    fn safe_zero_dsp_mute_freezes_bgm_only_and_fast_fails_se_locks() {
        // Cutscenes bypass Zero-DSP Mute so non-looping cutscene audio never desyncs.
        assert!(should_zero_dsp_mute(true, true, false));
        assert!(!should_zero_dsp_mute(true, true, true));
        assert!(!should_zero_dsp_mute(false, true, false));
        assert!(!should_zero_dsp_mute(true, false, false));

        // BGM freezes returning `play == write == last_write_end` (`v21 == v22 == 0`).
        assert_eq!(
            decide_get_position_action(BufferKind::Bgm, true, false, 147_456, 786_432),
            GetPositionAction::FreezeBgm { cursor: 147_456 }
        );
        assert_eq!(
            decide_get_position_action(BufferKind::Bgm, false, true, 147_456, 786_432),
            GetPositionAction::ResumeBgmThenPassThrough
        );
        assert_eq!(
            decide_get_position_action(BufferKind::Bgm, false, false, 147_456, 786_432),
            GetPositionAction::PassThrough
        );

        // SE NEVER freezes in GetCurrentPosition, and fast-fails Lock() with E_FAIL while muted.
        assert_eq!(
            decide_get_position_action(BufferKind::SoundEffect, true, false, 49_152, 196_608),
            GetPositionAction::PassThrough
        );
        assert!(should_fast_fail_se_lock(BufferKind::SoundEffect, true));
        assert!(!should_fast_fail_se_lock(BufferKind::SoundEffect, false));
        assert!(!should_fast_fail_se_lock(BufferKind::Bgm, true));
        assert!(!should_fast_fail_se_lock(BufferKind::Primary, true));
    }

    #[test]
    fn write_cursor_tracking_wraps_ring_buffer_and_handles_entire_buffer_locks() {
        assert_eq!(next_last_write_end(0, 49_152, 0, 786_432), 49_152);
        assert_eq!(next_last_write_end(737_280, 49_152, 0, 786_432), 0);
        assert_eq!(
            next_last_write_end(0, 786_432, DSBLOCK_ENTIREBUFFER, 786_432),
            0
        );
        assert_eq!(silence_fill_byte(8), 0x80);
        assert_eq!(silence_fill_byte(16), 0x00);
    }

    #[test]
    fn proxy_context_tracks_eco_focus_and_cutscene_bypass() {
        let eco = Arc::new(EcoController::new());
        eco.set_mute_in_background(true);
        eco.set_focused(false);
        install_dsound_proxy_context(eco.clone(), true, false);
        assert!(is_zero_dsp_mute_active());

        eco.set_game_context(true, false);
        assert!(!is_zero_dsp_mute_active());

        eco.set_game_context(false, false);
        assert!(is_zero_dsp_mute_active());

        set_zero_dsp_mute(false);
        assert!(!is_zero_dsp_mute_active());

        set_zero_dsp_mute(true);
        eco.set_focused(true);
        assert!(!is_zero_dsp_mute_active());
    }
}
