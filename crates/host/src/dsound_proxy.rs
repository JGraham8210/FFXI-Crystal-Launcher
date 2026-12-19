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
#[cfg(any(test, all(windows, target_arch = "x86")))]
use std::sync::atomic::AtomicUsize;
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

/// `DSOUND.dll` export ordinal for `DirectSoundCreate8` (retail `FFXiMain.dll` imports it
/// solely by ordinal 11, never by name).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const DSOUND_CREATE8_ORDINAL: u16 = 11;

/// Patch `DSOUND.dll!DirectSoundCreate8` in one module via all three IAT paths matching
/// `os_xinput.rs`: ILT ordinal `#11` (retail `FFXiMain.dll`), resolved target address (stripped
/// ILT / ordinal imports), and ASCII import name, pre-seeding `slot` before patching and chaining
/// to any existing upstream IAT shim without ever recording `hook_addr` as its own original.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn install_dsound_create8_with<FOrd, FTarget, FName>(
    slot: &AtomicUsize,
    proc_ptr: Option<usize>,
    hook_addr: usize,
    mut patch_by_ordinal: FOrd,
    mut patch_by_target: FTarget,
    mut patch_by_name: FName,
) where
    FOrd: FnMut(u16) -> Option<usize>,
    FTarget: FnMut(usize) -> Option<usize>,
    FName: FnMut(&str) -> Option<usize>,
{
    let record_orig = |orig: usize| {
        if orig != 0 && orig != hook_addr {
            let cur = slot.load(Ordering::Acquire);
            if cur == 0 || Some(cur) == proc_ptr {
                slot.store(orig, Ordering::Release);
            }
        }
    };
    if let Some(p) = proc_ptr
        && p != 0
        && p != hook_addr
    {
        let _ = slot.compare_exchange(0, p, Ordering::AcqRel, Ordering::Acquire);
    }
    if let Some(orig) = patch_by_ordinal(DSOUND_CREATE8_ORDINAL) {
        record_orig(orig);
    }
    if let Some(p) = proc_ptr
        && let Some(orig) = patch_by_target(p)
    {
        record_orig(orig);
    }
    if let Some(orig) = patch_by_name("DirectSoundCreate8") {
        record_orig(orig);
    }
}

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

/// Exact size of Win32 `PCMWAVEFORMAT` (no trailing `cbSize` field).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const PCM_WAVE_FORMAT_BYTES: usize = 16;
/// Exact size of Win32 `WAVEFORMATEX` (`PCMWAVEFORMAT` + 2-byte `cbSize`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const WAVE_FORMAT_EX_BYTES: usize = 18;
/// `WAVE_FORMAT_PCM` format tag (`1`).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const WAVE_FORMAT_PCM: u16 = 1;
/// Hard ceiling on extra non-PCM codec bytes copied after `WAVEFORMATEX`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const MAX_WAVE_FORMAT_EXTRA_BYTES: usize = 256;

/// Verify a copied `WAVEFORMATEX` buffer is self-consistent (`buf.len() >= 18 + cbSize`)
/// before forwarding `buf.as_ptr()` to `CreateSoundBuffer` or `SetFormat`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn is_valid_copied_wave_format(buf: &[u8]) -> bool {
    if buf.len() < WAVE_FORMAT_EX_BYTES {
        return false;
    }
    let cb_size = u16::from_le_bytes([buf[16], buf[17]]) as usize;
    buf.len() >= WAVE_FORMAT_EX_BYTES.saturating_add(cb_size)
}

/// Bounds- and readability-checked copy of a Win32 `PCMWAVEFORMAT` / `WAVEFORMATEX` buffer.
///
/// - For `WAVE_FORMAT_PCM` (`wFormatTag == 1`), only reads the first 16 bytes (`PCMWAVEFORMAT`)
///   and emits an 18-byte `WAVEFORMATEX` with `cbSize = 0` so 16-byte callers or stale `cbSize`
///   garbage can never cause an over-read.
/// - For non-PCM formats, clamps `cbSize` to `256` and `max_bytes`, verifies readability of the
///   full `18 + clamped_extra` span, and writes the clamped `cbSize` back into `buf[16..18]` so
///   DirectSound never reads past `buf.len()`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub unsafe fn copy_wave_format_with<FRead>(
    raw: *const u8,
    max_bytes: Option<usize>,
    mut is_readable: FRead,
) -> (Vec<u8>, u16, u32)
where
    FRead: FnMut(*const u8, usize) -> bool,
{
    let fallback = || (Vec::new(), 16u16, 176_400u32);
    if raw.is_null() || max_bytes.is_some_and(|m| m < PCM_WAVE_FORMAT_BYTES) {
        return fallback();
    }
    if !is_readable(raw, PCM_WAVE_FORMAT_BYTES) {
        return fallback();
    }
    let mut pcm = [0u8; PCM_WAVE_FORMAT_BYTES];
    unsafe {
        std::ptr::copy_nonoverlapping(raw, pcm.as_mut_ptr(), PCM_WAVE_FORMAT_BYTES);
    }
    let w_format_tag = u16::from_le_bytes([pcm[0], pcm[1]]);
    let n_avg_bytes_per_sec = u32::from_le_bytes([pcm[8], pcm[9], pcm[10], pcm[11]]).max(1);
    let w_bits_per_sample = u16::from_le_bytes([pcm[14], pcm[15]]);

    if w_format_tag == WAVE_FORMAT_PCM {
        let mut buf = vec![0u8; WAVE_FORMAT_EX_BYTES];
        buf[..PCM_WAVE_FORMAT_BYTES].copy_from_slice(&pcm);
        buf[16] = 0;
        buf[17] = 0;
        return (buf, w_bits_per_sample, n_avg_bytes_per_sec);
    }

    if max_bytes.is_some_and(|m| m < WAVE_FORMAT_EX_BYTES)
        || !is_readable(raw, WAVE_FORMAT_EX_BYTES)
    {
        return fallback();
    }
    let raw_cb_size = unsafe { u16::from_le_bytes([*raw.add(16), *raw.add(17)]) as usize };
    let mut extra = raw_cb_size.min(MAX_WAVE_FORMAT_EXTRA_BYTES);
    if let Some(limit) = max_bytes {
        extra = extra.min(limit.saturating_sub(WAVE_FORMAT_EX_BYTES));
    }
    let total = WAVE_FORMAT_EX_BYTES + extra;
    if extra > 0 && !is_readable(raw, total) {
        return fallback();
    }
    let mut buf = vec![0u8; total];
    unsafe {
        std::ptr::copy_nonoverlapping(raw, buf.as_mut_ptr(), total);
    }
    let clamped_cb = (extra as u16).to_le_bytes();
    buf[16] = clamped_cb[0];
    buf[17] = clamped_cb[1];
    (buf, w_bits_per_sample, n_avg_bytes_per_sec)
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

    #[test]
    fn dsound_iat_installer_patches_ordinal_11_target_and_name_and_chains_shims() {
        const REAL_DS8: usize = 0x7000_1100;
        const SHIM_DS8: usize = 0x6000_2200;
        const HOOK_DS8: usize = 0x5000_3300;

        // 1. Retail FFXiMain.dll: imports DSOUND.dll solely via Ordinal 11 (name path misses).
        let slot = AtomicUsize::new(0);
        let mut ord_calls = Vec::new();
        let mut target_calls = Vec::new();
        let mut name_calls = Vec::new();
        let iat_entry = std::cell::Cell::new(REAL_DS8);
        install_dsound_create8_with(
            &slot,
            Some(REAL_DS8),
            HOOK_DS8,
            |ord| {
                ord_calls.push(ord);
                let cur = iat_entry.get();
                if ord == DSOUND_CREATE8_ORDINAL && cur != HOOK_DS8 {
                    iat_entry.set(HOOK_DS8);
                    Some(cur)
                } else {
                    None
                }
            },
            |target| {
                target_calls.push(target);
                if iat_entry.get() == target {
                    iat_entry.set(HOOK_DS8);
                    Some(target)
                } else {
                    None
                }
            },
            |name| {
                name_calls.push(name.to_string());
                None
            },
        );
        assert_eq!(ord_calls, vec![11]);
        assert_eq!(target_calls, vec![REAL_DS8]);
        assert_eq!(name_calls, vec!["DirectSoundCreate8"]);
        assert_eq!(iat_entry.get(), HOOK_DS8);
        assert_eq!(slot.load(Ordering::Acquire), REAL_DS8);

        // 2. Upstream shim already installed in Ordinal 11 slot: chains to shim without overwriting
        //    on a later unshimmed module, and never stores HOOK_DS8 as original.
        let shim_slot = AtomicUsize::new(0);
        install_dsound_create8_with(
            &shim_slot,
            Some(REAL_DS8),
            HOOK_DS8,
            |_| Some(SHIM_DS8),
            |_| None,
            |_| Some(HOOK_DS8),
        );
        assert_eq!(shim_slot.load(Ordering::Acquire), SHIM_DS8);
        install_dsound_create8_with(
            &shim_slot,
            Some(REAL_DS8),
            HOOK_DS8,
            |_| Some(REAL_DS8),
            |_| None,
            |_| None,
        );
        assert_eq!(shim_slot.load(Ordering::Acquire), SHIM_DS8);

        // 3. Stripped ILT (`orig_first_thunk == 0`): ordinal path misses, target path patches.
        let target_slot = AtomicUsize::new(0);
        let mut stripped_iat = REAL_DS8;
        install_dsound_create8_with(
            &target_slot,
            Some(REAL_DS8),
            HOOK_DS8,
            |_| None,
            |t| {
                if stripped_iat == t {
                    stripped_iat = HOOK_DS8;
                    Some(t)
                } else {
                    None
                }
            },
            |_| None,
        );
        assert_eq!(stripped_iat, HOOK_DS8);
        assert_eq!(target_slot.load(Ordering::Acquire), REAL_DS8);

        // 4. Name-only import when GetModuleHandleA("DSOUND.dll") returned NULL (`proc_ptr == None`).
        let name_slot = AtomicUsize::new(0);
        install_dsound_create8_with(
            &name_slot,
            None,
            HOOK_DS8,
            |_| None,
            |_| panic!("target patcher must not run when proc_ptr is None"),
            |name| (name == "DirectSoundCreate8").then_some(REAL_DS8),
        );
        assert_eq!(name_slot.load(Ordering::Acquire), REAL_DS8);
    }

    #[test]
    fn copy_wave_format_handles_pcm16_clamps_non_pcm_cb_size_and_checks_readability() {
        // 1. Null pointer falls back cleanly.
        let (buf, bits, avg) = unsafe { copy_wave_format_with(std::ptr::null(), None, |_, _| true) };
        assert!(buf.is_empty());
        assert_eq!((bits, avg), (16, 176_400));

        // 2. Exact 16-byte PCMWAVEFORMAT (no cbSize) must NOT read past byte 16 and zeroes cbSize.
        let mut pcm16 = [0u8; PCM_WAVE_FORMAT_BYTES];
        pcm16[0..2].copy_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
        pcm16[2..4].copy_from_slice(&2u16.to_le_bytes());
        pcm16[4..8].copy_from_slice(&44_100u32.to_le_bytes());
        pcm16[8..12].copy_from_slice(&176_400u32.to_le_bytes());
        pcm16[12..14].copy_from_slice(&4u16.to_le_bytes());
        pcm16[14..16].copy_from_slice(&16u16.to_le_bytes());
        let mut max_probed = 0usize;
        let (buf, bits, avg) = unsafe {
            copy_wave_format_with(pcm16.as_ptr(), Some(16), |_, len| {
                max_probed = max_probed.max(len);
                len <= 16
            })
        };
        assert_eq!(max_probed, 16, "PCM copy must never probe past 16 bytes");
        assert_eq!(buf.len(), WAVE_FORMAT_EX_BYTES);
        assert_eq!(&buf[..16], &pcm16);
        assert_eq!(&buf[16..18], &[0, 0]);
        assert_eq!((bits, avg), (16, 176_400));
        assert!(is_valid_copied_wave_format(&buf));

        // 3. 18-byte PCM with malicious/garbage cbSize = 0xFFFF must still ignore extra and zero cbSize.
        let mut pcm_dirty = [0u8; WAVE_FORMAT_EX_BYTES];
        pcm_dirty[..16].copy_from_slice(&pcm16);
        pcm_dirty[16..18].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let (buf, _, _) =
            unsafe { copy_wave_format_with(pcm_dirty.as_ptr(), None, |_, len| len <= 16) };
        assert_eq!(buf.len(), WAVE_FORMAT_EX_BYTES);
        assert_eq!(u16::from_le_bytes([buf[16], buf[17]]), 0);
        assert!(is_valid_copied_wave_format(&buf));

        // 4. Non-PCM with oversized cbSize=500 clamps extra to 256 and writes 256 back into buf[16..18].
        let mut non_pcm = vec![0xABu8; WAVE_FORMAT_EX_BYTES + 300];
        non_pcm[0..2].copy_from_slice(&0xFFFEu16.to_le_bytes()); // WAVE_FORMAT_EXTENSIBLE
        non_pcm[8..12].copy_from_slice(&384_000u32.to_le_bytes());
        non_pcm[14..16].copy_from_slice(&24u16.to_le_bytes());
        non_pcm[16..18].copy_from_slice(&500u16.to_le_bytes());
        let (buf, bits, avg) =
            unsafe { copy_wave_format_with(non_pcm.as_ptr(), None, |_, len| len <= non_pcm.len()) };
        assert_eq!(buf.len(), WAVE_FORMAT_EX_BYTES + MAX_WAVE_FORMAT_EXTRA_BYTES);
        assert_eq!(u16::from_le_bytes([buf[16], buf[17]]), MAX_WAVE_FORMAT_EXTRA_BYTES as u16);
        assert_eq!((bits, avg), (24, 384_000));
        assert!(is_valid_copied_wave_format(&buf));

        // 5. Non-PCM constrained by max_bytes=Some(26) clamps extra to 8 and updates buf[16..18] to 8.
        let (buf, _, _) =
            unsafe { copy_wave_format_with(non_pcm.as_ptr(), Some(26), |_, len| len <= 26) };
        assert_eq!(buf.len(), 26);
        assert_eq!(u16::from_le_bytes([buf[16], buf[17]]), 8);
        assert!(is_valid_copied_wave_format(&buf));

        // 6. Non-PCM with max_bytes < 18 or unreadable extra range fails closed without over-reading.
        let (buf_short, _, _) =
            unsafe { copy_wave_format_with(non_pcm.as_ptr(), Some(17), |_, _| true) };
        assert!(buf_short.is_empty());

        let (buf_unreadable, _, _) =
            unsafe { copy_wave_format_with(non_pcm.as_ptr(), None, |_, len| len <= 20) };
        assert!(buf_unreadable.is_empty());

        // 7. is_valid_copied_wave_format rejects truncated or mismatched cbSize buffers.
        let mut forged = vec![0u8; 20];
        forged[16..18].copy_from_slice(&10u16.to_le_bytes());
        assert!(!is_valid_copied_wave_format(&forged));
        assert!(!is_valid_copied_wave_format(&forged[..16]));
    }
}
