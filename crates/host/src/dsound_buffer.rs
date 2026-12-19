//! `IDirectSoundBuffer8` COM proxy implementation (`ProxyDirectSoundBuffer8`) for `dsound_proxy`.
//!
//! Handles `DSERR_BUFFERLOST` auto-restore + PCM silence-fill, Windows hotplug backing-buffer
//! recreation (synchronized against `Lock`/`Unlock`), BGM-only Zero-DSP Mute freeze/resume, and
//! SE fast-exit via `Lock()` `E_FAIL`.

use crate::com_util::win::{com_qi, com_release, OwnedComPtr};
use crate::com_util::{com_call, ComGuid, IID_IUNKNOWN};
use crate::dsound_proxy::win32::{
    copy_wave_format, impl_com_refcount, DirectSoundShared, DsBCaps, DsBufferDesc, WaveFormatEx,
    IID_IDIRECTSOUNDBUFFER, IID_IDIRECTSOUNDBUFFER8,
};
use crate::dsound_proxy::{
    audio_wake_pair, decide_get_position_action, is_zero_dsp_mute_active, next_last_write_end,
    should_fast_fail_se_lock, silence_fill_byte, BufferKind, GetPositionAction, BGM_MUTE_SLEEP_MS,
    DSBLOCK_ENTIREBUFFER, DSBPLAY_LOOPING, DSBSTATUS_BUFFERLOST, DSBSTATUS_LOOPING,
    DSBSTATUS_PLAYING, DSERR_BUFFERLOST, DS_OK, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
    PCM_WAVE_FORMAT_BYTES,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Snapshot of buffer creation/state metadata reused across creation, hotplug, and duplication.
#[derive(Clone, Default)]
pub(crate) struct BufferMeta {
    pub desc_flags: u32,
    pub buffer_bytes: u32,
    pub guid_3d: ComGuid,
    pub wave_format: Vec<u8>,
    pub bits_per_sample: u16,
    pub avg_bytes_per_sec: u32,
    pub volume: i32,
    pub has_volume: bool,
    pub pan: i32,
    pub has_pan: bool,
    pub frequency: u32,
    pub has_frequency: bool,
}

impl BufferMeta {
    pub(crate) fn from_parts(
        desc_flags: u32,
        buffer_bytes: u32,
        guid_3d: ComGuid,
        wave_format: Vec<u8>,
        bits_per_sample: u16,
        avg_bytes_per_sec: u32,
    ) -> Self {
        Self {
            desc_flags,
            buffer_bytes,
            guid_3d,
            wave_format,
            bits_per_sample,
            avg_bytes_per_sec,
            ..Default::default()
        }
    }

    /// Best-effort probe of an external `IDirectSoundBuffer` for wrapping duplicated buffers.
    pub(crate) unsafe fn probe_raw_buffer(raw_buf: *mut c_void) -> Self {
        let mut caps: DsBCaps = unsafe { std::mem::zeroed() };
        caps.dw_size = std::mem::size_of::<DsBCaps>() as u32;
        let _ = unsafe { com_call!(raw_buf, 3, (&mut caps => *mut DsBCaps) -> i32) };

        let mut fmt_needed = 0u32;
        let _ = unsafe {
            com_call!(raw_buf, 5, (std::ptr::null_mut() => *mut c_void, 0u32 => u32, &mut fmt_needed => *mut u32) -> i32)
        };
        let mut wf = (Vec::new(), 16u16, 176_400u32);
        if fmt_needed as usize >= PCM_WAVE_FORMAT_BYTES && fmt_needed <= 512 {
            let mut buf = vec![0u8; fmt_needed as usize];
            let mut written = 0u32;
            if unsafe {
                com_call!(raw_buf, 5, (buf.as_mut_ptr().cast::<c_void>() => *mut c_void, fmt_needed => u32, &mut written => *mut u32) -> i32)
            } == DS_OK
            {
                let max_bytes = (written.min(fmt_needed)) as usize;
                wf = unsafe { copy_wave_format(buf.as_ptr().cast::<WaveFormatEx>(), Some(max_bytes)) };
            }
        }
        Self::from_parts(caps.dw_flags, caps.dw_buffer_bytes, ComGuid::new(0, 0, 0, [0; 8]), wf.0, wf.1, wf.2)
    }
}

pub(crate) struct ProxyBufferState {
    pub backing: Option<*mut c_void>,
    locked_backing: Option<*mut c_void>,
    generation: u32,
    kind: BufferKind,
    pub meta: BufferMeta,
    wanted_playing: bool,
    play_priority: u32,
    play_flags: u32,
    frozen_for_mute: bool,
    last_write_end: u32,
    in_lock: bool,
    shadow_buf: Vec<u8>,
    synth_cursor: u32,
    synth_last_tick: Instant,
}
// SAFETY: Protected by `Mutex<ProxyBufferState>`.
unsafe impl Send for ProxyBufferState {}

impl Drop for ProxyBufferState {
    fn drop(&mut self) {
        if let Some(p) = self.backing.take() {
            unsafe {
                com_release(p);
            }
        }
    }
}

impl ProxyBufferState {
    fn advance_synthetic_cursor(&mut self) -> u32 {
        let now = Instant::now();
        if self.wanted_playing && !self.frozen_for_mute && self.meta.buffer_bytes > 0 {
            let elapsed_ms = now.saturating_duration_since(self.synth_last_tick).as_millis() as u64;
            let delta = (elapsed_ms.saturating_mul(self.meta.avg_bytes_per_sec as u64)) / 1000;
            self.synth_cursor = ((self.synth_cursor as u64).wrapping_add(delta)
                % (self.meta.buffer_bytes as u64)) as u32;
        }
        self.synth_last_tick = now;
        self.synth_cursor
    }
}

#[repr(C)]
pub(crate) struct DirectSoundBuffer8Vtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const ComGuid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_caps: unsafe extern "system" fn(*mut c_void, *mut DsBCaps) -> i32,
    get_current_position: unsafe extern "system" fn(*mut c_void, *mut u32, *mut u32) -> i32,
    get_format: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32,
    get_volume: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    get_pan: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    get_frequency: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    get_status: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    initialize: unsafe extern "system" fn(*mut c_void, *mut c_void, *const DsBufferDesc) -> i32,
    lock: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void, *mut u32, *mut *mut c_void, *mut u32, u32) -> i32,
    play: unsafe extern "system" fn(*mut c_void, u32, u32, u32) -> i32,
    set_current_position: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    set_format: unsafe extern "system" fn(*mut c_void, *const WaveFormatEx) -> i32,
    set_volume: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    set_pan: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    set_frequency: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    stop: unsafe extern "system" fn(*mut c_void) -> i32,
    unlock: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32) -> i32,
    restore: unsafe extern "system" fn(*mut c_void) -> i32,
    set_fx: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, *mut u32) -> i32,
    acquire_resources: unsafe extern "system" fn(*mut c_void, u32, u32, *mut u32) -> i32,
    get_object_in_path: unsafe extern "system" fn(*mut c_void, *const ComGuid, u32, *const ComGuid, *mut *mut c_void) -> i32,
}

#[repr(C)]
pub(crate) struct ProxyDirectSoundBuffer8 {
    vtbl: *const DirectSoundBuffer8Vtbl,
    ref_count: AtomicU32,
    parent: Arc<DirectSoundShared>,
    state: Arc<Mutex<ProxyBufferState>>,
}

static DIRECT_SOUND_BUFFER8_VTBL: DirectSoundBuffer8Vtbl = DirectSoundBuffer8Vtbl {
    query_interface: buf_qi,
    add_ref: buf_add_ref,
    release: buf_release,
    get_caps: buf_get_caps,
    get_current_position: buf_get_current_position,
    get_format: buf_get_format,
    get_volume: buf_get_volume,
    get_pan: buf_get_pan,
    get_frequency: buf_get_frequency,
    get_status: buf_get_status,
    initialize: buf_initialize,
    lock: buf_lock,
    play: buf_play,
    set_current_position: buf_set_current_position,
    set_format: buf_set_format,
    set_volume: buf_set_volume,
    set_pan: buf_set_pan,
    set_frequency: buf_set_frequency,
    stop: buf_stop,
    unlock: buf_unlock,
    restore: buf_restore,
    set_fx: buf_set_fx,
    acquire_resources: buf_acquire_resources,
    get_object_in_path: buf_get_object_in_path,
};

impl_com_refcount!(ProxyDirectSoundBuffer8, buf_add_ref, buf_release);

/// Wrap a backing `IDirectSoundBuffer8` (or virtual silent buffer if `None`) in a heap-allocated proxy.
pub(crate) fn wrap_backing_buffer(
    parent: Arc<DirectSoundShared>,
    generation: u32,
    backing: Option<*mut c_void>,
    meta: BufferMeta,
) -> *mut c_void {
    let kind = BufferKind::classify(meta.desc_flags, meta.buffer_bytes);
    let state = Arc::new(Mutex::new(ProxyBufferState {
        backing,
        locked_backing: None,
        generation,
        kind,
        meta,
        wanted_playing: false,
        play_priority: 0,
        play_flags: 0,
        frozen_for_mute: false,
        last_write_end: 0,
        in_lock: false,
        shadow_buf: Vec::new(),
        synth_cursor: 0,
        synth_last_tick: Instant::now(),
    }));
    let proxy = Box::new(ProxyDirectSoundBuffer8 {
        vtbl: &DIRECT_SOUND_BUFFER8_VTBL,
        ref_count: AtomicU32::new(1),
        parent,
        state,
    });
    Box::into_raw(proxy).cast::<c_void>()
}

/// If `ptr` is a readable `ProxyDirectSoundBuffer8`, reconcile hotplug and return an owned backing
/// COM pointer alongside a cloned `BufferMeta` snapshot.
pub(crate) unsafe fn inspect_our_proxy_buffer(
    ptr: *mut c_void,
) -> Result<Option<(OwnedComPtr, BufferMeta)>, i32> {
    if !unsafe { crate::iat::is_readable_range(ptr as *const u8, std::mem::size_of::<usize>()) } {
        return Err(E_INVALIDARG);
    }
    let is_ours = std::ptr::eq(
        unsafe { *(ptr as *const *const DirectSoundBuffer8Vtbl) },
        &DIRECT_SOUND_BUFFER8_VTBL,
    );
    if !is_ours {
        return Ok(None);
    }
    let p = unsafe { &*(ptr as *const ProxyDirectSoundBuffer8) };
    let Ok(mut st) = p.state.lock() else {
        return Err(E_FAIL);
    };
    unsafe {
        reconcile_hotplug_locked(&p.parent, &mut st);
    }
    let Some(b) = st.backing else {
        return Err(E_FAIL);
    };
    let owned = unsafe { OwnedComPtr::clone_raw(b) };
    Ok(Some((owned, st.meta.clone())))
}

unsafe fn silence_fill_backing(b: *mut c_void, bits_per_sample: u16) {
    let (mut p1, mut sz1, mut p2, mut sz2) = (std::ptr::null_mut(), 0u32, std::ptr::null_mut(), 0u32);
    unsafe {
        let hr = com_call!(
            b,
            11,
            (0u32 => u32, 0u32 => u32, &mut p1 => *mut *mut c_void, &mut sz1 => *mut u32, &mut p2 => *mut *mut c_void, &mut sz2 => *mut u32, DSBLOCK_ENTIREBUFFER => u32) -> i32
        );
        if hr == DS_OK {
            let fill = silence_fill_byte(bits_per_sample);
            if !p1.is_null() && sz1 > 0 {
                std::ptr::write_bytes(p1.cast::<u8>(), fill, sz1 as usize);
            }
            if !p2.is_null() && sz2 > 0 {
                std::ptr::write_bytes(p2.cast::<u8>(), fill, sz2 as usize);
            }
            let _ = com_call!(
                b,
                19,
                (p1 => *mut c_void, sz1 => u32, p2 => *mut c_void, sz2 => u32) -> i32
            );
        }
    }
}

unsafe fn restore_and_silence_backing(b: *mut c_void, bits_per_sample: u16) -> bool {
    unsafe {
        if com_call!(b, 20, () -> i32) != DS_OK {
            return false;
        }
        silence_fill_backing(b, bits_per_sample);
        true
    }
}

unsafe fn play_with_restore(
    b: *mut c_void,
    res1: u32,
    prio: u32,
    flags: u32,
    bits_per_sample: u16,
) -> i32 {
    unsafe {
        let hr = com_call!(b, 12, (res1 => u32, prio => u32, flags => u32) -> i32);
        if hr == DSERR_BUFFERLOST && restore_and_silence_backing(b, bits_per_sample) {
            return com_call!(b, 12, (res1 => u32, prio => u32, flags => u32) -> i32);
        }
        hr
    }
}

/// Unfreeze a Zero-DSP-muted BGM backing buffer and replay `Play()` (with `DSERR_BUFFERLOST` retry).
unsafe fn resume_bgm_backing(st: &mut ProxyBufferState) {
    st.frozen_for_mute = false;
    if st.wanted_playing
        && let Some(b) = st.backing
    {
        unsafe {
            let _ = play_with_restore(
                b,
                0,
                st.play_priority,
                st.play_flags,
                st.meta.bits_per_sample,
            );
        }
    }
}

unsafe fn replay_if_wanted(b: *mut c_void, st: &ProxyBufferState) {
    if st.wanted_playing && !st.frozen_for_mute {
        unsafe {
            let _ = com_call!(b, 12, (0u32 => u32, st.play_priority => u32, st.play_flags => u32) -> i32);
        }
    }
}

unsafe fn write_lock_pair(p: *mut *mut c_void, sz: *mut u32, ptr_val: *mut c_void, len: u32) {
    unsafe {
        if !p.is_null() { *p = ptr_val; }
        if !sz.is_null() { *sz = len; }
    }
}

/// Synchronize a buffer's backing `IDirectSoundBuffer8` with the latest Windows audio device
/// generation. Strictly skipped while `st.in_lock == true` (completed immediately on `Unlock`).
unsafe fn reconcile_hotplug_locked(parent: &DirectSoundShared, st: &mut ProxyBufferState) {
    if st.in_lock {
        return;
    }
    let target_gen = parent.device_gen.load(Ordering::Acquire);
    if st.generation >= target_gen {
        return;
    }
    unsafe {
        if let Some(old) = st.backing.take() {
            com_release(old);
        }
        let (fresh, actual_gen) = match parent.create_backing_buffer(
            st.meta.desc_flags,
            st.meta.buffer_bytes,
            st.meta.guid_3d,
            &st.meta.wave_format,
            target_gen,
        ) {
            Some((b, actual)) => (Some(b), actual),
            None => (None, target_gen),
        };
        if let Some(b) = fresh {
            if st.kind != BufferKind::Primary {
                silence_fill_backing(b, st.meta.bits_per_sample);
            }
            if st.meta.has_volume {
                let _ = com_call!(b, 15, (st.meta.volume => i32) -> i32);
            }
            if st.meta.has_pan {
                let _ = com_call!(b, 16, (st.meta.pan => i32) -> i32);
            }
            if st.meta.has_frequency {
                let _ = com_call!(b, 17, (st.meta.frequency => u32) -> i32);
            }
            replay_if_wanted(b, st);
        }
        st.backing = fresh;
        st.generation = actual_gen;
    }
}

/// Reconcile hotplug, clone an `OwnedComPtr`, drop the buffer lock, then invoke external `com_qi`
/// so neither stale pre-hotplug pointers nor mutex reentrancy can occur.
unsafe extern "system" fn buf_qi(
    this: *mut c_void,
    riid: *const ComGuid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { *riid };
    // CRITICAL (`FFXiMain:483213`): FFXI calls `QueryInterface(IID_IDirectSoundBuffer8)` right
    // after `CreateSoundBuffer` — returning `self` keeps every BGM/SE call inside our proxy!
    if iid == IID_IUNKNOWN || iid == IID_IDIRECTSOUNDBUFFER || iid == IID_IDIRECTSOUNDBUFFER8 {
        let _ = unsafe { buf_add_ref(this) };
        unsafe {
            *ppv = this;
        }
        return DS_OK;
    }
    let obj = unsafe { &*(this as *const ProxyDirectSoundBuffer8) };
    let backing = {
        let Ok(mut st) = obj.state.lock() else {
            unsafe {
                *ppv = std::ptr::null_mut();
            }
            return E_FAIL;
        };
        unsafe {
            reconcile_hotplug_locked(&obj.parent, &mut st);
        }
        st.backing.map(|b| unsafe { OwnedComPtr::clone_raw(b) })
    };
    if let Some(backing) = backing {
        return unsafe { com_qi(backing.as_ptr(), riid, ppv) };
    }
    unsafe {
        *ppv = std::ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe fn with_locked_buf(
    this: *mut c_void,
    reconcile: bool,
    f: impl FnOnce(&DirectSoundShared, &mut ProxyBufferState) -> i32,
) -> i32 {
    let obj = unsafe { &*(this as *const ProxyDirectSoundBuffer8) };
    let Ok(mut st) = obj.state.lock() else {
        return E_FAIL;
    };
    if reconcile {
        unsafe {
            reconcile_hotplug_locked(&obj.parent, &mut st);
        }
    }
    f(&obj.parent, &mut st)
}

macro_rules! buf_forward {
    ($name:ident, slot = $slot:expr, ($($arg:ident : $ty:ty),* $(,)?), fallback = $fb:expr) => {
        buf_forward!($name, slot = $slot, reconcile = false, args = ($($arg: $ty),*), nonnull = [], pre = |_st| {}, fallback = |_st| { $fb });
    };
    ($name:ident, slot = $slot:expr, ($($arg:ident : $ty:ty),* $(,)?), pre = |$st:ident| $pre:block) => {
        buf_forward!($name, slot = $slot, reconcile = true, args = ($($arg: $ty),*), nonnull = [], pre = |$st| $pre, fallback = |_st| { DS_OK });
    };
    ($name:ident, slot = $slot:expr, getter = $out:ident : $ty:ty, field = $field:ident) => {
        buf_forward!($name, slot = $slot, reconcile = true, args = ($out: *mut $ty), nonnull = [$out], pre = |_st| {}, fallback = |st| {
            *$out = st.meta.$field;
            DS_OK
        });
    };
    ($name:ident, slot = $slot:expr, setter = $val:ident : $ty:ty, field = ($field:ident, $flag:ident)) => {
        buf_forward!($name, slot = $slot, ($val: $ty), pre = |st| {
            st.meta.$field = $val;
            st.meta.$flag = true;
        });
    };
    (
        $name:ident, slot = $slot:expr,
        reconcile = $rec:tt,
        args = ($($arg:ident : $ty:ty),* $(,)?),
        nonnull = [$($nn:ident),* $(,)?],
        pre = |$st_pre:ident| $pre:block,
        fallback = |$st_fb:ident| $fb:block
    ) => {
        unsafe extern "system" fn $name(this: *mut c_void, $($arg: $ty),*) -> i32 {
            $(if $nn.is_null() { return E_INVALIDARG; })*
            unsafe {
                with_locked_buf(this, false, |parent, $st_pre| {
                    $pre
                    if $rec {
                        reconcile_hotplug_locked(parent, $st_pre);
                    }
                    if let Some(b) = $st_pre.backing {
                        return com_call!(b, $slot, ($($arg => $ty),*) -> i32);
                    }
                    let $st_fb = $st_pre;
                    $fb
                })
            }
        }
    };
}

buf_forward!(buf_get_caps, slot = 3, reconcile = true, args = (caps: *mut DsBCaps), nonnull = [caps], pre = |_st| {}, fallback = |st| {
    (*caps).dw_flags = st.meta.desc_flags;
    (*caps).dw_buffer_bytes = st.meta.buffer_bytes;
    (*caps).dw_unlock_transfer_rate = 0;
    (*caps).dw_play_cpu_overhead = 0;
    DS_OK
});
buf_forward!(buf_get_format, slot = 5, reconcile = true, args = (fmt: *mut c_void, alloc: u32, written: *mut u32), nonnull = [], pre = |_st| {}, fallback = |st| {
    let need = st.meta.wave_format.len() as u32;
    if !written.is_null() { *written = need; }
    if !fmt.is_null() && alloc >= need && need > 0 {
        std::ptr::copy_nonoverlapping(st.meta.wave_format.as_ptr(), fmt.cast::<u8>(), need as usize);
    }
    DS_OK
});
buf_forward!(buf_get_volume, slot = 6, getter = vol: i32, field = volume);
buf_forward!(buf_get_pan, slot = 7, getter = pan: i32, field = pan);
buf_forward!(buf_get_frequency, slot = 8, getter = freq: u32, field = frequency);
buf_forward!(buf_initialize, slot = 10, (ds: *mut c_void, desc: *const DsBufferDesc), fallback = DS_OK);
buf_forward!(buf_set_current_position, slot = 13, (new_pos: u32), pre = |st| {
    if st.meta.buffer_bytes > 0 {
        let clamped = new_pos % st.meta.buffer_bytes;
        st.last_write_end = clamped;
        st.synth_cursor = clamped;
    }
});
buf_forward!(buf_set_format, slot = 14, (fmt: *const WaveFormatEx), pre = |st| {
    let (wf, bits, avg_bps) = copy_wave_format(fmt, None);
    st.meta.wave_format = wf;
    st.meta.bits_per_sample = bits;
    st.meta.avg_bytes_per_sec = avg_bps;
});
buf_forward!(buf_set_volume, slot = 15, setter = vol: i32, field = (volume, has_volume));
buf_forward!(buf_set_pan, slot = 16, setter = pan: i32, field = (pan, has_pan));
buf_forward!(buf_set_frequency, slot = 17, setter = freq: u32, field = (frequency, has_frequency));
buf_forward!(buf_set_fx, slot = 21, (count: u32, desc: *mut c_void, results: *mut u32), fallback = E_NOTIMPL);
buf_forward!(buf_acquire_resources, slot = 22, (flags: u32, count: u32, results: *mut u32), fallback = E_NOTIMPL);
buf_forward!(buf_get_object_in_path, slot = 23, (guid_obj: *const ComGuid, idx: u32, guid_iface: *const ComGuid, pp_obj: *mut *mut c_void), fallback = E_NOTIMPL);

unsafe extern "system" fn buf_get_current_position(
    this: *mut c_void,
    play_out: *mut u32,
    write_out: *mut u32,
) -> i32 {
    let obj = unsafe { &*(this as *const ProxyDirectSoundBuffer8) };

    let freeze_cursor = {
        let Ok(mut st) = obj.state.lock() else {
            return E_FAIL;
        };
        unsafe {
            reconcile_hotplug_locked(&obj.parent, &mut st);
        }
        match decide_get_position_action(
            st.kind,
            is_zero_dsp_mute_active(),
            st.frozen_for_mute,
            st.last_write_end,
            st.meta.buffer_bytes,
        ) {
            GetPositionAction::FreezeBgm { cursor } => {
                if !st.frozen_for_mute {
                    if let Some(b) = st.backing {
                        unsafe {
                            let _ = com_call!(b, 18, () -> i32);
                        }
                    }
                    st.frozen_for_mute = true;
                }
                Some(cursor)
            }
            GetPositionAction::ResumeBgmThenPassThrough => {
                unsafe {
                    resume_bgm_backing(&mut st);
                }
                None
            }
            GetPositionAction::PassThrough => None,
        }
    };

    if let Some(cursor) = freeze_cursor {
        let (lock, cv) = audio_wake_pair();
        if let Ok(guard) = lock.lock()
            && is_zero_dsp_mute_active()
        {
            let _ = cv.wait_timeout(guard, Duration::from_millis(BGM_MUTE_SLEEP_MS));
        }

        if is_zero_dsp_mute_active() {
            // CRITICAL: ALWAYS report `play == write == last_write_end` so `FFXiMain:480880`
            // sees zero underrun bytes and performs zero ADPCM decoding.
            unsafe {
                if !play_out.is_null() {
                    *play_out = cursor;
                }
                if !write_out.is_null() {
                    *write_out = cursor;
                }
            }
            return DS_OK;
        }

        if let Ok(mut st) = obj.state.lock()
            && st.frozen_for_mute
        {
            unsafe {
                resume_bgm_backing(&mut st);
            }
        }
    }

    let Ok(mut st) = obj.state.lock() else {
        return E_FAIL;
    };
    unsafe {
        reconcile_hotplug_locked(&obj.parent, &mut st);
        if let Some(b) = st.backing {
            let hr = com_call!(b, 4, (play_out => *mut u32, write_out => *mut u32) -> i32);
            if hr == DSERR_BUFFERLOST && restore_and_silence_backing(b, st.meta.bits_per_sample) {
                replay_if_wanted(b, &st);
                return com_call!(b, 4, (play_out => *mut u32, write_out => *mut u32) -> i32);
            }
            return hr;
        }
        let pos = st.advance_synthetic_cursor();
        if !play_out.is_null() {
            *play_out = pos;
        }
        if !write_out.is_null() {
            *write_out = pos;
        }
    }
    DS_OK
}

unsafe extern "system" fn buf_get_status(this: *mut c_void, status: *mut u32) -> i32 {
    if status.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        with_locked_buf(this, true, |_, st| {
            if st.frozen_for_mute || st.backing.is_none() {
                let mut s = 0u32;
                if st.wanted_playing {
                    s |= DSBSTATUS_PLAYING;
                    if (st.play_flags & DSBPLAY_LOOPING) != 0 {
                        s |= DSBSTATUS_LOOPING;
                    }
                }
                *status = s;
                return DS_OK;
            }
            if let Some(b) = st.backing {
                let hr = com_call!(b, 9, (status => *mut u32) -> i32);
                if hr == DS_OK
                    && (*status & DSBSTATUS_BUFFERLOST) != 0
                    && restore_and_silence_backing(b, st.meta.bits_per_sample)
                {
                    *status &= !DSBSTATUS_BUFFERLOST;
                    replay_if_wanted(b, st);
                }
                return hr;
            }
            DS_OK
        })
    }
}

unsafe extern "system" fn buf_lock(
    this: *mut c_void,
    offset: u32,
    bytes: u32,
    p1: *mut *mut c_void,
    sz1: *mut u32,
    p2: *mut *mut c_void,
    sz2: *mut u32,
    flags: u32,
) -> i32 {
    unsafe {
        with_locked_buf(this, false, |parent, st| {
            // CRITICAL: Muted SE buffers return `E_FAIL` so the SE thread exits cleanly at `FFXiMain:481421`.
            if should_fast_fail_se_lock(st.kind, is_zero_dsp_mute_active()) {
                write_lock_pair(p1, sz1, std::ptr::null_mut(), 0);
                write_lock_pair(p2, sz2, std::ptr::null_mut(), 0);
                return E_FAIL;
            }
            reconcile_hotplug_locked(parent, st);
            if let Some(b) = st.backing {
                let mut hr = com_call!(b, 11, (offset => u32, bytes => u32, p1 => *mut *mut c_void, sz1 => *mut u32, p2 => *mut *mut c_void, sz2 => *mut u32, flags => u32) -> i32);
                if hr == DSERR_BUFFERLOST && restore_and_silence_backing(b, st.meta.bits_per_sample) {
                    hr = com_call!(b, 11, (offset => u32, bytes => u32, p1 => *mut *mut c_void, sz1 => *mut u32, p2 => *mut *mut c_void, sz2 => *mut u32, flags => u32) -> i32);
                }
                if hr == DS_OK {
                    st.in_lock = true;
                    st.locked_backing = Some(b);
                    st.last_write_end = next_last_write_end(offset, bytes, flags, st.meta.buffer_bytes);
                }
                return hr;
            }
            // Virtual silent fallback when no audio endpoint is present.
            let total = st.meta.buffer_bytes as usize;
            if total == 0 {
                return E_INVALIDARG;
            }
            if st.shadow_buf.len() != total {
                let fill = silence_fill_byte(st.meta.bits_per_sample);
                st.shadow_buf.resize(total, fill);
            }
            let req = if (flags & DSBLOCK_ENTIREBUFFER) != 0 { total } else { (bytes as usize).min(total) };
            let start = (offset as usize) % total;
            let first = req.min(total - start);
            let second = req - first;
            let base = st.shadow_buf.as_mut_ptr();
            write_lock_pair(p1, sz1, base.add(start).cast::<c_void>(), first as u32);
            write_lock_pair(p2, sz2, if second > 0 { base.cast::<c_void>() } else { std::ptr::null_mut() }, second as u32);
            st.in_lock = true;
            st.locked_backing = None;
            st.last_write_end = next_last_write_end(offset, req as u32, flags, st.meta.buffer_bytes);
            DS_OK
        })
    }
}

unsafe extern "system" fn buf_play(this: *mut c_void, res1: u32, prio: u32, flags: u32) -> i32 {
    unsafe {
        with_locked_buf(this, true, |_, st| {
            st.wanted_playing = true;
            st.play_priority = prio;
            st.play_flags = flags;
            st.synth_last_tick = Instant::now();
            if st.kind == BufferKind::Bgm && is_zero_dsp_mute_active() {
                st.frozen_for_mute = true;
                return DS_OK;
            }
            match st.backing {
                Some(b) => play_with_restore(b, res1, prio, flags, st.meta.bits_per_sample),
                None => DS_OK,
            }
        })
    }
}

unsafe extern "system" fn buf_stop(this: *mut c_void) -> i32 {
    unsafe {
        with_locked_buf(this, false, |_, st| {
            st.wanted_playing = false;
            st.frozen_for_mute = false;
            match st.backing {
                Some(b) => com_call!(b, 18, () -> i32),
                None => DS_OK,
            }
        })
    }
}

unsafe extern "system" fn buf_unlock(
    this: *mut c_void,
    p1: *mut c_void,
    sz1: u32,
    p2: *mut c_void,
    sz2: u32,
) -> i32 {
    unsafe {
        with_locked_buf(this, false, |parent, st| {
            let hr = match st.locked_backing.take() {
                Some(b) => com_call!(b, 19, (p1 => *mut c_void, sz1 => u32, p2 => *mut c_void, sz2 => u32) -> i32),
                None => DS_OK,
            };
            st.in_lock = false;
            reconcile_hotplug_locked(parent, st);
            hr
        })
    }
}

unsafe extern "system" fn buf_restore(this: *mut c_void) -> i32 {
    unsafe {
        with_locked_buf(this, true, |_, st| match st.backing {
            Some(b) if restore_and_silence_backing(b, st.meta.bits_per_sample) => DS_OK,
            Some(_) => E_FAIL,
            None => DS_OK,
        })
    }
}
