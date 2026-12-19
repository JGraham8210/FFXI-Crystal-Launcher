//! 32-bit x86 `IDirectSound8` COM proxy (`ProxyDirectSound8`), `DSOUND.dll!DirectSoundCreate8`
//! IAT hook, and Windows `IMMNotificationClient` hotplug listener.

use crate::com_util::win::{co_create_instance, com_qi, com_release, ComInitGuard, OwnedComPtr};
use crate::com_util::{
    com_call, ComGuid, CLSID_MM_DEVICE_ENUMERATOR, IID_IMM_DEVICE_ENUMERATOR, IID_IUNKNOWN,
};
use crate::dsound_buffer::{inspect_our_proxy_buffer, wrap_backing_buffer, BufferMeta};
use crate::dsound_proxy::{
    copy_wave_format_with, install_dsound_create8_with, is_valid_copied_wave_format,
    notify_audio_state_changed, DSBCAPS_PRIMARYBUFFER, DSOUND_CREATE8_ORDINAL, DS_OK, E_FAIL,
    E_INVALIDARG, E_NOINTERFACE, IS_WINE, WAVE_FORMAT_EX_BYTES,
};
use crate::iat::{
    for_each_user_module, patch_iat_by_ordinal_in_module, patch_iat_by_target_in_module,
    patch_iat_in_module, store_orig_once,
};
use crate::win32_util::win::{module_from_address, resolve_system_proc};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

const E_RENDER: u32 = 0;
const E_CONSOLE: u32 = 0;
const E_MULTIMEDIA: u32 = 1;

const IID_IDIRECTSOUND: ComGuid = ComGuid::new(
    0x279A_FA83,
    0x4981,
    0x11CE,
    [0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60],
);
const IID_IDIRECTSOUND8: ComGuid = ComGuid::new(
    0xC50A_7E93,
    0xF395,
    0x4834,
    [0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66],
);
pub(crate) const IID_IDIRECTSOUNDBUFFER: ComGuid = ComGuid::new(
    0x279A_FA85,
    0x4981,
    0x11CE,
    [0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60],
);
pub(crate) const IID_IDIRECTSOUNDBUFFER8: ComGuid = ComGuid::new(
    0x6825_A449,
    0x7524,
    0x4D82,
    [0x92, 0x0F, 0x50, 0xE3, 0x6A, 0xB3, 0xAB, 0x1E],
);
const IID_IMM_NOTIFICATION_CLIENT: ComGuid = ComGuid::new(
    0x7991_EEC9,
    0x7E89,
    0x4D85,
    [0x83, 0x90, 0x6C, 0x70, 0x3C, 0xEC, 0x60, 0xC0],
);

type FnDirectSoundCreate8 =
    unsafe extern "system" fn(*const ComGuid, *mut *mut c_void, *mut c_void) -> i32;

static ORIG_DIRECT_SOUND_CREATE8: AtomicUsize = AtomicUsize::new(0);

/// Generate standard COM `AddRef` + `Release` thunks for a `#[repr(C)]` struct with `ref_count: AtomicU32`.
macro_rules! impl_com_refcount {
    ($ty:ty, $add_fn:ident, $rel_fn:ident) => {
        unsafe extern "system" fn $add_fn(this: *mut std::ffi::c_void) -> u32 {
            let obj = unsafe { &*(this as *const $ty) };
            obj.ref_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
        }

        unsafe extern "system" fn $rel_fn(this: *mut std::ffi::c_void) -> u32 {
            let obj = unsafe { &*(this as *const $ty) };
            let prev = obj.ref_count.fetch_sub(1, std::sync::atomic::Ordering::Release);
            if prev == 1 {
                std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
                unsafe {
                    drop(Box::from_raw(this as *mut $ty));
                }
                0
            } else {
                prev - 1
            }
        }
    };
}
pub(crate) use impl_com_refcount;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct WaveFormatEx {
    _words: [u16; WAVE_FORMAT_EX_BYTES / 2],
}

const _: () = assert!(std::mem::size_of::<WaveFormatEx>() == WAVE_FORMAT_EX_BYTES);

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct DsBufferDesc {
    dw_size: u32,
    dw_flags: u32,
    dw_buffer_bytes: u32,
    dw_reserved: u32,
    lpwfx_format: *const WaveFormatEx,
    guid_3d_algorithm: ComGuid,
}

#[repr(C)]
pub(crate) struct DsBCaps {
    pub dw_size: u32,
    pub dw_flags: u32,
    pub dw_buffer_bytes: u32,
    pub dw_unlock_transfer_rate: u32,
    pub dw_play_cpu_overhead: u32,
}

/// Exact 20-byte Win32 `PROPERTYKEY` passed by value to `OnPropertyValueChanged`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PropertyKey {
    fmtid: ComGuid,
    pid: u32,
}

pub(crate) unsafe fn copy_wave_format(
    wfx: *const WaveFormatEx,
    max_bytes: Option<usize>,
) -> (Vec<u8>, u16, u32) {
    unsafe {
        copy_wave_format_with(wfx.cast::<u8>(), max_bytes, |ptr, len| {
            crate::iat::is_readable_range(ptr, len)
        })
    }
}

unsafe fn upgrade_to_buf8(raw_buf: *mut c_void) -> *mut c_void {
    let mut raw_buf8: *mut c_void = std::ptr::null_mut();
    unsafe {
        if com_qi(raw_buf, &IID_IDIRECTSOUNDBUFFER8, &mut raw_buf8) >= 0 && !raw_buf8.is_null() {
            com_release(raw_buf);
            raw_buf8
        } else {
            raw_buf
        }
    }
}

unsafe fn resolve_real_direct_sound_create8() -> Option<FnDirectSoundCreate8> {
    let cached = ORIG_DIRECT_SOUND_CREATE8.load(Ordering::Acquire);
    if cached != 0 {
        return Some(unsafe { std::mem::transmute::<usize, FnDirectSoundCreate8>(cached) });
    }
    unsafe {
        let proc = resolve_system_proc(c"dsound.dll", c"DirectSoundCreate8")?;
        store_orig_once(&ORIG_DIRECT_SOUND_CREATE8, proc as *const c_void);
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, FnDirectSoundCreate8>(proc))
    }
}

pub unsafe fn install_in_module(module: *mut c_void) {
    let hook_fn = hook_direct_sound_create8 as *const c_void;
    unsafe {
        let cur = ORIG_DIRECT_SOUND_CREATE8.load(Ordering::Acquire);
        if cur != 0 && module_from_address(cur).is_null() {
            let _ = ORIG_DIRECT_SOUND_CREATE8.compare_exchange(
                cur,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        let dsmod = GetModuleHandleA(c"DSOUND.dll".as_ptr().cast());
        let proc_ptr = if !dsmod.is_null() {
            GetProcAddress(dsmod, c"DirectSoundCreate8".as_ptr().cast())
                .or_else(|| {
                    GetProcAddress(dsmod, DSOUND_CREATE8_ORDINAL as usize as *const u8)
                })
                .map(|p| p as usize)
        } else {
            None
        };
        install_dsound_create8_with(
            &ORIG_DIRECT_SOUND_CREATE8,
            proc_ptr,
            hook_fn as usize,
            |ord| {
                patch_iat_by_ordinal_in_module(module, "DSOUND.dll", ord, hook_fn)
                    .map(|p| p as usize)
            },
            |target| {
                patch_iat_by_target_in_module(
                    module,
                    "DSOUND.dll",
                    target as *const c_void,
                    hook_fn,
                )
                .map(|p| p as usize)
            },
            |name| {
                patch_iat_in_module(module, "DSOUND.dll", name, hook_fn).map(|p| p as usize)
            },
        );
    }
}

pub unsafe fn install_all() {
    unsafe {
        for_each_user_module(|module| install_in_module(module));
    }
}

pub unsafe extern "system" fn hook_direct_sound_create8(
    guid: *const ComGuid,
    pp_ds8: *mut *mut c_void,
    unk_outer: *mut c_void,
) -> i32 {
    if pp_ds8.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        *pp_ds8 = std::ptr::null_mut();
    }
    let saved_guid = (!guid.is_null()).then(|| unsafe { *guid });

    let mut real_ds8: *mut c_void = std::ptr::null_mut();
    if let Some(create_fn) = unsafe { resolve_real_direct_sound_create8() }
        && unsafe { create_fn(guid, &mut real_ds8, unk_outer) } < 0
    {
        real_ds8 = std::ptr::null_mut();
    }

    let shared = Arc::new(DirectSoundShared::new(saved_guid, real_ds8));
    if !IS_WINE.load(Ordering::Acquire) {
        shared.register_windows_hotplug_listener();
    }

    let proxy = Box::new(ProxyDirectSound8 {
        vtbl: &DIRECT_SOUND8_VTBL,
        ref_count: AtomicU32::new(1),
        shared,
    });
    unsafe {
        *pp_ds8 = Box::into_raw(proxy).cast::<c_void>();
    }
    DS_OK
}

struct BackingDevice {
    ptr: Option<*mut c_void>,
    generation: u32,
}
unsafe impl Send for BackingDevice {}

struct HotplugRegistration {
    stop_tx: std::sync::mpsc::Sender<()>,
}

impl Drop for HotplugRegistration {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(());
    }
}

pub(crate) struct DirectSoundShared {
    device_guid: Option<ComGuid>,
    coop_hwnd: AtomicUsize,
    coop_level: AtomicU32,
    has_coop: AtomicBool,
    speaker_config: AtomicU32,
    has_speaker_config: AtomicBool,
    pub device_gen: AtomicU32,
    backing: Mutex<BackingDevice>,
    hotplug: Mutex<Option<HotplugRegistration>>,
}

impl DirectSoundShared {
    fn new(device_guid: Option<ComGuid>, real_ds8: *mut c_void) -> Self {
        Self {
            device_guid,
            coop_hwnd: AtomicUsize::new(0),
            coop_level: AtomicU32::new(0),
            has_coop: AtomicBool::new(false),
            speaker_config: AtomicU32::new(0),
            has_speaker_config: AtomicBool::new(false),
            device_gen: AtomicU32::new(0),
            backing: Mutex::new(BackingDevice {
                ptr: (!real_ds8.is_null()).then_some(real_ds8),
                generation: 0,
            }),
            hotplug: Mutex::new(None),
        }
    }

    fn register_windows_hotplug_listener(self: &Arc<Self>) {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let owner = Arc::downgrade(self);
        // Host `IMMDeviceEnumerator` on a dedicated MTA thread whose `ComInitGuard` stays alive
        // for the full registration lifetime so COM objects are never used post-`CoUninitialize`
        // or released cross-apartment from arbitrary FFXI audio worker threads.
        let spawned = std::thread::Builder::new()
            .name("crystal-dsound-hotplug".into())
            .spawn(move || unsafe {
                let Ok(_com_guard) = ComInitGuard::init_mta() else {
                    return;
                };
                let Some(enumerator) =
                    co_create_instance(&CLSID_MM_DEVICE_ENUMERATOR, &IID_IMM_DEVICE_ENUMERATOR)
                else {
                    return;
                };
                let client = Box::into_raw(Box::new(DeviceNotifyClient {
                    vtbl: &NOTIFY_CLIENT_VTBL,
                    ref_count: AtomicU32::new(1),
                    owner,
                }));
                // IMMDeviceEnumerator::RegisterEndpointNotificationCallback (slot 6)
                if com_call!(enumerator, 6, (client.cast::<c_void>() => *mut c_void) -> i32) >= 0 {
                    let _ = stop_rx.recv();
                    // IMMDeviceEnumerator::UnregisterEndpointNotificationCallback (slot 7)
                    let _ =
                        com_call!(enumerator, 7, (client.cast::<c_void>() => *mut c_void) -> i32);
                }
                com_release(client.cast::<c_void>());
                com_release(enumerator);
            });
        if spawned.is_ok()
            && let Ok(mut guard) = self.hotplug.lock()
        {
            *guard = Some(HotplugRegistration { stop_tx });
        }
    }

    unsafe fn ensure_backing_for_gen(&self, target_gen: u32) -> Option<(OwnedComPtr, u32)> {
        let Ok(mut guard) = self.backing.lock() else {
            return None;
        };
        let latest_gen = self.device_gen.load(Ordering::Acquire).max(target_gen);
        if guard.generation >= latest_gen {
            return guard
                .ptr
                .map(|p| (unsafe { OwnedComPtr::clone_raw(p) }, guard.generation));
        }
        unsafe {
            if let Some(old) = guard.ptr.take() {
                com_release(old);
            }
            let mut fresh: *mut c_void = std::ptr::null_mut();
            if let Some(create_fn) = resolve_real_direct_sound_create8() {
                let guid_ptr = self
                    .device_guid
                    .as_ref()
                    .map_or(std::ptr::null(), |g| g as *const ComGuid);
                if create_fn(guid_ptr, &mut fresh, std::ptr::null_mut()) >= 0
                    && !fresh.is_null()
                {
                    if self.has_coop.load(Ordering::Acquire) {
                        let _ = com_call!(
                            fresh,
                            6,
                            (self.coop_hwnd.load(Ordering::Acquire) as *mut c_void => *mut c_void, self.coop_level.load(Ordering::Acquire) => u32) -> i32
                        );
                    }
                    if self.has_speaker_config.load(Ordering::Acquire) {
                        let _ = com_call!(
                            fresh,
                            9,
                            (self.speaker_config.load(Ordering::Acquire) => u32) -> i32
                        );
                    }
                    guard.ptr = Some(fresh);
                }
            }
            guard.generation = latest_gen;
            guard
                .ptr
                .map(|p| (OwnedComPtr::clone_raw(p), guard.generation))
        }
    }

    pub(crate) unsafe fn create_backing_buffer(
        &self,
        desc_flags: u32,
        buffer_bytes: u32,
        guid_3d: ComGuid,
        wave_format: &[u8],
        target_gen: u32,
    ) -> Option<(*mut c_void, u32)> {
        let (ds_guard, actual_gen) = unsafe { self.ensure_backing_for_gen(target_gen) }?;
        let ds = ds_guard.as_ptr();
        let is_primary = (desc_flags & DSBCAPS_PRIMARYBUFFER) != 0;
        let has_wfx = is_valid_copied_wave_format(wave_format);
        // `IDirectSound8::CreateSoundBuffer` rejects `DSBCAPS_PRIMARYBUFFER` unless
        // `dwBufferBytes == 0` and `lpwfxFormat == NULL`; primary format replays via `SetFormat`.
        let desc = DsBufferDesc {
            dw_size: std::mem::size_of::<DsBufferDesc>() as u32,
            dw_flags: desc_flags,
            dw_buffer_bytes: if is_primary { 0 } else { buffer_bytes },
            dw_reserved: 0,
            lpwfx_format: if !is_primary && has_wfx {
                wave_format.as_ptr().cast::<WaveFormatEx>()
            } else {
                std::ptr::null()
            },
            guid_3d_algorithm: guid_3d,
        };
        unsafe {
            let mut raw_buf: *mut c_void = std::ptr::null_mut();
            if com_call!(
                ds,
                3,
                (&desc as *const DsBufferDesc => *const DsBufferDesc, &mut raw_buf => *mut *mut c_void, std::ptr::null_mut() => *mut c_void) -> i32
            ) < 0
                || raw_buf.is_null()
            {
                return None;
            }
            let final_buf = upgrade_to_buf8(raw_buf);
            if is_primary && has_wfx {
                let _ = com_call!(
                    final_buf,
                    14,
                    (wave_format.as_ptr().cast::<WaveFormatEx>() => *const WaveFormatEx) -> i32
                );
            }
            Some((final_buf, actual_gen))
        }
    }
}

impl Drop for DirectSoundShared {
    fn drop(&mut self) {
        if let Ok(mut hp) = self.hotplug.lock() {
            drop(hp.take());
        }
        if let Ok(mut guard) = self.backing.lock()
            && let Some(ptr) = guard.ptr.take()
        {
            unsafe {
                com_release(ptr);
            }
        }
    }
}

// -------------------------------------------------------------------------
// IMMNotificationClient (Windows default-audio-endpoint hotplug watcher)
// -------------------------------------------------------------------------
#[repr(C)]
struct NotifyClientVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const ComGuid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    on_device_state_changed: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32,
    on_device_added: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    on_device_removed: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    on_default_device_changed: unsafe extern "system" fn(*mut c_void, u32, u32, *const u16) -> i32,
    on_property_value_changed: unsafe extern "system" fn(*mut c_void, *const u16, PropertyKey) -> i32,
}

#[repr(C)]
struct DeviceNotifyClient {
    vtbl: *const NotifyClientVtbl,
    ref_count: AtomicU32,
    owner: Weak<DirectSoundShared>,
}

static NOTIFY_CLIENT_VTBL: NotifyClientVtbl = NotifyClientVtbl {
    query_interface: notify_qi,
    add_ref: notify_add_ref,
    release: notify_release,
    on_device_state_changed: notify_state_changed,
    on_device_added: notify_added_or_removed,
    on_device_removed: notify_added_or_removed,
    on_default_device_changed: notify_default_changed,
    on_property_value_changed: notify_prop_changed,
};

impl_com_refcount!(DeviceNotifyClient, notify_add_ref, notify_release);

unsafe extern "system" fn notify_qi(
    this: *mut c_void,
    riid: *const ComGuid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_IMM_NOTIFICATION_CLIENT {
        let _ = unsafe { notify_add_ref(this) };
        unsafe {
            *ppv = this;
        }
        DS_OK
    } else {
        unsafe {
            *ppv = std::ptr::null_mut();
        }
        E_NOINTERFACE
    }
}

macro_rules! notify_noop_stub {
    ($name:ident, $($arg:ident : $ty:ty),* $(,)?) => {
        unsafe extern "system" fn $name(_this: *mut c_void, $($arg: $ty),*) -> i32 {
            DS_OK
        }
    };
}

notify_noop_stub!(notify_state_changed, _dev_id: *const u16, _new_state: u32);
notify_noop_stub!(notify_added_or_removed, _dev_id: *const u16);
notify_noop_stub!(notify_prop_changed, _dev_id: *const u16, _key: PropertyKey);

unsafe extern "system" fn notify_default_changed(
    this: *mut c_void,
    flow: u32,
    role: u32,
    _dev_id: *const u16,
) -> i32 {
    if flow == E_RENDER && (role == E_CONSOLE || role == E_MULTIMEDIA) {
        let obj = unsafe { &*(this as *const DeviceNotifyClient) };
        if let Some(shared) = obj.owner.upgrade() {
            shared.device_gen.fetch_add(1, Ordering::AcqRel);
            drop(shared);
            notify_audio_state_changed();
        }
    }
    DS_OK
}

// -------------------------------------------------------------------------
// IDirectSound8 proxy COM object (12 vtable slots)
// -------------------------------------------------------------------------
#[repr(C)]
struct DirectSound8Vtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const ComGuid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    create_sound_buffer:
        unsafe extern "system" fn(*mut c_void, *const DsBufferDesc, *mut *mut c_void, *mut c_void) -> i32,
    get_caps: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    duplicate_sound_buffer:
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    set_cooperative_level: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> i32,
    compact: unsafe extern "system" fn(*mut c_void) -> i32,
    get_speaker_config: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    set_speaker_config: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    initialize: unsafe extern "system" fn(*mut c_void, *const ComGuid) -> i32,
    verify_certification: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
}

#[repr(C)]
struct ProxyDirectSound8 {
    vtbl: *const DirectSound8Vtbl,
    ref_count: AtomicU32,
    shared: Arc<DirectSoundShared>,
}

static DIRECT_SOUND8_VTBL: DirectSound8Vtbl = DirectSound8Vtbl {
    query_interface: ds_qi,
    add_ref: ds_add_ref,
    release: ds_release,
    create_sound_buffer: ds_create_sound_buffer,
    get_caps: ds_get_caps,
    duplicate_sound_buffer: ds_duplicate_sound_buffer,
    set_cooperative_level: ds_set_cooperative_level,
    compact: ds_compact,
    get_speaker_config: ds_get_speaker_config,
    set_speaker_config: ds_set_speaker_config,
    initialize: ds_initialize,
    verify_certification: ds_verify_certification,
};

impl_com_refcount!(ProxyDirectSound8, ds_add_ref, ds_release);

unsafe extern "system" fn ds_qi(
    this: *mut c_void,
    riid: *const ComGuid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_IDIRECTSOUND || iid == IID_IDIRECTSOUND8 {
        let _ = unsafe { ds_add_ref(this) };
        unsafe {
            *ppv = this;
        }
        return DS_OK;
    }
    let obj = unsafe { &*(this as *const ProxyDirectSound8) };
    let generation = obj.shared.device_gen.load(Ordering::Acquire);
    if let Some((backing, _)) = unsafe { obj.shared.ensure_backing_for_gen(generation) } {
        return unsafe { com_qi(backing.as_ptr(), riid, ppv) };
    }
    unsafe {
        *ppv = std::ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn ds_create_sound_buffer(
    this: *mut c_void,
    desc: *const DsBufferDesc,
    pp_buf: *mut *mut c_void,
    _unk_outer: *mut c_void,
) -> i32 {
    if desc.is_null() || pp_buf.is_null() {
        return E_INVALIDARG;
    }
    let obj = unsafe { &*(this as *const ProxyDirectSound8) };
    let dw_size = unsafe { std::ptr::read_unaligned(&raw const (*desc).dw_size) } as usize;
    if dw_size < std::mem::offset_of!(DsBufferDesc, guid_3d_algorithm) {
        return E_INVALIDARG;
    }
    let dw_flags = unsafe { std::ptr::read_unaligned(&raw const (*desc).dw_flags) };
    let dw_buffer_bytes = unsafe { std::ptr::read_unaligned(&raw const (*desc).dw_buffer_bytes) };
    let lpwfx_format = unsafe { std::ptr::read_unaligned(&raw const (*desc).lpwfx_format) };
    let guid_3d = if dw_size >= std::mem::size_of::<DsBufferDesc>() {
        unsafe { std::ptr::read_unaligned(&raw const (*desc).guid_3d_algorithm) }
    } else {
        ComGuid::new(0, 0, 0, [0; 8])
    };
    let (wave_format, bits_per_sample, avg_bytes_per_sec) =
        unsafe { copy_wave_format(lpwfx_format, None) };
    let generation = obj.shared.device_gen.load(Ordering::Acquire);
    let (backing, actual_gen) = match unsafe {
        obj.shared.create_backing_buffer(
            dw_flags,
            dw_buffer_bytes,
            guid_3d,
            &wave_format,
            generation,
        )
    } {
        Some((b, actual)) => (Some(b), actual),
        None => (None, generation),
    };
    let meta = BufferMeta::from_parts(
        dw_flags,
        dw_buffer_bytes,
        guid_3d,
        wave_format,
        bits_per_sample,
        avg_bytes_per_sec,
    );
    unsafe {
        *pp_buf = wrap_backing_buffer(obj.shared.clone(), actual_gen, backing, meta);
    }
    DS_OK
}

unsafe extern "system" fn ds_duplicate_sound_buffer(
    this: *mut c_void,
    orig: *mut c_void,
    pp_dup: *mut *mut c_void,
) -> i32 {
    if orig.is_null() || pp_dup.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        *pp_dup = std::ptr::null_mut();
    }
    let obj = unsafe { &*(this as *const ProxyDirectSound8) };
    let generation = obj.shared.device_gen.load(Ordering::Acquire);
    let Some((backing, actual_gen)) = (unsafe { obj.shared.ensure_backing_for_gen(generation) })
    else {
        return E_FAIL;
    };
    let (held_orig, orig_meta) = match unsafe { inspect_our_proxy_buffer(orig) } {
        Ok(Some((owned, meta))) => (Some(owned), Some(meta)),
        Ok(None) => (None, None),
        Err(hr) => return hr,
    };
    let real_orig = held_orig.as_ref().map_or(orig, OwnedComPtr::as_ptr);
    let mut raw_dup: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        com_call!(
            backing.as_ptr(),
            5,
            (real_orig => *mut c_void, &mut raw_dup => *mut *mut c_void) -> i32
        )
    };
    drop(held_orig);
    if hr >= 0 && !raw_dup.is_null() {
        let final_buf = unsafe { upgrade_to_buf8(raw_dup) };
        let meta = orig_meta.unwrap_or_else(|| unsafe { BufferMeta::probe_raw_buffer(final_buf) });
        unsafe {
            *pp_dup = wrap_backing_buffer(obj.shared.clone(), actual_gen, Some(final_buf), meta);
        }
    }
    hr
}

macro_rules! ds_forward {
    ($name:ident, slot = $slot:expr, ($($arg:ident : $ty:ty),* $(,)?)) => {
        ds_forward!($name, slot = $slot, args = ($($arg: $ty),*), nonnull = [], pre = |_o| {}, fallback = |_o| { DS_OK });
    };
    (
        $name:ident, slot = $slot:expr,
        args = ($($arg:ident : $ty:ty),* $(,)?),
        nonnull = [$($nn:ident),* $(,)?],
        pre = |$obj_pre:ident| $pre:block,
        fallback = |$obj_fb:ident| $fb:block
    ) => {
        unsafe extern "system" fn $name(this: *mut c_void, $($arg: $ty),*) -> i32 {
            $(if $nn.is_null() { return E_INVALIDARG; })*
            let $obj_pre = unsafe { &*(this as *const ProxyDirectSound8) };
            $pre
            let generation = $obj_pre.shared.device_gen.load(Ordering::Acquire);
            if let Some((backing, _)) = unsafe { $obj_pre.shared.ensure_backing_for_gen(generation) }
            {
                return unsafe { com_call!(backing.as_ptr(), $slot, ($($arg => $ty),*) -> i32) };
            }
            let $obj_fb = $obj_pre;
            $fb
        }
    };
}

ds_forward!(ds_get_caps, slot = 4, (caps: *mut c_void));
ds_forward!(ds_set_cooperative_level, slot = 6, args = (hwnd: *mut c_void, level: u32), nonnull = [], pre = |o| {
    o.shared.coop_hwnd.store(hwnd as usize, Ordering::Release);
    o.shared.coop_level.store(level, Ordering::Release);
    o.shared.has_coop.store(true, Ordering::Release);
}, fallback = |_o| { DS_OK });
ds_forward!(ds_compact, slot = 7, ());
ds_forward!(ds_get_speaker_config, slot = 8, args = (cfg: *mut u32), nonnull = [cfg], pre = |_o| {}, fallback = |o| {
    unsafe { *cfg = o.shared.speaker_config.load(Ordering::Acquire); }
    DS_OK
});
ds_forward!(ds_set_speaker_config, slot = 9, args = (cfg: u32), nonnull = [], pre = |o| {
    o.shared.speaker_config.store(cfg, Ordering::Release);
    o.shared.has_speaker_config.store(true, Ordering::Release);
}, fallback = |_o| { DS_OK });
ds_forward!(ds_initialize, slot = 10, (guid: *const ComGuid));
ds_forward!(ds_verify_certification, slot = 11, args = (certified: *mut u32), nonnull = [certified], pre = |_o| {}, fallback = |_o| {
    unsafe { *certified = 0; } // DS_CERTIFIED
    DS_OK
});
