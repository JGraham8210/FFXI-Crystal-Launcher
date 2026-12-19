//! 32-bit x86 DirectInput8 IAT/vtable hooks driving synchronous Auto-Login key injection,
//! event-driven controller enumeration gating, and unfocused DirectInput gamepad blocking.

use super::*;
use crate::com_util::ComGuid;
use crate::d3d8::GfxRuntimeState;
use crate::iat::{is_readable_range, patch_iat_in_module, patch_vtable_slot};
use crate::layout::MenuPointers;
use crate::win32_util::x86::{GetSystemInfo, RawSystemInfo};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// `{6F1D2B60-D5A0-11CF-BFC7-444553540000}` — DirectInput `GUID_SysMouse`.
const GUID_SYS_MOUSE: ComGuid =
    ComGuid::new(0x6F1D_2B60, 0xD5A0, 0x11CF, [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00]);
/// `{6F1D2B61-D5A0-11CF-BFC7-444553540000}` — DirectInput `GUID_SysKeyboard`.
const GUID_SYS_KEYBOARD: ComGuid =
    ComGuid::new(0x6F1D_2B61, 0xD5A0, 0x11CF, [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00]);

const DI8_SLOT_CREATE_DEVICE: usize = 3; // +0x0C
const DI8_SLOT_ENUM_DEVICES: usize = 4; // +0x10
const DIDEV8_SLOT_GET_DEVICE_STATE: usize = 9; // +0x24
const DIDEV8_SLOT_GET_DEVICE_DATA: usize = 10; // +0x28
const DI8DEVCLASS_GAMECTRL: u32 = 4;
const DIEDFL_ATTACHEDONLY: u32 = 0x0000_0001;
const DIEDFL_FORCEFEEDBACK: u32 = 0x0000_0100;
const GAMECTRL_POLL_FLAGS_MASK: u32 = DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK;

pub use super::{notify_device_change, set_bypass_poll_gate, set_skip_gamepad_enum};

type FnDirectInput8Create = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const ComGuid,
    *mut *mut c_void,
    *mut c_void,
) -> i32;
type FnCreateDevice = unsafe extern "system" fn(
    *mut c_void,
    *const ComGuid,
    *mut *mut c_void,
    *mut c_void,
) -> i32;
type FnEnumDevices =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, *mut c_void, u32) -> i32;
type FnGetDeviceState = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;
type FnGetDeviceData =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, *mut u32, u32) -> i32;

static ORIG_DINPUT8_CREATE: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DEVICE: AtomicUsize = AtomicUsize::new(0);
static ORIG_ENUM_DEVICES: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_DEVICE_STATE: AtomicUsize = AtomicUsize::new(0);
static ORIG_GAMEPAD_GET_DEVICE_STATE: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_DEVICE_DATA: AtomicUsize = AtomicUsize::new(0);
static AUTO_LOGIN_ACTIVE: AtomicBool = AtomicBool::new(false);
static AUTO_LOGIN_STALLED: AtomicBool = AtomicBool::new(false);
static LOGWINDO_PTR_VA: AtomicUsize = AtomicUsize::new(0);
static MAX_USER_VA: OnceLock<usize> = OnceLock::new();

fn max_user_address() -> usize {
    *MAX_USER_VA.get_or_init(|| unsafe {
        let mut info: RawSystemInfo = std::mem::zeroed();
        GetSystemInfo(&mut info);
        let max = info.max_app_addr as usize;
        if max > 0x0001_0000 {
            max
        } else {
            0xFFFE_FFFF
        }
    })
}

/// True while Auto-Login timed out on a lobby screen and `logwindo` (in-game chat window)
/// has not yet opened manually.
pub fn is_stalled_outside_game() -> bool {
    if !AUTO_LOGIN_STALLED.load(Ordering::Acquire) {
        return false;
    }
    let log_va = LOGWINDO_PTR_VA.load(Ordering::Acquire);
    if log_va != 0 && unsafe { open_menu(log_va).is_some() } {
        // Player manually passed the modal and entered Vana'diel — clear the stall latch!
        AUTO_LOGIN_STALLED.store(false, Ordering::Release);
        return false;
    }
    true
}

struct ActiveDriver {
    machine: AutoLoginMachine,
    menus: MenuPointers,
    gfx: Arc<GfxRuntimeState>,
    emit_stage: Arc<dyn Fn(RuntimeStage) + Send + Sync>,
}

static DRIVER: Mutex<Option<ActiveDriver>> = Mutex::new(None);

/// RAII guard that disarms Auto-Login and unlocks Eco/0-GPU/Ghost if `GameStart` exits early.
pub struct AutoLoginGuard {
    gfx: Arc<GfxRuntimeState>,
}

impl Drop for AutoLoginGuard {
    fn drop(&mut self) {
        AUTO_LOGIN_ACTIVE.store(false, Ordering::Release);
        AUTO_LOGIN_STALLED.store(false, Ordering::Release);
        LOGWINDO_PTR_VA.store(0, Ordering::Release);
        self.gfx.eco.set_auto_login_active(false);
        if let Ok(mut guard) = DRIVER.lock() {
            *guard = None;
        }
    }
}

/// Arm hands-free Auto-Login for 1-based `target_slot` using resolved `FFXiMain` menu pointers.
pub fn arm(
    target_slot_1_based: u8,
    menus: MenuPointers,
    gfx: Arc<GfxRuntimeState>,
    emit_stage: Arc<dyn Fn(RuntimeStage) + Send + Sync>,
) -> AutoLoginGuard {
    LOGWINDO_PTR_VA.store(menus.logwindo, Ordering::Release);
    AUTO_LOGIN_STALLED.store(false, Ordering::Release);
    if let Ok(mut guard) = DRIVER.lock() {
        *guard = Some(ActiveDriver {
            machine: AutoLoginMachine::new(target_slot_1_based),
            menus,
            gfx: gfx.clone(),
            emit_stage,
        });
    }
    gfx.eco.set_auto_login_active(true);
    AUTO_LOGIN_ACTIVE.store(true, Ordering::Release);
    AutoLoginGuard { gfx }
}

/// Hook `DINPUT8.dll!DirectInput8Create` in `FFXiMain.dll`'s IAT.
pub unsafe fn install_in_module(module: *mut c_void) {
    unsafe {
        let replacement = hook_directinput8_create as *const c_void;
        if let Some(orig) =
            patch_iat_in_module(module, "DINPUT8.dll", "DirectInput8Create", replacement)
            && orig != replacement
        {
            crate::iat::store_orig_once(&ORIG_DINPUT8_CREATE, orig);
        }
    }
}

unsafe fn patch_di_slot(
    com_obj: *mut c_void,
    slot_idx: usize,
    replacement: *const c_void,
    orig_store: &AtomicUsize,
) {
    unsafe {
        patch_vtable_slot(com_obj, slot_idx, replacement, orig_store, |cur| {
            cur == replacement as usize
        });
    }
}

fn is_our_get_device_state_hook(addr: usize) -> bool {
    addr == hook_get_device_state as *const c_void as usize
        || addr == hook_gamepad_get_device_state as *const c_void as usize
}

unsafe extern "system" fn hook_directinput8_create(
    hinst: *mut c_void,
    dw_version: u32,
    riidltf: *const ComGuid,
    ppv_out: *mut *mut c_void,
    punk_outer: *mut c_void,
) -> i32 {
    let orig = ORIG_DINPUT8_CREATE.load(Ordering::Relaxed);
    if orig == 0 {
        return -2147467259; // E_FAIL
    }
    unsafe {
        let f: FnDirectInput8Create = std::mem::transmute(orig);
        let hr = f(hinst, dw_version, riidltf, ppv_out, punk_outer);
        if hr >= 0 && !ppv_out.is_null() && !(*ppv_out).is_null() {
            patch_di_slot(
                *ppv_out,
                DI8_SLOT_CREATE_DEVICE,
                hook_create_device as *const c_void,
                &ORIG_CREATE_DEVICE,
            );
            patch_di_slot(
                *ppv_out,
                DI8_SLOT_ENUM_DEVICES,
                hook_enum_devices as *const c_void,
                &ORIG_ENUM_DEVICES,
            );
        }
        hr
    }
}

unsafe extern "system" fn hook_enum_devices(
    this: *mut c_void,
    dw_dev_type: u32,
    lp_callback: *mut c_void,
    pv_ref: *mut c_void,
    dw_flags: u32,
) -> i32 {
    if dw_dev_type == DI8DEVCLASS_GAMECTRL
        && (dw_flags & !GAMECTRL_POLL_FLAGS_MASK) == 0
        && !lp_callback.is_null()
        && !should_allow_gamepad_enum()
    {
        return 0; // DI_OK (0 controllers found)
    }
    let orig = ORIG_ENUM_DEVICES.load(Ordering::Relaxed);
    if orig == 0 {
        return -2147467259; // E_FAIL
    }
    unsafe {
        let f: FnEnumDevices = std::mem::transmute(orig);
        f(this, dw_dev_type, lp_callback, pv_ref, dw_flags)
    }
}

unsafe extern "system" fn hook_create_device(
    this: *mut c_void,
    rguid: *const ComGuid,
    lplp_dev: *mut *mut c_void,
    punk_outer: *mut c_void,
) -> i32 {
    let orig = ORIG_CREATE_DEVICE.load(Ordering::Relaxed);
    if orig == 0 {
        return -2147467259;
    }
    unsafe {
        let f: FnCreateDevice = std::mem::transmute(orig);
        let hr = f(this, rguid, lplp_dev, punk_outer);
        if hr >= 0 && !rguid.is_null() && !lplp_dev.is_null() && !(*lplp_dev).is_null() {
            let guid = *rguid;
            let dev = *lplp_dev;
            if guid == GUID_SYS_KEYBOARD {
                patch_vtable_slot(
                    dev,
                    DIDEV8_SLOT_GET_DEVICE_STATE,
                    hook_get_device_state as *const c_void,
                    &ORIG_GET_DEVICE_STATE,
                    is_our_get_device_state_hook,
                );
                patch_di_slot(
                    dev,
                    DIDEV8_SLOT_GET_DEVICE_DATA,
                    hook_get_device_data as *const c_void,
                    &ORIG_GET_DEVICE_DATA,
                );
            } else if guid != GUID_SYS_MOUSE {
                // DirectInput gamepad/joystick device: hook `GetDeviceState` so
                // `block_unfocused_pad` neutralizes `DIJOYSTATE`/`DIJOYSTATE2` when unfocused.
                patch_vtable_slot(
                    dev,
                    DIDEV8_SLOT_GET_DEVICE_STATE,
                    hook_gamepad_get_device_state as *const c_void,
                    &ORIG_GAMEPAD_GET_DEVICE_STATE,
                    is_our_get_device_state_hook,
                );
            }
        }
        hr
    }
}

/// Validate a 32-bit `/LARGEADDRESSAWARE` user-mode pointer (`0x0001_0000..lpMaximumApplicationAddress`)
/// and verify `[addr, addr + byte_len)` is backed by committed readable pages via `VirtualQuery`.
#[inline]
unsafe fn valid_readable_ptr(addr: usize, byte_len: usize) -> bool {
    let max_va = max_user_address();
    (0x0001_0000..=max_va).contains(&addr)
        && (addr & 0x1) == 0
        && addr.checked_add(byte_len).is_some_and(|end| end <= max_va + 1)
        && unsafe { is_readable_range(addr as *const u8, byte_len) }
}

#[inline]
unsafe fn read_checked_usize(addr: usize) -> Option<usize> {
    unsafe { valid_readable_ptr(addr, 4).then(|| (addr as *const usize).read_unaligned()) }
}

/// Check if a `CTkMenuCtrl` global pointer holds a live, non-closing menu
/// (`obj != NULL && *(obj + 8) != NULL && *(prim + 16) != 14 && *(prim + 110) == 0`).
/// Returns `(obj_addr, prim_addr)`.
unsafe fn open_menu(global_ptr_va: usize) -> Option<(usize, usize)> {
    unsafe {
        let obj = read_checked_usize(global_ptr_va)?;
        let prim = read_checked_usize(obj.checked_add(8)?)?;
        if !valid_readable_ptr(prim, 111) {
            return None;
        }
        let state = (prim.checked_add(16)? as *const u32).read_unaligned();
        let closing = *(prim.checked_add(110)? as *const u8);
        is_menu_primitive_open(state, closing).then_some((obj, prim))
    }
}

/// Read the live 0-based menu cursor from `CTkMenuPrimitive` (`*(u16*)(prim + 76) - 1`).
unsafe fn read_cursor(prim: usize) -> u8 {
    unsafe {
        prim.checked_add(76)
            .filter(|&a| valid_readable_ptr(a, 2))
            .map_or(0, |a| decode_menu_cursor((a as *const u16).read_unaligned()))
    }
}

/// Read the displayed character slot count from `dbnamese` (`FFXiMain` `sub_1023F1C0`):
/// checks both active count `*(obj + 36)` and the 16 occupied row flags `*(obj + 176*i + 104)`.
unsafe fn read_dbnamese_total(obj: usize) -> u8 {
    const SLOT_STRIDE: usize = 176;
    const SLOT_OCCUPIED_OFF: usize = 104;
    let active_count = obj
        .checked_add(36)
        .and_then(|a| unsafe { read_checked_usize(a) })
        .unwrap_or(0) as u32;
    let mut occupied = [false; 16];
    for (slot, flag) in occupied.iter_mut().enumerate() {
        let Some(addr) = obj.checked_add(slot * SLOT_STRIDE + SLOT_OCCUPIED_OFF) else {
            break;
        };
        let Some(val) = (unsafe { read_checked_usize(addr) }) else {
            break;
        };
        *flag = val != 0;
    }
    resolve_dbnamese_total(active_count, &occupied)
}

/// Inspect `FFXiMain`'s live menu stack in strict top-most z-order priority.
unsafe fn read_screen(menus: &MenuPointers) -> Screen {
    unsafe {
        if open_menu(menus.logwindo).is_some() {
            return Screen::InGame;
        }
        if open_menu(menus.ok_dialog).is_some() {
            return Screen::StillLoggedInDialog;
        }
        if let Some((_, prim)) = open_menu(menus.ptc6yesn) {
            return Screen::Confirm { cursor: read_cursor(prim) };
        }
        if let Some((_, prim)) = open_menu(menus.ptc8lice) {
            return Screen::License { cursor: read_cursor(prim) };
        }
        if let Some((obj, prim)) = open_menu(menus.dbnamese) {
            return Screen::Characters {
                cursor: read_cursor(prim),
                total: read_dbnamese_total(obj),
            };
        }
        if let Some((_, prim)) = open_menu(menus.loby2win) {
            return Screen::Lobby { cursor: read_cursor(prim) };
        }
        Screen::Loading
    }
}

unsafe fn dispatch_get_device_state(
    orig: usize,
    this: *mut c_void,
    cb_data: u32,
    lpv_data: *mut c_void,
) -> i32 {
    if orig == 0 {
        return -2147467259;
    }
    unsafe {
        let f: FnGetDeviceState = std::mem::transmute(orig);
        let mut hr = f(this, cb_data, lpv_data);

        // DirectInput gamepad (`DIJOYSTATE` = 80 B, `DIJOYSTATE2` = 272 B): neutralize buffer
        // (including centered `rgdwPOV = 0xFFFF_FFFF`) when unfocused and `block_unfocused_pad` is set.
        if hr >= 0
            && (cb_data == DIJOYSTATE_BYTES || cb_data == DIJOYSTATE2_BYTES)
            && !lpv_data.is_null()
        {
            if let Some(ctx) = crate::com::hook_context()
                && ctx.block_unfocused_pad.load(Ordering::Relaxed)
                && !crate::com::is_pad_input_focused(ctx)
            {
                let buf = std::slice::from_raw_parts_mut(lpv_data as *mut u8, cb_data as usize);
                neutralize_dinput_joy_state(buf);
            }
            return hr;
        }

        if !AUTO_LOGIN_ACTIVE.load(Ordering::Acquire) || cb_data != 256 || lpv_data.is_null() {
            return hr;
        }

        // Any non-`DI_OK` return (`DIERR_INPUTLOST`, `DIERR_NOTACQUIRED`, or `S_FALSE`) must
        // zero the 256-byte key state table and normalize to `DI_OK` while Auto-Login drives taps.
        if hr != 0 {
            std::ptr::write_bytes(lpv_data as *mut u8, 0, 256);
            hr = 0;
        }

        let mut injected_key = None;
        let mut stage_out = None;
        let mut stage_cb: Option<Arc<dyn Fn(RuntimeStage) + Send + Sync>> = None;

        if let Ok(mut guard) = DRIVER.try_lock()
            && let Some(drv) = guard.as_mut()
        {
            let screen = read_screen(&drv.menus);
            let (key, stage) = drv.machine.on_frame(screen);
            injected_key = key;
            stage_out = stage;
            if stage_out.is_some() {
                stage_cb = Some(drv.emit_stage.clone());
            }
            if !drv.machine.is_active() {
                if drv.machine.timed_out() {
                    AUTO_LOGIN_STALLED.store(true, Ordering::Release);
                }
                AUTO_LOGIN_ACTIVE.store(false, Ordering::Release);
                drv.gfx.eco.set_auto_login_active(false);
            }
        }

        if let (Some(cb), Some(stage)) = (stage_cb, stage_out) {
            cb(stage);
        }
        if let Some(key) = injected_key {
            let buf = std::slice::from_raw_parts_mut(lpv_data as *mut u8, 256);
            buf[key.dik_code()] = 0x80;
        }

        hr
    }
}

unsafe extern "system" fn hook_get_device_state(
    this: *mut c_void,
    cb_data: u32,
    lpv_data: *mut c_void,
) -> i32 {
    unsafe { dispatch_get_device_state(ORIG_GET_DEVICE_STATE.load(Ordering::Relaxed), this, cb_data, lpv_data) }
}

unsafe extern "system" fn hook_gamepad_get_device_state(
    this: *mut c_void,
    cb_data: u32,
    lpv_data: *mut c_void,
) -> i32 {
    unsafe {
        dispatch_get_device_state(
            ORIG_GAMEPAD_GET_DEVICE_STATE.load(Ordering::Relaxed),
            this,
            cb_data,
            lpv_data,
        )
    }
}

unsafe extern "system" fn hook_get_device_data(
    this: *mut c_void,
    cb_object_data: u32,
    rgdod: *mut c_void,
    pdw_in_out: *mut u32,
    dw_flags: u32,
) -> i32 {
    let orig = ORIG_GET_DEVICE_DATA.load(Ordering::Relaxed);
    if orig == 0 {
        return -2147467259;
    }
    unsafe {
        let f: FnGetDeviceData = std::mem::transmute(orig);
        let hr = f(this, cb_object_data, rgdod, pdw_in_out, dw_flags);
        if hr != 0 && AUTO_LOGIN_ACTIVE.load(Ordering::Acquire) {
            if !pdw_in_out.is_null() {
                pdw_in_out.write_unaligned(0);
            }
            return 0; // Suppress unfocused device-teardown / S_FALSE overflow churn while Auto-Login drives input.
        }
        hr
    }
}
