//! 32-bit x86 XInput IAT (ILT ordinal `#2`/`#3`, target, and name) and `FFXiMain.dll!GetProcAddress`
//! hooks enforcing live foreground ownership, full 16-byte `XINPUT_STATE` zeroing, Bluetooth slot
//! failover, latched hotkey button filtering, and single-stop unfocused rumble suppression.

use crate::com::{hook_context, is_pad_input_focused, poll_xinput_with_failover};
use crate::iat::{
    patch_iat_by_ordinal_in_module, patch_iat_by_target_in_module, patch_iat_in_module,
    store_orig_once,
};
use crate::input::{
    classify_xinput_proc_lookup, filter_xinput_rumble, resolve_xinput_rumble_slot, XInputProcKind,
};
use crate::win32_util::starts_with_ignore_ascii_case;
use crate::win32_util::win::{module_from_address, module_path_and_basename};
use crate::win32_util::x86::resolve_originals;
use std::cell::Cell;
use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

type FnGetProcAddress = unsafe extern "system" fn(*mut c_void, *const u8) -> usize;
type FnXInputGetState = unsafe extern "system" fn(u32, *mut XInputState) -> u32;
type FnXInputGetStateC = unsafe extern "C" fn(u32, *mut XInputState) -> u32;
type FnXInputSetState = unsafe extern "system" fn(u32, *mut XInputVibration) -> u32;
type FnXInputSetStateC = unsafe extern "C" fn(u32, *mut XInputVibration) -> u32;

const XINPUT_ERROR_SUCCESS: u32 = 0;
const XINPUT_ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

#[repr(C)]
struct XInputGamepad {
    w_buttons: u16,
    b_left_trigger: u8,
    b_right_trigger: u8,
    s_thumb_lx: i16,
    s_thumb_ly: i16,
    s_thumb_rx: i16,
    s_thumb_ry: i16,
}

#[repr(C)]
struct XInputState {
    dw_packet_number: u32,
    gamepad: XInputGamepad,
}

#[repr(C)]
struct XInputVibration {
    w_left_motor_speed: u16,
    w_right_motor_speed: u16,
}

const _: () = assert!(std::mem::size_of::<XInputState>() == 16);
const _: () = assert!(std::mem::size_of::<XInputVibration>() == 4);

static ORIG_GET_PROC_ADDRESS: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_1_3: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_1_4: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_9_1_0: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_SET_1_3: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_SET_1_4: AtomicUsize = AtomicUsize::new(0);
static ORIG_XINPUT_SET_9_1_0: AtomicUsize = AtomicUsize::new(0);
static ORIG_GPA_XINPUT: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

pub static ACTIVE_XINPUT_SLOT: AtomicU8 = AtomicU8::new(u8::MAX);
pub static XINPUT_RUMBLING: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IN_XINPUT_GET_FILTER: Cell<bool> = const { Cell::new(false) };
    static IN_XINPUT_SET_FILTER: Cell<bool> = const { Cell::new(false) };
}

pub(crate) unsafe fn ensure_get_proc_address_original() {
    unsafe {
        resolve_originals(
            c"KERNELBASE.dll",
            c"KERNEL32.dll",
            &[(c"GetProcAddress", &ORIG_GET_PROC_ADDRESS)],
        );
    }
}

#[inline]
fn store_xinput_orig(slot: &AtomicUsize, orig: *const c_void, hook_fn: *const c_void) {
    let addr = orig as usize;
    if addr != 0 && orig != hook_fn && slot.load(Ordering::Acquire) != addr {
        slot.store(addr, Ordering::Release);
    }
}

/// Clear cached XInput original pointers whose owning DLL has been unloaded (either directly via
/// `FreeLibrary` or transitively when `xinputdll.dll` / `FFXiMain.dll` unloads), so reloading at
/// a new ASLR base never calls through a stale unmapped pointer.
pub(crate) unsafe fn on_module_unloaded() {
    unsafe {
        let clear_if = |slot: &AtomicUsize, dll_absent: bool| {
            let addr = slot.load(Ordering::Acquire);
            if addr != 0 && (dll_absent || module_from_address(addr).is_null()) {
                let _ = slot.compare_exchange(addr, 0, Ordering::AcqRel, Ordering::Acquire);
            }
        };
        for (c_dll, get_slot, set_slot) in [
            (c"XINPUT1_3.dll", &ORIG_XINPUT_1_3, &ORIG_XINPUT_SET_1_3),
            (c"XINPUT1_4.dll", &ORIG_XINPUT_1_4, &ORIG_XINPUT_SET_1_4),
            (c"XINPUT9_1_0.dll", &ORIG_XINPUT_9_1_0, &ORIG_XINPUT_SET_9_1_0),
        ] {
            let absent = GetModuleHandleA(c_dll.as_ptr().cast()).is_null();
            clear_if(get_slot, absent);
            clear_if(set_slot, absent);
        }
        for slot in &ORIG_GPA_XINPUT {
            clear_if(slot, false);
        }
    }
}

/// Patch `XInputGetState` (`#2`) and `XInputSetState` (`#3`) across `XINPUT1_3.dll`,
/// `XINPUT1_4.dll`, and `XINPUT9_1_0.dll` by ILT ordinal (catching `xinputdll.dll` even if
/// another hook altered its IAT slot), resolved target address, and ASCII import name.
pub(crate) unsafe fn install_xinput_hooks_in_module(module: *mut c_void) {
    struct XInputIatTarget {
        dll_name: &'static str,
        c_dll: &'static CStr,
        has_ordinals: bool,
        get_hook: *const c_void,
        get_slot: &'static AtomicUsize,
        set_hook: *const c_void,
        set_slot: &'static AtomicUsize,
    }

    let targets = [
        XInputIatTarget {
            dll_name: "XINPUT1_3.dll",
            c_dll: c"XINPUT1_3.dll",
            has_ordinals: true,
            get_hook: hook_xinput_get_state_13 as *const c_void,
            get_slot: &ORIG_XINPUT_1_3,
            set_hook: hook_xinput_set_state_13 as *const c_void,
            set_slot: &ORIG_XINPUT_SET_1_3,
        },
        XInputIatTarget {
            dll_name: "XINPUT1_4.dll",
            c_dll: c"XINPUT1_4.dll",
            has_ordinals: true,
            get_hook: hook_xinput_get_state_14 as *const c_void,
            get_slot: &ORIG_XINPUT_1_4,
            set_hook: hook_xinput_set_state_14 as *const c_void,
            set_slot: &ORIG_XINPUT_SET_1_4,
        },
        XInputIatTarget {
            dll_name: "XINPUT9_1_0.dll",
            c_dll: c"XINPUT9_1_0.dll",
            has_ordinals: false,
            get_hook: hook_xinput_get_state_910 as *const c_void,
            get_slot: &ORIG_XINPUT_9_1_0,
            set_hook: hook_xinput_set_state_910 as *const c_void,
            set_slot: &ORIG_XINPUT_SET_9_1_0,
        },
    ];

    unsafe {
        for t in &targets {
            let xmod = GetModuleHandleA(t.c_dll.as_ptr().cast());
            let entries: [(&str, &CStr, Option<u16>, *const c_void, &AtomicUsize); 2] = [
                ("XInputGetState", c"XInputGetState", t.has_ordinals.then_some(2), t.get_hook, t.get_slot),
                ("XInputSetState", c"XInputSetState", t.has_ordinals.then_some(3), t.set_hook, t.set_slot),
            ];
            for (fn_name, c_fn, ord_opt, hook_fn, slot) in entries {
                let proc_ptr = if !xmod.is_null() {
                    GetProcAddress(xmod, c_fn.as_ptr().cast())
                        .or_else(|| {
                            ord_opt.and_then(|o| GetProcAddress(xmod, o as usize as *const u8))
                        })
                        .map(|p| p as *const c_void)
                } else {
                    None
                };
                // Pre-seed before writing the IAT slot if the cached target is unset or unmapped,
                // avoiding any transient null/stale call window without clobbering a live shim.
                if let Some(p_ptr) = proc_ptr
                    && p_ptr != hook_fn
                {
                    let cur = slot.load(Ordering::Acquire);
                    if cur == 0 || module_from_address(cur).is_null() {
                        slot.store(p_ptr as usize, Ordering::Release);
                    }
                }
                if let Some(ord) = ord_opt
                    && let Some(orig) = patch_iat_by_ordinal_in_module(module, t.dll_name, ord, hook_fn)
                {
                    store_xinput_orig(slot, orig, hook_fn);
                }
                if let Some(p_ptr) = proc_ptr
                    && let Some(orig) =
                        patch_iat_by_target_in_module(module, t.dll_name, p_ptr, hook_fn)
                {
                    store_xinput_orig(slot, orig, hook_fn);
                }
                if let Some(orig) = patch_iat_in_module(module, t.dll_name, fn_name, hook_fn) {
                    store_xinput_orig(slot, orig, hook_fn);
                }
            }
        }
    }
}

/// Hook `FFXiMain.dll`'s `KERNEL32.dll!GetProcAddress` IAT slot so dynamic lookups of
/// `XInputGetState_`, `XInputSetState_` (cdecl exports of `xinputdll.dll`), `XInputGetState`,
/// `XInputSetState`, and ordinal `100` (`XInputGetStateEx`) always return our wrappers.
pub(crate) unsafe fn install_ffximain_get_proc_address_hook(module: *mut c_void) {
    unsafe {
        if !module_path_and_basename(module)
            .is_some_and(|(_, base)| starts_with_ignore_ascii_case(&base, "ffximain"))
        {
            return;
        }
        ensure_get_proc_address_original();
        let replacement = hook_get_proc_address as *const c_void;
        for dll in ["KERNEL32.dll", "api-ms-win-core-libraryloader-l1-2-0.dll"] {
            if let Some(orig) = patch_iat_in_module(module, dll, "GetProcAddress", replacement)
                && orig != replacement
            {
                store_orig_once(&ORIG_GET_PROC_ADDRESS, orig);
            }
        }
    }
}

fn gpa_wrapper_addr(kind: XInputProcKind) -> usize {
    match kind {
        XInputProcKind::GetStateC => hook_gpa_xinput_get_state_c as *const () as usize,
        XInputProcKind::SetStateC => hook_gpa_xinput_set_state_c as *const () as usize,
        XInputProcKind::GetStateStd => hook_gpa_xinput_get_state_std as *const () as usize,
        XInputProcKind::SetStateStd => hook_gpa_xinput_set_state_std as *const () as usize,
        XInputProcKind::GetStateExStd => hook_gpa_xinput_get_state_ex_std as *const () as usize,
    }
}

unsafe extern "system" fn hook_get_proc_address(module: *mut c_void, proc_name: *const u8) -> usize {
    let orig = ORIG_GET_PROC_ADDRESS.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    unsafe {
        let f: FnGetProcAddress = std::mem::transmute(orig);
        let found = f(module, proc_name);
        if found == 0 || proc_name.is_null() {
            return found;
        }
        let lookup = if (proc_name as usize) >> 16 == 0 {
            Err((proc_name as usize) as u16)
        } else {
            Ok(CStr::from_ptr(proc_name as *const i8).to_bytes())
        };
        if classify_xinput_proc_lookup("xinput", lookup).is_none() {
            return found;
        }
        let saved_err = GetLastError();
        let kind = module_path_and_basename(module)
            .and_then(|(_, base)| classify_xinput_proc_lookup(&base, lookup));
        SetLastError(saved_err);
        if let Some(kind) = kind {
            let wrap = gpa_wrapper_addr(kind);
            if found != wrap {
                ORIG_GPA_XINPUT[kind as usize].store(found, Ordering::Release);
            }
            return wrap;
        }
        found
    }
}

unsafe fn filter_xinput_get_with(
    user_index: u32,
    state: *mut XInputState,
    mut call_raw: impl FnMut(u32, *mut XInputState) -> u32,
) -> u32 {
    if state.is_null() {
        return call_raw(user_index, state);
    }
    if IN_XINPUT_GET_FILTER.with(|c| c.replace(true)) {
        return call_raw(user_index, state);
    }
    struct GetFilterGuard;
    impl Drop for GetFilterGuard {
        fn drop(&mut self) {
            IN_XINPUT_GET_FILTER.with(|c| c.set(false));
        }
    }
    let _guard = GetFilterGuard;

    unsafe {
        let raw_cached = ACTIVE_XINPUT_SLOT.load(Ordering::Relaxed);
        let cached_slot = (raw_cached < 4).then_some(raw_cached as u32);
        let (res, active_slot, next_cached) =
            poll_xinput_with_failover(user_index, cached_slot, |slot| call_raw(slot, state));
        ACTIVE_XINPUT_SLOT.store(
            next_cached.map_or(u8::MAX, |s| s as u8),
            Ordering::Relaxed,
        );
        if res == XINPUT_ERROR_SUCCESS
            && let Some(ctx) = hook_context()
        {
            let block_all =
                ctx.block_unfocused_pad.load(Ordering::Relaxed) && !is_pad_input_focused(ctx);
            let (out_buttons, out_lt, out_rt) = ctx.pad_filter.filter_xinput_gamepad(
                active_slot as usize,
                (*state).gamepad.w_buttons,
                (*state).gamepad.b_left_trigger,
                (*state).gamepad.b_right_trigger,
                block_all,
            );
            if block_all {
                // Zero all 16 bytes of `XINPUT_STATE` (including `dw_packet_number`).
                std::ptr::write_bytes(state as *mut u8, 0, std::mem::size_of::<XInputState>());
            } else {
                (*state).gamepad.w_buttons = out_buttons;
                (*state).gamepad.b_left_trigger = out_lt;
                (*state).gamepad.b_right_trigger = out_rt;
            }
        }
        res
    }
}

unsafe fn filter_xinput_set_with(
    user_index: u32,
    vibration: *mut XInputVibration,
    mut call_raw: impl FnMut(u32, *mut XInputVibration) -> u32,
) -> u32 {
    if IN_XINPUT_SET_FILTER.with(|c| c.replace(true)) {
        return call_raw(user_index, vibration);
    }
    struct SetFilterGuard;
    impl Drop for SetFilterGuard {
        fn drop(&mut self) {
            IN_XINPUT_SET_FILTER.with(|c| c.set(false));
        }
    }
    let _guard = SetFilterGuard;

    let target_slot =
        resolve_xinput_rumble_slot(user_index, ACTIVE_XINPUT_SLOT.load(Ordering::Relaxed));
    let block_unfocused = hook_context()
        .is_some_and(|ctx| ctx.block_unfocused_pad.load(Ordering::Relaxed) && !is_pad_input_focused(ctx));
    if !block_unfocused && vibration.is_null() {
        XINPUT_RUMBLING.store(false, Ordering::Release);
        return call_raw(target_slot, vibration);
    }
    let vib_opt = (!vibration.is_null()).then(|| unsafe {
        [(*vibration).w_left_motor_speed, (*vibration).w_right_motor_speed]
    });
    filter_xinput_rumble(vib_opt, block_unfocused, &XINPUT_RUMBLING, |speeds| {
        let mut vib = XInputVibration {
            w_left_motor_speed: speeds[0],
            w_right_motor_speed: speeds[1],
        };
        call_raw(target_slot, &mut vib)
    })
}

unsafe fn filter_xinput_call(orig: usize, user_index: u32, state: *mut XInputState) -> u32 {
    if orig == 0 {
        return XINPUT_ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        let f: FnXInputGetState = std::mem::transmute(orig);
        filter_xinput_get_with(user_index, state, |slot, st| f(slot, st))
    }
}

unsafe fn filter_xinput_set_call(orig: usize, user_index: u32, vib: *mut XInputVibration) -> u32 {
    if orig == 0 {
        return XINPUT_ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        let f: FnXInputSetState = std::mem::transmute(orig);
        filter_xinput_set_with(user_index, vib, |slot, v| f(slot, v))
    }
}

unsafe extern "C" fn hook_gpa_xinput_get_state_c(user_index: u32, state: *mut XInputState) -> u32 {
    let orig = ORIG_GPA_XINPUT[XInputProcKind::GetStateC as usize].load(Ordering::Acquire);
    if orig == 0 {
        return XINPUT_ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        let f: FnXInputGetStateC = std::mem::transmute(orig);
        filter_xinput_get_with(user_index, state, |slot, st| f(slot, st))
    }
}

unsafe extern "C" fn hook_gpa_xinput_set_state_c(
    user_index: u32,
    vib: *mut XInputVibration,
) -> u32 {
    let orig = ORIG_GPA_XINPUT[XInputProcKind::SetStateC as usize].load(Ordering::Acquire);
    if orig == 0 {
        return XINPUT_ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        let f: FnXInputSetStateC = std::mem::transmute(orig);
        filter_xinput_set_with(user_index, vib, |slot, v| f(slot, v))
    }
}

unsafe extern "system" fn hook_gpa_xinput_get_state_std(
    user_index: u32,
    state: *mut XInputState,
) -> u32 {
    let orig = ORIG_GPA_XINPUT[XInputProcKind::GetStateStd as usize].load(Ordering::Acquire);
    unsafe { filter_xinput_call(orig, user_index, state) }
}

unsafe extern "system" fn hook_gpa_xinput_set_state_std(
    user_index: u32,
    vib: *mut XInputVibration,
) -> u32 {
    let orig = ORIG_GPA_XINPUT[XInputProcKind::SetStateStd as usize].load(Ordering::Acquire);
    unsafe { filter_xinput_set_call(orig, user_index, vib) }
}

unsafe extern "system" fn hook_gpa_xinput_get_state_ex_std(
    user_index: u32,
    state: *mut XInputState,
) -> u32 {
    let orig = ORIG_GPA_XINPUT[XInputProcKind::GetStateExStd as usize].load(Ordering::Acquire);
    unsafe { filter_xinput_call(orig, user_index, state) }
}

macro_rules! xinput_hook {
    ($get_fn:ident, $get_orig:ident, $set_fn:ident, $set_orig:ident) => {
        unsafe extern "system" fn $get_fn(user_index: u32, state: *mut XInputState) -> u32 {
            unsafe { filter_xinput_call($get_orig.load(Ordering::Acquire), user_index, state) }
        }
        unsafe extern "system" fn $set_fn(user_index: u32, vib: *mut XInputVibration) -> u32 {
            unsafe { filter_xinput_set_call($set_orig.load(Ordering::Acquire), user_index, vib) }
        }
    };
}

xinput_hook!(hook_xinput_get_state_13, ORIG_XINPUT_1_3, hook_xinput_set_state_13, ORIG_XINPUT_SET_1_3);
xinput_hook!(hook_xinput_get_state_14, ORIG_XINPUT_1_4, hook_xinput_set_state_14, ORIG_XINPUT_SET_1_4);
xinput_hook!(hook_xinput_get_state_910, ORIG_XINPUT_9_1_0, hook_xinput_set_state_910, ORIG_XINPUT_SET_9_1_0);
