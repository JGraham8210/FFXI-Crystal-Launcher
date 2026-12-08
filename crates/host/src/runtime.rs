//! Frame-counted hands-free Auto-Login state machine + synchronous DirectInput8 keyboard injector.
//!
//! Runs directly on `FFXiMain.dll`'s own game thread inside `IDirectInputDevice8A::GetDeviceState`
//! (with `GetDeviceData` error/overflow suppression while active) so background / unfocused multibox
//! windows log straight into Vana'diel without stealing OS focus, sending global `SendInput`, or
//! spawning polling threads.

use crystal_ipc::RuntimeStage;

/// Discrete key inputs injected synchronously on `FFXiMain`'s main thread inside `PollInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKey {
    Enter,
    Up,
    Down,
}

impl GameKey {
    /// DirectInput scan code (`DIK_*`) matching `FFXiMain.dll`'s 256-byte `GetDeviceState` table.
    pub const fn dik_code(self) -> usize {
        match self {
            Self::Enter => 0x1C, // DIK_RETURN
            Self::Up => 0xC8,    // DIK_UP
            Self::Down => 0xD0,  // DIK_DOWN
        }
    }
}

/// Snapshot of `FFXiMain` menu/game state read deterministically on the game thread once per frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Loading,
    Lobby { cursor: u8 },
    Characters { cursor: u8, total: u8 },
    Confirm { cursor: u8 },
    StillLoggedInDialog,
    InGame,
}

/// Single-frame, frame-counted Auto-Login state machine (zero background polling threads, zero wall-clock guesses).
#[derive(Debug)]
pub struct AutoLoginMachine {
    target_slot: u8,
    done: bool,
    timed_out: bool,
    cooldown_frames: u32,
    same_screen_frames: u32,
    total_frames: u32,
    last_screen: Screen,
    retry_attempts: u32,
}

impl AutoLoginMachine {
    /// Minimum rendered frames between key presses so 6-box ReShade startup never drops or doubles a tap.
    const TAP_COOLDOWN_FRAMES: u32 = 8;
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

    /// True when the machine disarmed via `MAX_STALLED_FRAMES` / `MAX_TOTAL_FRAMES` without
    /// reaching `Screen::InGame`.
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
                Screen::Lobby { .. } => Some(RuntimeStage::Lobby),
                Screen::Characters { cursor, total } => Some(RuntimeStage::Characters {
                    slot: cursor + 1,
                    total,
                }),
                Screen::Confirm { .. } => Some(RuntimeStage::Confirm),
                Screen::StillLoggedInDialog => {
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

        let key = match screen {
            Screen::Lobby { cursor } => {
                if cursor != 0 {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Up)
                } else if self.same_screen_frames == 2
                    || self.same_screen_frames.is_multiple_of(Self::REPRESS_WAIT_FRAMES)
                {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Enter)
                } else {
                    None
                }
            }
            Screen::Characters { cursor, total } => {
                let target = self.target_slot.min(total.saturating_sub(1));
                if cursor < target {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Down)
                } else if cursor > target {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Up)
                } else if self.same_screen_frames == 2
                    || self.same_screen_frames.is_multiple_of(Self::REPRESS_WAIT_FRAMES)
                {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Enter)
                } else {
                    None
                }
            }
            Screen::Confirm { cursor } => {
                if cursor != 0 {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Up)
                } else if self.same_screen_frames == 2
                    || self.same_screen_frames.is_multiple_of(Self::REPRESS_WAIT_FRAMES)
                {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Enter)
                } else {
                    None
                }
            }
            Screen::StillLoggedInDialog => {
                if self.same_screen_frames >= Self::RETRY_WAIT_FRAMES
                    && self.same_screen_frames.is_multiple_of(Self::RETRY_WAIT_FRAMES)
                {
                    self.cooldown_frames = Self::TAP_COOLDOWN_FRAMES;
                    Some(GameKey::Enter)
                } else {
                    None
                }
            }
            Screen::Loading | Screen::InGame => None,
        };

        (key, stage_change)
    }
}

/// True when Auto-Login disarmed due to a lobby stall/timeout without yet entering Vana'diel,
/// suppressing `main.rs`'s fallback `frame_count > 0 -> RuntimeStage::InGame` synthesis.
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

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32_input {
    use super::*;
    use crate::com::ComGuid;
    use crate::d3d8::GfxRuntimeState;
    use crate::iat::{is_readable_range, patch_iat_in_module};
    use crate::layout::MenuPointers;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows_sys::Win32::System::Memory::{
        VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE,
    };

    #[repr(C)]
    struct RawSystemInfo {
        oem_id: u32,
        page_size: u32,
        min_app_addr: *mut c_void,
        max_app_addr: *mut c_void,
        active_proc_mask: usize,
        num_procs: u32,
        proc_type: u32,
        alloc_granularity: u32,
        proc_level: u16,
        proc_revision: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemInfo(lp_system_info: *mut RawSystemInfo);
    }

    /// `{6F1D2B61-D5A0-11CF-BFC7-444553540000}` — DirectInput `GUID_SysKeyboard`.
    const GUID_SYS_KEYBOARD: ComGuid =
        ComGuid::new(0x6F1D_2B61, 0xD5A0, 0x11CF, [0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00]);

    const DI8_SLOT_CREATE_DEVICE: usize = 3; // +0x0C
    const DI8_SLOT_ENUM_DEVICES: usize = 4; // +0x10
    const DIDEV8_SLOT_GET_DEVICE_STATE: usize = 9; // +0x24
    const DIDEV8_SLOT_GET_DEVICE_DATA: usize = 10; // +0x28
    const DI8DEVCLASS_GAMECTRL: u32 = 4;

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
    static ORIG_GET_DEVICE_DATA: AtomicUsize = AtomicUsize::new(0);
    static AUTO_LOGIN_ACTIVE: AtomicBool = AtomicBool::new(false);
    static AUTO_LOGIN_STALLED: AtomicBool = AtomicBool::new(false);
    static LOGWINDO_PTR_VA: AtomicUsize = AtomicUsize::new(0);
    static SKIP_GAMECTRL_ENUM: AtomicBool = AtomicBool::new(false);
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

    pub fn set_skip_gamepad_enum(skip: bool) {
        SKIP_GAMECTRL_ENUM.store(skip, Ordering::Release);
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
                ORIG_DINPUT8_CREATE.store(orig as usize, Ordering::SeqCst);
            }
        }
    }

    unsafe fn patch_vtable_slot(
        com_obj: *mut c_void,
        slot_idx: usize,
        replacement: *const c_void,
        orig_store: &AtomicUsize,
    ) {
        if com_obj.is_null() {
            return;
        }
        unsafe {
            if !is_readable_range(com_obj as *const u8, std::mem::size_of::<usize>()) {
                return;
            }
            let vtable = (com_obj as *const *mut usize).read_unaligned();
            if vtable.is_null() {
                return;
            }
            let slot = vtable.add(slot_idx);
            if !is_readable_range(slot as *const u8, std::mem::size_of::<usize>()) {
                return;
            }
            let current = slot.read_unaligned();
            if current == replacement as usize {
                return;
            }
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let temp_prot = if VirtualQuery(
                slot as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) != 0
                && (mbi.Protect
                    & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
                    != 0
            {
                PAGE_EXECUTE_READWRITE
            } else {
                PAGE_READWRITE
            };

            let mut old_prot = 0u32;
            if VirtualProtect(
                slot as *const c_void,
                std::mem::size_of::<usize>(),
                temp_prot,
                &mut old_prot,
            ) != 0
            {
                orig_store.store(current, Ordering::SeqCst);
                slot.write_unaligned(replacement as usize);
                let _ = VirtualProtect(
                    slot as *const c_void,
                    std::mem::size_of::<usize>(),
                    old_prot,
                    &mut old_prot,
                );
            }
        }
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
                patch_vtable_slot(
                    *ppv_out,
                    DI8_SLOT_CREATE_DEVICE,
                    hook_create_device as *const c_void,
                    &ORIG_CREATE_DEVICE,
                );
                patch_vtable_slot(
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
        if SKIP_GAMECTRL_ENUM.load(Ordering::Acquire)
            && dw_dev_type == DI8DEVCLASS_GAMECTRL
            && matches!(dw_flags, 0 | 1)
            && !lp_callback.is_null()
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
            if hr >= 0
                && !rguid.is_null()
                && !lplp_dev.is_null()
                && !(*lplp_dev).is_null()
                && *rguid == GUID_SYS_KEYBOARD
            {
                let dev = *lplp_dev;
                patch_vtable_slot(
                    dev,
                    DIDEV8_SLOT_GET_DEVICE_STATE,
                    hook_get_device_state as *const c_void,
                    &ORIG_GET_DEVICE_STATE,
                );
                patch_vtable_slot(
                    dev,
                    DIDEV8_SLOT_GET_DEVICE_DATA,
                    hook_get_device_data as *const c_void,
                    &ORIG_GET_DEVICE_DATA,
                );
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

    /// Check if a `CTkMenuCtrl` global pointer holds a live menu (`obj != NULL && *(obj + 8) != NULL`).
    /// Returns `(obj_addr, prim_addr)`.
    unsafe fn open_menu(global_ptr_va: usize) -> Option<(usize, usize)> {
        unsafe {
            if !valid_readable_ptr(global_ptr_va, 4) {
                return None;
            }
            let obj = (global_ptr_va as *const usize).read_unaligned();
            let obj_plus_8 = obj.checked_add(8)?;
            if !valid_readable_ptr(obj_plus_8, 4) {
                return None;
            }
            let prim = (obj_plus_8 as *const usize).read_unaligned();
            let prim_plus_76 = prim.checked_add(76)?;
            if !valid_readable_ptr(prim_plus_76, 2) {
                return None;
            }
            Some((obj, prim))
        }
    }

    /// Read the live 0-based menu cursor from `CTkMenuPrimitive` (`*(u16*)(prim + 76) - 1`).
    unsafe fn read_cursor(prim: usize) -> u8 {
        unsafe {
            let Some(cursor_addr) = prim.checked_add(76) else {
                return 0;
            };
            if !valid_readable_ptr(cursor_addr, 2) {
                return 0;
            }
            let raw = (cursor_addr as *const u16).read_unaligned();
            raw.saturating_sub(1).min(31) as u8
        }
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
                return Screen::Confirm {
                    cursor: read_cursor(prim),
                };
            }
            if let Some((_, prim)) = open_menu(menus.ptc8lice) {
                return Screen::Confirm {
                    cursor: read_cursor(prim),
                };
            }
            if let Some((obj, prim)) = open_menu(menus.dbnamese) {
                let raw_total = obj
                    .checked_add(36)
                    .filter(|&a| valid_readable_ptr(a, 4))
                    .map(|a| (a as *const u32).read_unaligned())
                    .unwrap_or(1);
                let total = raw_total.clamp(1, 16) as u8;
                return Screen::Characters {
                    cursor: read_cursor(prim),
                    total,
                };
            }
            if let Some((_, prim)) = open_menu(menus.loby2win) {
                return Screen::Lobby {
                    cursor: read_cursor(prim),
                };
            }
            if let Some((_, prim)) = open_menu(menus.loby1win) {
                return Screen::Lobby {
                    cursor: read_cursor(prim),
                };
            }
            Screen::Loading
        }
    }

    unsafe extern "system" fn hook_get_device_state(
        this: *mut c_void,
        cb_data: u32,
        lpv_data: *mut c_void,
    ) -> i32 {
        let orig = ORIG_GET_DEVICE_STATE.load(Ordering::Relaxed);
        if orig == 0 {
            return -2147467259;
        }
        unsafe {
            let f: FnGetDeviceState = std::mem::transmute(orig);
            let mut hr = f(this, cb_data, lpv_data);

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigates_accept_lobby_slot_3_and_self_heals_overshoot() {
        let mut m = AutoLoginMachine::new(3); // 0-based target = 2

        assert_eq!(m.on_frame(Screen::Confirm { cursor: 1 }).0, None);
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 1 }).0, None);
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 1 }).0, Some(GameKey::Up));
        m.on_frame(Screen::Confirm { cursor: 0 });
        m.on_frame(Screen::Confirm { cursor: 0 });
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 0 }).0, Some(GameKey::Enter));

        let (k, s) = m.on_frame(Screen::Lobby { cursor: 0 });
        assert!(k.is_none());
        assert_eq!(s, Some(RuntimeStage::Lobby));
        assert_eq!(m.on_frame(Screen::Lobby { cursor: 0 }).0, None);
        assert_eq!(m.on_frame(Screen::Lobby { cursor: 0 }).0, Some(GameKey::Enter));

        let (k, s) = m.on_frame(Screen::Characters { cursor: 0, total: 5 });
        assert!(k.is_none());
        assert_eq!(s, Some(RuntimeStage::Characters { slot: 1, total: 5 }));
        assert_eq!(m.on_frame(Screen::Characters { cursor: 0, total: 5 }).0, None);
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 0, total: 5 }).0,
            Some(GameKey::Down)
        );

        m.on_frame(Screen::Characters { cursor: 3, total: 5 });
        m.on_frame(Screen::Characters { cursor: 3, total: 5 });
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 3, total: 5 }).0,
            Some(GameKey::Up)
        );

        m.on_frame(Screen::Characters { cursor: 2, total: 5 });
        m.on_frame(Screen::Characters { cursor: 2, total: 5 });
        assert_eq!(
            m.on_frame(Screen::Characters { cursor: 2, total: 5 }).0,
            Some(GameKey::Enter)
        );

        m.on_frame(Screen::Confirm { cursor: 0 });
        m.on_frame(Screen::Confirm { cursor: 0 });
        assert_eq!(m.on_frame(Screen::Confirm { cursor: 0 }).0, Some(GameKey::Enter));

        let (_, stage) = m.on_frame(Screen::InGame);
        assert_eq!(stage, Some(RuntimeStage::InGame { zone: None }));
        assert!(!m.is_active());
        assert!(!m.timed_out());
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
}
