//! Windows scoped low-level keyboard hook (`WH_KEYBOARD_LL`) + `RegisterHotKey` control worker.
//!
//! `RegisterHotKey` alone cannot intercept hotkeys while FFXI is foreground because FFXI reads
//! the keyboard via DirectInput's own hook/raw input before Windows dispatches `WM_HOTKEY`.
//! This module pairs a dedicated high-priority `crystal-keyhook` thread (armed ONLY while a
//! tracked FFXI PID is foreground, re-hooking ahead of `dinput8.dll`) with a `crystal-hotkeys`
//! control thread that owns `RegisterHotKey`, foreground transition events, OS error reporting,
//! and direct zero-lag Win32 focus switching via `hotkeys_win_focus`.

pub use crate::hotkeys_win_focus::{
    focus_window_by_pid_windows, focus_window_by_title_windows, foreground_pid_windows,
};

#[cfg(windows)]
use crate::hotkeys::{
    BindingStatus, FiredHotkey, HotkeyAction, HotkeyEvent, KeyBinding, MOD_MASK_ALT,
    MOD_MASK_CTRL, MOD_MASK_SHIFT, MOD_MASK_WIN,
};
#[cfg(windows)]
use crate::hotkeys_ll_matcher::{canonical_vk, virtual_keys_for, LlChordMatcher, LlVerdict};
#[cfg(windows)]
use crate::hotkeys_win_focus::resolve_cycle_target_pid;
#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(windows)]
use std::sync::{mpsc, Arc, Condvar, Mutex};
#[cfg(windows)]
use std::thread::JoinHandle;
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
mod imp {
    use super::*;
    use std::cell::RefCell;
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, RegisterHotKey, UnregisterHotKey, MOD_NOREPEAT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, CallNextHookEx, GetMessageW, KillTimer, PeekMessageW,
        PostThreadMessageW, SetTimer, SetWindowsHookExW, UnhookWindowsHookEx, ASFW_ANY, HHOOK,
        KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_UP, MSG, PM_NOREMOVE, WH_KEYBOARD_LL, WM_APP,
        WM_HOTKEY, WM_KEYDOWN, WM_QUIT, WM_SYSKEYDOWN, WM_TIMER, WM_USER,
    };

    const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
    const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;

    const WM_ARM_HOOK: u32 = WM_APP + 0x01;
    const WM_DISARM_HOOK: u32 = WM_APP + 0x02;
    const WM_SYNC_HOOK: u32 = WM_APP + 0x10;
    const WM_HOOK_HOTKEY: u32 = WM_APP + 0x41;

    const REHOOK_AFTER_MS: [u32; 2] = [300, 1200];
    const REHOOK_EVERY_MS: u32 = 5000;
    const FOREGROUND_POLL_MS: u32 = 250;

    const VK_SHIFT: u16 = 0x10;
    const VK_CONTROL: u16 = 0x11;
    const VK_MENU: u16 = 0x12;
    const VK_LWIN: u16 = 0x5B;
    const VK_RWIN: u16 = 0x5C;

    type WinEventHook = *mut core::ffi::c_void;
    type WinEventProc = Option<
        unsafe extern "system" fn(
            h_win_event_hook: WinEventHook,
            event: u32,
            hwnd: HWND,
            id_object: i32,
            id_child: i32,
            id_event_thread: u32,
            dwms_event_time: u32,
        ),
    >;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetWinEventHook(
            event_min: u32,
            event_max: u32,
            hmod_win_event_proc: *mut core::ffi::c_void,
            pfn_win_event_proc: WinEventProc,
            id_process: u32,
            id_thread: u32,
            dw_flags: u32,
        ) -> WinEventHook;
        fn UnhookWinEvent(h_win_event_hook: WinEventHook) -> i32;
    }

    struct HookShared {
        ctrl_tid: u32,
        keys: Mutex<Vec<(i32, u8, u16)>>,
        tracked_pids: Arc<Mutex<Vec<u32>>>,
    }

    struct HookState {
        shared: Arc<HookShared>,
        matcher: LlChordMatcher,
        hook: HHOOK,
        timer: usize,
        rehooks_left: usize,
        started: Instant,
    }

    thread_local! {
        static HOOK_STATE: RefCell<Option<HookState>> = const { RefCell::new(None) };
    }

    fn is_vk_down(vk: u16) -> bool {
        unsafe { (GetAsyncKeyState(i32::from(vk)) as u16 & 0x8000) != 0 }
    }

    fn current_modifiers() -> u8 {
        let mut mods = 0u8;
        if is_vk_down(VK_CONTROL) {
            mods |= MOD_MASK_CTRL as u8;
        }
        if is_vk_down(VK_MENU) {
            mods |= MOD_MASK_ALT as u8;
        }
        if is_vk_down(VK_SHIFT) {
            mods |= MOD_MASK_SHIFT as u8;
        }
        if is_vk_down(VK_LWIN) || is_vk_down(VK_RWIN) {
            mods |= MOD_MASK_WIN as u8;
        }
        mods
    }

    fn is_tracked_game_foreground(tracked_pids: &Mutex<Vec<u32>>) -> bool {
        let Some(pid) = foreground_pid_windows() else {
            return false;
        };
        tracked_pids
            .lock()
            .map(|list| list.contains(&pid))
            .unwrap_or(false)
    }

    unsafe extern "system" fn ll_keyboard_proc(
        code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        if code < 0 {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), code, w_param, l_param) };
        }
        let kb = unsafe { &*(l_param as *const KBDLLHOOKSTRUCT) };
        let down =
            matches!(w_param as u32, WM_KEYDOWN | WM_SYSKEYDOWN) || (kb.flags & LLKHF_UP) == 0;
        let extended = (kb.flags & LLKHF_EXTENDED) != 0;
        let vk = kb.vkCode as u16;
        let key = canonical_vk(vk, kb.scanCode as u16, extended);

        // Phase 1: handle releases and non-chord keys with zero Win32 calls while borrowed,
        // and never panic across the FFI callback boundary if reentered.
        enum Probe {
            Done(LlVerdict),
            NeedOsCheck(Arc<Mutex<Vec<u32>>>),
        }
        let probe = HOOK_STATE.with(|cell| {
            let Ok(mut slot) = cell.try_borrow_mut() else {
                return Probe::Done(LlVerdict::Pass);
            };
            let Some(state) = slot.as_mut() else {
                return Probe::Done(LlVerdict::Pass);
            };
            if !down {
                let now_ms = state.started.elapsed().as_millis() as u64;
                return Probe::Done(
                    state
                        .matcher
                        .event(key, vk, false, now_ms, || 0, || false),
                );
            }
            if !state.matcher.tracks_key(key) {
                return Probe::Done(LlVerdict::Pass);
            }
            Probe::NeedOsCheck(Arc::clone(&state.shared.tracked_pids))
        });

        let (verdict, fire_target) = match probe {
            Probe::Done(verdict) => (verdict, None),
            Probe::NeedOsCheck(pids) => {
                // Phase 2: query Win32 foreground & modifier state with NO HOOK_STATE borrow held.
                let game_in_front = is_tracked_game_foreground(&pids);
                let mods = if game_in_front { current_modifiers() } else { 0 };
                // Phase 3: run pure Rust matcher + capture ctrl_tid under a short try_borrow_mut.
                HOOK_STATE.with(|cell| {
                    let Ok(mut slot) = cell.try_borrow_mut() else {
                        return (LlVerdict::Pass, None);
                    };
                    let Some(state) = slot.as_mut() else {
                        return (LlVerdict::Pass, None);
                    };
                    let now_ms = state.started.elapsed().as_millis() as u64;
                    let verdict = state.matcher.event(
                        key,
                        vk,
                        true,
                        now_ms,
                        || mods,
                        || game_in_front,
                    );
                    let target = match verdict {
                        LlVerdict::Fire(id) => Some((state.shared.ctrl_tid, id)),
                        LlVerdict::Pass | LlVerdict::Swallow => None,
                    };
                    (verdict, target)
                })
            }
        };

        // Phase 4: dispatch PostThreadMessageW / CallNextHookEx with NO HOOK_STATE borrow held.
        if let Some((ctrl_tid, id)) = fire_target {
            unsafe {
                let _ = PostThreadMessageW(ctrl_tid, WM_HOOK_HOTKEY, id as WPARAM, 0);
            }
        }

        match verdict {
            LlVerdict::Pass => unsafe { CallNextHookEx(std::ptr::null_mut(), code, w_param, l_param) },
            LlVerdict::Swallow | LlVerdict::Fire(_) => 1,
        }
    }

    fn rehook_delay_ms(rehooks_left: usize) -> u32 {
        if rehooks_left == 0 {
            REHOOK_EVERY_MS
        } else {
            REHOOK_AFTER_MS[REHOOK_AFTER_MS.len().saturating_sub(rehooks_left)]
        }
    }

    /// Install a fresh `WH_KEYBOARD_LL` ahead of `dinput8.dll` and unhook any previous handle
    /// without ever holding a `HOOK_STATE` borrow across Win32 calls.
    fn install_ll_hook() -> bool {
        let module = unsafe { GetModuleHandleW(std::ptr::null()) };
        let next = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), module, 0) };
        if next.is_null() {
            return false;
        }
        let prev = HOOK_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            slot.as_mut()
                .map(|state| std::mem::replace(&mut state.hook, next))
        });
        match prev {
            Some(old_hook) => {
                if !old_hook.is_null() {
                    unsafe {
                        let _ = UnhookWindowsHookEx(old_hook);
                    }
                }
                true
            }
            None => {
                unsafe {
                    let _ = UnhookWindowsHookEx(next);
                }
                false
            }
        }
    }

    /// Arm (or refresh) the low-level keyboard hook and start its periodic re-hook timer
    /// without holding any `HOOK_STATE` borrow across Win32 API calls.
    fn arm_hook() {
        let Some((shared, old_timer, was_unarmed)) = HOOK_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            let state = slot.as_mut()?;
            let old_timer = std::mem::replace(&mut state.timer, 0);
            Some((Arc::clone(&state.shared), old_timer, state.hook.is_null()))
        }) else {
            return;
        };

        let keys = shared.keys.lock().map(|g| g.clone()).unwrap_or_default();
        let mut down_vks = Vec::new();
        if was_unarmed {
            for &(_, _, key) in &keys {
                for vk in virtual_keys_for(key) {
                    if !down_vks.contains(&vk) && is_vk_down(vk) {
                        down_vks.push(vk);
                    }
                }
            }
        }
        if old_timer != 0 {
            unsafe {
                let _ = KillTimer(std::ptr::null_mut(), old_timer);
            }
        }

        HOOK_STATE.with(|cell| {
            if let Some(state) = cell.borrow_mut().as_mut() {
                state.matcher.set_keys(keys);
                if was_unarmed {
                    let now_ms = state.started.elapsed().as_millis() as u64;
                    state.matcher.on_armed(now_ms, |vk| down_vks.contains(&vk));
                }
            }
        });

        if install_ll_hook() {
            let rehooks_left = REHOOK_AFTER_MS.len();
            let timer = unsafe {
                SetTimer(
                    std::ptr::null_mut(),
                    0,
                    rehook_delay_ms(rehooks_left),
                    None,
                )
            };
            let stale_timer = HOOK_STATE.with(|cell| {
                let mut slot = cell.borrow_mut();
                if let Some(state) = slot.as_mut() {
                    state.rehooks_left = rehooks_left;
                    std::mem::replace(&mut state.timer, timer)
                } else {
                    timer
                }
            });
            if stale_timer != 0 {
                unsafe {
                    let _ = KillTimer(std::ptr::null_mut(), stale_timer);
                }
            }
        }
    }

    /// Disarm the low-level keyboard hook and cancel its re-hook timer without holding a
    /// `HOOK_STATE` borrow across Win32 calls.
    fn disarm_hook() {
        let (timer, hook) = HOOK_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            let Some(state) = slot.as_mut() else {
                return (0, std::ptr::null_mut());
            };
            state.matcher.on_disarmed();
            let timer = std::mem::replace(&mut state.timer, 0);
            let hook = std::mem::replace(&mut state.hook, std::ptr::null_mut());
            (timer, hook)
        });
        if timer != 0 {
            unsafe {
                let _ = KillTimer(std::ptr::null_mut(), timer);
            }
        }
        if !hook.is_null() {
            unsafe {
                let _ = UnhookWindowsHookEx(hook);
            }
        }
    }

    /// Re-install the low-level hook on `WM_TIMER` to stay ahead of DirectInput without holding
    /// a `HOOK_STATE` borrow across Win32 calls.
    fn rehook_on_timer(timer_id: usize) {
        let Some((old_timer, should_rehook, next_rehooks_left)) = HOOK_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            let state = slot.as_mut()?;
            if timer_id != state.timer {
                return None;
            }
            let old_timer = std::mem::replace(&mut state.timer, 0);
            let should_rehook = !state.hook.is_null();
            if should_rehook {
                state.rehooks_left = state.rehooks_left.saturating_sub(1);
            }
            Some((old_timer, should_rehook, state.rehooks_left))
        }) else {
            return;
        };
        if old_timer != 0 {
            unsafe {
                let _ = KillTimer(std::ptr::null_mut(), old_timer);
            }
        }
        if !should_rehook {
            return;
        }
        let _ = install_ll_hook();
        let next_timer = unsafe {
            SetTimer(
                std::ptr::null_mut(),
                0,
                rehook_delay_ms(next_rehooks_left),
                None,
            )
        };
        let stale_timer = HOOK_STATE.with(|cell| {
            let mut slot = cell.borrow_mut();
            if let Some(state) = slot.as_mut() {
                std::mem::replace(&mut state.timer, next_timer)
            } else {
                next_timer
            }
        });
        if stale_timer != 0 {
            unsafe {
                let _ = KillTimer(std::ptr::null_mut(), stale_timer);
            }
        }
    }

    struct ScopedLlHook {
        tid: u32,
        join: Option<JoinHandle<()>>,
        shared: Arc<HookShared>,
    }

    impl ScopedLlHook {
        fn spawn(ctrl_tid: u32, tracked_pids: Arc<Mutex<Vec<u32>>>) -> Option<Self> {
            let shared = Arc::new(HookShared {
                ctrl_tid,
                keys: Mutex::new(Vec::new()),
                tracked_pids,
            });
            let thread_shared = Arc::clone(&shared);
            let (ready_tx, ready_rx) = mpsc::channel::<u32>();
            let join = std::thread::Builder::new()
                .name("crystal-keyhook".into())
                .spawn(move || unsafe {
                    let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                    let mut msg: MSG = std::mem::zeroed();
                    let _ = PeekMessageW(&mut msg, std::ptr::null_mut(), WM_USER, WM_USER, PM_NOREMOVE);
                    HOOK_STATE.with(|cell| {
                        *cell.borrow_mut() = Some(HookState {
                            shared: thread_shared,
                            matcher: LlChordMatcher::default(),
                            hook: std::ptr::null_mut(),
                            timer: 0,
                            rehooks_left: 0,
                            started: Instant::now(),
                        });
                    });
                    if ready_tx.send(GetCurrentThreadId()).is_err() {
                        return;
                    }
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        match msg.message {
                            WM_ARM_HOOK => arm_hook(),
                            WM_DISARM_HOOK => disarm_hook(),
                            WM_TIMER if msg.hwnd.is_null() => rehook_on_timer(msg.wParam),
                            _ => {}
                        }
                    }
                    let taken = HOOK_STATE.with(|cell| cell.borrow_mut().take());
                    if let Some(state) = taken {
                        if state.timer != 0 {
                            let _ = KillTimer(std::ptr::null_mut(), state.timer);
                        }
                        if !state.hook.is_null() {
                            let _ = UnhookWindowsHookEx(state.hook);
                        }
                    }
                })
                .ok()?;

            let tid = ready_rx.recv_timeout(Duration::from_secs(2)).ok()?;
            Some(Self {
                tid,
                join: Some(join),
                shared,
            })
        }

        fn arm(&self, keys: Vec<(i32, u8, u16)>) {
            if let Ok(mut g) = self.shared.keys.lock() {
                *g = keys;
            }
            unsafe {
                let _ = PostThreadMessageW(self.tid, WM_ARM_HOOK, 0, 0);
            }
        }

        fn disarm(&self) {
            unsafe {
                let _ = PostThreadMessageW(self.tid, WM_DISARM_HOOK, 0, 0);
            }
        }
    }

    impl Drop for ScopedLlHook {
        fn drop(&mut self) {
            unsafe {
                let _ = PostThreadMessageW(self.tid, WM_QUIT, 0, 0);
            }
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    unsafe extern "system" fn foreground_event_proc(
        _hook: WinEventHook,
        _event: u32,
        _hwnd: HWND,
        _id_object: i32,
        _id_child: i32,
        _id_event_thread: u32,
        _dwms_event_time: u32,
    ) {
        unsafe {
            let _ = PostThreadMessageW(GetCurrentThreadId(), WM_SYNC_HOOK, 0, 0);
        }
    }

    /// Control thread owning `RegisterHotKey`, foreground event watcher, and scoped `WH_KEYBOARD_LL`.
    pub(crate) struct WinKeyboardWorker {
        thread_id: Arc<AtomicU32>,
        stop_flag: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl WinKeyboardWorker {
        pub(crate) fn spawn(
            entries: Vec<(HotkeyAction, KeyBinding)>,
            statuses: Arc<Mutex<HashMap<HotkeyAction, BindingStatus>>>,
            reg_errors: Arc<Mutex<Vec<String>>>,
            tracked_pids: Arc<Mutex<Vec<u32>>>,
            tracked_targets: Arc<Mutex<Vec<(String, u32)>>>,
            tx: mpsc::Sender<FiredHotkey>,
        ) -> Self {
            let thread_id = Arc::new(AtomicU32::new(0));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let tid_slot = Arc::clone(&thread_id);
            let stop_worker = Arc::clone(&stop_flag);
            let ready = Arc::new((Mutex::new(false), Condvar::new()));
            let ready_worker = Arc::clone(&ready);

            let join = std::thread::Builder::new()
                .name("crystal-hotkeys".into())
                .spawn(move || unsafe {
                    let mut msg: MSG = std::mem::zeroed();
                    let _ = PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
                    let ctrl_tid = GetCurrentThreadId();
                    tid_slot.store(ctrl_tid, Ordering::Release);

                    if stop_worker.load(Ordering::Acquire) {
                        tid_slot.store(0, Ordering::Release);
                        signal_ready(&ready_worker);
                        return;
                    }

                    let mut id_map: HashMap<i32, HotkeyAction> = HashMap::new();
                    let mut registered_ids: Vec<i32> = Vec::new();
                    let mut hook_keys: Vec<(i32, u8, u16)> = Vec::new();
                    {
                        let mut st_guard = statuses.lock().ok();
                        let mut err_guard = reg_errors.lock().ok();
                        if let Some(ref mut errs) = err_guard {
                            errs.clear();
                        }
                        for (idx, (action, kb)) in entries.into_iter().enumerate() {
                            if kb.vk == 0 {
                                continue;
                            }
                            let id = (idx as i32) + 1;
                            SetLastError(0);
                            let ok = RegisterHotKey(
                                std::ptr::null_mut(),
                                id,
                                kb.mods | MOD_NOREPEAT,
                                kb.vk,
                            ) != 0;
                            id_map.insert(id, action.clone());
                            if !hook_keys
                                .iter()
                                .any(|(_, m, k)| *m == (kb.mods as u8) && *k == (kb.vk as u16))
                            {
                                hook_keys.push((id, kb.mods as u8, kb.vk as u16));
                            }
                            if ok {
                                registered_ids.push(id);
                                if let Some(ref mut m) = st_guard {
                                    m.insert(action, BindingStatus::Active);
                                }
                            } else {
                                let err_code = GetLastError();
                                if let Some(ref mut m) = st_guard {
                                    m.insert(action.clone(), BindingStatus::Conflict);
                                }
                                if let Some(ref mut errs) = err_guard {
                                    errs.push(format!(
                                        "RegisterHotKey failed for {} ({action:?}): Win32 error {err_code}",
                                        kb.label
                                    ));
                                }
                            }
                        }
                    }

                    let ll_hook = if !hook_keys.is_empty() {
                        ScopedLlHook::spawn(ctrl_tid, Arc::clone(&tracked_pids))
                    } else {
                        None
                    };
                    let win_event_hook = SetWinEventHook(
                        EVENT_SYSTEM_FOREGROUND,
                        EVENT_SYSTEM_FOREGROUND,
                        std::ptr::null_mut(),
                        Some(foreground_event_proc),
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT,
                    );
                    let poll_timer = SetTimer(std::ptr::null_mut(), 0, FOREGROUND_POLL_MS, None);

                    let mut armed = false;
                    let sync_hook_arm = |armed: &mut bool| {
                        let Some(ref hook) = ll_hook else {
                            return;
                        };
                        let should_arm = is_tracked_game_foreground(&tracked_pids);
                        if should_arm && !*armed {
                            hook.arm(hook_keys.clone());
                            *armed = true;
                        } else if !should_arm && *armed {
                            hook.disarm();
                            *armed = false;
                        }
                    };
                    sync_hook_arm(&mut armed);
                    signal_ready(&ready_worker);

                    while !stop_worker.load(Ordering::Acquire)
                        && GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0
                    {
                        match msg.message {
                            WM_HOTKEY | WM_HOOK_HOTKEY => {
                                let is_own_hotkey = msg.message == WM_HOTKEY;
                                let _ = AllowSetForegroundWindow(ASFW_ANY);
                                let id = msg.wParam as i32;
                                let Some(action) = id_map.get(&id) else {
                                    continue;
                                };
                                let event = dispatch_immediate_focus_and_event(
                                    action,
                                    is_own_hotkey,
                                    &tracked_targets,
                                );
                                if tx.send(FiredHotkey { event, pad_mask: 0 }).is_err() {
                                    break;
                                }
                                sync_hook_arm(&mut armed);
                            }
                            WM_SYNC_HOOK => sync_hook_arm(&mut armed),
                            WM_TIMER if msg.hwnd.is_null() && msg.wParam == poll_timer => {
                                sync_hook_arm(&mut armed);
                            }
                            _ => {}
                        }
                    }

                    if poll_timer != 0 {
                        let _ = KillTimer(std::ptr::null_mut(), poll_timer);
                    }
                    if !win_event_hook.is_null() {
                        let _ = UnhookWinEvent(win_event_hook);
                    }
                    drop(ll_hook);
                    for id in registered_ids {
                        let _ = UnregisterHotKey(std::ptr::null_mut(), id);
                    }
                    tid_slot.store(0, Ordering::Release);
                })
                .ok();

            let (lk, cv) = &*ready;
            if let Ok(mut done) = lk.lock() {
                let deadline = Instant::now() + Duration::from_millis(200);
                while !*done {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match cv.wait_timeout(done, rem) {
                        Ok((next, _)) => done = next,
                        Err(_) => break,
                    }
                }
            }

            Self {
                thread_id,
                stop_flag,
                join,
            }
        }

        pub(crate) fn notify_pids_changed(&self) {
            let tid = self.thread_id.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_SYNC_HOOK, 0, 0);
                }
            }
        }

        pub(crate) fn stop(&mut self) {
            self.stop_flag.store(true, Ordering::Release);
            if let Some(join) = self.join.take() {
                for _ in 0..50 {
                    let tid = self.thread_id.load(Ordering::Acquire);
                    if tid != 0 {
                        if unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) != 0 } {
                            break;
                        }
                    } else if join.is_finished() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                let _ = join.join();
            }
        }
    }

    impl Drop for WinKeyboardWorker {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn signal_ready(ready: &(Mutex<bool>, Condvar)) {
        let (lk, cv) = ready;
        if let Ok(mut done) = lk.lock() {
            *done = true;
            cv.notify_all();
        }
    }

    fn dispatch_immediate_focus_and_event(
        action: &HotkeyAction,
        is_own_hotkey: bool,
        tracked_targets: &Mutex<Vec<(String, u32)>>,
    ) -> HotkeyEvent {
        match action {
            HotkeyAction::CycleNext | HotkeyAction::CyclePrev => {
                let targets = tracked_targets
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let next = matches!(action, HotkeyAction::CycleNext);
                if let Some((target_id, target_pid)) =
                    resolve_cycle_target_pid(&targets, foreground_pid_windows(), next)
                {
                    let _ = focus_window_by_pid_windows(target_pid, is_own_hotkey);
                    return HotkeyEvent::FocusAccount(target_id);
                }
                HotkeyEvent::from(action)
            }
            HotkeyAction::FocusAccount(account_id) => {
                let target_pid = tracked_targets
                    .lock()
                    .ok()
                    .and_then(|g| g.iter().find(|(id, _)| id == account_id).map(|(_, p)| *p))
                    .unwrap_or(0);
                if target_pid != 0 {
                    let _ = focus_window_by_pid_windows(target_pid, is_own_hotkey);
                }
                HotkeyEvent::FocusAccount(account_id.clone())
            }
            other => HotkeyEvent::from(other),
        }
    }
}

#[cfg(windows)]
pub(crate) use imp::WinKeyboardWorker;
