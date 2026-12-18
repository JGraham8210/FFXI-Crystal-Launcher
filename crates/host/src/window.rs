//! Win32 game-window management: visibility, Ghost hide/summon, virtual-screen placement,
//! icon hydration (`ICON_BIG`), Hover-to-Peek, and `WM_DEVICECHANGE` subclassing.

use crate::d3d8::GfxRuntimeState;
use crate::eco::monotonic_now_ms;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(windows)]
use crate::win32_util::win::is_wine_wayland;

#[cfg(windows)]
pub(crate) unsafe fn is_pos_on_virtual_screen(x: i32, y: i32, w: i32, h: i32) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw <= 0 || vh <= 0 {
            return true;
        }
        let check_w = if w > 0 { w } else { 640 };
        let check_h = if h > 0 { h } else { 480 };
        x + check_w > vx + 64
            && x < vx + vw - 64
            && y + check_h > vy + 64
            && y < vy + vh - 64
    }
}

#[cfg(any(test, windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlacementOp {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub no_move: bool,
    pub no_size: bool,
}

/// Pure placement planner shared by Win32 `apply_desired_placement` and cross-platform tests.
/// `outer_size` is the post-`AdjustWindowRectEx` outer window size for a requested client size.
#[cfg(any(test, windows))]
pub(crate) fn plan_window_placement(
    is_wayland: bool,
    desired_pos: Option<(i32, i32)>,
    outer_size: Option<(i32, i32)>,
    pos_on_screen: impl FnOnce(i32, i32, i32, i32) -> bool,
) -> Option<PlacementOp> {
    let valid_size = outer_size.filter(|&(w, h)| w >= 320 && h >= 240);
    if is_wayland {
        let (w, h) = valid_size?;
        return Some(PlacementOp {
            x: 0,
            y: 0,
            w,
            h,
            no_move: true,
            no_size: false,
        });
    }
    match (desired_pos, valid_size) {
        (Some((tx, ty)), Some((w, h))) => pos_on_screen(tx, ty, w, h).then_some(PlacementOp {
            x: tx,
            y: ty,
            w,
            h,
            no_move: false,
            no_size: false,
        }),
        (Some((tx, ty)), None) => pos_on_screen(tx, ty, 0, 0).then_some(PlacementOp {
            x: tx,
            y: ty,
            w: 0,
            h: 0,
            no_move: false,
            no_size: true,
        }),
        (None, Some((w, h))) => Some(PlacementOp {
            x: 0,
            y: 0,
            w,
            h,
            no_move: true,
            no_size: false,
        }),
        (None, None) => None,
    }
}

/// Validate outer origin `(outer_left, outer_top)` paired with client size `(client_w, client_h)`.
#[cfg(any(test, windows))]
pub(crate) const fn compose_window_rect(
    outer_left: i32,
    outer_top: i32,
    client_w: i32,
    client_h: i32,
) -> Option<(i32, i32, u32, u32)> {
    if client_w >= 320 && client_h >= 240 && outer_left > -16_000 && outer_top > -16_000 {
        Some((outer_left, outer_top, client_w as u32, client_h as u32))
    } else {
        None
    }
}

/// Convert a desired client area `(client_w, client_h)` into the matching Win32 outer window
/// dimensions for `hwnd`'s style/ex-style (no-op for borderless `WS_POPUP`; adds frame/titlebar
/// insets for Windowed mode so repeated launches never grow by +16x+39 px).
#[cfg(windows)]
unsafe fn client_to_outer_size(
    hwnd: windows_sys::Win32::Foundation::HWND,
    client_w: u32,
    client_h: u32,
) -> (i32, i32) {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AdjustWindowRectEx, GetMenu, GetWindowLongW, GWL_EXSTYLE, GWL_STYLE,
    };
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: client_w as i32,
        bottom: client_h as i32,
    };
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let has_menu = i32::from(!GetMenu(hwnd).is_null());
        if AdjustWindowRectEx(&mut rect, style, has_menu, ex_style) != 0 {
            let ow = rect.right - rect.left;
            let oh = rect.bottom - rect.top;
            if ow >= 320 && oh >= 240 {
                return (ow, oh);
            }
        }
    }
    (client_w as i32, client_h as i32)
}

/// Apply optional `(x, y)` outer position and `(w, h)` client size to `hwnd`, handling
/// `SWP_NOMOVE` size-only placement, Wine Wayland semantics, `AdjustWindowRectEx` frame insets,
/// and off-screen virtual-desktop clamping in one place.
#[cfg(windows)]
pub(crate) unsafe fn apply_desired_placement(
    hwnd: windows_sys::Win32::Foundation::HWND,
    desired_pos: Option<(i32, i32)>,
    desired_size: Option<(u32, u32)>,
    async_pos: bool,
) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };
    if hwnd.is_null() {
        return;
    }
    let base_flags = SWP_NOZORDER | SWP_NOACTIVATE | if async_pos { SWP_ASYNCWINDOWPOS } else { 0 };
    unsafe {
        let outer_size = desired_size
            .filter(|&(w, h)| w >= 320 && h >= 240)
            .map(|(w, h)| client_to_outer_size(hwnd, w, h));
        let Some(op) = plan_window_placement(
            is_wine_wayland(),
            desired_pos,
            outer_size,
            |tx, ty, w, h| is_pos_on_virtual_screen(tx, ty, w, h),
        ) else {
            return;
        };
        let flags = base_flags
            | if op.no_move { SWP_NOMOVE } else { 0 }
            | if op.no_size { SWP_NOSIZE } else { 0 };
        SetWindowPos(hwnd, std::ptr::null_mut(), op.x, op.y, op.w, op.h, flags);
    }
}

#[cfg(windows)]
pub(crate) unsafe fn query_window_rect(raw_hwnd: isize) -> Option<(i32, i32, u32, u32)> {
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClientRect, GetWindowRect, IsIconic, IsWindowVisible,
    };
    if raw_hwnd == 0 {
        return None;
    }
    unsafe {
        let hwnd = raw_hwnd as HWND;
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return None;
        }
        let mut wr = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetWindowRect(hwnd, &mut wr) == 0 {
            return None;
        }
        let mut cr = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let (cw, ch) = if GetClientRect(hwnd, &mut cr) != 0 {
            (cr.right - cr.left, cr.bottom - cr.top)
        } else {
            (wr.right - wr.left, wr.bottom - wr.top)
        };
        compose_window_rect(wr.left, wr.top, cw, ch)
    }
}

/// Non-blocking title query using `SendMessageTimeoutW(SMTO_ABORTIFHUNG, 10 ms)` so a hung
/// render/UI thread can never stall IPC telemetry or `Shutdown` delivery.
#[cfg(windows)]
pub(crate) unsafe fn query_window_title_timeout(raw_hwnd: isize) -> Option<String> {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, SMTO_ABORTIFHUNG, WM_GETTEXT,
    };
    if raw_hwnd == 0 {
        return None;
    }
    let mut buf = [0u16; 256];
    let mut copied: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            raw_hwnd as HWND,
            WM_GETTEXT,
            buf.len(),
            buf.as_mut_ptr() as isize,
            SMTO_ABORTIFHUNG,
            10,
            &mut copied,
        )
    };
    if ok != 0 && copied > 0 {
        let len = copied.min(buf.len() - 1);
        let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
        let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

/// Asynchronously post `WM_DEVICECHANGE(DBT_DEVNODES_CHANGED)` to the game window so wrappers
/// that patch out FFXI's periodic controller-polling loop (such as XIris) register connected
/// controllers on boot or on manual reconnect without requiring a physical replug.
pub(crate) fn post_device_change(raw_hwnd: isize) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_DEVICECHANGE};
        const DBT_DEVNODES_CHANGED: usize = 0x0007;
        if raw_hwnd == 0 {
            return false;
        }
        unsafe { PostMessageW(raw_hwnd as HWND, WM_DEVICECHANGE, DBT_DEVNODES_CHANGED, 0) != 0 }
    }
    #[cfg(not(windows))]
    {
        let _ = raw_hwnd;
        false
    }
}

impl GfxRuntimeState {
    /// Align Win32 window visibility with `eco.should_hide_window()` via non-blocking
    /// `ShowWindowAsync` so IPC commands hide/reveal Ghost windows immediately.
    pub fn sync_window_visibility(&self) {
        if self.is_passthrough_only() {
            return;
        }
        let want_hidden = self.eco.should_hide_window();
        if want_hidden == self.window_hidden.load(Ordering::Acquire) {
            return;
        }
        #[cfg(windows)]
        let hwnd = {
            let raw = self.game_hwnd.load(Ordering::Acquire);
            if raw == 0 {
                return;
            }
            raw as windows_sys::Win32::Foundation::HWND
        };

        if want_hidden {
            self.set_pending_foreground(false);
            #[cfg(windows)]
            unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindowAsync, SW_HIDE};
                ShowWindowAsync(hwnd, SW_HIDE);
            }
            self.window_hidden.store(true, Ordering::Release);
            self.note_ghost_hidden_at(monotonic_now_ms());
            // When D3D8 is active on 32-bit Windows, defer `EmptyWorkingSet` until the render
            // thread invokes `ResourceManagerDiscardBytes(0)` after the Ghost grace period.
            let immediate_trim = !cfg!(all(windows, target_arch = "x86"))
                || self.frame_count.load(Ordering::Acquire) == 0;
            if immediate_trim && self.eco.try_claim_ghost_ram_trim() {
                self.mark_pending_ram_trim();
            }
        } else {
            self.clear_ghost_hidden_tracking();
            self.arm_reveal_black_clears();
            #[cfg(windows)]
            unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindowAsync, SW_SHOWNA};
                ShowWindowAsync(hwnd, SW_SHOWNA);
            }
            self.window_hidden.store(false, Ordering::Release);
        }
    }

    /// Move (and optionally resize) the live game window.
    pub fn arrange_window(&self, x: i32, y: i32, width: Option<u32>, height: Option<u32>) {
        self.set_desired_window_pos(Some((x, y)));
        if let (Some(w), Some(h)) = (width, height) {
            self.set_desired_window_size(Some((w, h)));
        }
        self.mark_initial_pos_settled();
        #[cfg(windows)]
        unsafe {
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                let sz = match (width, height) {
                    (Some(w), Some(h)) => Some((w, h)),
                    _ => None,
                };
                apply_desired_placement(raw as windows_sys::Win32::Foundation::HWND, Some((x, y)), sz, true);
            }
        }
    }

    /// Resize the live game window in physical client pixels without touching its `(x, y)` origin.
    pub fn resize_window_only(&self, width: u32, height: u32) {
        if width < 320 || height < 240 {
            return;
        }
        self.set_desired_window_size(Some((width, height)));
        self.mark_initial_pos_settled();
        #[cfg(windows)]
        unsafe {
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                apply_desired_placement(
                    raw as windows_sys::Win32::Foundation::HWND,
                    None,
                    Some((width, height)),
                    true,
                );
            }
        }
    }

    #[cfg(windows)]
    pub fn capture_window_placement(
        &self,
    ) -> Option<(
        isize,
        windows_sys::Win32::UI::WindowsAndMessaging::WINDOWPLACEMENT,
    )> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowPlacement, SetWindowPlacement, SW_SHOWMAXIMIZED, SW_SHOWNOACTIVATE,
            WINDOWPLACEMENT,
        };
        let hwnd = self.game_hwnd.load(Ordering::Relaxed);
        if hwnd == 0 {
            return None;
        }
        let mut wp: WINDOWPLACEMENT = unsafe { std::mem::zeroed() };
        wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
        if unsafe { GetWindowPlacement(hwnd as _, &mut wp) } == 0 {
            return None;
        }
        if wp.showCmd == SW_SHOWMAXIMIZED as u32 {
            let mut restored = wp;
            restored.showCmd = SW_SHOWNOACTIVATE as u32;
            unsafe {
                SetWindowPlacement(hwnd as _, &restored);
            }
        }
        Some((hwnd, wp))
    }

    #[cfg(windows)]
    pub fn restore_window_placement(
        &self,
        hwnd: isize,
        placement: &windows_sys::Win32::UI::WindowsAndMessaging::WINDOWPLACEMENT,
    ) {
        use windows_sys::Win32::UI::WindowsAndMessaging::SetWindowPlacement;
        if self.game_hwnd.load(Ordering::Relaxed) == hwnd
            && unsafe { SetWindowPlacement(hwnd as _, placement) } != 0
        {
            self.set_desired_window_pos(None);
            self.set_desired_window_size(None);
        }
    }

    /// Bring the game window back to foreground (Ghost Box summon & FocusWindow).
    pub fn summon_window(&self) {
        self.eco.arm_summon_grace(Duration::from_millis(1600));
        self.note_wm_focus(true);
        self.clear_ghost_hidden_tracking();
        self.arm_reveal_black_clears();
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                BringWindowToTop, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindowAsync,
                SW_RESTORE, SW_SHOW,
            };
            let raw = self.game_hwnd.load(Ordering::Acquire);
            if raw != 0 {
                let hwnd = raw as HWND;
                let was_hidden =
                    IsWindowVisible(hwnd) == 0 || self.window_hidden.load(Ordering::Acquire);
                let was_iconic = IsIconic(hwnd) != 0;
                if was_hidden {
                    ShowWindowAsync(hwnd, SW_SHOW);
                }
                if was_iconic {
                    ShowWindowAsync(hwnd, SW_RESTORE);
                }
                self.window_hidden.store(false, Ordering::Release);
                if was_hidden || was_iconic {
                    // Defer BringWindowToTop + SetForegroundWindow to the game thread once
                    // `ShowWindowAsync` is pumped and `IsWindowVisible(hwnd) != 0`.
                    self.set_pending_foreground(true);
                } else {
                    BringWindowToTop(hwnd);
                    if SetForegroundWindow(hwnd) == 0 {
                        self.set_pending_foreground(true);
                    } else {
                        self.set_pending_foreground(false);
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            self.window_hidden.store(false, Ordering::Release);
            self.set_pending_foreground(true);
        }
        // Wake after queueing `ShowWindowAsync` so the sleeping Ghost/Eco game thread pumps it immediately.
        self.eco.wake_pacer();
    }

    /// Explicitly show or hide the game window.
    pub fn set_window_visible(&self, visible: bool) {
        if visible {
            self.clear_ghost_hidden_tracking();
            self.arm_reveal_black_clears();
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                ShowWindowAsync, SW_HIDE, SW_SHOWNA,
            };
            let raw = self.game_hwnd.load(Ordering::Acquire);
            if raw != 0 {
                ShowWindowAsync(raw as HWND, if visible { SW_SHOWNA } else { SW_HIDE });
                self.window_hidden.store(!visible, Ordering::Release);
            }
        }
        #[cfg(not(windows))]
        {
            self.window_hidden.store(!visible, Ordering::Release);
        }
    }

    /// Request graceful window close (`WM_CLOSE`) when the supervisor sends `Shutdown`.
    pub fn post_close(&self) -> bool {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                return PostMessageW(raw as HWND, WM_CLOSE, 0, 0) != 0;
            }
        }
        false
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) mod x86_window {
    use super::*;
    use crate::win32_util::win::is_running_under_wine;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize};
    use windows_sys::Win32::Foundation::{HWND, POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallWindowProcA, CallWindowProcW, DefWindowProcA, DefWindowProcW, GetAncestor,
        GetCursorPos, GetWindowLongA, GetWindowLongW, GetWindowRect, IsIconic, IsWindowUnicode,
        IsWindowVisible, LoadIconA, SendMessageA, SetWindowLongA, SetWindowLongW, SetWindowPos,
        WindowFromPoint, GA_ROOT, GWL_STYLE, GWL_WNDPROC, ICON_BIG, ICON_SMALL, SWP_NOACTIVATE,
        SWP_NOSIZE, SWP_NOZORDER, WM_ACTIVATE, WM_CLOSE, WM_DEVICECHANGE, WM_GETICON,
        WM_KILLFOCUS, WM_NCDESTROY, WM_SETFOCUS, WM_SETICON, WS_CAPTION, WS_POPUP,
    };

    type RawWndProc = unsafe extern "system" fn(HWND, u32, usize, isize) -> isize;

    static SUBCLASSED_HWND: AtomicIsize = AtomicIsize::new(0);
    static ORIG_WNDPROC: AtomicUsize = AtomicUsize::new(0);
    static SUBCLASS_IS_UNICODE: AtomicBool = AtomicBool::new(false);

    pub(crate) fn reset_subclass_state() {
        SUBCLASSED_HWND.store(0, Ordering::Release);
        ORIG_WNDPROC.store(0, Ordering::Release);
        SUBCLASS_IS_UNICODE.store(false, Ordering::Release);
    }

    /// Subclass the game window's `WndProc` once to observe `WM_DEVICECHANGE` (controller hotplug).
    pub(crate) unsafe fn subclass_game_window(hwnd: HWND) {
        if hwnd.is_null() {
            return;
        }
        let hwnd_raw = hwnd as isize;
        if SUBCLASSED_HWND.load(Ordering::Acquire) == hwnd_raw {
            return;
        }
        unsafe {
            let is_unicode = IsWindowUnicode(hwnd) != 0;
            let current = if is_unicode {
                GetWindowLongW(hwnd, GWL_WNDPROC) as usize
            } else {
                GetWindowLongA(hwnd, GWL_WNDPROC) as usize
            };
            let our_proc = hook_wndproc as *const c_void as usize;
            if current == 0 || current == our_proc {
                return;
            }
            SUBCLASS_IS_UNICODE.store(is_unicode, Ordering::Release);
            ORIG_WNDPROC.store(current, Ordering::Release);
            SUBCLASSED_HWND.store(hwnd_raw, Ordering::Release);
            let prev = if is_unicode {
                SetWindowLongW(hwnd, GWL_WNDPROC, our_proc as i32) as usize
            } else {
                SetWindowLongA(hwnd, GWL_WNDPROC, our_proc as i32) as usize
            };
            if prev == 0 {
                SUBCLASSED_HWND.store(0, Ordering::Release);
                ORIG_WNDPROC.store(0, Ordering::Release);
            } else if prev != current {
                ORIG_WNDPROC.store(prev, Ordering::Release);
            }
        }
    }

    unsafe extern "system" fn hook_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            WM_DEVICECHANGE => {
                crate::runtime::win32_input::notify_device_change();
            }
            WM_CLOSE => {
                crate::crash::set_shutdown_teardown(true);
                crate::crash::arm_wm_close_fallback_watchdog();
                if let Some(state) = crate::d3d8::gfx_state() {
                    state.eco.wake_pacer();
                }
            }
            WM_ACTIVATE => {
                if let Some(state) = crate::d3d8::gfx_state() {
                    let active = (wparam & 0xFFFF) != 0 && ((wparam >> 16) & 0xFFFF) == 0;
                    state.note_wm_focus(active);
                    state.eco.set_focused(active);
                    crate::dsound_proxy::notify_audio_state_changed();
                }
            }
            WM_SETFOCUS => {
                if let Some(state) = crate::d3d8::gfx_state() {
                    state.note_wm_focus(true);
                    state.eco.set_focused(true);
                    crate::dsound_proxy::notify_audio_state_changed();
                }
            }
            WM_KILLFOCUS => {
                if let Some(state) = crate::d3d8::gfx_state() {
                    state.note_wm_focus(false);
                    state.eco.set_focused(false);
                    crate::dsound_proxy::notify_audio_state_changed();
                }
            }
            _ => {}
        }
        let orig = ORIG_WNDPROC.load(Ordering::Acquire);
        let is_unicode = SUBCLASS_IS_UNICODE.load(Ordering::Acquire);
        if msg == WM_NCDESTROY && SUBCLASSED_HWND.load(Ordering::Acquire) == hwnd as isize {
            SUBCLASSED_HWND.store(0, Ordering::Release);
            ORIG_WNDPROC.store(0, Ordering::Release);
        }
        unsafe {
            if orig != 0 {
                let proc_fn: RawWndProc = std::mem::transmute(orig);
                if is_unicode {
                    CallWindowProcW(Some(proc_fn), hwnd, msg, wparam, lparam)
                } else {
                    CallWindowProcA(Some(proc_fn), hwnd, msg, wparam, lparam)
                }
            } else if is_unicode {
                DefWindowProcW(hwnd, msg, wparam, lparam)
            } else {
                DefWindowProcA(hwnd, msg, wparam, lparam)
            }
        }
    }

    /// Populate `ICON_BIG` from `pol.exe`'s embedded Crystal icon resource (#1) via statically
    /// linked `user32` (`SendMessageA` / `LoadIconA`), falling back to FFXI's own `ICON_SMALL`.
    pub(crate) unsafe fn ensure_window_big_icon(hwnd: HWND) {
        unsafe {
            if SendMessageA(hwnd, WM_GETICON, ICON_BIG as usize, 0) != 0 {
                return;
            }
            let self_mod = GetModuleHandleA(std::ptr::null());
            let mut hicon: isize = if !self_mod.is_null() {
                LoadIconA(self_mod, std::ptr::without_provenance(1)) as isize
            } else {
                0
            };
            if hicon == 0 {
                hicon = SendMessageA(hwnd, WM_GETICON, ICON_SMALL as usize, 0);
            }
            if hicon != 0 {
                let _ = SendMessageA(hwnd, WM_SETICON, ICON_BIG as usize, hicon);
                if SendMessageA(hwnd, WM_GETICON, ICON_SMALL as usize, 0) == 0 {
                    let _ = SendMessageA(hwnd, WM_SETICON, ICON_SMALL as usize, hicon);
                }
            }
        }
    }

    /// Snap a borderless fullscreen popup window on native Windows to its monitor origin if shifted.
    pub(crate) unsafe fn snap_borderless_fullscreen_to_monitor(hwnd: HWND) {
        if is_running_under_wine() {
            return;
        }
        unsafe {
            let style = GetWindowLongA(hwnd, GWL_STYLE) as u32;
            if (style & WS_POPUP) == 0 || (style & WS_CAPTION) != 0 {
                return;
            }
            let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(hwnd, &mut r) == 0 {
                return;
            }
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            if hmon.is_null() {
                return;
            }
            let mut mi: MONITORINFO = std::mem::zeroed();
            mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                let mon = mi.rcMonitor;
                if (r.right - r.left) >= (mon.right - mon.left)
                    && (r.bottom - r.top) >= (mon.bottom - mon.top)
                    && (r.left != mon.left || r.top != mon.top)
                {
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        mon.left,
                        mon.top,
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
        }
    }

    unsafe fn is_cursor_over_hwnd(hwnd: HWND) -> bool {
        unsafe {
            if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
                return false;
            }
            let mut pt = POINT { x: 0, y: 0 };
            let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            if GetCursorPos(&mut pt) == 0
                || GetWindowRect(hwnd, &mut rc) == 0
                || pt.x < rc.left
                || pt.x >= rc.right
                || pt.y < rc.top
                || pt.y >= rc.bottom
            {
                return false;
            }
            let under = WindowFromPoint(pt);
            under == hwnd || (!under.is_null() && GetAncestor(under, GA_ROOT) == hwnd)
        }
    }

    pub(crate) unsafe fn poll_hover_to_peek(hwnd: HWND, state: &GfxRuntimeState) {
        let hovered = state.eco.hover_to_peek_enabled()
            && !state.eco.is_focused()
            && !is_wine_wayland()
            && unsafe { is_cursor_over_hwnd(hwnd) };
        state.eco.set_hovered(hovered);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_supports_size_only_swp_nomove_on_windows_x11_and_wayland() {
        // Windows / X11 with desired_pos == None && desired_size.is_some() -> SWP_NOMOVE resize.
        assert_eq!(
            plan_window_placement(false, None, Some((1936, 1119)), |_, _, _, _| unreachable!()),
            Some(PlacementOp {
                x: 0,
                y: 0,
                w: 1936,
                h: 1119,
                no_move: true,
                no_size: false,
            })
        );

        // Windows / X11 with both pos and adjusted outer size -> move + resize.
        assert_eq!(
            plan_window_placement(false, Some((100, 50)), Some((1296, 759)), |_, _, _, _| true),
            Some(PlacementOp {
                x: 100,
                y: 50,
                w: 1296,
                h: 759,
                no_move: false,
                no_size: false,
            })
        );

        // Position only -> SWP_NOSIZE.
        assert_eq!(
            plan_window_placement(false, Some((100, 50)), None, |_, _, _, _| true),
            Some(PlacementOp {
                x: 100,
                y: 50,
                w: 0,
                h: 0,
                no_move: false,
                no_size: true,
            })
        );

        // Off-screen position rejected.
        assert_eq!(
            plan_window_placement(false, Some((-9000, 0)), Some((1280, 720)), |_, _, _, _| false),
            None
        );

        // Wine Wayland always drops desired_pos and resizes via SWP_NOMOVE.
        assert_eq!(
            plan_window_placement(true, Some((100, 50)), Some((1920, 1080)), |_, _, _, _| unreachable!()),
            Some(PlacementOp {
                x: 0,
                y: 0,
                w: 1920,
                h: 1080,
                no_move: true,
                no_size: false,
            })
        );
        assert_eq!(
            plan_window_placement(true, Some((100, 50)), None, |_, _, _, _| unreachable!()),
            None
        );

        // Tiny / degenerate sizes ignored.
        assert_eq!(
            plan_window_placement(false, None, Some((200, 150)), |_, _, _, _| true),
            None
        );
    }

    #[test]
    fn compose_window_rect_pairs_outer_origin_with_client_dimensions() {
        assert_eq!(
            compose_window_rect(120, 80, 1920, 1080),
            Some((120, 80, 1920, 1080))
        );
        // Rejects minimized (-32000,-32000) and undersized client rects.
        assert_eq!(compose_window_rect(-32_000, -32_000, 1920, 1080), None);
        assert_eq!(compose_window_rect(0, 0, 319, 240), None);
        assert_eq!(compose_window_rect(0, 0, 320, 239), None);
    }
}
