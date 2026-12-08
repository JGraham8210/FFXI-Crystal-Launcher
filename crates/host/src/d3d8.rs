//! 3-Tier Eco / Zero-GPU / Ghost Box D3D8 vtable interceptor.
//!
//! Hooks `Direct3DCreate8` -> `IDirect3D8::CreateDevice` (+0x3C) -> `IDirect3DDevice8` vtable:
//! - `Present`                (+0x3C / slot 15): focus/Ghost sync, frame sleep, telemetry, skip Present in 0-GPU/Ghost
//! - `CopyRects`              (+0x70 / slot 28): skipped in Zero-GPU / Ghost when unfocused
//! - `BeginScene`             (+0x88 / slot 34): skipped on real device in Zero-GPU / Ghost (strictly paired with EndScene)
//! - `EndScene`               (+0x8C / slot 35): skipped on real device in Zero-GPU / Ghost (strictly paired with BeginScene)
//! - `Clear`                  (+0x90 / slot 36): skipped in Zero-GPU / Ghost when unfocused
//! - `DrawPrimitive`          (+0x118 / slot 70): skipped in Zero-GPU / Ghost when unfocused
//! - `DrawIndexedPrimitive`   (+0x11C / slot 71): skipped in Zero-GPU / Ghost when unfocused
//! - `DrawPrimitiveUP`        (+0x120 / slot 72): skipped in Zero-GPU / Ghost when unfocused
//! - `DrawIndexedPrimitiveUP` (+0x124 / slot 73): skipped in Zero-GPU / Ghost when unfocused
//!
//! When Windower 4 (`Hook.dll`) or Ashita v4 (`Ashita.dll`) wraps `IDirect3DDevice8` in a proxy,
//! we hook BOTH the outer proxy (to drop `FFXiMain` draws with zero overhead while still allowing
//! Windower `prerender` / Ashita `d3d_present` Lua addon ticks to run) AND the real underlying
//! `d3d8.dll` device vtable (so overlay/ImGui draws and DXVK/D3D8 `Present` never touch the GPU).

use crate::eco::EcoController;
use crystal_ipc::Telemetry;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Shared runtime state observed by both the D3D8 render thread and IPC command thread.
pub struct GfxRuntimeState {
    pub eco: Arc<EcoController>,
    pub game_hwnd: AtomicIsize,
    pub window_hidden: AtomicBool,
    pub frame_count: AtomicU64,
    pub last_fps_x10: AtomicU64,
    wm_focused: AtomicBool,
    passthrough_only: AtomicBool,
    cleared_black_for_skip: AtomicBool,
    reveal_black_clears_left: AtomicU32,
    inner_real_hooked: AtomicBool,
    vtable_module_name: Mutex<String>,
    window_title: Mutex<Option<String>>,
    backbuffer_w: AtomicU32,
    backbuffer_h: AtomicU32,
    d3d_windowed: AtomicBool,
    has_desired_pos: AtomicBool,
    desired_x: AtomicI32,
    desired_y: AtomicI32,
    has_desired_size: AtomicBool,
    desired_w: AtomicU32,
    desired_h: AtomicU32,
    settled_initial_pos: AtomicBool,
}

impl GfxRuntimeState {
    pub fn new(eco: Arc<EcoController>) -> Self {
        Self {
            eco,
            game_hwnd: AtomicIsize::new(0),
            window_hidden: AtomicBool::new(false),
            frame_count: AtomicU64::new(0),
            last_fps_x10: AtomicU64::new(0),
            wm_focused: AtomicBool::new(true),
            passthrough_only: AtomicBool::new(false),
            cleared_black_for_skip: AtomicBool::new(false),
            reveal_black_clears_left: AtomicU32::new(0),
            inner_real_hooked: AtomicBool::new(false),
            vtable_module_name: Mutex::new(String::new()),
            window_title: Mutex::new(None),
            backbuffer_w: AtomicU32::new(0),
            backbuffer_h: AtomicU32::new(0),
            d3d_windowed: AtomicBool::new(false),
            has_desired_pos: AtomicBool::new(false),
            desired_x: AtomicI32::new(0),
            desired_y: AtomicI32::new(0),
            has_desired_size: AtomicBool::new(false),
            desired_w: AtomicU32::new(0),
            desired_h: AtomicU32::new(0),
            settled_initial_pos: AtomicBool::new(false),
        }
    }

    /// Observe `FFXiMain`'s own `WM_SETFOCUS` / `WM_KILLFOCUS` signal (via `SetPriorityClass`).
    pub fn note_wm_focus(&self, focused: bool) {
        self.wm_focused.store(focused, Ordering::Release);
    }

    /// Enable passthrough-only D3D8 observation (used for `XIris`, which owns frame pacing,
    /// high-FPS rendering, and an external D3D12 helper process).
    pub fn set_passthrough_only(&self, enabled: bool) {
        self.passthrough_only.store(enabled, Ordering::Release);
    }

    pub fn is_passthrough_only(&self) -> bool {
        self.passthrough_only.load(Ordering::Acquire)
    }

    pub fn d3d_hook_summary(&self) -> String {
        let mod_name = self
            .vtable_module_name
            .lock()
            .ok()
            .map(|g| g.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        if self.is_passthrough_only() {
            format!("vtable={mod_name} (passthrough/XIris)")
        } else if self.inner_real_hooked.load(Ordering::Acquire) {
            format!("vtable={mod_name} (inner_d3d8=hooked)")
        } else {
            format!("vtable={mod_name} (direct)")
        }
    }

    pub fn set_desired_window_pos(&self, pos: Option<(i32, i32)>) {
        match pos {
            Some((x, y)) => {
                self.desired_x.store(x, Ordering::Relaxed);
                self.desired_y.store(y, Ordering::Relaxed);
                self.has_desired_pos.store(true, Ordering::Release);
            }
            None => {
                self.has_desired_pos.store(false, Ordering::Release);
            }
        }
    }

    pub fn set_desired_window_size(&self, size: Option<(u32, u32)>) {
        match size {
            Some((w, h)) if w >= 320 && h >= 240 => {
                self.desired_w.store(w, Ordering::Relaxed);
                self.desired_h.store(h, Ordering::Relaxed);
                self.has_desired_size.store(true, Ordering::Release);
            }
            _ => {
                self.has_desired_size.store(false, Ordering::Release);
            }
        }
    }

    pub fn desired_window_pos(&self) -> Option<(i32, i32)> {
        self.has_desired_pos
            .load(Ordering::Acquire)
            .then(|| (self.desired_x.load(Ordering::Relaxed), self.desired_y.load(Ordering::Relaxed)))
    }

    pub fn desired_window_size(&self) -> Option<(u32, u32)> {
        self.has_desired_size
            .load(Ordering::Acquire)
            .then(|| (self.desired_w.load(Ordering::Relaxed), self.desired_h.load(Ordering::Relaxed)))
    }

    pub fn d3d_present_info(&self) -> Option<(u32, u32, bool)> {
        let w = self.backbuffer_w.load(Ordering::Acquire);
        let h = self.backbuffer_h.load(Ordering::Acquire);
        (w > 0 && h > 0).then(|| (w, h, self.d3d_windowed.load(Ordering::Relaxed)))
    }

    /// Reset transient per-game window & frame counters before relaunching `GameStart`
    /// inside an existing Keep-Signed-In host process.
    pub fn reset_for_next_game(&self) {
        self.game_hwnd.store(0, Ordering::Release);
        self.window_hidden.store(false, Ordering::Release);
        self.frame_count.store(0, Ordering::Release);
        self.last_fps_x10.store(0, Ordering::Release);
        self.wm_focused.store(true, Ordering::Release);
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(0, Ordering::Release);
        self.inner_real_hooked.store(false, Ordering::Release);
        if let Ok(mut g) = self.vtable_module_name.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.window_title.lock() {
            *g = None;
        }
        self.backbuffer_w.store(0, Ordering::Release);
        self.backbuffer_h.store(0, Ordering::Release);
        self.d3d_windowed.store(false, Ordering::Release);
        self.settled_initial_pos.store(false, Ordering::Release);
        self.eco.clear_summon_grace();
        self.eco.set_external_focus(None);
        self.eco.set_auto_login_active(false);
        #[cfg(all(windows, target_arch = "x86"))]
        win32_hooks::reset_hook_state();
    }

    #[inline]
    fn arm_reveal_black_clears(&self) {
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(3, Ordering::Release);
    }

    #[inline]
    pub(crate) fn reset_black_clear_budget(&self) {
        self.cleared_black_for_skip.store(false, Ordering::Release);
        self.reveal_black_clears_left.store(0, Ordering::Release);
    }

    /// Returns `true` when `maybe_present_single_black_clear` should emit a black clear + Present
    /// frame: emits 1 frame on normal focus-loss into `Zero-GPU`, or up to 3 post-reveal frames
    /// when un-hiding a Ghost window straight into unfocused `Zero-GPU` (so async `ShowWindowAsync`
    /// + Wine/XWayland surface mapping always commit a clean black buffer).
    pub(crate) fn consume_black_clear_budget(&self) -> bool {
        if self.window_hidden.load(Ordering::Acquire) {
            return false;
        }
        let mut left = self.reveal_black_clears_left.load(Ordering::Acquire);
        while left > 0 {
            match self.reveal_black_clears_left.compare_exchange_weak(
                left,
                left - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.cleared_black_for_skip.store(true, Ordering::Release);
                    return true;
                }
                Err(actual) => left = actual,
            }
        }
        !self.cleared_black_for_skip.swap(true, Ordering::AcqRel)
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub(crate) fn cache_window_title(&self, title: Option<String>) {
        if let Ok(mut g) = self.window_title.lock() {
            *g = title;
        }
    }

    /// Align Win32 window visibility with `eco.should_hide_window()` via non-blocking
    /// `ShowWindowAsync` so IPC commands (`SetEcoMode`, `SetExternalFocus`) hide/reveal Ghost
    /// windows immediately without waiting on a sleeping `Present`.
    pub fn sync_window_visibility(&self) {
        if self.is_passthrough_only() {
            return;
        }
        let want_hidden = self.eco.should_hide_window();
        let currently_hidden = self.window_hidden.load(Ordering::Acquire);
        if want_hidden == currently_hidden {
            return;
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                ShowWindowAsync, SW_HIDE, SW_SHOWNA,
            };
            let raw = self.game_hwnd.load(Ordering::Acquire);
            if raw == 0 {
                return;
            }
            let hwnd = raw as HWND;
            if want_hidden {
                ShowWindowAsync(hwnd, SW_HIDE);
                self.window_hidden.store(true, Ordering::Release);
            } else {
                // Force post-map black clear frames if revealing straight into Zero-GPU.
                self.arm_reveal_black_clears();
                ShowWindowAsync(hwnd, SW_SHOWNA);
                self.window_hidden.store(false, Ordering::Release);
            }
        }
        #[cfg(not(windows))]
        {
            if !want_hidden {
                self.arm_reveal_black_clears();
            }
            self.window_hidden.store(want_hidden, Ordering::Release);
        }
    }

    /// Move (and optionally resize) the live game window.
    pub fn arrange_window(&self, x: i32, y: i32, width: Option<u32>, height: Option<u32>) {
        self.set_desired_window_pos(Some((x, y)));
        if let (Some(w), Some(h)) = (width, height) {
            self.set_desired_window_size(Some((w, h)));
        }
        self.settled_initial_pos.store(true, Ordering::Release);
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetSystemMetrics, SetWindowPos, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
                SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE,
                SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
            };
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                if is_wine_wayland() {
                    if let (Some(w), Some(h)) = (width, height)
                        && w >= 320
                        && h >= 240
                    {
                        SetWindowPos(
                            raw as HWND,
                            std::ptr::null_mut(),
                            0,
                            0,
                            w as i32,
                            h as i32,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                        );
                    }
                    return;
                }
                let (cx, cy, flags) = match (width, height) {
                    (Some(w), Some(h)) if w >= 320 && h >= 240 => (
                        w as i32,
                        h as i32,
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                    ),
                    _ => (
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                    ),
                };
                let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                let check_w = if cx > 0 { cx } else { 640 };
                let check_h = if cy > 0 { cy } else { 480 };
                let on_screen = vw <= 0
                    || vh <= 0
                    || (x + check_w > vx + 64
                        && x < vx + vw - 64
                        && y + check_h > vy + 64
                        && y < vy + vh - 64);
                if on_screen {
                    SetWindowPos(raw as HWND, std::ptr::null_mut(), x, y, cx, cy, flags);
                }
            }
        }
    }

    /// Resize the live game window in physical pixels without touching its `(x, y)` origin.
    /// Critical under Wine/XWayland because borderless `WS_POPUP` windows emit fixed `WM_NORMAL_HINTS`
    /// (`min == max == current size`), which blocks Wayland compositors from expanding a window back
    /// after shrinking unless the Win32 `HWND` itself is resized.
    pub fn resize_window_only(&self, width: u32, height: u32) {
        if width < 320 || height < 240 {
            return;
        }
        self.set_desired_window_size(Some((width, height)));
        self.settled_initial_pos.store(true, Ordering::Release);
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SetWindowPos, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER,
            };
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                SetWindowPos(
                    raw as HWND,
                    std::ptr::null_mut(),
                    0,
                    0,
                    width as i32,
                    height as i32,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                );
            }
        }
    }

    /// Snapshot current Win32 `WINDOWPLACEMENT` (un-maximizing without focus steal if zoomed)
    /// so Layout Undo can restore both normal bounds and maximized state.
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

    pub fn snapshot_telemetry(&self) -> Telemetry {
        #[cfg(windows)]
        let window_rect = unsafe {
            use windows_sys::Win32::Foundation::{HWND, RECT};
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetWindowRect, IsIconic, IsWindowVisible,
            };
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                let hwnd = raw as HWND;
                if IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 {
                    let mut r = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    if GetWindowRect(hwnd, &mut r) != 0 {
                        let w = r.right - r.left;
                        let h = r.bottom - r.top;
                        if w >= 320 && h >= 240 && r.left > -16_000 && r.top > -16_000 {
                            Some((r.left, r.top, w as u32, h as u32))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        #[cfg(not(windows))]
        let window_rect = None;

        let cached_title = self.window_title.lock().ok().and_then(|g| g.clone());
        #[cfg(windows)]
        let window_title = cached_title.or_else(|| unsafe {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SendMessageTimeoutW, SMTO_ABORTIFHUNG, WM_GETTEXT,
            };
            let raw = self.game_hwnd.load(Ordering::Relaxed);
            if raw == 0 {
                return None;
            }
            let mut buf = [0u16; 256];
            let mut copied: usize = 0;
            let ok = SendMessageTimeoutW(
                raw as HWND,
                WM_GETTEXT,
                buf.len(),
                buf.as_mut_ptr() as isize,
                SMTO_ABORTIFHUNG,
                10,
                &mut copied,
            );
            if ok != 0 && copied > 0 {
                let len = copied.min(buf.len() - 1);
                let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
                let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
                if !s.is_empty() {
                    if let Ok(mut g) = self.window_title.lock() {
                        *g = Some(s.clone());
                    }
                    return Some(s);
                }
            }
            None
        });
        #[cfg(not(windows))]
        let window_title = cached_title;

        Telemetry {
            fps: (self.last_fps_x10.load(Ordering::Relaxed) as f32) / 10.0,
            gpu_draw_skipped: !self.is_passthrough_only() && self.eco.should_skip_gpu_draw(),
            window_hidden: self.window_hidden.load(Ordering::Acquire),
            focused: self.eco.is_focused(),
            frame_count: self.frame_count.load(Ordering::Relaxed),
            window_rect,
            window_title,
        }
    }

    /// Bring the game window back to foreground (used for Ghost Box summon & FocusWindow).
    pub fn summon_window(&self) {
        self.eco.arm_summon_grace(Duration::from_millis(1600));
        self.wm_focused.store(true, Ordering::Release);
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
                if IsWindowVisible(hwnd) == 0 || self.window_hidden.load(Ordering::Acquire) {
                    ShowWindowAsync(hwnd, SW_SHOW);
                }
                if IsIconic(hwnd) != 0 {
                    ShowWindowAsync(hwnd, SW_RESTORE);
                }
                BringWindowToTop(hwnd);
                SetForegroundWindow(hwnd);
                self.window_hidden.store(false, Ordering::Release);
            }
        }
        #[cfg(not(windows))]
        {
            self.window_hidden.store(false, Ordering::Release);
        }
    }

    /// Explicitly show or hide the game window.
    pub fn set_window_visible(&self, visible: bool) {
        if visible {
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
                let hwnd = raw as HWND;
                ShowWindowAsync(hwnd, if visible { SW_SHOWNA } else { SW_HIDE });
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
                let hwnd = raw as HWND;
                return PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0;
            }
        }
        false
    }
}

static GFX_STATE: OnceLock<Arc<GfxRuntimeState>> = OnceLock::new();

pub fn init_gfx_state(eco: Arc<EcoController>) -> Arc<GfxRuntimeState> {
    GFX_STATE
        .get_or_init(|| Arc::new(GfxRuntimeState::new(eco)))
        .clone()
}

#[cfg(all(windows, target_arch = "x86"))]
pub fn gfx_state() -> Option<&'static Arc<GfxRuntimeState>> {
    GFX_STATE.get()
}

#[cfg(windows)]
static IS_WINE: OnceLock<bool> = OnceLock::new();
#[cfg(windows)]
static IS_WINE_WAYLAND: OnceLock<bool> = OnceLock::new();

#[cfg(windows)]
#[inline]
fn is_running_under_wine() -> bool {
    *IS_WINE.get_or_init(|| unsafe {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        !ntdll.is_null() && GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast()).is_some()
    })
}

#[cfg(windows)]
#[inline]
fn is_wine_wayland() -> bool {
    *IS_WINE_WAYLAND.get_or_init(|| {
        is_running_under_wine()
            && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    })
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32_hooks {
    use super::*;
    use crate::iat::{module_image_slice, patch_iat_all_modules, patch_iat_in_module};
    use std::ffi::c_void;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{HMODULE, HWND, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleA, GetModuleHandleExA, GetProcAddress,
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READWRITE,
        PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetSystemMetrics, GetWindowLongA, GetWindowRect, GetWindowTextW,
        IsIconic, IsWindowVisible, SetWindowPos, GWL_STYLE, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        WS_CAPTION, WS_POPUP,
    };

    const ID3D8_SLOT_CREATE_DEVICE: usize = 0x3C / 4; // 15
    const DEV8_SLOT_PRESENT: usize = 0x3C / 4; // 15
    const DEV8_SLOT_COPY_RECTS: usize = 0x70 / 4; // 28
    const DEV8_SLOT_BEGIN_SCENE: usize = 0x88 / 4; // 34
    const DEV8_SLOT_END_SCENE: usize = 0x8C / 4; // 35
    const DEV8_SLOT_CLEAR: usize = 0x90 / 4; // 36
    const DEV8_SLOT_DRAW_PRIMITIVE: usize = 0x118 / 4; // 70
    const DEV8_SLOT_DRAW_INDEXED_PRIMITIVE: usize = 0x11C / 4; // 71
    const DEV8_SLOT_DRAW_PRIMITIVE_UP: usize = 0x120 / 4; // 72
    const DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP: usize = 0x124 / 4; // 73

    const D3DCLEAR_TARGET: u32 = 0x0000_0001;

    type FnDirect3DCreate8 = unsafe extern "system" fn(u32) -> *mut c_void;
    type FnCreateDevice = unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        HWND,
        u32,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnPresent = unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        HWND,
        *const c_void,
    ) -> i32;
    type FnCopyRects = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const c_void,
        u32,
        *mut c_void,
        *const c_void,
    ) -> i32;
    type FnScene = unsafe extern "system" fn(*mut c_void) -> i32;
    type FnClear = unsafe extern "system" fn(
        *mut c_void,
        u32,
        *const c_void,
        u32,
        u32,
        f32,
        u32,
    ) -> i32;
    type FnDrawPrimitive = unsafe extern "system" fn(*mut c_void, u32, u32, u32) -> i32;
    type FnDrawIndexedPrimitive =
        unsafe extern "system" fn(*mut c_void, u32, u32, u32, u32, u32) -> i32;
    type FnDrawPrimitiveUP =
        unsafe extern "system" fn(*mut c_void, u32, u32, *const c_void, u32) -> i32;
    type FnDrawIndexedPrimitiveUP = unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        u32,
        u32,
        *const c_void,
        u32,
        *const c_void,
        u32,
    ) -> i32;

    static ORIG_D3D_CREATE8: AtomicUsize = AtomicUsize::new(0);
    static HOOK_LAYER_D3D_CREATE8: AtomicUsize = AtomicUsize::new(0);
    static EXPECTED_D3D8_MOD: AtomicUsize = AtomicUsize::new(0);
    static EXPECTED_D3D_CREATE8: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_DEVICE: AtomicUsize = AtomicUsize::new(0);

    // Outer device originals (FFXiMain's IDirect3DDevice8 — either real d3d8.dll or Ashita/Windower proxy)
    static ORIG_PRESENT: AtomicUsize = AtomicUsize::new(0);
    static ORIG_COPY_RECTS: AtomicUsize = AtomicUsize::new(0);
    static ORIG_BEGIN_SCENE: AtomicUsize = AtomicUsize::new(0);
    static ORIG_END_SCENE: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CLEAR: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DRAW_PRIM: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DRAW_IDX_PRIM: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DRAW_PRIM_UP: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DRAW_IDX_PRIM_UP: AtomicUsize = AtomicUsize::new(0);
    static OUTER_SCENE_OPEN: AtomicBool = AtomicBool::new(false);

    // Inner real d3d8.dll device originals (used when Ashita/Windower wraps the real device)
    static INNER_ORIG_PRESENT: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_COPY_RECTS: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_BEGIN_SCENE: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_END_SCENE: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_CLEAR: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_DRAW_PRIM: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_DRAW_IDX_PRIM: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_DRAW_PRIM_UP: AtomicUsize = AtomicUsize::new(0);
    static INNER_ORIG_DRAW_IDX_PRIM_UP: AtomicUsize = AtomicUsize::new(0);
    static INNER_SCENE_OPEN: AtomicBool = AtomicBool::new(false);

    /// Flat hot-path mirror of `GfxRuntimeState::frame_skip_active`, updated once per `Present`
    /// and read with `Ordering::Relaxed` across all outer/inner draw hooks (zero `OnceLock`/`Arc`
    /// indirection per draw call).
    static FAST_FRAME_SKIP: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static LAST_FRAME_START: std::cell::Cell<Option<(Instant, Instant)>> =
            const { std::cell::Cell::new(None) };
        static IN_D3D_CREATE8: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Pin the authoritative `d3d8.dll` wrapper module handle preloaded by `com.rs` (dgVoodoo2,
    /// XIris, DXVK-D3D8, or PlayOnlineViewer `d3d8.dll`) so an early `SysWOW64\d3d8.dll` loaded
    /// by a third-party overlay/AV never hijacks `Direct3DCreate8` or breaks proxy unwrapping.
    pub fn set_expected_wrapper_module(h: *mut c_void) {
        if h.is_null() {
            EXPECTED_D3D8_MOD.store(0, Ordering::SeqCst);
            EXPECTED_D3D_CREATE8.store(0, Ordering::SeqCst);
            return;
        }
        unsafe {
            if module_image_slice(h).is_none() {
                return;
            }
            let create_addr = GetProcAddress(h, c"Direct3DCreate8".as_ptr().cast())
                .map_or(0, |f| f as usize);
            EXPECTED_D3D8_MOD.store(h as usize, Ordering::SeqCst);
            if create_addr != 0 && !is_our_d3d8_hook_fn(create_addr) {
                EXPECTED_D3D_CREATE8.store(create_addr, Ordering::SeqCst);
            }
        }
    }

    /// Reset ONLY transient per-game scene & frame-pacing state between Keep-Signed-In
    /// `GameStart` cycles. Never clear `ORIG_*` or `INNER_ORIG_*` function pointers because
    /// `d3d8.dll` (and `Hook.dll` / `Ashita.dll`) stays loaded across cycles with its vtable
    /// slots still pointing to our hook functions.
    pub fn reset_hook_state() {
        FAST_FRAME_SKIP.store(false, Ordering::Release);
        OUTER_SCENE_OPEN.store(false, Ordering::Release);
        INNER_SCENE_OPEN.store(false, Ordering::Release);
        LAST_FRAME_START.with(|c| c.set(None));
    }

    #[inline]
    fn is_our_d3d8_hook_fn(addr: usize) -> bool {
        addr == hook_direct3d_create8 as *const c_void as usize
            || addr == hook_create_device as *const c_void as usize
            || is_our_device_slot_hook(DEV8_SLOT_PRESENT, addr)
            || is_our_device_slot_hook(DEV8_SLOT_COPY_RECTS, addr)
            || is_our_device_slot_hook(DEV8_SLOT_BEGIN_SCENE, addr)
            || is_our_device_slot_hook(DEV8_SLOT_END_SCENE, addr)
            || is_our_device_slot_hook(DEV8_SLOT_CLEAR, addr)
            || is_our_device_slot_hook(DEV8_SLOT_DRAW_PRIMITIVE, addr)
            || is_our_device_slot_hook(DEV8_SLOT_DRAW_INDEXED_PRIMITIVE, addr)
            || is_our_device_slot_hook(DEV8_SLOT_DRAW_PRIMITIVE_UP, addr)
            || is_our_device_slot_hook(DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP, addr)
    }

    #[inline]
    fn is_our_device_slot_hook(slot: usize, addr: usize) -> bool {
        match slot {
            DEV8_SLOT_PRESENT => {
                addr == hook_present as *const c_void as usize
                    || addr == inner_hook_present as *const c_void as usize
            }
            DEV8_SLOT_COPY_RECTS => {
                addr == hook_copy_rects as *const c_void as usize
                    || addr == inner_hook_copy_rects as *const c_void as usize
            }
            DEV8_SLOT_BEGIN_SCENE => {
                addr == hook_begin_scene as *const c_void as usize
                    || addr == inner_hook_begin_scene as *const c_void as usize
            }
            DEV8_SLOT_END_SCENE => {
                addr == hook_end_scene as *const c_void as usize
                    || addr == inner_hook_end_scene as *const c_void as usize
            }
            DEV8_SLOT_CLEAR => {
                addr == hook_clear as *const c_void as usize
                    || addr == inner_hook_clear as *const c_void as usize
            }
            DEV8_SLOT_DRAW_PRIMITIVE => {
                addr == hook_draw_primitive as *const c_void as usize
                    || addr == inner_hook_draw_primitive as *const c_void as usize
            }
            DEV8_SLOT_DRAW_INDEXED_PRIMITIVE => {
                addr == hook_draw_indexed_primitive as *const c_void as usize
                    || addr == inner_hook_draw_indexed_primitive as *const c_void as usize
            }
            DEV8_SLOT_DRAW_PRIMITIVE_UP => {
                addr == hook_draw_primitive_up as *const c_void as usize
                    || addr == inner_hook_draw_primitive_up as *const c_void as usize
            }
            DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP => {
                addr == hook_draw_indexed_primitive_up as *const c_void as usize
                    || addr == inner_hook_draw_indexed_primitive_up as *const c_void as usize
            }
            _ => false,
        }
    }

    unsafe fn record_orig_d3d_create8(orig: *const c_void) {
        let addr = orig as usize;
        if addr == 0 || is_our_d3d8_hook_fn(addr) {
            return;
        }
        unsafe {
            let hmod = module_from_address(addr);
            let name = module_basename(hmod);
            if name.eq_ignore_ascii_case("d3d8.dll") {
                ORIG_D3D_CREATE8.store(addr, Ordering::SeqCst);
            } else {
                // Hook layer (`Hook.dll` / `Ashita.dll`) intercepted `FFXiMain`'s IAT.
                HOOK_LAYER_D3D_CREATE8.store(addr, Ordering::SeqCst);
                let _ = ORIG_D3D_CREATE8.compare_exchange(
                    0,
                    addr,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }

    pub unsafe fn install_in_module(module: *mut c_void) {
        unsafe {
            let replacement = hook_direct3d_create8 as *const c_void;
            if let Some(orig) =
                patch_iat_in_module(module, "d3d8.dll", "Direct3DCreate8", replacement)
                && orig != replacement
            {
                record_orig_d3d_create8(orig);
            }
        }
    }

    pub unsafe fn install_all() {
        unsafe {
            let replacement = hook_direct3d_create8 as *const c_void;
            if let Some(orig) =
                patch_iat_all_modules("d3d8.dll", "Direct3DCreate8", replacement)
                && orig != replacement
            {
                record_orig_d3d_create8(orig);
            }
        }
    }

    unsafe fn patch_vtable_slot(
        com_obj: *mut c_void,
        slot_idx: usize,
        replacement: *const c_void,
        orig_store: &AtomicUsize,
    ) {
        let obj_addr = com_obj as usize;
        if obj_addr < 0x10000 || (obj_addr & 3) != 0 {
            return;
        }
        unsafe {
            if !is_readable(obj_addr, std::mem::size_of::<usize>()) {
                return;
            }
            let vtable = *(com_obj as *const *mut usize);
            let vt_addr = vtable as usize;
            let Some(byte_off) = slot_idx.checked_mul(std::mem::size_of::<usize>()) else {
                return;
            };
            let Some(slot_addr) = vt_addr.checked_add(byte_off) else {
                return;
            };
            if vt_addr < 0x10000
                || (vt_addr & 3) != 0
                || !is_readable(slot_addr, std::mem::size_of::<usize>())
            {
                return;
            }
            let slot = slot_addr as *mut usize;
            let current = (*(slot as *const AtomicUsize)).load(Ordering::Acquire);
            if current == replacement as usize || is_our_d3d8_hook_fn(current) {
                return;
            }
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                slot as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            let temp_prot = if got != 0 && (mbi.Protect & 0xF0) != 0 {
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
                (*(slot as *const AtomicUsize)).store(replacement as usize, Ordering::Release);
                let _ = VirtualProtect(
                    slot as *const c_void,
                    std::mem::size_of::<usize>(),
                    old_prot,
                    &mut old_prot,
                );
            }
        }
    }

    unsafe fn is_readable(addr: usize, len: usize) -> bool {
        if addr < 0x10000 || len == 0 {
            return false;
        }
        unsafe {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                addr as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 || mbi.State != MEM_COMMIT {
                return false;
            }
            if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 {
                return false;
            }
            let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            addr.saturating_add(len) <= region_end
        }
    }

    unsafe fn module_from_address(addr: usize) -> HMODULE {
        if addr < 0x10000 {
            return std::ptr::null_mut();
        }
        unsafe {
            let mut hmod: HMODULE = std::ptr::null_mut();
            let ok = GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                addr as *const u8,
                &mut hmod,
            );
            if ok != 0 { hmod } else { std::ptr::null_mut() }
        }
    }

    unsafe fn module_basename(hmod: HMODULE) -> String {
        if hmod.is_null() {
            return "unknown".into();
        }
        unsafe {
            let mut buf = [0u16; 260];
            let n = GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) as usize;
            if n == 0 || n >= buf.len() {
                return "unknown".into();
            }
            let full = String::from_utf16_lossy(&buf[..n]);
            full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
        }
    }

    /// Validate that `cand` points to a real `d3d8.dll` `IDirect3DDevice8` COM object (whose
    /// vtable and unhooked IUnknown/TestCooperativeLevel slots live strictly inside `d3d8.dll`'s
    /// loaded image, while hooked device slots live either inside `d3d8.dll` or at our own hook
    /// functions on Keep-Signed-In relaunches).
    unsafe fn looks_like_real_d3d8_device(
        cand: *mut c_void,
        d3d8_base: usize,
        d3d8_end: usize,
    ) -> bool {
        let p = cand as usize;
        if p < 0x10000 || (p & 3) != 0 {
            return false;
        }
        unsafe {
            if !is_readable(p, 4) {
                return false;
            }
            let vtbl = *(p as *const usize);
            if vtbl < d3d8_base || (vtbl & 3) != 0 || vtbl.saturating_add(74 * 4) > d3d8_end {
                return false;
            }
            if !is_readable(vtbl, 74 * 4) {
                return false;
            }
            const UNHOOKED_SLOTS: [usize; 4] = [0, 1, 2, 3];
            const HOOKABLE_SLOTS: [usize; 9] = [15, 28, 34, 35, 36, 70, 71, 72, 73];
            let vptr = vtbl as *const usize;
            for &slot in &UNHOOKED_SLOTS {
                let fn_addr = *vptr.add(slot);
                if fn_addr < d3d8_base || fn_addr >= d3d8_end {
                    return false;
                }
            }
            for &slot in &HOOKABLE_SLOTS {
                let fn_addr = *vptr.add(slot);
                let in_d3d8 = fn_addr >= d3d8_base && fn_addr < d3d8_end;
                if !in_d3d8 && !is_our_device_slot_hook(slot, fn_addr) {
                    return false;
                }
            }
            let p_present = *vptr.add(DEV8_SLOT_PRESENT);
            let p_begin = *vptr.add(DEV8_SLOT_BEGIN_SCENE);
            let p_end = *vptr.add(DEV8_SLOT_END_SCENE);
            let p_clear = *vptr.add(DEV8_SLOT_CLEAR);
            let p_draw = *vptr.add(DEV8_SLOT_DRAW_PRIMITIVE);
            p_present != p_begin
                && p_present != p_end
                && p_present != p_clear
                && p_present != p_draw
                && p_begin != p_end
        }
    }

    /// Locate the wrapped real `d3d8.dll` `IDirect3DDevice8*` inside a Windower 4 or Ashita v4
    /// proxy device object using `VirtualQuery`-guarded pointer inspection (zero hardcoded offsets).
    unsafe fn find_wrapped_real_d3d8_device(
        proxy_dev: *mut c_void,
        d3d8_mod: HMODULE,
    ) -> Option<*mut c_void> {
        if proxy_dev.is_null() || d3d8_mod.is_null() {
            return None;
        }
        unsafe {
            let slice = module_image_slice(d3d8_mod)?;
            let d3d8_base = slice.as_ptr() as usize;
            let d3d8_end = d3d8_base.saturating_add(slice.len());
            let base = proxy_dev as usize;

            // Direct member scan inside proxy object (+4..=+256)
            for off in (4..=256).step_by(4) {
                let Some(addr) = base.checked_add(off) else {
                    break;
                };
                if !is_readable(addr, 4) {
                    break;
                }
                let cand = *(addr as *const *mut c_void);
                if cand != proxy_dev && looks_like_real_d3d8_device(cand, d3d8_base, d3d8_end) {
                    return Some(cand);
                }
            }

            // Single-hop nested sub-object fallback (+4..=+64 -> +0..=+64)
            for off in (4..=64).step_by(4) {
                let Some(addr) = base.checked_add(off) else {
                    break;
                };
                if !is_readable(addr, 4) {
                    break;
                }
                let sub = *(addr as *const usize);
                if sub < 0x10000 || (sub & 3) != 0 || sub == base {
                    continue;
                }
                for sub_off in (0..=64).step_by(4) {
                    let Some(sub_addr) = sub.checked_add(sub_off) else {
                        break;
                    };
                    if !is_readable(sub_addr, 4) {
                        break;
                    }
                    let cand = *(sub_addr as *const *mut c_void);
                    if cand != proxy_dev && looks_like_real_d3d8_device(cand, d3d8_base, d3d8_end) {
                        return Some(cand);
                    }
                }
            }
            None
        }
    }

    unsafe extern "system" fn hook_direct3d_create8(sdk_version: u32) -> *mut c_void {
        let reentered = IN_D3D_CREATE8.with(|c| c.replace(true));
        struct ReentryGuard(bool);
        impl Drop for ReentryGuard {
            fn drop(&mut self) {
                if !self.0 {
                    IN_D3D_CREATE8.with(|c| c.set(false));
                }
            }
        }
        let _guard = ReentryGuard(reentered);

        let expected = EXPECTED_D3D_CREATE8.load(Ordering::Acquire);
        let real_d3d8 = if expected != 0 {
            expected
        } else {
            ORIG_D3D_CREATE8.load(Ordering::Acquire)
        };
        let hook_layer = HOOK_LAYER_D3D_CREATE8.load(Ordering::Acquire);
        let target = if !reentered && hook_layer != 0 {
            hook_layer
        } else {
            real_d3d8
        };
        if target == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnDirect3DCreate8 = std::mem::transmute(target);
            let d3d8 = f(sdk_version);
            if !reentered && !d3d8.is_null() {
                patch_vtable_slot(
                    d3d8,
                    ID3D8_SLOT_CREATE_DEVICE,
                    hook_create_device as *const c_void,
                    &ORIG_CREATE_DEVICE,
                );
            }
            d3d8
        }
    }

    unsafe extern "system" fn hook_create_device(
        this: *mut c_void,
        adapter: u32,
        device_type: u32,
        focus_window: HWND,
        behavior_flags: u32,
        present_params: *mut c_void,
        out_device: *mut *mut c_void,
    ) -> i32 {
        let orig = ORIG_CREATE_DEVICE.load(Ordering::Relaxed);
        if orig == 0 {
            return -1;
        }
        unsafe {
            let f: FnCreateDevice = std::mem::transmute(orig);
            let hr = f(
                this,
                adapter,
                device_type,
                focus_window,
                behavior_flags,
                present_params,
                out_device,
            );
            if hr >= 0
                && !out_device.is_null()
                && is_readable(out_device as usize, std::mem::size_of::<usize>())
                && !(*out_device).is_null()
            {
                if let Some(state) = gfx_state() {
                    state.game_hwnd.store(focus_window as isize, Ordering::Release);
                    if !present_params.is_null() && is_readable(present_params as usize, 32) {
                        // D3DPRESENT_PARAMETERS8: +0x00 BackBufferWidth, +0x04 BackBufferHeight, +0x1C Windowed
                        let pp = present_params as *const u32;
                        let bb_w = std::ptr::read_unaligned(pp);
                        let bb_h = std::ptr::read_unaligned(pp.add(1));
                        let windowed = std::ptr::read_unaligned(pp.add(7)) != 0;
                        state.d3d_windowed.store(windowed, Ordering::Relaxed);
                        state.backbuffer_h.store(bb_h, Ordering::Relaxed);
                        state.backbuffer_w.store(bb_w, Ordering::Release);
                    }
                }
                if !focus_window.is_null() {
                    ensure_window_big_icon(focus_window);
                    if let Some(state) = gfx_state() {
                        state.settled_initial_pos.store(false, Ordering::Release);
                    }
                    if is_wine_wayland() {
                        if let Some((w, h)) = gfx_state().and_then(|s| s.desired_window_size()) {
                            SetWindowPos(
                                focus_window,
                                std::ptr::null_mut(),
                                0,
                                0,
                                w as i32,
                                h as i32,
                                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                        }
                    } else if let Some((tx, ty)) = gfx_state().and_then(|s| s.desired_window_pos())
                    {
                        let desired_sz = gfx_state().and_then(|s| s.desired_window_size());
                        let (cw, ch, flags) = match desired_sz {
                            Some((w, h)) => (w as i32, h as i32, SWP_NOZORDER | SWP_NOACTIVATE),
                            None => (0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE),
                        };
                        if is_pos_on_virtual_screen(tx, ty, cw, ch) {
                            SetWindowPos(focus_window, std::ptr::null_mut(), tx, ty, cw, ch, flags);
                        }
                    } else if !is_running_under_wine() {
                        let style = GetWindowLongA(focus_window, GWL_STYLE) as u32;
                        if (style & WS_POPUP) != 0 && (style & WS_CAPTION) == 0 {
                            let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                            if GetWindowRect(focus_window, &mut r) != 0 {
                                let w = r.right - r.left;
                                let h = r.bottom - r.top;
                                let hmon = MonitorFromWindow(focus_window, MONITOR_DEFAULTTONEAREST);
                                if !hmon.is_null() {
                                    let mut mi: MONITORINFO = std::mem::zeroed();
                                    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                                    if GetMonitorInfoW(hmon, &mut mi) != 0 {
                                        let mon = mi.rcMonitor;
                                        let mon_w = mon.right - mon.left;
                                        let mon_h = mon.bottom - mon.top;
                                        if w >= mon_w
                                            && h >= mon_h
                                            && (r.left != mon.left || r.top != mon.top)
                                        {
                                            SetWindowPos(
                                                focus_window,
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
                        }
                    }
                }

                let dev = *out_device;
                let dev_addr = dev as usize;
                if dev_addr < 0x10000
                    || (dev_addr & 3) != 0
                    || !is_readable(dev_addr, std::mem::size_of::<usize>())
                {
                    return hr;
                }
                let outer_vtbl = *(dev as *const usize);
                let outer_mod = module_from_address(outer_vtbl);
                let expected_mod = EXPECTED_D3D8_MOD.load(Ordering::Acquire) as HMODULE;
                let d3d8_mod = if !expected_mod.is_null() {
                    expected_mod
                } else {
                    GetModuleHandleA(c"d3d8.dll".as_ptr().cast())
                };
                let outer_mod_name = module_basename(outer_mod);
                let passthrough = gfx_state().is_some_and(|s| s.is_passthrough_only());
                let is_proxy = !passthrough && !d3d8_mod.is_null() && outer_mod != d3d8_mod;

                let mut hooked_inner = false;
                if is_proxy
                    && let Some(real_dev) = find_wrapped_real_d3d8_device(dev, d3d8_mod)
                {
                    let real_vtbl = *(real_dev as *const usize);
                    if real_vtbl != outer_vtbl {
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_PRESENT,
                            inner_hook_present as *const c_void,
                            &INNER_ORIG_PRESENT,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_COPY_RECTS,
                            inner_hook_copy_rects as *const c_void,
                            &INNER_ORIG_COPY_RECTS,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_BEGIN_SCENE,
                            inner_hook_begin_scene as *const c_void,
                            &INNER_ORIG_BEGIN_SCENE,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_END_SCENE,
                            inner_hook_end_scene as *const c_void,
                            &INNER_ORIG_END_SCENE,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_CLEAR,
                            inner_hook_clear as *const c_void,
                            &INNER_ORIG_CLEAR,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_DRAW_PRIMITIVE,
                            inner_hook_draw_primitive as *const c_void,
                            &INNER_ORIG_DRAW_PRIM,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_DRAW_INDEXED_PRIMITIVE,
                            inner_hook_draw_indexed_primitive as *const c_void,
                            &INNER_ORIG_DRAW_IDX_PRIM,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_DRAW_PRIMITIVE_UP,
                            inner_hook_draw_primitive_up as *const c_void,
                            &INNER_ORIG_DRAW_PRIM_UP,
                        );
                        patch_vtable_slot(
                            real_dev,
                            DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP,
                            inner_hook_draw_indexed_primitive_up as *const c_void,
                            &INNER_ORIG_DRAW_IDX_PRIM_UP,
                        );
                        hooked_inner = true;
                    }
                }

                if let Some(state) = gfx_state() {
                    state.inner_real_hooked.store(hooked_inner, Ordering::Release);
                    if let Ok(mut g) = state.vtable_module_name.lock() {
                        *g = outer_mod_name;
                    }
                }

                // Patch outer device vtable. Under `passthrough` (XIris D3D12), only observe
                // `Present` for focus/telemetry/initial window settle with zero draw-call overhead.
                patch_vtable_slot(dev, DEV8_SLOT_PRESENT, hook_present as *const c_void, &ORIG_PRESENT);
                if !passthrough {
                    patch_vtable_slot(
                        dev,
                        DEV8_SLOT_COPY_RECTS,
                        hook_copy_rects as *const c_void,
                        &ORIG_COPY_RECTS,
                    );
                    if !hooked_inner {
                        patch_vtable_slot(
                            dev,
                            DEV8_SLOT_BEGIN_SCENE,
                            hook_begin_scene as *const c_void,
                            &ORIG_BEGIN_SCENE,
                        );
                        patch_vtable_slot(
                            dev,
                            DEV8_SLOT_END_SCENE,
                            hook_end_scene as *const c_void,
                            &ORIG_END_SCENE,
                        );
                    }
                    patch_vtable_slot(dev, DEV8_SLOT_CLEAR, hook_clear as *const c_void, &ORIG_CLEAR);
                    patch_vtable_slot(
                        dev,
                        DEV8_SLOT_DRAW_PRIMITIVE,
                        hook_draw_primitive as *const c_void,
                        &ORIG_DRAW_PRIM,
                    );
                    patch_vtable_slot(
                        dev,
                        DEV8_SLOT_DRAW_INDEXED_PRIMITIVE,
                        hook_draw_indexed_primitive as *const c_void,
                        &ORIG_DRAW_IDX_PRIM,
                    );
                    patch_vtable_slot(
                        dev,
                        DEV8_SLOT_DRAW_PRIMITIVE_UP,
                        hook_draw_primitive_up as *const c_void,
                        &ORIG_DRAW_PRIM_UP,
                    );
                    patch_vtable_slot(
                        dev,
                        DEV8_SLOT_DRAW_INDEXED_PRIMITIVE_UP,
                        hook_draw_indexed_primitive_up as *const c_void,
                        &ORIG_DRAW_IDX_PRIM_UP,
                    );
                }
            }
            hr
        }
    }

    /// Guard against restoring a stale saved monitor coordinate completely off-screen.
    unsafe fn is_pos_on_virtual_screen(x: i32, y: i32, w: i32, h: i32) -> bool {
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

    /// `FFXiMain.dll` (`sub_100165B0`) registers `WndClass.hIcon = NULL` and only sends
    /// `WM_SETICON(ICON_SMALL)`, never `ICON_BIG`, leaving Linux/Wayland taskbars and Windows
    /// Alt-Tab with a generic/fallback icon. Populate `ICON_BIG` from `pol.exe`'s embedded
    /// Crystal icon resource (#1), falling back to FFXI's own `ICON_SMALL`.
    unsafe fn ensure_window_big_icon(hwnd: HWND) {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        const WM_GETICON: u32 = 0x007F;
        const WM_SETICON: u32 = 0x0080;
        const ICON_SMALL: usize = 0;
        const ICON_BIG: usize = 1;

        unsafe {
            let mut user32 = GetModuleHandleA(c"user32.dll".as_ptr().cast());
            if user32.is_null() {
                user32 = LoadLibraryA(c"user32.dll".as_ptr().cast());
            }
            if user32.is_null() {
                return;
            }
            let Some(p_send) = GetProcAddress(user32, c"SendMessageA".as_ptr().cast()) else {
                return;
            };
            let send_msg: unsafe extern "system" fn(HWND, u32, usize, isize) -> isize =
                std::mem::transmute(p_send);
            if send_msg(hwnd, WM_GETICON, ICON_BIG, 0) != 0 {
                return;
            }
            let mut hicon: isize = 0;
            if let Some(p_load) = GetProcAddress(user32, c"LoadIconA".as_ptr().cast()) {
                let load_icon: unsafe extern "system" fn(*mut c_void, *const u8) -> isize =
                    std::mem::transmute(p_load);
                let self_mod = GetModuleHandleA(std::ptr::null());
                if !self_mod.is_null() {
                    // Win32 `MAKEINTRESOURCEA(1)` for `pol.exe`'s embedded icon resource #1.
                    hicon = load_icon(self_mod, std::ptr::without_provenance(1));
                }
            }
            if hicon == 0 {
                hicon = send_msg(hwnd, WM_GETICON, ICON_SMALL, 0);
            }
            if hicon != 0 {
                let _ = send_msg(hwnd, WM_SETICON, ICON_BIG, hicon);
                if send_msg(hwnd, WM_GETICON, ICON_SMALL, 0) == 0 {
                    let _ = send_msg(hwnd, WM_SETICON, ICON_SMALL, hicon);
                }
            }
        }
    }

    #[inline(always)]
    fn frame_skip_active() -> bool {
        FAST_FRAME_SKIP.load(Ordering::Relaxed)
    }

    /// Clear the visible `Zero-GPU` window to solid black when transitioning into zero-draw mode
    /// (preventing frozen stale frames & OLED burn-in), then skip all subsequent presents.
    #[allow(clippy::too_many_arguments)]
    unsafe fn maybe_present_single_black_clear(
        this: *mut c_void,
        state: &GfxRuntimeState,
        clear_fn_addr: usize,
        present_fn_addr: usize,
        src_rect: *const c_void,
        dst_rect: *const c_void,
        dst_hwnd: HWND,
        dirty_region: *const c_void,
    ) {
        if !state.consume_black_clear_budget() {
            return;
        }
        unsafe {
            if clear_fn_addr != 0 {
                let clear_fn: FnClear = std::mem::transmute(clear_fn_addr);
                let _ = clear_fn(
                    this,
                    0,
                    std::ptr::null(),
                    D3DCLEAR_TARGET,
                    0xFF00_0000,
                    1.0,
                    0,
                );
            }
            if present_fn_addr != 0 {
                let present_fn: FnPresent = std::mem::transmute(present_fn_addr);
                let _ = present_fn(this, src_rect, dst_rect, dst_hwnd, dirty_region);
            }
        }
    }

    unsafe extern "system" fn hook_present(
        this: *mut c_void,
        src_rect: *const c_void,
        dst_rect: *const c_void,
        dst_hwnd: HWND,
        dirty_region: *const c_void,
    ) -> i32 {
        unsafe {
            let mut skip_now = false;
            let mut inner_hooked = false;

            if let Some(state) = gfx_state() {
                let passthrough = state.is_passthrough_only();
                let is_full = passthrough || state.eco.is_full_mode();
                let frames = state.frame_count.fetch_add(1, Ordering::Relaxed) + 1;
                let hwnd = state.game_hwnd.load(Ordering::Acquire) as HWND;
                if !hwnd.is_null() {
                    if !is_full || frames == 1 || frames.is_multiple_of(15) {
                        let fg = GetForegroundWindow();
                        let visible = IsWindowVisible(hwnd) != 0;
                        let iconic = IsIconic(hwnd) != 0;
                        let win32_focused = if is_running_under_wine() {
                            visible
                                && !iconic
                                && fg == hwnd
                                && state.wm_focused.load(Ordering::Acquire)
                        } else {
                            visible && !iconic && fg == hwnd
                        };
                        state.eco.set_focused(win32_focused);
                    }
                    if frames == 1 || frames.is_multiple_of(30) {
                        let mut title_buf = [0u16; 256];
                        let n = GetWindowTextW(
                            hwnd,
                            title_buf.as_mut_ptr(),
                            title_buf.len() as i32,
                        ) as usize;
                        if n > 0 && n < title_buf.len() {
                            let s = String::from_utf16_lossy(&title_buf[..n]).trim().to_string();
                            state.cache_window_title((!s.is_empty()).then_some(s));
                        }
                    }
                    if !passthrough && (!is_full || state.window_hidden.load(Ordering::Relaxed)) {
                        state.sync_window_visibility();
                    }
                }

                // Latch skip state strictly at frame boundaries so BeginScene/EndScene never desync.
                skip_now = if is_full {
                    false
                } else {
                    state.eco.should_skip_gpu_draw()
                };
                FAST_FRAME_SKIP.store(skip_now, Ordering::Relaxed);
                if !skip_now {
                    state.reset_black_clear_budget();
                }
                inner_hooked = !passthrough && state.inner_real_hooked.load(Ordering::Acquire);

                let now = Instant::now();
                LAST_FRAME_START.with(|cell| {
                    if let Some((prev_wall, prev_anchor)) = cell.get() {
                        let (frame_end, next_anchor) = if is_full {
                            (now, now)
                        } else {
                            state.eco.pace_frame_deadline(prev_anchor, now)
                        };
                        let dt = frame_end
                            .saturating_duration_since(prev_wall)
                            .as_secs_f32()
                            .max(0.0001);
                        let fps_cap = if passthrough { 6000.0 } else { 2400.0 };
                        let fps_x10 = ((1.0 / dt) * 10.0).min(fps_cap) as u64;
                        state.last_fps_x10.store(fps_x10, Ordering::Relaxed);
                        cell.set(Some((frame_end, next_anchor)));
                    } else {
                        cell.set(Some((now, now)));
                    }
                });
                // Re-apply initial desired placement once on frame 12 in case Windower/Ashita
                // shifted the window immediately after CreateDevice (never fights user drags later).
                if frames == 12
                    && !state.settled_initial_pos.swap(true, Ordering::AcqRel)
                    && !hwnd.is_null()
                {
                    if is_wine_wayland() {
                        if let Some((w, h)) = state.desired_window_size() {
                            SetWindowPos(
                                hwnd,
                                std::ptr::null_mut(),
                                0,
                                0,
                                w as i32,
                                h as i32,
                                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                        }
                    } else if let Some((tx, ty)) = state.desired_window_pos() {
                        let (cw, ch, flags) = match state.desired_window_size() {
                            Some((w, h)) => (w as i32, h as i32, SWP_NOZORDER | SWP_NOACTIVATE),
                            None => (0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE),
                        };
                        if is_pos_on_virtual_screen(tx, ty, cw, ch) {
                            SetWindowPos(hwnd, std::ptr::null_mut(), tx, ty, cw, ch, flags);
                        }
                    }
                }

                // Direct device (Vanilla) or non-unwrapped fallback: skip Present directly here.
                if skip_now && !inner_hooked {
                    maybe_present_single_black_clear(
                        this,
                        state,
                        ORIG_CLEAR.load(Ordering::Relaxed),
                        ORIG_PRESENT.load(Ordering::Relaxed),
                        src_rect,
                        dst_rect,
                        dst_hwnd,
                        dirty_region,
                    );
                    return 0;
                }
            }

            // When `inner_hooked == true`, calling outer `ORIG_PRESENT` drives Ashita's
            // `d3d_present` / Windower's `prerender` Lua addon tick while `inner_hook_*`
            // blocks all overlay draws and the real DXVK/D3D8 `Present` from touching the GPU.
            let _ = (skip_now, inner_hooked);
            let orig = ORIG_PRESENT.load(Ordering::Relaxed);
            if orig == 0 {
                return 0;
            }
            let f: FnPresent = std::mem::transmute(orig);
            f(this, src_rect, dst_rect, dst_hwnd, dirty_region)
        }
    }

    unsafe extern "system" fn hook_begin_scene(this: *mut c_void) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_BEGIN_SCENE.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnScene = std::mem::transmute(orig);
            let hr = f(this);
            if hr >= 0 {
                OUTER_SCENE_OPEN.store(true, Ordering::Relaxed);
            }
            hr
        }
    }

    unsafe extern "system" fn hook_end_scene(this: *mut c_void) -> i32 {
        if !OUTER_SCENE_OPEN.load(Ordering::Relaxed) {
            return 0;
        }
        OUTER_SCENE_OPEN.store(false, Ordering::Relaxed);
        let orig = ORIG_END_SCENE.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnScene = std::mem::transmute(orig);
            f(this)
        }
    }

    unsafe extern "system" fn hook_copy_rects(
        this: *mut c_void,
        src_surf: *mut c_void,
        src_rects: *const c_void,
        count: u32,
        dst_surf: *mut c_void,
        dst_pts: *const c_void,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_COPY_RECTS.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnCopyRects = std::mem::transmute(orig);
            f(this, src_surf, src_rects, count, dst_surf, dst_pts)
        }
    }

    unsafe extern "system" fn hook_clear(
        this: *mut c_void,
        count: u32,
        rects: *const c_void,
        flags: u32,
        color: u32,
        z: f32,
        stencil: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_CLEAR.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnClear = std::mem::transmute(orig);
            f(this, count, rects, flags, color, z, stencil)
        }
    }

    unsafe extern "system" fn hook_draw_primitive(
        this: *mut c_void,
        prim_type: u32,
        start_vertex: u32,
        prim_count: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_DRAW_PRIM.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawPrimitive = std::mem::transmute(orig);
            f(this, prim_type, start_vertex, prim_count)
        }
    }

    unsafe extern "system" fn hook_draw_indexed_primitive(
        this: *mut c_void,
        prim_type: u32,
        min_index: u32,
        num_vertices: u32,
        start_index: u32,
        prim_count: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_DRAW_IDX_PRIM.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawIndexedPrimitive = std::mem::transmute(orig);
            f(this, prim_type, min_index, num_vertices, start_index, prim_count)
        }
    }

    unsafe extern "system" fn hook_draw_primitive_up(
        this: *mut c_void,
        prim_type: u32,
        prim_count: u32,
        vertex_data: *const c_void,
        stride: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_DRAW_PRIM_UP.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawPrimitiveUP = std::mem::transmute(orig);
            f(this, prim_type, prim_count, vertex_data, stride)
        }
    }

    unsafe extern "system" fn hook_draw_indexed_primitive_up(
        this: *mut c_void,
        prim_type: u32,
        min_vertex_index: u32,
        num_vertices: u32,
        prim_count: u32,
        index_data: *const c_void,
        index_format: u32,
        vertex_data: *const c_void,
        stride: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = ORIG_DRAW_IDX_PRIM_UP.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawIndexedPrimitiveUP = std::mem::transmute(orig);
            f(
                this,
                prim_type,
                min_vertex_index,
                num_vertices,
                prim_count,
                index_data,
                index_format,
                vertex_data,
                stride,
            )
        }
    }

    // Inner real `d3d8.dll` hooks (block Ashita/Windower overlay draws & DXVK Present).

    unsafe extern "system" fn inner_hook_present(
        this: *mut c_void,
        src_rect: *const c_void,
        dst_rect: *const c_void,
        dst_hwnd: HWND,
        dirty_region: *const c_void,
    ) -> i32 {
        if FAST_FRAME_SKIP.load(Ordering::Relaxed)
            && let Some(state) = gfx_state()
        {
            unsafe {
                maybe_present_single_black_clear(
                    this,
                    state,
                    INNER_ORIG_CLEAR.load(Ordering::Relaxed),
                    INNER_ORIG_PRESENT.load(Ordering::Relaxed),
                    src_rect,
                    dst_rect,
                    dst_hwnd,
                    dirty_region,
                );
            }
            return 0;
        }
        let orig = INNER_ORIG_PRESENT.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnPresent = std::mem::transmute(orig);
            f(this, src_rect, dst_rect, dst_hwnd, dirty_region)
        }
    }

    unsafe extern "system" fn inner_hook_begin_scene(this: *mut c_void) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_BEGIN_SCENE.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnScene = std::mem::transmute(orig);
            let hr = f(this);
            if hr >= 0 {
                INNER_SCENE_OPEN.store(true, Ordering::Relaxed);
            }
            hr
        }
    }

    unsafe extern "system" fn inner_hook_end_scene(this: *mut c_void) -> i32 {
        if !INNER_SCENE_OPEN.load(Ordering::Relaxed) {
            return 0;
        }
        INNER_SCENE_OPEN.store(false, Ordering::Relaxed);
        let orig = INNER_ORIG_END_SCENE.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnScene = std::mem::transmute(orig);
            f(this)
        }
    }

    unsafe extern "system" fn inner_hook_copy_rects(
        this: *mut c_void,
        src_surf: *mut c_void,
        src_rects: *const c_void,
        count: u32,
        dst_surf: *mut c_void,
        dst_pts: *const c_void,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_COPY_RECTS.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnCopyRects = std::mem::transmute(orig);
            f(this, src_surf, src_rects, count, dst_surf, dst_pts)
        }
    }

    unsafe extern "system" fn inner_hook_clear(
        this: *mut c_void,
        count: u32,
        rects: *const c_void,
        flags: u32,
        color: u32,
        z: f32,
        stencil: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_CLEAR.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnClear = std::mem::transmute(orig);
            f(this, count, rects, flags, color, z, stencil)
        }
    }

    unsafe extern "system" fn inner_hook_draw_primitive(
        this: *mut c_void,
        prim_type: u32,
        start_vertex: u32,
        prim_count: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_DRAW_PRIM.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawPrimitive = std::mem::transmute(orig);
            f(this, prim_type, start_vertex, prim_count)
        }
    }

    unsafe extern "system" fn inner_hook_draw_indexed_primitive(
        this: *mut c_void,
        prim_type: u32,
        min_index: u32,
        num_vertices: u32,
        start_index: u32,
        prim_count: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_DRAW_IDX_PRIM.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawIndexedPrimitive = std::mem::transmute(orig);
            f(this, prim_type, min_index, num_vertices, start_index, prim_count)
        }
    }

    unsafe extern "system" fn inner_hook_draw_primitive_up(
        this: *mut c_void,
        prim_type: u32,
        prim_count: u32,
        vertex_data: *const c_void,
        stride: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_DRAW_PRIM_UP.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawPrimitiveUP = std::mem::transmute(orig);
            f(this, prim_type, prim_count, vertex_data, stride)
        }
    }

    unsafe extern "system" fn inner_hook_draw_indexed_primitive_up(
        this: *mut c_void,
        prim_type: u32,
        min_vertex_index: u32,
        num_vertices: u32,
        prim_count: u32,
        index_data: *const c_void,
        index_format: u32,
        vertex_data: *const c_void,
        stride: u32,
    ) -> i32 {
        if frame_skip_active() {
            return 0;
        }
        let orig = INNER_ORIG_DRAW_IDX_PRIM_UP.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnDrawIndexedPrimitiveUP = std::mem::transmute(orig);
            f(
                this,
                prim_type,
                min_vertex_index,
                num_vertices,
                prim_count,
                index_data,
                index_format,
                vertex_data,
                stride,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::EcoMode;

    #[test]
    fn passthrough_mode_disables_draw_skipping_and_window_hiding() {
        let eco = Arc::new(EcoController::new());
        eco.set_mode(EcoMode::default_ghost());
        eco.set_focused(false);
        let state = GfxRuntimeState::new(eco);

        // Without passthrough, Ghost mode skips draws and hides the window when unfocused.
        assert!(state.snapshot_telemetry().gpu_draw_skipped);
        state.sync_window_visibility();
        #[cfg(not(windows))]
        assert!(state.window_hidden.load(Ordering::Acquire));

        // Reset and enable passthrough (XIris): draw-skipping and Ghost hiding are bypassed.
        state.window_hidden.store(false, Ordering::Release);
        state.set_passthrough_only(true);
        assert!(!state.snapshot_telemetry().gpu_draw_skipped);
        state.sync_window_visibility();
        assert!(!state.window_hidden.load(Ordering::Acquire));
        assert!(state.d3d_hook_summary().contains("passthrough/XIris"));
    }

    #[test]
    fn black_clear_budget_emits_single_clear_on_focus_loss_and_three_on_ghost_reveal() {
        let eco = Arc::new(EcoController::new());
        eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
        eco.set_focused(false);
        let state = GfxRuntimeState::new(eco.clone());

        // Visible window losing focus into Zero-GPU -> emits 1 black clear, then skips all frames.
        assert!(state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());

        // Refocus resets the budget cleanly.
        state.reset_black_clear_budget();
        assert!(state.consume_black_clear_budget());
        assert!(!state.consume_black_clear_budget());

        // Hidden Ghost window -> emits 0 clears while hidden, then 3 post-reveal clears when
        // switched to Zero-GPU while still unfocused so async XWayland map gets a black buffer.
        eco.set_mode(EcoMode::Ghost { target_fps: 10 });
        state.sync_window_visibility();
        #[cfg(not(windows))]
        {
            assert!(state.window_hidden.load(Ordering::Acquire));
            assert!(!state.consume_black_clear_budget());

            eco.set_mode(EcoMode::ZeroGpu { target_fps: 12 });
            state.sync_window_visibility();
            assert!(!state.window_hidden.load(Ordering::Acquire));
            assert!(state.consume_black_clear_budget());
            assert!(state.consume_black_clear_budget());
            assert!(state.consume_black_clear_budget());
            assert!(!state.consume_black_clear_budget());
        }
    }
}
