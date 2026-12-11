//! Per-user Windows desktop shell integration: Start with Windows (`HKCU\...\Run`),
//! single-instance mutex + tray wakeup, system tray (`Shell_NotifyIconW` + `TaskbarCreated`
//! recovery), and Linux Wayland window-visibility tracking.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static LINUX_WINDOW_VISIBLE: AtomicBool = AtomicBool::new(true);

/// Action triggered by the user from the Win32 system tray right-click menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    PlayAll,
    ShutdownAll,
}

/// RAII single-instance mutex guard for a Crystal Launcher data directory on Windows.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
// SAFETY: Win32 mutex HANDLE is process-wide and safe to drop from the owning Engine struct.
unsafe impl Send for SingleInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Compute a stable per-`data_dir` Win32 mutex name (`Local\CrystalLauncher_SingleInstance_<hash>`).
pub fn single_instance_mutex_name(data_dir: &Path) -> String {
    let raw = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let norm = raw
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in norm.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("Local\\CrystalLauncher_SingleInstance_{hash:016x}")
}

#[cfg(windows)]
mod win32 {
    use super::TrayCommand;
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE, HWND,
        LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentThreadId};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, EnumThreadWindows, EnumWindows, GetCursorPos,
        GetForegroundWindow, GetWindowTextW, IsIconic, IsWindow, IsWindowVisible, LoadIconW,
        PostMessageW, RegisterWindowMessageW, SetForegroundWindow, ShowWindow, TrackPopupMenu,
        HWND_BROADCAST, IDI_APPLICATION, MF_SEPARATOR, MF_STRING, SW_HIDE, SW_RESTORE, SW_SHOW,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WM_APP, WM_CLOSE, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP,
    };

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "Crystal Launcher";
    const LEGACY_RUN_VALUE: &str = "Crystal Launcher V2";
    const TRAY_MSG: u32 = WM_APP + 0x435;
    const TRAY_RETRY_MSG: u32 = WM_APP + 0x436;
    const SUBCLASS_ID: usize = 0xC275;
    const NIM_ADD: u32 = 0x0;
    const NIM_DELETE: u32 = 0x2;
    const NIF_MESSAGE: u32 = 0x1;
    const NIF_ICON: u32 = 0x2;
    const NIF_TIP: u32 = 0x4;
    const MENU_SHOW: usize = 1001;
    const MENU_EXIT: usize = 1002;
    const MENU_PLAY_ALL: usize = 1003;
    const MENU_SHUTDOWN_ALL: usize = 1004;

    static PENDING_CMD: AtomicU8 = AtomicU8::new(0);
    static LAUNCHER_HWND: AtomicUsize = AtomicUsize::new(0);
    static TRAY_WANTED: AtomicBool = AtomicBool::new(false);
    static TRAY_ICON_ADDED: AtomicBool = AtomicBool::new(false);
    static TRAY_RETRY_ACTIVE: AtomicBool = AtomicBool::new(false);

    fn msg_activate() -> u32 {
        static MSG: OnceLock<u32> = OnceLock::new();
        *MSG.get_or_init(|| unsafe {
            RegisterWindowMessageW(wide_nul("CrystalLauncher_Activate").as_ptr())
        })
    }

    fn msg_taskbar_created() -> u32 {
        static MSG: OnceLock<u32> = OnceLock::new();
        *MSG.get_or_init(|| unsafe {
            RegisterWindowMessageW(wide_nul("TaskbarCreated").as_ptr())
        })
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        hwnd: HWND,
        uid: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: *mut c_void,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u8; 16],
        h_balloon_icon: *mut c_void,
    }

    type SubclassProc =
        unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM, usize, usize) -> LRESULT;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
    }

    #[link(name = "comctl32")]
    unsafe extern "system" {
        fn SetWindowSubclass(
            hwnd: HWND,
            pfn_subclass: Option<SubclassProc>,
            uid_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn RemoveWindowSubclass(
            hwnd: HWND,
            pfn_subclass: Option<SubclassProc>,
            uid_subclass: usize,
        ) -> i32;
        fn DefSubclassProc(hwnd: HWND, u_msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
    }

    thread_local! {
        static TRAY_HWND: Cell<HWND> = const { Cell::new(ptr::null_mut()) };
        static QUITTING: Cell<bool> = const { Cell::new(false) };
    }

    use crate::util::wide_nul;

    fn fill_tip(text: &str) -> [u16; 128] {
        let mut out = [0u16; 128];
        for (dst, ch) in out[..127].iter_mut().zip(text.encode_utf16()) {
            *dst = ch;
        }
        out
    }

    fn startup_cmd(with_background: bool) -> io::Result<Vec<u16>> {
        let mut s = std::ffi::OsString::from("\"");
        s.push(std::env::current_exe()?);
        s.push("\"");
        if with_background {
            s.push(" --background");
        }
        Ok(wide_nul(s))
    }

    pub(super) fn starts_with_windows() -> bool {
        let bg = startup_cmd(true)
            .is_ok_and(|expected| query_run_value(RUN_KEY, RUN_VALUE, &expected));
        let fg = startup_cmd(false)
            .is_ok_and(|expected| query_run_value(RUN_KEY, RUN_VALUE, &expected));
        bg || fg
    }

    pub(super) fn set_start_with_windows(enabled: bool) -> io::Result<()> {
        let cmd = startup_cmd(true)?;
        let _ = write_run_value(RUN_KEY, LEGACY_RUN_VALUE, None);
        write_run_value(RUN_KEY, RUN_VALUE, enabled.then_some(&cmd))
    }

    pub(super) fn query_run_value(key: &str, name: &str, expected: &[u16]) -> bool {
        let mut buf = vec![0u16; expected.len()];
        let mut bytes = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wide_nul(key).as_ptr(),
                wide_nul(name).as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        rc == 0 && bytes as usize == expected.len() * 2 && buf == expected
    }

    pub(super) fn write_run_value(
        key: &str,
        name: &str,
        value: Option<&[u16]>,
    ) -> io::Result<()> {
        let k = wide_nul(key);
        let n = wide_nul(name);
        let rc = match value {
            Some(v) => unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    k.as_ptr(),
                    n.as_ptr(),
                    REG_SZ,
                    v.as_ptr().cast(),
                    (v.len() * 2) as u32,
                )
            },
            None => unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr()) },
        };
        if rc == 0 || (value.is_none() && rc == ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    }

    fn base_nid(hwnd: HWND) -> NotifyIconDataW {
        let mut d: NotifyIconDataW = unsafe { std::mem::zeroed() };
        d.cb_size = size_of::<NotifyIconDataW>() as u32;
        d.hwnd = hwnd;
        d.uid = 1;
        d
    }

    unsafe extern "system" fn find_window_cb(hwnd: HWND, out: LPARAM) -> i32 {
        let mut buf = [0u16; 64];
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 && buf[..len as usize].iter().copied().eq("Crystal Launcher".encode_utf16()) {
            unsafe {
                *(out as *mut HWND) = hwnd;
            }
            return 0;
        }
        1
    }

    fn restore_and_focus(hwnd: HWND) {
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }

    fn try_add_notify_icon(hwnd: HWND) -> bool {
        let mut nid = base_nid(hwnd);
        nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.u_callback_message = TRAY_MSG;
        nid.h_icon = unsafe { LoadIconW(GetModuleHandleW(ptr::null()), 1 as _) };
        if nid.h_icon.is_null() {
            nid.h_icon = unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) };
        }
        nid.sz_tip = fill_tip("Crystal Launcher");
        let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 };
        if added {
            TRAY_ICON_ADDED.store(true, Ordering::Release);
        }
        added
    }

    fn spawn_tray_add_retry(hwnd: HWND) {
        if TRAY_RETRY_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let hwnd_val = hwnd as usize;
        let _ = std::thread::Builder::new()
            .name("crystal-tray-retry".into())
            .spawn(move || {
                for _ in 0..60 {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    if !TRAY_WANTED.load(Ordering::Acquire)
                        || TRAY_ICON_ADDED.load(Ordering::Acquire)
                    {
                        break;
                    }
                    let target = hwnd_val as HWND;
                    if unsafe { IsWindow(target) == 0 } {
                        break;
                    }
                    unsafe {
                        let _ = PostMessageW(target, TRAY_RETRY_MSG, 0, 0);
                    }
                }
                TRAY_RETRY_ACTIVE.store(false, Ordering::Release);
            });
    }

    unsafe extern "system" fn tray_subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _uid: usize,
        _ref_data: usize,
    ) -> LRESULT {
        let activate = msg_activate();
        let taskbar_created = msg_taskbar_created();
        if activate != 0 && msg == activate {
            restore_and_focus(hwnd);
            return 0;
        }
        if taskbar_created != 0 && msg == taskbar_created {
            TRAY_ICON_ADDED.store(false, Ordering::Release);
            if TRAY_WANTED.load(Ordering::Acquire) && !try_add_notify_icon(hwnd) {
                spawn_tray_add_retry(hwnd);
            }
            return 0;
        }
        if msg == TRAY_RETRY_MSG {
            if TRAY_WANTED.load(Ordering::Acquire) && !TRAY_ICON_ADDED.load(Ordering::Acquire) {
                let _ = try_add_notify_icon(hwnd);
            }
            return 0;
        }
        if msg == TRAY_MSG {
            match (lparam as u32) & 0xffff {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    restore_and_focus(hwnd);
                    return 0;
                }
                WM_RBUTTONUP => {
                    unsafe {
                        let menu = CreatePopupMenu();
                        if !menu.is_null() {
                            AppendMenuW(
                                menu,
                                MF_STRING,
                                MENU_SHOW,
                                wide_nul(crate::locale::phrase(
                                    "Open Crystal Launcher",
                                    "Crystal Launcher を開く",
                                ))
                                .as_ptr(),
                            );
                            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
                            AppendMenuW(
                                menu,
                                MF_STRING,
                                MENU_PLAY_ALL,
                                wide_nul(crate::locale::phrase("Play all", "すべてプレイ")).as_ptr(),
                            );
                            AppendMenuW(
                                menu,
                                MF_STRING,
                                MENU_SHUTDOWN_ALL,
                                wide_nul(crate::locale::phrase("Shut down all", "すべて終了"))
                                    .as_ptr(),
                            );
                            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
                            AppendMenuW(
                                menu,
                                MF_STRING,
                                MENU_EXIT,
                                wide_nul(crate::locale::phrase("Quit", "終了")).as_ptr(),
                            );
                            let mut pt = POINT { x: 0, y: 0 };
                            GetCursorPos(&mut pt);
                            SetForegroundWindow(hwnd);
                            let picked = TrackPopupMenu(
                                menu,
                                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                                pt.x,
                                pt.y,
                                0,
                                hwnd,
                                ptr::null(),
                            ) as usize;
                            DestroyMenu(menu);
                            match picked {
                                MENU_SHOW => {
                                    restore_and_focus(hwnd);
                                }
                                MENU_PLAY_ALL => {
                                    PENDING_CMD.store(1, Ordering::Release);
                                }
                                MENU_SHUTDOWN_ALL => {
                                    PENDING_CMD.store(2, Ordering::Release);
                                }
                                MENU_EXIT => {
                                    QUITTING.set(true);
                                    restore_and_focus(hwnd);
                                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                                }
                                _ => {}
                            }
                        }
                    }
                    return 0;
                }
                _ => {}
            }
        } else if msg == WM_DESTROY {
            LAUNCHER_HWND.store(0, Ordering::Release);
            clear_tray();
        }
        unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
    }

    fn find_launcher_hwnd() -> HWND {
        let cached = LAUNCHER_HWND.load(Ordering::Acquire) as HWND;
        if !cached.is_null() && unsafe { IsWindow(cached) != 0 } {
            return cached;
        }
        let from_tray = TRAY_HWND.get();
        if !from_tray.is_null() && unsafe { IsWindow(from_tray) != 0 } {
            LAUNCHER_HWND.store(from_tray as usize, Ordering::Release);
            return from_tray;
        }
        let mut hwnd: HWND = ptr::null_mut();
        unsafe {
            EnumThreadWindows(
                GetCurrentThreadId(),
                Some(find_window_cb),
                &mut hwnd as *mut HWND as LPARAM,
            );
        }
        if !hwnd.is_null() {
            LAUNCHER_HWND.store(hwnd as usize, Ordering::Release);
        } else if !cached.is_null() {
            LAUNCHER_HWND.store(0, Ordering::Release);
        }
        hwnd
    }

    fn ensure_subclass() -> Option<HWND> {
        let existing = TRAY_HWND.get();
        if !existing.is_null() && unsafe { IsWindow(existing) != 0 } {
            LAUNCHER_HWND.store(existing as usize, Ordering::Release);
            return Some(existing);
        }
        let hwnd = find_launcher_hwnd();
        if hwnd.is_null() {
            return None;
        }
        if unsafe { SetWindowSubclass(hwnd, Some(tray_subclass_proc), SUBCLASS_ID, 0) } == 0 {
            return None;
        }
        TRAY_HWND.set(hwnd);
        LAUNCHER_HWND.store(hwnd as usize, Ordering::Release);
        Some(hwnd)
    }

    fn ensure_tray() -> Option<HWND> {
        let hwnd = ensure_subclass()?;
        TRAY_WANTED.store(true, Ordering::Release);
        if !TRAY_ICON_ADDED.load(Ordering::Acquire) && !try_add_notify_icon(hwnd) {
            spawn_tray_add_retry(hwnd);
        }
        Some(hwnd)
    }

    pub(super) fn is_window_hidden_or_minimized() -> bool {
        let hwnd = ensure_subclass().unwrap_or_else(find_launcher_hwnd);
        if hwnd.is_null() {
            return false;
        }
        unsafe { IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 }
    }

    pub(super) fn is_launcher_foreground() -> bool {
        let hwnd = find_launcher_hwnd();
        !hwnd.is_null() && unsafe { GetForegroundWindow() == hwnd }
    }

    pub(super) fn close_to_tray() -> bool {
        if QUITTING.replace(false) {
            return false;
        }
        let Some(hwnd) = ensure_tray() else {
            return false;
        };
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
        true
    }

    pub(super) fn take_tray_command() -> Option<TrayCommand> {
        match PENDING_CMD.swap(0, Ordering::AcqRel) {
            1 => Some(TrayCommand::PlayAll),
            2 => Some(TrayCommand::ShutdownAll),
            _ => None,
        }
    }

    pub(super) fn clear_tray() {
        TRAY_WANTED.store(false, Ordering::Release);
        let had_icon = TRAY_ICON_ADDED.swap(false, Ordering::AcqRel);
        let hwnd = TRAY_HWND.replace(ptr::null_mut());
        if !hwnd.is_null() {
            unsafe {
                if had_icon {
                    Shell_NotifyIconW(NIM_DELETE, &base_nid(hwnd));
                }
                RemoveWindowSubclass(hwnd, Some(tray_subclass_proc), SUBCLASS_ID);
            }
        }
    }

    unsafe extern "system" fn activate_enum_cb(hwnd: HWND, msg: LPARAM) -> BOOL {
        let mut buf = [0u16; 64];
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0
            && buf[..len as usize]
                .iter()
                .copied()
                .eq("Crystal Launcher".encode_utf16())
        {
            unsafe {
                let _ = PostMessageW(hwnd, msg as u32, 0, 0);
            }
        }
        1
    }

    pub(super) fn activate_existing_instance() {
        let local = find_launcher_hwnd();
        if !local.is_null() {
            QUITTING.set(false);
            restore_and_focus(local);
            return;
        }
        let msg = msg_activate();
        if msg == 0 {
            return;
        }
        unsafe {
            let _ = PostMessageW(HWND_BROADCAST, msg, 0, 0);
            let _ = EnumWindows(Some(activate_enum_cb), msg as LPARAM);
        }
    }

    pub(super) fn try_acquire_single_instance(name: &str) -> Option<HANDLE> {
        let w = wide_nul(name);
        unsafe {
            let h = CreateMutexW(ptr::null(), 0, w.as_ptr());
            if h.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                activate_existing_instance();
                return None;
            }
            Some(h)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn per_user_run_key_roundtrips_under_isolated_subkey() {
            let key = format!(r"Software\CrystalLauncherV2Test_{}", rand::random::<u32>());
            let val = wide_nul(r#""C:\Crystal-Launcher\crystal.exe""#);
            assert!(!query_run_value(&key, "StartupTest", &val));
            write_run_value(&key, "StartupTest", Some(&val)).unwrap();
            assert!(query_run_value(&key, "StartupTest", &val));
            write_run_value(&key, "StartupTest", None).unwrap();
            assert!(!query_run_value(&key, "StartupTest", &val));
        }
    }
}

pub fn starts_with_windows() -> bool {
    #[cfg(windows)]
    {
        win32::starts_with_windows()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn set_start_with_windows(enabled: bool) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32::set_start_with_windows(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Ok(())
    }
}

pub fn close_to_tray() -> bool {
    #[cfg(windows)]
    {
        win32::close_to_tray()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn take_tray_command() -> Option<TrayCommand> {
    #[cfg(windows)]
    {
        win32::take_tray_command()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn clear_tray() {
    #[cfg(windows)]
    {
        win32::clear_tray();
    }
}

/// Update Linux/Wayland window visibility (`window.is_window_visible()`) so idle polling backs off
/// when Crystal Launcher is minimized or on an unmapped workspace.
pub fn set_linux_window_visible(visible: bool) {
    LINUX_WINDOW_VISIBLE.store(visible, Ordering::Release);
}

/// Attempt to acquire the per-`data_dir` Windows single-instance mutex; if another instance
/// already holds it, broadcasts `CrystalLauncher_Activate` to restore/focus that window and returns `None`.
pub fn try_acquire_single_instance(data_dir: &Path) -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        let name = single_instance_mutex_name(data_dir);
        win32::try_acquire_single_instance(&name).map(|handle| SingleInstanceGuard { handle })
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Some(SingleInstanceGuard {})
    }
}

/// Broadcast `CrystalLauncher_Activate` to wake a hidden/tray Crystal Launcher instance on Windows.
pub fn activate_existing_instance() {
    #[cfg(windows)]
    {
        win32::activate_existing_instance();
    }
}

/// True when the Crystal Launcher window is hidden (in tray / unmapped Wayland workspace) or minimized.
pub fn is_window_hidden_or_minimized() -> bool {
    #[cfg(windows)]
    {
        win32::is_window_hidden_or_minimized()
    }
    #[cfg(not(windows))]
    {
        !LINUX_WINDOW_VISIBLE.load(Ordering::Acquire)
    }
}

/// True on Windows only when Crystal Launcher's window is the active Win32 foreground window.
pub fn is_launcher_foreground() -> bool {
    #[cfg(windows)]
    {
        win32::is_launcher_foreground()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(test)]
mod cross_platform_tests {
    use super::*;

    #[test]
    fn linux_visibility_flag_and_single_instance_hash_behave_deterministically() {
        let name_a = single_instance_mutex_name(Path::new("/tmp/crystal-a"));
        let name_b = single_instance_mutex_name(Path::new("/tmp/crystal-b"));
        assert!(name_a.starts_with("Local\\CrystalLauncher_SingleInstance_"));
        assert_ne!(name_a, name_b);
        assert_eq!(
            name_a,
            single_instance_mutex_name(Path::new("/tmp/crystal-a/"))
        );

        #[cfg(not(windows))]
        {
            set_linux_window_visible(false);
            assert!(is_window_hidden_or_minimized());
            set_linux_window_visible(true);
            assert!(!is_window_hidden_or_minimized());
        }
    }
}
