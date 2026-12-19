//! Direct Win32 foreground window activation and FFXI window discovery by PID or title.
//!
//! Uses `AttachThreadInput` + `BringWindowToTop` + `SetForegroundWindow` (skipping hung windows
//! via `IsHungAppWindow`), with `SwitchToThisWindow` fallback and `FlashWindowEx(FLASHW_STOP)`
//! cleanup so Windows 11 foreground switches succeed reliably without taskbar flash leftovers.

/// Who currently owns the Win32 foreground window prior to activation.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForegroundOwner {
    Own,
    Other,
    None,
}

/// Ordered Win32 foreground activation strategies.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FocusMethod {
    Direct,
    Attached,
    Switch,
}

/// Choose the activation strategy order least likely to trigger a taskbar flash refusal.
#[cfg(any(windows, test))]
pub(crate) fn activation_attempts(
    own_input: bool,
    front: ForegroundOwner,
) -> &'static [FocusMethod] {
    match (own_input, front) {
        (true, _) | (false, ForegroundOwner::Own) => &[
            FocusMethod::Direct,
            FocusMethod::Attached,
            FocusMethod::Switch,
        ],
        (false, ForegroundOwner::Other) => &[
            FocusMethod::Attached,
            FocusMethod::Direct,
            FocusMethod::Switch,
        ],
        (false, ForegroundOwner::None) => &[FocusMethod::Direct, FocusMethod::Switch],
    }
}

/// Resolve the next/previous running `(account_id, pid)` target when cycling from `fg_pid`.
///
/// Returns `None` when no tracked running game currently owns foreground so `Engine` can apply
/// its `last_focused_running` fallback cleanly without double-advancing.
#[cfg(any(windows, test))]
pub(crate) fn resolve_cycle_target_pid(
    targets: &[(String, u32)],
    fg_pid: Option<u32>,
    next: bool,
) -> Option<(String, u32)> {
    let fg = fg_pid.filter(|&p| p != 0)?;
    let live: Vec<&(String, u32)> = targets.iter().filter(|(_, pid)| *pid != 0).collect();
    if live.is_empty() {
        return None;
    }
    let pos = live.iter().position(|(_, pid)| *pid == fg)? as isize;
    let step: isize = if next { 1 } else { -1 };
    let next_pos = (pos + step).rem_euclid(live.len() as isize) as usize;
    Some(live[next_pos].clone())
}

#[cfg(not(windows))]
pub fn foreground_pid_windows() -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub fn focus_window_by_pid_windows(_target_pid: u32, _is_own_hotkey: bool) -> bool {
    false
}

#[cfg(not(windows))]
pub fn focus_window_by_title_windows(_account_name: &str, _is_own_hotkey: bool) -> bool {
    false
}

#[cfg(windows)]
mod win_focus {
    use super::{activation_attempts, FocusMethod, ForegroundOwner};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows_sys::Win32::System::Threading::{
        AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, EnumWindows, FlashWindowEx, GetClassNameW, GetForegroundWindow,
        GetWindow, GetWindowLongW, GetWindowPlacement, GetWindowRect, GetWindowTextW,
        GetWindowThreadProcessId, IsHungAppWindow, IsIconic, IsWindow, IsWindowVisible,
        SetForegroundWindow, ShowWindow, SwitchToThisWindow, FLASHWINFO, FLASHW_STOP, GWL_EXSTYLE,
        GW_OWNER, SW_RESTORE, WINDOWPLACEMENT, WS_EX_TOOLWINDOW,
    };

    const ACTIVATION_SETTLE: Duration = Duration::from_millis(180);

    fn window_process(hwnd: HWND) -> Option<(u32, u32)> {
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        (tid != 0 && pid != 0).then_some((pid, tid))
    }

    fn foreground_hwnd_and_pid() -> Option<(HWND, u32)> {
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let (pid, _) = window_process(hwnd)?;
        Some((hwnd, pid))
    }

    pub fn foreground_pid() -> Option<u32> {
        foreground_hwnd_and_pid().map(|(_, pid)| pid)
    }

    fn candidate_window_area(hwnd: HWND) -> Option<i64> {
        unsafe {
            if IsWindowVisible(hwnd) == 0 || !GetWindow(hwnd, GW_OWNER).is_null() {
                return None;
            }
            if (GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW) != 0 {
                return None;
            }
            if IsIconic(hwnd) != 0 {
                let mut wp: WINDOWPLACEMENT = std::mem::zeroed();
                wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
                if GetWindowPlacement(hwnd, &mut wp) == 0 {
                    return None;
                }
                let w = i64::from(wp.rcNormalPosition.right - wp.rcNormalPosition.left);
                let h = i64::from(wp.rcNormalPosition.bottom - wp.rcNormalPosition.top);
                return (w >= 160 && h >= 120).then_some(w * h);
            }
            let mut r: RECT = std::mem::zeroed();
            if GetWindowRect(hwnd, &mut r) == 0 {
                return None;
            }
            let w = i64::from(r.right - r.left);
            let h = i64::from(r.bottom - r.top);
            (w >= 160 && h >= 120).then_some(w * h)
        }
    }

    fn find_window_by_pid(target_pid: u32) -> Option<HWND> {
        if target_pid == 0 {
            return None;
        }
        struct Search {
            pid: u32,
            best: Option<(i64, HWND)>,
        }
        unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> i32 {
            let search = unsafe { &mut *(lparam as *mut Search) };
            let Some((pid, _)) = window_process(hwnd) else {
                return 1;
            };
            if pid != search.pid {
                return 1;
            }
            if let Some(area) = candidate_window_area(hwnd)
                && search.best.is_none_or(|(best, _)| area > best)
            {
                search.best = Some((area, hwnd));
            }
            1
        }
        let mut search = Search {
            pid: target_pid,
            best: None,
        };
        unsafe {
            EnumWindows(Some(each), &mut search as *mut Search as LPARAM);
        }
        search.best.map(|(_, hwnd)| hwnd)
    }

    fn find_window_by_title(account_name: &str) -> Option<HWND> {
        let needle = account_name.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return None;
        }
        struct Search {
            needle: String,
            best: Option<(i64, HWND)>,
        }
        unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> i32 {
            let search = unsafe { &mut *(lparam as *mut Search) };
            let Some(area) = candidate_window_area(hwnd) else {
                return 1;
            };
            let mut title_buf = [0u16; 256];
            let title_len =
                unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
            if title_len <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&title_buf[..title_len as usize]);
            let title_lc = title.to_ascii_lowercase();
            let mut cls_buf = [0u16; 64];
            let cls_len =
                unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
            let cls = if cls_len > 0 {
                String::from_utf16_lossy(&cls_buf[..cls_len as usize])
            } else {
                String::new()
            };
            let is_ffxi_class =
                cls.eq_ignore_ascii_case("FFXiClass") || cls.eq_ignore_ascii_case("POL");
            let matches = if is_ffxi_class {
                title_lc.contains(&search.needle)
            } else {
                title_lc == search.needle
                    || (title_lc.contains(&search.needle)
                        && (title_lc.contains("final fantasy") || title_lc.contains("ffxi")))
            };
            if matches && search.best.is_none_or(|(best, _)| area > best) {
                search.best = Some((area, hwnd));
            }
            1
        }
        let mut search = Search { needle, best: None };
        unsafe {
            EnumWindows(Some(each), &mut search as *mut Search as LPARAM);
        }
        search.best.map(|(_, hwnd)| hwnd)
    }

    fn wait_foreground(hwnd: HWND, limit: Duration) -> bool {
        let start = Instant::now();
        loop {
            if foreground_hwnd_and_pid().is_some_and(|(cur, _)| cur == hwnd) {
                return true;
            }
            if start.elapsed() >= limit || unsafe { IsWindow(hwnd) == 0 } {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn stop_flash(hwnd: HWND) {
        unsafe {
            if IsWindow(hwnd) == 0 || IsHungAppWindow(hwnd) != 0 {
                return;
            }
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_STOP,
                uCount: 0,
                dwTimeout: 0,
            };
            FlashWindowEx(&info);
        }
    }

    fn activate_hwnd(target: HWND, is_own_hotkey: bool) -> bool {
        let is_in_front = || foreground_hwnd_and_pid().is_some_and(|(cur, _)| cur == target);
        unsafe {
            if target.is_null() || IsWindow(target) == 0 || IsHungAppWindow(target) != 0 {
                return false;
            }
            if IsIconic(target) != 0 {
                let _ = ShowWindow(target, SW_RESTORE);
            }
            if is_in_front() {
                return true;
            }
            let front = match foreground_hwnd_and_pid() {
                None => ForegroundOwner::None,
                Some((_, pid)) if pid == GetCurrentProcessId() => ForegroundOwner::Own,
                Some(_) => ForegroundOwner::Other,
            };
            let mut refused_as_front = false;
            for method in activation_attempts(is_own_hotkey, front) {
                match method {
                    FocusMethod::Direct => {
                        if refused_as_front {
                            continue;
                        }
                        let ok = SetForegroundWindow(target) != 0;
                        let now_front = if ok {
                            wait_foreground(target, ACTIVATION_SETTLE)
                        } else {
                            is_in_front()
                        };
                        if now_front {
                            return true;
                        }
                        stop_flash(target);
                    }
                    FocusMethod::Attached => {
                        let cur_tid = GetCurrentThreadId();
                        let fg_hwnd = GetForegroundWindow();
                        let Some((_, fg_tid)) = window_process(fg_hwnd).filter(|(_, t)| *t != cur_tid)
                        else {
                            continue;
                        };
                        if IsHungAppWindow(fg_hwnd) != 0 {
                            continue;
                        }
                        if AttachThreadInput(cur_tid, fg_tid, 1) != 0 {
                            let _ = BringWindowToTop(target);
                            let ok = SetForegroundWindow(target) != 0;
                            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
                            let now_front = if ok {
                                wait_foreground(target, ACTIVATION_SETTLE)
                            } else {
                                is_in_front()
                            };
                            if now_front {
                                return true;
                            }
                            stop_flash(target);
                            refused_as_front = true;
                        }
                    }
                    FocusMethod::Switch => {
                        SwitchToThisWindow(target, 1);
                        if wait_foreground(target, ACTIVATION_SETTLE) {
                            return true;
                        }
                        stop_flash(target);
                    }
                }
            }
            is_in_front()
        }
    }

    pub fn focus_window_by_pid(target_pid: u32, is_own_hotkey: bool) -> bool {
        let Some(hwnd) = find_window_by_pid(target_pid) else {
            return false;
        };
        activate_hwnd(hwnd, is_own_hotkey)
    }

    pub fn focus_window_by_title(account_name: &str, is_own_hotkey: bool) -> bool {
        let Some(hwnd) = find_window_by_title(account_name) else {
            return false;
        };
        activate_hwnd(hwnd, is_own_hotkey)
    }
}

#[cfg(windows)]
pub fn foreground_pid_windows() -> Option<u32> {
    win_focus::foreground_pid()
}

#[cfg(windows)]
pub fn focus_window_by_pid_windows(target_pid: u32, is_own_hotkey: bool) -> bool {
    win_focus::focus_window_by_pid(target_pid, is_own_hotkey)
}

#[cfg(windows)]
pub fn focus_window_by_title_windows(account_name: &str, is_own_hotkey: bool) -> bool {
    win_focus::focus_window_by_title(account_name, is_own_hotkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_attempts_and_cycle_pid_resolution_match_expected_order() {
        assert_eq!(
            activation_attempts(true, ForegroundOwner::Other),
            &[
                FocusMethod::Direct,
                FocusMethod::Attached,
                FocusMethod::Switch
            ]
        );
        assert_eq!(
            activation_attempts(false, ForegroundOwner::Other),
            &[
                FocusMethod::Attached,
                FocusMethod::Direct,
                FocusMethod::Switch
            ]
        );
        assert_eq!(
            activation_attempts(false, ForegroundOwner::Own),
            &[
                FocusMethod::Direct,
                FocusMethod::Attached,
                FocusMethod::Switch
            ]
        );
        assert_eq!(
            activation_attempts(false, ForegroundOwner::None),
            &[FocusMethod::Direct, FocusMethod::Switch]
        );

        let targets = vec![
            ("a".to_string(), 101),
            ("b".to_string(), 202),
            ("c".to_string(), 303),
        ];
        assert_eq!(
            resolve_cycle_target_pid(&targets, Some(101), true),
            Some(("b".into(), 202))
        );
        assert_eq!(
            resolve_cycle_target_pid(&targets, Some(202), true),
            Some(("c".into(), 303))
        );
        assert_eq!(
            resolve_cycle_target_pid(&targets, Some(303), true),
            Some(("a".into(), 101))
        );
        assert_eq!(
            resolve_cycle_target_pid(&targets, Some(101), false),
            Some(("c".into(), 303))
        );
        // Non-game foreground PID defers to Engine's last_focused_running fallback.
        assert_eq!(resolve_cycle_target_pid(&targets, Some(999), true), None);
    }
}
