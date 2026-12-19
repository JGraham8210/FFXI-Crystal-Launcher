//! X11/XWayland root active-window probing and cross-platform live FFXI window detection/closing.

#[cfg(target_os = "linux")]
use super::monitors::linux_ipc;
#[cfg(target_os = "linux")]
use super::wayland_wm::{parse_hyprland_clients_json, parse_sway_tree_windows, WaylandWindowTarget};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use super::wayland_wm::title_matches_needle;
use super::LinuxCompositor;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(test)]
use super::wayland_wm::*;

/// Probe X11 / XWayland root `_NET_ACTIVE_WINDOW` over a persistent `/tmp/.X11-unix/X<N>` socket
/// (zero subprocesses). On KDE Plasma / GNOME / COSMIC Wayland (`WaylandSizeOnly`), XWayland sets
/// `_NET_ACTIVE_WINDOW` to `0` whenever a native Wayland window holds focus, allowing Eco/Zero-GPU/Ghost
/// to detect unfocused game boxes accurately.
pub fn query_x11_root_active_window() -> Option<u32> {
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
    #[cfg(target_os = "linux")]
    {
        x11_focus_probe::query_active_window()
    }
}

#[cfg(target_os = "linux")]
mod x11_focus_probe {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    struct X11Conn {
        stream: UnixStream,
        root_win: u32,
        net_active_atom: u32,
    }

    fn parse_display_num() -> Option<String> {
        let disp = std::env::var("DISPLAY").ok()?;
        let after_colon = disp.rsplit_once(':')?.1;
        let num = after_colon.split('.').next()?.trim();
        (!num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())).then(|| num.to_string())
    }

    fn read_xauth_cookie(disp_num: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let path = std::env::var_os("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".Xauthority")))?;
        let raw = std::fs::read(path).ok()?;
        let mut i = 0usize;
        let rd_u16 = |b: &[u8], off: &mut usize| -> Option<usize> {
            let v = u16::from_be_bytes([*b.get(*off)?, *b.get(*off + 1)?]) as usize;
            *off += 2;
            Some(v)
        };
        let rd_bytes = |b: &[u8], off: &mut usize| -> Option<Vec<u8>> {
            let n = rd_u16(b, off)?;
            let end = off.checked_add(n)?;
            let slice = b.get(*off..end)?.to_vec();
            *off = end;
            Some(slice)
        };
        while i + 4 <= raw.len() {
            let _family = rd_u16(&raw, &mut i)?;
            let _addr = rd_bytes(&raw, &mut i)?;
            let num = rd_bytes(&raw, &mut i)?;
            let name = rd_bytes(&raw, &mut i)?;
            let data = rd_bytes(&raw, &mut i)?;
            if (num.is_empty() || num == disp_num.as_bytes())
                && name == b"MIT-MAGIC-COOKIE-1"
                && !data.is_empty()
            {
                return Some((name, data));
            }
        }
        None
    }

    fn connect() -> Option<X11Conn> {
        let disp_num = parse_display_num()?;
        let sock_path = format!("/tmp/.X11-unix/X{disp_num}");
        let (auth_name, auth_data) = read_xauth_cookie(&disp_num).unwrap_or_default();
        let mut stream = UnixStream::connect(&sock_path).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(80)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(80)));

        let pad4 = |n: usize| (4 - (n & 3)) & 3;
        let mut setup = Vec::with_capacity(12 + auth_name.len() + auth_data.len() + 8);
        setup.extend_from_slice(&[b'l', 0, 11, 0, 0, 0]);
        setup.extend_from_slice(&(auth_name.len() as u16).to_le_bytes());
        setup.extend_from_slice(&(auth_data.len() as u16).to_le_bytes());
        setup.extend_from_slice(&[0, 0]);
        setup.extend_from_slice(&auth_name);
        setup.resize(setup.len() + pad4(auth_name.len()), 0);
        setup.extend_from_slice(&auth_data);
        setup.resize(setup.len() + pad4(auth_data.len()), 0);
        stream.write_all(&setup).ok()?;

        let mut hdr = [0u8; 8];
        stream.read_exact(&mut hdr).ok()?;
        if hdr[0] != 1 {
            return None;
        }
        let add_bytes = (u16::from_le_bytes([hdr[6], hdr[7]]) as usize) * 4;
        if !(32..=262_144).contains(&add_bytes) {
            return None;
        }
        let mut body = vec![0u8; add_bytes];
        stream.read_exact(&mut body).ok()?;
        let vendor_len = u16::from_le_bytes([body[16], body[17]]) as usize;
        let num_formats = body[21] as usize;
        let screen_off = 32 + ((vendor_len + 3) & !3) + num_formats * 8;
        let root_win = u32::from_le_bytes(body.get(screen_off..screen_off + 4)?.try_into().ok()?);

        // InternAtom (opcode 16) for "_NET_ACTIVE_WINDOW" (18 bytes -> 28-byte request)
        const ATOM_NAME: &[u8; 18] = b"_NET_ACTIVE_WINDOW";
        let mut intern = [0u8; 28];
        intern[0] = 16;
        intern[2..4].copy_from_slice(&7u16.to_le_bytes());
        intern[4..6].copy_from_slice(&18u16.to_le_bytes());
        intern[8..26].copy_from_slice(ATOM_NAME);
        stream.write_all(&intern).ok()?;
        let mut rep = [0u8; 32];
        stream.read_exact(&mut rep).ok()?;
        if rep[0] != 1 {
            return None;
        }
        let net_active_atom = u32::from_le_bytes(rep[8..12].try_into().ok()?);
        if net_active_atom == 0 {
            return None;
        }
        Some(X11Conn {
            stream,
            root_win,
            net_active_atom,
        })
    }

    fn poll_once(conn: &mut X11Conn) -> Option<u32> {
        let mut req = [0u8; 24];
        req[0] = 20;
        req[2..4].copy_from_slice(&6u16.to_le_bytes());
        req[4..8].copy_from_slice(&conn.root_win.to_le_bytes());
        req[8..12].copy_from_slice(&conn.net_active_atom.to_le_bytes());
        req[20..24].copy_from_slice(&1u32.to_le_bytes());
        conn.stream.write_all(&req).ok()?;

        let mut rep = [0u8; 32];
        conn.stream.read_exact(&mut rep).ok()?;
        if rep[0] != 1 {
            return None;
        }
        let extra_bytes = (u32::from_le_bytes(rep[4..8].try_into().ok()?) as usize) * 4;
        if extra_bytes > 4096 {
            return None;
        }
        if extra_bytes == 0 {
            return Some(0);
        }
        let mut val = vec![0u8; extra_bytes];
        conn.stream.read_exact(&mut val).ok()?;
        if val.len() >= 4 {
            Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]))
        } else {
            Some(0)
        }
    }

    pub(super) fn query_active_window() -> Option<u32> {
        static CONN: OnceLock<Mutex<Option<X11Conn>>> = OnceLock::new();
        let mut guard = CONN.get_or_init(|| Mutex::new(None)).lock().ok()?;
        if let Some(ref mut c) = *guard {
            if let Some(xid) = poll_once(c) {
                return Some(xid);
            }
            *guard = None;
        }
        let mut fresh = connect()?;
        let xid = poll_once(&mut fresh)?;
        *guard = Some(fresh);
        Some(xid)
    }
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_proc_kill_target(comm: &str, cmdline_bytes: &[u8], exe_name: Option<&str>) -> bool {
    let comm_low = comm.trim().to_ascii_lowercase();
    let exe_low = exe_name.unwrap_or("").trim().to_ascii_lowercase();

    // Hard denylist: NEVER signal XWayland (`xwayland-satellite`, `Xwayland`, `Xorg`),
    // Wayland compositors, init/session buses, or native Steam.
    const DENY_PREFIXES: &[&str] = &[
        "xwayland",
        "xorg",
        "niri",
        "hyprland",
        "sway",
        "kwin",
        "gnome-shell",
        "mutter",
        "cosmic-comp",
        "weston",
        "wayfire",
        "labwc",
        "systemd",
        "dbus",
        "crystal",
    ];
    for bad in DENY_PREFIXES {
        if comm_low.starts_with(bad) || exe_low.starts_with(bad) {
            return false;
        }
    }
    let argv0 = cmdline_bytes
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");
    let argv0_base = argv0
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    for bad in DENY_PREFIXES {
        if argv0_base.starts_with(bad) {
            return false;
        }
    }

    // Positive allowlist: must be a Wine/Proton/FFXI client process.
    let joined_low = String::from_utf8_lossy(cmdline_bytes).to_ascii_lowercase();
    const ALLOW_TOKENS: &[&str] = &[
        "pol.exe",
        "xiloader.exe",
        "ashita-cli.exe",
        "ashita.exe",
        "windower.exe",
        "wine",
        "wineserver",
        "proton",
        "umu-run",
        "pv-adverb",
        "pressure-vessel",
    ];
    ALLOW_TOKENS.iter().any(|tok| {
        comm_low.contains(tok)
            || exe_low.contains(tok)
            || argv0_base.contains(tok)
            || joined_low.contains("pol.exe")
            || joined_low.contains("xiloader.exe")
            || joined_low.contains("ashita-cli.exe")
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn is_safe_ffxi_kill_target_linux(pid: u32, self_pid: u32) -> bool {
    if pid <= 1 || pid == self_pid {
        return false;
    }
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let Ok(comm) = std::fs::read_to_string(proc_dir.join("comm")) else {
        return false;
    };
    let cmdline = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();
    let exe_base = std::fs::read_link(proc_dir.join("exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    classify_linux_proc_kill_target(&comm, &cmdline, exe_base.as_deref())
}

#[cfg(target_os = "linux")]
fn find_matching_linux_windows(
    compositor: Option<LinuxCompositor>,
    account_name: &str,
) -> Vec<WaylandWindowTarget> {
    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() < 2 {
        return Vec::new();
    }
    let names = [account_name];
    let windows = match compositor {
        Some(LinuxCompositor::Niri) => linux_ipc::query_niri_windows_and_workspaces(&names),
        Some(LinuxCompositor::Hyprland) => linux_ipc::query_hyprland_clients_json()
            .map(|raw| parse_hyprland_clients_json(&raw, &[], &names))
            .unwrap_or_default(),
        Some(LinuxCompositor::Sway) => linux_ipc::query_sway_tree_json()
            .map(|raw| parse_sway_tree_windows(&raw, &names))
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    windows
        .into_iter()
        .filter(|w| title_matches_needle(&w.title, &needle))
        .collect()
}

#[cfg(target_os = "windows")]
fn is_ffxi_process_pid_win32(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        if !ok || len == 0 {
            return false;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let base = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(
            base.as_str(),
            "pol.exe" | "xiloader.exe" | "ashita-cli.exe" | "ashita.exe"
        )
    }
}

#[cfg(target_os = "windows")]
fn find_matching_ffxi_windows_win32(
    account_name: &str,
) -> Vec<(windows_sys::Win32::Foundation::HWND, u32)> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    };

    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() < 2 {
        return Vec::new();
    }

    struct Ctx {
        needle: String,
        self_pid: u32,
        matches: Vec<(HWND, u32)>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            let ctx = &mut *(lparam as *mut Ctx);
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 || pid == ctx.self_pid {
                return 1;
            }
            let mut tbuf = [0u16; 256];
            let tlen = GetWindowTextW(hwnd, tbuf.as_mut_ptr(), tbuf.len() as i32);
            if tlen <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&tbuf[..tlen as usize]);
            if !title_matches_needle(&title, &ctx.needle) {
                return 1;
            }
            let mut cbuf = [0u16; 128];
            let clen = GetClassNameW(hwnd, cbuf.as_mut_ptr(), cbuf.len() as i32);
            let class_name = if clen > 0 {
                String::from_utf16_lossy(&cbuf[..clen as usize])
            } else {
                String::new()
            };
            let class_ok = class_name.eq_ignore_ascii_case("FFXiClass")
                || class_name.eq_ignore_ascii_case("FFXiGame");
            if class_ok || is_ffxi_process_pid_win32(pid) {
                ctx.matches.push((hwnd, pid));
            }
            1
        }
    }

    let mut ctx = Ctx {
        needle,
        self_pid: std::process::id(),
        matches: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), (&mut ctx as *mut Ctx) as LPARAM);
    }
    ctx.matches
}

/// Return `true` if the OS/compositor already has a live FFXI/Wine game window whose title
/// explicitly matches `account_name` (strict title + FFXI class/process match only — never slot fallback).
/// Guards against launching duplicate PlayOnline pre-sign-in sessions for an already-live game.
pub fn has_live_ffxi_window_for_account(
    compositor: Option<LinuxCompositor>,
    account_name: &str,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        !find_matching_linux_windows(compositor, account_name).is_empty()
    }

    #[cfg(target_os = "windows")]
    {
        let _ = compositor;
        !find_matching_ffxi_windows_win32(account_name).is_empty()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (compositor, account_name);
        false
    }
}

/// Close or force-terminate an external / unmanaged live FFXI game window matching `account_name`.
///
/// Never signals XWayland (`xwayland-satellite` / `Xwayland`) or unrelated desktop processes.
pub fn close_live_ffxi_window_for_account(
    compositor: Option<LinuxCompositor>,
    account_name: &str,
    force: bool,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        let matching = find_matching_linux_windows(compositor, account_name);
        if matching.is_empty() {
            return false;
        }
        let self_pid = std::process::id();
        fn send_kill(sig: &str, pid: u32, self_pid: u32) {
            if is_safe_ffxi_kill_target_linux(pid, self_pid) {
                let _ = std::process::Command::new("kill")
                    .args([sig, &pid.to_string()])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let mut pids: Vec<u32> = Vec::new();
        for w in &matching {
            match compositor {
                Some(LinuxCompositor::Niri) => {
                    let id_str = w.id.to_string();
                    let _ = linux_ipc::run_niri_action(&["close-window", "--id", &id_str]);
                }
                Some(LinuxCompositor::Hyprland) => {
                    if let Some(ref addr) = w.address {
                        let _ = linux_ipc::run_cmd_ok(
                            "hyprctl",
                            &[
                                "dispatch".into(),
                                "closewindow".into(),
                                format!("address:{addr}"),
                            ],
                        );
                    }
                }
                Some(LinuxCompositor::Sway) => {
                    let _ = linux_ipc::run_cmd_ok(
                        "swaymsg",
                        &[format!("[con_id={}]", w.id), "kill".into()],
                    );
                }
                _ => {}
            }
            if let Some(pid) = w.pid
                && is_safe_ffxi_kill_target_linux(pid, self_pid)
                && !pids.contains(&pid)
            {
                pids.push(pid);
            }
        }
        if !pids.is_empty() {
            if force {
                for &pid in &pids {
                    send_kill("-TERM", pid, self_pid);
                }
                let kill_pids = pids.clone();
                let _ = std::thread::Builder::new()
                    .name("crystal-ext-kill".into())
                    .spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        for pid in kill_pids {
                            send_kill("-KILL", pid, self_pid);
                        }
                    });
            } else {
                let acc_owned = account_name.to_string();
                let _ = std::thread::Builder::new()
                    .name("crystal-ext-shutdown-wd".into())
                    .spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(3500));
                        if !has_live_ffxi_window_for_account(compositor, &acc_owned) {
                            return;
                        }
                        for &pid in &pids {
                            send_kill("-TERM", pid, self_pid);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(800));
                        for pid in pids {
                            send_kill("-KILL", pid, self_pid);
                        }
                    });
            }
        }
        true
    }

    #[cfg(target_os = "windows")]
    {
        let _ = compositor;
        use windows_sys::Win32::Foundation::{CloseHandle, HWND};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowThreadProcessId, IsWindow, PostMessageW, WM_CLOSE,
        };

        let targets = find_matching_ffxi_windows_win32(account_name);
        if targets.is_empty() {
            return false;
        }
        unsafe {
            if force {
                let mut killed_any = false;
                for &(_hwnd, pid) in &targets {
                    if is_ffxi_process_pid_win32(pid) {
                        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                        if !h.is_null() {
                            let _ = TerminateProcess(h, 0);
                            CloseHandle(h);
                            killed_any = true;
                        }
                    }
                }
                if killed_any {
                    return true;
                }
            }
            let tracked: Vec<(usize, u32)> = targets
                .into_iter()
                .map(|(hwnd, pid)| {
                    let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    (hwnd as usize, pid)
                })
                .collect();
            let _ = std::thread::Builder::new()
                .name("crystal-ext-shutdown-wd".into())
                .spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(3500));
                    for (hwnd_val, expected_pid) in tracked {
                        let hwnd = hwnd_val as HWND;
                        if IsWindow(hwnd) == 0 {
                            continue;
                        }
                        let mut live_pid = 0u32;
                        GetWindowThreadProcessId(hwnd, &mut live_pid);
                        if live_pid == expected_pid && is_ffxi_process_pid_win32(live_pid) {
                            let h = OpenProcess(PROCESS_TERMINATE, 0, live_pid);
                            if !h.is_null() {
                                let _ = TerminateProcess(h, 0);
                                CloseHandle(h);
                            }
                        }
                    }
                });
            true
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (compositor, account_name, force);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::WindowControlMode;

    #[test]
    fn parses_niri_windows_and_workspaces_and_matches_ffxi_accounts() {
        let workspaces = r#"{"Ok":{"Workspaces":[
            {"id":1,"idx":1,"output":"DP-1"},
            {"id":2,"idx":1,"output":"DP-2"},
            {"id":3,"idx":1,"output":"DP-3"}
        ]}}"#;
        let windows = r#"{"Ok":{"Windows":[
            {"id":4,"title":"Discord","app_id":"vesktop","pid":15173,"workspace_id":2,"is_floating":false,"layout":{"window_size":[1400,2430],"tile_pos_in_workspace_view":null}},
            {"id":53,"title":"Notes — Text Editor","app_id":"org.gnome.TextEditor","pid":699356,"workspace_id":2,"is_floating":false,"layout":{"window_size":[1400,2430],"tile_pos_in_workspace_view":null}},
            {"id":54,"title":"FINAL FANTASY XI - BG Wiki — Mozilla Firefox","app_id":"firefox","pid":14493,"workspace_id":3,"is_floating":false,"layout":{"window_size":[2520,1310],"tile_pos_in_workspace_view":null}},
            {"id":55,"title":"Main","app_id":"kitty","pid":703694,"workspace_id":1,"is_floating":false,"layout":{"window_size":[1248,1310],"tile_pos_in_workspace_view":null}},
            {"id":56,"title":"Elden Ring","app_id":"steam_app_1245620","pid":800000,"workspace_id":1,"is_floating":false,"layout":{"window_size":[2560,1440],"tile_pos_in_workspace_view":null}},
            {"id":66,"title":"Crystal Launcher","app_id":"crystal","pid":70000,"workspace_id":1,"is_floating":false,"layout":{"window_size":[1200,900],"tile_pos_in_workspace_view":null}},
            {"id":71,"title":"Main","app_id":"steam_app_default","pid":752803,"workspace_id":3,"is_focused":true,"is_floating":false,"layout":{"window_size":[2560,1440],"tile_pos_in_workspace_view":null}},
            {"id":72,"title":"FINAL FANTASY XI","app_id":"pol.exe","pid":752900,"workspace_id":2,"is_focused":false,"is_floating":true,"layout":{"window_size":[1280,720],"tile_pos_in_workspace_view":[80.0,120.0]}}
        ]}}"#;
        let parsed = parse_niri_windows_and_workspaces(windows, workspaces, &["Main", "Mule"]);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, 71);
        assert_eq!(parsed[0].output.as_deref(), Some("DP-3"));
        assert!(parsed[0].is_focused);
        assert!(!parsed[0].is_floating);
        assert_eq!(parsed[1].id, 72);
        assert_eq!(parsed[1].output.as_deref(), Some("DP-2"));
        assert!(!parsed[1].is_focused);
        assert!(parsed[1].is_floating);
        assert_eq!(parsed[1].floating_pos, Some((80, 120)));

        // Hidden Ghost account must not inherit a visible focused account's focus.
        assert_eq!(
            resolve_account_focus_states_with_titles(
                &parsed[..1],
                &[("GhostBox", None, true), ("Main", None, false)]
            ),
            vec![false, true]
        );
        assert_eq!(
            resolve_account_focus_states_with_titles(
                &parsed,
                &[("Main", None, false), ("Mule", None, false)]
            ),
            vec![true, false]
        );

        assert_eq!(
            match_ffxi_wayland_window_with_title(&parsed, "Main", None, 1).map(|w| w.id),
            Some(71)
        );
        assert_eq!(
            match_ffxi_wayland_window_with_title(&parsed, "Mule", None, 1).map(|w| w.id),
            Some(72)
        );

        let hypr_clients = r#"[
            {"address":"0x10a","class":"crystal","title":"Crystal Launcher","floating":false,"at":[0,0],"size":[1248,1310]},
            {"address":"0x20b","class":"steam_app_default","title":"Main","floating":true,"at":[100,120],"size":[1280,720]}
        ]"#;
        let hypr_wins = parse_hyprland_clients_json(hypr_clients, &[], &["Main"]);
        assert_eq!(hypr_wins.len(), 1);
        assert_eq!(hypr_wins[0].address.as_deref(), Some("0x20b"));
        assert!(hypr_wins[0].is_floating);
        assert_eq!(hypr_wins[0].floating_pos, Some((100, 120)));

        let sway_tree = r#"{"type":"root","nodes":[
            {"type":"output","name":"DP-1","nodes":[
                {"type":"workspace","name":"1","nodes":[
                    {"id":99,"type":"con","pid":4242,"name":"Main","app_id":"steam_app_default","rect":{"x":0,"y":0,"width":2560,"height":1440}}
                ],"floating_nodes":[]}
            ]}
        ]}"#;
        let sway_wins = parse_sway_tree_windows(sway_tree, &["Main"]);
        assert_eq!(sway_wins.len(), 1);
        assert_eq!(sway_wins[0].id, 99);
        assert_eq!(sway_wins[0].output.as_deref(), Some("DP-1"));
        assert!(!sway_wins[0].is_floating);

        assert_eq!(
            LinuxCompositor::Niri.window_control_mode(),
            WindowControlMode::CompositorIpc(LinuxCompositor::Niri)
        );
        assert_eq!(
            LinuxCompositor::KdePlasma.window_control_mode(),
            WindowControlMode::WaylandSizeOnly
        );
        assert_eq!(
            LinuxCompositor::X11Other.window_control_mode(),
            WindowControlMode::DirectWin32
        );

        assert!(!classify_linux_proc_kill_target(
            "xwayland-satell",
            b"/usr/bin/xwayland-satellite\0:0\0",
            Some("xwayland-satellite")
        ));
        assert!(!classify_linux_proc_kill_target(
            "Xwayland",
            b"/usr/bin/Xwayland\0:0\0",
            Some("Xwayland")
        ));
        assert!(classify_linux_proc_kill_target(
            "pol.exe",
            b"C:\\PlayOnline\\pol.exe\0",
            Some("wine64-preloader")
        ));
        assert!(is_ffxi_wayland_window("steam_app_230330", "", &[]));
        assert!(is_ffxi_wayland_window("steam_app_default", "Main-Asura", &["Main"]));

        let single_win = [WaylandWindowTarget {
            id: 71,
            pid: Some(1234),
            address: None,
            title: "FINAL FANTASY XI".into(),
            app_id: "pol.exe".into(),
            output: Some("DP-1".into()),
            is_focused: true,
            is_floating: false,
            size: Some((1920, 1080)),
            floating_pos: None,
        }];
        assert!(match_ffxi_wayland_window_with_title(&single_win, "Mule", None, 1).is_none());
        assert_eq!(
            match_ffxi_wayland_window_with_title(&single_win, "Main", None, 0).map(|w| w.id),
            Some(71)
        );

        // P1 #15: Hyprland empty workspace `{}` returns `Some(None)` (unfocusing all clients),
        // invalid JSON returns `None`, and unmapped/hidden clients are excluded.
        assert_eq!(parse_hyprland_active_address("{}"), Some(None));
        assert_eq!(
            parse_hyprland_active_address(r#"{"address":"0x20b","class":"pol.exe"}"#),
            Some(Some("0x20b".into()))
        );
        assert_eq!(parse_hyprland_active_address("not-json"), None);
        let hypr_filtered = r#"[
            {"address":"0x111","class":"pol.exe","title":"Visible","mapped":true,"hidden":false,"focusHistoryID":0,"at":[0,0],"size":[1280,720]},
            {"address":"0x222","class":"pol.exe","title":"Unmapped","mapped":false,"hidden":false,"focusHistoryID":1,"at":[0,0],"size":[1280,720]},
            {"address":"0x333","class":"pol.exe","title":"Hidden","mapped":true,"hidden":true,"focusHistoryID":2,"at":[0,0],"size":[1280,720]}
        ]"#;
        let mut hypr_live = parse_hyprland_clients_json(hypr_filtered, &[], &["Visible"]);
        assert_eq!(hypr_live.len(), 1);
        assert!(hypr_live[0].is_focused);
        // Empty workspace `{}` -> `Some(None)` clears `is_focused`.
        if let Some(active_opt) = parse_hyprland_active_address("{}") {
            apply_hyprland_active_address(&mut hypr_live, active_opt.as_deref());
        }
        assert!(!hypr_live[0].is_focused);

        // P2 #26: Positional slot fallback never steals a window owned by another known account/live title.
        let named_only = [WaylandWindowTarget {
            id: 91,
            pid: Some(1001),
            address: None,
            title: "MainChar".into(),
            app_id: "steam_app_default".into(),
            output: Some("DP-1".into()),
            is_focused: true,
            is_floating: false,
            size: Some((1920, 1080)),
            floating_pos: None,
        }];
        assert!(
            match_ffxi_wayland_window_with_known_titles(
                &named_only,
                "AltBox",
                None,
                &["AltBox", "MainBox", "MainChar"],
                0
            )
            .is_none(),
            "slot 0 fallback must not steal a window owned by another known title"
        );
        let mixed = [
            named_only[0].clone(),
            WaylandWindowTarget {
                id: 92,
                pid: Some(1002),
                address: None,
                title: "FINAL FANTASY XI".into(),
                app_id: "pol.exe".into(),
                output: Some("DP-1".into()),
                is_focused: false,
                is_floating: false,
                size: Some((1920, 1080)),
                floating_pos: None,
            },
        ];
        assert_eq!(
            match_ffxi_wayland_window_with_known_titles(
                &mixed,
                "AltBox",
                None,
                &["AltBox", "MainBox", "MainChar"],
                0
            )
            .map(|w| w.id),
            Some(92)
        );
        assert_eq!(
            match_ffxi_wayland_window_with_known_titles(
                &mixed,
                "AltBox",
                None,
                &["MainBox", "MainChar", "AltBox"],
                1
            )
            .map(|w| w.id),
            Some(92)
        );
    }
}
