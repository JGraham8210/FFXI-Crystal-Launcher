//! Monitor geometry discovery and Linux Wayland/X11 compositor IPC transport.

#[cfg(target_os = "linux")]
use super::monitor_parsers::*;

/// Physical or logical monitor work area discovered from Win32 or Linux compositors/X11.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorInfo {
    pub index: usize,
    /// Optional OS connector/output name (e.g. `"DP-1"`, `"HDMI-A-1"` on Wayland/X11).
    pub output_name: Option<String>,
    pub label: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    /// Display scale factor in percent (`100` = 1.0x, `150` = 1.5x HiDPI scaling).
    pub scale_percent: u16,
    pub primary: bool,
}

impl MonitorInfo {
    /// Convert a logical width/height on this display to physical panel pixels.
    pub fn scale_to_physical(&self, w: i32, h: i32) -> (u32, u32) {
        let pct = i64::from(self.scale_percent.max(50));
        let pw = ((i64::from(w.max(1)) * pct + 50) / 100).max(1) as u32;
        let ph = ((i64::from(h.max(1)) * pct + 50) / 100).max(1) as u32;
        (pw, ph)
    }

    /// Convert physical pixel dimensions (e.g. FFXI's configured backbuffer) into this display's
    /// logical coordinate space.
    pub fn physical_to_logical(&self, pw: u32, ph: u32) -> (u32, u32) {
        let pct = u64::from(self.scale_percent.max(50));
        let lw = ((u64::from(pw.max(1)) * 100 + pct / 2) / pct).max(1) as u32;
        let lh = ((u64::from(ph.max(1)) * 100 + pct / 2) / pct).max(1) as u32;
        (lw, lh)
    }

    /// Physical panel resolution (e.g. `3840×2160` for a 4K display at 150% Wayland scaling).
    pub fn physical_size(&self) -> (u32, u32) {
        self.scale_to_physical(self.width, self.height)
    }
}

/// Detected Linux display compositor / window manager for native monitor & window routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxCompositor {
    Niri,
    Hyprland,
    Sway,
    I3,
    KdePlasma,
    Gnome,
    Cosmic,
    WaylandOther,
    X11Other,
}

/// How Crystal Launcher controls live FFXI window geometry on the current platform/compositor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowControlMode {
    /// Native Windows or Linux X11 (i3, XFCE, Openbox, Cinnamon, KDE/GNOME on X11):
    /// Win32 `SetWindowPos(x, y, w, h)` controls both position and size directly.
    DirectWin32,
    /// Wayland compositor with full native placement/focus/query IPC (Niri, Hyprland, Sway):
    /// Sync physical size via Win32 `SWP_NOMOVE` (keeps Wine `WM_NORMAL_HINTS` in sync), then
    /// place, tile/float, focus, and remember natively via compositor IPC.
    CompositorIpc(LinuxCompositor),
    /// Floating Wayland compositor without universal client positioning (KDE Plasma Wayland,
    /// GNOME Wayland, COSMIC, wlroots/generic Wayland):
    /// Never send XWayland `(x, y)` moves that can unmap borderless Wine windows; sync physical
    /// size via Win32 `SWP_NOMOVE`.
    WaylandSizeOnly,
}

impl LinuxCompositor {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Niri => "Niri",
            Self::Hyprland => "Hyprland",
            Self::Sway => "Sway",
            Self::I3 => "i3",
            Self::KdePlasma => "KDE Plasma",
            Self::Gnome => "GNOME",
            Self::Cosmic => "COSMIC",
            Self::WaylandOther => "Wayland",
            Self::X11Other => "X11",
        }
    }

    pub const fn is_wayland(self) -> bool {
        !matches!(self, Self::I3 | Self::X11Other)
    }

    pub const fn is_tiling_wayland(self) -> bool {
        matches!(self, Self::Niri | Self::Hyprland | Self::Sway)
    }

    pub const fn window_control_mode(self) -> WindowControlMode {
        match self {
            Self::Niri | Self::Hyprland | Self::Sway => WindowControlMode::CompositorIpc(self),
            Self::KdePlasma | Self::Gnome | Self::Cosmic | Self::WaylandOther => {
                WindowControlMode::WaylandSizeOnly
            }
            Self::I3 | Self::X11Other => WindowControlMode::DirectWin32,
        }
    }
}

/// Detect the active Linux compositor / WM from standard session environment variables.
pub fn detect_linux_compositor() -> Option<LinuxCompositor> {
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty()) {
            return Some(LinuxCompositor::Niri);
        }
        if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some_and(|v| !v.is_empty()) {
            return Some(LinuxCompositor::Hyprland);
        }
        if std::env::var_os("SWAYSOCK").is_some_and(|v| !v.is_empty()) {
            return Some(LinuxCompositor::Sway);
        }
        if std::env::var_os("I3SOCK").is_some_and(|v| !v.is_empty()) {
            return Some(LinuxCompositor::I3);
        }
        let session = std::env::var("XDG_SESSION_TYPE")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_wayland = session == "wayland"
            || (session != "x11" && std::env::var_os("WAYLAND_DISPLAY").is_some());
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if desktop.contains("niri") {
            return Some(LinuxCompositor::Niri);
        }
        if desktop.contains("hyprland") {
            return Some(LinuxCompositor::Hyprland);
        }
        if desktop.contains("sway") {
            return Some(LinuxCompositor::Sway);
        }
        if !is_wayland {
            return Some(LinuxCompositor::X11Other);
        }
        if desktop.contains("kde") || desktop.contains("plasma") {
            return Some(LinuxCompositor::KdePlasma);
        }
        if desktop.contains("gnome") {
            return Some(LinuxCompositor::Gnome);
        }
        if desktop.contains("cosmic") {
            return Some(LinuxCompositor::Cosmic);
        }
        Some(LinuxCompositor::WaylandOther)
    }
}

/// Discover attached displays and their logical work areas (Primary display first).
///
/// - **Windows:** Win32 `EnumDisplayMonitors` + `GetMonitorInfoW` (`rcWork`, taskbar-safe).
/// - **Linux:** Tiered probe: Niri / Hyprland / Sway-i3 direct Unix-socket IPC
///   (< 0.2 ms, no subprocesses) -> KDE `kscreen-doctor --json` -> `wlr-randr --json` -> `xrandr`.
pub fn discover_monitors() -> Vec<MonitorInfo> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
        use windows_sys::Win32::Graphics::Gdi::{
            EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
        };

        const MONITORINFOF_PRIMARY: u32 = 1;

        unsafe extern "system" fn enum_proc(
            hmon: HMONITOR,
            _hdc: HDC,
            _rect: *mut RECT,
            data: LPARAM,
        ) -> BOOL {
            unsafe {
                let list = &mut *(data as *mut Vec<(bool, i32, i32, i32, i32)>);
                let mut info: MONITORINFO = std::mem::zeroed();
                info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                if GetMonitorInfoW(hmon, &mut info) != 0 {
                    let r = info.rcWork;
                    let w = (r.right - r.left).max(640);
                    let h = (r.bottom - r.top).max(480);
                    let primary = (info.dwFlags & MONITORINFOF_PRIMARY) != 0;
                    list.push((primary, r.left, r.top, w, h));
                }
            }
            1
        }

        let mut raw: Vec<(bool, i32, i32, i32, i32)> = Vec::new();
        unsafe {
            EnumDisplayMonitors(
                std::ptr::null_mut(),
                std::ptr::null(),
                Some(enum_proc),
                &mut raw as *mut _ as LPARAM,
            );
        }
        let raw_monitors: Vec<RawMonitor> = raw
            .into_iter()
            .map(|(primary, x, y, width, height)| RawMonitor {
                output_name: None,
                x,
                y,
                width,
                height,
                scale_percent: 100,
                primary,
            })
            .collect();
        if !raw_monitors.is_empty() {
            return finalize_monitors(raw_monitors);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let probed = linux_ipc::discover_linux_monitors();
        if !probed.is_empty() {
            return finalize_monitors(probed);
        }
    }

    vec![MonitorInfo {
        index: 0,
        output_name: None,
        label: "Display 1 (Primary)".into(),
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        scale_percent: 100,
        primary: true,
    }]
}

/// Raw monitor geometry before primary normalization and display-index labeling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawMonitor {
    pub output_name: Option<String>,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub scale_percent: u16,
    pub primary: bool,
}

/// Normalize, deduplicate, ensure a primary display, sort primary-first then left-to-right, and label.
pub(crate) fn finalize_monitors(mut raw: Vec<RawMonitor>) -> Vec<MonitorInfo> {
    raw.retain(|m| m.width > 0 && m.height > 0);
    if raw.is_empty() {
        return Vec::new();
    }
    if !raw.iter().any(|m| m.primary) {
        if let Some(origin) = raw.iter_mut().find(|m| m.x == 0 && m.y == 0) {
            origin.primary = true;
        } else {
            raw.sort_by_key(|m| (m.x, m.y));
            raw[0].primary = true;
        }
    }
    raw.sort_by_key(|m| (!m.primary, m.x, m.y));
    raw.into_iter()
        .enumerate()
        .map(|(i, m)| {
            let label = match (&m.output_name, m.primary) {
                (Some(out), true) => format!("Display {} · {out} (Primary)", i + 1),
                (Some(out), false) => format!("Display {} · {out}", i + 1),
                (None, true) => format!("Display {} (Primary)", i + 1),
                (None, false) => format!("Display {}", i + 1),
            };
            MonitorInfo {
                index: i,
                output_name: m.output_name,
                label,
                x: m.x,
                y: m.y,
                width: m.width.max(640),
                height: m.height.max(480),
                scale_percent: m.scale_percent.clamp(50, 400),
                primary: m.primary,
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) mod linux_ipc {
    use super::*;
    use crate::discovery::wayland_wm::{parse_niri_windows_and_workspaces, WaylandWindowTarget};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::Duration;

    const IPC_TIMEOUT: Duration = Duration::from_millis(250);

    pub(super) fn discover_linux_monitors() -> Vec<RawMonitor> {
        // Tier 1: Direct Unix-socket IPC (< 0.2 ms, zero subprocesses)
        if let Some(m) = query_niri_socket().filter(|v| !v.is_empty()) {
            return m;
        }
        if let Some(m) = query_hyprland_socket().filter(|v| !v.is_empty()) {
            return m;
        }
        if let Some(m) = query_sway_or_i3_socket().filter(|v| !v.is_empty()) {
            return m;
        }

        // Tier 2: Desktop environment & generic Wayland CLI probes
        if let Some(m) = run_stdout("kscreen-doctor", &["--json"])
            .map(|s| parse_kscreen_json(&s))
            .filter(|v| !v.is_empty())
        {
            return m;
        }
        if let Some(m) = run_stdout("wlr-randr", &["--json"])
            .map(|s| parse_wlr_randr_json(&s))
            .filter(|v| !v.is_empty())
        {
            return m;
        }
        if let Some(m) = run_stdout(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.gnome.Mutter.DisplayConfig",
                "--object-path",
                "/org/gnome/Mutter/DisplayConfig",
                "--method",
                "org.gnome.Mutter.DisplayConfig.GetCurrentState",
            ],
        )
        .map(|s| parse_mutter_display_config_text(&s))
        .filter(|v| !v.is_empty())
        {
            return m;
        }
        if let Some(m) = run_stdout("niri", &["msg", "--json", "outputs"])
            .map(|s| parse_niri_outputs_json(&s))
            .filter(|v| !v.is_empty())
        {
            return m;
        }

        // Tier 3: Universal X11 / XWayland fallback
        if let Some(m) = run_stdout("xrandr", &["--query"])
            .map(|s| parse_xrandr_output(&s))
            .filter(|v| !v.is_empty())
        {
            return m;
        }

        Vec::new()
    }

    fn query_niri_socket() -> Option<Vec<RawMonitor>> {
        let line = query_niri_ipc_line("\"Outputs\"")?;
        Some(parse_niri_outputs_json(&line))
    }

    fn query_hyprland_ipc(cmd: &[u8]) -> Option<String> {
        let sig = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok()?;
        if sig.is_empty() {
            return None;
        }
        let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
        let candidates = [
            PathBuf::from(&runtime).join("hypr").join(&sig).join(".socket.sock"),
            PathBuf::from("/tmp").join("hypr").join(&sig).join(".socket.sock"),
        ];
        let sock = candidates.into_iter().find(|p| p.exists())?;
        let mut stream = UnixStream::connect(sock).ok()?;
        let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));
        stream.write_all(cmd).ok()?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf).ok()?;
        Some(buf)
    }

    fn query_hyprland_socket() -> Option<Vec<RawMonitor>> {
        let buf = query_hyprland_ipc(b"j/monitors")?;
        Some(parse_hyprland_monitors_json(&buf))
    }

    fn query_sway_ipc(msg_type: u32) -> Option<String> {
        let sock_path = std::env::var_os("SWAYSOCK")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("I3SOCK").filter(|v| !v.is_empty()))?;
        let mut stream = UnixStream::connect(sock_path).ok()?;
        let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));
        // Standard 14-byte i3-ipc header: magic "i3-ipc" + payload len 0 + type
        let mut req = [0u8; 14];
        req[0..6].copy_from_slice(b"i3-ipc");
        req[10..14].copy_from_slice(&msg_type.to_ne_bytes());
        stream.write_all(&req).ok()?;
        let mut hdr = [0u8; 14];
        stream.read_exact(&mut hdr).ok()?;
        if &hdr[0..6] != b"i3-ipc" {
            return None;
        }
        let len = u32::from_ne_bytes(hdr[6..10].try_into().ok()?) as usize;
        if len == 0 || len > 4 * 1024 * 1024 {
            return None;
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).ok()?;
        String::from_utf8(payload).ok()
    }

    fn query_sway_or_i3_socket() -> Option<Vec<RawMonitor>> {
        let json = query_sway_ipc(3)?; // GET_OUTPUTS
        Some(parse_sway_outputs_json(&json))
    }

    fn run_stdout(bin: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(bin).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub(in crate::discovery) fn query_niri_ipc_line(request_json: &str) -> Option<String> {
        let sock_path = std::env::var_os("NIRI_SOCKET")?;
        if sock_path.is_empty() {
            return None;
        }
        let mut stream = UnixStream::connect(sock_path).ok()?;
        let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));
        stream.write_all(request_json.as_bytes()).ok()?;
        stream.write_all(b"\n").ok()?;
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut line).ok()?;
        Some(line)
    }

    pub(in crate::discovery) fn query_niri_windows_and_workspaces_opt(
        account_names: &[&str],
    ) -> Option<Vec<WaylandWindowTarget>> {
        let win_json = query_niri_ipc_line("\"Windows\"")
            .or_else(|| run_stdout("niri", &["msg", "-j", "windows"]))?;
        let ws_json = query_niri_ipc_line("\"Workspaces\"")
            .or_else(|| run_stdout("niri", &["msg", "-j", "workspaces"]));
        Some(parse_niri_windows_and_workspaces(
            &win_json,
            ws_json.as_deref().unwrap_or(""),
            account_names,
        ))
    }

    pub(in crate::discovery) fn query_niri_windows_and_workspaces(
        account_names: &[&str],
    ) -> Vec<WaylandWindowTarget> {
        query_niri_windows_and_workspaces_opt(account_names).unwrap_or_default()
    }

    pub(in crate::discovery) fn run_cmd_ok(bin: &str, args: &[String]) -> bool {
        Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub(in crate::discovery) fn run_niri_action(args: &[&str]) -> Result<(), String> {
        let out = Command::new("niri")
            .args(["msg", "action"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| {
                format!(
                    "failed to run niri {}: {e}",
                    args.first().copied().unwrap_or("")
                )
            })?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!(
                "niri {} failed: {}",
                args.join(" "),
                if err.is_empty() {
                    out.status.to_string()
                } else {
                    err
                }
            ))
        }
    }

    pub(in crate::discovery) fn query_hyprland_monitors_json() -> Option<String> {
        query_hyprland_ipc(b"j/monitors").or_else(|| run_stdout("hyprctl", &["-j", "monitors"]))
    }

    pub(in crate::discovery) fn query_hyprland_clients_json() -> Option<String> {
        query_hyprland_ipc(b"j/clients").or_else(|| run_stdout("hyprctl", &["-j", "clients"]))
    }

    pub(in crate::discovery) fn query_hyprland_active_address() -> Option<String> {
        let raw = query_hyprland_ipc(b"j/activewindow")
            .or_else(|| run_stdout("hyprctl", &["-j", "activewindow"]))?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| v.get("address").and_then(|a| a.as_str()).map(str::to_string))
    }

    pub(in crate::discovery) fn query_sway_tree_json() -> Option<String> {
        query_sway_ipc(4).or_else(|| run_stdout("swaymsg", &["-t", "get_tree"]))
    }
}

