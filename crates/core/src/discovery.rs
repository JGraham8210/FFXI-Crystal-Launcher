//! Automatic read-only discovery of installed FFXI / PlayOnline clients, Windower 4, and Ashita v4.
//!
//! Uses `KEY_READ` only (zero UAC elevation required) and never mutates the Windows Registry.

use crate::config::Installation;
use crystal_ipc::{GraphicsWrapper, Region};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct DiscoveredEnvironment {
    pub installations: Vec<Installation>,
    pub windower_hook_dll: Option<PathBuf>,
    pub ashita_dll: Option<PathBuf>,
}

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

/// Read-only Windows runtime component health check (zero admin, zero mutations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentHealth {
    pub name: &'static str,
    pub installed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemHealth {
    pub directplay: ComponentHealth,
    pub directx9: ComponentHealth,
    pub vcredist_x86: ComponentHealth,
    pub checked_at: String,
}

impl SystemHealth {
    pub fn has_missing_critical(&self) -> bool {
        !self.directplay.installed || !self.directx9.installed
    }

    pub fn summary_warning(&self) -> Option<String> {
        match (self.directplay.installed, self.directx9.installed) {
            (false, false) => Some(
                "DirectPlay and DirectX 9.0c runtime are missing — FINAL FANTASY XI needs DirectPlay."
                    .into(),
            ),
            (false, true) => {
                Some("DirectPlay is disabled — FINAL FANTASY XI needs DirectPlay enabled.".into())
            }
            (true, false) => {
                Some("DirectX 9.0c / XInput 1.3 runtime is missing for FFXI controller support.".into())
            }
            (true, true) => None,
        }
    }
}

/// Probe Windows runtime prerequisites read-only (`SysWOW64` DLL presence).
pub fn probe_system_health() -> SystemHealth {
    let checked_at = chrono::Local::now().format("%H:%M:%S").to_string();
    #[cfg(windows)]
    {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let syswow = PathBuf::from(&windir).join("SysWOW64");
        let sys32 = PathBuf::from(&windir).join("System32");
        // FFXI, PlayOnline, Windower, and Ashita are 32-bit x86 processes: on 64-bit Windows
        // (`SysWOW64` present), probe 32-bit `SysWOW64` exclusively so 64-bit `System32` DLLs
        // never mask missing x86 runtimes.
        let runtime_dir = if syswow.is_dir() { &syswow } else { &sys32 };
        let has_dll = |name: &str| runtime_dir.join(name).is_file();

        let dp_ok = has_dll("dpnhpast.dll") && has_dll("dpnet.dll") && has_dll("dplayx.dll");
        let dx9_ok = has_dll("xinput1_3.dll") && has_dll("d3dx9_43.dll");
        let vc_ok = has_dll("vcruntime140.dll") && has_dll("msvcp140.dll");

        SystemHealth {
            directplay: ComponentHealth {
                name: "DirectPlay",
                installed: dp_ok,
                detail: if dp_ok {
                    "dpnhpast.dll, dplayx.dll & dpnet.dll present in SysWOW64".into()
                } else {
                    "Enable Legacy Components -> DirectPlay in Windows Features".into()
                },
            },
            directx9: ComponentHealth {
                name: "DirectX 9.0c runtime",
                installed: dx9_ok,
                detail: if dx9_ok {
                    "XInput 1.3 / D3DX9 runtime files present in SysWOW64".into()
                } else {
                    "Install Microsoft DirectX End-User Runtimes (June 2010)".into()
                },
            },
            vcredist_x86: ComponentHealth {
                name: "Visual C++ runtime (x86)",
                installed: vc_ok,
                detail: if vc_ok {
                    "vcruntime140.dll & msvcp140.dll present in SysWOW64".into()
                } else {
                    "Install Microsoft Visual C++ 2015–2022 Redistributable (x86)".into()
                },
            },
            checked_at,
        }
    }
    #[cfg(not(windows))]
    {
        SystemHealth {
            directplay: ComponentHealth {
                name: "DirectPlay",
                installed: true,
                detail: "Managed by Proton / Wine prefix".into(),
            },
            directx9: ComponentHealth {
                name: "DirectX 9.0c runtime",
                installed: true,
                detail: "Managed by DXVK / Proton".into(),
            },
            vcredist_x86: ComponentHealth {
                name: "Visual C++ runtime (x86)",
                installed: true,
                detail: "Managed by Proton / Wine prefix".into(),
            },
            checked_at,
        }
    }
}

/// Pre-launch binary compatibility summary for the active FFXI / PlayOnline installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameCompatReport {
    pub install_name: String,
    pub polcore_ok: bool,
    pub ffximain_ok: bool,
    pub d3d8_eco_ok: bool,
    pub auto_login_ok: bool,
    pub menus_found: u8,
    pub checked_at: String,
    pub detail: String,
}

impl GameCompatReport {
    pub fn all_ok(&self) -> bool {
        self.polcore_ok && self.ffximain_ok && self.d3d8_eco_ok && self.auto_login_ok
    }
}

/// Inspect the primary FFXI installation's on-disk `polcore.dll` and `FFXiMain.dll` signatures
/// to confirm Auto-Login menu descriptors and D3D8 Eco hooks match the installed client build.
pub fn probe_game_compat(installations: &[Installation]) -> Option<GameCompatReport> {
    probe_game_compat_for_install(installations, None)
}

/// Inspect a specific (`preferred_install_id`) or primary FFXI installation's on-disk
/// `polcore.dll`/`polcoreEU.dll` and `FFXiMain.dll` signatures.
pub fn probe_game_compat_for_install(
    installations: &[Installation],
    preferred_install_id: Option<&str>,
) -> Option<GameCompatReport> {
    let inst = preferred_install_id
        .and_then(|id| {
            installations
                .iter()
                .find(|i| i.id == id && Path::new(&i.ffxi_dir).is_dir())
        })
        .or_else(|| {
            installations
                .iter()
                .find(|i| !i.patch_locked && Path::new(&i.ffxi_dir).is_dir())
        })
        .or_else(|| installations.iter().find(|i| Path::new(&i.ffxi_dir).is_dir()))?;

    let checked_at = chrono::Local::now().format("%H:%M").to_string();
    let polcore_ok = has_polcore_dll(&inst.pol_dir);
    let ffximain_path = resolve_file_ci(Path::new(&inst.ffxi_dir), "FFXiMain.dll");
    let Ok(bytes) = std::fs::read(&ffximain_path) else {
        return Some(GameCompatReport {
            install_name: inst.name.clone(),
            polcore_ok,
            ffximain_ok: false,
            d3d8_eco_ok: false,
            auto_login_ok: false,
            menus_found: 0,
            checked_at,
            detail: "FFXiMain.dll not found in installation folder.".into(),
        });
    };

    let (img_base, img_size) = pe32_image_bounds(&bytes).unwrap_or((0x1000_0000, bytes.len()));
    let img_end = img_base.saturating_add(img_size);
    let in_image = |va: usize| va >= img_base && va.saturating_add(4) <= img_end;
    let has_ascii = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);

    let ffximain_ok = has_ascii(b"FFXiClass\0");
    // Retail on-disk `FFXiMain.dll` is `POL1`-packed (`.text` RawSize = 0), so verify the
    // unpacked PE32 Import Directory entry `d3d8.dll!Direct3DCreate8` (which `d3d8.rs` hooks),
    // with raw `push 0xDC; call Direct3DCreate8` bytecode fallback for unpacked builds/tests.
    let d3d8_eco_ok = pe32_imports_dll_symbol(&bytes, "d3d8.dll", "Direct3DCreate8")
        || bytes.windows(7).any(|w| {
            w[..5] == [0x68, 0xDC, 0x00, 0x00, 0x00] && (w[5..7] == [0xFF, 0x15] || w[5] == 0xE8)
        });

    // Scan 44-byte `CTkMenuCtrl` table anchored at `"menu    menuwind"`.
    let mut menus_found = 0u8;
    const ENTRY: usize = 44;
    const ANCHOR: &[u8; 16] = b"menu    menuwind";
    let mut cursor = 0usize;
    while cursor + ENTRY * 2 <= bytes.len() {
        let Some(rel) = bytes[cursor..].windows(ANCHOR.len()).position(|w| w == ANCHOR) else {
            break;
        };
        let pos = cursor + rel;
        let ptr0 = u32::from_le_bytes(bytes[pos + 32..pos + 36].try_into().unwrap()) as usize;
        if pos + ENTRY * 2 <= bytes.len()
            && in_image(ptr0)
            && &bytes[pos + ENTRY..pos + ENTRY + 8] == b"menu    "
        {
            let mut seen = [false; 7];
            for i in 0..768 {
                let off = pos + i * ENTRY;
                if off + ENTRY > bytes.len() || bytes[off] == 0 {
                    break;
                }
                let p = u32::from_le_bytes(bytes[off + 32..off + 36].try_into().unwrap()) as usize;
                if !in_image(p) {
                    continue;
                }
                let slot = match &bytes[off..off + 16] {
                    b"menu    logwindo" => Some(0),
                    b"menu    loby1win" => Some(1),
                    b"menu    loby2win" => Some(2),
                    b"menu    dbnamese" => Some(3),
                    b"menu    ptc6yesn" => Some(4),
                    b"menu    ptc8lice" => Some(5),
                    b"menu    ok      " => Some(6),
                    _ => None,
                };
                if let Some(s) = slot {
                    seen[s] = true;
                }
            }
            menus_found = seen.iter().filter(|&&b| b).count() as u8;
            break;
        }
        cursor = pos + 1;
    }

    let auto_login_ok = menus_found >= 6;
    let detail = if polcore_ok && ffximain_ok && d3d8_eco_ok && auto_login_ok {
        format!("All signatures matched ({menus_found}/7 login menus, D3D8 Eco, polcore.dll).")
    } else {
        let mut missing = Vec::new();
        if !polcore_ok {
            missing.push("polcore.dll");
        }
        if !ffximain_ok {
            missing.push("FFXiMain");
        }
        if !d3d8_eco_ok {
            missing.push("D3D8 hook");
        }
        if !auto_login_ok {
            missing.push("Auto-Login menus");
        }
        format!("Needs attention: {} ({menus_found}/7 menus).", missing.join(", "))
    };

    Some(GameCompatReport {
        install_name: inst.name.clone(),
        polcore_ok,
        ffximain_ok,
        d3d8_eco_ok,
        auto_login_ok,
        menus_found,
        checked_at,
        detail,
    })
}

fn pe32_image_bounds(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(bytes[0x3C..0x40].try_into().ok()?) as usize;
    if pe.checked_add(24 + 64)? > bytes.len() || &bytes[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    let magic = u16::from_le_bytes(bytes[opt..opt + 2].try_into().ok()?);
    if magic != 0x010B {
        return None;
    }
    let image_base = u32::from_le_bytes(bytes[opt + 28..opt + 32].try_into().ok()?) as usize;
    let size_of_image = u32::from_le_bytes(bytes[opt + 56..opt + 60].try_into().ok()?) as usize;
    (size_of_image >= 0x1000).then_some((image_base, size_of_image))
}

/// Walk on-disk PE32 section headers and `DataDirectory[1]` (Import Directory) to check whether
/// `bytes` imports `target_symbol` by name from `target_dll` (case-insensitive DLL match).
fn pe32_imports_dll_symbol(bytes: &[u8], target_dll: &str, target_symbol: &str) -> bool {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let Ok(pe_arr) = bytes[0x3C..0x40].try_into() else {
        return false;
    };
    let pe = u32::from_le_bytes(pe_arr) as usize;
    let Some(opt) = pe.checked_add(24) else {
        return false;
    };
    if opt.saturating_add(112) > bytes.len() || &bytes[pe..pe + 4] != b"PE\0\0" {
        return false;
    }
    let num_sections = u16::from_le_bytes([bytes[pe + 6], bytes[pe + 7]]) as usize;
    let opt_size = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]) as usize;
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    if magic != 0x010B || opt_size < 112 {
        return false;
    }
    let num_dirs = u32::from_le_bytes(bytes[opt + 92..opt + 96].try_into().unwrap()) as usize;
    if num_dirs < 2 {
        return false;
    }
    let import_rva = u32::from_le_bytes(bytes[opt + 104..opt + 108].try_into().unwrap()) as usize;
    if import_rva == 0 {
        return false;
    }
    let Some(sec_table) = opt.checked_add(opt_size) else {
        return false;
    };
    let Some(sec_end) = sec_table.checked_add(num_sections.saturating_mul(40)) else {
        return false;
    };
    if sec_end > bytes.len() {
        return false;
    }

    let rva_to_off = |rva: usize| -> Option<usize> {
        if num_sections == 0 {
            return (rva < bytes.len()).then_some(rva);
        }
        for i in 0..num_sections {
            let s = sec_table + i * 40;
            let vsize = u32::from_le_bytes(bytes[s + 8..s + 12].try_into().ok()?) as usize;
            let va = u32::from_le_bytes(bytes[s + 12..s + 16].try_into().ok()?) as usize;
            let raw_size = u32::from_le_bytes(bytes[s + 16..s + 20].try_into().ok()?) as usize;
            let raw_ptr = u32::from_le_bytes(bytes[s + 20..s + 24].try_into().ok()?) as usize;
            let span = vsize.max(raw_size);
            if rva >= va && rva < va.saturating_add(span) {
                let delta = rva - va;
                if delta < raw_size {
                    let off = raw_ptr.checked_add(delta)?;
                    return (off < bytes.len()).then_some(off);
                }
                return None;
            }
        }
        None
    };

    let read_cstr = |rva: usize| -> Option<&str> {
        let off = rva_to_off(rva)?;
        let max = (bytes.len() - off).min(256);
        let slice = &bytes[off..off + max];
        let nul = slice.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&slice[..nul]).ok()
    };

    let Some(mut desc_off) = rva_to_off(import_rva) else {
        return false;
    };
    for _ in 0..512 {
        if desc_off.saturating_add(20) > bytes.len() {
            break;
        }
        let desc = &bytes[desc_off..desc_off + 20];
        if desc.iter().all(|&b| b == 0) {
            break;
        }
        let oft = u32::from_le_bytes(desc[0..4].try_into().unwrap()) as usize;
        let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap()) as usize;
        let ft = u32::from_le_bytes(desc[16..20].try_into().unwrap()) as usize;
        desc_off += 20;

        let Some(dll_name) = read_cstr(name_rva) else {
            continue;
        };
        if !dll_name.eq_ignore_ascii_case(target_dll) {
            continue;
        }
        let thunk_rva = if oft != 0 { oft } else { ft };
        let Some(mut thunk_off) = rva_to_off(thunk_rva) else {
            continue;
        };
        for _ in 0..4096 {
            if thunk_off.saturating_add(4) > bytes.len() {
                break;
            }
            let entry = u32::from_le_bytes(bytes[thunk_off..thunk_off + 4].try_into().unwrap());
            thunk_off += 4;
            if entry == 0 {
                break;
            }
            if (entry & 0x8000_0000) == 0
                && let Some(sym) = read_cstr((entry as usize).saturating_add(2))
                && sym == target_symbol
            {
                return true;
            }
        }
    }
    false
}

/// Discover attached displays and their logical work areas (Primary display first).
///
/// - **Windows:** Win32 `EnumDisplayMonitors` + `GetMonitorInfoW` (`rcWork`, taskbar-safe).
/// - **Linux:** Tiered probe: Niri / Hyprland / Sway-i3 direct Unix-socket IPC
///   (< 0.2 ms, no subprocesses) → KDE `kscreen-doctor --json` → `wlr-randr --json` → `xrandr`.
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
        let probed = linux_monitors::discover_linux_monitors();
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

/// Parse Niri IPC `"Outputs"` JSON (both socket `{"Ok":{"Outputs":{...}}}` and `niri msg --json outputs`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_niri_outputs_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let map = root
        .get("Ok")
        .and_then(|ok| ok.get("Outputs"))
        .and_then(|o| o.as_object())
        .or_else(|| root.as_object());
    let Some(map) = map else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, val) in map {
        let Some(logical) = val.get("logical").and_then(|l| l.as_object()) else {
            continue;
        };
        let Some(w) = logical.get("width").and_then(|v| v.as_i64()) else {
            continue;
        };
        let Some(h) = logical.get("height").and_then(|v| v.as_i64()) else {
            continue;
        };
        let x = logical.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = logical.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let scale = logical
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let scale_percent = (scale * 100.0).round().clamp(50.0, 400.0) as u16;
        let name = val
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(key.as_str())
            .to_string();
        let focused = val
            .get("is_focused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(RawMonitor {
            output_name: Some(name),
            x,
            y,
            width: w as i32,
            height: h as i32,
            scale_percent,
            primary: focused,
        });
    }
    out
}

/// Parse Hyprland `j/monitors` JSON (applies Wayland logical scaling + 90°/270° transform swap).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hyprland_monitors_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if val.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let Some(pw) = val.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = val.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let transform = val.get("transform").and_then(|v| v.as_i64()).unwrap_or(0);
        let (rw, rh) = if transform.rem_euclid(2) == 1 {
            (ph, pw)
        } else {
            (pw, ph)
        };
        let width = (rw / scale).round() as i32;
        let height = (rh / scale).round() as i32;
        let x = val.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = val.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let focused = val
            .get("focused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width,
            height,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary: focused,
        });
    }
    out
}

/// Parse Sway / i3 `GET_OUTPUTS` IPC JSON array.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sway_outputs_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val.get("active").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let Some(rect) = val.get("rect").and_then(|r| r.as_object()) else {
            continue;
        };
        let Some(w) = rect.get("width").and_then(|v| v.as_i64()) else {
            continue;
        };
        let Some(h) = rect.get("height").and_then(|v| v.as_i64()) else {
            continue;
        };
        let x = rect.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = rect.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let primary = val
            .get("primary")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || val
                .get("focused")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: w as i32,
            height: h as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary,
        });
    }
    out
}

/// Parse KDE Plasma 6 `kscreen-doctor --json` output.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_kscreen_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = root.get("outputs").and_then(|o| o.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let Some(sz) = val.get("size").and_then(|s| s.as_object()) else {
            continue;
        };
        let Some(pw) = sz.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = sz.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let pos = val.get("pos").and_then(|p| p.as_object());
        let x = pos
            .and_then(|p| p.get("x"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let y = pos
            .and_then(|p| p.get("y"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let primary = val
            .get("primary")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || val.get("priority").and_then(|v| v.as_i64()) == Some(1);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: (pw / scale).round() as i32,
            height: (ph / scale).round() as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary,
        });
    }
    out
}

/// Parse generic wlroots `wlr-randr --json` output.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_wlr_randr_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let mode = val
            .get("modes")
            .and_then(|m| m.as_array())
            .and_then(|modes| {
                modes
                    .iter()
                    .find(|m| m.get("current").and_then(|v| v.as_bool()).unwrap_or(false))
            });
        let Some(mode) = mode else {
            continue;
        };
        let Some(pw) = mode.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = mode.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let transform = val
            .get("transform")
            .and_then(|v| v.as_str())
            .unwrap_or("normal");
        let rotated = transform.contains("90") || transform.contains("270");
        let (rw, rh) = if rotated { (ph, pw) } else { (pw, ph) };
        let pos = val.get("position").and_then(|p| p.as_object());
        let x = pos
            .and_then(|p| p.get("x"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let y = pos
            .and_then(|p| p.get("y"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: (rw / scale).round() as i32,
            height: (rh / scale).round() as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary: false,
        });
    }
    out
}

/// Parse GNOME Mutter `gdctl show` output or `org.gnome.Mutter.DisplayConfig.GetCurrentState`
/// GVariant text logical-monitor tuples `(x, y, scale, transform, primary, [('DP-1', ...)])`
/// combined with current physical modes `'WxH@fps'`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_mutter_display_config_text(text: &str) -> Vec<RawMonitor> {
    use std::collections::HashMap;
    // Step 1: Extract `'CONNECTOR'` -> current `(pw, ph)` from physical monitor blocks
    // where a mode carries `'is-current': <true>`.
    let mut current_modes: HashMap<String, (f64, f64)> = HashMap::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = text[i..].find("'is-current'") {
        let pos = i + rel;
        let tail = &text[pos..text.len().min(pos + 64)];
        if tail.contains("true") {
            // Walk backward up to 240 bytes for the nearest `'WxH@...'` mode ID and connector `('NAME',`
            let window_start = pos.saturating_sub(240);
            let back = &text[window_start..pos];
            let mode_wh = back.rsplit('\'').find_map(|seg| {
                let (wh, _hz) = seg.split_once('@')?;
                let (ws, hs) = wh.split_once('x')?;
                let w = ws.parse::<u32>().ok()?;
                let h = hs.parse::<u32>().ok()?;
                (w >= 320 && h >= 240).then_some((w as f64, h as f64))
            });
            // Find the enclosing `(('CONNECTOR', 'vendor', ...` header before this mode
            let conn_window = &text[pos.saturating_sub(4096)..pos];
            let conn_name = conn_window.rsplit("(('").find_map(|seg| {
                let end = seg.find('\'')?;
                let cand = &seg[..end];
                (!cand.is_empty() && !cand.contains('@')).then(|| cand.to_string())
            });
            if let (Some(conn), Some(wh)) = (conn_name, mode_wh) {
                current_modes.insert(conn, wh);
            }
        }
        i = pos + 12;
    }

    // Step 2: Walk logical monitor tuples `(x, y, scale, uint32 transform, primary, [('CONNECTOR', ...)])`
    let mut out = Vec::new();
    let mut cur = 0usize;
    while let Some(rel) = text[cur..].find("[('") {
        let list_pos = cur + rel;
        let after = &text[list_pos + 3..];
        let Some(q_end) = after.find('\'') else {
            break;
        };
        let connector = &after[..q_end];
        // Find the `(` opening this logical monitor tuple right before `list_pos`
        let prefix = &text[list_pos.saturating_sub(128)..list_pos];
        if let Some(lp) = prefix.rfind('(') {
            let fields: Vec<&str> = prefix[lp + 1..]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if fields.len() >= 5
                && let (Ok(x), Ok(y), Ok(scale)) = (
                    fields[0].parse::<i32>(),
                    fields[1].parse::<i32>(),
                    fields[2].parse::<f64>(),
                )
            {
                let transform = fields[3]
                    .trim_start_matches("uint32 ")
                    .parse::<i64>()
                    .unwrap_or(0);
                let primary = fields[4] == "true";
                if let Some(&(pw, ph)) = current_modes.get(connector) {
                    let s = if scale > 0.05 { scale } else { 1.0 };
                    // Mutter transforms: 1=90, 3=270, 5=flipped-90, 7=flipped-270
                    let (rw, rh) = if transform.rem_euclid(2) == 1 {
                        (ph, pw)
                    } else {
                        (pw, ph)
                    };
                    out.push(RawMonitor {
                        output_name: Some(connector.to_string()),
                        x,
                        y,
                        width: (rw / s).round() as i32,
                        height: (rh / s).round() as i32,
                        scale_percent: (s * 100.0).round().clamp(50.0, 400.0) as u16,
                        primary,
                    });
                }
            }
        }
        cur = (list_pos + 3 + q_end).min(bytes.len());
    }
    out
}

/// Parse standard `xrandr --query` connected display geometry lines (`DP-1 connected primary 2560x1440+0+0`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_xrandr_output(text: &str) -> Vec<RawMonitor> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if tokens.next() != Some("connected") {
            continue;
        }
        let mut primary = false;
        let mut geom: Option<(i32, i32, i32, i32)> = None;
        for tok in tokens {
            if tok == "primary" {
                primary = true;
                continue;
            }
            if let Some(parsed) = parse_xrandr_geom(tok) {
                geom = Some(parsed);
                break;
            }
        }
        if let Some((width, height, x, y)) = geom {
            out.push(RawMonitor {
                output_name: Some(name.to_string()),
                x,
                y,
                width,
                height,
                scale_percent: 100,
                primary,
            });
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_xrandr_geom(tok: &str) -> Option<(i32, i32, i32, i32)> {
    let (size_part, rest) = tok.split_once('+')?;
    let (w_str, h_str) = size_part.split_once('x')?;
    let (x_str, y_str) = rest.split_once('+')?;
    let w = w_str.parse::<i32>().ok()?;
    let h = h_str.parse::<i32>().ok()?;
    let x = x_str.parse::<i32>().ok()?;
    let y = y_str.parse::<i32>().ok()?;
    (w > 0 && h > 0).then_some((w, h, x, y))
}

#[cfg(target_os = "linux")]
mod linux_monitors {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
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
        let sock_path = std::env::var_os("NIRI_SOCKET")?;
        if sock_path.is_empty() {
            return None;
        }
        let mut stream = UnixStream::connect(sock_path).ok()?;
        let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));
        stream.write_all(b"\"Outputs\"\n").ok()?;
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut line).ok()?;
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

    pub(super) fn query_niri_ipc_line(request_json: &str) -> Option<String> {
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

    pub(super) fn query_niri_windows_and_workspaces_opt(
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

    pub(super) fn query_niri_windows_and_workspaces(
        account_names: &[&str],
    ) -> Vec<WaylandWindowTarget> {
        query_niri_windows_and_workspaces_opt(account_names).unwrap_or_default()
    }

    pub(super) fn run_cmd_ok(bin: &str, args: &[String]) -> bool {
        Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub(super) fn run_niri_action(args: &[&str]) -> Result<(), String> {
        let out = Command::new("niri")
            .args(["msg", "action"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("failed to run niri {}: {e}", args.first().copied().unwrap_or("")))?;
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

    pub(super) fn query_hyprland_clients_json() -> Option<String> {
        query_hyprland_ipc(b"j/clients").or_else(|| run_stdout("hyprctl", &["-j", "clients"]))
    }

    pub(super) fn query_hyprland_active_address() -> Option<String> {
        let raw = query_hyprland_ipc(b"j/activewindow")
            .or_else(|| run_stdout("hyprctl", &["-j", "activewindow"]))?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| v.get("address").and_then(|a| a.as_str()).map(str::to_string))
    }

    pub(super) fn query_sway_tree_json() -> Option<String> {
        query_sway_ipc(4).or_else(|| run_stdout("swaymsg", &["-t", "get_tree"]))
    }
}

/// Live game window descriptor discovered via native Wayland compositor IPC (Niri / Hyprland / Sway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandWindowTarget {
    pub id: u64,
    pub pid: Option<u32>,
    pub address: Option<String>,
    pub title: String,
    pub app_id: String,
    pub output: Option<String>,
    pub is_focused: bool,
    pub is_floating: bool,
    pub size: Option<(u32, u32)>,
    pub floating_pos: Option<(i32, i32)>,
}

/// Return true if `(app_id, title)` identifies a FINAL FANTASY XI / PlayOnline / Windower / Ashita
/// game window (and NEVER Crystal Launcher, IDEs, browsers, or terminals whose titles mention FFXI).
pub fn is_ffxi_wayland_window(app_id: &str, title: &str, account_names: &[&str]) -> bool {
    let app = app_id.trim().to_ascii_lowercase();
    let tit = title.trim().to_ascii_lowercase();
    if app.is_empty() || app.contains("crystal") || tit.contains("crystal launcher") {
        return false;
    }
    // 1. Direct FFXI / PlayOnline / Windower / Ashita process classes & official FFXI Steam AppIDs
    // (230330 = Ultimate Collection Seekers US, 230350 = EU, 39250 = Legacy FFXI).
    if app == "pol.exe"
        || app.ends_with("\\pol.exe")
        || app.ends_with("/pol.exe")
        || app == "xiloader.exe"
        || app.ends_with("\\xiloader.exe")
        || app.ends_with("/xiloader.exe")
        || app == "ashita.exe"
        || app == "ashita-cli.exe"
        || app == "windower.exe"
        || app == "ffximain.dll"
        || app.starts_with("playonline")
        || app == "steam_app_230330"
        || app == "steam_app_230350"
        || app == "steam_app_39250"
    {
        return true;
    }
    // 2. Generic Wine / Proton wrapper classes (`steam_app_default` from umu-run, `wine`, `*.exe`):
    // require a strict FFXI / PlayOnline / Ashita or configured account/telemetry title so unrelated
    // apps cannot match.
    let is_wine_or_proton =
        app.starts_with("steam_app_") || app == "wine" || app.ends_with(".exe");
    if !is_wine_or_proton {
        return false;
    }
    if tit == "final fantasy xi"
        || tit.starts_with("final fantasy xi")
        || tit == "playonline"
        || tit.starts_with("playonline ")
        || tit.starts_with("ashita")
    {
        return true;
    }
    !tit.is_empty()
        && account_names.iter().any(|name| {
            let n = name.trim().to_ascii_lowercase();
            n.len() >= 2
                && (tit == n
                    || tit.starts_with(&format!("{n} -"))
                    || tit.starts_with(&format!("{n}-"))
                    || tit.starts_with(&format!("{n} ")))
        })
}

/// Parse Niri `"Windows"` + `"Workspaces"` JSON (either raw `$NIRI_SOCKET` envelope or `niri msg -j`)
/// into sorted FFXI game window targets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_niri_windows_and_workspaces(
    windows_json: &str,
    workspaces_json: &str,
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    let mut ws_output: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    let mut focused_ws_active_win: Option<u64> = None;
    if let Ok(ws_root) = serde_json::from_str::<serde_json::Value>(workspaces_json) {
        let ws_arr = ws_root
            .get("Ok")
            .and_then(|ok| ok.get("Workspaces"))
            .and_then(|w| w.as_array())
            .or_else(|| ws_root.as_array());
        if let Some(arr) = ws_arr {
            for ws in arr {
                if let (Some(id), Some(out)) = (
                    ws.get("id").and_then(|v| v.as_u64()),
                    ws.get("output").and_then(|v| v.as_str()),
                ) {
                    ws_output.insert(id, out.to_string());
                }
                if ws.get("is_focused").and_then(|v| v.as_bool()).unwrap_or(false)
                    && let Some(active_id) = ws.get("active_window_id").and_then(|v| v.as_u64())
                {
                    focused_ws_active_win = Some(active_id);
                }
            }
        }
    }

    let Ok(win_root) = serde_json::from_str::<serde_json::Value>(windows_json) else {
        return Vec::new();
    };
    let win_arr = win_root
        .get("Ok")
        .and_then(|ok| ok.get("Windows"))
        .and_then(|w| w.as_array())
        .or_else(|| win_root.as_array());
    let Some(arr) = win_arr else {
        return Vec::new();
    };

    let self_pid = std::process::id() as u64;
    let mut out = Vec::new();
    for w in arr {
        let Some(id) = w.get("id").and_then(|v| v.as_u64()) else {
            continue;
        };
        let pid = w.get("pid").and_then(|v| v.as_u64());
        if pid == Some(self_pid) {
            continue;
        }
        let pid = pid.and_then(|p| u32::try_from(p).ok()).filter(|&p| p > 1);
        let title = w
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let app_id = w
            .get("app_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !is_ffxi_wayland_window(&app_id, &title, account_names) {
            continue;
        }
        let output = w
            .get("workspace_id")
            .and_then(|v| v.as_u64())
            .and_then(|ws_id| ws_output.get(&ws_id).cloned());
        let is_focused = w
            .get("is_focused")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| focused_ws_active_win == Some(id));
        let is_floating = w
            .get("is_floating")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let size = w
            .get("layout")
            .and_then(|l| l.get("window_size"))
            .and_then(|s| s.as_array())
            .and_then(|a| {
                let rw = a.first()?.as_u64()? as u32;
                let rh = a.get(1)?.as_u64()? as u32;
                (rw >= 320 && rh >= 240).then_some((rw, rh))
            });
        let floating_pos = if is_floating {
            w.get("layout")
                .and_then(|l| l.get("tile_pos_in_workspace_view"))
                .and_then(|p| p.as_array())
                .and_then(|a| {
                    let fx = a.first()?.as_f64()?.round() as i32;
                    let fy = a.get(1)?.as_f64()?.round() as i32;
                    Some((fx, fy))
                })
        } else {
            None
        };
        out.push(WaylandWindowTarget {
            id,
            pid,
            address: None,
            title,
            app_id,
            output,
            is_focused,
            is_floating,
            size,
            floating_pos,
        });
    }
    out.sort_by_key(|w| w.id);
    out
}

/// Parse `hyprctl -j clients` JSON into sorted FFXI game window targets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hyprland_clients_json(
    clients_json: &str,
    monitors: &[MonitorInfo],
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(clients_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, c) in arr.into_iter().enumerate() {
        let class = c.get("class").and_then(|v| v.as_str()).unwrap_or("");
        let title = c.get("title").and_then(|v| v.as_str()).unwrap_or("");
        if !is_ffxi_wayland_window(class, title, account_names) {
            continue;
        }
        let Some(addr) = c.get("address").and_then(|v| v.as_str()) else {
            continue;
        };
        let is_focused = c
            .get("focusHistoryID")
            .and_then(|v| v.as_i64())
            .is_some_and(|h| h == 0);
        let is_floating = c.get("floating").and_then(|v| v.as_bool()).unwrap_or(false);
        let pos = c.get("at").and_then(|v| v.as_array()).and_then(|a| {
            Some((a.first()?.as_i64()? as i32, a.get(1)?.as_i64()? as i32))
        });
        let size = c.get("size").and_then(|v| v.as_array()).and_then(|a| {
            let rw = a.first()?.as_u64()? as u32;
            let rh = a.get(1)?.as_u64()? as u32;
            (rw >= 320 && rh >= 240).then_some((rw, rh))
        });
        let output = pos
            .and_then(|(px, py)| {
                let (w, h) = size.unwrap_or((640, 480));
                monitor_for_point(monitors, px + (w as i32) / 2, py + (h as i32) / 2)
            })
            .and_then(|m| m.output_name.clone());
        let pid = c
            .get("pid")
            .and_then(|v| v.as_u64())
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 1 && p != std::process::id());
        out.push(WaylandWindowTarget {
            id: u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap_or(idx as u64),
            pid,
            address: Some(addr.to_string()),
            title: title.to_string(),
            app_id: class.to_string(),
            output,
            is_focused,
            is_floating,
            size,
            floating_pos: pos,
        });
    }
    out.sort_by_key(|w| w.id);
    out
}

/// Recursively walk `swaymsg -t get_tree` JSON and extract matching FFXI window nodes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sway_tree_windows(
    tree_json: &str,
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    fn walk(
        node: &serde_json::Value,
        current_output: Option<&str>,
        in_floating_branch: bool,
        account_names: &[&str],
        out: &mut Vec<WaylandWindowTarget>,
    ) {
        let node_type = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let output = if node_type == "output" {
            node.get("name").and_then(|v| v.as_str()).or(current_output)
        } else {
            current_output
        };
        let is_floating = in_floating_branch || node_type == "floating_con";
        if let Some(pid) = node.get("pid").and_then(|v| v.as_u64())
            && pid > 0
            && pid != std::process::id() as u64
            && let Some(id) = node.get("id").and_then(|v| v.as_u64())
        {
            let title = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let app_id = node
                .get("app_id")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    node.get("window_properties")
                        .and_then(|wp| wp.get("class"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("");
            if is_ffxi_wayland_window(app_id, title, account_names) {
                let rect = node.get("rect");
                let rx = rect.and_then(|r| r.get("x")).and_then(|v| v.as_i64()).map(|v| v as i32);
                let ry = rect.and_then(|r| r.get("y")).and_then(|v| v.as_i64()).map(|v| v as i32);
                let rw = rect.and_then(|r| r.get("width")).and_then(|v| v.as_u64()).map(|v| v as u32);
                let rh = rect.and_then(|r| r.get("height")).and_then(|v| v.as_u64()).map(|v| v as u32);
                let size = match (rw, rh) {
                    (Some(w), Some(h)) if w >= 320 && h >= 240 => Some((w, h)),
                    _ => None,
                };
                let is_focused = node
                    .get("focused")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                out.push(WaylandWindowTarget {
                    id,
                    pid: u32::try_from(pid).ok().filter(|&p| p > 1),
                    address: None,
                    title: title.to_string(),
                    app_id: app_id.to_string(),
                    output: output.map(str::to_string),
                    is_focused,
                    is_floating,
                    size,
                    floating_pos: rx.zip(ry),
                });
            }
        }
        if let Some(children) = node.get("nodes").and_then(|v| v.as_array()) {
            for child in children {
                walk(child, output, is_floating, account_names, out);
            }
        }
        if let Some(children) = node.get("floating_nodes").and_then(|v| v.as_array()) {
            for child in children {
                walk(child, output, true, account_names, out);
            }
        }
    }

    let Ok(root) = serde_json::from_str::<serde_json::Value>(tree_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk(&root, None, false, account_names, &mut out);
    out.sort_by_key(|w| w.id);
    out
}

/// Query all live FFXI windows (including native `is_focused` state) via direct Wayland
/// compositor IPC (Niri / Hyprland / Sway). Returns `None` if compositor IPC is unavailable.
pub fn query_linux_compositor_ffxi_windows(
    compositor: LinuxCompositor,
    monitors: &[MonitorInfo],
    account_names: &[&str],
) -> Option<Vec<WaylandWindowTarget>> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (compositor, monitors, account_names);
        None
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => linux_monitors::query_niri_windows_and_workspaces_opt(account_names),
        LinuxCompositor::Hyprland => {
            let raw = linux_monitors::query_hyprland_clients_json()?;
            let mut wins = parse_hyprland_clients_json(&raw, monitors, account_names);
            if let Some(active_addr) = linux_monitors::query_hyprland_active_address() {
                for w in &mut wins {
                    w.is_focused = w.address.as_deref() == Some(active_addr.as_str());
                }
            }
            Some(wins)
        }
        LinuxCompositor::Sway => {
            let raw = linux_monitors::query_sway_tree_json()?;
            Some(parse_sway_tree_windows(&raw, account_names))
        }
        _ => None,
    }
}

/// Resolve per-account compositor focus from live `WaylandWindowTarget`s in two strict passes:
/// 1. Live host `window_title` (reported via `Telemetry.window_title`) or exact character/account
///    title matches claim their compositor window first.
/// 2. Remaining unclaimed windows (e.g. generic `"FINAL FANTASY XI"`) map in order ONLY to
///    visible (`!window_hidden`) accounts so a hidden Ghost account never steals a visible alt's focus.
pub fn resolve_account_focus_states(
    windows: &[WaylandWindowTarget],
    live_accounts: &[(&str, bool)],
) -> Vec<bool> {
    let expanded: Vec<(&str, Option<&str>, bool)> = live_accounts
        .iter()
        .map(|&(name, hidden)| (name, None, hidden))
        .collect();
    resolve_account_focus_states_with_titles(windows, &expanded)
}

pub fn resolve_account_focus_states_with_titles(
    windows: &[WaylandWindowTarget],
    live_accounts: &[(&str, Option<&str>, bool)],
) -> Vec<bool> {
    let mut focused = vec![false; live_accounts.len()];
    let mut claimed_win = vec![false; windows.len()];
    let mut matched_acc = vec![false; live_accounts.len()];

    // Pass 1a: exact live Win32 HWND title match (`Telemetry.window_title`) when distinct from generic title
    for (ai, &(_acc_name, live_title, _hidden)) in live_accounts.iter().enumerate() {
        let Some(lt) = live_title.map(str::trim).filter(|s| {
            s.len() >= 2
                && !s.eq_ignore_ascii_case("final fantasy xi")
                && !s.eq_ignore_ascii_case("playonline")
        }) else {
            continue;
        };
        let lt_low = lt.to_ascii_lowercase();
        if let Some((wi, w)) = windows.iter().enumerate().find(|(wi, w)| {
            !claimed_win[*wi] && w.title.trim().to_ascii_lowercase() == lt_low
        }) {
            claimed_win[wi] = true;
            matched_acc[ai] = true;
            focused[ai] = w.is_focused;
        }
    }

    // Pass 1b: account/character name prefix match
    for (ai, &(acc_name, _live_title, _hidden)) in live_accounts.iter().enumerate() {
        if matched_acc[ai] {
            continue;
        }
        let needle = acc_name.trim().to_ascii_lowercase();
        if needle.len() < 2 {
            continue;
        }
        if let Some((wi, w)) = windows.iter().enumerate().find(|(wi, w)| {
            if claimed_win[*wi] {
                return false;
            }
            let t = w.title.trim().to_ascii_lowercase();
            t == needle || t.starts_with(&format!("{needle} ")) || t.starts_with(&format!("{needle}-"))
        }) {
            claimed_win[wi] = true;
            matched_acc[ai] = true;
            focused[ai] = w.is_focused;
        }
    }

    // Pass 2: unclaimed windows -> remaining non-hidden live accounts in spawn order
    let mut unclaimed_iter = windows
        .iter()
        .enumerate()
        .filter(|(wi, _)| !claimed_win[*wi])
        .map(|(_, w)| w);
    for (ai, &(_acc_name, _live_title, hidden)) in live_accounts.iter().enumerate() {
        if matched_acc[ai] || hidden {
            continue;
        }
        if let Some(w) = unclaimed_iter.next() {
            focused[ai] = w.is_focused;
        }
    }

    focused
}

/// Match a running account to its Wayland game window (by live/account title match first,
/// then visible spawn-order `slot_index` — never falling back to `windows[0]` when `slot_index > 0`).
pub fn match_ffxi_wayland_window<'a>(
    windows: &'a [WaylandWindowTarget],
    account_name: &str,
    slot_index: usize,
) -> Option<&'a WaylandWindowTarget> {
    match_ffxi_wayland_window_with_title(windows, account_name, None, slot_index)
}

pub fn match_ffxi_wayland_window_with_title<'a>(
    windows: &'a [WaylandWindowTarget],
    account_name: &str,
    live_title: Option<&str>,
    slot_index: usize,
) -> Option<&'a WaylandWindowTarget> {
    if let Some(lt) = live_title.map(str::trim).filter(|s| {
        s.len() >= 2
            && !s.eq_ignore_ascii_case("final fantasy xi")
            && !s.eq_ignore_ascii_case("playonline")
    }) {
        let lt_low = lt.to_ascii_lowercase();
        if let Some(hit) = windows
            .iter()
            .find(|w| w.title.trim().to_ascii_lowercase() == lt_low)
        {
            return Some(hit);
        }
    }
    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() >= 2
        && let Some(hit) = windows.iter().find(|w| {
            let t = w.title.trim().to_ascii_lowercase();
            t == needle || t.starts_with(&format!("{needle} ")) || t.starts_with(&format!("{needle}-"))
        })
    {
        return Some(hit);
    }
    windows.get(slot_index)
}

/// Target geometry and matching context for placing a live FFXI window via Wayland compositor IPC.
#[derive(Debug, Clone, Copy)]
pub struct WaylandPlacement<'a> {
    pub compositor: LinuxCompositor,
    pub monitors: &'a [MonitorInfo],
    pub account_name: &'a str,
    pub live_title: Option<&'a str>,
    pub account_names: &'a [&'a str],
    pub slot_index: usize,
    pub rect: (i32, i32, u32, u32),
    pub apply_size: bool,
    pub fullscreen_preset: bool,
}

/// Place and optionally resize a running FFXI window natively on Niri / Hyprland / Sway Wayland
/// without triggering broken XWayland client-side `SetWindowPos` moves.
pub fn apply_linux_compositor_window_rect(req: WaylandPlacement<'_>) -> Result<String, String> {
    let WaylandPlacement {
        compositor,
        monitors,
        account_name,
        live_title,
        account_names,
        slot_index,
        rect,
        apply_size,
        fullscreen_preset,
    } = req;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            compositor,
            monitors,
            account_name,
            live_title,
            account_names,
            slot_index,
            rect,
            apply_size,
            fullscreen_preset,
        );
        Err("not running on Linux".into())
    }

    #[cfg(target_os = "linux")]
    {
        let (x, y, w, h) = rect;
        let target_mon = monitor_for_point(monitors, x + (w as i32) / 2, y + (h as i32) / 2);
        let target_output = target_mon.and_then(|m| m.output_name.as_deref());

        match compositor {
            LinuxCompositor::Niri => {
                let windows = linux_monitors::query_niri_windows_and_workspaces(account_names);
                let Some(win) =
                    match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
                else {
                    return Err(format!("no live FFXI window found in Niri for '{account_name}'"));
                };
                let id_str = win.id.to_string();

                if let Some(out) = target_output
                    && win.output.as_deref() != Some(out)
                {
                    linux_monitors::run_niri_action(&["move-window-to-monitor", "--id", &id_str, out])?;
                }

                let (mon_x, mon_y, mon_w, mon_h) = target_mon
                    .map(|m| (m.x, m.y, m.width, m.height))
                    .unwrap_or((0, 0, 1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));

                if fills_monitor {
                    if win.is_floating {
                        linux_monitors::run_niri_action(&["move-window-to-tiling", "--id", &id_str])?;
                    }
                    linux_monitors::run_niri_action(&["set-window-width", "--id", &id_str, "100%"])?;
                    linux_monitors::run_niri_action(&["reset-window-height", "--id", &id_str])?;
                } else if apply_size || win.is_floating {
                    let cw = (w as i32).clamp(640, mon_w.max(640));
                    let ch = (h as i32).clamp(480, mon_h.max(480));
                    let local_x = (x - mon_x).clamp(0, (mon_w - cw).max(0));
                    let local_y = (y - mon_y).clamp(0, (mon_h - ch).max(0));
                    if !win.is_floating {
                        linux_monitors::run_niri_action(&[
                            "move-window-to-floating",
                            "--id",
                            &id_str,
                        ])?;
                    }
                    if apply_size {
                        let cw_s = cw.to_string();
                        let ch_s = ch.to_string();
                        linux_monitors::run_niri_action(&["set-window-width", "--id", &id_str, &cw_s])?;
                        linux_monitors::run_niri_action(&["set-window-height", "--id", &id_str, &ch_s])?;
                    }
                    let lx_s = local_x.to_string();
                    let ly_s = local_y.to_string();
                    linux_monitors::run_niri_action(&[
                        "move-floating-window",
                        "--id",
                        &id_str,
                        "-x",
                        &lx_s,
                        "-y",
                        &ly_s,
                    ])?;
                }

                let out_label = target_output.unwrap_or("active monitor");
                let mode_note = if fills_monitor {
                    "tiled full".to_string()
                } else {
                    format!("{w}x{h} floating")
                };
                Ok(format!(
                    "Placed '{}' (Niri #{}) on {out_label} ({mode_note})",
                    account_name, win.id
                ))
            }
            LinuxCompositor::Hyprland => {
                let Some(raw) = linux_monitors::query_hyprland_clients_json() else {
                    return Err("hyprctl clients query failed".into());
                };
                let windows = parse_hyprland_clients_json(&raw, monitors, account_names);
                let Some(win) =
                    match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
                else {
                    return Err(format!("no live FFXI window found in Hyprland for '{account_name}'"));
                };
                let Some(addr) = win.address.as_deref() else {
                    return Err("Hyprland client missing address".into());
                };
                let target = format!("address:{addr}");
                let (mon_w, mon_h) = target_mon
                    .map(|m| (m.width, m.height))
                    .unwrap_or((1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));

                if fills_monitor {
                    if win.is_floating {
                        let _ = linux_monitors::run_cmd_ok(
                            "hyprctl",
                            &["dispatch".into(), "settiled".into(), target.clone()],
                        );
                    }
                    if let Some(out) = target_output
                        && win.output.as_deref() != Some(out)
                    {
                        let _ = linux_monitors::run_cmd_ok(
                            "hyprctl",
                            &[
                                "dispatch".into(),
                                "movewindow".into(),
                                format!("mon:{out},{target}"),
                            ],
                        );
                    }
                    Ok(format!(
                        "Placed '{account_name}' via Hyprland on {} (tiled full)",
                        target_output.unwrap_or("active monitor")
                    ))
                } else {
                    if !win.is_floating {
                        let _ = linux_monitors::run_cmd_ok(
                            "hyprctl",
                            &["dispatch".into(), "setfloating".into(), target.clone()],
                        );
                    }
                    if apply_size {
                        let _ = linux_monitors::run_cmd_ok(
                            "hyprctl",
                            &[
                                "dispatch".into(),
                                "resizewindowpixel".into(),
                                format!("exact {w} {h},{target}"),
                            ],
                        );
                    }
                    let _ = linux_monitors::run_cmd_ok(
                        "hyprctl",
                        &[
                            "dispatch".into(),
                            "movewindowpixel".into(),
                            format!("exact {x} {y},{target}"),
                        ],
                    );
                    Ok(format!("Placed '{account_name}' via Hyprland ({w}x{h} at {x},{y})"))
                }
            }
            LinuxCompositor::Sway => {
                let Some(raw) = linux_monitors::query_sway_tree_json() else {
                    return Err("swaymsg get_tree query failed".into());
                };
                let windows = parse_sway_tree_windows(&raw, account_names);
                let Some(win) =
                    match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
                else {
                    return Err(format!("no live FFXI window found in Sway for '{account_name}'"));
                };
                let (mon_x, mon_y, mon_w, mon_h) = target_mon
                    .map(|m| (m.x, m.y, m.width, m.height))
                    .unwrap_or((0, 0, 1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));
                let sel = format!("[con_id={}]", win.id);
                if let Some(out) = target_output
                    && win.output.as_deref() != Some(out)
                {
                    let _ = linux_monitors::run_cmd_ok(
                        "swaymsg",
                        &[format!("{sel} move to output {out}")],
                    );
                }
                if fills_monitor {
                    if win.is_floating {
                        let _ = linux_monitors::run_cmd_ok(
                            "swaymsg",
                            &[format!("{sel} floating disable")],
                        );
                    }
                    Ok(format!(
                        "Placed '{account_name}' (Sway #{}) on {} (tiled full)",
                        win.id,
                        target_output.unwrap_or("active output")
                    ))
                } else if apply_size || win.is_floating {
                    let cw = (w as i32).clamp(640, mon_w.max(640));
                    let ch = (h as i32).clamp(480, mon_h.max(480));
                    let local_x = (x - mon_x).clamp(0, (mon_w - cw).max(0));
                    let local_y = (y - mon_y).clamp(0, (mon_h - ch).max(0));
                    let cmd = if apply_size {
                        format!(
                            "{sel} floating enable, resize set {cw} px {ch} px, move position {local_x} px {local_y} px"
                        )
                    } else {
                        format!("{sel} floating enable, move position {local_x} px {local_y} px")
                    };
                    let _ = linux_monitors::run_cmd_ok("swaymsg", &[cmd]);
                    Ok(format!(
                        "Placed '{account_name}' (Sway #{}) ({cw}x{ch} floating)",
                        win.id
                    ))
                } else {
                    Ok(format!("Placed '{account_name}' (Sway #{})", win.id))
                }
            }
            _ => Err("compositor does not use tiling Wayland IPC".into()),
        }
    }
}

/// Focus an FFXI window natively via Wayland compositor IPC (Niri / Hyprland / Sway).
pub fn focus_linux_compositor_window(
    compositor: LinuxCompositor,
    account_name: &str,
    live_title: Option<&str>,
    account_names: &[&str],
    slot_index: usize,
) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (compositor, account_name, live_title, account_names, slot_index);
        false
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => {
            let windows = linux_monitors::query_niri_windows_and_workspaces(account_names);
            let Some(win) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
            else {
                return false;
            };
            linux_monitors::run_cmd_ok(
                "niri",
                &[
                    "msg".into(),
                    "action".into(),
                    "focus-window".into(),
                    "--id".into(),
                    win.id.to_string(),
                ],
            )
        }
        LinuxCompositor::Hyprland => {
            let Some(raw) = linux_monitors::query_hyprland_clients_json() else {
                return false;
            };
            let windows = parse_hyprland_clients_json(&raw, &[], account_names);
            let Some(addr) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
                    .and_then(|w| w.address.as_deref())
            else {
                return false;
            };
            linux_monitors::run_cmd_ok(
                "hyprctl",
                &["dispatch".into(), "focuswindow".into(), format!("address:{addr}")],
            )
        }
        LinuxCompositor::Sway => {
            let Some(raw) = linux_monitors::query_sway_tree_json() else {
                return false;
            };
            let windows = parse_sway_tree_windows(&raw, account_names);
            let Some(win) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
            else {
                return false;
            };
            linux_monitors::run_cmd_ok("swaymsg", &[format!("[con_id={}] focus", win.id)])
        }
        _ => false,
    }
}

/// Query a live FFXI window's logical desktop `(x, y, width, height)` natively from compositor IPC
/// (Niri / Hyprland / Sway), used by "Remember each game window".
pub fn query_linux_compositor_window_rect(
    compositor: LinuxCompositor,
    monitors: &[MonitorInfo],
    account_name: &str,
    live_title: Option<&str>,
    account_names: &[&str],
    slot_index: usize,
) -> Option<(i32, i32, u32, u32)> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            compositor,
            monitors,
            account_name,
            live_title,
            account_names,
            slot_index,
        );
        None
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => {
            let windows = linux_monitors::query_niri_windows_and_workspaces(account_names);
            let win =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)?;
            let out = win.output.as_deref()?;
            let mon = monitors
                .iter()
                .find(|m| m.output_name.as_deref() == Some(out))?;
            if win.is_floating {
                let (w, h) = win.size.unwrap_or((mon.width as u32, mon.height as u32));
                let (fx, fy) = win.floating_pos.unwrap_or((0, 0));
                Some((
                    mon.x + fx.clamp(0, (mon.width - w as i32).max(0)),
                    mon.y + fy.clamp(0, (mon.height - h as i32).max(0)),
                    w.clamp(640, mon.width.max(640) as u32),
                    h.clamp(480, mon.height.max(480) as u32),
                ))
            } else {
                Some((mon.x, mon.y, mon.width.max(640) as u32, mon.height.max(480) as u32))
            }
        }
        LinuxCompositor::Hyprland => {
            let raw = linux_monitors::query_hyprland_clients_json()?;
            let windows = parse_hyprland_clients_json(&raw, monitors, account_names);
            let win =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)?;
            let (px, py) = win.floating_pos?;
            let (w, h) = win.size?;
            Some((px, py, w.max(640), h.max(480)))
        }
        LinuxCompositor::Sway => {
            let raw = linux_monitors::query_sway_tree_json()?;
            let windows = parse_sway_tree_windows(&raw, account_names);
            let win =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)?;
            if win.is_floating {
                let (px, py) = win.floating_pos?;
                let (w, h) = win.size?;
                Some((px, py, w.max(640), h.max(480)))
            } else {
                let out = win.output.as_deref()?;
                let mon = monitors
                    .iter()
                    .find(|m| m.output_name.as_deref() == Some(out))?;
                Some((mon.x, mon.y, mon.width.max(640) as u32, mon.height.max(480) as u32))
            }
        }
        _ => None,
    }
}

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
        // GetProperty (opcode 20, delete=0, length=6 dwords = 24 bytes)
        let mut req = [0u8; 24];
        req[0] = 20;
        req[2..4].copy_from_slice(&6u16.to_le_bytes());
        req[4..8].copy_from_slice(&conn.root_win.to_le_bytes());
        req[8..12].copy_from_slice(&conn.net_active_atom.to_le_bytes());
        // type = 0 (AnyPropertyType), long_offset = 0, long_length = 1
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
            let t = title.trim().to_ascii_lowercase();
            let title_ok = t == ctx.needle
                || t.starts_with(&format!("{} ", ctx.needle))
                || t.starts_with(&format!("{}-", ctx.needle));
            if !title_ok {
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
    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() < 2 {
        return false;
    }
    let exact_title_match = |title: &str| -> bool {
        let t = title.trim().to_ascii_lowercase();
        t == needle || t.starts_with(&format!("{needle} ")) || t.starts_with(&format!("{needle}-"))
    };

    #[cfg(target_os = "linux")]
    {
        let names = [account_name];
        let windows = match compositor {
            Some(LinuxCompositor::Niri) => linux_monitors::query_niri_windows_and_workspaces(&names),
            Some(LinuxCompositor::Hyprland) => linux_monitors::query_hyprland_clients_json()
                .map(|raw| parse_hyprland_clients_json(&raw, &[], &names))
                .unwrap_or_default(),
            Some(LinuxCompositor::Sway) => linux_monitors::query_sway_tree_json()
                .map(|raw| parse_sway_tree_windows(&raw, &names))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        windows.iter().any(|w| exact_title_match(&w.title))
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (compositor, &exact_title_match);
        !find_matching_ffxi_windows_win32(account_name).is_empty()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (compositor, exact_title_match);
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
    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() < 2 {
        return false;
    }
    let exact_title_match = |title: &str| -> bool {
        let t = title.trim().to_ascii_lowercase();
        t == needle || t.starts_with(&format!("{needle} ")) || t.starts_with(&format!("{needle}-"))
    };

    #[cfg(target_os = "linux")]
    {
        let names = [account_name];
        let windows = match compositor {
            Some(LinuxCompositor::Niri) => linux_monitors::query_niri_windows_and_workspaces(&names),
            Some(LinuxCompositor::Hyprland) => linux_monitors::query_hyprland_clients_json()
                .map(|raw| parse_hyprland_clients_json(&raw, &[], &names))
                .unwrap_or_default(),
            Some(LinuxCompositor::Sway) => linux_monitors::query_sway_tree_json()
                .map(|raw| parse_sway_tree_windows(&raw, &names))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let matching: Vec<WaylandWindowTarget> = windows
            .into_iter()
            .filter(|w| exact_title_match(&w.title))
            .collect();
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
                    let _ = linux_monitors::run_niri_action(&["close-window", "--id", &id_str]);
                }
                Some(LinuxCompositor::Hyprland) => {
                    if let Some(ref addr) = w.address {
                        let _ = linux_monitors::run_cmd_ok(
                            "hyprctl",
                            &["dispatch".into(), "closewindow".into(), format!("address:{addr}")],
                        );
                    }
                }
                Some(LinuxCompositor::Sway) => {
                    let _ = linux_monitors::run_cmd_ok(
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
        let _ = (compositor, &exact_title_match);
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
        let _ = (compositor, exact_title_match, force);
        false
    }
}

/// Compute `(x, y)` grid origins for `count` multibox windows on `monitor`.
pub fn compute_tile_origins(count: usize, monitor: &MonitorInfo) -> Vec<(i32, i32)> {
    compute_layout_rects("grid", count, monitor)
        .into_iter()
        .map(|(x, y, _, _)| (x, y))
        .collect()
}

/// Compute `(x, y, width, height)` rectangles for `"grid"`, `"main_large"`, or `"fullscreen"`
/// across a single monitor work area.
pub fn compute_layout_rects(
    preset: &str,
    count: usize,
    monitor: &MonitorInfo,
) -> Vec<(i32, i32, i32, i32)> {
    if count == 0 {
        return Vec::new();
    }
    if preset == "fullscreen" || count == 1 {
        return (0..count)
            .map(|_| (monitor.x, monitor.y, monitor.width, monitor.height))
            .collect();
    }
    if preset == "main_large" {
        let main_w = (monitor.width * 65) / 100;
        let side_w = monitor.width - main_w;
        let side_n = (count - 1) as i32;
        let side_h = (monitor.height / side_n.max(1)).max(240);
        let mut rects = Vec::with_capacity(count);
        rects.push((monitor.x, monitor.y, main_w, monitor.height));
        for i in 0..(count - 1) {
            let y = monitor.y + (i as i32) * side_h;
            let h = if i + 1 == count - 1 {
                (monitor.y + monitor.height - y).max(240)
            } else {
                side_h
            };
            rects.push((monitor.x + main_w, y, side_w, h));
        }
        return rects;
    }
    // Default grid (portrait monitors prefer stacked rows over narrow columns).
    let portrait = monitor.height > monitor.width;
    let cols = if portrait {
        match count {
            1..=3 => 1,
            _ => 2,
        }
    } else {
        match count {
            1 => 1,
            2..=4 => 2,
            _ => 3,
        }
    };
    let rows = count.div_ceil(cols);
    let cell_w = monitor.width / (cols as i32);
    let cell_h = monitor.height / (rows as i32);
    (0..count)
        .map(|i| {
            let c = (i % cols) as i32;
            let r = (i / cols) as i32;
            let x = monitor.x + c * cell_w;
            let y = monitor.y + r * cell_h;
            let w = if c + 1 == cols as i32 {
                monitor.x + monitor.width - x
            } else {
                cell_w
            };
            let h = if r + 1 == rows as i32 {
                monitor.y + monitor.height - y
            } else {
                cell_h
            };
            (x, y, w.max(320), h.max(240))
        })
        .collect()
}

/// Compute layout rects across either a chosen monitor (`Some(idx)`) or ALL attached monitors (`None`).
pub fn compute_multi_monitor_layout_rects(
    preset: &str,
    count: usize,
    monitors: &[MonitorInfo],
    selected_monitor: Option<usize>,
) -> Vec<(i32, i32, i32, i32)> {
    if count == 0 || monitors.is_empty() {
        return Vec::new();
    }
    if let Some(m) = selected_monitor.and_then(|i| monitors.get(i)) {
        return compute_layout_rects(preset, count, m);
    }
    if monitors.len() == 1 {
        return compute_layout_rects(preset, count, &monitors[0]);
    }

    match preset {
        "fullscreen" => (0..count)
            .map(|i| {
                let m = &monitors[i % monitors.len()];
                (m.x, m.y, m.width, m.height)
            })
            .collect(),
        "main_large" => {
            let mut out = Vec::with_capacity(count);
            let primary = &monitors[0];
            out.push((primary.x, primary.y, primary.width, primary.height));
            let remaining = count - 1;
            if remaining == 0 {
                return out;
            }
            let secondaries = &monitors[1..];
            let sec_len = secondaries.len();
            let base = remaining / sec_len;
            let extra = remaining % sec_len;
            for (si, m) in secondaries.iter().enumerate() {
                let n = base + usize::from(si < extra);
                if n > 0 {
                    out.extend(compute_layout_rects("grid", n, m));
                }
            }
            out
        }
        _ => {
            // Grid across all monitors: distribute accounts evenly across every display.
            let m_len = monitors.len();
            let base = count / m_len;
            let extra = count % m_len;
            let mut out = Vec::with_capacity(count);
            for (mi, m) in monitors.iter().enumerate() {
                let n = base + usize::from(mi < extra);
                if n > 0 {
                    out.extend(compute_layout_rects("grid", n, m));
                }
            }
            out
        }
    }
}

/// Return the monitor containing `(x, y)` (or the nearest monitor by center distance).
pub fn monitor_for_point(monitors: &[MonitorInfo], x: i32, y: i32) -> Option<&MonitorInfo> {
    monitors
        .iter()
        .find(|m| x >= m.x && x < m.x + m.width && y >= m.y && y < m.y + m.height)
        .or_else(|| {
            monitors.iter().min_by_key(|m| {
                let cx = m.x + m.width / 2;
                let cy = m.y + m.height / 2;
                let dx = (x - cx) as i64;
                let dy = (y - cy) as i64;
                dx * dx + dy * dy
            })
        })
}

/// Active resize handle edge on the Multi-Monitor Layout Canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeEdge {
    East,
    South,
    West,
    North,
    SouthEast,
}

/// Result of a magnetic canvas snap calculation, including optional alignment guide coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapResult {
    pub rect: (i32, i32, i32, i32),
    pub guide_x: Option<i32>,
    pub guide_y: Option<i32>,
}

fn desktop_bounds(monitors: &[MonitorInfo]) -> (i32, i32, i32, i32) {
    if monitors.is_empty() {
        return (0, 0, 1920, 1080);
    }
    let min_x = monitors.iter().map(|m| m.x).min().unwrap_or(0);
    let min_y = monitors.iter().map(|m| m.y).min().unwrap_or(0);
    let max_x = monitors
        .iter()
        .map(|m| m.x + m.width)
        .max()
        .unwrap_or(1920);
    let max_y = monitors
        .iter()
        .map(|m| m.y + m.height)
        .max()
        .unwrap_or(1080);
    (min_x, min_y, max_x, max_y)
}

fn monitor_overlap_area(rect: (i32, i32, i32, i32), m: &MonitorInfo) -> i64 {
    let (rx, ry, rw, rh) = rect;
    let ox = (rx + rw).min(m.x + m.width) - rx.max(m.x);
    let oy = (ry + rh).min(m.y + m.height) - ry.max(m.y);
    if ox > 0 && oy > 0 {
        (ox as i64) * (oy as i64)
    } else {
        0
    }
}

/// Collect snap guides for `raw`:
/// - Outer edges of every monitor (for cross-monitor snapping),
/// - Center/half lines only for monitors `raw` overlaps (avoiding distant snap traps),
/// - Outer edges of sibling account windows.
fn collect_smart_snap_guides(
    raw: (i32, i32, i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
) -> (Vec<i32>, Vec<i32>) {
    let mut x_lines: Vec<i32> = Vec::with_capacity(monitors.len() * 3 + siblings.len() * 2);
    let mut y_lines: Vec<i32> = Vec::with_capacity(monitors.len() * 3 + siblings.len() * 2);

    let mut any_overlap = false;
    for m in monitors {
        x_lines.push(m.x);
        x_lines.push(m.x + m.width);
        y_lines.push(m.y);
        y_lines.push(m.y + m.height);
        if monitor_overlap_area(raw, m) > 0 {
            any_overlap = true;
            x_lines.push(m.x + m.width / 2);
            y_lines.push(m.y + m.height / 2);
        }
    }
    if !any_overlap
        && let Some(nearest) = monitor_for_point(monitors, raw.0 + raw.2 / 2, raw.1 + raw.3 / 2)
    {
        x_lines.push(nearest.x + nearest.width / 2);
        y_lines.push(nearest.y + nearest.height / 2);
    }

    for &(sx, sy, sw, sh) in siblings {
        x_lines.push(sx);
        x_lines.push(sx + sw);
        y_lines.push(sy);
        y_lines.push(sy + sh);
    }

    x_lines.sort_unstable();
    x_lines.dedup();
    y_lines.sort_unstable();
    y_lines.dedup();
    (x_lines, y_lines)
}

fn clamp_origin_to_desktop(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    monitors: &[MonitorInfo],
) -> (i32, i32) {
    let (min_x, min_y, max_x, max_y) = desktop_bounds(monitors);
    let keep_w = w.min(200);
    let keep_h = h.min(160);
    let cx = x.clamp(min_x, (max_x - keep_w).max(min_x));
    let cy = y.clamp(min_y, (max_y - keep_h).max(min_y));
    (cx, cy)
}

/// Magnetic window move-snapping for the interactive Multi-Monitor Layout Canvas.
///
/// Clamps the window inside the virtual desktop union and snaps left/right/top/bottom edges
/// to monitor borders, overlapping monitor midpoints, and sibling account window edges within
/// `threshold` desktop pixels (disabled when holding `Alt`).
pub fn snap_window_rect(
    raw: (i32, i32, i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
    threshold: i32,
    snap_enabled: bool,
) -> SnapResult {
    let (raw_x, raw_y, w, h) = raw;
    let (mut x, mut y) = clamp_origin_to_desktop(raw_x, raw_y, w, h, monitors);
    if !snap_enabled {
        return SnapResult {
            rect: (x, y, w, h),
            guide_x: None,
            guide_y: None,
        };
    }

    let thresh = threshold.max(12);
    let (x_lines, y_lines) = collect_smart_snap_guides((x, y, w, h), monitors, siblings);
    let active_mon = monitors
        .iter()
        .max_by_key(|m| monitor_overlap_area((x, y, w, h), m));

    // Snap X: check leading (left) edge before trailing (right) edge; avoid pushing x < active_mon.x
    // when a wide window can snap its left edge to active_mon.x.
    let mut best_x: Option<(i32, i32, bool)> = None; // (delta, guide, is_leading)
    for &line in &x_lines {
        for (cand, is_leading) in [(line - x, true), (line - (x + w), false)] {
            if cand.abs() > thresh {
                continue;
            }
            if !is_leading
                && let Some(m) = active_mon
                && w >= m.width
                && x + cand < m.x
                && (m.x - x).abs() <= thresh
            {
                continue;
            }
            let better = match best_x {
                None => true,
                Some((b, _, b_lead)) => {
                    cand.abs() < b.abs() || (cand.abs() == b.abs() && is_leading && !b_lead)
                }
            };
            if better {
                best_x = Some((cand, line, is_leading));
            }
        }
    }
    let guide_x = best_x.map(|(dx, line, _)| {
        x += dx;
        line
    });

    // Snap Y: prefer top edge over pushing titlebar negative when window height >= work-area height.
    let mut best_y: Option<(i32, i32, bool)> = None;
    for &line in &y_lines {
        for (cand, is_leading) in [(line - y, true), (line - (y + h), false)] {
            if cand.abs() > thresh {
                continue;
            }
            if !is_leading
                && let Some(m) = active_mon
                && h >= m.height
                && y + cand < m.y
                && (m.y - y).abs() <= thresh
            {
                continue;
            }
            let better = match best_y {
                None => true,
                Some((b, _, b_lead)) => {
                    cand.abs() < b.abs() || (cand.abs() == b.abs() && is_leading && !b_lead)
                }
            };
            if better {
                best_y = Some((cand, line, is_leading));
            }
        }
    }
    let guide_y = best_y.map(|(dy, line, _)| {
        y += dy;
        line
    });

    let (fx, fy) = clamp_origin_to_desktop(x, y, w, h, monitors);
    SnapResult {
        rect: (fx, fy, w, h),
        guide_x: (fx == x).then_some(guide_x).flatten(),
        guide_y: (fy == y).then_some(guide_y).flatten(),
    }
}

/// Magnetic edge/corner resize snapping for the interactive Multi-Monitor Layout Canvas.
pub fn snap_resize_edge(
    orig: (i32, i32, i32, i32),
    edge: ResizeEdge,
    delta: (i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
    threshold: i32,
    snap_enabled: bool,
) -> SnapResult {
    const MIN_W: i32 = 640;
    const MAX_W: i32 = 7680;
    const MIN_H: i32 = 480;
    const MAX_H: i32 = 4320;

    let (ox, oy, ow, oh) = orig;
    let (dx, dy) = delta;
    let orig_right = ox + ow;
    let orig_bottom = oy + oh;
    let (min_x, min_y, max_x, max_y) = desktop_bounds(monitors);

    let mut x = ox;
    let mut y = oy;
    let mut w = ow;
    let mut h = oh;

    match edge {
        ResizeEdge::East => {
            w = (ow + dx).clamp(MIN_W, MAX_W);
        }
        ResizeEdge::South => {
            h = (oh + dy).clamp(MIN_H, MAX_H);
        }
        ResizeEdge::West => {
            let max_left = orig_right - MIN_W;
            let min_left = (orig_right - MAX_W).max(min_x);
            x = (ox + dx).clamp(min_left, max_left);
            w = orig_right - x;
        }
        ResizeEdge::North => {
            let max_top = orig_bottom - MIN_H;
            let min_top = (orig_bottom - MAX_H).max(min_y);
            y = (oy + dy).clamp(min_top, max_top);
            h = orig_bottom - y;
        }
        ResizeEdge::SouthEast => {
            w = (ow + dx).clamp(MIN_W, MAX_W);
            h = (oh + dy).clamp(MIN_H, MAX_H);
        }
    }

    // Clamp East/South edges softly to desktop union if desktop is large enough
    if matches!(edge, ResizeEdge::East | ResizeEdge::SouthEast) && x + w > max_x && max_x - x >= MIN_W {
        w = (max_x - x).clamp(MIN_W, MAX_W);
    }
    if matches!(edge, ResizeEdge::South | ResizeEdge::SouthEast) && y + h > max_y && max_y - y >= MIN_H {
        h = (max_y - y).clamp(MIN_H, MAX_H);
    }

    if !snap_enabled {
        return SnapResult {
            rect: (x, y, w, h),
            guide_x: None,
            guide_y: None,
        };
    }

    let thresh = threshold.max(12);
    let (x_lines, y_lines) = collect_smart_snap_guides((x, y, w, h), monitors, siblings);

    let guide_x = match edge {
        ResizeEdge::East | ResizeEdge::SouthEast => {
            let mut best: Option<(i32, i32)> = None;
            for &line in &x_lines {
                let cand = line - (x + w);
                if cand.abs() <= thresh && best.is_none_or(|(b, _)| cand.abs() < b.abs()) {
                    best = Some((cand, line));
                }
            }
            best.and_then(|(d, line)| {
                let nw = w + d;
                if (MIN_W..=MAX_W).contains(&nw) {
                    w = nw;
                    Some(line)
                } else {
                    None
                }
            })
        }
        ResizeEdge::West => {
            let mut best: Option<(i32, i32)> = None;
            for &line in &x_lines {
                let cand = line - x;
                if cand.abs() <= thresh && best.is_none_or(|(b, _)| cand.abs() < b.abs()) {
                    best = Some((cand, line));
                }
            }
            best.and_then(|(d, line)| {
                let nx = x + d;
                let nw = orig_right - nx;
                if (MIN_W..=MAX_W).contains(&nw) && nx >= min_x {
                    x = nx;
                    w = nw;
                    Some(line)
                } else {
                    None
                }
            })
        }
        ResizeEdge::North | ResizeEdge::South => None,
    };

    let guide_y = match edge {
        ResizeEdge::South | ResizeEdge::SouthEast => {
            let mut best: Option<(i32, i32)> = None;
            for &line in &y_lines {
                let cand = line - (y + h);
                if cand.abs() <= thresh && best.is_none_or(|(b, _)| cand.abs() < b.abs()) {
                    best = Some((cand, line));
                }
            }
            best.and_then(|(d, line)| {
                let nh = h + d;
                if (MIN_H..=MAX_H).contains(&nh) {
                    h = nh;
                    Some(line)
                } else {
                    None
                }
            })
        }
        ResizeEdge::North => {
            let mut best: Option<(i32, i32)> = None;
            for &line in &y_lines {
                let cand = line - y;
                if cand.abs() <= thresh && best.is_none_or(|(b, _)| cand.abs() < b.abs()) {
                    best = Some((cand, line));
                }
            }
            best.and_then(|(d, line)| {
                let ny = y + d;
                let nh = orig_bottom - ny;
                if (MIN_H..=MAX_H).contains(&nh) && ny >= min_y {
                    y = ny;
                    h = nh;
                    Some(line)
                } else {
                    None
                }
            })
        }
        ResizeEdge::East | ResizeEdge::West => None,
    };

    SnapResult {
        rect: (x, y, w, h),
        guide_x,
        guide_y,
    }
}

/// Convenience wrapper for bottom-right corner resize snapping.
pub fn snap_resize_rect(
    raw: (i32, i32, i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
    threshold: i32,
    snap_enabled: bool,
) -> SnapResult {
    let (x, y, w, h) = raw;
    snap_resize_edge(
        (x, y, w, h),
        ResizeEdge::SouthEast,
        (0, 0),
        monitors,
        siblings,
        threshold,
        snap_enabled,
    )
}

/// Probe the host machine for existing Retail FFXI installs + Windower 4 / Ashita v4 hooks.
pub fn discover_environment() -> DiscoveredEnvironment {
    discover_environment_with_hints(&[])
}

/// Probe the host machine while also scanning user-configured Linux prefix directories.
pub fn discover_environment_with_hints(extra_prefix_dirs: &[PathBuf]) -> DiscoveredEnvironment {
    let mut env = DiscoveredEnvironment::default();

    #[cfg(windows)]
    {
        let _ = extra_prefix_dirs;
        for region in [Region::Us, Region::Eu, Region::Jp] {
            if let Some(inst) = probe_registry_region(region) {
                env.installations.push(inst);
            }
        }
    }

    // Fallback filesystem scan for common Retail / Steam / Private directories
    let common_roots = [
        (
            "retail-us-fs",
            "PlayOnline US (Detected)",
            Region::Us,
            false,
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer",
        ),
        (
            "retail-steam",
            "FFXI Steam (Detected)",
            Region::Us,
            false,
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\PlayOnlineViewer",
        ),
    ];

    for (id, name, region, patch_locked, ffxi, pol) in common_roots {
        let ffxi_path = Path::new(ffxi);
        if ffxi_path.join("FFXi.dll").exists()
            && !env
                .installations
                .iter()
                .any(|i| i.ffxi_dir.eq_ignore_ascii_case(ffxi))
        {
            env.installations.push(Installation {
                id: id.into(),
                name: name.into(),
                region,
                ffxi_dir: ffxi.into(),
                pol_dir: pol.into(),
                patch_locked,
                wrapper: GraphicsWrapper::default(),
                wine_prefix: None,
                proton_path: None,
            });
        }
    }

    let default_data = crate::config::LauncherConfig::default_data_dir();
    let managed_windower = default_data.join("Windower4").join("Hook.dll");
    let managed_ashita = default_data.join("Ashita4").join("Ashita.dll");

    env.windower_hook_dll = if managed_windower.is_file() {
        Some(managed_windower)
    } else {
        find_first_existing(&[
            r"C:\Program Files (x86)\Windower4\Hook.dll",
            r"C:\Windower4\Hook.dll",
            r"C:\Windower\Hook.dll",
            r"C:\Games\Windower4\Hook.dll",
            r"C:\Games\Final Fantasy XI Programs\Windower 4\Hook.dll",
        ])
    };

    env.ashita_dll = if managed_ashita.is_file() {
        Some(managed_ashita)
    } else {
        find_first_existing(&[
            r"C:\Ashita4\Ashita.dll",
            r"C:\Ashita\Ashita.dll",
            r"C:\Games\Ashita4\Ashita.dll",
            r"C:\Games\Ashita\Ashita.dll",
            r"C:\Games\Final Fantasy XI Programs\AshitaV4\Ashita.dll",
        ])
    };

    #[cfg(not(windows))]
    {
        discover_linux_environment(&mut env, extra_prefix_dirs);
    }

    env
}

/// Parse `"path"` entries from Steam's `libraryfolders.vdf` so installs on secondary drives are found.
#[cfg(any(not(windows), test))]
pub(crate) fn parse_steam_library_vdf(vdf: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in vdf.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"path\"") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(quoted) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            let unescaped = quoted.replace("\\\\", "\\");
            if !unescaped.is_empty() {
                let p = PathBuf::from(unescaped);
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn discover_linux_environment(env: &mut DiscoveredEnvironment, extra_prefix_dirs: &[PathBuf]) {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };

    // 1. Collect Steam roots + secondary library folders from `libraryfolders.vdf`
    let mut steam_roots: Vec<PathBuf> = Vec::new();
    for base in [
        home.join(".local/share/Steam"),
        home.join(".steam/steam"),
        home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
    ] {
        if base.is_dir() && !steam_roots.contains(&base) {
            let vdf = base.join("steamapps/libraryfolders.vdf");
            if let Ok(text) = std::fs::read_to_string(&vdf) {
                for lib in parse_steam_library_vdf(&text) {
                    if lib.is_dir() && !steam_roots.contains(&lib) {
                        steam_roots.push(lib);
                    }
                }
            }
            steam_roots.push(base);
        }
    }

    // 2. Collect candidate Wine/Proton prefixes (Crystal managed, Steam FFXI AppIDs, Lutris, ~/.wine)
    let mut prefixes: Vec<(String, PathBuf)> = Vec::new();
    let xdg_data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));
    let crystal_prefixes = xdg_data.join("crystal-launcher/prefixes");
    if let Ok(entries) = std::fs::read_dir(&crystal_prefixes) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("drive_c").is_dir() || p.join("pfx/drive_c").is_dir() {
                let tag = entry.file_name().to_string_lossy().into_owned();
                prefixes.push((format!("Crystal ({tag})"), p));
            }
        }
    }

    // Known Steam FFXI AppIDs: 230330 (Ultimate Collection US), 230350 (EU), 39250 (Legacy)
    for root in &steam_roots {
        for appid in ["230330", "230350", "39250"] {
            let compat = root.join("steamapps/compatdata").join(appid);
            let pfx = compat.join("pfx");
            if pfx.join("drive_c").is_dir() {
                prefixes.push((format!("Steam Proton ({appid})"), pfx));
            }
        }
        // Direct Steam steamapps/common FFXI install folder
        for folder in ["FFXINA", "FFXIEU", "FFXIJP", "FINAL FANTASY XI"] {
            let ffxi = root
                .join("steamapps/common")
                .join(folder)
                .join("SquareEnix/FINAL FANTASY XI");
            let pol = root
                .join("steamapps/common")
                .join(folder)
                .join("SquareEnix/PlayOnlineViewer");
            if ffxi.join("FFXi.dll").exists() {
                let region = if folder.ends_with("EU") {
                    Region::Eu
                } else if folder.ends_with("JP") {
                    Region::Jp
                } else {
                    Region::Us
                };
                let pfx = ["230330", "230350", "39250"]
                    .iter()
                    .map(|id| root.join("steamapps/compatdata").join(id).join("pfx"))
                    .find(|p| p.join("drive_c").is_dir())
                    .map(|p| p.to_string_lossy().into_owned());
                push_linux_install(
                    env,
                    &format!("steam-{}", folder.to_ascii_lowercase()),
                    &format!("FFXI Steam {} (Detected)", region.label()),
                    region,
                    &ffxi,
                    &pol,
                    pfx,
                );
            }
        }
    }

    // User-configured custom install/prefix hints (supports both direct prefixes and container folders)
    for hint in extra_prefix_dirs {
        if hint.join("drive_c").is_dir() || hint.join("pfx/drive_c").is_dir() {
            let tag = hint
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Custom".into());
            prefixes.push((format!("Custom ({tag})"), hint.clone()));
        } else if let Ok(entries) = std::fs::read_dir(hint) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.join("drive_c").is_dir() || p.join("pfx/drive_c").is_dir() {
                    let tag = entry.file_name().to_string_lossy().into_owned();
                    prefixes.push((format!("Custom ({tag})"), p));
                }
            }
        }
    }

    let default_wine = home.join(".wine");
    if default_wine.join("drive_c").is_dir() {
        prefixes.push(("Wine Default".into(), default_wine));
    }

    // Scan all immediate Wine/Proton prefixes inside ~/Games/* (Lutris, Heroic, custom installs)
    if let Ok(entries) = std::fs::read_dir(home.join("Games")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("drive_c").is_dir() || p.join("pfx/drive_c").is_dir() {
                let tag = entry.file_name().to_string_lossy().into_owned();
                prefixes.push((format!("Games ({tag})"), p));
            }
        }
    }

    // 3. Scan every discovered prefix's `drive_c` for FFXI, PlayOnline, Windower 4, and Ashita v4
    for (label, raw_pfx) in prefixes {
        let pfx = if raw_pfx.join("drive_c").is_dir() {
            raw_pfx
        } else if raw_pfx.join("pfx/drive_c").is_dir() {
            raw_pfx.join("pfx")
        } else {
            continue;
        };
        let drive_c = pfx.join("drive_c");
        let pfx_str = pfx.to_string_lossy().into_owned();

        for rel_base in [
            "Program Files (x86)/PlayOnline/SquareEnix",
            "Program Files/PlayOnline/SquareEnix",
            "Program Files (x86)/PlayOnline/SQUARE",
            "Program Files/PlayOnline/SQUARE",
            "Program Files (x86)/SquareEnix",
            "PlayOnline/SquareEnix",
            "PlayOnline/SQUARE",
            "Games/PlayOnline/SquareEnix",
            "Games/PlayOnline/SQUARE",
            "Program Files (x86)/Steam/steamapps/common/FFXINA/SquareEnix",
            "Program Files (x86)/Steam/steamapps/common/FFXIEU/SquareEnix",
            "Program Files (x86)/Steam/steamapps/common/FFXIJP/SquareEnix",
        ] {
            let sq = drive_c.join(rel_base);
            let ffxi = sq.join("FINAL FANTASY XI");
            let pol = sq.join("PlayOnlineViewer");
            if has_file_ci(&ffxi, "ffxi.dll") {
                let id_slug: String = label
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let region = infer_linux_install_region(&pol, rel_base, &pfx, &label);
                push_linux_install(
                    env,
                    &format!("linux-{id_slug}"),
                    &format!("PlayOnline {} · {label}", region.label()),
                    region,
                    &ffxi,
                    &pol,
                    Some(pfx_str.clone()),
                );
            }
        }

        if env.windower_hook_dll.is_none() {
            for rel in [
                "Program Files (x86)/Windower4/Hook.dll",
                "Windower4/Hook.dll",
                "Games/Windower4/Hook.dll",
            ] {
                let cand = drive_c.join(rel);
                if cand.is_file() {
                    env.windower_hook_dll = Some(cand);
                    break;
                }
            }
        }
        if env.ashita_dll.is_none() {
            for rel in [
                "Ashita/Ashita.dll",
                "Ashita4/Ashita.dll",
                "Games/Ashita/Ashita.dll",
                "Games/Ashita4/Ashita.dll",
                "Program Files (x86)/Ashita/Ashita.dll",
            ] {
                let cand = drive_c.join(rel);
                if cand.is_file() {
                    env.ashita_dll = Some(cand);
                    break;
                }
            }
        }
    }
}

#[cfg(any(not(windows), test))]
fn infer_linux_install_region(
    pol_dir: &Path,
    rel_base: &str,
    pfx: &Path,
    label: &str,
) -> Region {
    if let Some(env_reg) = crate::pol_codecs::read_pol_env_region(pol_dir) {
        return env_reg;
    }
    if has_file_ci(&pol_dir.join("viewer/com"), "polcoreeu.dll")
        || has_file_ci(pol_dir, "polcoreeu.dll")
        || rel_base.contains("FFXIEU")
    {
        return Region::Eu;
    }
    if rel_base.ends_with("/SQUARE") || rel_base.contains("FFXIJP") {
        return Region::Jp;
    }
    let pfx_low = format!("{} {}", pfx.to_string_lossy(), label).to_ascii_lowercase();
    if pfx_low.contains("230350")
        || pfx_low.contains("retail-eu")
        || pfx_low.ends_with("-eu")
        || pfx_low.contains("(eu)")
    {
        Region::Eu
    } else if pfx_low.contains("retail-jp")
        || pfx_low.ends_with("-jp")
        || pfx_low.contains("(jp)")
    {
        Region::Jp
    } else {
        Region::Us
    }
}

fn has_file_ci(dir: &Path, needle_lower: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path().is_file()
            && e.file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(needle_lower))
    })
}

fn resolve_file_ci(dir: &Path, preferred_name: &str) -> PathBuf {
    let direct = dir.join(preferred_name);
    if direct.is_file() {
        return direct;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.path().is_file()
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(preferred_name))
            {
                return e.path();
            }
        }
    }
    direct
}

#[cfg(not(windows))]
fn push_linux_install(
    env: &mut DiscoveredEnvironment,
    id: &str,
    name: &str,
    region: Region,
    ffxi: &Path,
    pol: &Path,
    wine_prefix: Option<String>,
) {
    let ffxi_str = ffxi.to_string_lossy().into_owned();
    if env
        .installations
        .iter()
        .any(|i| i.ffxi_dir.eq_ignore_ascii_case(&ffxi_str))
    {
        return;
    }
    let pol_str = if pol.exists() {
        pol.to_string_lossy().into_owned()
    } else {
        ffxi_str.clone()
    };
    env.installations.push(Installation {
        id: id.into(),
        name: name.into(),
        region,
        ffxi_dir: ffxi_str,
        pol_dir: pol_str,
        patch_locked: false,
        wrapper: GraphicsWrapper::default(),
        wine_prefix,
        proton_path: None,
    });
}

/// Returns `true` if `dir` contains PlayOnline Viewer's `polcore.dll` or EU `polcoreEU.dll`
/// (either under `viewer/com/` or directly in `dir`, matched case-insensitively).
pub fn has_polcore_dll(dir: &str) -> bool {
    let p = Path::new(dir.trim());
    let com = p.join("viewer").join("com");
    has_file_ci(&com, "polcore.dll")
        || has_file_ci(&com, "polcoreeu.dll")
        || has_file_ci(p, "polcore.dll")
        || has_file_ci(p, "polcoreeu.dll")
}

/// Resolve a valid `PlayOnlineViewer` root folder for `region` from the registry or nearby directories.
pub fn probe_pol_dir(region: Region, ffxi_dir_hint: Option<&str>) -> Option<String> {
    if let Some(hint) = ffxi_dir_hint {
        let base = Path::new(hint.trim().trim_end_matches('\\'));
        let candidates = [
            base.parent().map(|p| p.join("PlayOnlineViewer")),
            base.parent()
                .and_then(|p| p.parent())
                .map(|gp| gp.join("PlayOnline").join("SquareEnix").join("PlayOnlineViewer")),
            base.parent()
                .and_then(|p| p.parent())
                .map(|gp| gp.join("PlayOnlineViewer")),
        ];
        for cand in candidates.into_iter().flatten() {
            let s = cand.to_string_lossy().into_owned();
            if has_polcore_dll(&s) {
                return Some(s);
            }
        }
    }

    #[cfg(windows)]
    {
        for r in [region, Region::Us, Region::Eu, Region::Jp] {
            let subkeys = [
                format!(
                    r"SOFTWARE\WOW6432Node\{}\InstallFolder",
                    r.reg_root().trim_start_matches(r"SOFTWARE\")
                ),
                format!(r"{}\InstallFolder", r.reg_root()),
            ];
            for subkey in &subkeys {
                if let Some(pol) = read_hklm_string(subkey, "1000") {
                    let clean = pol.trim_end_matches('\\').to_string();
                    if has_polcore_dll(&clean) {
                        return Some(clean);
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = region;
    }

    for fallback in [
        r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer",
        r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\PlayOnlineViewer",
        r"C:\Games\SquareEnix\PlayOnline\SquareEnix\PlayOnlineViewer",
    ] {
        if has_polcore_dll(fallback) {
            return Some(fallback.to_string());
        }
    }
    None
}

fn find_first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

/// Resolve the parent installation folder from a configured path (either directory or DLL file)
/// or an auto-discovered DLL path.
fn resolve_tool_dir(configured: Option<&str>, discovered_dll: Option<&Path>) -> Option<PathBuf> {
    if let Some(raw) = configured {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = Path::new(trimmed);
            if p.is_dir() {
                return Some(p.to_path_buf());
            }
            if let Some(parent) = p.parent()
                && parent.is_dir() {
                    return Some(parent.to_path_buf());
                }
        }
    }
    discovered_dll.and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Parse named `<profile name="...">` entries from Windower 4's `settings.xml`.
pub fn parse_windower_profile_names(xml: &str) -> Vec<String> {
    let mut profiles = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = xml[cursor..].find("<profile") {
        let tag_start = cursor + rel;
        let Some(gt_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let header = &xml[tag_start..tag_start + gt_rel + 1];
        if let Some(name_pos) = header.find("name=\"") {
            let rest = &header[name_pos + 6..];
            if let Some(end) = rest.find('"') {
                let name = rest[..end].trim();
                if !name.is_empty()
                    && !profiles.iter().any(|p: &String| p.eq_ignore_ascii_case(name))
                {
                    profiles.push(name.to_string());
                }
            }
        }
        cursor = tag_start + gt_rel + 1;
    }
    profiles.sort_by_key(|a| a.to_ascii_lowercase());
    profiles
}

/// Discover all named Windower 4 profiles from `<windower_dir>\settings.xml`.
pub fn discover_windower_profiles(
    windower_path: Option<&str>,
    discovered_hook: Option<&Path>,
) -> Vec<String> {
    let Some(dir) = resolve_tool_dir(windower_path, discovered_hook) else {
        return Vec::new();
    };
    let Ok(xml) = std::fs::read_to_string(dir.join("settings.xml")) else {
        return Vec::new();
    };
    parse_windower_profile_names(&xml)
}

/// Returns true for auto-generated launcher temporary boot INIs that should stay hidden from user pickers.
fn is_generated_launcher_ini(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower.starts_with("crystal-v2-") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("crystal-").and_then(|s| s.strip_suffix(".ini"))
        && rest.len() == 40 && rest.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    false
}

/// Discover user Ashita v4 boot `.ini` files under `<ashita_dir>\config\boot\`.
pub fn discover_ashita_inis(
    ashita_path: Option<&str>,
    discovered_dll: Option<&Path>,
) -> Vec<String> {
    let Some(dir) = resolve_tool_dir(ashita_path, discovered_dll) else {
        return Vec::new();
    };
    let boot_dir = dir.join("config").join("boot");
    let Ok(entries) = std::fs::read_dir(boot_dir) else {
        return Vec::new();
    };
    let mut inis: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_file() {
                return None;
            }
            let name = p.file_name()?.to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().ends_with(".ini") || is_generated_launcher_ini(&name) {
                return None;
            }
            Some(name)
        })
        .collect();
    inis.sort_by_key(|a| a.to_ascii_lowercase());
    inis
}

#[cfg(windows)]
fn probe_registry_region(region: Region) -> Option<Installation> {
    let subkeys = [
        format!(r"SOFTWARE\WOW6432Node\{}\InstallFolder", region.reg_root().trim_start_matches(r"SOFTWARE\")),
        format!(r"{}\InstallFolder", region.reg_root()),
    ];

    for subkey in &subkeys {
        if let (Some(ffxi), pol_opt) = (
            read_hklm_string(subkey, "0001"),
            read_hklm_string(subkey, "1000"),
        ) {
            let ffxi_clean = ffxi.trim_end_matches('\\').to_string();
            let pol_clean = pol_opt
                .unwrap_or_else(|| ffxi_clean.clone())
                .trim_end_matches('\\')
                .to_string();
            if Path::new(&ffxi_clean).exists() {
                return Some(Installation {
                    id: format!("retail-{}", region.label().to_ascii_lowercase()),
                    name: format!("PlayOnline {} (Retail)", region.label()),
                    region,
                    ffxi_dir: ffxi_clean,
                    pol_dir: pol_clean,
                    patch_locked: false,
                    wrapper: GraphicsWrapper::default(),
                    wine_prefix: None,
                    proton_path: None,
                });
            }
        }
    }
    None
}

#[cfg(windows)]
fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };

    let w_sub: Vec<u16> = OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let w_val: Vec<u16> = OsStr::new(value_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey: HKEY = std::ptr::null_mut();

    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w_sub.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }

    let mut val_type = 0u32;
    let mut byte_len = 0u32;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            w_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if q1 != ERROR_SUCCESS
        || (val_type != REG_SZ && val_type != REG_EXPAND_SZ)
        || !(2..=8192).contains(&byte_len)
    {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut read_bytes = (buf.len() * 2) as u32;
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            w_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut read_bytes,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != ERROR_SUCCESS || read_bytes < 2 {
        return None;
    }
    let units = (read_bytes as usize / 2).min(buf.len());
    let end = buf[..units]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(units);
    let out = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_runs_safely_without_elevation() {
        let env = discover_environment();
        // Should complete without panicking even if FFXI isn't installed on this host.
        let _ = env.installations.len();
    }

    #[test]
    fn parses_windower_profiles_and_filters_generated_ashita_inis() {
        let xml = r#"<settings>
            <profile name=""><uiscale>1.2</uiscale></profile>
            <profile name="MainBox"></profile>
            <profile name="SupportBox"></profile>
            <profile name="mainbox"></profile>
        </settings>"#;
        assert_eq!(
            parse_windower_profile_names(xml),
            vec!["MainBox".to_string(), "SupportBox".to_string()]
        );
        assert!(is_generated_launcher_ini("crystal-v2-main.ini"));
        assert!(is_generated_launcher_ini(
            "crystal-084168f587b37a59aa918463def0651ec31ecf22.ini"
        ));
        assert!(!is_generated_launcher_ini("retailmain.ini"));
        assert!(!is_generated_launcher_ini("custom-crystal-test.ini"));
    }

    #[test]
    fn computes_clean_grid_tile_origins_with_monitor_offset() {
        let mon = MonitorInfo {
            index: 0,
            output_name: Some("DP-1".into()),
            label: "Display 1 (Primary)".into(),
            x: 0,
            y: 0,
            width: 3840,
            height: 2112,
            scale_percent: 100,
            primary: true,
        };
        assert_eq!(compute_tile_origins(0, &mon), Vec::<(i32, i32)>::new());
        assert_eq!(compute_tile_origins(1, &mon), vec![(0, 0)]);
        assert_eq!(compute_tile_origins(2, &mon), vec![(0, 0), (1920, 0)]);
        assert_eq!(
            compute_tile_origins(4, &mon),
            vec![(0, 0), (1920, 0), (0, 1056), (1920, 1056)]
        );
        assert_eq!(
            compute_tile_origins(6, &mon),
            vec![
                (0, 0),
                (1280, 0),
                (2560, 0),
                (0, 1056),
                (1280, 1056),
                (2560, 1056)
            ]
        );

        let secondary = MonitorInfo {
            index: 1,
            output_name: Some("HDMI-A-1".into()),
            label: "Display 2".into(),
            x: -1920,
            y: 120,
            width: 1920,
            height: 1080,
            scale_percent: 100,
            primary: false,
        };
        assert_eq!(
            compute_tile_origins(2, &secondary),
            vec![(-1920, 120), (-960, 120)]
        );

        let main_large = compute_layout_rects("main_large", 3, &mon);
        assert_eq!(main_large.len(), 3);
        assert_eq!(main_large[0], (0, 0, 2496, 2112));
        assert_eq!(main_large[1], (2496, 0, 1344, 1056));
        assert_eq!(main_large[2], (2496, 1056, 1344, 1056));

        let health = probe_system_health();
        assert!(!health.checked_at.is_empty());

        // Magnetic snap tests: monitor edge, half, sibling edge, resize snap, and Alt bypass
        let snapped_edge =
            snap_window_rect((12, 14, 1920, 1080), std::slice::from_ref(&mon), &[], 60, true);
        assert_eq!(snapped_edge.rect, (0, 0, 1920, 1080));
        assert_eq!((snapped_edge.guide_x, snapped_edge.guide_y), (Some(0), Some(0)));

        let snapped_half =
            snap_window_rect((1955, 1020, 1920, 1056), std::slice::from_ref(&mon), &[], 60, true);
        assert_eq!(snapped_half.rect, (1920, 1056, 1920, 1056));

        let snapped_sibling = snap_window_rect(
            (1310, 12, 1280, 720),
            std::slice::from_ref(&mon),
            &[(0, 0, 1280, 720)],
            60,
            true,
        );
        assert_eq!(snapped_sibling.rect, (1280, 0, 1280, 720));

        let snapped_resize =
            snap_resize_rect((0, 0, 1890, 1090), std::slice::from_ref(&mon), &[], 60, true);
        assert_eq!(snapped_resize.rect, (0, 0, 1920, 1056));

        let unsnapped =
            snap_window_rect((12, 14, 1920, 1080), std::slice::from_ref(&mon), &[], 60, false);
        assert_eq!(unsnapped.rect, (12, 14, 1920, 1080));
        assert_eq!((unsnapped.guide_x, unsnapped.guide_y), (None, None));
    }

    #[test]
    fn multi_monitor_layout_smart_snapping_clamping_and_four_edge_resize() {
        // Real 3-monitor heterogeneous layout: 4K primary + portrait right + 1440p above (negative Y)
        let monitors = vec![
            MonitorInfo {
                index: 0,
                output_name: Some("DP-1".into()),
                label: "Display 1 (Primary)".into(),
                x: 0,
                y: 0,
                width: 3840,
                height: 2112,
                scale_percent: 100,
                primary: true,
            },
            MonitorInfo {
                index: 1,
                output_name: Some("DP-2".into()),
                label: "Display 2".into(),
                x: 3840,
                y: -200,
                width: 1440,
                height: 2512,
                scale_percent: 100,
                primary: false,
            },
            MonitorInfo {
                index: 2,
                output_name: Some("HDMI-A-1".into()),
                label: "Display 3".into(),
                x: 640,
                y: -1392,
                width: 2560,
                height: 1392,
                scale_percent: 100,
                primary: false,
            },
        ];

        // 1. "All monitors" distributes across all 3 displays.
        let fs_all = compute_multi_monitor_layout_rects("fullscreen", 3, &monitors, None);
        assert_eq!(
            fs_all,
            vec![
                (0, 0, 3840, 2112),
                (3840, -200, 1440, 2512),
                (640, -1392, 2560, 1392),
            ]
        );
        let main_all = compute_multi_monitor_layout_rects("main_large", 3, &monitors, None);
        assert_eq!(main_all[0], (0, 0, 3840, 2112));
        assert_eq!(main_all[1], (3840, -200, 1440, 2512));
        assert_eq!(main_all[2], (640, -1392, 2560, 1392));

        // 2. Portrait monitor stacks vertically instead of squeezing 2 skinny columns
        let portrait_grid = compute_multi_monitor_layout_rects("grid", 2, &monitors, Some(1));
        assert_eq!(portrait_grid[0], (3840, -200, 1440, 1256));
        assert_eq!(portrait_grid[1], (3840, 1056, 1440, 1256));

        // 3. Tall window (3840x2160 on 3840x2112 work area) prefers top edge y=0.
        let tall = snap_window_rect((10, 15, 3840, 2160), &monitors[..1], &[], 80, true);
        assert_eq!(tall.rect, (0, 0, 3840, 2160));
        assert_eq!(tall.guide_y, Some(0));

        // 4. Dragging to x=960 (1/4 of 3840) stays free (no 1/4 snap trap).
        let free_quarter = snap_window_rect((960, 250, 1280, 720), &monitors[..1], &[], 80, true);
        assert_eq!(free_quarter.rect, (960, 250, 1280, 720));
        assert_eq!((free_quarter.guide_x, free_quarter.guide_y), (None, None));

        // 5. Virtual desktop clamping keeps wildly off-canvas drags inside desktop union
        let clamped_neg = snap_window_rect((-9999, -9999, 1280, 720), &monitors, &[], 60, false);
        assert_eq!(clamped_neg.rect.0, 0);
        assert_eq!(clamped_neg.rect.1, -1392);
        let clamped_pos = snap_window_rect((99999, 99999, 1280, 720), &monitors, &[], 60, false);
        assert!(clamped_pos.rect.0 < 5280 && clamped_pos.rect.1 < 2312);

        // 6. All 4 edge resizes preserve opposite anchor edges and snap to targets.
        let res_w = snap_resize_edge(
            (1920, 0, 1920, 1056),
            ResizeEdge::West,
            (-1900, 0),
            &monitors[..1],
            &[],
            60,
            true,
        );
        assert_eq!(res_w.rect, (0, 0, 3840, 1056));
        assert_eq!(res_w.guide_x, Some(0));

        let res_n = snap_resize_edge(
            (0, 1056, 1920, 1056),
            ResizeEdge::North,
            (0, -1035),
            &monitors[..1],
            &[],
            60,
            true,
        );
        assert_eq!(res_n.rect, (0, 0, 1920, 2112));
        assert_eq!(res_n.guide_y, Some(0));

        // Minimum size clamp (640x480) on West & North resize
        let res_min = snap_resize_edge(
            (0, 0, 1000, 800),
            ResizeEdge::West,
            (900, 0),
            &monitors[..1],
            &[],
            60,
            false,
        );
        assert_eq!(res_min.rect, (360, 0, 640, 800));

        // 7. monitor_for_point identifies negative-Y and portrait displays accurately
        assert_eq!(monitor_for_point(&monitors, 4000, 100).map(|m| m.index), Some(1));
        assert_eq!(monitor_for_point(&monitors, 1000, -500).map(|m| m.index), Some(2));
    }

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
            resolve_account_focus_states(&parsed[..1], &[("GhostBox", true), ("Main", false)]),
            vec![false, true]
        );
        assert_eq!(
            resolve_account_focus_states(&parsed, &[("Main", false), ("Mule", false)]),
            vec![true, false]
        );

        assert_eq!(match_ffxi_wayland_window(&parsed, "Main", 1).map(|w| w.id), Some(71));
        assert_eq!(match_ffxi_wayland_window(&parsed, "Mule", 1).map(|w| w.id), Some(72));

        // Hyprland clients JSON (including Proton steam_app_default class matched by title)
        let hypr_clients = r#"[
            {"address":"0x10a","class":"crystal","title":"Crystal Launcher","floating":false,"at":[0,0],"size":[1248,1310]},
            {"address":"0x20b","class":"steam_app_default","title":"Main","floating":true,"at":[100,120],"size":[1280,720]}
        ]"#;
        let hypr_wins = parse_hyprland_clients_json(hypr_clients, &[], &["Main"]);
        assert_eq!(hypr_wins.len(), 1);
        assert_eq!(hypr_wins[0].address.as_deref(), Some("0x20b"));
        assert!(hypr_wins[0].is_floating);
        assert_eq!(hypr_wins[0].floating_pos, Some((100, 120)));

        // Sway tree JSON (floating_con + tiled nodes across outputs)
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

        // WindowControlMode classification across Linux compositors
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
    }

    #[test]
    fn parses_niri_hyprland_sway_kscreen_wlr_and_xrandr_monitors_and_steam_vdf() {
        // 1. Niri socket envelope (scaled primary + vertical right)
        let niri = r#"{
            "Ok": {
                "Outputs": {
                    "DP-2": { "name": "DP-2", "logical": { "x": 2560, "y": -200, "width": 1440, "height": 2560, "scale": 1.0 }, "is_focused": false },
                    "DP-1": { "name": "DP-1", "logical": { "x": 0, "y": 0, "width": 2560, "height": 1440, "scale": 1.5 }, "is_focused": true }
                }
            }
        }"#;
        let niri_mons = finalize_monitors(parse_niri_outputs_json(niri));
        assert_eq!(niri_mons.len(), 2);
        assert_eq!(niri_mons[0].output_name.as_deref(), Some("DP-1"));
        assert!(niri_mons[0].primary);
        assert_eq!((niri_mons[0].width, niri_mons[0].height), (2560, 1440));
        assert_eq!(niri_mons[0].scale_percent, 150);
        assert_eq!(niri_mons[0].physical_size(), (3840, 2160));
        assert_eq!(niri_mons[0].physical_to_logical(3840, 2160), (2560, 1440));
        assert_eq!(niri_mons[0].physical_to_logical(1920, 1080), (1280, 720));
        assert_eq!(niri_mons[0].scale_to_physical(1280, 720), (1920, 1080));
        assert_eq!(niri_mons[1].output_name.as_deref(), Some("DP-2"));
        assert_eq!((niri_mons[1].x, niri_mons[1].y, niri_mons[1].width, niri_mons[1].height), (2560, -200, 1440, 2560));

        // 2. Hyprland JSON (150% scaled primary + 90-degree rotated portrait secondary)
        let hypr = r#"[
            { "name": "DP-1", "x": 0, "y": 0, "width": 3840, "height": 2160, "scale": 1.5, "transform": 0, "focused": true, "disabled": false },
            { "name": "HDMI-A-1", "x": 2560, "y": 0, "width": 2560, "height": 1440, "scale": 1.0, "transform": 1, "focused": false, "disabled": false },
            { "name": "DP-3", "x": 0, "y": 0, "width": 1920, "height": 1080, "scale": 1.0, "transform": 0, "focused": false, "disabled": true }
        ]"#;
        let hypr_mons = finalize_monitors(parse_hyprland_monitors_json(hypr));
        assert_eq!(hypr_mons.len(), 2);
        assert_eq!((hypr_mons[0].width, hypr_mons[0].height), (2560, 1440));
        assert_eq!((hypr_mons[1].width, hypr_mons[1].height), (1440, 2560));

        // 3. Sway / i3 IPC JSON
        let sway = r#"[
            { "name": "DP-1", "active": true, "primary": true, "rect": { "x": 0, "y": 0, "width": 3440, "height": 1440 } },
            { "name": "DP-2", "active": false, "primary": false, "rect": { "x": 0, "y": 0, "width": 1920, "height": 1080 } }
        ]"#;
        let sway_mons = finalize_monitors(parse_sway_outputs_json(sway));
        assert_eq!(sway_mons.len(), 1);
        assert_eq!((sway_mons[0].width, sway_mons[0].height), (3440, 1440));

        // 4. KDE Plasma 6 kscreen-doctor JSON
        let kde = r#"{
            "outputs": [
                { "name": "DP-1", "enabled": true, "priority": 1, "pos": { "x": 0, "y": 0 }, "size": { "width": 3840, "height": 2160 }, "scale": 2.0 },
                { "name": "HDMI-1", "enabled": true, "priority": 2, "pos": { "x": 1920, "y": 0 }, "size": { "width": 1920, "height": 1080 }, "scale": 1.0 }
            ]
        }"#;
        let kde_mons = finalize_monitors(parse_kscreen_json(kde));
        assert_eq!(kde_mons.len(), 2);
        assert_eq!((kde_mons[0].width, kde_mons[0].height), (1920, 1080));
        assert!(kde_mons[0].primary);

        // 5. wlr-randr JSON
        let wlr = r#"[
            { "name": "eDP-1", "enabled": true, "position": { "x": 0, "y": 0 }, "scale": 1.25, "transform": "normal", "modes": [{ "width": 2560, "height": 1600, "current": true }] }
        ]"#;
        let wlr_mons = finalize_monitors(parse_wlr_randr_json(wlr));
        assert_eq!(wlr_mons.len(), 1);
        assert_eq!((wlr_mons[0].width, wlr_mons[0].height), (2048, 1280));

        // 6. xrandr --query fallback
        let xr = "Screen 0: minimum 320 x 200, current 4480 x 1440\n\
                  DP-1 connected primary 2560x1440+0+0 (normal left) 597mm x 336mm\n\
                  HDMI-A-1 connected 1920x1080+2560+180 (normal)\n\
                  DP-2 disconnected (normal)\n";
        let xr_mons = finalize_monitors(parse_xrandr_output(xr));
        assert_eq!(xr_mons.len(), 2);
        assert_eq!((xr_mons[0].x, xr_mons[0].y, xr_mons[0].width, xr_mons[0].height), (0, 0, 2560, 1440));
        assert_eq!((xr_mons[1].x, xr_mons[1].y, xr_mons[1].width, xr_mons[1].height), (2560, 180, 1920, 1080));

        // 7. Steam libraryfolders.vdf parser
        let vdf = "\"libraryfolders\"\n{\n  \"0\" {\n    \"path\" \"/home/user/.local/share/Steam\"\n  }\n  \"1\" {\n    \"path\" \"/mnt/nvme/SteamLibrary\"\n  }\n}\n";
        let libs = parse_steam_library_vdf(vdf);
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[1], PathBuf::from("/mnt/nvme/SteamLibrary"));
    }

    #[test]
    fn probe_game_compat_detects_ffximain_signatures() {
        let dir = std::env::temp_dir().join(format!("crystal-compat-test-{}", std::process::id()));
        let ffxi_dir = dir.join("FFXI");
        let pol_dir = dir.join("POL");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&ffxi_dir).unwrap();
        std::fs::create_dir_all(pol_dir.join("viewer/com")).unwrap();
        std::fs::write(pol_dir.join("viewer/com/polcore.dll"), b"MZ").unwrap();

        let mut img = vec![0u8; 4096];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        img[0xB4..0xB8].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        img[0xD0..0xD4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[0x120..0x12A].copy_from_slice(b"FFXiClass\0");
        img[0x140..0x147].copy_from_slice(&[0x68, 0xDC, 0x00, 0x00, 0x00, 0xFF, 0x15]);
        let entries: [&[u8; 16]; 8] = [
            b"menu    menuwind",
            b"menu    logwindo",
            b"menu    loby1win",
            b"menu    loby2win",
            b"menu    dbnamese",
            b"menu    ptc6yesn",
            b"menu    ptc8lice",
            b"menu    ok      ",
        ];
        for (i, tag) in entries.iter().enumerate() {
            let off = 0x200 + i * 44;
            img[off..off + 16].copy_from_slice(*tag);
            img[off + 32..off + 36].copy_from_slice(&(0x1000_0800u32 + (i as u32) * 4).to_le_bytes());
        }
        std::fs::write(ffxi_dir.join("FFXiMain.dll"), &img).unwrap();

        let inst = Installation {
            id: "test".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: ffxi_dir.to_string_lossy().into_owned(),
            pol_dir: pol_dir.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::default(),
            wine_prefix: None,
            proton_path: None,
        };
        let rep = probe_game_compat(&[inst]).expect("report");
        assert!(rep.all_ok(), "unexpected report: {rep:?}");
        assert_eq!(rep.menus_found, 7);

        // EU `polcoreEU.dll` + packed `.text` (RawSize=0) PE32 importing `d3d8.dll!Direct3DCreate8`
        let eu_pol = dir.join("POL_EU");
        std::fs::create_dir_all(eu_pol.join("viewer/com")).unwrap();
        std::fs::write(eu_pol.join("viewer/com/polcoreEU.dll"), b"MZ").unwrap();
        assert!(has_polcore_dll(&eu_pol.to_string_lossy()));

        let mut packed = vec![0u8; 4096];
        packed[0..2].copy_from_slice(b"MZ");
        packed[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        packed[0x80..0x84].copy_from_slice(b"PE\0\0");
        packed[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section (.rdata)
        packed[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x80 + 24;
        packed[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        packed[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        packed[opt + 56..opt + 60].copy_from_slice(&0x0000_2000u32.to_le_bytes());
        packed[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        packed[opt + 104..opt + 108].copy_from_slice(&0x1000u32.to_le_bytes()); // Import RVA
        packed[opt + 108..opt + 112].copy_from_slice(&40u32.to_le_bytes());
        let sec = opt + 0xE0;
        packed[sec..sec + 6].copy_from_slice(b".rdata");
        packed[sec + 8..sec + 12].copy_from_slice(&0x0800u32.to_le_bytes());
        packed[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA = 0x1000
        packed[sec + 16..sec + 20].copy_from_slice(&0x0800u32.to_le_bytes()); // RawSize
        packed[sec + 20..sec + 24].copy_from_slice(&0x0400u32.to_le_bytes()); // RawPtr = 0x400
        // Import descriptor at raw 0x400 (RVA 0x1000): OFT=0x1040, Name=0x1050, FT=0x1040
        packed[0x400..0x404].copy_from_slice(&0x1040u32.to_le_bytes());
        packed[0x40C..0x410].copy_from_slice(&0x1050u32.to_le_bytes());
        packed[0x410..0x414].copy_from_slice(&0x1040u32.to_le_bytes());
        // Thunk at raw 0x440 (RVA 0x1040) -> ImportByName at RVA 0x1060
        packed[0x440..0x444].copy_from_slice(&0x1060u32.to_le_bytes());
        packed[0x450..0x459].copy_from_slice(b"D3D8.dll\0");
        packed[0x462..0x472].copy_from_slice(b"Direct3DCreate8\0");
        // Append trailing overlay > SizeOfImage (`0x2000`) to verify signed/overlay tolerance
        packed.resize(0x2800, 0);
        assert!(pe32_image_bounds(&packed).is_some());
        assert!(pe32_imports_dll_symbol(&packed, "d3d8.dll", "Direct3DCreate8"));
        if let Some(retail_ffximain) = std::env::var_os("CRYSTAL_TEST_FFXIMAIN")
            && let Ok(real_bytes) = std::fs::read(&retail_ffximain)
        {
            assert!(
                pe32_imports_dll_symbol(&real_bytes, "d3d8.dll", "Direct3DCreate8"),
                "packed retail FFXiMain.dll must resolve d3d8.dll!Direct3DCreate8 via PE32 Import Directory"
            );
        }

        // Linux safety guards: never kill XWayland/compositors; allow Wine/pol.exe; whitelist FFXI Steam AppIDs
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
        // Slot > 0 must NOT steal slot 0 when only 1 window is mapped yet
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
        assert!(match_ffxi_wayland_window(&single_win, "Mule", 1).is_none());
        assert_eq!(match_ffxi_wayland_window(&single_win, "Main", 0).map(|w| w.id), Some(71));

        // GNOME Mutter DisplayConfig logical monitor parser (fractional scale + primary)
        let mutter = "(uint32 1, [(('DP-1', 'ENC', 'MOD', 'SN'), [('3840x2160@120.000', 3840, 2160, 120.0, 1.5, [1.0, 1.5], {'is-current': <true>})], {})], [(0, 0, 1.5, uint32 0, true, [('DP-1', 'ENC', 'MOD', 'SN')])], {})";
        let mutter_mons = finalize_monitors(parse_mutter_display_config_text(mutter));
        assert_eq!(mutter_mons.len(), 1);
        assert_eq!((mutter_mons[0].width, mutter_mons[0].height, mutter_mons[0].scale_percent), (2560, 1440, 150));

        assert_eq!(
            infer_linux_install_region(&eu_pol, "Program Files (x86)/PlayOnline/SquareEnix", &dir, "Test"),
            Region::Eu
        );
        assert_eq!(
            infer_linux_install_region(&pol_dir, "Program Files (x86)/PlayOnline/SQUARE", &dir, "Test"),
            Region::Jp
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
