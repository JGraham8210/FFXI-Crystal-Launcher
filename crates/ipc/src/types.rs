use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// PlayOnline / FFXI client territory (matches `POL_UCS_AREA_KBN`: 0=JP, 1=US, 2=EU).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    Jp,
    #[default]
    Us,
    Eu,
}

impl Region {
    pub const fn area_code(self) -> u32 {
        match self {
            Self::Jp => 0,
            Self::Us => 1,
            Self::Eu => 2,
        }
    }

    pub const fn reg_root(self) -> &'static str {
        match self {
            Self::Jp => r"SOFTWARE\PlayOnline",
            Self::Us => r"SOFTWARE\PlayOnlineUS",
            Self::Eu => r"SOFTWARE\PlayOnlineEU",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Jp => "JP",
            Self::Us => "US",
            Self::Eu => "EU",
        }
    }
}

/// Optional mod/addon hook layer attached to a game host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HookLayer {
    #[default]
    Vanilla,
    Windower4,
    Ashita4,
}

impl HookLayer {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Vanilla => "Vanilla",
            Self::Windower4 => "Windower 4",
            Self::Ashita4 => "Ashita v4",
        }
    }
}

/// D3D8 graphics translation layer for modern Windows & Linux/SteamOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsWrapper {
    Native,
    DxvkD3d8,
    DgVoodoo2,
    #[serde(rename = "xiris")]
    XIris,
}

#[allow(clippy::derivable_impls)]
impl Default for GraphicsWrapper {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::DgVoodoo2
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::DxvkD3d8
        }
    }
}

impl GraphicsWrapper {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Native => "Native D3D8",
            Self::DxvkD3d8 => "DXVK D3D8",
            Self::DgVoodoo2 => "dgVoodoo2",
            Self::XIris => "XIris (D3D12)",
        }
    }
}

/// 3-Tier unfocused background power & headless-render policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EcoMode {
    /// Full rendering and normal frame rate even when unfocused.
    #[default]
    Full,
    /// Sleep-paced low FPS when unfocused (replaces FFXI's spin-wait loop).
    EcoFps { target_fps: u8 },
    /// Skips 3D scene submission and D3D8 Draw*/Clear calls when unfocused (~0% GPU),
    /// while keeping simulation, packets, and Windower/Ashita Present hooks alive.
    ZeroGpu { target_fps: u8 },
    /// Zero-GPU plus hidden window off-taskbar; summon back in <16 ms.
    Ghost { target_fps: u8 },
}

impl EcoMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::EcoFps { .. } => "Eco",
            Self::ZeroGpu { .. } => "0-GPU",
            Self::Ghost { .. } => "Ghost",
        }
    }

    pub const fn default_eco() -> Self {
        Self::EcoFps { target_fps: 15 }
    }

    pub const fn default_zero_gpu() -> Self {
        Self::ZeroGpu { target_fps: 12 }
    }

    pub const fn default_ghost() -> Self {
        Self::Ghost { target_fps: 10 }
    }
}

/// Retail PlayOnline vs. Private Server connection target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerTarget {
    Retail {
        region: Region,
    },
    LandSandBoat {
        name: String,
        host: String,
        auth_port: u16,
        data_port: u16,
        view_port: u16,
        tls: bool,
        hairpin: bool,
        fingerprint_sha256: Option<String>,
    },
    ExternalBootloader {
        name: String,
        exe_path: String,
        args: Vec<String>,
    },
}

impl Default for ServerTarget {
    fn default() -> Self {
        Self::Retail { region: Region::Us }
    }
}

impl ServerTarget {
    pub fn short_name(&self) -> &str {
        match self {
            Self::Retail { .. } => "Retail",
            Self::LandSandBoat { name, .. } => name.as_str(),
            Self::ExternalBootloader { name, .. } => name.as_str(),
        }
    }

    pub const fn is_private(&self) -> bool {
        !matches!(self, Self::Retail { .. })
    }
}

/// Virtualized FFXI registry profile applied in-process by `crystal-host` (zero HKLM writes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VirtualGameConfig {
    pub ffxi_dir: String,
    pub pol_dir: String,
    /// Sparse 4-digit DWORD values (`"0000"`..`"0043"`) read by `FFXiMain`.
    pub dwords: BTreeMap<String, u32>,
    /// Optional custom screenshot destination (`0042` `REG_SZ`, Win32 path for 32-bit host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_dir: Option<String>,
    /// Optional pad strings (`padmode000`, `padsin000`, `padexsin000`) and 16-byte GUID hex (`padguid000`).
    pub pad_mode: Option<String>,
    pub pad_sin: Option<String>,
    pub pad_ex_sin: Option<String>,
    pub pad_guid_hex: Option<String>,
    /// Optional explicit window origin `(x, y)` in virtual desktop pixels (multi-monitor safe).
    #[serde(default)]
    pub window_pos: Option<(i32, i32)>,
    /// Optional explicit saved canvas window dimensions `(width, height)` independent of `0001`/`0002`.
    #[serde(default)]
    pub window_size: Option<(u32, u32)>,
}

/// Overwrite `buf` with zeros using volatile writes and a sequential-consistency compiler fence
/// so dead-store elimination never strips credential scrubbing before deallocation.
pub fn zeroize_byte_slice(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Scrub a `String`'s backing UTF-8 buffer in place with volatile zeros and clear its length.
pub fn zeroize_string_in_place(s: &mut String) {
    // SAFETY: Overwriting UTF-8 bytes with `0x00` (valid ASCII NUL UTF-8) preserves UTF-8 validity.
    unsafe {
        zeroize_byte_slice(s.as_bytes_mut());
    }
    s.clear();
}

/// Ephemeral retail PlayOnline + Square Enix credentials sent ONLY over the
/// authenticated 256-bit loopback TCP channel (never written to disk).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RetailAuthSpec {
    pub pol_id: String,
    pub pol_password: String,
    pub se_id: String,
    pub se_password: String,
    /// Fresh 6-digit TOTP pre-generated from OS credential vault when configured.
    #[serde(default)]
    pub initial_otp: Option<String>,
    /// Hint that this account expects a 6-digit One-Time Password if `initial_otp` is absent.
    #[serde(default)]
    pub requires_otp: bool,
}

impl RetailAuthSpec {
    /// Explicitly scrub all credential strings in place.
    pub fn zeroize(&mut self) {
        zeroize_string_in_place(&mut self.pol_id);
        zeroize_string_in_place(&mut self.pol_password);
        zeroize_string_in_place(&mut self.se_id);
        zeroize_string_in_place(&mut self.se_password);
        if let Some(ref mut otp) = self.initial_otp {
            zeroize_string_in_place(otp);
        }
        self.initial_otp = None;
    }
}

impl Drop for RetailAuthSpec {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for RetailAuthSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetailAuthSpec([redacted])")
    }
}

fn default_true() -> bool {
    true
}

/// Minimal zero-credential specification used to warm-spawn `pol.exe` and preload
/// `polcore.dll` in local standby before the user clicks Play (zero network traffic).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkSpec {
    pub account_id: String,
    pub display_name: String,
    pub region: Region,
    pub pol_dir: String,
    pub ffxi_dir: String,
}

/// Complete specification sent from `crystal-core` to a 32-bit `pol.exe` host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub account_id: String,
    pub display_name: String,
    pub target: ServerTarget,
    pub hook: HookLayer,
    /// Optional resolved path to `Hook.dll` (Windower 4) or `Ashita.dll` (Ashita v4).
    #[serde(default)]
    pub hook_dll_path: Option<String>,
    /// Optional Windower 4 profile name (from `settings.xml`).
    #[serde(default)]
    pub windower_profile: Option<String>,
    /// Optional Ashita v4 boot `.ini` filename (under `config/boot/`).
    #[serde(default)]
    pub ashita_ini: Option<String>,
    pub wrapper: GraphicsWrapper,
    pub eco: EcoMode,
    /// 1-based character slot for frame-counted auto-login (`None` = manual select).
    pub auto_login_slot: Option<u8>,
    /// Block `FFXiMain`'s `WM_KILLFOCUS -> SetPriorityClass(IDLE_PRIORITY_CLASS)` downgrade.
    pub prevent_idle_priority: bool,
    /// Block unfocused controller input using per-slot release latching.
    pub block_unfocused_pad: bool,
    /// Mute audio while unfocused (applies via virtual background sound key `0035`).
    #[serde(default)]
    pub mute_in_background: bool,
    /// When `false` (Pre-Sign-In), authenticate PlayOnline and stay idle until `HostCommand::StartGame`.
    #[serde(default = "default_true")]
    pub start_game_immediately: bool,
    /// When `true` (Keep Signed In), retain the PlayOnline session after FFXI exits.
    #[serde(default)]
    pub keep_signed_in: bool,
    pub virtual_config: VirtualGameConfig,
    /// Retail PlayOnline headless credentials (populated from DPAPI Vault at launch time).
    #[serde(default)]
    pub retail_auth: Option<RetailAuthSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// Live stage reported by `GameRuntime` inside `crystal-host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum RuntimeStage {
    Spawning,
    Parked,
    Authenticating,
    SignedIn,
    HostingPol,
    LoadingGame,
    Lobby,
    Characters { slot: u8, total: u8 },
    Confirm,
    StillLoggedInRetry { attempt: u32 },
    InGame { zone: Option<String> },
    Disconnected,
    SigningOut,
    Exited { code: i32 },
}

impl RuntimeStage {
    pub fn label(&self) -> String {
        match self {
            Self::Spawning => "Starting".into(),
            Self::Parked => "Ready".into(),
            Self::Authenticating => "Signing in".into(),
            Self::SignedIn => "Signed in".into(),
            Self::HostingPol => "PlayOnline".into(),
            Self::LoadingGame => "Loading FFXI".into(),
            Self::Lobby => "Lobby".into(),
            Self::Characters { slot, .. } => format!("Character slot {slot}"),
            Self::Confirm => "Confirming".into(),
            Self::StillLoggedInRetry { attempt } => format!("Retrying ({attempt})"),
            Self::InGame { zone: Some(z) } => z.clone(),
            Self::InGame { zone: None } => "In game".into(),
            Self::Disconnected => "Disconnected".into(),
            Self::SigningOut => "Signing out".into(),
            Self::Exited { .. } => "Stopped".into(),
        }
    }
}

/// Periodic live metrics pushed from `crystal-host` to `crystal-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Telemetry {
    pub fps: f32,
    pub gpu_draw_skipped: bool,
    pub window_hidden: bool,
    pub focused: bool,
    pub frame_count: u64,
    /// Live visible non-minimized game window bounds `(x, y, width, height)` in virtual desktop pixels.
    #[serde(default)]
    pub window_rect: Option<(i32, i32, u32, u32)>,
    /// Live game window title reported via `GetWindowTextW` (e.g. character name set by Windower/Ashita).
    #[serde(default)]
    pub window_title: Option<String>,
}

/// Commands sent from 64-bit `crystal` supervisor -> 32-bit `pol.exe` host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HostCommand {
    /// Warm-spawn `pol.exe` and preload `polcore.dll` with zero credentials or network traffic.
    Park(Box<ParkSpec>),
    /// Authenticate (and launch FFXI unless `start_game_immediately == false`).
    Launch(Box<LaunchSpec>),
    /// Immediately launch FFXI on an already `SignedIn` host using refreshed runtime settings.
    StartGame(Box<LaunchSpec>),
    /// Read the signed-in host's retained PlayOnline friend/blocked catalog and own availability.
    ReadFriendRoster,
    /// Sign out of PlayOnline and exit an idle `SignedIn` or `Parked` host.
    SignOut,
    /// Update whether this host stays signed into PlayOnline after FFXI exits.
    SetKeepSignedIn { enabled: bool },
    SubmitOtp { code: String },
    SetEcoMode(EcoMode),
    /// Authoritative OS/compositor focus override for environments (e.g. Linux Wayland under
    /// Wine/XWayland) where Win32 `GetForegroundWindow()` cannot observe native desktop windows.
    /// `Some(bool)` overrides focus; `None` restores pure Win32 focus detection.
    SetExternalFocus { focused: Option<bool> },
    FocusWindow,
    /// Capture current Win32 `WINDOWPLACEMENT` (and restore maximized state) before applying a layout.
    CaptureWindowPlacement,
    /// Undo the last layout move by restoring the previously captured Win32 `WINDOWPLACEMENT`.
    RestoreWindowPlacement,
    MoveWindow {
        x: i32,
        y: i32,
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
    },
    /// Resize the game window in physical pixels without changing its `(x, y)` origin (`SWP_NOMOVE`).
    /// Keeps Wine's `WM_NORMAL_HINTS` in sync with Wayland compositors without XWayland move unmaps.
    ResizeWindow {
        width: u32,
        height: u32,
    },
    SetWindowVisible { visible: bool },
    SetPreventIdlePriority { prevent: bool },
    /// Suppress controller buttons consumed by a global launcher hotkey until physically released.
    ConsumePadButtons { mask: u32 },
    Shutdown,
    ForceTerminate,
}

/// A PlayOnline friend or blocked entry copied from the signed-in 32-bit `polcore.dll` catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    pub slot: u16,
    pub handle: String,
    pub blocked: bool,
    pub online: Option<bool>,
    pub application: Option<u16>,
}

/// Events sent from 32-bit `pol.exe` host -> 64-bit `crystal` supervisor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evt", rename_all = "snake_case")]
pub enum HostEvent {
    Hello {
        #[serde(default)]
        supports_friend_roster: bool,
        pid: u32,
        wine_version: Option<String>,
        /// Ephemeral loopback port on `127.0.0.1` where this live `pol.exe` accepts authenticated
        /// Crystal Launcher reattachment if the UI closes and reopens while FFXI stays in game.
        #[serde(default)]
        reattach_port: Option<u16>,
        /// Distinct 256-bit hex token generated in-process by `pol.exe` exclusively for
        /// `reattach_port` (never passed via environment variables or inherited by child processes).
        #[serde(default)]
        reattach_token: Option<String>,
        /// Process creation timestamp (`GetProcessTimes` 64-bit `FILETIME` on Windows) used to
        /// prevent PID/port-reuse impersonation before reattaching.
        #[serde(default)]
        start_time: u64,
    },
    Stage(RuntimeStage),
    NeedOtp,
    FriendRoster {
        entries: Option<Vec<RosterEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        own_status: Option<u8>,
    },
    Telemetry(Telemetry),
    Log {
        level: LogLevel,
        target: String,
        message: String,
    },
    CrashNotice {
        dump_path: Option<String>,
        summary: String,
    },
    FatalError {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphics_wrapper_defaults_per_platform() {
        #[cfg(target_os = "windows")]
        assert_eq!(GraphicsWrapper::default(), GraphicsWrapper::DgVoodoo2);
        #[cfg(not(target_os = "windows"))]
        assert_eq!(GraphicsWrapper::default(), GraphicsWrapper::DxvkD3d8);
    }
}
