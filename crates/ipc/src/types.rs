use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::events::*;
pub use crate::private_types::*;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsWrapper {
    Native,
    #[cfg_attr(not(target_os = "windows"), default)]
    DxvkD3d8,
    #[cfg_attr(target_os = "windows", default)]
    DgVoodoo2,
    #[serde(rename = "xiris")]
    XIris,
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

/// FFXI internal Class-0 asset-pool arena size (`GnN::MemManager::Init` inside `FFXiMain.dll`).
///
/// Retail `FFXiMain.dll` caps physical RAM detection at 256 MiB, limiting its main texture/model/zone
/// arena to 192 MiB. Expanding this pool (requires Crystal's `/LARGEADDRESSAWARE` 32-bit host) prevents
/// out-of-memory crashes when using HD texture packs, XIPivot overlays, or XIris.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AssetPoolSize {
    /// Untouched retail allocator (192 MiB Class-0 asset pool, zero `.text` writes).
    #[default]
    Stock,
    /// 384 MiB Class-0 asset pool (fits comfortably below 2 GiB alongside 32-bit external tools).
    Mb384,
    /// 512 MiB Class-0 asset pool (good balance for HD packs across multiple boxes).
    Mb512,
    /// 1 GiB (1024 MiB) Class-0 asset pool (recommended for large HD texture packs and XIris).
    Gb1,
}

impl AssetPoolSize {
    pub const ALL: [Self; 4] = [Self::Stock, Self::Mb384, Self::Mb512, Self::Gb1];

    /// Target Class-0 asset pool size in MiB.
    pub const fn target_mib(self) -> u32 {
        match self {
            Self::Stock => 192,
            Self::Mb384 => 384,
            Self::Mb512 => 512,
            Self::Gb1 => 1024,
        }
    }

    /// Expected usable Class-0 arena span in bytes (`target_mib * 1 MiB - 128`).
    pub const fn expected_arena_bytes(self) -> u32 {
        self.target_mib() * 1024 * 1024 - 128
    }

    /// True when the allocator should be expanded beyond the retail 192 MiB ceiling.
    pub const fn is_extended(self) -> bool {
        !matches!(self, Self::Stock)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Stock => "Stock (192 MiB)",
            Self::Mb384 => "384 MiB",
            Self::Mb512 => "512 MiB",
            Self::Gb1 => "1 GiB",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Stock => "192 MiB",
            Self::Mb384 => "384 MiB",
            Self::Mb512 => "512 MiB",
            Self::Gb1 => "1 GiB",
        }
    }
}

/// Native frame-rate divisor and zero-spin frame-pacing mode applied inside `crystal-host`.
///
/// Defaults to `Off` so stock 30 FPS timing or Windower/Ashita FPS plugins remain untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NativeFpsMode {
    /// Leave `FFXiMain.dll` frame-rate divisor untouched (stock 30 FPS or controlled by addons).
    #[default]
    Off,
    /// Enforce 30 FPS game tick (`FrameRateDivisor = 2`) with zero-spin pacing.
    Fps30,
    /// Run gameplay at 60 FPS and automatically drop to 30 FPS during cutscenes/events.
    Fps60SafeCutscenes,
    /// Run at 60 FPS everywhere, including cutscenes.
    Fps60All,
}

impl NativeFpsMode {
    pub const ALL: [Self; 4] = [
        Self::Off,
        Self::Fps30,
        Self::Fps60SafeCutscenes,
        Self::Fps60All,
    ];

    /// True when `crystal-host` actively manages `FFXiMain`'s frame-rate divisor.
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off (Stock / Addon)",
            Self::Fps30 => "30 FPS",
            Self::Fps60SafeCutscenes => "60 FPS (Safe Cutscenes)",
            Self::Fps60All => "60 FPS (Always)",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Fps30 => "30 FPS",
            Self::Fps60SafeCutscenes => "60 Safe",
            Self::Fps60All => "60 All",
        }
    }
}

/// 3D-only anisotropic texture filtering level enforced via D3D8 sampler states
/// (strictly excludes 2D UI and font draws).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnisoMode {
    #[default]
    Off,
    X8,
    X16,
}

impl AnisoMode {
    pub const ALL: [Self; 3] = [Self::Off, Self::X8, Self::X16];

    /// Numeric anisotropy factor passed to `D3DSAMP_MAXANISOTROPY` (`0` = disabled).
    pub const fn level(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::X8 => 8,
            Self::X16 => 16,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::X8 => "8x",
            Self::X16 => "16x",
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

    pub const fn target_fps(self) -> Option<u8> {
        match self {
            Self::Full => None,
            Self::EcoFps { target_fps }
            | Self::ZeroGpu { target_fps }
            | Self::Ghost { target_fps } => Some(target_fps),
        }
    }

    pub const fn with_target_fps(self, fps: u8) -> Self {
        let clamped = if fps < 5 {
            5
        } else if fps > 60 {
            60
        } else {
            fps
        };
        match self {
            Self::Full => Self::Full,
            Self::EcoFps { .. } => Self::EcoFps { target_fps: clamped },
            Self::ZeroGpu { .. } => Self::ZeroGpu { target_fps: clamped },
            Self::Ghost { .. } => Self::Ghost { target_fps: clamped },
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

    pub const fn next_cycle(self) -> Self {
        match self {
            Self::Full => Self::default_eco(),
            Self::EcoFps { .. } => Self::default_zero_gpu(),
            Self::ZeroGpu { .. } => Self::default_ghost(),
            Self::Ghost { .. } => Self::Full,
        }
    }
}

fn default_peek_draw_x10() -> u8 {
    10
}

fn default_zone_fps_cap() -> Option<u16> {
    Some(60)
}

fn serialize_zone_fps_cap<S: serde::Serializer>(
    val: &Option<u16>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u16(val.unwrap_or(0))
}

fn deserialize_zone_fps_cap<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    let raw = Option::<u16>::deserialize(deserializer)?;
    Ok(raw.filter(|&v| v > 0))
}

/// Fine-grained frame-pacing, background redraw, and power policy applied live inside `pol.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcoPolicy {
    /// Optional foreground FPS cap (`None` = uncapped; e.g. `60`, `120`, `144`, `180`, `240`).
    #[serde(default)]
    pub foreground_fps_cap: Option<u16>,
    /// Periodic live redraw rate in `0-GPU` mode in tenths of Hz (`0` = pure black, `5` = 0.5 fps,
    /// `10` = 1 fps, `20` = 2 fps, `50` = 5 fps).
    #[serde(default = "default_peek_draw_x10")]
    pub zero_gpu_peek_x10: u8,
    /// Automatically lift background FPS caps during cutscenes and NPC event dialogs.
    #[serde(default = "default_true")]
    pub uncap_cutscenes: bool,
    /// Safe FPS ceiling during zone loading (`Some(60)` default, `None` = disabled).
    /// Serialized as `0` when `None` so TOML configs persist the disabled state across restarts.
    #[serde(
        default = "default_zone_fps_cap",
        serialize_with = "serialize_zone_fps_cap",
        deserialize_with = "deserialize_zone_fps_cap"
    )]
    pub zone_fps_cap: Option<u16>,
    /// Temporarily draw live frames while the cursor hovers over an unfocused `0-GPU` window
    /// without stealing focus from the active box.
    #[serde(default = "default_true")]
    pub hover_to_peek: bool,
    /// Trim process working-set RAM once when hiding a window into `Ghost` mode (rate-limited).
    #[serde(default = "default_true")]
    pub trim_ghost_memory: bool,
}

impl Default for EcoPolicy {
    fn default() -> Self {
        Self {
            foreground_fps_cap: None,
            zero_gpu_peek_x10: default_peek_draw_x10(),
            uncap_cutscenes: true,
            zone_fps_cap: default_zone_fps_cap(),
            hover_to_peek: true,
            trim_ghost_memory: true,
        }
    }
}

impl EcoPolicy {
    /// Human-readable label for `zero_gpu_peek_x10`.
    pub fn peek_label(x10: u8) -> &'static str {
        match x10 {
            0 => "Off (Black)",
            5 => "0.5 fps",
            10 => "1 fps",
            20 => "2 fps",
            50 => "5 fps",
            _ => "1 fps",
        }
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
        // SAFETY: `slot` is a valid, uniquely borrowed `u8` reference.
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    std::hint::black_box(buf);
}

/// Scrub the entire heap allocation of `s` (including spare capacity) with volatile zero writes
/// before clearing its length.
pub fn zeroize_string_in_place(s: &mut String) {
    let cap = s.capacity();
    if cap > 0 {
        let ptr = s.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies within `String`'s owned heap allocation.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
    }
    s.clear();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    std::hint::black_box(s);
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
    /// When `true`, `crystal-host` pauses at `PumpLogin` state 27 after IRC auth and emits
    /// `HostEvent::ReadyForSqexAuth`, waiting for `HostCommand::SubmitDeferredSqexAuth` before
    /// submitting Square Enix credentials and a fresh TOTP code.
    #[serde(default)]
    pub defer_sqex_auth: bool,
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
        self.defer_sqex_auth = false;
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
    /// Shared frame-pacing, 0-GPU redraw, cutscene/zone smart caps, hover-peek, and memory policy.
    #[serde(default)]
    pub eco_policy: EcoPolicy,
    /// FFXI internal Class-0 asset-pool arena size (`Stock` = 192 MiB, `Mb384`, `Mb512`, `Gb1`).
    #[serde(default)]
    pub asset_pool: AssetPoolSize,
    /// Reserve virtual address space `>= 0x7FFF_0000` (zero RAM cost) so all process allocations
    /// remain below `0x8000_0000` for signed-32-bit external tools (LesserEvil, Alexandria, etc.).
    #[serde(default)]
    pub low_va_compat: bool,
    /// Native 60 FPS frame-rate divisor and zero-spin pacing mode (`Off` leaves stock / addon FPS untouched).
    #[serde(default)]
    pub native_fps: NativeFpsMode,
    /// 3D-only anisotropic texture filtering forced via D3D8 sampler states (`Off`, `X8`, `X16`).
    #[serde(default)]
    pub anisotropic_filtering: AnisoMode,
    /// Automatically correct FFXI's 3D aspect ratio for ultrawide viewports (`> 16:9`).
    #[serde(default)]
    pub ultrawide_aspect: bool,
    /// Pause DirectSound8 secondary buffers and sleep audio polling threads while muted in the background.
    #[serde(default = "default_true")]
    pub zero_dsp_mute: bool,
    /// Write compact rolling crash minidumps on fatal unhandled exceptions.
    #[serde(default = "default_true")]
    pub crash_minidumps: bool,
    /// Optional crash minidump destination directory (Win32 path on the 32-bit host).
    #[serde(default)]
    pub crash_dir: Option<String>,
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
    /// Pre-authenticated LandSandBoat (`xi_connect`) session token and local loopback proxy endpoint.
    #[serde(default)]
    pub private_session: Option<PrivateSessionSpec>,
}

impl LaunchSpec {
    /// Scrub any ephemeral retail credentials or private-server session tokens in place.
    pub fn zeroize_secrets(&mut self) {
        if let Some(ref mut auth) = self.retail_auth {
            auth.zeroize();
        }
        if let Some(ref mut ps) = self.private_session {
            ps.zeroize();
        }
    }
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

    #[test]
    fn asset_pool_size_constants_match_ffxi_arena_math() {
        assert_eq!(AssetPoolSize::default(), AssetPoolSize::Stock);
        assert_eq!(AssetPoolSize::Stock.target_mib(), 192);
        assert_eq!(AssetPoolSize::Stock.expected_arena_bytes(), 201_326_464);
        assert!(!AssetPoolSize::Stock.is_extended());
        assert_eq!(AssetPoolSize::Mb384.target_mib(), 384);
        assert_eq!(AssetPoolSize::Mb384.expected_arena_bytes(), 402_653_056);
        assert!(AssetPoolSize::Mb384.is_extended());
        assert_eq!(AssetPoolSize::Mb512.target_mib(), 512);
        assert_eq!(AssetPoolSize::Mb512.expected_arena_bytes(), 536_870_784);
        assert!(AssetPoolSize::Mb512.is_extended());
        assert_eq!(AssetPoolSize::Gb1.target_mib(), 1024);
        assert_eq!(AssetPoolSize::Gb1.expected_arena_bytes(), 1_073_741_696);
        assert!(AssetPoolSize::Gb1.is_extended());
    }

    #[test]
    fn native_fps_mode_defaults_off_and_helpers_work() {
        assert_eq!(NativeFpsMode::default(), NativeFpsMode::Off);
        assert_eq!(
            NativeFpsMode::ALL,
            [
                NativeFpsMode::Off,
                NativeFpsMode::Fps30,
                NativeFpsMode::Fps60SafeCutscenes,
                NativeFpsMode::Fps60All,
            ]
        );
        assert!(!NativeFpsMode::Off.is_enabled());
        assert!(NativeFpsMode::Fps30.is_enabled());
        assert!(NativeFpsMode::Fps60SafeCutscenes.is_enabled());
        assert!(NativeFpsMode::Fps60All.is_enabled());
        assert_eq!(NativeFpsMode::Off.label(), "Off (Stock / Addon)");
        assert_eq!(NativeFpsMode::Off.short_label(), "Off");
        assert_eq!(NativeFpsMode::Fps30.label(), "30 FPS");
        assert_eq!(NativeFpsMode::Fps30.short_label(), "30 FPS");
        assert_eq!(
            NativeFpsMode::Fps60SafeCutscenes.label(),
            "60 FPS (Safe Cutscenes)"
        );
        assert_eq!(NativeFpsMode::Fps60SafeCutscenes.short_label(), "60 Safe");
        assert_eq!(NativeFpsMode::Fps60All.label(), "60 FPS (Always)");
        assert_eq!(NativeFpsMode::Fps60All.short_label(), "60 All");

        for mode in NativeFpsMode::ALL {
            let json = serde_json::to_string(&mode).unwrap();
            let decoded: NativeFpsMode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn aniso_mode_defaults_off_and_levels_match() {
        assert_eq!(AnisoMode::default(), AnisoMode::Off);
        assert_eq!(AnisoMode::ALL, [AnisoMode::Off, AnisoMode::X8, AnisoMode::X16]);
        assert_eq!(AnisoMode::Off.level(), 0);
        assert_eq!(AnisoMode::X8.level(), 8);
        assert_eq!(AnisoMode::X16.level(), 16);
        assert_eq!(AnisoMode::Off.label(), "Off");
        assert_eq!(AnisoMode::X8.label(), "8x");
        assert_eq!(AnisoMode::X16.label(), "16x");

        for mode in AnisoMode::ALL {
            let json = serde_json::to_string(&mode).unwrap();
            let decoded: AnisoMode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn launch_spec_and_retail_auth_backward_compatible_json_defaults() {
        let legacy_launch_json = r#"{
            "account_id": "acct-legacy",
            "display_name": "Legacy",
            "target": { "kind": "retail", "region": "us" },
            "hook": "vanilla",
            "wrapper": "dxvk_d3d8",
            "eco": { "kind": "full" },
            "auto_login_slot": null,
            "prevent_idle_priority": true,
            "block_unfocused_pad": false,
            "virtual_config": {
                "ffxi_dir": "C:\\FFXI",
                "pol_dir": "C:\\POL",
                "dwords": {},
                "pad_mode": null,
                "pad_sin": null,
                "pad_ex_sin": null,
                "pad_guid_hex": null
            },
            "retail_auth": {
                "pol_id": "ABCD1234",
                "pol_password": "pw",
                "se_id": "se",
                "se_password": "sepw"
            }
        }"#;
        let mut spec: LaunchSpec = serde_json::from_str(legacy_launch_json).unwrap();
        assert_eq!(spec.native_fps, NativeFpsMode::Off);
        assert_eq!(spec.anisotropic_filtering, AnisoMode::Off);
        assert!(!spec.ultrawide_aspect);
        assert!(spec.zero_dsp_mute);
        assert!(spec.crash_minidumps);
        assert_eq!(spec.crash_dir, None);
        assert!(spec.start_game_immediately);
        assert!(!spec.keep_signed_in);
        assert_eq!(spec.private_session, None);
        let auth = spec.retail_auth.as_ref().unwrap();
        assert!(!auth.defer_sqex_auth);
        assert!(!auth.requires_otp);
        assert_eq!(auth.initial_otp, None);

        // Verify LaunchSpec round-trips with Some(PrivateSessionSpec) and zeroize_secrets scrubs both.
        spec.private_session = Some(PrivateSessionSpec {
            account_id: 31337,
            session_hash: [0x5C; 16],
            resolved_server_ip: [203, 0, 113, 10],
            local_view_port: 54901,
            hairpin: true,
            view_proxy_token: Some("11223344556677889900aabbccddeeff".into()),
        });
        let encoded = serde_json::to_string(&spec).unwrap();
        let mut decoded: LaunchSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, spec);
        decoded.zeroize_secrets();
        assert!(decoded.retail_auth.as_ref().unwrap().pol_password.is_empty());
        assert_eq!(
            decoded.private_session.as_ref().unwrap().session_hash,
            [0u8; 16]
        );
        assert!(
            decoded
                .private_session
                .as_ref()
                .unwrap()
                .view_proxy_token
                .is_none()
        );
    }
}
