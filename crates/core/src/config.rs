use crate::hotkeys::HotkeyBindings;
use crystal_ipc::{
    AnisoMode, AssetPoolSize, EcoMode, EcoPolicy, GraphicsWrapper, HookLayer, LaunchSpec,
    NativeFpsMode, Region, RetailAuthSpec, ServerTarget, VirtualGameConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

/// FFXI installation entry (supports side-by-side Retail US/EU/JP and private servers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installation {
    pub id: String,
    pub name: String,
    pub region: Region,
    pub ffxi_dir: String,
    pub pol_dir: String,
    /// Locked true by default for Private Server installs so retail patching never corrupts pinned DATs.
    pub patch_locked: bool,
    pub wrapper: GraphicsWrapper,
    /// Linux / SteamOS optional Wine/Proton prefix path and runner override.
    pub wine_prefix: Option<String>,
    pub proton_path: Option<String>,
}

/// Saved selection group ("Main Party", "6-Box", "Craft Mules") for 1-click multibox picking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountGroup {
    pub id: String,
    pub name: String,
    pub account_ids: Vec<String>,
}

/// User account / character launch profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProfile {
    pub id: String,
    pub name: String,
    pub pol_id: String,
    pub install_id: String,
    pub target: ServerTarget,
    pub hook: HookLayer,
    pub eco: EcoMode,
    pub checked: bool,
    pub auto_login_slot: Option<u8>,
    /// Per-account PlayOnline pre-sign-in override (`None` inherits `settings.pre_sign_in`,
    /// `Some(false)` disables auto sign-in for shared accounts, `Some(true)` opts in individually).
    #[serde(default)]
    pub pre_sign_in: Option<bool>,
    pub prevent_idle_priority: bool,
    pub block_unfocused_pad: bool,
    pub playtime_secs: u64,
    #[serde(default)]
    pub sessions_count: u32,
    #[serde(default)]
    pub last_played: Option<String>,
    #[serde(default)]
    pub mute_in_background: bool,
    pub virtual_config: VirtualGameConfig,
    #[serde(default)]
    pub windower_profile: Option<String>,
    #[serde(default)]
    pub windower_path: Option<String>,
    #[serde(default)]
    pub ashita_ini: Option<String>,
    #[serde(default)]
    pub portrait: Option<String>,
    /// Optional per-account override for FFXI's internal Class-0 asset memory pool (`None` inherits `settings.asset_pool`).
    #[serde(default)]
    pub asset_pool: Option<AssetPoolSize>,
}

/// Verified FFXI virtual registry DWORD defaults applied when not explicitly overridden in
/// `crystal.toml`, avoiding installer-seeded 640x480 fullscreen + WMV opening-movie defaults.
pub const MANAGED_FFXI_DWORD_DEFAULTS: &[(&str, u32)] = &[
    ("0000", 6),    // Mip mapping level (0=Off, 1..=6=Levels 1..6)
    ("0001", 1920), // Overlay / window width
    ("0002", 1080), // Overlay / window height
    ("0003", 2048), // Background 3D width
    ("0004", 2048), // Background 3D height
    ("0007", 1),    // Sound enabled
    ("0011", 2),    // Environment animation: Smooth
    ("0017", 1),    // Bump mapping ON
    ("0018", 2),    // Texture compression: Uncompressed
    ("0019", 1),    // On-screen maps: Uncompressed
    ("0021", 1),    // Hardware mouse cursor ON
    ("0022", 0),    // Opening movie: Skip (1=Play, 0=Skip)
    ("0023", 0),    // Simplified character creation: Off
    ("0028", 0),    // Gamma base: 0.0f IEEE-754 bits
    ("0029", 20),   // Maximum sounds (12..=20)
    ("0034", 3),    // Window mode: Borderless fullscreen (0=Fullscreen, 1=Windowed, 3=Borderless)
    ("0035", 1),    // Play sound in background: On
    ("0036", 2),    // Font type: High quality
    ("0037", 0),    // Menu resolution width: Auto (match overlay)
    ("0038", 0),    // Menu resolution height: Auto (match overlay)
    ("0040", 0),    // Graphics stabilization: Off
    ("0043", 1),    // Screenshots: Save at display resolution
    ("0044", 1),    // Keep aspect ratio: On
];

/// Graphics & Display FFXI virtual registry DWORD keys managed by Crystal Launcher.
pub const GRAPHICS_FFXI_DWORD_KEYS: &[&str] = &[
    "0000", "0001", "0002", "0003", "0004", "0011", "0017", "0018", "0019", "0028", "0034",
    "0037", "0038", "0040", "0044",
];

/// Sound & Interface FFXI virtual registry DWORD keys managed by Crystal Launcher.
pub const SOUND_FFXI_DWORD_KEYS: &[&str] = &[
    "0007", "0021", "0022", "0023", "0029", "0035", "0036", "0043",
];

/// Returns `true` if `key` is one of Crystal's 23 managed FFXI DWORD registry keys.
pub fn is_managed_ffxi_dword(key: &str) -> bool {
    MANAGED_FFXI_DWORD_DEFAULTS.iter().any(|&(k, _)| k == key)
}

/// Returns Crystal's stock managed default DWORD for `key`, if managed.
pub fn stock_managed_ffxi_dword(key: &str) -> Option<u32> {
    MANAGED_FFXI_DWORD_DEFAULTS
        .iter()
        .find(|&&(k, _)| k == key)
        .map(|&(_, v)| v)
}

/// Normalize legacy integer gamma steps (`1..=10`) in DWORD `"0028"` to IEEE-754 `f32::to_bits()`.
pub(crate) fn normalize_ffxi_dword(key: &str, raw: u32) -> u32 {
    if key == "0028" && (1..=10).contains(&raw) {
        if raw == 5 {
            0
        } else {
            ((raw as f32 - 5.0) * 0.2).to_bits()
        }
    } else {
        raw
    }
}

impl AccountProfile {
    /// Set a per-account virtual registry DWORD override, pruning the entry whenever `value`
    /// matches `Self::global_dword_default(key, settings)` so accounts continue inheriting future
    /// Global Default changes instead of holding hidden pinned copies.
    pub fn set_dword_override(&mut self, key: &str, value: u32, settings: &AppSettings) {
        let norm = normalize_ffxi_dword(key, value);
        if Self::global_dword_default(key, settings) == Some(norm) {
            self.virtual_config.dwords.remove(key);
        } else {
            self.virtual_config.dwords.insert(key.to_string(), norm);
        }
    }

    /// Reset per-account Display & Image Quality virtual registry settings back to Crystal's
    /// recommended stock defaults without altering Sound & Interface settings, pruning entries
    /// that match `settings` so accounts never retain hidden pinned overrides.
    pub fn reset_graphics_defaults_for(&mut self, settings: &AppSettings) {
        for &(key, val) in MANAGED_FFXI_DWORD_DEFAULTS {
            if GRAPHICS_FFXI_DWORD_KEYS.contains(&key) {
                self.set_dword_override(key, val, settings);
            }
        }
        for key in ["0020", "0030", "0031"] {
            self.virtual_config.dwords.remove(key);
        }
    }

    /// Reset per-account Display & Image Quality virtual registry settings against stock global
    /// defaults (clearing all managed graphics overrides and legacy mis-mapped keys).
    pub fn reset_graphics_defaults(&mut self) {
        self.reset_graphics_defaults_for(&AppSettings::default());
    }

    /// Reset per-account Sound & Interface virtual registry settings back to Crystal's
    /// recommended stock defaults without altering graphics settings or `mute_in_background`,
    /// pruning entries that match `settings`.
    pub fn reset_sound_and_interface_defaults_for(&mut self, settings: &AppSettings) {
        for &(key, val) in MANAGED_FFXI_DWORD_DEFAULTS {
            if SOUND_FFXI_DWORD_KEYS.contains(&key) {
                self.set_dword_override(key, val, settings);
            }
        }
    }

    /// Reset per-account Sound & Interface virtual registry settings against stock global
    /// defaults without altering Display / Image Quality graphics settings or `mute_in_background`.
    pub fn reset_sound_and_interface_defaults(&mut self) {
        self.reset_sound_and_interface_defaults_for(&AppSettings::default());
    }

    /// Effective global DWORD default for `key`, layering `MANAGED_FFXI_DWORD_DEFAULTS` ->
    /// `settings.default_ffxi_dwords` (pairing `"0004"` with `"0003"` and normalizing gamma `"0028"`).
    pub fn global_dword_default(key: &str, settings: &AppSettings) -> Option<u32> {
        if let Some(&val) = settings.default_ffxi_dwords.get(key) {
            return Some(normalize_ffxi_dword(key, val));
        }
        if key == "0004"
            && let Some(&bg_w) = settings.default_ffxi_dwords.get("0003")
        {
            return Some(bg_w);
        }
        stock_managed_ffxi_dword(key)
    }

    /// Complete effective FFXI DWORD map for this account:
    /// `MANAGED_FFXI_DWORD_DEFAULTS` -> `settings.default_ffxi_dwords` -> `self.virtual_config.dwords`.
    pub fn effective_dwords(&self, settings: &AppSettings) -> BTreeMap<String, u32> {
        let mut dwords = settings.effective_global_dwords();
        for (k, &v) in &self.virtual_config.dwords {
            dwords.insert(k.clone(), normalize_ffxi_dword(k, v));
        }
        if let Some(&bg_w) = self.virtual_config.dwords.get("0003")
            && !self.virtual_config.dwords.contains_key("0004")
        {
            dwords.insert("0004".into(), bg_w);
        }
        dwords
    }

    /// Returns `true` if this account explicitly overrides `key` to a value different from
    /// the effective global default.
    pub fn is_dword_overridden(&self, key: &str, settings: &AppSettings) -> bool {
        let Some(&raw) = self.virtual_config.dwords.get(key) else {
            return false;
        };
        let norm = normalize_ffxi_dword(key, raw);
        Self::global_dword_default(key, settings) != Some(norm)
    }

    /// Sorted list of all FFXI DWORD keys where this account diverges from the global default.
    pub fn overridden_dword_keys(&self, settings: &AppSettings) -> Vec<String> {
        self.virtual_config
            .dwords
            .keys()
            .filter(|k| self.is_dword_overridden(k, settings))
            .cloned()
            .collect()
    }

    /// Returns whether this account should automatically pre-sign in to PlayOnline on startup.
    pub fn effective_pre_sign_in(&self, global_default: bool) -> bool {
        !self.target.is_private() && self.pre_sign_in.unwrap_or(global_default)
    }

    /// Returns the effective FFXI Class-0 asset pool size for this account.
    pub fn effective_asset_pool(&self, global_default: AssetPoolSize) -> AssetPoolSize {
        self.asset_pool.unwrap_or(global_default)
    }

    /// Build the effective `VirtualGameConfig` for launch by layering
    /// `MANAGED_FFXI_DWORD_DEFAULTS` -> `settings.default_ffxi_dwords` -> `self.virtual_config.dwords`.
    pub fn effective_virtual_config(
        &self,
        install: &Installation,
        settings: &AppSettings,
    ) -> VirtualGameConfig {
        let mut virtual_config = self.virtual_config.clone();
        if virtual_config.ffxi_dir.is_empty() {
            virtual_config.ffxi_dir = install.ffxi_dir.clone();
        }
        if virtual_config.pol_dir.is_empty() {
            virtual_config.pol_dir = install.pol_dir.clone();
        }
        virtual_config.dwords = self.effective_dwords(settings);
        // Upgrade any legacy DirectInput `padsin000` preset written by earlier V2 builds,
        // and populate the verified 32-slot XInput default when `pad_mode` enables the gamepad
        // (leading flag `'1'`) without a custom `pad_sin`.
        if virtual_config
            .pad_sin
            .as_deref()
            .is_some_and(crate::gamepad::is_legacy_directinput_padsin)
            || (virtual_config
                .pad_mode
                .as_deref()
                .is_some_and(|m| m.trim_start().starts_with('1'))
                && virtual_config
                    .pad_sin
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            virtual_config.pad_sin =
                Some(crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN_STR.to_string());
        }
        virtual_config
    }

    pub fn to_launch_spec(
        &self,
        install: &Installation,
        hook_dll_path: Option<String>,
        retail_auth: Option<RetailAuthSpec>,
        settings: &AppSettings,
        crash_dir: Option<String>,
    ) -> LaunchSpec {
        let virtual_config = self.effective_virtual_config(install, settings);
        let mute_bg = self.mute_in_background || settings.mute_bg_boxes;
        LaunchSpec {
            account_id: self.id.clone(),
            display_name: self.name.clone(),
            target: self.target.clone(),
            hook: self.hook,
            hook_dll_path,
            windower_profile: self.windower_profile.clone(),
            ashita_ini: self.ashita_ini.clone(),
            wrapper: install.wrapper,
            eco: self.eco,
            eco_policy: settings.eco_policy,
            asset_pool: self.effective_asset_pool(settings.asset_pool),
            low_va_compat: settings.low_va_compat,
            native_fps: settings.native_fps,
            anisotropic_filtering: settings.anisotropic_filtering,
            ultrawide_aspect: settings.ultrawide_aspect,
            zero_dsp_mute: settings.zero_dsp_mute,
            crash_minidumps: settings.crash_minidumps,
            crash_dir,
            auto_login_slot: self.auto_login_slot,
            prevent_idle_priority: self.prevent_idle_priority,
            block_unfocused_pad: self.block_unfocused_pad,
            mute_in_background: mute_bg,
            start_game_immediately: true,
            keep_signed_in: false,
            virtual_config,
            retail_auth,
            private_session: None,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_backup_keep() -> u32 {
    10
}

fn default_layout_preset() -> String {
    "grid".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionProgram {
    pub path: PathBuf,
    #[serde(default)]
    pub arguments: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub language: crate::locale::UiLanguage,
    pub light_theme: bool,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(skip)]
    pub start_with_windows: bool,
    #[serde(default)]
    pub launch_companions: bool,
    #[serde(default)]
    pub companion_programs: Vec<CompanionProgram>,
    pub privacy_mode: bool,
    pub discord_rpc: bool,
    #[serde(default = "default_true")]
    pub global_hotkeys: bool,
    #[serde(default = "default_true")]
    pub controller_navigation: bool,
    #[serde(default = "default_true")]
    pub show_lookbar: bool,
    /// Pre-load `pol.exe` + `polcore.dll` and warm OS page cache locally before Play (zero network traffic).
    #[serde(default = "default_true")]
    pub warm_standby: bool,
    /// Pre-sign into PlayOnline in the background so clicking Play launches FFXI almost instantly (~0.5 s).
    #[serde(default)]
    pub pre_sign_in: bool,
    /// Retain the live PlayOnline session after FFXI exits so relaunching is immediate.
    #[serde(default)]
    pub keep_signed_in: bool,
    #[serde(default)]
    pub close_games_instantly: bool,
    #[serde(default = "default_true")]
    pub offer_relaunch: bool,
    #[serde(default)]
    pub auto_relaunch_crashes: bool,
    #[serde(default)]
    pub mute_bg_boxes: bool,
    /// Shared frame-pacing, 0-GPU redraw, cutscene/zone smart caps, hover-peek, and memory policy.
    #[serde(default)]
    pub eco_policy: EcoPolicy,
    /// Default FFXI internal Class-0 asset memory pool (`Stock` = 192 MiB, `Mb384`, `Mb512`, `Gb1`).
    #[serde(default)]
    pub asset_pool: AssetPoolSize,
    /// Reserve virtual address space `>= 0x7FFF_0000` (zero RAM cost) for signed-32-bit tools
    /// (LesserEvil, Alexandria, etc.) that fail on pointers with bit 31 set.
    #[serde(default)]
    pub low_va_compat: bool,
    /// Global default FFXI virtual registry DWORDs layered between stock defaults and per-account overrides.
    #[serde(default)]
    pub default_ffxi_dwords: BTreeMap<String, u32>,
    /// Native 60 FPS frame-rate divisor and zero-spin pacing mode (`Off` leaves stock / addon FPS untouched).
    #[serde(default)]
    pub native_fps: NativeFpsMode,
    /// 3D-only anisotropic texture filtering forced via D3D8 sampler states (`Off`, `X8`, `X16`).
    #[serde(default)]
    pub anisotropic_filtering: AnisoMode,
    /// Automatically correct FFXI's 3D aspect ratio for ultrawide monitors (`> 16:9`).
    #[serde(default)]
    pub ultrawide_aspect: bool,
    /// Pause DirectSound8 secondary buffers and sleep audio polling threads while muted in the background.
    #[serde(default = "default_true")]
    pub zero_dsp_mute: bool,
    /// Write compact rolling crash minidumps on fatal unhandled exceptions.
    #[serde(default = "default_true")]
    pub crash_minidumps: bool,
    #[serde(default = "default_true")]
    pub record_playtime: bool,
    #[serde(default = "default_true")]
    pub remember_windows: bool,
    #[serde(default = "default_true")]
    pub restore_windows_on_launch: bool,
    #[serde(default)]
    pub restore_window_size: bool,
    #[serde(default = "default_true")]
    pub backup_before_update: bool,
    #[serde(default = "default_backup_keep")]
    pub backup_keep_count: u32,
    #[serde(default = "default_layout_preset")]
    pub layout_preset: String,
    #[serde(default)]
    pub layout_monitor: Option<usize>,
    #[serde(default)]
    pub hotkeys: HotkeyBindings,
    pub ah_server: String,
    #[serde(default)]
    pub default_windower_profile: Option<String>,
    #[serde(default)]
    pub default_ashita_ini: Option<String>,
    #[serde(default)]
    pub windower_paths: Vec<String>,
    pub windower_path: Option<String>,
    pub ashita_path: Option<String>,
    #[serde(default)]
    pub installer_dir: Option<String>,
    #[serde(default)]
    pub install_prefix_dir: Option<String>,
    /// Check the Ed25519-signed release feed automatically when Crystal starts.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Automatically download and SHA-256 verify signed launcher updates in the background.
    #[serde(default)]
    pub auto_install_updates: bool,
    /// Automatically check and apply Windower 4 and Ashita v4 updates while no FFXI session is running.
    #[serde(default = "default_true")]
    pub auto_update_hooks: bool,
    /// Opt-in automatic updates for GitHub-installed addons when no game is running (pauses if new capabilities appear).
    #[serde(default)]
    pub auto_update_github_addons: bool,
    /// Prefer managing Windower 4 plugin/addon loading in `scripts/init.txt` instead of writing `<autoload>` on install.
    #[serde(default)]
    pub windower_prefer_init_txt: bool,
    /// Enable staged ReShade overlay inside the managed dgVoodoo2 wrapper folder.
    #[serde(default)]
    pub reshade_enabled: bool,
    /// Display filename of the last staged ReShade `.ini` preset.
    #[serde(default)]
    pub reshade_preset_name: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: Default::default(),
            light_theme: false,
            close_to_tray: false,
            start_with_windows: false,
            launch_companions: false,
            companion_programs: Vec::new(),
            privacy_mode: false,
            discord_rpc: false,
            global_hotkeys: true,
            controller_navigation: true,
            show_lookbar: true,
            warm_standby: true,
            pre_sign_in: false,
            keep_signed_in: false,
            close_games_instantly: false,
            offer_relaunch: true,
            auto_relaunch_crashes: false,
            mute_bg_boxes: false,
            eco_policy: EcoPolicy::default(),
            asset_pool: AssetPoolSize::Stock,
            low_va_compat: false,
            default_ffxi_dwords: BTreeMap::new(),
            native_fps: NativeFpsMode::Off,
            anisotropic_filtering: AnisoMode::Off,
            ultrawide_aspect: false,
            zero_dsp_mute: true,
            crash_minidumps: true,
            record_playtime: true,
            remember_windows: true,
            restore_windows_on_launch: true,
            restore_window_size: false,
            backup_before_update: true,
            backup_keep_count: 10,
            layout_preset: "grid".into(),
            layout_monitor: None,
            hotkeys: HotkeyBindings::default(),
            ah_server: "Asura".into(),
            default_windower_profile: None,
            default_ashita_ini: None,
            windower_paths: Vec::new(),
            windower_path: None,
            ashita_path: None,
            installer_dir: None,
            install_prefix_dir: None,
            auto_check_updates: true,
            auto_install_updates: false,
            auto_update_hooks: true,
            auto_update_github_addons: false,
            windower_prefer_init_txt: false,
            reshade_enabled: false,
            reshade_preset_name: None,
        }
    }
}

impl AppSettings {
    /// Complete effective global FFXI DWORD defaults (`MANAGED_FFXI_DWORD_DEFAULTS` layered with
    /// `self.default_ffxi_dwords`, pairing `"0004"` with `"0003"` and normalizing gamma `"0028"`).
    pub fn effective_global_dwords(&self) -> BTreeMap<String, u32> {
        let mut dwords: BTreeMap<String, u32> = MANAGED_FFXI_DWORD_DEFAULTS
            .iter()
            .map(|&(k, v)| (k.to_string(), v))
            .collect();
        for (k, &v) in &self.default_ffxi_dwords {
            dwords.insert(k.clone(), normalize_ffxi_dword(k, v));
        }
        if let Some(&bg_w) = self.default_ffxi_dwords.get("0003")
            && !self.default_ffxi_dwords.contains_key("0004")
        {
            dwords.insert("0004".into(), bg_w);
        }
        dwords
    }
}

/// Complete persisted launcher state stored under `<data_dir>/crystal.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LauncherConfig {
    pub settings: AppSettings,
    pub installations: Vec<Installation>,
    pub accounts: Vec<AccountProfile>,
    #[serde(default)]
    pub groups: Vec<AccountGroup>,
}

impl LauncherConfig {
    pub fn load_or_default(data_dir: &Path) -> Result<Self, ConfigError> {
        let path = data_dir.join("crystal.toml");
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), ConfigError> {
        let path = data_dir.join("crystal.toml");
        let text = toml::to_string_pretty(self)?;
        crate::util::write_private_atomic(&path, text.as_bytes())?;
        Ok(())
    }

    /// Resolve default platform data directory (`--data-dir` always overrides this).
    pub fn default_data_dir() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            if let Ok(local) = std::env::var("LOCALAPPDATA")
                && !local.is_empty()
            {
                return PathBuf::from(local).join("Crystal Launcher");
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                return PathBuf::from(xdg).join("crystal-launcher");
            }
            if let Ok(home) = std::env::var("HOME")
                && !home.is_empty()
            {
                return PathBuf::from(home).join(".config").join("crystal-launcher");
            }
        }
        PathBuf::from(".crystal-data")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_launch_spec_applies_re_verified_ffxi_defaults_and_preserves_overrides() {
        let inst = Installation {
            id: "retail-us".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: r"C:\FFXI".into(),
            pol_dir: r"C:\POL".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let mut acc = AccountProfile {
            id: "acct-1".into(),
            name: "Main".into(),
            pol_id: "ABCD1234".into(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: true,
            auto_login_slot: Some(1),
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: true,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            windower_path: None,
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        };
        // Explicit user overrides + legacy raw gamma step + unpaired `0003`
        acc.virtual_config.dwords.insert("0003".into(), 4096);
        acc.virtual_config.dwords.insert("0028".into(), 5);
        acc.virtual_config.dwords.insert("0034".into(), 1);

        let settings = AppSettings {
            asset_pool: AssetPoolSize::Gb1,
            native_fps: NativeFpsMode::Fps60SafeCutscenes,
            anisotropic_filtering: AnisoMode::X16,
            ultrawide_aspect: true,
            zero_dsp_mute: true,
            crash_minidumps: true,
            ..AppSettings::default()
        };
        let spec = acc.to_launch_spec(
            &inst,
            None,
            None,
            &settings,
            Some(r"C:\Crystal\crashes".into()),
        );
        assert_eq!(spec.asset_pool, AssetPoolSize::Gb1);
        assert_eq!(spec.native_fps, NativeFpsMode::Fps60SafeCutscenes);
        assert_eq!(spec.anisotropic_filtering, AnisoMode::X16);
        assert!(spec.ultrawide_aspect);
        assert!(spec.zero_dsp_mute);
        assert!(spec.crash_minidumps);
        assert_eq!(spec.crash_dir.as_deref(), Some(r"C:\Crystal\crashes"));
        let d = &spec.virtual_config.dwords;
        assert_eq!(d.get("0000"), Some(&6)); // Mip mapping Level 6 (0=Off, 1..=6)
        assert_eq!(d.get("0001"), Some(&1920));
        assert_eq!(d.get("0002"), Some(&1080));
        assert_eq!(d.get("0003"), Some(&4096));
        assert_eq!(d.get("0004"), Some(&4096)); // Paired automatically with `0003`
        assert_eq!(d.get("0011"), Some(&2)); // Env anim Smooth
        assert_eq!(d.get("0017"), Some(&1)); // Bump mapping ON
        assert_eq!(d.get("0018"), Some(&2)); // Texture compression Uncompressed
        assert_eq!(d.get("0019"), Some(&1)); // Map compression Uncompressed
        assert_eq!(d.get("0021"), Some(&1)); // Hardware mouse cursor ON
        assert_eq!(d.get("0022"), Some(&0)); // Opening movie skipped
        assert_eq!(d.get("0023"), Some(&0)); // Simplified char creation Off
        assert_eq!(d.get("0028"), Some(&0)); // Legacy step 5 -> 0.0f IEEE-754 bits
        assert_eq!(d.get("0034"), Some(&1)); // Preserves user's Windowed override (3=Borderless, 1=Windowed)
        assert_eq!(d.get("0035"), Some(&1)); // Keeps DirectSound active for live Core Audio background mute
        assert!(spec.mute_in_background);
        assert_eq!(d.get("0036"), Some(&2)); // Font type untouched (High quality)
        assert_eq!(d.get("0040"), Some(&0)); // Graphics stabilization Off
        assert_eq!(d.get("0043"), Some(&1)); // Screenshots at display resolution
        assert_eq!(d.get("0044"), Some(&1)); // Keep aspect ratio On
        assert_eq!(d.get("0031"), None); // Never corrupts FFXI internal constant
    }

    #[test]
    fn app_settings_defaults_reshade_disabled_on_new_and_missing_toml_key() {
        assert!(!AppSettings::default().reshade_enabled);
        let minimal = r#"
light_theme = false
privacy_mode = false
discord_rpc = false
ah_server = "Asura"
"#;
        let parsed: AppSettings = toml::from_str(minimal).unwrap();
        assert!(!parsed.reshade_enabled);
        assert_eq!(parsed.eco_policy, EcoPolicy::default());
        assert_eq!(parsed.eco_policy.zero_gpu_peek_x10, 10);
        assert_eq!(parsed.eco_policy.zone_fps_cap, Some(60));
        assert!(parsed.eco_policy.uncap_cutscenes);
        assert!(parsed.eco_policy.hover_to_peek);
        assert!(parsed.eco_policy.trim_ghost_memory);
        assert_eq!(parsed.asset_pool, AssetPoolSize::Stock);
    }

    #[test]
    fn to_launch_spec_populates_default_padsin_when_padmode_enabled_without_padsin() {
        let inst = Installation {
            id: "retail-us".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: "/tmp/ffxi".into(),
            pol_dir: "/tmp/pol".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let mut acc = AccountProfile {
            id: "acct-pad".into(),
            name: "PadBox".into(),
            pol_id: "ABCD1234".into(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: true,
            auto_login_slot: None,
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: true,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig {
                pad_mode: Some("1,1,0,0,1,0".into()),
                pad_sin: None,
                ..Default::default()
            },
            windower_profile: None,
            windower_path: None,
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        };
        let spec = acc.to_launch_spec(&inst, None, None, &AppSettings::default(), None);
        assert_eq!(
            spec.virtual_config.pad_sin.as_deref(),
            Some(crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN_STR)
        );

        // Legacy mis-mapped DirectInput `padsin000` string from early V2 builds upgrades transparently.
        acc.virtual_config.pad_sin = Some(crate::gamepad::LEGACY_DIRECTINPUT_PADSIN.into());
        let upgraded = acc.to_launch_spec(&inst, None, None, &AppSettings::default(), None);
        assert_eq!(
            upgraded.virtual_config.pad_sin.as_deref(),
            Some(crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN_STR)
        );

        // Custom user `pad_sin` is preserved intact.
        let custom_sin = "8,9,13,12,10,3,1,0,2,15,-1,-1,14,-33,-33,32,32,-36,-36,35,35,6,7,5,4,11,-1,-1,-1,-1,-1,-1";
        acc.virtual_config.pad_sin = Some(custom_sin.into());
        let preserved = acc.to_launch_spec(&inst, None, None, &AppSettings::default(), None);
        assert_eq!(preserved.virtual_config.pad_sin.as_deref(), Some(custom_sin));

        // Reset sound & interface defaults preserves custom graphics resolution AND mute_in_background,
        // restoring stock effective sound defaults while pruning redundant matching overrides.
        acc.virtual_config.dwords.insert("0001".into(), 2560);
        acc.virtual_config.dwords.insert("0007".into(), 0);
        acc.virtual_config.dwords.insert("0029".into(), 12);
        acc.mute_in_background = true;
        acc.reset_sound_and_interface_defaults();
        assert!(acc.mute_in_background);
        let eff = acc.effective_dwords(&AppSettings::default());
        assert_eq!(eff.get("0007"), Some(&1));
        assert_eq!(eff.get("0029"), Some(&20));
        assert_eq!(acc.virtual_config.dwords.get("0007"), None);
        assert_eq!(acc.virtual_config.dwords.get("0029"), None);
        assert_eq!(acc.virtual_config.dwords.get("0001"), Some(&2560));
    }

    #[test]
    fn eco_policy_zone_fps_cap_disabled_persists_across_toml_save_load() {
        let mut cfg = LauncherConfig::default();
        assert_eq!(cfg.settings.eco_policy.zone_fps_cap, Some(60));
        assert!(cfg.settings.auto_update_hooks);

        cfg.settings.eco_policy.zone_fps_cap = None;
        cfg.settings.hotkeys.cycle_next = None;
        cfg.settings.hotkeys.auto_tile = None;
        let toml_text = toml::to_string_pretty(&cfg).unwrap();
        let reloaded: LauncherConfig = toml::from_str(&toml_text).unwrap();
        assert_eq!(
            reloaded.settings.eco_policy.zone_fps_cap, None,
            "zone_fps_cap = None must persist as 0 in TOML instead of reverting to Some(60)"
        );
        assert_eq!(
            reloaded.settings.hotkeys.cycle_next, None,
            "cleared global hotkey must stay None after full LauncherConfig TOML roundtrip"
        );
        assert_eq!(reloaded.settings.hotkeys.auto_tile, None);
        assert!(reloaded.settings.hotkeys.cycle_prev.is_some());
        assert!(reloaded.settings.hotkeys.toggle_eco.is_some());
    }

    #[test]
    fn app_settings_native_engine_defaults_and_toml_roundtrip() {
        let defaults = AppSettings::default();
        assert_eq!(defaults.native_fps, NativeFpsMode::Off);
        assert_eq!(defaults.anisotropic_filtering, AnisoMode::Off);
        assert!(!defaults.ultrawide_aspect);
        assert!(defaults.zero_dsp_mute);
        assert!(defaults.crash_minidumps);

        let minimal = r#"
light_theme = false
privacy_mode = false
discord_rpc = false
ah_server = "Asura"
"#;
        let parsed: AppSettings = toml::from_str(minimal).unwrap();
        assert_eq!(parsed.native_fps, NativeFpsMode::Off);
        assert_eq!(parsed.anisotropic_filtering, AnisoMode::Off);
        assert!(!parsed.ultrawide_aspect);
        assert!(parsed.zero_dsp_mute);
        assert!(parsed.crash_minidumps);

        let mut cfg = LauncherConfig::default();
        cfg.settings.native_fps = NativeFpsMode::Fps60SafeCutscenes;
        cfg.settings.anisotropic_filtering = AnisoMode::X8;
        cfg.settings.ultrawide_aspect = true;
        cfg.settings.zero_dsp_mute = false;
        cfg.settings.crash_minidumps = false;
        let toml_text = toml::to_string_pretty(&cfg).unwrap();
        let reloaded: LauncherConfig = toml::from_str(&toml_text).unwrap();
        assert_eq!(
            reloaded.settings.native_fps,
            NativeFpsMode::Fps60SafeCutscenes
        );
        assert_eq!(reloaded.settings.anisotropic_filtering, AnisoMode::X8);
        assert!(reloaded.settings.ultrawide_aspect);
        assert!(!reloaded.settings.zero_dsp_mute);
        assert!(!reloaded.settings.crash_minidumps);
    }

    #[test]
    fn global_ffxi_dwords_layer_under_account_overrides_and_wire_low_va_compat() {
        let inst = Installation {
            id: "retail-us".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: r"C:\FFXI".into(),
            pol_dir: r"C:\POL".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DgVoodoo2,
            wine_prefix: None,
            proton_path: None,
        };
        let mut settings = AppSettings {
            low_va_compat: true,
            windower_prefer_init_txt: true,
            ..AppSettings::default()
        };
        settings.default_ffxi_dwords.insert("0001".into(), 2560);
        settings.default_ffxi_dwords.insert("0002".into(), 1440);
        settings.default_ffxi_dwords.insert("0003".into(), 4096);
        settings.default_ffxi_dwords.insert("0029".into(), 16);

        let mut acc = AccountProfile {
            id: "acct-1".into(),
            name: "Main".into(),
            pol_id: "ABCD1234".into(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: true,
            auto_login_slot: Some(1),
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: true,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            windower_path: None,
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        };
        // Account with empty virtual_config.dwords inherits all global defaults cleanly.
        assert_eq!(AccountProfile::global_dword_default("0001", &settings), Some(2560));
        assert_eq!(AccountProfile::global_dword_default("0004", &settings), Some(4096));
        assert_eq!(AccountProfile::global_dword_default("0000", &settings), Some(6));
        assert!(acc.overridden_dword_keys(&settings).is_empty());

        // Per-account override beats global default, while equal value is not flagged overridden.
        acc.virtual_config.dwords.insert("0001".into(), 3440);
        acc.virtual_config.dwords.insert("0002".into(), 1440);
        assert!(acc.is_dword_overridden("0001", &settings));
        assert!(!acc.is_dword_overridden("0002", &settings));
        assert_eq!(acc.overridden_dword_keys(&settings), vec!["0001".to_string()]);

        let spec = acc.to_launch_spec(&inst, None, None, &settings, None);
        assert!(spec.low_va_compat);
        assert_eq!(spec.virtual_config.dwords.get("0001"), Some(&3440));
        assert_eq!(spec.virtual_config.dwords.get("0002"), Some(&1440));
        assert_eq!(spec.virtual_config.dwords.get("0003"), Some(&4096));
        assert_eq!(spec.virtual_config.dwords.get("0004"), Some(&4096));
        assert_eq!(spec.virtual_config.dwords.get("0029"), Some(&16));
        assert_eq!(spec.virtual_config.dwords.get("0000"), Some(&6));

        // Backward compatibility: missing new keys in legacy TOML deserialize to clean defaults.
        let minimal = "light_theme = false\nprivacy_mode = false\ndiscord_rpc = false\nah_server = \"Asura\"\n";
        let legacy: AppSettings = toml::from_str(minimal).unwrap();
        assert!(!legacy.low_va_compat);
        assert!(legacy.default_ffxi_dwords.is_empty());
        assert!(!legacy.windower_prefer_init_txt);
    }
}
