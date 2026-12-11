//! Crystal Launcher 1.2.x JSON config schemas, hotkey/gamepad chord parsers, and HKLM reader.

use crate::gamepad::{
    PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_GUIDE,
    PAD_LB, PAD_LT, PAD_LTHUMB, PAD_RB, PAD_RT, PAD_RTHUMB, PAD_START, PAD_X, PAD_Y,
};
use crate::hotkeys::{
    key_name_to_vk, HotkeyBindings, KeyBinding, PadBinding, MOD_MASK_ALT, MOD_MASK_CTRL,
    MOD_MASK_SHIFT, MOD_MASK_WIN,
};
use crystal_ipc::{HookLayer, Region, VirtualGameConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn default_true() -> bool {
    true
}

pub(super) fn default_slot_one() -> u8 {
    1
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1Group {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) keys: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1AutoLogin {
    #[serde(default)]
    pub(super) enabled: bool,
    #[serde(default = "default_slot_one")]
    pub(super) character_slot: u8,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1ReshadePrefs {
    #[serde(default)]
    pub(super) enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1OpenProgram {
    #[serde(default)]
    pub(super) path: String,
    #[serde(default)]
    pub(super) args: String,
    #[serde(default = "default_true")]
    pub(super) enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1Settings {
    pub(super) install_path: Option<String>,
    pub(super) light_theme: Option<bool>,
    pub(super) installer_path: Option<String>,
    pub(super) installer_selected: Option<bool>,
    pub(super) selected_accounts: Option<BTreeSet<String>>,
    #[serde(default)]
    pub(super) account_order: Vec<String>,
    #[serde(default)]
    pub(super) account_groups: Vec<CrystalV1Group>,
    pub(super) launch_with: Option<String>,
    pub(super) windower_path: Option<String>,
    pub(super) ashita_path: Option<String>,
    pub(super) ashita_boot_ini: Option<String>,
    pub(super) windower_profile: Option<String>,
    #[serde(default)]
    pub(super) account_installs: HashMap<String, String>,
    #[serde(default, rename = "account_startup_signin")]
    pub(super) legacy_startup_signin: BTreeSet<String>,
    #[serde(default)]
    pub(super) account_auto_login: HashMap<String, CrystalV1AutoLogin>,
    #[serde(default)]
    pub(super) account_otp: BTreeSet<String>,
    #[serde(default)]
    pub(super) account_no_otp: BTreeSet<String>,
    pub(super) auto_sign_in: Option<bool>,
    pub(super) sign_in_after_game: Option<bool>,
    pub(super) close_games_instantly: Option<bool>,
    pub(super) language: Option<String>,
    pub(super) privacy: Option<bool>,
    pub(super) dgvoodoo: Option<bool>,
    pub(super) reshade: Option<CrystalV1ReshadePrefs>,
    pub(super) launcher_auto_updates: Option<bool>,
    pub(super) launcher_auto_restart: Option<bool>,
    pub(super) controller_navigation: Option<bool>,
    pub(super) item_search: Option<bool>,
    pub(super) close_to_tray: Option<bool>,
    pub(super) start_with_windows: Option<bool>,
    #[serde(default)]
    pub(super) open_with_game: Vec<CrystalV1OpenProgram>,
    pub(super) ah_server: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1Rect {
    #[serde(default)]
    pub(super) x: i32,
    #[serde(default)]
    pub(super) y: i32,
    #[serde(default)]
    pub(super) w: i32,
    #[serde(default)]
    pub(super) h: i32,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1SavedLayout {
    #[serde(default)]
    pub(super) rect: V1Rect,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1StartLayout {
    #[serde(default)]
    pub(super) client: (i32, i32),
    #[serde(default)]
    pub(super) mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1LayoutsSection {
    pub(super) remember: Option<bool>,
    pub(super) restore: Option<bool>,
    pub(super) launch_at_saved_size: Option<bool>,
    #[serde(default)]
    pub(super) saved: BTreeMap<String, V1SavedLayout>,
    #[serde(default)]
    pub(super) start: BTreeMap<String, V1StartLayout>,
}

#[derive(Debug, Default)]
pub(super) struct V1HotkeysSection {
    pub(super) present: bool,
    pub(super) cycle: Option<String>,
    pub(super) cycle_back: Option<String>,
    pub(super) accounts: BTreeMap<String, String>,
    pub(super) pad_cycle: Option<String>,
    pub(super) pad_cycle_back: Option<String>,
    pub(super) pad_accounts: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1RecoverySection {
    pub(super) offer: Option<bool>,
    pub(super) auto_relaunch: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1BackupsSection {
    pub(super) keep: Option<u32>,
    pub(super) before_update: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1PerfClient {
    #[serde(default)]
    pub(super) mute_in_background: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1PerfSection {
    #[serde(default)]
    pub(super) accounts: BTreeMap<String, V1PerfClient>,
    pub(super) mute_background: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct V1PlaytimeSection {
    pub(super) discord: Option<bool>,
    pub(super) record: Option<bool>,
}

#[derive(Debug, Default)]
pub(super) struct CrystalV1Features {
    pub(super) layouts: V1LayoutsSection,
    pub(super) hotkeys: V1HotkeysSection,
    pub(super) recovery: V1RecoverySection,
    pub(super) backups: V1BackupsSection,
    pub(super) perf: V1PerfSection,
    pub(super) playtime: V1PlaytimeSection,
    pub(super) no_default_hotkeys: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1PlaytimeEntry {
    #[serde(default)]
    pub(super) total_secs: u64,
    #[serde(default)]
    pub(super) sessions: u64,
    #[serde(default)]
    pub(super) last_played: u64,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CrystalV1PlaytimeFile {
    #[serde(default)]
    pub(super) clients: BTreeMap<String, CrystalV1PlaytimeEntry>,
}

pub(super) fn parse_v1_features(root: Option<&serde_json::Value>) -> CrystalV1Features {
    let Some(obj) = root.and_then(serde_json::Value::as_object) else {
        return CrystalV1Features::default();
    };
    let section = |key: &str| obj.get(key).cloned();
    let layouts: V1LayoutsSection = section("layouts")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let recovery: V1RecoverySection = section("recovery")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let backups: V1BackupsSection = section("backups")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let perf: V1PerfSection = section("perf")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let playtime: V1PlaytimeSection = section("playtime")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let no_default_hotkeys = obj
        .get("no_default_hotkeys")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let mut hotkeys = V1HotkeysSection::default();
    if let Some(hk) = obj.get("hotkeys").and_then(serde_json::Value::as_object) {
        hotkeys.present = true;
        let get_str = |k: &str| hk.get(k).and_then(serde_json::Value::as_str).map(str::to_string);
        hotkeys.cycle = get_str("cycle");
        hotkeys.cycle_back = get_str("cycle_back");
        hotkeys.pad_cycle = get_str("pad_cycle");
        hotkeys.pad_cycle_back = get_str("pad_cycle_back");
        for (src_key, dst) in [
            ("accounts", &mut hotkeys.accounts),
            ("pad_accounts", &mut hotkeys.pad_accounts),
        ] {
            if let Some(map) = hk.get(src_key).and_then(serde_json::Value::as_object) {
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        dst.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
    }

    CrystalV1Features {
        layouts,
        hotkeys,
        recovery,
        backups,
        perf,
        playtime,
        no_default_hotkeys,
    }
}

pub(super) fn v1_region(code: u8) -> Region {
    // Verified against Crystal Launcher 1.2.9 `retail_region.rs`: 0=US, 1=EU, 2=JP.
    match code {
        1 => Region::Eu,
        2 => Region::Jp,
        _ => Region::Us,
    }
}

pub(super) fn parse_v1_launch_with(raw: Option<&str>) -> HookLayer {
    let lower = raw.unwrap_or("").to_ascii_lowercase();
    if lower.contains("ashita") {
        HookLayer::Ashita4
    } else if lower.contains("vanilla") {
        HookLayer::Vanilla
    } else {
        // Crystal 1.2.9 defaults `LaunchWith` to Windower when absent/Native.
        HookLayer::Windower4
    }
}

pub(super) fn strip_win_verbatim_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

pub(super) fn split_host_port(raw: &str) -> (String, u16) {
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        return (host.to_string(), port);
    }
    (raw.to_string(), 54230)
}

pub(super) fn strip_client_slot(id: &str) -> &str {
    match id.rsplit_once('#') {
        Some((acct, slot)) if slot.parse::<u8>().is_ok_and(|s| (1..=16).contains(&s)) => acct,
        _ => id,
    }
}

pub(super) fn split_client_slot_rank(id: &str) -> (&str, u8) {
    match id.rsplit_once('#') {
        Some((acct, slot)) if slot.parse::<u8>().is_ok_and(|s| (1..=16).contains(&s)) => {
            (acct, slot.parse::<u8>().unwrap_or(99))
        }
        _ => (id, 0),
    }
}

pub(super) fn format_unix_timestamp(secs: u64) -> String {
    use chrono::{DateTime, Local};
    DateTime::from_timestamp(secs as i64, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// Parse a Crystal Launcher 1.2.9 keyboard chord string (e.g. `"Ctrl+Alt+F1"`, `"Ctrl+Num0"`).
pub fn parse_v1_hotkey(text: &str) -> Option<KeyBinding> {
    let mut mods = 0u32;
    let mut key: Option<u32> = None;
    for raw_part in text.split('+') {
        let part: String = raw_part
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        let norm = part
            .strip_prefix("numpad")
            .map_or(part.clone(), |rest| format!("num{rest}"));
        let tok = if norm.is_empty() && key == Some(u32::MAX) {
            "num+"
        } else {
            norm.as_str()
        };
        let mod_bit = match tok {
            "ctrl" | "control" => MOD_MASK_CTRL,
            "alt" => MOD_MASK_ALT,
            "shift" => MOD_MASK_SHIFT,
            "win" | "windows" => MOD_MASK_WIN,
            _ => 0,
        };
        if mod_bit != 0 {
            if key.is_some() || (mods & mod_bit) != 0 {
                return None;
            }
            mods |= mod_bit;
            continue;
        }
        if key.is_some_and(|k| k != u32::MAX) {
            return None;
        }
        if tok == "num" {
            key = Some(u32::MAX);
            continue;
        }
        key = Some(key_name_to_vk(tok)?);
    }
    let vk = key.filter(|&k| k != u32::MAX)?;
    Some(KeyBinding::new(mods, vk))
}

/// Parse a Crystal Launcher 1.2.9 controller chord string (e.g. `"Guide"`, `"LT+Back"`).
pub fn parse_v1_pad_chord(text: &str) -> Option<PadBinding> {
    let mut mask = 0u32;
    for raw_part in text.split('+') {
        let part = raw_part.trim().to_ascii_lowercase();
        let bit = match part.as_str() {
            "a" => PAD_A,
            "b" => PAD_B,
            "x" => PAD_X,
            "y" => PAD_Y,
            "lb" => PAD_LB,
            "rb" => PAD_RB,
            "lt" => PAD_LT,
            "rt" => PAD_RT,
            "back" | "view" => PAD_BACK,
            "start" | "menu" => PAD_START,
            "ls" => PAD_LTHUMB,
            "rs" => PAD_RTHUMB,
            "up" | "d-up" => PAD_DPAD_UP,
            "down" | "d-down" => PAD_DPAD_DOWN,
            "left" | "d-left" => PAD_DPAD_LEFT,
            "right" | "d-right" => PAD_DPAD_RIGHT,
            "guide" | "ps" => PAD_GUIDE,
            _ => return None,
        };
        mask |= bit;
    }
    (mask != 0).then(|| PadBinding::new(mask))
}

pub(super) fn build_v1_hotkeys(
    features: &CrystalV1Features,
    v1_key_to_v2_id: &HashMap<String, String>,
) -> Option<HotkeyBindings> {
    if !features.hotkeys.present {
        return None;
    }
    let mut bindings = HotkeyBindings::default();
    let mut cycle = features.hotkeys.cycle.as_deref().and_then(parse_v1_hotkey);
    let mut cycle_back = features
        .hotkeys
        .cycle_back
        .as_deref()
        .and_then(parse_v1_hotkey);
    // Mirror v1.2.9's one-time clearing of legacy 1.2.4 default `Ctrl+Tab` / `Ctrl+Shift+Tab`.
    if !features.no_default_hotkeys {
        if cycle.as_ref().is_some_and(|b| b.mods == MOD_MASK_CTRL && b.vk == 0x09) {
            cycle = None;
        }
        if cycle_back
            .as_ref()
            .is_some_and(|b| b.mods == (MOD_MASK_CTRL | MOD_MASK_SHIFT) && b.vk == 0x09)
        {
            cycle_back = None;
        }
    }
    bindings.cycle_next = cycle;
    bindings.cycle_prev = cycle_back;
    for (v1_key, chord) in &features.hotkeys.accounts {
        if let Some(v2_id) = v1_key_to_v2_id.get(v1_key)
            && let Some(kb) = parse_v1_hotkey(chord)
        {
            bindings.per_account.insert(v2_id.clone(), kb);
        }
    }
    bindings.pad_cycle_next = features
        .hotkeys
        .pad_cycle
        .as_deref()
        .and_then(parse_v1_pad_chord);
    bindings.pad_cycle_prev = features
        .hotkeys
        .pad_cycle_back
        .as_deref()
        .and_then(parse_v1_pad_chord);
    for (v1_key, chord) in &features.hotkeys.pad_accounts {
        if let Some(v2_id) = v1_key_to_v2_id.get(v1_key)
            && let Some(pb) = parse_v1_pad_chord(chord)
        {
            bindings.pad_per_account.insert(v2_id.clone(), pb);
        }
    }
    Some(bindings)
}

/// Parse a Win32 `padguid000` `REG_SZ` string (`"{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"` written
/// by `FFXiPadConfig.exe!StringFromGUID2`, or 32-char raw hex) into Crystal's canonical 16-byte
/// Win32 `GUID` lowercase hex (`Data1` LE + `Data2` LE + `Data3` LE + `Data4[0..8]`).
#[cfg(any(windows, test))]
pub(crate) fn parse_padguid_reg_sz(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('\0').trim();
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let lower = trimmed.to_ascii_lowercase();
        return lower.bytes().any(|b| b != b'0').then_some(lower);
    }
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let mut parts = inner.split('-');
    let (p1, p2, p3, p4, p5) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let d1 = u32::from_str_radix(p1, 16).ok()?;
    let d2 = u16::from_str_radix(p2, 16).ok()?;
    let d3 = u16::from_str_radix(p3, 16).ok()?;
    let d4_hi = u16::from_str_radix(p4, 16).ok()?;
    let d4_lo = u64::from_str_radix(p5, 16).ok()?;

    let mut guid = [0u8; 16];
    guid[0..4].copy_from_slice(&d1.to_le_bytes());
    guid[4..6].copy_from_slice(&d2.to_le_bytes());
    guid[6..8].copy_from_slice(&d3.to_le_bytes());
    guid[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    guid[10..16].copy_from_slice(&d4_lo.to_be_bytes()[2..8]);
    guid.iter()
        .any(|&b| b != 0)
        .then(|| crate::util::hex_lower(&guid))
}

/// Read existing FFXI graphics, sound, interface, and gamepad settings read-only from Windows
/// HKLM (`WOW6432Node`) so users upgrading from 1.2.9 retain their exact resolution and pad setup.
pub(super) fn read_ffxi_hklm_virtual_config(region: Region) -> VirtualGameConfig {
    #[cfg(windows)]
    {
        let subkey = match region {
            Region::Us => r"SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI",
            Region::Eu => r"SOFTWARE\PlayOnlineEU\SquareEnix\FinalFantasyXI",
            Region::Jp => r"SOFTWARE\PlayOnline\SQUARE\FinalFantasyXI",
        };
        let Some(key) = crate::winreg::HklmKey::open(subkey, true) else {
            return VirtualGameConfig::default();
        };
        let mut cfg = VirtualGameConfig::default();
        for &(name, _) in crate::config::MANAGED_FFXI_DWORD_DEFAULTS {
            if let Some(val) = key.query_dword(name) {
                cfg.dwords.insert(name.to_string(), val);
            }
        }
        cfg.screenshot_dir = key.query_string_trimmed("0042");
        cfg.pad_mode = key.query_string_trimmed("padmode000");
        cfg.pad_sin = key.query_string_trimmed("padsin000");
        cfg.pad_ex_sin = key.query_string_trimmed("padexsin000");
        cfg.pad_guid_hex = key
            .query_string_trimmed("padguid000")
            .and_then(|s| parse_padguid_reg_sz(&s))
            .or_else(|| {
                let bytes = key.query_binary("padguid000", 16)?;
                (bytes.len() == 16 && bytes.iter().any(|&b| b != 0))
                    .then(|| crate::util::hex_lower(&bytes))
            });
        cfg
    }
    #[cfg(not(windows))]
    {
        let _ = region;
        VirtualGameConfig::default()
    }
}

