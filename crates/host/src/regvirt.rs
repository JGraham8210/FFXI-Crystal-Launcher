//! In-process Registry Virtualization for FFXI & PlayOnline.
//!
//! Intercepts ANSI (`*A`), Unicode (`*W`), and legacy 3-argument (`RegOpenKeyA`/`RegOpenKeyW`)
//! registry calls for PlayOnline/FFXI keys (including multi-step opens through virtual parent
//! `HKEY` handles such as `HKLM\SOFTWARE\PlayOnlineUS` -> `InstallFolder`):
//! - `HKLM\SOFTWARE\PlayOnline[US|EU]\InstallFolder` (`0001` = FFXI dir, `1000` = POL dir)
//! - `HKLM\SOFTWARE\PlayOnline[US|EU]\SquareEnix\FinalFantasyXI` (and JP `SQUARE\FinalFantasyXI`)
//!   covering all sparse config values (`0000`..`0044`) + 4 pad keys (`padmode000`, `padsin000`,
//!   `padexsin000`, `padguid000`).

use crate::win32_util::ensure_trailing_backslash;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::win32_util::{
    contains_ignore_ascii_case, ends_with_ignore_ascii_case, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case,
};
use crystal_ipc::{Region, VirtualGameConfig};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// Synthetic HKEY sentinel space (`0x7FFF_0001..=0x7FFF_FFFE`) — never collides with real Windows handles.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const VIRTUAL_HKEY_BASE: usize = 0x7FFF_0000;
#[cfg(any(test, all(windows, target_arch = "x86")))]
const VIRTUAL_HKEY_MIN: usize = VIRTUAL_HKEY_BASE + 1;
#[cfg(any(test, all(windows, target_arch = "x86")))]
const VIRTUAL_HKEY_MAX: usize = VIRTUAL_HKEY_BASE + 0xFFFE;

/// Canonical US/EU XInput `padsin000` 32-slot string (`FFXiPadConfig.exe` `0x6EF8C8`).
/// Synthesized automatically when `padmode000` enables the controller (`'1'`) while neither
/// `VirtualRegistry` nor real HKLM defines `padsin000` (e.g. fresh Linux Wine/Proton prefixes).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const FFXI_XINPUT_DEFAULT_PADSIN_STR: &str =
    "8,9,13,12,10,0,1,3,2,15,-1,-1,14,-33,-33,32,32,-36,-36,35,35,6,7,5,4,11,-1,-1,-1,-1,-1,-1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Dword(u32),
    Sz(String),
    #[cfg(all(windows, target_arch = "x86"))]
    Binary(Vec<u8>),
}

/// Canonical virtual key bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VirtualBucket {
    InstallFolder,
    FfxiConfig,
    PolSettings,
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubkeyTarget {
    Bucket(VirtualBucket),
    /// Intermediate ancestor key (`SOFTWARE\PlayOnlineUS`, `SOFTWARE\PlayOnlineUS\SquareEnix`, etc.)
    /// opened before a relative child `RegOpenKeyEx*` call.
    ParentPrefix(String),
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[derive(Debug, Clone)]
enum OpenHandleKind {
    Bucket {
        bucket: VirtualBucket,
        subkey_norm: String,
        #[cfg(all(windows, target_arch = "x86"))]
        real_hkey: usize,
    },
    Parent {
        prefix_norm: String,
        #[cfg(all(windows, target_arch = "x86"))]
        real_hkey: usize,
    },
}

/// Format a `padguid000` hex/brace string into the exact `REG_SZ` `"{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"`
/// layout written by `FFXiPadConfig.exe!sub_40E1E0` (`StringFromGUID2`) and parsed by
/// `FFXiMain.dll!sub_10019060` (`MultiByteToWideChar` -> `CLSIDFromString`).
pub fn format_pad_guid_reg_sz(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() == 38 {
        let inner = &trimmed[1..37];
        let parts: Vec<&str> = inner.split('-').collect();
        if parts.len() == 5
            && [8, 4, 4, 4, 12]
                .into_iter()
                .zip(&parts)
                .all(|(len, p)| p.len() == len && p.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Some(format!("{{{}}}", inner.to_ascii_uppercase()));
        }
    }
    let clean: String = trimmed.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let bytes = crystal_ipc::decode_hex(&clean)?;
    if bytes.len() != 16 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1, d2, d3, bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
        bytes[15]
    ))
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
fn pad_mode_is_enabled(mode: &str) -> bool {
    mode.chars().find(|&c| c == '0' || c == '1') == Some('1')
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
fn normalize_reg_subkey(subkey: &str) -> String {
    let mut out = String::with_capacity(subkey.len());
    let mut prev_bs = false;
    for ch in subkey.trim().trim_matches(['\\', '/']).chars() {
        let mapped = if ch == '/' { '\\' } else { ch.to_ascii_lowercase() };
        if mapped == '\\' {
            if prev_bs {
                continue;
            }
            prev_bs = true;
        } else {
            prev_bs = false;
        }
        out.push(mapped);
    }
    out
}

#[derive(Debug, Default)]
pub struct VirtualRegistry {
    buckets: BTreeMap<VirtualBucket, BTreeMap<String, RegValue>>,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    open_handles: BTreeMap<usize, OpenHandleKind>,
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    next_handle: usize,
}

impl VirtualRegistry {
    pub fn from_config(region: Region, cfg: &VirtualGameConfig) -> Self {
        let mut reg = Self {
            buckets: BTreeMap::new(),
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            open_handles: BTreeMap::new(),
            #[cfg(any(test, all(windows, target_arch = "x86")))]
            next_handle: VIRTUAL_HKEY_BASE + 1,
        };

        let mut install_map = BTreeMap::new();
        if !cfg.ffxi_dir.is_empty() {
            install_map.insert(
                "0001".to_string(),
                RegValue::Sz(ensure_trailing_backslash(&cfg.ffxi_dir)),
            );
        }
        if !cfg.pol_dir.is_empty() {
            install_map.insert(
                "1000".to_string(),
                RegValue::Sz(ensure_trailing_backslash(&cfg.pol_dir)),
            );
        }
        reg.buckets.insert(VirtualBucket::InstallFolder, install_map);

        let mut ffxi_map = BTreeMap::new();
        for (k, &v) in &cfg.dwords {
            ffxi_map.insert(k.to_ascii_lowercase(), RegValue::Dword(v));
        }
        for (key, opt) in [
            ("0042", &cfg.screenshot_dir),
            ("padmode000", &cfg.pad_mode),
            ("padsin000", &cfg.pad_sin),
            ("padexsin000", &cfg.pad_ex_sin),
        ] {
            if let Some(val) = opt {
                ffxi_map.insert(key.into(), RegValue::Sz(val.clone()));
            }
        }
        if let Some(ref guid_hex) = cfg.pad_guid_hex
            && let Some(guid_sz) = format_pad_guid_reg_sz(guid_hex)
        {
            ffxi_map.insert("padguid000".into(), RegValue::Sz(guid_sz));
        }
        reg.buckets.insert(VirtualBucket::FfxiConfig, ffxi_map);

        let mut pol_map = BTreeMap::new();
        pol_map.insert(
            "pol_ucs_area_kbn".into(),
            RegValue::Sz(region.area_code().to_string()),
        );
        reg.buckets.insert(VirtualBucket::PolSettings, pol_map);

        reg
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn classify_target(subkey: &str) -> Option<SubkeyTarget> {
        let norm = normalize_reg_subkey(subkey);
        if norm.eq_ignore_ascii_case("software")
            || norm.eq_ignore_ascii_case("software\\wow6432node")
        {
            return Some(SubkeyTarget::ParentPrefix(norm));
        }
        let rest = strip_prefix_ignore_ascii_case(&norm, "software\\")?;
        let rest = strip_prefix_ignore_ascii_case(rest, "wow6432node\\").unwrap_or(rest);

        if !starts_with_ignore_ascii_case(rest, "playonline") {
            return None;
        }
        if ends_with_ignore_ascii_case(rest, "\\installfolder") {
            return Some(SubkeyTarget::Bucket(VirtualBucket::InstallFolder));
        }
        if ends_with_ignore_ascii_case(rest, "\\finalfantasyxi") {
            return Some(SubkeyTarget::Bucket(VirtualBucket::FfxiConfig));
        }
        if contains_ignore_ascii_case(rest, "\\playonlineviewer\\settings") {
            return Some(SubkeyTarget::Bucket(VirtualBucket::PolSettings));
        }
        let root_seg = rest.split('\\').next().unwrap_or("");
        if matches!(root_seg, "playonline" | "playonlineus" | "playonlineeu") {
            return Some(SubkeyTarget::ParentPrefix(norm));
        }
        None
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn is_virtual_handle(handle: usize) -> bool {
        (VIRTUAL_HKEY_MIN..=VIRTUAL_HKEY_MAX).contains(&handle)
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    fn alloc_handle(&mut self) -> Option<usize> {
        let span = VIRTUAL_HKEY_MAX - VIRTUAL_HKEY_MIN + 1;
        if self.next_handle < VIRTUAL_HKEY_MIN || self.next_handle > VIRTUAL_HKEY_MAX {
            self.next_handle = VIRTUAL_HKEY_MIN;
        }
        for _ in 0..span {
            let candidate = self.next_handle;
            self.next_handle = if candidate >= VIRTUAL_HKEY_MAX {
                VIRTUAL_HKEY_MIN
            } else {
                candidate + 1
            };
            if !self.open_handles.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Resolve a child `subkey` relative to an already-open virtual parent/bucket handle.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn resolve_relative_subkey(&self, parent_handle: usize, child_subkey: &str) -> Option<String> {
        let base = match self.open_handles.get(&parent_handle)? {
            OpenHandleKind::Bucket { subkey_norm, .. } => subkey_norm.as_str(),
            OpenHandleKind::Parent { prefix_norm, .. } => prefix_norm.as_str(),
        };
        let child_norm = normalize_reg_subkey(child_subkey);
        if child_norm.is_empty() {
            Some(base.to_string())
        } else {
            Some(format!("{base}\\{child_norm}"))
        }
    }

    #[cfg(test)]
    pub fn open(&mut self, subkey: &str) -> Option<usize> {
        self.open_with_fallback(subkey, 0)
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn open_with_fallback(&mut self, subkey: &str, _real_hkey: usize) -> Option<usize> {
        let target = Self::classify_target(subkey)?;
        let norm = normalize_reg_subkey(subkey);
        let handle = self.alloc_handle()?;
        let entry = match target {
            SubkeyTarget::Bucket(bucket) => OpenHandleKind::Bucket {
                bucket,
                subkey_norm: norm,
                #[cfg(all(windows, target_arch = "x86"))]
                real_hkey: _real_hkey,
            },
            SubkeyTarget::ParentPrefix(prefix_norm) => OpenHandleKind::Parent {
                prefix_norm,
                #[cfg(all(windows, target_arch = "x86"))]
                real_hkey: _real_hkey,
            },
        };
        self.open_handles.insert(handle, entry);
        Some(handle)
    }

    #[cfg(test)]
    pub fn close(&mut self, handle: usize) -> bool {
        self.open_handles.remove(&handle).is_some()
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub fn close_returning_real(&mut self, handle: usize) -> Option<usize> {
        self.open_handles.remove(&handle).map(|entry| match entry {
            OpenHandleKind::Bucket { real_hkey, .. } | OpenHandleKind::Parent { real_hkey, .. } => {
                real_hkey
            }
        })
    }

    #[cfg(all(windows, target_arch = "x86"))]
    pub fn handle_info(&self, handle: usize) -> Option<(Option<VirtualBucket>, usize)> {
        self.open_handles.get(&handle).map(|entry| match *entry {
            OpenHandleKind::Bucket {
                bucket, real_hkey, ..
            } => (Some(bucket), real_hkey),
            OpenHandleKind::Parent { real_hkey, .. } => (None, real_hkey),
        })
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn query(&self, handle: usize, value_name: &str) -> Option<&RegValue> {
        let OpenHandleKind::Bucket { bucket, .. } = self.open_handles.get(&handle)? else {
            return None;
        };
        let map = self.buckets.get(bucket)?;
        map.get(&value_name.to_ascii_lowercase())
    }

    /// Fallback for `VirtualBucket::FfxiConfig` when neither `VirtualRegistry` nor real HKLM
    /// defines `value_name`, including automatic `padsin000` synthesis when `padmode000` is active.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn fallback_for_ffxi(&self, value_name: &str) -> Option<RegValue> {
        if value_name.eq_ignore_ascii_case("padsin000") {
            let pad_on = self
                .buckets
                .get(&VirtualBucket::FfxiConfig)
                .and_then(|m| m.get("padmode000"))
                .is_some_and(|v| matches!(v, RegValue::Sz(s) if pad_mode_is_enabled(s)));
            if pad_on {
                return Some(RegValue::Sz(FFXI_XINPUT_DEFAULT_PADSIN_STR.to_string()));
            }
        }
        default_ffxi_fallback(value_name)
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set(&mut self, handle: usize, value_name: &str, value: RegValue) -> bool {
        let Some(OpenHandleKind::Bucket { bucket, .. }) = self.open_handles.get(&handle) else {
            return false;
        };
        let bucket = *bucket;
        self.buckets
            .entry(bucket)
            .or_default()
            .insert(value_name.to_ascii_lowercase(), value);
        true
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn set_ffxi_dword(&mut self, key: &str, val: u32) {
        self.buckets
            .entry(VirtualBucket::FfxiConfig)
            .or_default()
            .insert(key.to_ascii_lowercase(), RegValue::Dword(val));
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn get_ffxi_dword(&self, key: &str) -> Option<u32> {
        match self
            .buckets
            .get(&VirtualBucket::FfxiConfig)?
            .get(&key.to_ascii_lowercase())?
        {
            RegValue::Dword(v) => Some(*v),
            _ => None,
        }
    }

    /// Apply Windower 4 profile display settings into `VirtualBucket::FfxiConfig`, preserving
    /// Crystal's "Borderless windowed" (`0034 = 2`) when borderless is active and `0034` was `2`.
    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn sync_windower_display(
        &mut self,
        width: i32,
        height: i32,
        ui_width: i32,
        ui_height: i32,
        fullscreen: u8,
        borderless: u8,
    ) {
        for (key, val) in [
            ("0001", width),
            ("0002", height),
            ("0037", ui_width),
            ("0038", ui_height),
        ] {
            if val > 0 {
                self.set_ffxi_dword(key, val as u32);
            }
        }
        let mode_dword = if fullscreen != 0 {
            0
        } else if borderless != 0 {
            match self.get_ffxi_dword("0034") {
                Some(2) => 2,
                _ => 3,
            }
        } else {
            1
        };
        self.set_ffxi_dword("0034", mode_dword);
    }

    #[cfg(any(test, all(windows, target_arch = "x86")))]
    pub fn delete(&mut self, handle: usize, value_name: &str) -> bool {
        let Some(OpenHandleKind::Bucket { bucket, .. }) = self.open_handles.get(&handle) else {
            return false;
        };
        let bucket = *bucket;
        if let Some(map) = self.buckets.get_mut(&bucket) {
            map.remove(&value_name.to_ascii_lowercase());
            return true;
        }
        false
    }
    /// Swap only the virtual bucket values in place, preserving all live `open_handles`
    /// (including their backing `real_hkey` handles) and `next_handle` across Warm Standby
    /// and Keep-Signed-In re-initializations.
    pub fn update_from_config(&mut self, region: Region, cfg: &VirtualGameConfig) {
        let mut fresh = Self::from_config(region, cfg);
        self.buckets = std::mem::take(&mut fresh.buckets);
    }
}

#[cfg(all(windows, target_arch = "x86"))]
impl Drop for VirtualRegistry {
    fn drop(&mut self) {
        let handles = std::mem::take(&mut self.open_handles);
        for (_, entry) in handles {
            let real = match entry {
                OpenHandleKind::Bucket { real_hkey, .. }
                | OpenHandleKind::Parent { real_hkey, .. } => real_hkey,
            };
            unsafe {
                crate::regvirt_hooks::close_real_if_nonzero(real);
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) static GLOBAL_REG: OnceLock<Mutex<VirtualRegistry>> = OnceLock::new();
#[cfg(not(all(windows, target_arch = "x86")))]
static GLOBAL_REG: OnceLock<Mutex<VirtualRegistry>> = OnceLock::new();

pub fn init_virtual_registry(region: Region, cfg: &VirtualGameConfig) {
    if let Some(lock) = GLOBAL_REG.get() {
        if let Ok(mut guard) = lock.lock() {
            guard.update_from_config(region, cfg);
        }
    } else {
        let _ = GLOBAL_REG.set(Mutex::new(VirtualRegistry::from_config(region, cfg)));
    }
}

/// Synchronize Windower 4 profile display settings (`width`, `height`, `ui_width`, `ui_height`,
/// `fullscreen`, `borderless`) into `VirtualRegistry` so `FFXiMain.dll` and `Hook.dll` agree on
/// `<uiscale>`, `<windowmode>`, and resolution overrides from `settings.xml`.
#[cfg(all(windows, target_arch = "x86"))]
pub fn sync_windower_display_to_virtual_registry(
    width: i32,
    height: i32,
    ui_width: i32,
    ui_height: i32,
    fullscreen: u8,
    borderless: u8,
) {
    let Some(lock) = GLOBAL_REG.get() else {
        return;
    };
    let Ok(mut reg) = lock.lock() else {
        return;
    };
    reg.sync_windower_display(width, height, ui_width, ui_height, fullscreen, borderless);
}

/// Default values for `HKLM\SOFTWARE\PlayOnline[US|EU]\SquareEnix\FinalFantasyXI`
/// when a value is missing from both the per-account virtual config and real HKLM.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn default_ffxi_fallback(name: &str) -> Option<RegValue> {
    let val = match name.to_ascii_lowercase().as_str() {
        "0000" => 6,    // Mip mapping level (0=Off, 1..=6=Levels 1..6)
        "0001" => 1920, // Overlay / window width
        "0002" => 1080, // Overlay / window height
        "0003" => 2048, // Background 3D width
        "0004" => 2048, // Background 3D height
        "0007" => 1,    // Sound enabled
        "0011" => 2,    // Environment animation: Smooth
        "0017" => 1,    // Bump mapping ON
        "0018" => 2,    // Texture compression: Uncompressed
        "0019" => 1,    // On-screen maps: Uncompressed
        "0021" => 1,    // Hardware mouse cursor ON
        "0022" => 0,    // Opening movie: Skip (1=Play, 0=Skip)
        "0023" => 0,    // Simplified character creation: Off
        "0028" => 0,    // Gamma base: 0.0f IEEE-754 bits
        "0029" => 20,   // Maximum sounds (12..=20)
        "0034" => 3,    // Window mode: Borderless fullscreen
        "0035" => 1,    // Play sound in background: On
        "0036" => 2,    // Font compression: Uncompressed
        "0040" => 0,    // Graphics stabilization: Off
        "0043" => 1,    // Screenshots: Save at display resolution
        "0044" => 1,    // Keep aspect ratio (1=On, 0=Off)
        _ => return None,
    };
    Some(RegValue::Dword(val))
}

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) use crate::regvirt_hooks as win32_hooks;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtualizes_install_folder_and_ffxi_keys_with_reg_sz_padguid_and_parent_handles() {
        let mut cfg = VirtualGameConfig {
            ffxi_dir: r"C:\Games\FFXI-LSB".into(),
            pol_dir: r"C:\Games\FFXI-LSB\PlayOnlineViewer".into(),
            dwords: BTreeMap::new(),
            screenshot_dir: Some(r"C:\Pictures\FFXI".into()),
            pad_mode: Some("1,1,1,1,1,1".into()),
            pad_sin: None,
            pad_ex_sin: None,
            pad_guid_hex: Some("0102030405060708090a0b0c0d0e0f10".into()),
            window_pos: None,
            window_size: None,
        };
        cfg.dwords.insert("0001".into(), 1920);
        cfg.dwords.insert("0002".into(), 1080);

        let mut reg = VirtualRegistry::from_config(Region::Us, &cfg);

        // Multi-step relative parent open: `SOFTWARE\PlayOnlineUS` -> `InstallFolder`
        let h_parent = reg
            .open(r"SOFTWARE\WOW6432Node\PlayOnlineUS")
            .expect("should open virtual parent prefix");
        let rel_path = reg
            .resolve_relative_subkey(h_parent, "InstallFolder")
            .expect("should resolve relative child subkey");
        let h_inst = reg.open(&rel_path).expect("should match InstallFolder");
        assert!(VirtualRegistry::is_virtual_handle(h_inst));
        assert_eq!(
            reg.query(h_inst, "0001"),
            Some(&RegValue::Sz(r"C:\Games\FFXI-LSB\".into()))
        );
        assert_eq!(
            reg.query(h_inst, "1000"),
            Some(&RegValue::Sz(r"C:\Games\FFXI-LSB\PlayOnlineViewer\".into()))
        );

        let h_cfg = reg
            .open(r"SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI")
            .expect("should match FinalFantasyXI");
        assert_eq!(reg.query(h_cfg, "0001"), Some(&RegValue::Dword(1920)));
        assert_eq!(reg.query(h_cfg, "0002"), Some(&RegValue::Dword(1080)));
        assert_eq!(
            reg.query(h_cfg, "padmode000"),
            Some(&RegValue::Sz("1,1,1,1,1,1".into()))
        );
        // `padguid000` must be formatted as `{GUID}` `REG_SZ` matching `FFXiPadConfig.exe` & `CLSIDFromString`
        assert_eq!(
            reg.query(h_cfg, "padguid000"),
            Some(&RegValue::Sz(
                "{04030201-0605-0807-090A-0B0C0D0E0F10}".into()
            ))
        );
        // Missing `padsin000` synthesizes XInput defaults when `padmode000` is enabled
        assert_eq!(
            reg.fallback_for_ffxi("padsin000"),
            Some(RegValue::Sz(FFXI_XINPUT_DEFAULT_PADSIN_STR.into()))
        );

        assert_eq!(
            reg.query(h_cfg, "0042"),
            Some(&RegValue::Sz(r"C:\Pictures\FFXI".into()))
        );
        assert!(reg.set(h_cfg, "0037", RegValue::Dword(1)));
        assert_eq!(reg.query(h_cfg, "0037"), Some(&RegValue::Dword(1)));
        assert!(reg.delete(h_cfg, "0037"));
        assert!(reg.query(h_cfg, "0037").is_none());
        assert!(reg.close(h_cfg));
        assert!(reg.close(h_parent));

        assert!(reg.open(r"SOFTWARE\Microsoft\Windows\CurrentVersion").is_none());
    }

    #[test]
    fn fallback_defaults_match_re_verified_ffxi_keys() {
        assert_eq!(default_ffxi_fallback("0000"), Some(RegValue::Dword(6)));
        assert_eq!(default_ffxi_fallback("0001"), Some(RegValue::Dword(1920)));
        assert_eq!(default_ffxi_fallback("0002"), Some(RegValue::Dword(1080)));
        assert_eq!(default_ffxi_fallback("0003"), Some(RegValue::Dword(2048)));
        assert_eq!(default_ffxi_fallback("0004"), Some(RegValue::Dword(2048)));
        assert_eq!(default_ffxi_fallback("0021"), Some(RegValue::Dword(1)));
        assert_eq!(default_ffxi_fallback("0022"), Some(RegValue::Dword(0)));
        assert_eq!(default_ffxi_fallback("0034"), Some(RegValue::Dword(3)));
        assert_eq!(default_ffxi_fallback("0035"), Some(RegValue::Dword(1)));
        assert_eq!(default_ffxi_fallback("0036"), Some(RegValue::Dword(2)));
        assert_eq!(default_ffxi_fallback("0043"), Some(RegValue::Dword(1)));
        assert_eq!(default_ffxi_fallback("0044"), Some(RegValue::Dword(1)));
        assert_eq!(default_ffxi_fallback("0031"), None);
        assert_eq!(default_ffxi_fallback("0042"), None);
        assert_eq!(default_ffxi_fallback("padmode000"), None);
    }

    #[test]
    fn virtual_handles_wrap_within_sentinel_range_and_skip_live_handles() {
        let cfg = VirtualGameConfig::default();
        let mut reg = VirtualRegistry::from_config(Region::Us, &cfg);

        let pinned = reg
            .open(r"SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI")
            .unwrap();
        assert_eq!(pinned, VIRTUAL_HKEY_MIN);

        reg.next_handle = VIRTUAL_HKEY_MAX - 1;
        let h1 = reg.open(r"SOFTWARE\PlayOnlineUS\InstallFolder").unwrap();
        let h2 = reg.open(r"SOFTWARE\PlayOnlineUS\InstallFolder").unwrap();
        let h3 = reg.open(r"SOFTWARE\PlayOnlineUS\InstallFolder").unwrap();
        assert_eq!(h1, VIRTUAL_HKEY_MAX - 1);
        assert_eq!(h2, VIRTUAL_HKEY_MAX);
        assert_eq!(h3, VIRTUAL_HKEY_MIN + 1);
    }

    #[test]
    fn reinit_preserves_open_handles_and_next_handle_while_updating_buckets() {
        let mut cfg1 = VirtualGameConfig::default();
        cfg1.dwords.insert("0001".into(), 1280);
        let mut reg = VirtualRegistry::from_config(Region::Us, &cfg1);

        let h_cfg = reg
            .open(r"SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI")
            .unwrap();
        let h_sw = reg.open(r"SOFTWARE").unwrap();
        assert_eq!(reg.query(h_cfg, "0001"), Some(&RegValue::Dword(1280)));

        let mut cfg2 = VirtualGameConfig::default();
        cfg2.dwords.insert("0001".into(), 1920);
        reg.update_from_config(Region::Eu, &cfg2);

        // Existing handles remain valid and observe updated values; new handles never collide.
        assert_eq!(reg.query(h_cfg, "0001"), Some(&RegValue::Dword(1920)));
        assert_eq!(
            reg.resolve_relative_subkey(h_sw, "SomeOtherApp"),
            Some("software\\someotherapp".into())
        );
        assert_eq!(
            VirtualRegistry::classify_target("software\\someotherapp"),
            None
        );
        let h_next = reg.open(r"SOFTWARE\PlayOnlineEU\InstallFolder").unwrap();
        assert_ne!(h_next, h_cfg);
        assert_ne!(h_next, h_sw);
    }
}
