//! In-process Registry Virtualization for FFXI & PlayOnline.
//!
//! Intercepts ANSI (`*A`), Unicode (`*W`), and legacy 3-argument (`RegOpenKeyA`/`RegOpenKeyW`)
//! registry calls for PlayOnline/FFXI keys (including multi-step opens through virtual parent
//! `HKEY` handles such as `HKLM\SOFTWARE\PlayOnlineUS` -> `InstallFolder`):
//! - `HKLM\SOFTWARE\PlayOnline[US|EU]\InstallFolder` (`0001` = FFXI dir, `1000` = POL dir)
//! - `HKLM\SOFTWARE\PlayOnline[US|EU]\SquareEnix\FinalFantasyXI` (and JP `SQUARE\FinalFantasyXI`)
//!   covering all sparse config values (`0000`..`0044`) + 4 pad keys (`padmode000`, `padsin000`,
//!   `padexsin000`, `padguid000`).

use crystal_ipc::{Region, VirtualGameConfig};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// Synthetic HKEY sentinel space (`0x7FFF_0001..=0x7FFF_FFFE`) — never collides with real Windows handles.
pub const VIRTUAL_HKEY_BASE: usize = 0x7FFF_0000;
const VIRTUAL_HKEY_MIN: usize = VIRTUAL_HKEY_BASE + 1;
const VIRTUAL_HKEY_MAX: usize = VIRTUAL_HKEY_BASE + 0xFFFE;

/// Canonical US/EU XInput `padsin000` 32-slot string (`FFXiPadConfig.exe` `0x6EF8C8`).
/// Synthesized automatically when `padmode000` enables the controller (`'1'`) while neither
/// `VirtualRegistry` nor real HKLM defines `padsin000` (e.g. fresh Linux Wine/Proton prefixes).
pub const FFXI_XINPUT_DEFAULT_PADSIN_STR: &str =
    "8,9,13,12,10,0,1,3,2,15,-1,-1,14,-33,-33,32,32,-36,-36,35,35,6,7,5,4,11,-1,-1,-1,-1,-1,-1";

#[inline]
fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.as_bytes()
        .get(..prefix.len())?
        .eq_ignore_ascii_case(prefix.as_bytes())
        .then(|| &s[prefix.len()..])
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

#[inline]
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Dword(u32),
    Sz(String),
    Binary(Vec<u8>),
}

/// Canonical virtual key bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VirtualBucket {
    InstallFolder,
    FfxiConfig,
    PolSettings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubkeyTarget {
    Bucket(VirtualBucket),
    /// Intermediate ancestor key (`SOFTWARE\PlayOnlineUS`, `SOFTWARE\PlayOnlineUS\SquareEnix`, etc.)
    /// opened before a relative child `RegOpenKeyEx*` call.
    ParentPrefix(String),
}

#[derive(Debug, Clone)]
enum OpenHandleKind {
    Bucket {
        bucket: VirtualBucket,
        subkey_norm: String,
        real_hkey: usize,
    },
    Parent {
        prefix_norm: String,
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
    let bytes = decode_hex_bytes(trimmed)?;
    if bytes.len() != 16 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1,
        d2,
        d3,
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

fn pad_mode_is_enabled(mode: &str) -> bool {
    mode.chars().find(|&c| c == '0' || c == '1') == Some('1')
}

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
    open_handles: BTreeMap<usize, OpenHandleKind>,
    next_handle: usize,
}

impl VirtualRegistry {
    pub fn from_config(region: Region, cfg: &VirtualGameConfig) -> Self {
        let mut reg = Self {
            buckets: BTreeMap::new(),
            open_handles: BTreeMap::new(),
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
        if let Some(ref shot_dir) = cfg.screenshot_dir {
            ffxi_map.insert("0042".into(), RegValue::Sz(shot_dir.clone()));
        }
        if let Some(ref mode) = cfg.pad_mode {
            ffxi_map.insert("padmode000".into(), RegValue::Sz(mode.clone()));
        }
        if let Some(ref sin) = cfg.pad_sin {
            ffxi_map.insert("padsin000".into(), RegValue::Sz(sin.clone()));
        }
        if let Some(ref ex) = cfg.pad_ex_sin {
            ffxi_map.insert("padexsin000".into(), RegValue::Sz(ex.clone()));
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
        // Intermediate PlayOnline ancestor (`SOFTWARE\PlayOnlineUS`, `...\SquareEnix`, `...\SQUARE`, `...\PlayOnlineViewer`)
        let root_seg = rest.split('\\').next().unwrap_or("");
        if matches!(root_seg, "playonline" | "playonlineus" | "playonlineeu") {
            return Some(SubkeyTarget::ParentPrefix(norm));
        }
        None
    }

    pub fn is_virtual_handle(handle: usize) -> bool {
        (VIRTUAL_HKEY_MIN..=VIRTUAL_HKEY_MAX).contains(&handle)
    }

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

    pub fn open_with_fallback(&mut self, subkey: &str, real_hkey: usize) -> Option<usize> {
        let target = Self::classify_target(subkey)?;
        let norm = normalize_reg_subkey(subkey);
        let handle = self.alloc_handle()?;
        let entry = match target {
            SubkeyTarget::Bucket(bucket) => OpenHandleKind::Bucket {
                bucket,
                subkey_norm: norm,
                real_hkey,
            },
            SubkeyTarget::ParentPrefix(prefix_norm) => OpenHandleKind::Parent {
                prefix_norm,
                real_hkey,
            },
        };
        self.open_handles.insert(handle, entry);
        Some(handle)
    }

    #[cfg(test)]
    pub fn close(&mut self, handle: usize) -> bool {
        self.open_handles.remove(&handle).is_some()
    }

    pub fn close_returning_real(&mut self, handle: usize) -> Option<usize> {
        self.open_handles.remove(&handle).map(|entry| match entry {
            OpenHandleKind::Bucket { real_hkey, .. } | OpenHandleKind::Parent { real_hkey, .. } => {
                real_hkey
            }
        })
    }

    pub fn handle_info(&self, handle: usize) -> Option<(Option<VirtualBucket>, usize)> {
        self.open_handles.get(&handle).map(|entry| match *entry {
            OpenHandleKind::Bucket {
                bucket, real_hkey, ..
            } => (Some(bucket), real_hkey),
            OpenHandleKind::Parent { real_hkey, .. } => (None, real_hkey),
        })
    }

    pub fn query(&self, handle: usize, value_name: &str) -> Option<&RegValue> {
        let OpenHandleKind::Bucket { bucket, .. } = self.open_handles.get(&handle)? else {
            return None;
        };
        let map = self.buckets.get(bucket)?;
        map.get(&value_name.to_ascii_lowercase())
    }

    /// Fallback for `VirtualBucket::FfxiConfig` when neither `VirtualRegistry` nor real HKLM
    /// defines `value_name`, including automatic `padsin000` synthesis when `padmode000` is active.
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

    pub fn set_ffxi_dword(&mut self, key: &str, val: u32) {
        self.buckets
            .entry(VirtualBucket::FfxiConfig)
            .or_default()
            .insert(key.to_ascii_lowercase(), RegValue::Dword(val));
    }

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
}

static GLOBAL_REG: OnceLock<Mutex<VirtualRegistry>> = OnceLock::new();

pub fn init_virtual_registry(region: Region, cfg: &VirtualGameConfig) {
    let reg = VirtualRegistry::from_config(region, cfg);
    if let Some(lock) = GLOBAL_REG.get() {
        if let Ok(mut guard) = lock.lock() {
            *guard = reg;
        }
    } else {
        let _ = GLOBAL_REG.set(Mutex::new(reg));
    }
}

/// Synchronize Windower 4 profile display settings (`width`, `height`, `ui_width`, `ui_height`,
/// `fullscreen`, `borderless`) into `VirtualRegistry` so `FFXiMain.dll` and `Hook.dll` agree on
/// `<uiscale>`, `<windowmode>`, and resolution overrides from `settings.xml`.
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
    if width > 0 {
        reg.set_ffxi_dword("0001", width as u32);
    }
    if height > 0 {
        reg.set_ffxi_dword("0002", height as u32);
    }
    if ui_width > 0 {
        reg.set_ffxi_dword("0037", ui_width as u32);
    }
    if ui_height > 0 {
        reg.set_ffxi_dword("0038", ui_height as u32);
    }
    let mode_dword = if fullscreen != 0 {
        0
    } else if borderless != 0 {
        3
    } else {
        1
    };
    reg.set_ffxi_dword("0034", mode_dword);
}

fn ensure_trailing_backslash(path: &str) -> String {
    if path.ends_with('\\') || path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}\\")
    }
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Default values for `HKLM\SOFTWARE\PlayOnline[US|EU]\SquareEnix\FinalFantasyXI`
/// when a value is missing from both the per-account virtual config and real HKLM.
pub fn default_ffxi_fallback(name: &str) -> Option<RegValue> {
    match name.to_ascii_lowercase().as_str() {
        "0000" => Some(RegValue::Dword(6)),    // Mip mapping level (0=Off, 1..=6=Levels 1..6)
        "0001" => Some(RegValue::Dword(1920)), // Overlay / window width
        "0002" => Some(RegValue::Dword(1080)), // Overlay / window height
        "0003" => Some(RegValue::Dword(2048)), // Background 3D width
        "0004" => Some(RegValue::Dword(2048)), // Background 3D height
        "0007" => Some(RegValue::Dword(1)),    // Sound enabled
        "0011" => Some(RegValue::Dword(2)),    // Environment animation: Smooth
        "0017" => Some(RegValue::Dword(1)),    // Bump mapping ON
        "0018" => Some(RegValue::Dword(2)),    // Texture compression: Uncompressed
        "0019" => Some(RegValue::Dword(1)),    // On-screen maps: Uncompressed
        "0021" => Some(RegValue::Dword(1)),    // Hardware mouse cursor ON
        "0022" => Some(RegValue::Dword(0)),    // Opening movie: Skip (1=Play, 0=Skip)
        "0023" => Some(RegValue::Dword(0)),    // Simplified character creation: Off
        "0028" => Some(RegValue::Dword(0)),    // Gamma base: 0.0f IEEE-754 bits
        "0029" => Some(RegValue::Dword(20)),   // Maximum sounds (12..=20)
        "0034" => Some(RegValue::Dword(3)),    // Window mode: Borderless fullscreen
        "0035" => Some(RegValue::Dword(1)),    // Play sound in background: On
        "0036" => Some(RegValue::Dword(2)),    // Font compression: Uncompressed
        "0040" => Some(RegValue::Dword(0)),    // Graphics stabilization: Off
        "0043" => Some(RegValue::Dword(1)),    // Screenshots: Save at display resolution
        "0044" => Some(RegValue::Dword(1)),    // Keep aspect ratio (1=On, 0=Off)
        _ => None,
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32_hooks {
    use super::*;
    use crate::iat::{patch_iat_all_modules, patch_iat_in_module};
    use std::ffi::{c_void, CString};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    };

    const MAX_REG_VALUE_BYTES: usize = 65_536;
    const KEY_READ_ACCESS: u32 = 0x20019;

    type FnRegOpenKeyA = unsafe extern "system" fn(HKEY, *const u8, *mut HKEY) -> u32;
    type FnRegOpenKeyW = unsafe extern "system" fn(HKEY, *const u16, *mut HKEY) -> u32;
    type FnRegOpenKeyExA =
        unsafe extern "system" fn(HKEY, *const u8, u32, u32, *mut HKEY) -> u32;
    type FnRegOpenKeyExW =
        unsafe extern "system" fn(HKEY, *const u16, u32, u32, *mut HKEY) -> u32;
    type FnRegCreateKeyExA = unsafe extern "system" fn(
        HKEY,
        *const u8,
        u32,
        *const u8,
        u32,
        u32,
        *const c_void,
        *mut HKEY,
        *mut u32,
    ) -> u32;
    type FnRegCreateKeyExW = unsafe extern "system" fn(
        HKEY,
        *const u16,
        u32,
        *const u16,
        u32,
        u32,
        *const c_void,
        *mut HKEY,
        *mut u32,
    ) -> u32;
    type FnRegQueryValueExA =
        unsafe extern "system" fn(HKEY, *const u8, *mut u32, *mut u32, *mut u8, *mut u32) -> u32;
    type FnRegQueryValueExW =
        unsafe extern "system" fn(HKEY, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> u32;
    type FnRegSetValueExA =
        unsafe extern "system" fn(HKEY, *const u8, u32, u32, *const u8, u32) -> u32;
    type FnRegSetValueExW =
        unsafe extern "system" fn(HKEY, *const u16, u32, u32, *const u8, u32) -> u32;
    type FnRegDeleteValueA = unsafe extern "system" fn(HKEY, *const u8) -> u32;
    type FnRegDeleteValueW = unsafe extern "system" fn(HKEY, *const u16) -> u32;
    type FnRegCloseKey = unsafe extern "system" fn(HKEY) -> u32;

    static ORIG_OPEN_LEG_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_OPEN_LEG_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_OPEN_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_OPEN_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_QUERY_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_QUERY_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_SET_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_SET_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DELETE_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_DELETE_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CLOSE: AtomicUsize = AtomicUsize::new(0);

    unsafe fn ensure_originals_resolved() {
        unsafe {
            let adv = GetModuleHandleA(c"ADVAPI32.dll".as_ptr().cast());
            let kbase = GetModuleHandleA(c"KERNELBASE.dll".as_ptr().cast());
            let pairs: &[(&std::ffi::CStr, &AtomicUsize)] = &[
                (c"RegOpenKeyA", &ORIG_OPEN_LEG_A),
                (c"RegOpenKeyW", &ORIG_OPEN_LEG_W),
                (c"RegOpenKeyExA", &ORIG_OPEN_A),
                (c"RegOpenKeyExW", &ORIG_OPEN_W),
                (c"RegCreateKeyExA", &ORIG_CREATE_A),
                (c"RegCreateKeyExW", &ORIG_CREATE_W),
                (c"RegQueryValueExA", &ORIG_QUERY_A),
                (c"RegQueryValueExW", &ORIG_QUERY_W),
                (c"RegSetValueExA", &ORIG_SET_A),
                (c"RegSetValueExW", &ORIG_SET_W),
                (c"RegDeleteValueA", &ORIG_DELETE_A),
                (c"RegDeleteValueW", &ORIG_DELETE_W),
                (c"RegCloseKey", &ORIG_CLOSE),
            ];
            for &(name, slot) in pairs {
                if slot.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                let proc = (!kbase.is_null())
                    .then(|| GetProcAddress(kbase, name.as_ptr().cast()))
                    .flatten()
                    .or_else(|| {
                        (!adv.is_null())
                            .then(|| GetProcAddress(adv, name.as_ptr().cast()))
                            .flatten()
                    });
                if let Some(p) = proc {
                    let _ = slot.compare_exchange(0, p as usize, Ordering::SeqCst, Ordering::SeqCst);
                }
            }
        }
    }

    fn hook_table() -> [(&'static str, *const c_void, &'static AtomicUsize); 13] {
        [
            ("RegOpenKeyA", hook_reg_open_key_a as *const c_void, &ORIG_OPEN_LEG_A),
            ("RegOpenKeyW", hook_reg_open_key_w as *const c_void, &ORIG_OPEN_LEG_W),
            ("RegOpenKeyExA", hook_reg_open_key_ex_a as *const c_void, &ORIG_OPEN_A),
            ("RegOpenKeyExW", hook_reg_open_key_ex_w as *const c_void, &ORIG_OPEN_W),
            ("RegCreateKeyExA", hook_reg_create_key_ex_a as *const c_void, &ORIG_CREATE_A),
            ("RegCreateKeyExW", hook_reg_create_key_ex_w as *const c_void, &ORIG_CREATE_W),
            ("RegQueryValueExA", hook_reg_query_value_ex_a as *const c_void, &ORIG_QUERY_A),
            ("RegQueryValueExW", hook_reg_query_value_ex_w as *const c_void, &ORIG_QUERY_W),
            ("RegSetValueExA", hook_reg_set_value_ex_a as *const c_void, &ORIG_SET_A),
            ("RegSetValueExW", hook_reg_set_value_ex_w as *const c_void, &ORIG_SET_W),
            ("RegDeleteValueA", hook_reg_delete_value_a as *const c_void, &ORIG_DELETE_A),
            ("RegDeleteValueW", hook_reg_delete_value_w as *const c_void, &ORIG_DELETE_W),
            ("RegCloseKey", hook_reg_close_key as *const c_void, &ORIG_CLOSE),
        ]
    }

    pub unsafe fn install_in_module(module: *mut c_void) {
        unsafe {
            ensure_originals_resolved();
            for (name, hook_fn, slot) in hook_table() {
                for dll in ["ADVAPI32.dll", "api-ms-win-core-registry-l1-1-0.dll"] {
                    if let Some(orig) = patch_iat_in_module(module, dll, name, hook_fn) {
                        let _ = slot.compare_exchange(
                            0,
                            orig as usize,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                    }
                }
            }
        }
    }

    pub unsafe fn install_all() {
        unsafe {
            ensure_originals_resolved();
            for (name, hook_fn, slot) in hook_table() {
                for dll in ["ADVAPI32.dll", "api-ms-win-core-registry-l1-1-0.dll"] {
                    if let Some(orig) = patch_iat_all_modules(dll, name, hook_fn) {
                        let _ = slot.compare_exchange(
                            0,
                            orig as usize,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                    }
                }
            }
        }
    }

    unsafe fn ansi_ptr_to_string_bounded(ptr: *const u8, max_bytes: usize) -> String {
        if ptr.is_null() || max_bytes == 0 {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while len < max_bytes && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
        }
    }

    unsafe fn wide_ptr_to_string_bounded(ptr: *const u16, max_units: usize) -> String {
        if ptr.is_null() || max_units == 0 {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while len < max_units {
                let cu = (ptr.add(len)).read_unaligned();
                if cu == 0 {
                    break;
                }
                len += 1;
            }
            let units: Vec<u16> = (0..len)
                .map(|i| (ptr.add(i)).read_unaligned())
                .collect();
            String::from_utf16_lossy(&units)
        }
    }

    unsafe fn open_real_readonly_str(full_subkey: &str) -> usize {
        let orig = ORIG_OPEN_A.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        let Ok(c_sub) = CString::new(full_subkey) else {
            return 0;
        };
        unsafe {
            let f: FnRegOpenKeyExA = std::mem::transmute(orig);
            let mut real: HKEY = std::ptr::null_mut();
            if f(
                HKEY_LOCAL_MACHINE,
                c_sub.as_ptr() as *const u8,
                0,
                KEY_READ_ACCESS,
                &mut real,
            ) == ERROR_SUCCESS
            {
                real as usize
            } else {
                0
            }
        }
    }

    unsafe fn close_real_if_nonzero(real: usize) {
        if real != 0 {
            let orig_close = ORIG_CLOSE.load(Ordering::Relaxed);
            if orig_close != 0 {
                unsafe {
                    let f: FnRegCloseKey = std::mem::transmute(orig_close);
                    let _ = f(real as HKEY);
                }
            }
        }
    }

    unsafe fn try_virtual_open(hkey: HKEY, child_path: &str) -> Option<Result<HKEY, u32>> {
        let handle = hkey as usize;
        if hkey == HKEY_LOCAL_MACHINE {
            VirtualRegistry::classify_target(child_path)?;
            let real = unsafe { open_real_readonly_str(child_path) };
            if let Some(lock) = GLOBAL_REG.get()
                && let Ok(mut reg) = lock.lock()
                && let Some(vh) = reg.open_with_fallback(child_path, real)
            {
                return Some(Ok(vh as HKEY));
            }
            unsafe {
                close_real_if_nonzero(real);
            }
            return None;
        }

        if VirtualRegistry::is_virtual_handle(handle) {
            let (full_opt, parent_real) = GLOBAL_REG
                .get()
                .and_then(|l| l.lock().ok())
                .map(|reg| {
                    let full = reg.resolve_relative_subkey(handle, child_path);
                    let real = reg.handle_info(handle).map(|(_, r)| r).unwrap_or(0);
                    (full, real)
                })
                .unwrap_or((None, 0));

            let Some(full_path) = full_opt else {
                return Some(Err(ERROR_FILE_NOT_FOUND));
            };

            if VirtualRegistry::classify_target(&full_path).is_some() {
                let real = unsafe { open_real_readonly_str(&full_path) };
                if let Some(lock) = GLOBAL_REG.get()
                    && let Ok(mut reg) = lock.lock()
                    && let Some(vh) = reg.open_with_fallback(&full_path, real)
                {
                    return Some(Ok(vh as HKEY));
                }
                unsafe {
                    close_real_if_nonzero(real);
                }
            }

            // Unvirtualized sibling under `SOFTWARE` or `SOFTWARE\WOW6432Node`: delegate to real parent handle.
            if parent_real != 0 {
                let orig = ORIG_OPEN_A.load(Ordering::Relaxed);
                if orig != 0
                    && let Ok(c_child) = CString::new(child_path)
                {
                    unsafe {
                        let f: FnRegOpenKeyExA = std::mem::transmute(orig);
                        let mut real_out: HKEY = std::ptr::null_mut();
                        let rc = f(
                            parent_real as HKEY,
                            c_child.as_ptr() as *const u8,
                            0,
                            KEY_READ_ACCESS,
                            &mut real_out,
                        );
                        if rc == ERROR_SUCCESS {
                            return Some(Ok(real_out));
                        }
                        return Some(Err(rc));
                    }
                }
            }
            return Some(Err(ERROR_FILE_NOT_FOUND));
        }

        None
    }

    unsafe extern "system" fn hook_reg_open_key_a(
        hkey: HKEY,
        subkey: *const u8,
        result: *mut HKEY,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = ansi_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(res) = try_virtual_open(hkey, &path)
                {
                    return match res {
                        Ok(vh) => {
                            result.write_unaligned(vh);
                            ERROR_SUCCESS
                        }
                        Err(code) => code,
                    };
                }
            }
            let orig = ORIG_OPEN_LEG_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegOpenKeyA = std::mem::transmute(orig);
                return f(hkey, subkey, result);
            }
            hook_reg_open_key_ex_a(hkey, subkey, 0, KEY_READ_ACCESS, result)
        }
    }

    unsafe extern "system" fn hook_reg_open_key_w(
        hkey: HKEY,
        subkey: *const u16,
        result: *mut HKEY,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = wide_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(res) = try_virtual_open(hkey, &path)
                {
                    return match res {
                        Ok(vh) => {
                            result.write_unaligned(vh);
                            ERROR_SUCCESS
                        }
                        Err(code) => code,
                    };
                }
            }
            let orig = ORIG_OPEN_LEG_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegOpenKeyW = std::mem::transmute(orig);
                return f(hkey, subkey, result);
            }
            hook_reg_open_key_ex_w(hkey, subkey, 0, KEY_READ_ACCESS, result)
        }
    }

    unsafe extern "system" fn hook_reg_open_key_ex_a(
        hkey: HKEY,
        subkey: *const u8,
        options: u32,
        sam: u32,
        result: *mut HKEY,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = ansi_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(res) = try_virtual_open(hkey, &path)
                {
                    return match res {
                        Ok(vh) => {
                            result.write_unaligned(vh);
                            ERROR_SUCCESS
                        }
                        Err(code) => code,
                    };
                }
            }
            let orig = ORIG_OPEN_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegOpenKeyExA = std::mem::transmute(orig);
                return f(hkey, subkey, options, sam, result);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_open_key_ex_w(
        hkey: HKEY,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut HKEY,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = wide_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(res) = try_virtual_open(hkey, &path)
                {
                    return match res {
                        Ok(vh) => {
                            result.write_unaligned(vh);
                            ERROR_SUCCESS
                        }
                        Err(code) => code,
                    };
                }
            }
            let orig = ORIG_OPEN_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegOpenKeyExW = std::mem::transmute(orig);
                return f(hkey, subkey, options, sam, result);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_create_key_ex_a(
        hkey: HKEY,
        subkey: *const u8,
        reserved: u32,
        class: *const u8,
        options: u32,
        sam: u32,
        sec: *const c_void,
        result: *mut HKEY,
        disposition: *mut u32,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = ansi_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(Ok(vh)) = try_virtual_open(hkey, &path)
                {
                    result.write_unaligned(vh);
                    if !disposition.is_null() {
                        disposition.write_unaligned(2);
                    }
                    return ERROR_SUCCESS;
                }
            }
            let orig = ORIG_CREATE_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegCreateKeyExA = std::mem::transmute(orig);
                return f(hkey, subkey, reserved, class, options, sam, sec, result, disposition);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_create_key_ex_w(
        hkey: HKEY,
        subkey: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        sec: *const c_void,
        result: *mut HKEY,
        disposition: *mut u32,
    ) -> u32 {
        unsafe {
            if !result.is_null() {
                let path = wide_ptr_to_string_bounded(subkey, 2048);
                if (!path.is_empty() || VirtualRegistry::is_virtual_handle(hkey as usize))
                    && let Some(Ok(vh)) = try_virtual_open(hkey, &path)
                {
                    result.write_unaligned(vh);
                    if !disposition.is_null() {
                        disposition.write_unaligned(2);
                    }
                    return ERROR_SUCCESS;
                }
            }
            let orig = ORIG_CREATE_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegCreateKeyExW = std::mem::transmute(orig);
                return f(hkey, subkey, reserved, class, options, sam, sec, result, disposition);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_query_value_ex_a(
        hkey: HKEY,
        value_name: *const u8,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                if !data.is_null() && cb_data.is_null() {
                    return ERROR_INVALID_PARAMETER;
                }
                let name = ansi_ptr_to_string_bounded(value_name, 512);
                let mut fallback_real: usize = 0;
                let mut bucket_opt: Option<VirtualBucket> = None;
                let mut ffxi_fallback: Option<RegValue> = None;

                if let Some(lock) = GLOBAL_REG.get()
                    && let Ok(reg) = lock.lock()
                {
                    if let Some(val) = reg.query(handle, &name) {
                        return write_reg_value_ansi(val, val_type, data, cb_data);
                    }
                    if let Some((b_opt, real)) = reg.handle_info(handle) {
                        bucket_opt = b_opt;
                        fallback_real = real;
                    }
                    if bucket_opt == Some(VirtualBucket::FfxiConfig) {
                        ffxi_fallback = reg.fallback_for_ffxi(&name);
                    }
                }

                if fallback_real != 0 {
                    let orig = ORIG_QUERY_A.load(Ordering::Relaxed);
                    if orig != 0 {
                        let f: FnRegQueryValueExA = std::mem::transmute(orig);
                        let rc = f(
                            fallback_real as HKEY,
                            value_name,
                            reserved,
                            val_type,
                            data,
                            cb_data,
                        );
                        if rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA {
                            return rc;
                        }
                    }
                }

                if let Some(val) = ffxi_fallback {
                    return write_reg_value_ansi(&val, val_type, data, cb_data);
                }
                return ERROR_FILE_NOT_FOUND;
            }
            let orig = ORIG_QUERY_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegQueryValueExA = std::mem::transmute(orig);
                return f(hkey, value_name, reserved, val_type, data, cb_data);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_query_value_ex_w(
        hkey: HKEY,
        value_name: *const u16,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                if !data.is_null() && cb_data.is_null() {
                    return ERROR_INVALID_PARAMETER;
                }
                let name = wide_ptr_to_string_bounded(value_name, 512);
                let mut fallback_real: usize = 0;
                let mut bucket_opt: Option<VirtualBucket> = None;
                let mut ffxi_fallback: Option<RegValue> = None;

                if let Some(lock) = GLOBAL_REG.get()
                    && let Ok(reg) = lock.lock()
                {
                    if let Some(val) = reg.query(handle, &name) {
                        return write_reg_value_wide(val, val_type, data, cb_data);
                    }
                    if let Some((b_opt, real)) = reg.handle_info(handle) {
                        bucket_opt = b_opt;
                        fallback_real = real;
                    }
                    if bucket_opt == Some(VirtualBucket::FfxiConfig) {
                        ffxi_fallback = reg.fallback_for_ffxi(&name);
                    }
                }

                if fallback_real != 0 {
                    let orig = ORIG_QUERY_W.load(Ordering::Relaxed);
                    if orig != 0 {
                        let f: FnRegQueryValueExW = std::mem::transmute(orig);
                        let rc = f(
                            fallback_real as HKEY,
                            value_name,
                            reserved,
                            val_type,
                            data,
                            cb_data,
                        );
                        if rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA {
                            return rc;
                        }
                    }
                }

                if let Some(val) = ffxi_fallback {
                    return write_reg_value_wide(&val, val_type, data, cb_data);
                }
                return ERROR_FILE_NOT_FOUND;
            }
            let orig = ORIG_QUERY_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegQueryValueExW = std::mem::transmute(orig);
                return f(hkey, value_name, reserved, val_type, data, cb_data);
            }
            ERROR_FILE_NOT_FOUND
        }
    }

    unsafe extern "system" fn hook_reg_set_value_ex_a(
        hkey: HKEY,
        value_name: *const u8,
        reserved: u32,
        val_type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                let byte_len = cb_data as usize;
                if byte_len > MAX_REG_VALUE_BYTES {
                    return ERROR_INVALID_PARAMETER;
                }
                let name = ansi_ptr_to_string_bounded(value_name, 512);
                let parsed = if val_type == REG_DWORD && !data.is_null() && byte_len >= 4 {
                    Some(RegValue::Dword((data as *const u32).read_unaligned()))
                } else if (val_type == REG_SZ || val_type == REG_EXPAND_SZ) && !data.is_null() {
                    Some(RegValue::Sz(ansi_ptr_to_string_bounded(data, byte_len)))
                } else if !data.is_null() {
                    let slice = std::slice::from_raw_parts(data, byte_len);
                    Some(RegValue::Binary(slice.to_vec()))
                } else {
                    None
                };

                if let (Some(lock), Some(val)) = (GLOBAL_REG.get(), parsed)
                    && let Ok(mut reg) = lock.lock()
                {
                    let _ = reg.set(handle, &name, val);
                }
                return ERROR_SUCCESS;
            }
            let orig = ORIG_SET_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegSetValueExA = std::mem::transmute(orig);
                return f(hkey, value_name, reserved, val_type, data, cb_data);
            }
            ERROR_SUCCESS
        }
    }

    unsafe extern "system" fn hook_reg_set_value_ex_w(
        hkey: HKEY,
        value_name: *const u16,
        reserved: u32,
        val_type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                let byte_len = cb_data as usize;
                if byte_len > MAX_REG_VALUE_BYTES {
                    return ERROR_INVALID_PARAMETER;
                }
                let name = wide_ptr_to_string_bounded(value_name, 512);
                let parsed = if val_type == REG_DWORD && !data.is_null() && byte_len >= 4 {
                    Some(RegValue::Dword((data as *const u32).read_unaligned()))
                } else if (val_type == REG_SZ || val_type == REG_EXPAND_SZ) && !data.is_null() {
                    Some(RegValue::Sz(wide_ptr_to_string_bounded(
                        data as *const u16,
                        byte_len / 2,
                    )))
                } else if !data.is_null() {
                    let slice = std::slice::from_raw_parts(data, byte_len);
                    Some(RegValue::Binary(slice.to_vec()))
                } else {
                    None
                };

                if let (Some(lock), Some(val)) = (GLOBAL_REG.get(), parsed)
                    && let Ok(mut reg) = lock.lock()
                {
                    let _ = reg.set(handle, &name, val);
                }
                return ERROR_SUCCESS;
            }
            let orig = ORIG_SET_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegSetValueExW = std::mem::transmute(orig);
                return f(hkey, value_name, reserved, val_type, data, cb_data);
            }
            ERROR_SUCCESS
        }
    }

    unsafe extern "system" fn hook_reg_delete_value_a(hkey: HKEY, value_name: *const u8) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                if !value_name.is_null() {
                    let name = ansi_ptr_to_string_bounded(value_name, 512);
                    if let Some(lock) = GLOBAL_REG.get()
                        && let Ok(mut reg) = lock.lock()
                    {
                        reg.delete(handle, &name);
                    }
                }
                return ERROR_SUCCESS;
            }
            let orig = ORIG_DELETE_A.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegDeleteValueA = std::mem::transmute(orig);
                return f(hkey, value_name);
            }
            ERROR_SUCCESS
        }
    }

    unsafe extern "system" fn hook_reg_delete_value_w(hkey: HKEY, value_name: *const u16) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                if !value_name.is_null() {
                    let name = wide_ptr_to_string_bounded(value_name, 512);
                    if let Some(lock) = GLOBAL_REG.get()
                        && let Ok(mut reg) = lock.lock()
                    {
                        reg.delete(handle, &name);
                    }
                }
                return ERROR_SUCCESS;
            }
            let orig = ORIG_DELETE_W.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegDeleteValueW = std::mem::transmute(orig);
                return f(hkey, value_name);
            }
            ERROR_SUCCESS
        }
    }

    unsafe extern "system" fn hook_reg_close_key(hkey: HKEY) -> u32 {
        unsafe {
            let handle = hkey as usize;
            if VirtualRegistry::is_virtual_handle(handle) {
                let mut real_to_close = 0usize;
                if let Some(lock) = GLOBAL_REG.get()
                    && let Ok(mut reg) = lock.lock()
                    && let Some(real) = reg.close_returning_real(handle)
                {
                    real_to_close = real;
                }
                close_real_if_nonzero(real_to_close);
                return ERROR_SUCCESS;
            }
            let orig = ORIG_CLOSE.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnRegCloseKey = std::mem::transmute(orig);
                return f(hkey);
            }
            ERROR_SUCCESS
        }
    }

    unsafe fn write_reg_value_ansi(
        val: &RegValue,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32 {
        unsafe {
            if !data.is_null() && cb_data.is_null() {
                return ERROR_INVALID_PARAMETER;
            }
            match val {
                RegValue::Dword(v) => {
                    if !val_type.is_null() {
                        val_type.write_unaligned(REG_DWORD);
                    }
                    if !cb_data.is_null() {
                        let cap = cb_data.read_unaligned() as usize;
                        cb_data.write_unaligned(4);
                        if !data.is_null() {
                            if cap < 4 {
                                return ERROR_MORE_DATA;
                            }
                            (data as *mut u32).write_unaligned(*v);
                        }
                    }
                    ERROR_SUCCESS
                }
                RegValue::Sz(s) => {
                    if !val_type.is_null() {
                        val_type.write_unaligned(REG_SZ);
                    }
                    let bytes = s.as_bytes();
                    let needed = bytes.len() + 1;
                    if !cb_data.is_null() {
                        let cap = cb_data.read_unaligned() as usize;
                        cb_data.write_unaligned(needed as u32);
                        if !data.is_null() {
                            if cap < needed {
                                return ERROR_MORE_DATA;
                            }
                            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
                            *data.add(bytes.len()) = 0;
                        }
                    }
                    ERROR_SUCCESS
                }
                RegValue::Binary(bytes) => {
                    if !val_type.is_null() {
                        val_type.write_unaligned(REG_BINARY);
                    }
                    let needed = bytes.len();
                    if !cb_data.is_null() {
                        let cap = cb_data.read_unaligned() as usize;
                        cb_data.write_unaligned(needed as u32);
                        if !data.is_null() {
                            if cap < needed {
                                return ERROR_MORE_DATA;
                            }
                            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, needed);
                        }
                    }
                    ERROR_SUCCESS
                }
            }
        }
    }

    unsafe fn write_reg_value_wide(
        val: &RegValue,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> u32 {
        unsafe {
            if !data.is_null() && cb_data.is_null() {
                return ERROR_INVALID_PARAMETER;
            }
            match val {
                RegValue::Dword(_) | RegValue::Binary(_) => {
                    write_reg_value_ansi(val, val_type, data, cb_data)
                }
                RegValue::Sz(s) => {
                    if !val_type.is_null() {
                        val_type.write_unaligned(REG_SZ);
                    }
                    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
                    let needed = wide.len() * 2;
                    if !cb_data.is_null() {
                        let cap = cb_data.read_unaligned() as usize;
                        cb_data.write_unaligned(needed as u32);
                        if !data.is_null() {
                            if cap < needed {
                                return ERROR_MORE_DATA;
                            }
                            for (i, &cu) in wide.iter().enumerate() {
                                ((data.add(i * 2)) as *mut u16).write_unaligned(cu);
                            }
                        }
                    }
                    ERROR_SUCCESS
                }
            }
        }
    }
}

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
}
