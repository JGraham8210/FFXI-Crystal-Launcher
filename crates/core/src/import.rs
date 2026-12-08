//! Read-only importers for **PlayOnline Viewer** (`usr/all/login_w.bin` + `noramim.bin`),
//! **Crystal Launcher 1.2.x** (`%LOCALAPPDATA%\Crystal Launcher\Data` and legacy `iced-launcher`),
//! and **Forest** (`%APPDATA%\Forest`).
//!
//! Strictly read-only: NEVER writes to or mutates source launcher directories.
//! Imported passwords and TOTP secrets are immediately re-sealed into Crystal Launcher's own
//! OS-protected vault (`vault.bin` DPAPI on Windows / Secret Service keyring on Linux).

use crate::config::{AccountGroup, AccountProfile, CompanionProgram, Installation};
use crate::gamepad::{
    PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_GUIDE,
    PAD_LB, PAD_LT, PAD_LTHUMB, PAD_RB, PAD_RT, PAD_RTHUMB, PAD_START, PAD_X, PAD_Y,
};
use crate::hotkeys::{
    HotkeyBindings, KeyBinding, PadBinding, MOD_MASK_ALT, MOD_MASK_CTRL, MOD_MASK_SHIFT,
    MOD_MASK_WIN,
};
use crate::locale::UiLanguage;
use crate::util::{join_case_insensitive, zeroize_bytes, zeroize_string, Sha1};
use crate::vault::{dpapi_unprotect, AccountCredentials};
use crystal_ipc::{
    EcoMode, GraphicsWrapper, HookLayer, Region, ServerTarget, VirtualGameConfig,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("{0} data directory not found")]
    NotFound(&'static str),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DPAPI decrypt error: {0}")]
    Decrypt(String),
    #[error("invalid source format: {0}")]
    Format(String),
}

#[derive(Debug, Clone)]
pub struct ImportedAccount {
    pub profile: AccountProfile,
    pub credentials: AccountCredentials,
}

/// Optional launcher-wide settings migrated from Crystal Launcher 1.2.x.
#[derive(Debug, Clone, Default)]
pub struct ImportedSettings {
    pub language: Option<UiLanguage>,
    pub light_theme: Option<bool>,
    pub privacy_mode: Option<bool>,
    pub close_to_tray: Option<bool>,
    pub start_with_windows: Option<bool>,
    pub controller_navigation: Option<bool>,
    pub show_lookbar: Option<bool>,
    pub pre_sign_in: Option<bool>,
    pub keep_signed_in: Option<bool>,
    pub close_games_instantly: Option<bool>,
    pub auto_check_updates: Option<bool>,
    pub auto_install_updates: Option<bool>,
    pub preferred_wrapper: Option<GraphicsWrapper>,
    pub reshade_enabled: Option<bool>,
    pub ah_server: Option<String>,
    pub default_windower_profile: Option<String>,
    pub default_ashita_ini: Option<String>,
    pub installer_dir: Option<String>,
    pub companion_programs: Option<Vec<CompanionProgram>>,
    pub remember_windows: Option<bool>,
    pub restore_windows_on_launch: Option<bool>,
    pub restore_window_size: Option<bool>,
    pub offer_relaunch: Option<bool>,
    pub auto_relaunch_crashes: Option<bool>,
    pub backup_before_update: Option<bool>,
    pub backup_keep_count: Option<u32>,
    pub mute_bg_boxes: Option<bool>,
    pub discord_rpc: Option<bool>,
    pub record_playtime: Option<bool>,
    pub hotkeys: Option<HotkeyBindings>,
}

#[derive(Debug, Clone, Default)]
pub struct ImportBundle {
    pub source_name: &'static str,
    pub accounts: Vec<ImportedAccount>,
    pub installations: Vec<Installation>,
    pub groups: Vec<AccountGroup>,
    pub windower_path: Option<String>,
    pub ashita_path: Option<String>,
    pub settings: ImportedSettings,
}

fn infer_pol_viewer_region(pol_dir: &Path, default_region: Region) -> Region {
    if default_region == Region::Jp {
        return Region::Jp;
    }
    let com = join_case_insensitive(
        &join_case_insensitive(pol_dir, std::ffi::OsStr::new("viewer")),
        std::ffi::OsStr::new("com"),
    );
    if join_case_insensitive(&com, std::ffi::OsStr::new("polcoreEU.dll")).is_file()
        || join_case_insensitive(pol_dir, std::ffi::OsStr::new("EU")).is_dir()
    {
        Region::Eu
    } else {
        default_region
    }
}

fn resolve_login_w_under_pol_dir(pol_dir: &Path) -> PathBuf {
    let usr = join_case_insensitive(pol_dir, std::ffi::OsStr::new("usr"));
    let all = join_case_insensitive(&usr, std::ffi::OsStr::new("all"));
    join_case_insensitive(&all, std::ffi::OsStr::new("login_w.bin"))
}

fn collect_pol_member_candidates_from_roots(
    configured: &[(Region, PathBuf)],
    hklm_pol_dirs: &[(Region, PathBuf)],
    local_appdata: Option<&Path>,
    program_files_dirs: &[PathBuf],
) -> Vec<(Region, PathBuf)> {
    let mut found: Vec<(Region, PathBuf)> = Vec::new();
    let mut push_pol_root = |region: Region, pol_dir: PathBuf| {
        let inferred = infer_pol_viewer_region(&pol_dir, region);
        let candidate = resolve_login_w_under_pol_dir(&pol_dir);
        if candidate.is_file() && !found.iter().any(|(_, p)| p == &candidate) {
            found.push((inferred, candidate));
        }
    };

    for (region, pol_dir) in configured {
        push_pol_root(*region, pol_dir.clone());
    }
    for (region, pol_dir) in hklm_pol_dirs {
        push_pol_root(*region, pol_dir.clone());
    }
    // Check UAC VirtualStore first so user-written non-elevated `login_w.bin` takes priority over
    // any empty install-time stub under `C:\Program Files (x86)`.
    if let Some(local) = local_appdata {
        let vs = local.join("VirtualStore");
        for pf_sub in ["Program Files (x86)", "Program Files"] {
            for (publisher, def_reg) in [("SquareEnix", Region::Us), ("SQUARE", Region::Jp)] {
                let pol = vs
                    .join(pf_sub)
                    .join("PlayOnline")
                    .join(publisher)
                    .join("PlayOnlineViewer");
                push_pol_root(def_reg, pol);
            }
        }
    }
    for base in program_files_dirs {
        for (publisher, def_reg) in [("SquareEnix", Region::Us), ("SQUARE", Region::Jp)] {
            let pol = base
                .join("PlayOnline")
                .join(publisher)
                .join("PlayOnlineViewer");
            push_pol_root(def_reg, pol);
        }
    }
    found
}

#[cfg(windows)]
fn read_hklm_pol_install_dirs() -> Vec<(Region, PathBuf)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
        KEY_WOW64_32KEY, REG_EXPAND_SZ, REG_SZ,
    };

    let to_wide = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(Some(0))
            .collect()
    };
    let val_1000 = to_wide("1000");
    let mut out = Vec::new();
    for (region, subkey) in [
        (Region::Us, r"SOFTWARE\PlayOnlineUS\InstallFolder"),
        (Region::Eu, r"SOFTWARE\PlayOnlineEU\InstallFolder"),
        (Region::Jp, r"SOFTWARE\PlayOnline\InstallFolder"),
    ] {
        let subkey_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_WOW64_32KEY,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            continue;
        }
        let mut ty = 0u32;
        let mut bytes = 0u32;
        let q1 = unsafe {
            RegQueryValueExW(
                hkey,
                val_1000.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut bytes,
            )
        };
        if q1 == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) && (2..=4096).contains(&bytes) {
            let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
            let mut len = (buf.len() * 2) as u32;
            let q2 = unsafe {
                RegQueryValueExW(
                    hkey,
                    val_1000.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut len,
                )
            };
            if q2 == 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                if let Ok(s) = String::from_utf16(&buf[..end]) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push((region, PathBuf::from(trimmed)));
                    }
                }
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
    }
    out
}

/// Discover native PlayOnline Viewer member files (`usr/all/login_w.bin`) across configured
/// installations, HKLM `InstallFolder\1000`, UAC `VirtualStore`, and US/EU/JP PlayOnline roots.
pub fn discover_playonline_member_files(installations: &[Installation]) -> Vec<(Region, PathBuf)> {
    let configured: Vec<(Region, PathBuf)> = installations
        .iter()
        .filter(|i| !i.pol_dir.trim().is_empty())
        .map(|i| (i.region, PathBuf::from(i.pol_dir.trim())))
        .collect();

    #[cfg(windows)]
    {
        let hklm = read_hklm_pol_install_dirs();
        let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let mut pf_dirs = Vec::new();
        for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(env_var) {
                let p = PathBuf::from(base);
                if !pf_dirs.contains(&p) {
                    pf_dirs.push(p);
                }
            }
        }
        collect_pol_member_candidates_from_roots(
            &configured,
            &hklm,
            local_appdata.as_deref(),
            &pf_dirs,
        )
    }
    #[cfg(not(windows))]
    {
        collect_pol_member_candidates_from_roots(&configured, &[], None, &[])
    }
}

/// Read-only native PlayOnline Viewer member importer (`login_w.bin` + optional `noramim.bin`).
///
/// Format & crypto verified against PlayOnline Viewer `app.dll`:
/// - Magic `"PlayOnline Login Setting File Ver 1.2\0"`, header `0x74`, record `0x5370`, checksums `0x52F4`/`0x52F8`.
/// - `SPS000` password key envelope (`KEY_SEED = 0xEF81_ED75`) read from Windows HKLM (`WOW6432Node`)
///   or Wine prefix `system.reg` on Linux.
/// - Deleted records on the free list are strictly excluded and never imported.
pub fn import_from_playonline(
    login_w_path: &Path,
    region: Region,
    install_id: Option<&str>,
) -> Result<ImportBundle, ImportError> {
    const MAX_LOGIN_FILE: u64 = 1024 * 1024;
    let meta = std::fs::symlink_metadata(login_w_path)?;
    if !meta.is_file() || meta.len() > MAX_LOGIN_FILE {
        return Err(ImportError::Format("PlayOnline login_w.bin is missing or invalid".into()));
    }
    let mut data = std::fs::read(login_w_path)?;
    let parent_dir = login_w_path.parent().unwrap_or_else(|| Path::new("."));
    let key_path = join_case_insensitive(parent_dir, std::ffi::OsStr::new("noramim.bin"));
    let mut noramim = if key_path.is_file() {
        let km = std::fs::symlink_metadata(&key_path)?;
        if km.len() != 512 {
            zeroize_bytes(&mut data);
            return Err(ImportError::Format("noramim.bin has unexpected size".into()));
        }
        Some(std::fs::read(&key_path)?)
    } else {
        None
    };

    let mut pw_keys = pol_member::resolve_password_keys(login_w_path, region);
    let parsed_res = pol_member::parse_login_w(&data, noramim.as_deref(), &pw_keys);
    zeroize_bytes(&mut data);
    if let Some(ref mut n) = noramim {
        zeroize_bytes(n);
    }
    for k in &mut pw_keys {
        zeroize_bytes(k);
    }
    let parsed = parsed_res?;
    let target_install_id = install_id
        .map(str::to_string)
        .unwrap_or_else(|| match region {
            Region::Us => "retail-us".into(),
            Region::Eu => "retail-eu".into(),
            Region::Jp => "retail-jp".into(),
        });

    let mut accounts = Vec::with_capacity(parsed.len());
    for (idx, mut member) in parsed.into_iter().enumerate() {
        let pol_id = std::mem::take(&mut member.pol_id);
        let profile = AccountProfile {
            id: format!("pol-{}", slugify(&pol_id, idx)),
            name: std::mem::take(&mut member.label),
            pol_id,
            install_id: target_install_id.clone(),
            target: ServerTarget::Retail { region },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: idx == 0,
            auto_login_slot: Some(1),
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            ashita_ini: None,
            portrait: None,
        };
        let credentials = AccountCredentials {
            se_id: std::mem::take(&mut member.se_id),
            se_password: String::new(), // PlayOnline never stores Square Enix passwords on disk
            pol_password: std::mem::take(&mut member.pol_password),
            lsb_username: String::new(),
            lsb_password: String::new(),
            totp_secret: None,
        };
        accounts.push(ImportedAccount {
            profile,
            credentials,
        });
    }

    Ok(ImportBundle {
        source_name: "PlayOnline Viewer",
        accounts,
        ..Default::default()
    })
}

mod pol_member {
    use super::ImportError;
    use crystal_ipc::Region;
    use std::path::Path;
    #[cfg(not(windows))]
    use std::path::PathBuf;

    pub(super) const HEADER: usize = 0x74;
    pub(super) const RECORD: usize = 0x5370;
    pub(super) const CHECKSUM: usize = 0x52F4;
    pub(super) const PASSWORD_SUM: usize = 0x52F8;
    pub(super) const MAGIC: &[u8] = b"PlayOnline Login Setting File Ver 1.2\0";
    const MAX_RECORDS: usize = 21;
    pub(super) const KEY_SEED: u32 = 0xEF81_ED75;
    pub(super) const KEY_ALPHABET: &[u8; 32] = b"aiueohklmnpwAIUEOHKLMNPW01234567";
    pub(super) const KEY_PATH_BYTES: usize = 0x744;

    pub(super) struct ParsedMember {
        pub label: String,
        pub pol_id: String,
        pub se_id: String,
        pub pol_password: String,
    }

    impl Drop for ParsedMember {
        fn drop(&mut self) {
            crate::util::zeroize_string(&mut self.label);
            crate::util::zeroize_string(&mut self.pol_id);
            crate::util::zeroize_string(&mut self.se_id);
            crate::util::zeroize_string(&mut self.pol_password);
        }
    }

    fn zero_bytes(buf: &mut [u8]) {
        crate::util::zeroize_bytes(buf);
    }

    fn fmt_err(msg: &str) -> ImportError {
        ImportError::Format(msg.into())
    }

    fn word(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn set_word(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn byte_sum(bytes: &[u8]) -> u32 {
        bytes.iter().map(|&b| u32::from(b)).sum()
    }

    pub(super) fn parse_login_w(
        data: &[u8],
        noramim: Option<&[u8]>,
        password_keys: &[[u8; 8]],
    ) -> Result<Vec<ParsedMember>, ImportError> {
        if data.len() < HEADER
            || !data.starts_with(MAGIC)
            || word(data, 0x40) as usize != HEADER
            || word(data, 0x44) as usize != RECORD
            || word(data, 0x48) != !word(data, 0x4C)
        {
            return Err(fmt_err("PlayOnline member file is damaged or unsupported"));
        }
        let capacity = word(data, 0x60) as usize;
        let count = word(data, 0x50) as usize;
        if capacity > MAX_RECORDS || count > capacity || data.len() != HEADER + capacity * RECORD {
            return Err(fmt_err("PlayOnline member file header counts are invalid"));
        }

        let mut prepared_key = noramim.map(prepare_key).transpose()?;
        let mut records: Vec<Vec<u8>> = Vec::with_capacity(capacity);
        let mut restored_sum = byte_sum(&data[..HEADER]);
        for chunk in data[HEADER..].as_chunks::<RECORD>().0 {
            let mut rec = chunk.to_vec();
            match &prepared_key {
                Some(k) => decode_record(&mut rec, k),
                None => decode_legacy_record(&mut rec),
            }
            let sum = byte_sum(&rec);
            if sum.wrapping_sub(byte_sum(&rec[CHECKSUM..CHECKSUM + 4])) != word(&rec, CHECKSUM) {
                zero_bytes(&mut rec);
                if let Some(ref mut k) = prepared_key {
                    zero_bytes(k);
                }
                return Err(fmt_err(
                    "Could not decode PlayOnline member file (ensure noramim.bin is beside login_w.bin)",
                ));
            }
            let pw_sum = word(&rec, PASSWORD_SUM);
            if pw_sum > 16 * 255 {
                zero_bytes(&mut rec);
                return Err(fmt_err("Invalid PlayOnline password checksum"));
            }
            restored_sum = restored_sum
                .wrapping_add(sum)
                .wrapping_sub(byte_sum(&rec[0x10..0x20]))
                .wrapping_add(pw_sum);
            records.push(rec);
        }
        if let Some(ref mut k) = prepared_key {
            zero_bytes(k);
        }
        if restored_sum != word(data, 0x48) {
            for r in &mut records {
                zero_bytes(r);
            }
            return Err(fmt_err("PlayOnline member file global checksum mismatch"));
        }

        // Validate active doubly-linked chain + disjoint free list so deleted slots are never read.
        let mut chain = Vec::with_capacity(count);
        let mut visited = vec![false; capacity];
        let mut current = word(data, 0x54) as i32;
        let mut previous = -1i32;
        for _ in 0..count {
            if current < 0 || current as usize >= capacity || visited[current as usize] {
                return Err(fmt_err("Invalid active PlayOnline member list"));
            }
            let idx = current as usize;
            if word(&records[idx], 0) as i32 != previous {
                return Err(fmt_err("Broken active PlayOnline member link"));
            }
            visited[idx] = true;
            chain.push(idx);
            previous = current;
            current = word(&records[idx], 4) as i32;
        }
        if current != -1 || word(data, 0x58) as i32 != previous {
            return Err(fmt_err("Active PlayOnline member chain tail mismatch"));
        }
        current = word(data, 0x5C) as i32;
        while current != -1 {
            if current < 0 || current as usize >= capacity || visited[current as usize] {
                return Err(fmt_err("Corrupt PlayOnline free list"));
            }
            visited[current as usize] = true;
            current = word(&records[current as usize], 4) as i32;
        }
        if visited.iter().any(|&v| !v) {
            return Err(fmt_err("Unreferenced PlayOnline member slot"));
        }

        let mut out = Vec::new();
        for (position, idx) in chain.into_iter().enumerate() {
            let rec = &records[idx];
            let id_bytes = decode_field(&rec[8..16]);
            // Position 0 is the built-in Guest slot (leading NUL).
            if id_bytes.first() == Some(&0) {
                continue;
            }
            if position == 0 || !id_bytes.iter().all(u8::is_ascii_alphanumeric) {
                return Err(fmt_err("Invalid PlayOnline ID in member record"));
            }
            let pol_id = String::from_utf8(id_bytes)
                .map_err(|_| fmt_err("Non-UTF8 PlayOnline ID"))?;
            let label_raw = nul_field(&rec[0x38..0x4D], rec[0x4D] as usize)?;
            let label = decode_display_name(&label_raw, &pol_id);
            let se_raw = nul_field(&rec[0x5358..0x5369], rec[0x5369] as usize)?;
            let se_id = if se_raw.is_ascii()
                && !se_raw.iter().any(u8::is_ascii_control)
                && se_raw.len() <= 16
            {
                String::from_utf8(se_raw).unwrap_or_default()
            } else {
                String::new()
            };
            let pol_password = recover_password(rec, password_keys).unwrap_or_default();
            out.push(ParsedMember {
                label,
                pol_id,
                se_id,
                pol_password,
            });
        }
        for r in &mut records {
            zero_bytes(r);
        }
        Ok(out)
    }

    fn prepare_key(raw: &[u8]) -> Result<[u8; 512], ImportError> {
        let mut key: [u8; 512] = raw
            .try_into()
            .map_err(|_| fmt_err("noramim.bin must be 512 bytes"))?;
        for i in 0..256 {
            key[i] ^= [0xCD, 0xCE, 0xD1, 0xC0][i % 4];
            key[i + 256] ^= [0xCC, 0xC8, 0xCC, 0xC8][i % 4];
        }
        let mut seen = [false; 256];
        for &b in &key[256..] {
            if seen[b as usize] {
                zero_bytes(&mut key);
                return Err(fmt_err("noramim.bin substitution table is invalid"));
            }
            seen[b as usize] = true;
        }
        Ok(key)
    }

    fn decode_record(record: &mut [u8], key: &[u8; 512]) {
        for _ in 0..3 {
            let mut feedback = [0u8; 256];
            feedback.copy_from_slice(&key[..256]);
            for (i, byte) in record.iter_mut().enumerate() {
                let enc = *byte;
                *byte ^= feedback[i & 255];
                feedback[(i + 1) & 255] ^= enc;
            }
            for first in [128usize, record.len() % 256, 0] {
                for start in (first..record.len().saturating_sub(255)).step_by(256) {
                    let block: [u8; 256] = record[start..start + 256].try_into().unwrap();
                    for i in 0..256 {
                        record[start + i] = block[key[256 + i] as usize];
                    }
                }
            }
            zero_bytes(&mut feedback);
        }
    }

    fn decode_legacy_record(record: &mut [u8]) {
        const KEY: [u8; 8] = 0x8324_A3D9_4FF1_377Bu64.to_le_bytes();
        unmask(record, &KEY);
    }

    fn unmask(bytes: &mut [u8], key: &[u8; 8]) {
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = byte.wrapping_sub(key[i % 8] ^ i as u8) ^ key[i % 8];
        }
    }

    fn decode_field(encoded: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; encoded.len()];
        for (i, &byte) in encoded.iter().enumerate() {
            out[encoded.len() - 1 - i] =
                byte.rotate_right((i % 8) as u32) ^ if i % 2 == 1 { 0xFF } else { 0 };
        }
        out
    }

    fn nul_field(block: &[u8], len: usize) -> Result<Vec<u8>, ImportError> {
        if len == 0 || len > block.len() {
            return Err(fmt_err("Invalid PlayOnline string length"));
        }
        let mut bytes = decode_field(&block[..len]);
        if bytes.last() != Some(&0) || bytes[..len - 1].contains(&0) {
            zero_bytes(&mut bytes);
            return Err(fmt_err("Invalid NUL-terminated PlayOnline string"));
        }
        bytes.pop();
        Ok(bytes)
    }

    fn decode_display_name(bytes: &[u8], fallback_pol_id: &str) -> String {
        if bytes.is_ascii() && !bytes.iter().any(u8::is_ascii_control) {
            let s = String::from_utf8_lossy(bytes).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn MultiByteToWideChar(
                    code_page: u32,
                    flags: u32,
                    multi_byte_str: *const u8,
                    multi_byte_len: i32,
                    wide_char_str: *mut u16,
                    wide_char_len: i32,
                ) -> i32;
            }
            let mut wide = [0u16; 64];
            let written = unsafe {
                MultiByteToWideChar(
                    932,
                    0x0000_0008, // MB_ERR_INVALID_CHARS
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    wide.as_mut_ptr(),
                    wide.len() as i32,
                )
            };
            if written > 0
                && let Ok(s) = String::from_utf16(&wide[..written as usize])
                && !s.chars().any(char::is_control)
                && !s.trim().is_empty()
            {
                return s.trim().to_string();
            }
        }
        format!("PlayOnline {fallback_pol_id}")
    }

    pub(super) fn recover_password(record: &[u8], keys: &[[u8; 8]]) -> Option<String> {
        let len = record[0x20] as usize;
        if word(record, 0x24) != 1 || !(2..=16).contains(&len) {
            return None;
        }
        let mut recovered: Option<String> = None;
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                continue;
            }
            let mut field: [u8; 16] = record[0x10..0x20].try_into().ok()?;
            unmask(&mut field, key);
            let sum_ok = byte_sum(&field) == word(record, PASSWORD_SUM);
            if !sum_ok {
                zero_bytes(&mut field);
                continue;
            }
            let Ok(mut plain) = nul_field(&field, len) else {
                zero_bytes(&mut field);
                continue;
            };
            zero_bytes(&mut field);
            if !plain.iter().all(|b| (32..=126).contains(b)) {
                zero_bytes(&mut plain);
                continue;
            }
            if recovered.is_some() {
                zero_bytes(&mut plain);
                return None;
            }
            recovered = String::from_utf8(plain).ok();
        }
        recovered
    }

    fn rotate_path_words(bytes: &mut [u8]) {
        let first = word(bytes, 0);
        for i in 0..256 {
            let next = if i == 255 {
                first
            } else {
                word(bytes, (i + 1) * 4)
            };
            let val = (word(bytes, i * 4) << 1) | (next >> 31);
            set_word(bytes, i * 4, val);
        }
    }

    /// Decode `SPS000` registry binary envelope (`app.dll` `0x101B0037`) into the local key-file path.
    pub(super) fn decode_sps000_key_path(raw: &[u8]) -> Option<String> {
        if raw.len() != KEY_PATH_BYTES {
            return None;
        }
        let mut decoded = raw.to_vec();
        let (mut seed, mut feedback) = (KEY_SEED, KEY_SEED);
        for offset in (0..KEY_PATH_BYTES).step_by(4) {
            let enc = word(&decoded, offset);
            set_word(&mut decoded, offset, enc ^ feedback);
            feedback ^= enc.wrapping_add(seed);
            seed = seed.rotate_right(1);
        }
        let mut perm = [0usize; 512];
        let mut seen = [false; 512];
        for (i, slot) in perm.iter_mut().enumerate() {
            let bit = i * 9;
            let off = 0x104 + bit / 8;
            let pair = u16::from_be_bytes([decoded[off], decoded[off + 1]]);
            let index = ((pair >> (7 - bit % 8)) & 511) as usize;
            if seen[index] {
                zero_bytes(&mut decoded);
                return None;
            }
            seen[index] = true;
            *slot = index;
        }
        let mut payload = decoded[0x344..].to_vec();
        let orig = payload.clone();
        for (i, &index) in perm.iter().enumerate() {
            payload[i * 2..i * 2 + 2].copy_from_slice(&orig[index * 2..index * 2 + 2]);
        }
        rotate_path_words(&mut payload);
        for half in 0..2 {
            let half_orig = payload[half * 512..(half + 1) * 512].to_vec();
            for (i, &index) in perm.iter().enumerate() {
                payload[half * 512 + i] = half_orig[index];
            }
        }
        rotate_path_words(&mut payload);
        let mut fb = [0u32; 64];
        for (i, slot) in fb.iter_mut().enumerate() {
            *slot = word(&decoded, 4 + i * 4);
        }
        let mut checksum = KEY_SEED;
        for i in 0..256 {
            let enc = word(&payload, i * 4);
            let val = enc ^ fb[i % 64];
            fb[(i + 1) % 64] ^= enc;
            let val =
                ((val >> 4) & 0x00F0_00F0) | ((val & 0x00F0_00F0) << 4) | (val & 0xF00F_F00F);
            set_word(&mut payload, i * 4, val);
            checksum = checksum.wrapping_add(val);
        }
        let expected_sum = word(&decoded, 0);
        zero_bytes(&mut decoded);
        if checksum != expected_sum {
            zero_bytes(&mut payload);
            return None;
        }
        let wide: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        zero_bytes(&mut payload);
        let end = wide.iter().position(|&u| u == 0)?;
        let path = String::from_utf16(&wide[..end]).ok()?;
        let b = path.as_bytes();
        if b.len() < 3
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || !matches!(b[2], b'\\' | b'/')
            || path.chars().any(char::is_control)
        {
            return None;
        }
        Some(path)
    }

    /// Decode the 26-byte base32+CRLF password key file bound to `path` (`app.dll` `0x101B02DF`).
    pub(super) fn decode_password_key_file(raw: &[u8], path: &str) -> Option<[u8; 8]> {
        if raw.len() != 26 || &raw[24..] != b"\r\n" {
            return None;
        }
        let mut decoded = [0u8; 15];
        for (group, input) in raw[..24].as_chunks::<8>().0.iter().enumerate() {
            let mut bits = 0u64;
            for byte in input {
                bits = (bits << 5) | KEY_ALPHABET.iter().position(|v| v == byte)? as u64;
            }
            decoded[group * 5..group * 5 + 5].copy_from_slice(&bits.to_be_bytes()[3..]);
        }
        if u16::from_le_bytes([decoded[2], decoded[3]]) != 8 {
            return None;
        }
        let initial = path.encode_utf16().fold(KEY_SEED, |sum, unit| {
            sum.rotate_left(1).wrapping_add(u32::from(unit))
        });
        let mut seed = initial;
        let mut key = [0u8; 8];
        for i in 0..8 {
            key[i] = decoded[i + 4] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        let checksum = initial.wrapping_add(byte_sum(&key)) as u16;
        if checksum != u16::from_le_bytes([decoded[0], decoded[1]]) {
            zero_bytes(&mut key);
            return None;
        }
        for i in 12..15 {
            if decoded[i] != decoded[i - 1] ^ seed as u8 {
                zero_bytes(&mut key);
                return None;
            }
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        Some(key)
    }

    fn region_registry_subkey(region: Region) -> &'static str {
        match region {
            Region::Us => r"SOFTWARE\PlayOnlineUS\SquareEnix\PlayOnlineViewer",
            Region::Eu => r"SOFTWARE\PlayOnlineEU\SquareEnix\PlayOnlineViewer",
            Region::Jp => r"SOFTWARE\PlayOnline\SQUARE\PlayOnlineViewer",
        }
    }

    #[cfg(not(windows))]
    pub(super) fn parse_wine_sps000_from_system_reg(text: &str, region: Region) -> Option<Vec<u8>> {
        let target_section = match region {
            Region::Us => "software\\\\wow6432node\\\\playonlineus\\\\squareenix\\\\playonlineviewer",
            Region::Eu => "software\\\\wow6432node\\\\playonlineeu\\\\squareenix\\\\playonlineviewer",
            Region::Jp => "software\\\\wow6432node\\\\playonline\\\\square\\\\playonlineviewer",
        };
        let alt_section = target_section.replace("wow6432node\\\\", "");
        let mut in_section = false;
        let mut collecting = false;
        let mut hex_acc = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                if collecting {
                    break;
                }
                let low = trimmed.to_ascii_lowercase();
                in_section = low.contains(target_section) || low.contains(&alt_section);
                continue;
            }
            if !in_section {
                continue;
            }
            if !collecting {
                if let Some(rest) = trimmed
                    .strip_prefix("\"SPS000\"=hex:")
                    .or_else(|| trimmed.strip_prefix("\"sps000\"=hex:"))
                {
                    collecting = true;
                    hex_acc.push_str(rest.trim_end_matches('\\'));
                    if !trimmed.ends_with('\\') {
                        break;
                    }
                }
            } else {
                hex_acc.push_str(trimmed.trim_end_matches('\\'));
                if !trimmed.ends_with('\\') {
                    break;
                }
            }
        }
        if hex_acc.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(KEY_PATH_BYTES);
        for part in hex_acc.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            out.push(u8::from_str_radix(p, 16).ok()?);
        }
        (out.len() == KEY_PATH_BYTES).then_some(out)
    }

    #[cfg(not(windows))]
    fn find_wine_prefix_root(path: &Path) -> Option<PathBuf> {
        let mut cur = path.parent();
        while let Some(dir) = cur {
            if dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("drive_c"))
            {
                return dir.parent().map(Path::to_path_buf);
            }
            cur = dir.parent();
        }
        None
    }

    #[cfg(not(windows))]
    pub(super) fn resolve_wine_drive_c_path(prefix: &Path, win_path: &str) -> Option<PathBuf> {
        let b = win_path.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
            return None;
        }
        let mut cur = crate::util::join_case_insensitive(prefix, std::ffi::OsStr::new("drive_c"));
        for seg in win_path[3..].split(['\\', '/']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." || seg.contains('\0') {
                return None;
            }
            cur = crate::util::join_case_insensitive(&cur, std::ffi::OsStr::new(seg));
        }
        Some(cur)
    }

    pub(super) fn resolve_password_keys(login_w_path: &Path, region: Region) -> Vec<[u8; 8]> {
        #[cfg(windows)]
        {
            let _ = login_w_path;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::System::Registry::{
                RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
                KEY_QUERY_VALUE, KEY_WOW64_32KEY, REG_BINARY,
            };
            let subkey_w: Vec<u16> = std::ffi::OsStr::new(region_registry_subkey(region))
                .encode_wide()
                .chain(Some(0))
                .collect();
            let val_w: Vec<u16> = std::ffi::OsStr::new("SPS000")
                .encode_wide()
                .chain(Some(0))
                .collect();
            let mut hkey: HKEY = std::ptr::null_mut();
            let open_rc = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    subkey_w.as_ptr(),
                    0,
                    KEY_QUERY_VALUE | KEY_WOW64_32KEY,
                    &mut hkey,
                )
            };
            if open_rc != 0 || hkey.is_null() {
                return Vec::new();
            }
            let mut blob = [0u8; KEY_PATH_BYTES];
            let mut ty = 0u32;
            let mut len = KEY_PATH_BYTES as u32;
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    val_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    blob.as_mut_ptr(),
                    &mut len,
                )
            };
            unsafe {
                RegCloseKey(hkey);
            }
            if rc != 0 || ty != REG_BINARY || len as usize != KEY_PATH_BYTES {
                zero_bytes(&mut blob);
                return Vec::new();
            }
            let path = decode_sps000_key_path(&blob);
            zero_bytes(&mut blob);
            let Some(win_path) = path else {
                return Vec::new();
            };
            if let Ok(mut raw) = std::fs::read(&win_path) {
                let decoded = decode_password_key_file(&raw, &win_path);
                zero_bytes(&mut raw);
                if let Some(key) = decoded {
                    return vec![key];
                }
            }
            Vec::new()
        }
        #[cfg(not(windows))]
        {
            let _ = region_registry_subkey(region);
            let Some(prefix) = find_wine_prefix_root(login_w_path) else {
                return Vec::new();
            };
            let reg_path = crate::util::join_case_insensitive(&prefix, std::ffi::OsStr::new("system.reg"));
            let Ok(reg_text) = std::fs::read_to_string(reg_path) else {
                return Vec::new();
            };
            let Some(mut blob) = parse_wine_sps000_from_system_reg(&reg_text, region) else {
                return Vec::new();
            };
            let path = decode_sps000_key_path(&blob);
            zero_bytes(&mut blob);
            let Some(win_path) = path else {
                return Vec::new();
            };
            // Translate `C:\Users\...` case-insensitively into `<prefix>/drive_c/users/...`.
            let Some(host_path) = resolve_wine_drive_c_path(&prefix, &win_path) else {
                return Vec::new();
            };
            if let Ok(mut raw) = std::fs::read(&host_path) {
                let decoded = decode_password_key_file(&raw, &win_path);
                zero_bytes(&mut raw);
                if let Some(key) = decoded {
                    return vec![key];
                }
            }
            Vec::new()
        }
    }
}

/// Locate a Crystal Launcher 1.2.x data folder inside `root` (`Data\` for 1.2.9,
/// `iced-launcher\` for <= 1.2.8, or `test-launcher\` fallback).
pub fn crystal_v1_data_dir_in(root: &Path) -> Option<PathBuf> {
    let has_v1_files = |dir: &Path| {
        dir.join("accounts.dpapi").is_file()
            || dir.join("settings.json").is_file()
            || dir.join("features.json").is_file()
            || dir.join("playtime.json").is_file()
    };
    for sub in ["Data", "iced-launcher", "test-launcher"] {
        let dir = root.join(sub);
        if has_v1_files(&dir) {
            return Some(dir);
        }
    }
    None
}

/// Locate the default Crystal Launcher 1.2.x data directory on Windows (`%LOCALAPPDATA%\Crystal Launcher`).
pub fn crystal_v1_data_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let root = PathBuf::from(local).join("Crystal Launcher");
    crystal_v1_data_dir_in(&root)
}

/// Resolve the Crystal Launcher 1.2.x root directory (`%LOCALAPPDATA%\Crystal Launcher`)
/// from a `v1_data_dir` path (`...\Data` -> parent, otherwise `v1_data_dir` itself).
pub fn crystal_v1_root_dir(v1_data_dir: &Path) -> Option<PathBuf> {
    let is_data_dir = v1_data_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("data"));
    if is_data_dir {
        v1_data_dir.parent().map(Path::to_path_buf)
    } else {
        Some(v1_data_dir.to_path_buf())
    }
}

/// Locate the default Forest roaming data directory on Windows.
pub fn forest_data_dir() -> Option<PathBuf> {
    let roaming = std::env::var("APPDATA").ok()?;
    let dir = PathBuf::from(roaming).join("Forest");
    dir.join("creds.dat").exists().then_some(dir)
}

/// Compute Crystal Launcher 1.2.x's exact SHA-1 account key (`backend::account_key`).
///
/// Verified against Crystal Launcher v1.2.9:
/// - Retail: `SHA1("retail\0\0\0" || POL_ID.to_ascii_uppercase())`
/// - Private: `SHA1("private\0" || server.trim().to_ascii_lowercase() || "\0" || username)`
pub fn crystal_v1_account_key(is_retail: bool, server: &str, pol_id: &str) -> String {
    let mut hasher = Sha1::new();
    if is_retail {
        hasher.update(b"retail\0\0");
        hasher.update(&[0]);
        hasher.update(pol_id.to_ascii_uppercase().as_bytes());
    } else {
        hasher.update(b"private\0");
        hasher.update(server.trim().to_ascii_lowercase().as_bytes());
        hasher.update(&[0]);
        hasher.update(pol_id.as_bytes());
    }
    hasher.finalize_hex()
}

/// Import accounts, DPAPI credentials, installations, groups, window layouts, keyboard &
/// controller hotkeys, playtime history, companion programs, and preferences read-only from
/// Crystal Launcher 1.2.x (`Data\` or legacy `iced-launcher\`).
pub fn import_from_crystal_v1(data_dir: &Path) -> Result<ImportBundle, ImportError> {
    let dpapi_path = data_dir.join("accounts.dpapi");
    let has_any = dpapi_path.is_file()
        || data_dir.join("settings.json").is_file()
        || data_dir.join("features.json").is_file()
        || data_dir.join("playtime.json").is_file();
    if !has_any {
        return Err(ImportError::NotFound("Crystal 1.2.x"));
    }

    let records = if dpapi_path.is_file() {
        let encrypted = std::fs::read(&dpapi_path)?;
        let mut plain =
            dpapi_unprotect(&encrypted).map_err(|e| ImportError::Decrypt(e.to_string()))?;
        let parsed = parse_xiac(&plain);
        zeroize_bytes(&mut plain);
        parsed?
    } else {
        Vec::new()
    };

    import_crystal_v1_from_records(data_dir, records)
}

pub(crate) fn import_crystal_v1_from_records(
    data_dir: &Path,
    records: Vec<XiacRecord>,
) -> Result<ImportBundle, ImportError> {
    let settings_val: Option<serde_json::Value> =
        std::fs::read_to_string(data_dir.join("settings.json"))
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok());
    let settings: CrystalV1Settings = settings_val
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let features_val: Option<serde_json::Value> =
        std::fs::read_to_string(data_dir.join("features.json"))
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok());
    let features = parse_v1_features(features_val.as_ref());

    let playtime: CrystalV1PlaytimeFile = std::fs::read_to_string(data_dir.join("playtime.json"))
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default();

    let default_hook = parse_v1_launch_with(settings.launch_with.as_deref());
    let explicit_preferred_wrapper = if settings.dgvoodoo == Some(false) {
        Some(GraphicsWrapper::Native)
    } else if settings.dgvoodoo == Some(true)
        || settings.reshade.as_ref().is_some_and(|r| r.enabled)
    {
        Some(GraphicsWrapper::DgVoodoo2)
    } else {
        None
    };
    let install_wrapper = explicit_preferred_wrapper.unwrap_or(if cfg!(target_os = "windows") {
        GraphicsWrapper::DgVoodoo2
    } else {
        GraphicsWrapper::DxvkD3d8
    });

    // Build installations from global `install_path` + any per-account `account_installs` overrides.
    let mut installations: Vec<Installation> = Vec::new();
    let mut install_id_by_path: HashMap<String, String> = HashMap::new();
    let mut register_install = |raw_path: &str, region: Region, suggested_id: String| -> Option<String> {
        let cleaned = strip_win_verbatim_prefix(raw_path.trim())
            .trim_end_matches(['\\', '/'])
            .to_string();
        if cleaned.is_empty() {
            return None;
        }
        let norm = cleaned.to_ascii_lowercase();
        if let Some(existing) = install_id_by_path.get(&norm) {
            return Some(existing.clone());
        }
        let mut inst = build_retail_install(&suggested_id, &cleaned, region);
        inst.wrapper = install_wrapper;
        let id = inst.id.clone();
        installations.push(inst);
        install_id_by_path.insert(norm, id.clone());
        Some(id)
    };

    let primary_region = records
        .iter()
        .find(|r| r.mode == 1)
        .map(|r| v1_region(r.region_code))
        .unwrap_or(Region::Us);

    let default_install_id = settings
        .install_path
        .as_deref()
        .and_then(|p| register_install(p, primary_region, "crystal-v1-retail".into()))
        .unwrap_or_else(|| match primary_region {
            Region::Us => "retail-us".into(),
            Region::Eu => "retail-eu".into(),
            Region::Jp => "retail-jp".into(),
        });

    // Aggregate `playtime.json` per v1 account_key (merging `#slot` entries).
    let mut playtime_by_key: HashMap<String, (u64, u32, u64)> = HashMap::new();
    for (client_id, entry) in &playtime.clients {
        let acct_key = strip_client_slot(client_id);
        let agg = playtime_by_key.entry(acct_key.to_string()).or_default();
        agg.0 = agg.0.saturating_add(entry.total_secs);
        agg.1 = agg.1.saturating_add(entry.sessions.min(u32::MAX as u64) as u32);
        agg.2 = agg.2.max(entry.last_played);
    }

    // Index `layouts.saved` & `layouts.start` by v1 account_key (preferring slot-less or slot #1).
    let mut saved_layout_by_key: HashMap<String, (&V1SavedLayout, u8)> = HashMap::new();
    for (client_id, layout) in &features.layouts.saved {
        let (acct_key, slot_rank) = split_client_slot_rank(client_id);
        let replace = saved_layout_by_key
            .get(acct_key)
            .is_none_or(|&(_, prev_rank)| slot_rank < prev_rank);
        if replace {
            saved_layout_by_key.insert(acct_key.to_string(), (layout, slot_rank));
        }
    }
    let mut start_layout_by_key: HashMap<String, (&V1StartLayout, u8)> = HashMap::new();
    for (client_id, start) in &features.layouts.start {
        let (acct_key, slot_rank) = split_client_slot_rank(client_id);
        let replace = start_layout_by_key
            .get(acct_key)
            .is_none_or(|&(_, prev_rank)| slot_rank < prev_rank);
        if replace {
            start_layout_by_key.insert(acct_key.to_string(), (start, slot_rank));
        }
    }

    // Legacy `account_startup_signin` accounts without OTP evidence count as no-OTP.
    let mut no_otp_keys = settings.account_no_otp.clone();
    for k in &settings.legacy_startup_signin {
        if !settings.account_otp.contains(k) {
            no_otp_keys.insert(k.clone());
        }
    }

    // Sort records in exact `settings.account_order`, keeping any unlisted records at the end.
    let mut keyed_records: Vec<(String, XiacRecord)> = records
        .into_iter()
        .map(|rec| {
            let key = crystal_v1_account_key(rec.mode == 1, &rec.server, &rec.pol_id);
            (key, rec)
        })
        .collect();
    if !settings.account_order.is_empty() {
        let order_index: HashMap<&str, usize> = settings
            .account_order
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), i))
            .collect();
        keyed_records.sort_by_key(|(k, _)| {
            order_index.get(k.as_str()).copied().unwrap_or(usize::MAX)
        });
    }

    // Cache read-only Windows HKLM FFXI graphics/sound/gamepad settings per region so upgraded
    // users retain their exact resolution, window mode, sound, and controller bindings.
    let mut hklm_cfg_cache: HashMap<Region, VirtualGameConfig> = HashMap::new();

    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let mut v1_key_to_v2_id: HashMap<String, String> = HashMap::new();
    let mut accounts = Vec::with_capacity(keyed_records.len());

    for (idx, (v1_key, mut rec)) in keyed_records.into_iter().enumerate() {
        let is_retail = rec.mode == 1;
        let region = v1_region(rec.region_code);
        let target = if is_retail {
            ServerTarget::Retail { region }
        } else {
            let (host, data_port) = split_host_port(rec.server.trim());
            ServerTarget::LandSandBoat {
                name: host.clone(),
                host,
                auth_port: 54231,
                data_port,
                view_port: 54001,
                tls: true,
                hairpin: false,
                fingerprint_sha256: None,
            }
        };
        let hook = match rec.launcher_code {
            1 | 4 => HookLayer::Vanilla,
            2 => HookLayer::Windower4,
            3 => HookLayer::Ashita4,
            _ => default_hook,
        };

        // Ensure unique stable V2 account IDs even when two accounts share a display name.
        let base_id = format!("cv1-{}", slugify(&rec.name, idx));
        let mut id = base_id.clone();
        let mut suffix = 2usize;
        while !used_ids.insert(id.clone()) {
            id = format!("{base_id}-{suffix}");
            suffix += 1;
        }
        v1_key_to_v2_id.insert(v1_key.clone(), id.clone());

        let acct_install_id = settings
            .account_installs
            .get(&v1_key)
            .and_then(|p| register_install(p, region, format!("crystal-v1-{}", slugify(&rec.name, idx))))
            .unwrap_or_else(|| default_install_id.clone());

        let checked = match &settings.selected_accounts {
            Some(sel) => sel.contains(&v1_key),
            None => idx == 0,
        };

        let auto_login_slot = match settings.account_auto_login.get(&v1_key) {
            Some(al) if al.enabled => Some(al.character_slot.clamp(1, 16)),
            Some(_) => None,
            None => Some(1),
        };

        // Preserve v1.2.9's safe pre-sign-in behavior: accounts that require manual OTP (with no
        // stored TOTP key) are explicitly opted out so Crystal won't kick/prompt them on launch.
        let has_saved_totp = !rec.totp_secret.trim().is_empty();
        let pre_sign_in = if !is_retail {
            None
        } else if settings.account_otp.contains(&v1_key) && !has_saved_totp {
            Some(false)
        } else if no_otp_keys.contains(&v1_key) && settings.auto_sign_in == Some(true) {
            Some(true)
        } else {
            None
        };

        let mute_in_background = features
            .perf
            .accounts
            .get(&v1_key)
            .is_some_and(|p| p.mute_in_background);

        let (playtime_secs, sessions_count, last_played_epoch) =
            playtime_by_key.get(&v1_key).copied().unwrap_or((0, 0, 0));
        let last_played = (last_played_epoch > 0).then(|| format_unix_timestamp(last_played_epoch));

        let mut virtual_config = hklm_cfg_cache
            .entry(region)
            .or_insert_with(|| read_ffxi_hklm_virtual_config(region))
            .clone();

        let saved_rect = saved_layout_by_key
            .get(&v1_key)
            .map(|(saved, _)| &saved.rect)
            .filter(|r| r.w > 0 && r.h > 0);
        if let Some(rect) = saved_rect {
            virtual_config.window_pos = Some((rect.x, rect.y));
        }
        if features.layouts.launch_at_saved_size == Some(true) {
            if let Some((start, _)) = start_layout_by_key.get(&v1_key)
                && start.client.0 >= 320
                && start.client.1 >= 240
            {
                let (cw, ch) = (start.client.0 as u32, start.client.1 as u32);
                virtual_config.window_size = Some((cw, ch));
                virtual_config.dwords.insert("0001".into(), cw);
                virtual_config.dwords.insert("0002".into(), ch);
                let mode_val = match start.mode.as_deref() {
                    Some("Windowed") => Some(1),
                    Some("Borderless") => Some(3),
                    Some("Fullscreen") => Some(0),
                    _ => None,
                };
                if let Some(m) = mode_val {
                    virtual_config.dwords.insert("0034".into(), m);
                }
            } else if let Some(rect) = saved_rect {
                virtual_config.window_size = Some((rect.w as u32, rect.h as u32));
            }
        }

        let windower_profile = (!rec.windower_profile.trim().is_empty())
            .then(|| rec.windower_profile.trim().to_string());
        let ashita_ini =
            (!rec.ashita_ini.trim().is_empty()).then(|| rec.ashita_ini.trim().to_string());
        let totp_opt =
            (!rec.totp_secret.trim().is_empty()).then(|| rec.totp_secret.trim().to_string());

        let profile = AccountProfile {
            id,
            name: std::mem::take(&mut rec.name),
            pol_id: if is_retail { rec.pol_id.clone() } else { String::new() },
            install_id: acct_install_id,
            target,
            hook,
            eco: EcoMode::Full,
            checked,
            auto_login_slot,
            pre_sign_in,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            playtime_secs,
            sessions_count,
            last_played,
            mute_in_background,
            virtual_config,
            windower_profile,
            ashita_ini,
            portrait: None,
        };

        let credentials = if is_retail {
            AccountCredentials {
                se_id: std::mem::take(&mut rec.se_id),
                se_password: std::mem::take(&mut rec.se_password),
                pol_password: std::mem::take(&mut rec.pol_password),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: totp_opt,
            }
        } else {
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: String::new(),
                lsb_username: std::mem::take(&mut rec.pol_id),
                lsb_password: std::mem::take(&mut rec.pol_password),
                totp_secret: None,
            }
        };

        accounts.push(ImportedAccount {
            profile,
            credentials,
        });
    }

    // Translate saved selection groups from v1 SHA-1 keys to V2 account IDs.
    let mut groups = Vec::new();
    for (g_idx, grp) in settings.account_groups.iter().enumerate() {
        let name = grp.name.trim();
        if name.is_empty() {
            continue;
        }
        let account_ids: Vec<String> = grp
            .keys
            .iter()
            .filter_map(|k| v1_key_to_v2_id.get(k).cloned())
            .collect();
        if !account_ids.is_empty() {
            groups.push(AccountGroup {
                id: format!("cv1-grp-{}", slugify(name, g_idx)),
                name: name.to_string(),
                account_ids,
            });
        }
    }

    // Translate keyboard & controller hotkeys from `features.json`.
    let hotkeys = build_v1_hotkeys(&features, &v1_key_to_v2_id);

    // Translate companion programs (`open_with_game`).
    let companion_programs = if !settings.open_with_game.is_empty() {
        let list: Vec<CompanionProgram> = settings
            .open_with_game
            .iter()
            .filter(|p| !p.path.trim().is_empty())
            .map(|p| CompanionProgram {
                path: PathBuf::from(strip_win_verbatim_prefix(p.path.trim())),
                arguments: p.args.clone(),
                enabled: p.enabled,
            })
            .collect();
        (!list.is_empty()).then_some(list)
    } else {
        None
    };

    let language = settings.language.as_deref().and_then(|l| match l {
        "en" | "En" => Some(UiLanguage::English),
        "ja" | "Ja" => Some(UiLanguage::Japanese),
        _ => None,
    });

    let imported_settings = ImportedSettings {
        language,
        light_theme: settings.light_theme,
        privacy_mode: settings.privacy,
        close_to_tray: settings.close_to_tray,
        start_with_windows: settings.start_with_windows,
        controller_navigation: settings.controller_navigation,
        show_lookbar: settings.item_search,
        pre_sign_in: settings.auto_sign_in,
        keep_signed_in: settings.sign_in_after_game,
        close_games_instantly: settings.close_games_instantly,
        auto_check_updates: settings.launcher_auto_updates,
        auto_install_updates: settings.launcher_auto_restart,
        preferred_wrapper: explicit_preferred_wrapper,
        reshade_enabled: settings.reshade.as_ref().map(|r| r.enabled),
        ah_server: settings
            .ah_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        default_windower_profile: settings
            .windower_profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        default_ashita_ini: settings
            .ashita_boot_ini
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        installer_dir: if settings.installer_selected == Some(true) {
            settings
                .installer_path
                .as_deref()
                .map(|p| strip_win_verbatim_prefix(p.trim()).to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        },
        companion_programs,
        remember_windows: features.layouts.remember,
        restore_windows_on_launch: features.layouts.restore,
        restore_window_size: features.layouts.launch_at_saved_size,
        offer_relaunch: features.recovery.offer,
        auto_relaunch_crashes: features.recovery.auto_relaunch,
        backup_before_update: features.backups.before_update,
        backup_keep_count: features.backups.keep,
        mute_bg_boxes: features.perf.mute_background,
        discord_rpc: features.playtime.discord,
        record_playtime: features.playtime.record,
        hotkeys,
    };

    Ok(ImportBundle {
        source_name: "Crystal Launcher 1.2.x",
        accounts,
        installations,
        groups,
        windower_path: resolve_hook_dll(settings.windower_path.as_deref(), "Hook.dll"),
        ashita_path: resolve_hook_dll(settings.ashita_path.as_deref(), "Ashita.dll"),
        settings: imported_settings,
    })
}

/// Import accounts, DPAPI credentials, and Windower/Ashita paths read-only from Forest.
pub fn import_from_forest(data_dir: &Path) -> Result<ImportBundle, ImportError> {
    let creds_path = data_dir.join("creds.dat");
    if !creds_path.exists() {
        return Err(ImportError::NotFound("Forest"));
    }

    let mut creds_text = std::fs::read_to_string(&creds_path)?;
    let creds_res: Result<BTreeMap<String, ForestCredEntry>, _> =
        serde_json::from_str(creds_text.trim_start_matches('\u{feff}'));
    zeroize_string(&mut creds_text);
    let creds_map = creds_res.map_err(|e| ImportError::Format(format!("Forest creds.dat JSON: {e}")))?;

    let cfg: ForestConfig = std::fs::read_to_string(data_dir.join("config.json"))
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default();

    let default_hook = parse_hook_name(cfg.default_launcher.as_deref());

    // Respect Forest's AccountOrder first, then append any remaining accounts alphabetically
    let mut ordered_names: Vec<String> = Vec::new();
    for name in &cfg.account_order {
        if creds_map.contains_key(name) && !ordered_names.contains(name) {
            ordered_names.push(name.clone());
        }
    }
    for name in creds_map.keys() {
        if !ordered_names.contains(name) {
            ordered_names.push(name.clone());
        }
    }

    let mut accounts = Vec::with_capacity(ordered_names.len());
    for (idx, name) in ordered_names.into_iter().enumerate() {
        let Some(entry) = creds_map.get(&name) else {
            continue;
        };

        let password = entry
            .enc_password
            .as_deref()
            .and_then(decrypt_base64_dpapi)
            .unwrap_or_default();
        let totp = entry
            .enc_totp_secret
            .as_deref()
            .and_then(decrypt_base64_dpapi)
            .filter(|s| !s.trim().is_empty());

        let hook = entry
            .launcher
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_hook_name(Some(s)))
            .unwrap_or(default_hook);

        let checked = cfg.selected_accounts.iter().any(|s| s == &name);
        let auto_slot = if entry.ingame_slot > 0 {
            Some(entry.ingame_slot.min(16) as u8)
        } else {
            Some(1)
        };

        let profile = AccountProfile {
            id: format!("forest-{}", slugify(&name, idx)),
            name: name.clone(),
            pol_id: String::new(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook,
            eco: EcoMode::Full,
            checked,
            auto_login_slot: auto_slot,
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            ashita_ini: None,
            portrait: None,
        };

        let credentials = AccountCredentials {
            se_id: name,
            se_password: password,
            pol_password: String::new(),
            lsb_username: String::new(),
            lsb_password: String::new(),
            totp_secret: totp,
        };

        accounts.push(ImportedAccount {
            profile,
            credentials,
        });
    }

    Ok(ImportBundle {
        source_name: "Forest",
        accounts,
        windower_path: resolve_hook_dll(cfg.windower_exe.as_deref(), "Hook.dll"),
        ashita_path: resolve_hook_dll(cfg.ashita_exe.as_deref(), "Ashita.dll"),
        ..Default::default()
    })
}

// XIAC001 / XIAC002 / XIAC003 binary account store parser (Crystal Launcher 1.2.x `accounts.dpapi`).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XiacRecord {
    /// `0` = Private server, `1` = Retail PlayOnline.
    pub mode: u8,
    /// `0` = US, `1` = EU, `2` = JP.
    pub region_code: u8,
    pub name: String,
    pub server: String,
    pub pol_id: String,
    pub pol_password: String,
    pub se_id: String,
    pub se_password: String,
    /// `0` = Global default, `1` = Native (legacy), `2` = Windower, `3` = Ashita, `4` = Vanilla.
    pub launcher_code: u8,
    pub ashita_ini: String,
    pub windower_profile: String,
    pub totp_secret: String,
}

impl Drop for XiacRecord {
    fn drop(&mut self) {
        zeroize_string(&mut self.pol_id);
        zeroize_string(&mut self.pol_password);
        zeroize_string(&mut self.se_id);
        zeroize_string(&mut self.se_password);
        zeroize_string(&mut self.totp_secret);
    }
}

/// Parse Crystal Launcher 1.2.x plaintext vault payloads (`XIAC001`, `XIAC002`, or `XIAC003`).
pub fn parse_xiac(buf: &[u8]) -> Result<Vec<XiacRecord>, ImportError> {
    if buf.len() < 12 {
        return Err(ImportError::Format("truncated XIAC vault".into()));
    }
    let (v2, v3) = match &buf[..8] {
        b"XIAC001\n" => (false, false),
        b"XIAC002\n" => (true, false),
        b"XIAC003\n" => (true, true),
        _ => return Err(ImportError::Format("unsupported XIAC vault header".into())),
    };
    let mut pos = 8usize;
    let count = read_u32_le(buf, &mut pos)? as usize;
    if count > 256 {
        return Err(ImportError::Format(format!("unreasonable account count {count}")));
    }

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mode = read_u8(buf, &mut pos)?;
        let region_code = read_u8(buf, &mut pos)?;
        let name = read_len_string(buf, &mut pos)?;
        let server = read_len_string(buf, &mut pos)?;
        let pol_id = read_len_string(buf, &mut pos)?;
        let pol_password = read_len_string(buf, &mut pos)?;
        let se_id = read_len_string(buf, &mut pos)?;
        let se_password = read_len_string(buf, &mut pos)?;
        let (launcher_code, ashita_ini, windower_profile) = if v2 {
            (
                read_u8(buf, &mut pos)?,
                read_len_string(buf, &mut pos)?,
                read_len_string(buf, &mut pos)?,
            )
        } else {
            (0, String::new(), String::new())
        };
        let totp_secret = if v3 {
            read_len_string(buf, &mut pos)?
        } else {
            String::new()
        };

        out.push(XiacRecord {
            mode,
            region_code,
            name,
            server,
            pol_id,
            pol_password,
            se_id,
            se_password,
            launcher_code,
            ashita_ini,
            windower_profile,
            totp_secret,
        });
    }
    Ok(out)
}

/// Alias kept for callers referencing the v3 vault format directly.
pub fn parse_xiac003(buf: &[u8]) -> Result<Vec<XiacRecord>, ImportError> {
    parse_xiac(buf)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, ImportError> {
    let b = *buf
        .get(*pos)
        .ok_or_else(|| ImportError::Format("unexpected EOF reading u8".into()))?;
    *pos += 1;
    Ok(b)
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, ImportError> {
    if *pos + 4 > buf.len() {
        return Err(ImportError::Format("unexpected EOF reading u32".into()));
    }
    let v = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn read_len_string(buf: &[u8], pos: &mut usize) -> Result<String, ImportError> {
    let len = read_u32_le(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return Err(ImportError::Format("string length exceeds buffer".into()));
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(s)
}


fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1Group {
    #[serde(default)]
    name: String,
    #[serde(default)]
    keys: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1AutoLogin {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_slot_one")]
    character_slot: u8,
}

fn default_slot_one() -> u8 {
    1
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1ReshadePrefs {
    #[serde(default)]
    enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1OpenProgram {
    #[serde(default)]
    path: String,
    #[serde(default)]
    args: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1Settings {
    install_path: Option<String>,
    light_theme: Option<bool>,
    installer_path: Option<String>,
    installer_selected: Option<bool>,
    selected_accounts: Option<BTreeSet<String>>,
    #[serde(default)]
    account_order: Vec<String>,
    #[serde(default)]
    account_groups: Vec<CrystalV1Group>,
    launch_with: Option<String>,
    windower_path: Option<String>,
    ashita_path: Option<String>,
    ashita_boot_ini: Option<String>,
    windower_profile: Option<String>,
    #[serde(default)]
    account_installs: HashMap<String, String>,
    #[serde(default, rename = "account_startup_signin")]
    legacy_startup_signin: BTreeSet<String>,
    #[serde(default)]
    account_auto_login: HashMap<String, CrystalV1AutoLogin>,
    #[serde(default)]
    account_otp: BTreeSet<String>,
    #[serde(default)]
    account_no_otp: BTreeSet<String>,
    auto_sign_in: Option<bool>,
    sign_in_after_game: Option<bool>,
    close_games_instantly: Option<bool>,
    language: Option<String>,
    privacy: Option<bool>,
    dgvoodoo: Option<bool>,
    reshade: Option<CrystalV1ReshadePrefs>,
    launcher_auto_updates: Option<bool>,
    launcher_auto_restart: Option<bool>,
    controller_navigation: Option<bool>,
    item_search: Option<bool>,
    close_to_tray: Option<bool>,
    start_with_windows: Option<bool>,
    #[serde(default)]
    open_with_game: Vec<CrystalV1OpenProgram>,
    ah_server: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct V1Rect {
    #[serde(default)]
    x: i32,
    #[serde(default)]
    y: i32,
    #[serde(default)]
    w: i32,
    #[serde(default)]
    h: i32,
}

#[derive(Debug, Default, Deserialize)]
struct V1SavedLayout {
    #[serde(default)]
    rect: V1Rect,
}

#[derive(Debug, Default, Deserialize)]
struct V1StartLayout {
    #[serde(default)]
    client: (i32, i32),
    #[serde(default)]
    mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct V1LayoutsSection {
    remember: Option<bool>,
    restore: Option<bool>,
    launch_at_saved_size: Option<bool>,
    #[serde(default)]
    saved: BTreeMap<String, V1SavedLayout>,
    #[serde(default)]
    start: BTreeMap<String, V1StartLayout>,
}

#[derive(Debug, Default)]
struct V1HotkeysSection {
    present: bool,
    cycle: Option<String>,
    cycle_back: Option<String>,
    accounts: BTreeMap<String, String>,
    pad_cycle: Option<String>,
    pad_cycle_back: Option<String>,
    pad_accounts: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
struct V1RecoverySection {
    offer: Option<bool>,
    auto_relaunch: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct V1BackupsSection {
    keep: Option<u32>,
    before_update: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct V1PerfClient {
    #[serde(default)]
    mute_in_background: bool,
}

#[derive(Debug, Default, Deserialize)]
struct V1PerfSection {
    #[serde(default)]
    accounts: BTreeMap<String, V1PerfClient>,
    mute_background: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct V1PlaytimeSection {
    discord: Option<bool>,
    record: Option<bool>,
}

#[derive(Debug, Default)]
struct CrystalV1Features {
    layouts: V1LayoutsSection,
    hotkeys: V1HotkeysSection,
    recovery: V1RecoverySection,
    backups: V1BackupsSection,
    perf: V1PerfSection,
    playtime: V1PlaytimeSection,
    no_default_hotkeys: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1PlaytimeEntry {
    #[serde(default)]
    total_secs: u64,
    #[serde(default)]
    sessions: u64,
    #[serde(default)]
    last_played: u64,
}

#[derive(Debug, Default, Deserialize)]
struct CrystalV1PlaytimeFile {
    #[serde(default)]
    clients: BTreeMap<String, CrystalV1PlaytimeEntry>,
}

fn parse_v1_features(root: Option<&serde_json::Value>) -> CrystalV1Features {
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
        hotkeys.cycle = hk
            .get("cycle")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        hotkeys.cycle_back = hk
            .get("cycle_back")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        if let Some(map) = hk.get("accounts").and_then(serde_json::Value::as_object) {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    hotkeys.accounts.insert(k.clone(), s.to_string());
                }
            }
        }
        hotkeys.pad_cycle = hk
            .get("pad_cycle")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        hotkeys.pad_cycle_back = hk
            .get("pad_cycle_back")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        if let Some(map) = hk
            .get("pad_accounts")
            .and_then(serde_json::Value::as_object)
        {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    hotkeys.pad_accounts.insert(k.clone(), s.to_string());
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

fn v1_region(code: u8) -> Region {
    // Verified against Crystal Launcher 1.2.9 `retail_region.rs`: 0=US, 1=EU, 2=JP.
    match code {
        1 => Region::Eu,
        2 => Region::Jp,
        _ => Region::Us,
    }
}

fn parse_v1_launch_with(raw: Option<&str>) -> HookLayer {
    let lower = raw.unwrap_or("").to_ascii_lowercase();
    if lower.contains("ashita") {
        HookLayer::Ashita4
    } else if lower.contains("vanilla") {
        HookLayer::Vanilla
    } else if lower.contains("windower") {
        HookLayer::Windower4
    } else {
        // Crystal 1.2.9 defaults `LaunchWith` to Windower when absent/Native.
        HookLayer::Windower4
    }
}

fn strip_win_verbatim_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn split_host_port(raw: &str) -> (String, u16) {
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        return (host.to_string(), port);
    }
    (raw.to_string(), 54230)
}

fn strip_client_slot(id: &str) -> &str {
    match id.rsplit_once('#') {
        Some((acct, slot)) if slot.parse::<u8>().is_ok_and(|s| (1..=16).contains(&s)) => acct,
        _ => id,
    }
}

fn split_client_slot_rank(id: &str) -> (&str, u8) {
    match id.rsplit_once('#') {
        Some((acct, slot)) if slot.parse::<u8>().is_ok_and(|s| (1..=16).contains(&s)) => {
            (acct, slot.parse::<u8>().unwrap_or(99))
        }
        _ => (id, 0),
    }
}

fn format_unix_timestamp(secs: u64) -> String {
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
        key = Some(v1_key_name_to_vk(tok)?);
    }
    let vk = key.filter(|&k| k != u32::MAX)?;
    Some(KeyBinding::new(mods, vk))
}

fn v1_key_name_to_vk(name: &str) -> Option<u32> {
    let vk = match name {
        "backspace" => 0x08,
        "tab" => 0x09,
        "enter" | "return" | "numenter" => 0x0D,
        "pause" => 0x13,
        "esc" | "escape" => 0x1B,
        "space" => 0x20,
        "pageup" => 0x21,
        "pagedown" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "printscreen" => 0x2C,
        "insert" => 0x2D,
        "delete" => 0x2E,
        "menu" => 0x5D,
        "num0" => 0x60,
        "num1" => 0x61,
        "num2" => 0x62,
        "num3" => 0x63,
        "num4" => 0x64,
        "num5" => 0x65,
        "num6" => 0x66,
        "num7" => 0x67,
        "num8" => 0x68,
        "num9" => 0x69,
        "num*" => 0x6A,
        "num+" => 0x6B,
        "num-" => 0x6D,
        "num." => 0x6E,
        "num/" => 0x6F,
        "scrolllock" => 0x91,
        ";" => 0xBA,
        "=" => 0xBB,
        "," => 0xBC,
        "-" => 0xBD,
        "." => 0xBE,
        "/" => 0xBF,
        "`" => 0xC0,
        "[" => 0xDB,
        "\\" => 0xDC,
        "]" => 0xDD,
        "'" => 0xDE,
        other => {
            let bytes = other.as_bytes();
            if bytes.len() == 1 && bytes[0].is_ascii_alphanumeric() {
                return Some(u32::from(bytes[0].to_ascii_uppercase()));
            }
            if let Some(hex) = other.strip_prefix("0x") {
                return u32::from_str_radix(hex, 16)
                    .ok()
                    .filter(|c| (1..=0xFE).contains(c));
            }
            let num = other
                .strip_prefix('f')?
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=24).contains(n))?;
            return Some(0x6F + num);
        }
    };
    Some(vk)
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

fn build_v1_hotkeys(
    features: &CrystalV1Features,
    v1_key_to_v2_id: &HashMap<String, String>,
) -> Option<HotkeyBindings> {
    if !features.hotkeys.present {
        return None;
    }
    let mut bindings = HotkeyBindings::default();
    let mut cycle = features
        .hotkeys
        .cycle
        .as_deref()
        .and_then(parse_v1_hotkey);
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
fn read_ffxi_hklm_virtual_config(region: Region) -> VirtualGameConfig {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
            KEY_QUERY_VALUE, KEY_WOW64_32KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
        };
        let subkey = match region {
            Region::Us => r"SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI",
            Region::Eu => r"SOFTWARE\PlayOnlineEU\SquareEnix\FinalFantasyXI",
            Region::Jp => r"SOFTWARE\PlayOnline\SQUARE\FinalFantasyXI",
        };
        let to_wide = |s: &str| -> Vec<u16> {
            std::ffi::OsStr::new(s)
                .encode_wide()
                .chain(Some(0))
                .collect()
        };
        let subkey_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_WOW64_32KEY,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            return VirtualGameConfig::default();
        }
        let mut cfg = VirtualGameConfig::default();

        const DWORD_KEYS: &[&str] = &[
            "0000", "0001", "0002", "0003", "0004", "0007", "0011", "0017", "0018", "0019",
            "0021", "0022", "0023", "0028", "0029", "0034", "0035", "0036", "0037", "0038",
            "0040", "0043", "0044",
        ];
        for &name in DWORD_KEYS {
            let name_w = to_wide(name);
            let mut ty = 0u32;
            let mut val = 0u32;
            let mut len = 4u32;
            let qrc = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    (&mut val as *mut u32).cast::<u8>(),
                    &mut len,
                )
            };
            if qrc == 0 && ty == REG_DWORD && len == 4 {
                cfg.dwords.insert(name.to_string(), val);
            }
        }

        let read_sz = |name: &str| -> Option<String> {
            let name_w = to_wide(name);
            let mut ty = 0u32;
            let mut bytes = 0u32;
            let q1 = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    std::ptr::null_mut(),
                    &mut bytes,
                )
            };
            if q1 != 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) || !(2..=4096).contains(&bytes) {
                return None;
            }
            let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
            let mut len = (buf.len() * 2) as u32;
            let q2 = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut len,
                )
            };
            if q2 != 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let s = String::from_utf16(&buf[..end]).ok()?.trim().to_string();
            (!s.is_empty()).then_some(s)
        };

        cfg.screenshot_dir = read_sz("0042");
        cfg.pad_mode = read_sz("padmode000");
        cfg.pad_sin = read_sz("padsin000");
        cfg.pad_ex_sin = read_sz("padexsin000");

        cfg.pad_guid_hex = read_sz("padguid000").and_then(|s| parse_padguid_reg_sz(&s));
        if cfg.pad_guid_hex.is_none() {
            let guid_w = to_wide("padguid000");
            let mut ty = 0u32;
            let mut guid = [0u8; 16];
            let mut len = 16u32;
            let qg = unsafe {
                RegQueryValueExW(
                    hkey,
                    guid_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    guid.as_mut_ptr(),
                    &mut len,
                )
            };
            if qg == 0 && ty == REG_BINARY && len == 16 && guid.iter().any(|&b| b != 0) {
                cfg.pad_guid_hex = Some(crate::util::hex_lower(&guid));
            }
        }

        unsafe {
            RegCloseKey(hkey);
        }
        cfg
    }
    #[cfg(not(windows))]
    {
        let _ = region;
        VirtualGameConfig::default()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ForestCredEntry {
    enc_password: Option<String>,
    enc_totp_secret: Option<String>,
    launcher: Option<String>,
    #[serde(default)]
    ingame_slot: i32,
}

impl Drop for ForestCredEntry {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.enc_password {
            zeroize_string(pw);
        }
        if let Some(ref mut totp) = self.enc_totp_secret {
            zeroize_string(totp);
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ForestConfig {
    windower_exe: Option<String>,
    ashita_exe: Option<String>,
    default_launcher: Option<String>,
    #[serde(default)]
    selected_accounts: Vec<String>,
    #[serde(default)]
    account_order: Vec<String>,
}

fn parse_hook_name(raw: Option<&str>) -> HookLayer {
    let lower = raw.unwrap_or("").to_ascii_lowercase();
    if lower.contains("ashita") {
        HookLayer::Ashita4
    } else if lower.contains("windower") {
        HookLayer::Windower4
    } else {
        HookLayer::Vanilla
    }
}

fn build_retail_install(id: &str, ffxi_dir: &str, region: Region) -> Installation {
    let ffxi_clean = ffxi_dir.trim().trim_end_matches('\\').to_string();
    let pol_dir = crate::discovery::probe_pol_dir(region, Some(&ffxi_clean)).unwrap_or_else(|| {
        Path::new(&ffxi_clean)
            .parent()
            .map(|p| p.join("PlayOnlineViewer").to_string_lossy().into_owned())
            .unwrap_or_else(|| ffxi_clean.clone())
    });

    Installation {
        id: id.into(),
        name: format!("PlayOnline {} (Imported)", region.label()),
        region,
        ffxi_dir: ffxi_clean,
        pol_dir,
        patch_locked: false,
        wrapper: GraphicsWrapper::default(),
        wine_prefix: None,
        proton_path: None,
    }
}

fn resolve_hook_dll(raw_path: Option<&str>, dll_name: &str) -> Option<String> {
    let raw = raw_path?.trim();
    if raw.is_empty() {
        return None;
    }
    let p = Path::new(raw);
    if p.is_file() && p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(dll_name)) {
        return Some(p.to_string_lossy().into_owned());
    }
    let dir = if p.is_file() { p.parent()? } else { p };
    let candidate = dir.join(dll_name);
    if candidate.exists() {
        Some(candidate.to_string_lossy().into_owned())
    } else {
        Some(dir.to_string_lossy().into_owned())
    }
}

fn slugify(name: &str, idx: usize) -> String {
    let clean: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(24)
        .collect();
    if clean.is_empty() {
        format!("acct-{idx}")
    } else {
        clean
    }
}

fn decrypt_base64_dpapi(b64: &str) -> Option<String> {
    let mut raw = decode_base64(b64)?;
    let plain_res = dpapi_unprotect(&raw);
    zeroize_bytes(&mut raw);
    let mut plain = plain_res.ok()?;
    let out = String::from_utf8_lossy(&plain).into_owned();
    zeroize_bytes(&mut plain);
    Some(out)
}

/// RFC 4648 Base64 decoder.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                0
            }
            _ => return None,
        };
        quad[qlen] = val;
        qlen += 1;
        if qlen == 4 {
            let n = ((quad[0] as u32) << 18)
                | ((quad[1] as u32) << 12)
                | ((quad[2] as u32) << 6)
                | (quad[3] as u32);
            out.push(((n >> 16) & 0xFF) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if pad < 1 {
                out.push((n & 0xFF) as u8);
            }
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn parses_xiac_v1_v2_v3_binary_payloads_accurately() {
        // XIAC003: Retail US + Windower + TOTP, plus Private server
        let mut buf = Vec::new();
        buf.extend_from_slice(b"XIAC003\n");
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.push(1); // Retail
        buf.push(0); // US
        push_str(&mut buf, "HeroMain");
        push_str(&mut buf, "");
        push_str(&mut buf, "ABCD1234");
        push_str(&mut buf, "PolPass");
        push_str(&mut buf, "hero_se");
        push_str(&mut buf, "SePass!");
        buf.push(2); // Windower
        push_str(&mut buf, "");
        push_str(&mut buf, "default");
        push_str(&mut buf, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        buf.push(0); // Private
        buf.push(2); // JP
        push_str(&mut buf, "HorizonAlt");
        push_str(&mut buf, "play.example.net:54230");
        push_str(&mut buf, "lsb_user");
        push_str(&mut buf, "lsb_pass");
        push_str(&mut buf, "");
        push_str(&mut buf, "");
        buf.push(0);
        push_str(&mut buf, "");
        push_str(&mut buf, "");
        push_str(&mut buf, "");

        let recs = parse_xiac(&buf).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].mode, 1);
        assert_eq!(recs[0].region_code, 0);
        assert_eq!(recs[0].name, "HeroMain");
        assert_eq!(recs[0].pol_id, "ABCD1234");
        assert_eq!(recs[0].se_id, "hero_se");
        assert_eq!(recs[0].launcher_code, 2);
        assert_eq!(recs[0].totp_secret.len(), 32);
        assert_eq!(recs[1].mode, 0);
        assert_eq!(recs[1].region_code, 2);
        assert_eq!(recs[1].server, "play.example.net:54230");

        // XIAC001 (no launch settings or TOTP)
        let mut v1 = Vec::new();
        v1.extend_from_slice(b"XIAC001\n");
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.push(1); // Retail
        v1.push(1); // EU
        push_str(&mut v1, "EuBox");
        push_str(&mut v1, "");
        push_str(&mut v1, "EFGH5678");
        push_str(&mut v1, "PolEu");
        push_str(&mut v1, "eu_se");
        push_str(&mut v1, "EuPass");
        let v1_recs = parse_xiac(&v1).unwrap();
        assert_eq!(v1_recs.len(), 1);
        assert_eq!(v1_recs[0].region_code, 1);
        assert_eq!(v1_recs[0].launcher_code, 0);
        assert!(v1_recs[0].totp_secret.is_empty());

        // XIAC002 (launch settings, no TOTP)
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"XIAC002\n");
        v2.extend_from_slice(&1u32.to_le_bytes());
        v2.push(1); // Retail
        v2.push(0); // US
        push_str(&mut v2, "AshitaBox");
        push_str(&mut v2, "");
        push_str(&mut v2, "ZZZZ1111");
        push_str(&mut v2, "Pol");
        push_str(&mut v2, "se");
        push_str(&mut v2, "pass");
        v2.push(3); // Ashita
        push_str(&mut v2, "main.ini");
        push_str(&mut v2, "");
        let v2_recs = parse_xiac(&v2).unwrap();
        assert_eq!(v2_recs.len(), 1);
        assert_eq!(v2_recs[0].launcher_code, 3);
        assert_eq!(v2_recs[0].ashita_ini, "main.ini");
    }

    #[test]
    fn imports_complete_crystal_v1_2_9_settings_features_layouts_hotkeys_groups_and_playtime() {
        let dir = std::env::temp_dir().join(format!("crystal-v1-import-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();

        let key_main = crystal_v1_account_key(true, "", "abcd1234");
        let key_alt = crystal_v1_account_key(true, "", "WXYZ9876");
        // Retail account keys normalize POL ID to uppercase (matching v1.2.9).
        assert_eq!(key_main, crystal_v1_account_key(true, "", "ABCD1234"));

        let settings_json = serde_json::json!({
            "install_path": r"\\?\C:\FFXI\FINAL FANTASY XI",
            "light_theme": true,
            "installer_path": r"C:\FFXI-Install",
            "installer_selected": true,
            "selected_accounts": [key_alt],
            "account_order": [key_alt, key_main],
            "account_groups": [{ "name": "Dyna Party", "keys": [key_main, key_alt] }],
            "launch_with": "Windower",
            "windower_path": r"C:\Windower4\Windower.exe",
            "ashita_path": r"C:\Ashita4\Ashita-cli.exe",
            "windower_profile": "main_prof",
            "ashita_boot_ini": "custom.ini",
            "account_installs": { &key_alt: r"C:\FFXI-EU\FINAL FANTASY XI" },
            "account_auto_login": {
                &key_main: { "enabled": true, "character_slot": 3 },
                &key_alt: { "enabled": false, "character_slot": 1 }
            },
            "account_otp": [&key_alt],
            "account_no_otp": [&key_main],
            "auto_sign_in": true,
            "sign_in_after_game": true,
            "close_games_instantly": true,
            "language": "ja",
            "privacy": true,
            "dgvoodoo": true,
            "reshade": { "enabled": true },
            "launcher_auto_updates": true,
            "launcher_auto_restart": true,
            "controller_navigation": false,
            "item_search": false,
            "close_to_tray": true,
            "start_with_windows": true,
            "open_with_game": [{ "path": r"C:\Tools\discord.exe", "args": "--minimized", "enabled": true }],
            "ah_server": "Bahamut"
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();

        let features_json = serde_json::json!({
            "no_default_hotkeys": true,
            "layouts": {
                "remember": true,
                "restore": true,
                "launch_at_saved_size": true,
                "saved": {
                    format!("{key_main}#3"): { "rect": { "x": 100, "y": 50, "w": 1600, "h": 900 } }
                },
                "start": {
                    format!("{key_main}#3"): { "client": [1600, 900], "mode": "Windowed" }
                }
            },
            "hotkeys": {
                "cycle": "Ctrl+Alt+Right",
                "cycle_back": "Ctrl+Alt+Left",
                "accounts": { &key_main: "Ctrl+Num1" },
                "pad_cycle": "LT+RB",
                "pad_cycle_back": "LT+LB",
                "pad_accounts": { &key_alt: "Guide" }
            },
            "recovery": { "offer": true, "auto_relaunch": true },
            "backups": { "keep": 15, "before_update": false },
            "perf": {
                "mute_background": true,
                "accounts": { &key_alt: { "mute_in_background": true } }
            },
            "playtime": { "discord": true, "record": true }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_json).unwrap(),
        )
        .unwrap();

        let playtime_json = serde_json::json!({
            "clients": {
                format!("{key_main}#3"): { "total_secs": 3600, "sessions": 4, "last_played": 1735689600 },
                format!("{key_main}#1"): { "total_secs": 1800, "sessions": 2, "last_played": 1735693200 }
            }
        });
        std::fs::write(
            dir.join("playtime.json"),
            serde_json::to_vec_pretty(&playtime_json).unwrap(),
        )
        .unwrap();

        let records = vec![
            XiacRecord {
                mode: 1,
                region_code: 0,
                name: "MainHero".into(),
                server: String::new(),
                pol_id: "ABCD1234".into(),
                pol_password: "Pol1".into(),
                se_id: "se1".into(),
                se_password: "Pass1".into(),
                launcher_code: 0, // inherit Windower default
                ashita_ini: String::new(),
                windower_profile: "main_w4".into(),
                totp_secret: String::new(),
            },
            XiacRecord {
                mode: 1,
                region_code: 1, // EU
                name: "AltBox".into(),
                server: String::new(),
                pol_id: "WXYZ9876".into(),
                pol_password: "Pol2".into(),
                se_id: "se2".into(),
                se_password: "Pass2".into(),
                launcher_code: 4, // Vanilla
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
        ];

        let bundle = import_crystal_v1_from_records(&dir, records).unwrap();
        assert_eq!(bundle.accounts.len(), 2);
        // Account order must follow `account_order` (AltBox first, MainHero second)
        assert_eq!(bundle.accounts[0].profile.name, "AltBox");
        assert_eq!(bundle.accounts[1].profile.name, "MainHero");

        let alt = &bundle.accounts[0].profile;
        let main = &bundle.accounts[1].profile;
        assert!(alt.checked);
        assert!(!main.checked);
        assert_eq!(alt.target, ServerTarget::Retail { region: Region::Eu });
        assert_eq!(alt.hook, HookLayer::Vanilla);
        assert_eq!(alt.auto_login_slot, None);
        assert_eq!(alt.pre_sign_in, Some(false)); // manual OTP without TOTP secret opted out!
        assert!(alt.mute_in_background);
        assert_eq!(alt.eco, EcoMode::Full);
        assert!(!alt.block_unfocused_pad);

        assert_eq!(main.target, ServerTarget::Retail { region: Region::Us });
        assert_eq!(main.hook, HookLayer::Windower4);
        assert_eq!(main.auto_login_slot, Some(3));
        assert_eq!(main.pre_sign_in, Some(true));
        assert_eq!(main.eco, EcoMode::Full);
        assert!(!main.block_unfocused_pad);
        assert_eq!(main.playtime_secs, 5400);
        assert_eq!(main.sessions_count, 6);
        assert!(main.last_played.is_some());
        assert_eq!(main.virtual_config.window_pos, Some((100, 50)));
        assert_eq!(main.virtual_config.window_size, Some((1600, 900)));
        assert_eq!(main.virtual_config.dwords.get("0001"), Some(&1600));
        assert_eq!(main.virtual_config.dwords.get("0002"), Some(&900));
        assert_eq!(main.virtual_config.dwords.get("0034"), Some(&1));

        // Installations (global + per-account override, verbatim prefix stripped)
        assert_eq!(bundle.installations.len(), 2);
        assert_eq!(bundle.installations[0].ffxi_dir, r"C:\FFXI\FINAL FANTASY XI");
        assert_eq!(bundle.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);
        assert_ne!(alt.install_id, main.install_id);

        // Groups translated from SHA-1 keys to V2 IDs
        assert_eq!(bundle.groups.len(), 1);
        assert_eq!(bundle.groups[0].name, "Dyna Party");
        assert_eq!(bundle.groups[0].account_ids, vec![main.id.clone(), alt.id.clone()]);

        // Settings & hotkeys
        let s = &bundle.settings;
        assert_eq!(s.light_theme, Some(true));
        assert_eq!(s.language, Some(UiLanguage::Japanese));
        assert_eq!(s.privacy_mode, Some(true));
        assert_eq!(s.pre_sign_in, Some(true));
        assert_eq!(s.keep_signed_in, Some(true));
        assert_eq!(s.close_games_instantly, Some(true));
        assert_eq!(s.auto_relaunch_crashes, Some(true));
        assert_eq!(s.backup_keep_count, Some(15));
        assert_eq!(s.backup_before_update, Some(false));
        assert_eq!(s.mute_bg_boxes, Some(true));
        assert_eq!(s.discord_rpc, Some(true));
        assert_eq!(s.ah_server.as_deref(), Some("Bahamut"));
        assert_eq!(s.default_windower_profile.as_deref(), Some("main_prof"));
        assert_eq!(s.default_ashita_ini.as_deref(), Some("custom.ini"));
        assert_eq!(s.installer_dir.as_deref(), Some(r"C:\FFXI-Install"));
        assert_eq!(s.companion_programs.as_ref().unwrap().len(), 1);
        assert_eq!(s.companion_programs.as_ref().unwrap()[0].arguments, "--minimized");

        let hk = s.hotkeys.as_ref().unwrap();
        assert_eq!(hk.cycle_next, Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0x27)));
        assert_eq!(hk.cycle_prev, Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0x25)));
        assert_eq!(hk.per_account.get(&main.id), Some(&KeyBinding::new(MOD_MASK_CTRL, 0x61)));
        assert_eq!(hk.pad_cycle_next, Some(PadBinding::new(PAD_LT | PAD_RB)));
        assert_eq!(hk.pad_cycle_prev, Some(PadBinding::new(PAD_LT | PAD_LB)));
        assert_eq!(hk.pad_per_account.get(&alt.id), Some(&PadBinding::new(PAD_GUIDE)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_import_wrapper_layout_size_and_launcher_codes_behave_accurately() {
        let dir = std::env::temp_dir().join(format!("crystal-v1-edge-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();

        let key_retail = crystal_v1_account_key(true, "", "AAAA1111");
        let key_priv = crystal_v1_account_key(false, "play.example.net:54230", "privuser");

        // launch_at_saved_size = false: window_pos is imported, window_size stays None (no outer frame pollution).
        let settings_json = serde_json::json!({
            "install_path": r"C:\FFXI\FINAL FANTASY XI",
            "launch_with": "Ashita",
            "dgvoodoo": true
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();

        let features_json = serde_json::json!({
            "layouts": {
                "remember": true,
                "restore": true,
                "launch_at_saved_size": false,
                "saved": {
                    &key_retail: { "rect": { "x": 40, "y": 20, "w": 1936, "h": 1119 } }
                },
                "start": {
                    &key_retail: { "client": [1920, 1080], "mode": "Windowed" }
                }
            }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_json).unwrap(),
        )
        .unwrap();

        let records = vec![
            XiacRecord {
                mode: 1,
                region_code: 0,
                name: "NativeBox".into(),
                server: String::new(),
                pol_id: "AAAA1111".into(),
                pol_password: "p".into(),
                se_id: "s".into(),
                se_password: "sp".into(),
                launcher_code: 1, // legacy Native -> Vanilla
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
            XiacRecord {
                mode: 0,
                region_code: 0,
                name: "PrivateAshita".into(),
                server: "play.example.net:54230".into(),
                pol_id: "privuser".into(),
                pol_password: "pp".into(),
                se_id: String::new(),
                se_password: String::new(),
                launcher_code: 3, // Ashita4 preserved for private server too!
                ashita_ini: "private.ini".into(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
        ];

        let bundle = import_crystal_v1_from_records(&dir, records.clone()).unwrap();
        assert_eq!(bundle.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);
        assert_eq!(bundle.accounts[0].profile.hook, HookLayer::Vanilla);
        assert_eq!(bundle.accounts[0].profile.eco, EcoMode::Full);
        assert!(!bundle.accounts[0].profile.block_unfocused_pad);
        assert_eq!(bundle.accounts[0].profile.virtual_config.window_pos, Some((40, 20)));
        assert_eq!(bundle.accounts[0].profile.virtual_config.window_size, None);

        assert_eq!(bundle.accounts[1].profile.hook, HookLayer::Ashita4);
        assert_eq!(bundle.accounts[1].profile.eco, EcoMode::Full);
        assert!(!bundle.accounts[1].profile.block_unfocused_pad);
        assert_eq!(key_priv.len(), 40);

        // When launch_at_saved_size = true, start.client wins over outer saved.rect!
        let features_with_size = serde_json::json!({
            "layouts": {
                "launch_at_saved_size": true,
                "saved": {
                    &key_retail: { "rect": { "x": 40, "y": 20, "w": 1936, "h": 1119 } }
                },
                "start": {
                    &key_retail: { "client": [1920, 1080], "mode": "Windowed" }
                }
            }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_with_size).unwrap(),
        )
        .unwrap();
        let sized = import_crystal_v1_from_records(&dir, records.clone()).unwrap();
        assert_eq!(sized.accounts[0].profile.virtual_config.window_pos, Some((40, 20)));
        assert_eq!(
            sized.accounts[0].profile.virtual_config.window_size,
            Some((1920, 1080))
        );

        // dgvoodoo: false explicitly selects Native wrapper.
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "install_path": r"C:\FFXI\FINAL FANTASY XI",
                "dgvoodoo": false
            }))
            .unwrap(),
        )
        .unwrap();
        let native = import_crystal_v1_from_records(&dir, records).unwrap();
        assert_eq!(native.installations[0].wrapper, GraphicsWrapper::Native);
        assert_eq!(native.settings.preferred_wrapper, Some(GraphicsWrapper::Native));

        // Even when `install_path` is absent (standard Windows Registry install), `preferred_wrapper`
        // preserves `"dgvoodoo": false` on `ImportedSettings`.
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "dgvoodoo": false
            }))
            .unwrap(),
        )
        .unwrap();
        let reg_only = import_crystal_v1_from_records(&dir, Vec::new()).unwrap();
        assert!(reg_only.installations.is_empty());
        assert_eq!(reg_only.settings.preferred_wrapper, Some(GraphicsWrapper::Native));

        // crystal_v1_root_dir strips trailing `Data` (case-insensitive) and keeps other paths.
        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/Data")),
            Some(PathBuf::from("/home/user/Crystal Launcher"))
        );
        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/data")),
            Some(PathBuf::from("/home/user/Crystal Launcher"))
        );
        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/iced-launcher")),
            Some(PathBuf::from("/home/user/Crystal Launcher/iced-launcher"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decodes_standard_base64() {
        assert_eq!(decode_base64("SGVsbG8=").unwrap(), b"Hello");
        assert_eq!(decode_base64("V29ybGQh").unwrap(), b"World!");
    }

    #[test]
    fn parses_playonline_login_w_bin_active_chain_excludes_deleted_and_recovers_password() {
        use pol_member::*;

        fn put_u32(b: &mut [u8], off: usize, v: u32) {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn enc_field(plain: &[u8]) -> Vec<u8> {
            plain
                .iter()
                .rev()
                .enumerate()
                .map(|(i, &b)| (b ^ if i % 2 == 1 { 0xFF } else { 0 }).rotate_left((i % 8) as u32))
                .collect()
        }
        fn make_record(
            id: &[u8; 8],
            label: &[u8],
            se: &[u8],
            pw_plain: Option<&[u8]>,
            pw_key: [u8; 8],
            prev: i32,
            next: i32,
        ) -> Vec<u8> {
            let mut rec = vec![0u8; RECORD];
            put_u32(&mut rec, 0, prev as u32);
            put_u32(&mut rec, 4, next as u32);
            rec[8..16].copy_from_slice(&enc_field(id));
            let enc_label = enc_field(label);
            rec[0x38..0x38 + enc_label.len()].copy_from_slice(&enc_label);
            rec[0x4D] = enc_label.len() as u8;
            let enc_se = enc_field(se);
            rec[0x5358..0x5358 + enc_se.len()].copy_from_slice(&enc_se);
            rec[0x5369] = enc_se.len() as u8;
            if let Some(pw) = pw_plain {
                let mut pw_with_nul = pw.to_vec();
                pw_with_nul.push(0);
                let enc_pw = enc_field(&pw_with_nul);
                let mut field = [0u8; 16];
                field[..enc_pw.len()].copy_from_slice(&enc_pw);
                let pw_sum: u32 = field.iter().map(|&b| u32::from(b)).sum();
                for (i, b) in field.iter_mut().enumerate() {
                    *b = (*b ^ pw_key[i % 8]).wrapping_add(pw_key[i % 8] ^ i as u8);
                }
                rec[0x10..0x20].copy_from_slice(&field);
                rec[0x20] = enc_pw.len() as u8;
                put_u32(&mut rec, 0x24, 1);
                put_u32(&mut rec, PASSWORD_SUM, pw_sum);
            }
            let sum: u32 = rec.iter().map(|&b| u32::from(b)).sum();
            put_u32(&mut rec, CHECKSUM, sum);
            rec
        }

        let pw_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        // Slot 0 = permanent Guest; Slot 1 = active real member; Slot 2 = deleted free-list member
        let guest = make_record(b"\0\0\0\0\0\0\0\0", b"Guest\0", b"\0", None, pw_key, -1, 1);
        let active = make_record(
            b"ABCD1234",
            b"VanaHero\0",
            b"hero_sqex\0",
            Some(b"SecretPol1"),
            pw_key,
            0,
            -1,
        );
        let deleted = make_record(
            b"DEAD9999",
            b"DeletedBox\0",
            b"old_sqex\0",
            Some(b"OldPass"),
            pw_key,
            -1,
            -1,
        );

        let mut hdr = vec![0u8; HEADER];
        hdr[..MAGIC.len()].copy_from_slice(MAGIC);
        put_u32(&mut hdr, 0x40, HEADER as u32);
        put_u32(&mut hdr, 0x44, RECORD as u32);
        put_u32(&mut hdr, 0x50, 2); // active count (guest + active)
        put_u32(&mut hdr, 0x54, 0); // head
        put_u32(&mut hdr, 0x58, 1); // tail
        put_u32(&mut hdr, 0x5C, 2); // free list head = slot 2
        put_u32(&mut hdr, 0x60, 3); // total capacity
        put_u32(&mut hdr, 0x4C, u32::MAX);

        let mut file_bytes = hdr.clone();
        let mut total_sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        const LEGACY_KEY: [u8; 8] = 0x8324_A3D9_4FF1_377Bu64.to_le_bytes();
        for mut r in [guest, active, deleted] {
            let r_sum: u32 = r.iter().map(|&b| u32::from(b)).sum();
            let pw_enc_sum: u32 = r[0x10..0x20].iter().map(|&b| u32::from(b)).sum();
            let pw_orig_sum = u32::from_le_bytes(r[PASSWORD_SUM..PASSWORD_SUM + 4].try_into().unwrap());
            total_sum = total_sum
                .wrapping_add(r_sum)
                .wrapping_sub(pw_enc_sum)
                .wrapping_add(pw_orig_sum);
            for (i, b) in r.iter_mut().enumerate() {
                *b = (*b ^ LEGACY_KEY[i % 8]).wrapping_add(LEGACY_KEY[i % 8] ^ i as u8);
            }
            file_bytes.extend_from_slice(&r);
        }
        put_u32(&mut file_bytes, 0x48, total_sum);
        put_u32(&mut file_bytes, 0x4C, !total_sum);

        let members = parse_login_w(&file_bytes, None, &[pw_key]).unwrap();
        assert_eq!(members.len(), 1, "Guest and deleted free-list member must never be imported");
        assert_eq!(members[0].pol_id, "ABCD1234");
        assert_eq!(members[0].label, "VanaHero");
        assert_eq!(members[0].se_id, "hero_sqex");
        assert_eq!(members[0].pol_password, "SecretPol1");

        // Tampering with checksum must fail.
        let mut bad = file_bytes.clone();
        bad[HEADER + 10] ^= 0xFF;
        assert!(parse_login_w(&bad, None, &[pw_key]).is_err());

        // Verify 26-byte base32 password key file decoding roundtrip
        let path = r"C:\Users\Hero\AppData\Local\polkey.dat";
        let initial = path.encode_utf16().fold(KEY_SEED, |s, u| {
            s.rotate_left(1).wrapping_add(u32::from(u))
        });
        let mut raw15 = [0u8; 15];
        let ksum = initial.wrapping_add(pw_key.iter().map(|&b| u32::from(b)).sum::<u32>()) as u16;
        raw15[0..2].copy_from_slice(&ksum.to_le_bytes());
        raw15[2..4].copy_from_slice(&8u16.to_le_bytes());
        let mut seed = initial;
        for i in 0..8 {
            raw15[i + 4] = pw_key[i] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        for i in 12..15 {
            raw15[i] = raw15[i - 1] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        let mut enc26 = Vec::with_capacity(26);
        for chunk in raw15.as_chunks::<5>().0 {
            let mut val = 0u64;
            for &b in chunk {
                val = (val << 8) | u64::from(b);
            }
            for shift in (0..8).rev() {
                enc26.push(KEY_ALPHABET[((val >> (shift * 5)) & 31) as usize]);
            }
        }
        enc26.extend_from_slice(b"\r\n");
        assert_eq!(decode_password_key_file(&enc26, path), Some(pw_key));
    }

    #[test]
    fn padguid_reg_sz_virtualstore_jp_discovery_and_case_insensitive_sps000_work() {
        // 1. FFXiPadConfig.exe `REG_SZ` `{Data1-Data2-Data3-Data4}` -> 16-byte Win32 GUID hex
        assert_eq!(
            parse_padguid_reg_sz("{01020304-0506-0708-090A-0B0C0D0E0F10}").as_deref(),
            Some("0403020106050807090a0b0c0d0e0f10")
        );
        assert_eq!(
            parse_padguid_reg_sz("{00000000-0000-0000-0000-000000000000}"),
            None
        );
        assert_eq!(parse_padguid_reg_sz("not-a-guid"), None);

        // 2. VirtualStore, JP `SQUARE`, EU `polcoreEU.dll`, and HKLM `1000` discovery
        let root = std::env::temp_dir().join(format!(
            "crystal-pol-disc-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let local_appdata = root.join("LocalAppData");
        let pf86 = root.join("PF86");
        let hklm_eu = root.join("CustomEU").join("PlayOnlineViewer");

        let vs_us = local_appdata
            .join("VirtualStore/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        let pf_jp = pf86.join("PlayOnline/SQUARE/PlayOnlineViewer/usr/all");
        let eu_all = hklm_eu.join("usr/all");
        let eu_com = hklm_eu.join("viewer/com");
        for d in [&vs_us, &pf_jp, &eu_all, &eu_com] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(vs_us.join("login_w.bin"), b"us").unwrap();
        std::fs::write(pf_jp.join("login_w.bin"), b"jp").unwrap();
        std::fs::write(eu_all.join("login_w.bin"), b"eu").unwrap();
        std::fs::write(eu_com.join("polcoreEU.dll"), b"MZ").unwrap();

        let found = collect_pol_member_candidates_from_roots(
            &[],
            &[(Region::Us, hklm_eu.clone())],
            Some(&local_appdata),
            std::slice::from_ref(&pf86),
        );
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].0, Region::Eu);
        assert_eq!(found[1].0, Region::Us);
        assert_eq!(found[2].0, Region::Jp);

        // 3. Case-insensitive `drive_c/users` resolution for Wine `SPS000` key path
        #[cfg(not(windows))]
        {
            let pfx = root.join("wine-pfx");
            let lower_key_dir = pfx.join("drive_c/users/alice/appdata/local");
            std::fs::create_dir_all(&lower_key_dir).unwrap();
            let key_file = lower_key_dir.join("PolKey.dat");
            std::fs::write(&key_file, b"key").unwrap();
            let resolved = pol_member::resolve_wine_drive_c_path(
                &pfx,
                r"C:\Users\alice\AppData\Local\polkey.dat",
            )
            .unwrap();
            assert_eq!(resolved, key_file);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore]
    fn verify_live_readonly_imports_without_exposing_secrets() {
        if let Some(dir) = crystal_v1_data_dir() {
            let b = import_from_crystal_v1(&dir).expect("Crystal v1 import should succeed");
            let totps = b.accounts.iter().filter(|a| a.credentials.totp_secret.is_some()).count();
            let creds = b.accounts.iter().filter(|a| !a.credentials.se_password.is_empty()).count();
            println!(
                "Crystal 1.2.x OK: {} accounts ({} passwords, {} TOTP), installs={}, ashita={}",
                b.accounts.len(),
                creds,
                totps,
                b.installations.len(),
                b.ashita_path.is_some()
            );
            assert!(!b.accounts.is_empty());
        }
        if let Some(dir) = forest_data_dir() {
            let b = import_from_forest(&dir).expect("Forest import should succeed");
            let creds = b.accounts.iter().filter(|a| !a.credentials.se_password.is_empty()).count();
            println!(
                "Forest OK: {} accounts ({} passwords), windower={}",
                b.accounts.len(),
                creds,
                b.windower_path.is_some()
            );
            assert!(!b.accounts.is_empty());
        }
    }
}
