//! Read-only importers for **PlayOnline Viewer** (`usr/all/login_w.bin` + `noramim.bin`),
//! **Crystal Launcher 1.2.x** (`%LOCALAPPDATA%\Crystal Launcher\Data` and legacy `iced-launcher`),
//! and **Forest** (`%APPDATA%\Forest`).
//!
//! Strictly read-only: NEVER writes to or mutates source launcher directories.
//! Imported passwords and TOTP secrets are immediately re-sealed into Crystal Launcher's own
//! OS-protected vault (`vault.bin` DPAPI on Windows / Secret Service keyring on Linux).

mod legacy_forest;
mod legacy_v1;
mod legacy_v1_parse;
#[cfg(test)]
pub(crate) mod legacy_v1_tests;
mod pol_member;
#[cfg(test)]
mod pol_member_tests;

pub use legacy_forest::{import_from_forest, parse_xiac, XiacRecord};
pub use legacy_v1::*;
pub use legacy_v1_parse::{parse_v1_hotkey, parse_v1_pad_chord};
pub use pol_member::{discover_playonline_member_files, import_from_playonline};

use crate::config::{AccountGroup, AccountProfile, CompanionProgram, Installation};
use crate::hotkeys::HotkeyBindings;
use crate::locale::UiLanguage;
use crate::vault::AccountCredentials;
use crystal_ipc::GraphicsWrapper;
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

pub(super) fn slugify(name: &str, idx: usize) -> String {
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

    #[test]
    fn decodes_standard_base64() {
        assert_eq!(decode_base64("SGVsbG8=").unwrap(), b"Hello");
        assert_eq!(decode_base64("V29ybGQh").unwrap(), b"World!");
    }
}
