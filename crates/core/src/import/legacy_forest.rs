//! Read-only Forest (`%APPDATA%\Forest`) importer and `XIAC` v1/v2/v3 binary record parser.

use super::{decode_base64, slugify, ImportBundle, ImportError, ImportedAccount};
use crate::config::{AccountProfile, Installation};
use crate::util::{zeroize_bytes, zeroize_string};
use crate::vault::{dpapi_unprotect, AccountCredentials};
use crystal_ipc::{EcoMode, GraphicsWrapper, HookLayer, Region, ServerTarget, VirtualGameConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub fn import_from_forest(data_dir: &Path) -> Result<ImportBundle, ImportError> {
    let creds_path = data_dir.join("creds.dat");
    if !creds_path.exists() {
        return Err(ImportError::NotFound("Forest"));
    }

    let mut creds_text = std::fs::read_to_string(&creds_path)?;
    let creds_res: Result<BTreeMap<String, ForestCredEntry>, _> =
        serde_json::from_str(creds_text.trim_start_matches('\u{feff}'));
    zeroize_string(&mut creds_text);
    let creds_map =
        creds_res.map_err(|e| ImportError::Format(format!("Forest creds.dat JSON: {e}")))?;

    let cfg: ForestConfig = std::fs::read_to_string(data_dir.join("config.json"))
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default();

    let default_hook = parse_hook_name(cfg.default_launcher.as_deref());

    // Respect Forest's AccountOrder first, then append any remaining accounts alphabetically.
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

    let mut used_ids: BTreeSet<String> = BTreeSet::new();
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

        let base_id = format!("forest-{}", slugify(&name, idx));
        let mut id = base_id.clone();
        let mut suffix = 2usize;
        while !used_ids.insert(id.clone()) {
            id = format!("{base_id}-{suffix}");
            suffix += 1;
        }

        let profile = AccountProfile {
            id,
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
        return Err(ImportError::Format(format!(
            "unreasonable account count {count}"
        )));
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

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, ImportError> {
    let b = *buf
        .get(*pos)
        .ok_or_else(|| ImportError::Format("unexpected EOF reading u8".into()))?;
    *pos += 1;
    Ok(b)
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, ImportError> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| ImportError::Format("unexpected EOF reading u32".into()))?;
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[*pos..end]);
    *pos = end;
    Ok(u32::from_le_bytes(b))
}

fn read_len_string(buf: &[u8], pos: &mut usize) -> Result<String, ImportError> {
    let len = read_u32_le(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| ImportError::Format("string length exceeds buffer".into()))?;
    let s = String::from_utf8_lossy(&buf[*pos..end]).into_owned();
    *pos = end;
    Ok(s)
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

pub(super) fn parse_hook_name(raw: Option<&str>) -> HookLayer {
    let lower = raw.unwrap_or("").to_ascii_lowercase();
    if lower.contains("ashita") {
        HookLayer::Ashita4
    } else if lower.contains("windower") {
        HookLayer::Windower4
    } else {
        HookLayer::Vanilla
    }
}

pub(super) fn build_retail_install(id: &str, ffxi_dir: &str, region: Region) -> Installation {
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

pub(super) fn resolve_hook_dll(raw_path: Option<&str>, dll_name: &str) -> Option<String> {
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

pub(super) fn decrypt_base64_dpapi(b64: &str) -> Option<String> {
    let mut raw = decode_base64(b64)?;
    let plain_res = dpapi_unprotect(&raw);
    zeroize_bytes(&mut raw);
    let mut plain = plain_res.ok()?;
    let out = String::from_utf8_lossy(&plain).into_owned();
    zeroize_bytes(&mut plain);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TestDir;

    #[test]
    fn forest_import_deduplicates_colliding_slug_ids() {
        let dir = TestDir::new("forest-dedup");
        let name_a = "VeryLongSquareEnixAccountNameAlpha";
        let name_b = "VeryLongSquareEnixAccountNameBeta";
        let creds = serde_json::json!({
            name_a: { "IngameSlot": 1 },
            name_b: { "IngameSlot": 2 }
        });
        std::fs::write(
            dir.join("creds.dat"),
            serde_json::to_vec_pretty(&creds).unwrap(),
        )
        .unwrap();
        let bundle = import_from_forest(dir.path()).expect("forest import succeeds");
        assert_eq!(bundle.accounts.len(), 2);
        assert_ne!(bundle.accounts[0].profile.id, bundle.accounts[1].profile.id);
        assert!(bundle.accounts[0].profile.id.starts_with("forest-"));
        assert!(bundle.accounts[1].profile.id.ends_with("-2"));
    }
}

