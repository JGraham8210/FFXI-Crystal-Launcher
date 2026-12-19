//! Read-only migration importers for **Crystal Launcher 1.2.x** (`%LOCALAPPDATA%\Crystal Launcher`)
//! and **Forest** (`%APPDATA%\Forest`).

use super::legacy_forest::{build_retail_install, parse_xiac, resolve_hook_dll, XiacRecord};
use super::legacy_v1_parse::*;
use super::{slugify, ImportBundle, ImportError, ImportedAccount, ImportedSettings};
use crate::config::{AccountGroup, AccountProfile, CompanionProgram, Installation};
use crate::locale::UiLanguage;
use crate::util::{zeroize_bytes, Sha1};
use crate::vault::{dpapi_unprotect, AccountCredentials};
use crystal_ipc::{
    EcoMode, GraphicsWrapper, HookLayer, Region, ServerTarget, VirtualGameConfig,
};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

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
    let mut register_install =
        |raw_path: &str, region: Region, suggested_id: String, patch_locked: bool| -> Option<String> {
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
            let unique_id = crate::discovery::unique_install_id(&suggested_id, &installations);
            let mut inst = build_retail_install(&unique_id, &cleaned, region);
            inst.patch_locked = patch_locked;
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
    let all_private = !records.is_empty() && records.iter().all(|r| r.mode == 0);

    let default_install_id = settings
        .install_path
        .as_deref()
        .and_then(|p| {
            register_install(
                p,
                primary_region,
                if all_private {
                    "crystal-v1-private".into()
                } else {
                    "crystal-v1-retail".into()
                },
                all_private,
            )
        })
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
        if saved_layout_by_key
            .get(acct_key)
            .is_none_or(|&(_, prev_rank)| slot_rank < prev_rank)
        {
            saved_layout_by_key.insert(acct_key.to_string(), (layout, slot_rank));
        }
    }
    let mut start_layout_by_key: HashMap<String, (&V1StartLayout, u8)> = HashMap::new();
    for (client_id, start) in &features.layouts.start {
        let (acct_key, slot_rank) = split_client_slot_rank(client_id);
        if start_layout_by_key
            .get(acct_key)
            .is_none_or(|&(_, prev_rank)| slot_rank < prev_rank)
        {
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
            .and_then(|p| {
                register_install(
                    p,
                    region,
                    format!("crystal-v1-{}", slugify(&rec.name, idx)),
                    !is_retail,
                )
            })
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
            pol_id: if is_retail {
                rec.pol_id.clone()
            } else {
                String::new()
            },
            install_id: acct_install_id,
            target,
            hook,
            eco: EcoMode::Full,
            checked,
            auto_login_slot,
            pre_sign_in,
            prevent_idle_priority: true,
            block_unfocused_pad: true,
            playtime_secs,
            sessions_count,
            last_played,
            mute_in_background,
            virtual_config,
            windower_profile,
            windower_path: None,
            ashita_ini,
            portrait: None,
            asset_pool: None,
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
    let mut groups: Vec<AccountGroup> = Vec::new();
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
            let base_id = format!("cv1-grp-{}", slugify(name, g_idx));
            let mut id = base_id.clone();
            let mut suffix = 2usize;
            while groups.iter().any(|g| g.id == id) {
                id = format!("{base_id}-{suffix}");
                suffix += 1;
            }
            groups.push(AccountGroup {
                id,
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

    let trim_opt = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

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
        ah_server: trim_opt(&settings.ah_server),
        default_windower_profile: trim_opt(&settings.windower_profile),
        default_ashita_ini: trim_opt(&settings.ashita_boot_ini),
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

#[cfg(test)]
mod b2_tests {
    use super::*;
    use crate::util::TestDir;

    #[test]
    fn per_account_private_server_install_imported_patch_locked() {
        let dir = TestDir::new("v1-priv-lock");
        let priv_key = crystal_v1_account_key(false, "play.horizon.example:54230", "lsb_user");
        let retail_key = crystal_v1_account_key(true, "", "ABCD1234");
        let settings_json = serde_json::json!({
            "install_path": r"C:\FFXI-Retail\FINAL FANTASY XI",
            "account_installs": {
                priv_key: r"C:\FFXI-Private\FINAL FANTASY XI",
                retail_key: r"C:\FFXI-EU\FINAL FANTASY XI"
            }
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();
        let records = vec![
            XiacRecord {
                mode: 1,
                region_code: 1,
                name: "RetailEu".into(),
                server: String::new(),
                pol_id: "ABCD1234".into(),
                pol_password: "p".into(),
                se_id: "s".into(),
                se_password: "pw".into(),
                launcher_code: 0,
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
            XiacRecord {
                mode: 0,
                region_code: 0,
                name: "HorizonAlt".into(),
                server: "play.horizon.example:54230".into(),
                pol_id: "lsb_user".into(),
                pol_password: "lsb_pass".into(),
                se_id: String::new(),
                se_password: String::new(),
                launcher_code: 3,
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
        ];
        let bundle = import_crystal_v1_from_records(dir.path(), records).unwrap();
        let priv_inst = bundle
            .installations
            .iter()
            .find(|i| i.ffxi_dir.contains("FFXI-Private"))
            .expect("private install registered");
        let eu_inst = bundle
            .installations
            .iter()
            .find(|i| i.ffxi_dir.contains("FFXI-EU"))
            .expect("retail EU install registered");
        assert!(priv_inst.patch_locked, "private-server install must be patch_locked");
        assert!(!eu_inst.patch_locked, "retail install must not be patch_locked");
    }

    #[test]
    fn private_only_v1_install_path_is_patch_locked_and_colliding_install_ids_dedup() {
        let dir = TestDir::new("v1-priv-only-dedup");
        let k1 = crystal_v1_account_key(false, "play.srv1.example:54230", "user1");
        let k2 = crystal_v1_account_key(false, "play.srv2.example:54230", "user2");
        let k3 = crystal_v1_account_key(false, "play.srv3.example:54230", "user3");
        let settings_json = serde_json::json!({
            "install_path": r"C:\FFXI-GlobalPriv\FINAL FANTASY XI",
            "account_installs": {
                k1: r"C:\FFXI-PrivA\FINAL FANTASY XI",
                k2: r"C:\FFXI-PrivB\FINAL FANTASY XI",
                k3: r"C:\FFXI-PrivC\FINAL FANTASY XI"
            }
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();
        let make_priv = |name: &str, server: &str, user: &str| XiacRecord {
            mode: 0,
            region_code: 0,
            name: name.into(),
            server: server.into(),
            pol_id: user.into(),
            pol_password: "pw".into(),
            se_id: String::new(),
            se_password: String::new(),
            launcher_code: 3,
            ashita_ini: String::new(),
            windower_profile: String::new(),
            totp_secret: String::new(),
        };
        // All three accounts share the same slug (`hero`) with distinct install directories.
        let records = vec![
            make_priv("Hero", "play.srv1.example:54230", "user1"),
            make_priv("Hero", "play.srv2.example:54230", "user2"),
            make_priv("Hero!", "play.srv3.example:54230", "user3"),
        ];
        let bundle = import_crystal_v1_from_records(dir.path(), records).unwrap();
        assert_eq!(bundle.installations.len(), 4);
        assert!(
            bundle.installations.iter().all(|i| i.patch_locked),
            "global install_path and per-account installs must all be patch_locked when all accounts are private"
        );
        let ids: Vec<&str> = bundle.installations.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "crystal-v1-private",
                "crystal-v1-hero",
                "crystal-v1-hero-2",
                "crystal-v1-hero-3",
            ]
        );
        assert_eq!(bundle.accounts[0].profile.install_id, "crystal-v1-hero");
        assert_eq!(bundle.accounts[1].profile.install_id, "crystal-v1-hero-2");
        assert_eq!(bundle.accounts[2].profile.install_id, "crystal-v1-hero-3");
    }

    #[test]
    fn v1_group_import_disambiguates_24_char_slug_collisions() {
        let dir = TestDir::new("v1-group-slug-collision");
        let k1 = crystal_v1_account_key(true, "us", "ABCD1234");
        let settings_json = serde_json::json!({
            "account_groups": [
                { "name": "Dynamis Divergence Wave Alpha 1", "keys": [k1] },
                { "name": "Dynamis Divergence Wave Alpha 2", "keys": [k1] },
                { "name": "Dynamis Divergence Wave Alpha 3", "keys": [k1] }
            ]
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();
        let records = vec![XiacRecord {
            mode: 1,
            region_code: 0,
            name: "Main".into(),
            server: String::new(),
            pol_id: "ABCD1234".into(),
            pol_password: "pw".into(),
            se_id: "se_main".into(),
            se_password: "sepw".into(),
            launcher_code: 0,
            ashita_ini: String::new(),
            windower_profile: String::new(),
            totp_secret: String::new(),
        }];
        let bundle = import_crystal_v1_from_records(dir.path(), records).unwrap();
        assert_eq!(bundle.groups.len(), 3);
        let ids: Vec<&str> = bundle.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "cv1-grp-dynamisdivergencewavealp",
                "cv1-grp-dynamisdivergencewavealp-2",
                "cv1-grp-dynamisdivergencewavealp-3",
            ]
        );
    }
}

