use crate::config::LauncherConfig;
#[cfg(test)]
use crate::config::{AccountProfile, Installation};
use crate::discovery::{
    has_polcore_dll, probe_pol_dir,
};
#[cfg(any(target_os = "windows", test))]
use crate::graphics;
#[cfg(any(target_os = "windows", test))]
use crate::import::crystal_v1_root_dir;
use crate::import::ImportBundle;
use crate::logging::LogRing;
use crate::vault::CredentialVault;
#[cfg(any(target_os = "windows", test))]
use crystal_ipc::{EcoMode, GraphicsWrapper};
use crystal_ipc::Region;
#[cfg(test)]
use crystal_ipc::{HookLayer, ServerTarget, VirtualGameConfig};
use std::collections::HashMap;
use std::path::{Path, PathBuf};


#[derive(Default)]
pub(super) struct ImportApplySummary {
    pub(super) added: usize,
    pub(super) updated: usize,
    pub(super) groups_added: usize,
    pub(super) totp_count: usize,
    pub(super) needs_se_password: bool,
    pub(super) replaced_starter: bool,
    pub(super) hotkeys_updated: bool,
    pub(super) enable_start_with_windows: bool,
}

pub(super) fn apply_bundle_to_state(
    config: &mut LauncherConfig,
    vault: &mut CredentialVault,
    bundle: ImportBundle,
) -> ImportApplySummary {
    macro_rules! copy_opt {
        ($dst:expr, $src:expr, $($field:ident),+ $(,)?) => {
            $(if let Some(v) = $src.$field { $dst.$field = v; })+
        };
    }

    let mut summary = ImportApplySummary::default();
    let source = bundle.source_name;

    let mut install_id_remap: HashMap<String, String> = HashMap::new();
    for inst in bundle.installations {
        let orig_id = inst.id.clone();
        if let Some(existing) = config
            .installations
            .iter_mut()
            .find(|i| i.ffxi_dir.eq_ignore_ascii_case(&inst.ffxi_dir))
        {
            if has_polcore_dll(&inst.pol_dir) || !has_polcore_dll(&existing.pol_dir) {
                existing.pol_dir = inst.pol_dir;
            }
            install_id_remap.insert(orig_id, existing.id.clone());
        } else {
            config.installations.insert(0, inst);
            install_id_remap.insert(orig_id.clone(), orig_id);
        }
    }

    if let Some(w) = bundle.windower_path {
        config.settings.windower_path = Some(w);
    }
    if let Some(a) = bundle.ashita_path {
        config.settings.ashita_path = Some(a);
    }

    let s = bundle.settings;
    if s.start_with_windows == Some(true) {
        summary.enable_start_with_windows = true;
    }
    copy_opt!(
        config.settings,
        s,
        language,
        light_theme,
        privacy_mode,
        close_to_tray,
        controller_navigation,
        show_lookbar,
        pre_sign_in,
        keep_signed_in,
        close_games_instantly,
        auto_check_updates,
        auto_install_updates,
        reshade_enabled,
        ah_server,
        remember_windows,
        restore_windows_on_launch,
        restore_window_size,
        offer_relaunch,
        auto_relaunch_crashes,
        backup_before_update,
        mute_bg_boxes,
        discord_rpc,
        record_playtime,
    );
    if let Some(pref) = s.preferred_wrapper {
        for inst in &mut config.installations {
            if !inst.patch_locked {
                inst.wrapper = pref;
            }
        }
    }
    if let Some(v) = s.default_windower_profile {
        config.settings.default_windower_profile = Some(v);
    }
    if let Some(v) = s.default_ashita_ini {
        config.settings.default_ashita_ini = Some(v);
    }
    if let Some(v) = s.installer_dir {
        config.settings.installer_dir = Some(v);
    }
    if let Some(list) = s.companion_programs {
        config.settings.launch_companions = list.iter().any(|p| p.enabled);
        config.settings.companion_programs = list;
    }
    if let Some(v) = s.backup_keep_count {
        config.settings.backup_keep_count = v.clamp(1, 50);
    }

    // If the workspace only contains the 3 default starter accounts, replace them.
    let only_starter = config.accounts.len() == 3
        && config.accounts[0].id == "main"
        && config.accounts[1].id == "alt-1"
        && config.accounts[2].id == "lsb-1";
    if only_starter && !bundle.accounts.is_empty() {
        config.accounts.clear();
        summary.replaced_starter = true;
    }

    let default_install_id = config
        .installations
        .first()
        .map(|i| i.id.clone())
        .unwrap_or_else(|| "retail-us".into());

    let mut account_id_remap: HashMap<String, String> = HashMap::new();
    for mut item in bundle.accounts {
        let imported_id = item.profile.id.clone();
        if let Some(mapped) = install_id_remap.get(&item.profile.install_id) {
            item.profile.install_id = mapped.clone();
        }
        if !config
            .installations
            .iter()
            .any(|i| i.id == item.profile.install_id)
        {
            item.profile.install_id = default_install_id.clone();
        }
        if item.credentials.totp_secret.is_some() {
            summary.totp_count += 1;
        }
        if !item.profile.target.is_private() && item.credentials.se_password.is_empty() {
            summary.needs_se_password = true;
        }

        if let Some(existing) = config.accounts.iter_mut().find(|a| {
            (!item.profile.pol_id.is_empty() && a.pol_id.eq_ignore_ascii_case(&item.profile.pol_id))
                || a.name.eq_ignore_ascii_case(&item.profile.name)
        }) {
            if source != "PlayOnline Viewer" {
                existing.hook = item.profile.hook;
                existing.auto_login_slot = item.profile.auto_login_slot;
                if item.profile.pre_sign_in.is_some() {
                    existing.pre_sign_in = item.profile.pre_sign_in;
                }
                existing.mute_in_background |= item.profile.mute_in_background;
                existing.playtime_secs = existing.playtime_secs.max(item.profile.playtime_secs);
                existing.sessions_count = existing.sessions_count.max(item.profile.sessions_count);
                if existing.last_played.is_none() {
                    existing.last_played = item.profile.last_played;
                }
                if existing.virtual_config.window_pos.is_none() {
                    existing.virtual_config.window_pos = item.profile.virtual_config.window_pos;
                }
                if existing.virtual_config.window_size.is_none() {
                    existing.virtual_config.window_size = item.profile.virtual_config.window_size;
                }
            }
            existing.install_id = item.profile.install_id;
            if !item.profile.pol_id.is_empty() {
                existing.pol_id = item.profile.pol_id;
            }
            if item.profile.windower_profile.is_some() {
                existing.windower_profile = item.profile.windower_profile;
            }
            if item.profile.ashita_ini.is_some() {
                existing.ashita_ini = item.profile.ashita_ini;
            }
            account_id_remap.insert(imported_id, existing.id.clone());
            if vault.access_error.is_some() {
                vault.merge_temporary(existing.id.clone(), item.credentials);
            } else {
                vault.merge(existing.id.clone(), item.credentials);
            }
            summary.updated += 1;
        } else {
            let base_id = item.profile.id.clone();
            let mut id = base_id.clone();
            let mut suffix = 2usize;
            while config.accounts.iter().any(|a| a.id == id) {
                id = format!("{base_id}-{suffix}");
                suffix += 1;
            }
            item.profile.id = id.clone();
            account_id_remap.insert(imported_id, id.clone());
            config.accounts.push(item.profile);
            if vault.access_error.is_some() {
                vault.set_temporary(id, item.credentials);
            } else {
                vault.set(id, item.credentials);
            }
            summary.added += 1;
        }
    }

    // Apply saved selection groups with remapped account IDs.
    for mut grp in bundle.groups {
        grp.account_ids = grp
            .account_ids
            .into_iter()
            .filter_map(|id| account_id_remap.get(&id).cloned())
            .collect();
        if grp.account_ids.is_empty() {
            continue;
        }
        if !config
            .groups
            .iter()
            .any(|g| g.name.eq_ignore_ascii_case(&grp.name))
        {
            config.groups.push(grp);
            summary.groups_added += 1;
        }
    }

    // Apply migrated keyboard & controller hotkeys with remapped per-account IDs.
    if let Some(mut hk) = s.hotkeys {
        hk.per_account = hk
            .per_account
            .into_iter()
            .filter_map(|(k, v)| account_id_remap.get(&k).cloned().map(|mapped| (mapped, v)))
            .collect();
        hk.pad_per_account = hk
            .pad_per_account
            .into_iter()
            .filter_map(|(k, v)| account_id_remap.get(&k).cloned().map(|mapped| (mapped, v)))
            .collect();
        config.settings.hotkeys = hk;
        summary.hotkeys_updated = true;
    }

    summary
}

pub(super) fn rebind_placeholder_retail_accounts(config: &mut LauncherConfig, logs: &LogRing) -> usize {
    let real_retail = config
        .installations
        .iter()
        .find(|i| !i.patch_locked && Path::new(&i.ffxi_dir).is_dir())
        .map(|i| (i.id.clone(), i.name.clone()));
    let Some((real_id, real_name)) = real_retail else {
        return 0;
    };
    let mut rebound = 0usize;
    for acc in &mut config.accounts {
        if acc.target.is_private() || acc.install_id == real_id {
            continue;
        }
        let cur_exists = config
            .installations
            .iter()
            .find(|i| i.id == acc.install_id)
            .is_some_and(|i| Path::new(&i.ffxi_dir).is_dir());
        if !cur_exists {
            acc.install_id = real_id.clone();
            logs.info(
                "discovery",
                format!("Linked '{}' to detected installation '{real_name}'", acc.name),
            );
            rebound += 1;
        }
    }
    rebound
}

pub(super) fn normalize_proton_runner_override(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(&trimmed);
    if path.is_file() {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if fname.eq_ignore_ascii_case("proton")
            && let Some(parent) = path.parent()
        {
            return Some(parent.to_string_lossy().into_owned());
        }
    }
    Some(trimmed)
}

fn dir_has_ffxi_dlls(dir: &Path) -> bool {
    dir.is_dir()
        && (crate::util::join_case_insensitive(dir, std::ffi::OsStr::new("FFXiMain.dll")).is_file()
            || crate::util::join_case_insensitive(dir, std::ffi::OsStr::new("FFXi.dll")).is_file())
}

pub(super) fn resolve_custom_game_dirs(
    selected: &Path,
) -> Result<(PathBuf, PathBuf, Region, Option<String>), String> {
    let base = if selected.is_file() {
        selected.parent().unwrap_or(selected)
    } else {
        selected
    };
    if !base.exists() {
        return Err(format!(
            "Selected game folder does not exist: {}",
            selected.display()
        ));
    }

    let mut candidates = vec![
        base.to_path_buf(),
        base.join("FINAL FANTASY XI"),
        base.join("SquareEnix").join("FINAL FANTASY XI"),
        base.join("PlayOnline")
            .join("SquareEnix")
            .join("FINAL FANTASY XI"),
        base.join("PlayOnlineUS")
            .join("SquareEnix")
            .join("FINAL FANTASY XI"),
        base.join("PlayOnlineEU")
            .join("SquareEnix")
            .join("FINAL FANTASY XI"),
        base.join("PlayOnline")
            .join("SQUARE")
            .join("FINAL FANTASY XI"),
        base.join("SQUARE")
            .join("PlayOnline")
            .join("FINAL FANTASY XI"),
    ];
    if let Some(parent) = base.parent() {
        candidates.push(parent.join("FINAL FANTASY XI"));
    }
    for prefix_sub in ["drive_c", "pfx/drive_c"] {
        let dc = base.join(prefix_sub);
        if dc.is_dir() {
            for prog in ["Program Files (x86)", "Program Files"] {
                let pf = dc.join(prog);
                candidates.push(pf.join("PlayOnline/SquareEnix/FINAL FANTASY XI"));
                candidates.push(pf.join("PlayOnlineUS/SquareEnix/FINAL FANTASY XI"));
                candidates.push(pf.join("PlayOnlineEU/SquareEnix/FINAL FANTASY XI"));
                candidates.push(pf.join("PlayOnline/SQUARE/FINAL FANTASY XI"));
                candidates.push(pf.join("SQUARE/PlayOnline/FINAL FANTASY XI"));
            }
        }
    }

    let Some(ffxi_dir) = candidates.into_iter().find(|d| dir_has_ffxi_dlls(d)) else {
        return Err(format!(
            "Could not find FINAL FANTASY XI (FFXiMain.dll) under {}",
            selected.display()
        ));
    };

    let base_str = base.to_string_lossy();
    let sibling_pol = ffxi_dir
        .parent()
        .map(|p| p.join("PlayOnlineViewer"))
        .filter(|p| has_polcore_dll(&p.to_string_lossy()));
    let selected_pol = has_polcore_dll(&base_str).then(|| base.to_path_buf());
    let ffxi_str = ffxi_dir.to_string_lossy();

    let mut pol_dir = selected_pol
        .or(sibling_pol)
        .or_else(|| probe_pol_dir(Region::Us, Some(&ffxi_str)).map(PathBuf::from))
        .or_else(|| probe_pol_dir(Region::Eu, Some(&ffxi_str)).map(PathBuf::from))
        .or_else(|| probe_pol_dir(Region::Jp, Some(&ffxi_str)).map(PathBuf::from))
        .unwrap_or_else(|| {
            ffxi_dir
                .parent()
                .unwrap_or(&ffxi_dir)
                .join("PlayOnlineViewer")
        });
    if !pol_dir.exists()
        && let Some(sib) = ffxi_dir.parent().map(|p| p.join("PlayOnlineViewer"))
    {
        pol_dir = sib;
    }

    let pol_str_lower = pol_dir.to_string_lossy().to_ascii_lowercase();
    let ffxi_str_lower = ffxi_str.to_ascii_lowercase();
    let region = if crate::util::join_case_insensitive(
        &pol_dir,
        std::ffi::OsStr::new("polcoreEU.dll"),
    )
    .is_file()
        || pol_str_lower.contains("playonlineeu")
        || ffxi_str_lower.contains("playonlineeu")
    {
        Region::Eu
    } else if ffxi_str_lower.contains("/square/playonline/")
        || ffxi_str_lower.contains("\\square\\playonline\\")
        || ffxi_str_lower.contains("/playonline/square/")
        || ffxi_str_lower.contains("\\playonline\\square\\")
        || ffxi_str_lower.contains("ffxijp")
    {
        Region::Jp
    } else {
        Region::Us
    };

    #[cfg(target_os = "windows")]
    let wine_prefix = None;
    #[cfg(not(target_os = "windows"))]
    let wine_prefix =
        crate::winreg::find_wine_prefix_root(&ffxi_dir).map(|p| p.to_string_lossy().into_owned());

    Ok((ffxi_dir, pol_dir, region, wine_prefix))
}

#[cfg(any(target_os = "windows", test))]
fn v1_explicitly_disabled_dgvoodoo(v1_dir: Option<&Path>) -> bool {
    let Some(dir) = v1_dir else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(dir.join("settings.json")) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
    else {
        return false;
    };
    val.get("dgvoodoo").and_then(serde_json::Value::as_bool) == Some(false)
}

/// One-time automatic healing for Windows configs written by earlier 1.3.0 test builds:
/// - Pulls untouched 1.2.x `Runtime/dgvoodoo/2.87.6` + `Runtime/reshade` if managed dgVoodoo2 isn't staged yet.
/// - Migrates Windows no-op `DxvkD3d8` installations to `DgVoodoo2` (or `Native` if 1.2.x explicitly had `"dgvoodoo": false`).
/// - Restores `cv1-*` accounts that earlier 1.3.0 forced into `ZeroGpu` back to `EcoMode::Full` (never runs again once saved).
///
/// Returns `(config_changed, should_auto_install_dgvoodoo)`.
#[cfg(any(target_os = "windows", test))]
pub(super) fn heal_windows_legacy_dxvk_config(
    config: &mut LauncherConfig,
    data_dir: &Path,
    host_exe: &Path,
    v1_dir: Option<&Path>,
    logs: &LogRing,
) -> (bool, bool) {
    let has_dxvk = config
        .installations
        .iter()
        .any(|i| i.wrapper == GraphicsWrapper::DxvkD3d8);
    let has_dgvoodoo = config
        .installations
        .iter()
        .any(|i| i.wrapper == GraphicsWrapper::DgVoodoo2);
    if !has_dxvk && !has_dgvoodoo {
        return (false, false);
    }

    let mut dg_ready = graphics::dgvoodoo_installed(&graphics::dgvoodoo_dir(data_dir));
    if !dg_ready
        && let Some(v1_root) = v1_dir.and_then(crystal_v1_root_dir)
        && graphics::migrate_v1_dgvoodoo_and_reshade(
            &v1_root,
            data_dir,
            host_exe,
            config.settings.reshade_enabled,
        )
    {
        dg_ready = true;
        logs.info(
            "graphics",
            format!(
                "Migrated Crystal Launcher 1.2.x dgVoodoo2/ReShade files from {}",
                v1_root.display()
            ),
        );
    }

    if !has_dxvk {
        return (false, false);
    }

    let target_wrapper = if v1_explicitly_disabled_dgvoodoo(v1_dir) {
        GraphicsWrapper::Native
    } else {
        GraphicsWrapper::DgVoodoo2
    };
    for inst in &mut config.installations {
        if inst.wrapper == GraphicsWrapper::DxvkD3d8 {
            inst.wrapper = target_wrapper;
            logs.info(
                "graphics",
                format!(
                    "Migrated '{}' graphics wrapper from Linux-only DXVK to {}",
                    inst.name,
                    inst.wrapper.label()
                ),
            );
        }
    }

    let mut restored_eco = 0usize;
    for acc in &mut config.accounts {
        if acc.id.starts_with("cv1-") && acc.eco == EcoMode::default_zero_gpu() {
            acc.eco = EcoMode::Full;
            acc.block_unfocused_pad = false;
            restored_eco += 1;
        }
    }
    if restored_eco > 0 {
        logs.info(
            "import",
            format!(
                "Restored {restored_eco} imported account(s) from forced Zero-GPU back to Full performance"
            ),
        );
    }

    let should_auto_install = target_wrapper == GraphicsWrapper::DgVoodoo2 && !dg_ready;
    (true, should_auto_install)
}

#[cfg(test)]
pub(super) fn seed_starter_workspace(config: &mut LauncherConfig) {
    config.installations = vec![
        Installation {
            id: "retail-us".into(),
            name: "PlayOnline US (Retail)".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI".into(),
            pol_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        },
        Installation {
            id: "lsb-private".into(),
            name: "LandSandBoat (Private)".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Games\FFXI-LSB".into(),
            pol_dir: r"C:\Games\FFXI-LSB\PlayOnlineViewer".into(),
            patch_locked: true,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        },
    ];

    config.accounts = vec![
        AccountProfile {
            id: "main".into(),
            name: "Main".into(),
            pol_id: "ABCD1234".into(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Windower4,
            eco: EcoMode::Full,
            checked: true,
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
            asset_pool: None,
        },
        AccountProfile {
            id: "alt-1".into(),
            name: "Support Box".into(),
            pol_id: "EFGH5678".into(),
            install_id: "retail-us".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Windower4,
            eco: EcoMode::default_zero_gpu(),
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
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        },
        AccountProfile {
            id: "lsb-1".into(),
            name: "Private Server".into(),
            pol_id: String::new(),
            install_id: "lsb-private".into(),
            target: ServerTarget::LandSandBoat {
                name: "LandSandBoat".into(),
                host: "127.0.0.1".into(),
                auth_port: 54231,
                data_port: 54230,
                view_port: 54001,
                tls: true,
                hairpin: false,
                fingerprint_sha256: None,
            },
            hook: HookLayer::Ashita4,
            eco: EcoMode::default_ghost(),
            checked: false,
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
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        },
    ];
}
