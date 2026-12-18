use super::updates_tools::probe_install_versions;
use super::Engine;
use crate::config::Installation;
use crate::discovery::{
    discover_environment_with_hints, discover_monitors,
    probe_game_compat_for_install, unique_install_id,
};
use crate::import::{
    discover_playonline_member_files, forest_data_dir, import_from_forest, import_from_playonline,
    ImportBundle,
};
use crate::pol_codecs::{discover_pol_portrait_dir, list_pol_portrait_sheets};
use crate::windows_desktop;
use crystal_ipc::{GraphicsWrapper, Region};
use std::path::{Path, PathBuf};


use super::import_merge::{
    apply_bundle_to_state, normalize_proton_runner_override, rebind_placeholder_retail_accounts,
    resolve_custom_game_dirs,
};

impl Engine {
    pub(super) fn refresh_install_metadata(&mut self) {
        self.install_versions = probe_install_versions(&self.config.installations);
        self.game_compat = probe_game_compat_for_install(
            &self.config.installations,
            self.selected_install_id(),
        );
        let pol_dirs: Vec<&str> = self
            .config
            .installations
            .iter()
            .map(|i| i.pol_dir.as_str())
            .collect();
        self.pol_portrait_dir = discover_pol_portrait_dir(&pol_dirs);
        self.pol_portrait_sheets = self
            .pol_portrait_dir
            .as_deref()
            .map(list_pol_portrait_sheets)
            .unwrap_or_default();
    }

    pub(super) fn primary_wine_prefix_and_proton(&self) -> (Option<String>, Option<String>) {
        self.config
            .installations
            .iter()
            .find(|i| !i.patch_locked && i.wine_prefix.is_some())
            .or_else(|| {
                self.config
                    .installations
                    .iter()
                    .find(|i| i.wine_prefix.is_some())
            })
            .map(|i| (i.wine_prefix.clone(), i.proton_path.clone()))
            .unwrap_or((None, None))
    }

    pub(super) fn discover_installs(&mut self) {
        let prefix_hints: Vec<PathBuf> = self
            .config
            .settings
            .install_prefix_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .into_iter()
            .collect();
        self.discovered = discover_environment_with_hints(&prefix_hints);
        self.monitors = discover_monitors();
        self.refresh_hook_profiles();
        self.refresh_installer_status();
        let mut added = 0usize;
        for inst in &self.discovered.installations {
            if !self
                .config
                .installations
                .iter()
                .any(|e| e.ffxi_dir.eq_ignore_ascii_case(&inst.ffxi_dir))
            {
                let mut inst = inst.clone();
                let base = if inst.id.trim().is_empty() { "retail" } else { inst.id.trim() };
                inst.id = unique_install_id(base, &self.config.installations);
                self.config.installations.insert(0, inst);
                added += 1;
            }
        }
        let rebound = rebind_placeholder_retail_accounts(&mut self.config, &self.logs);
        self.refresh_install_metadata();
        self.spawn_retail_update_checks();
        self.refresh_fs_probe_cache();
        self.maybe_auto_install_dgvoodoo();
        self.logs.info(
            "discovery",
            format!(
                "Install scan finished: {} detected ({} new), Windower={}, Ashita={}",
                self.discovered.installations.len(),
                added,
                self.discovered.windower_hook_dll.is_some(),
                self.discovered.ashita_dll.is_some()
            ),
        );
        if added > 0 || rebound > 0 {
            self.save_config();
        }
    }

    pub(super) fn set_custom_game_dir(&mut self, raw_path: PathBuf) {
        match resolve_custom_game_dirs(&raw_path) {
            Ok((ffxi_path, pol_path, region, wine_prefix)) => {
                let ffxi_str = ffxi_path.to_string_lossy().into_owned();
                let pol_str = pol_path.to_string_lossy().into_owned();
                let default_wrapper = if cfg!(target_os = "windows") {
                    GraphicsWrapper::DgVoodoo2
                } else {
                    GraphicsWrapper::DxvkD3d8
                };
                if let Some(existing) = self.config.installations.iter_mut().find(|i| {
                    i.ffxi_dir.eq_ignore_ascii_case(&ffxi_str)
                        || (!i.patch_locked && !Path::new(&i.ffxi_dir).is_dir())
                }) {
                    existing.ffxi_dir = ffxi_str.clone();
                    existing.pol_dir = pol_str.clone();
                    existing.region = region;
                    if wine_prefix.is_some() {
                        existing.wine_prefix = wine_prefix;
                    }
                } else {
                    let id = format!(
                        "custom-{}",
                        match region {
                            Region::Us => "us",
                            Region::Eu => "eu",
                            Region::Jp => "jp",
                        }
                    );
                    let unique_id = unique_install_id(&id, &self.config.installations);
                    self.config.installations.insert(
                        0,
                        Installation {
                            id: unique_id,
                            name: format!("FINAL FANTASY XI ({})", region.label()),
                            region,
                            ffxi_dir: ffxi_str.clone(),
                            pol_dir: pol_str.clone(),
                            patch_locked: false,
                            wrapper: default_wrapper,
                            wine_prefix,
                            proton_path: None,
                        },
                    );
                }
                let _ = rebind_placeholder_retail_accounts(&mut self.config, &self.logs);
                self.refresh_install_metadata();
                self.refresh_fs_probe_cache();
                self.save_config();
                self.spawn_retail_update_checks();
                self.maybe_auto_install_dgvoodoo();
                self.logs.info(
                    "discovery",
                    format!("Configured FFXI installation folder -> {ffxi_str} (POL: {pol_str})"),
                );
            }
            Err(err) => {
                self.logs.warn("discovery", err);
            }
        }
    }

    pub(super) fn set_install_proton_path(&mut self, install_id: &str, path: Option<String>) {
        let normalized = normalize_proton_runner_override(path);
        if let Some(inst) = self
            .config
            .installations
            .iter_mut()
            .find(|i| i.id == install_id)
        {
            let inst_name = inst.name.clone();
            inst.proton_path = normalized.clone();
            self.save_config();
            self.refresh_fs_probe_cache();
            self.logs.info(
                "runner",
                match normalized {
                    Some(p) => {
                        format!("Set custom Proton / Wine runner for '{inst_name}' -> {p}")
                    }
                    None => format!(
                        "Cleared custom Proton / Wine runner for '{inst_name}' (using auto-detection)"
                    ),
                },
            );
        }
    }

    #[cfg(any(not(target_os = "windows"), test))]
    pub(super) fn resolve_prefix_target_install_idx(&self) -> Option<usize> {
        self.config
            .accounts
            .get(self.selected_account)
            .and_then(|a| {
                self.config
                    .installations
                    .iter()
                    .position(|i| i.id == a.install_id)
            })
            .or_else(|| self.config.installations.iter().position(|i| !i.patch_locked))
            .or_else(|| (!self.config.installations.is_empty()).then_some(0))
    }

    pub(super) fn set_install_prefix_dir(&mut self, dir: Option<String>) {
        let normalized = dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.config.settings.install_prefix_dir = normalized;
        self.refresh_installer_status();

        #[cfg(not(target_os = "windows"))]
        {
            let override_prefix = self.config.settings.install_prefix_dir.clone();
            let target_idx = self.resolve_prefix_target_install_idx();
            if let Some(inst) = target_idx.and_then(|i| self.config.installations.get_mut(i)) {
                inst.wine_prefix = override_prefix.or_else(|| {
                    (!inst.ffxi_dir.is_empty())
                        .then(|| crate::winreg::find_wine_prefix_root(Path::new(&inst.ffxi_dir)))
                        .flatten()
                        .map(|p| p.to_string_lossy().into_owned())
                        .or_else(|| {
                            self.installer_status
                                .linux_prefix
                                .as_ref()
                                .map(|p| p.to_string_lossy().into_owned())
                        })
                });
            }
        }

        self.save_config();
        self.refresh_install_metadata();
        self.refresh_fs_probe_cache();
        if let Some(ref pfx) = self.installer_status.linux_prefix {
            self.logs
                .info("installer", format!("Install folder set to {}", pfx.display()));
        }
        self.discover_installs();
    }

    pub(super) fn import_from_playonline_action(
        &mut self,
        path: Option<PathBuf>,
        region: Option<Region>,
    ) {
        let candidates: Vec<(Region, PathBuf)> = if let Some(explicit) = path {
            let inferred_region = region.unwrap_or_else(|| {
                let norm = explicit.to_string_lossy().to_ascii_lowercase();
                self.config
                    .installations
                    .iter()
                    .find(|i| {
                        !i.pol_dir.is_empty() && norm.starts_with(&i.pol_dir.to_ascii_lowercase())
                    })
                    .or_else(|| self.config.installations.iter().find(|i| !i.patch_locked))
                    .map(|i| i.region)
                    .unwrap_or(Region::Us)
            });
            vec![(inferred_region, explicit)]
        } else {
            discover_playonline_member_files(&self.config.installations)
        };
        if candidates.is_empty() {
            self.logs.warn(
                "import",
                "No PlayOnline Viewer login_w.bin detected — browse for login_w.bin manually.",
            );
            return;
        }
        let mut first_empty: Option<PathBuf> = None;
        let mut first_err: Option<String> = None;
        for (resolved_region, login_w_path) in candidates {
            let install_id = self
                .config
                .installations
                .iter()
                .find(|i| !i.patch_locked && i.region == resolved_region)
                .or_else(|| self.config.installations.iter().find(|i| !i.patch_locked))
                .map(|i| i.id.clone());
            match import_from_playonline(&login_w_path, resolved_region, install_id.as_deref()) {
                Ok(bundle) if !bundle.accounts.is_empty() => {
                    self.apply_import_bundle(bundle);
                    return;
                }
                Ok(_) => {
                    if first_empty.is_none() {
                        first_empty = Some(login_w_path);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err.to_string());
                    }
                }
            }
        }
        if let Some(empty_path) = first_empty {
            self.logs.warn(
                "import",
                format!(
                    "PlayOnline member file {} has no active member accounts",
                    empty_path.display()
                ),
            );
        } else if let Some(err) = first_err {
            self.logs
                .error("import", format!("PlayOnline import failed: {err}"));
        }
    }

    pub(super) fn import_from_forest_action(&mut self) {
        match forest_data_dir() {
            Some(dir) => match import_from_forest(&dir) {
                Ok(bundle) => self.apply_import_bundle(bundle),
                Err(err) => self
                    .logs
                    .error("import", format!("Forest import failed: {err}")),
            },
            None => self.logs.warn("import", "Forest data folder not found"),
        }
    }

    pub(super) fn apply_import_bundle(&mut self, bundle: ImportBundle) {
        let source = bundle.source_name;
        let summary = apply_bundle_to_state(&mut self.config, &mut self.vault, bundle);
        if summary.replaced_starter {
            self.selected_account = 0;
        }
        self.config.settings.language.activate();
        if summary.hotkeys_updated {
            self.hotkeys
                .apply(self.config.settings.global_hotkeys, &self.config.settings.hotkeys);
        }
        if summary.enable_start_with_windows {
            let _ = windows_desktop::set_start_with_windows(true);
            self.config.settings.start_with_windows = windows_desktop::starts_with_windows();
        }

        self.refresh_hook_profiles();
        self.revalidate_social_account_id();
        self.save_config();
        self.refresh_fs_probe_cache();
        if self.vault.access_error.is_some() {
            self.logs.warn(
                "vault",
                "Credential vault is locked/unavailable — kept imported credentials in session memory until unlocked",
            );
        } else if let Err(err) = self.vault.save(&self.data_dir) {
            self.logs
                .error("vault", format!("Failed to save imported vault: {err}"));
        }
        if source == "PlayOnline Viewer" && summary.needs_se_password {
            self.logs.info(
                "import",
                format!(
                    "Imported from {source} (read-only): {} added, {} updated — open an account drawer to enter its Square Enix password",
                    summary.added, summary.updated
                ),
            );
        } else {
            self.logs.info(
                "import",
                format!(
                    "Imported from {source} (read-only): {} added, {} updated, {} group(s), {} TOTP sealed in OS vault",
                    summary.added, summary.updated, summary.groups_added, summary.totp_count
                ),
            );
        }
    }
}

