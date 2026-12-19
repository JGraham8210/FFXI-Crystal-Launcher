#[cfg(not(test))]
use super::types::EngineAction;
use super::{ensure_and_open_dir, Engine};
use crate::graphics::{self, DgVoodooProgress, XIrisUpdateState};
use crate::hook_manager::{self, HookItemKind};
use crate::prereqs::{self, PrereqComponent, PrereqJobProgress};
use crate::release::{self, ReleaseCheck, ReleaseUpdateState};
use crate::tool_updates::{find_case_insensitive_dir, find_case_insensitive_file};
use crystal_ipc::{GraphicsWrapper, HookLayer};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;



fn format_xiris_addon_note(refreshed: &[&str]) -> String {
    if refreshed.is_empty() {
        String::new()
    } else {
        format!(" (auto-updated /xiris addon for {})", refreshed.join(" & "))
    }
}

impl Engine {
    pub(super) fn maybe_auto_install_dgvoodoo(&mut self) {
        #[cfg(not(test))]
        {
            let needs_dg = self
                .config
                .installations
                .iter()
                .any(|i| i.wrapper == GraphicsWrapper::DgVoodoo2);
            if needs_dg
                && !self.cached_dgvoodoo_installed
                && !self.dg_job.as_ref().is_some_and(|j| j.active)
            {
                self.logs.info(
                    "graphics",
                    "Auto-installing managed dgVoodoo2 so Play works immediately with tuned settings",
                );
                self.dispatch(EngineAction::InstallDgVoodoo);
            }
        }
    }

    pub(super) fn set_install_wrapper(&mut self, install_id: &str, wrapper: GraphicsWrapper) {
        self.stop_and_wait_idle_hosts_for_install(install_id);
        self.clear_wrapper_errors_for_install(install_id);
        let mut changed_wrapper = false;
        if let Some(inst) = self
            .config
            .installations
            .iter_mut()
            .find(|i| i.id == install_id)
        {
            inst.wrapper = wrapper;
            changed_wrapper = true;
            self.logs.info(
                "graphics",
                format!("Wrapper for '{}' -> {}", inst.name, wrapper.label()),
            );
        }
        if changed_wrapper {
            self.save_config();
            self.refresh_fs_probe_cache();
            if wrapper == GraphicsWrapper::DgVoodoo2 {
                self.maybe_auto_install_dgvoodoo();
            }
            if self.is_wrapper_ready_for_auto_presign(wrapper) {
                self.resume_background_for_ready_install(install_id);
            }
            #[cfg(not(test))]
            if wrapper == GraphicsWrapper::XIris
                && self.cached_xiris_installed
                && self.xiris_update == XIrisUpdateState::Idle
            {
                self.dispatch(EngineAction::CheckXIrisUpdate);
            }
        }
    }

    pub(super) fn install_dgvoodoo_action(&mut self) {
        if self.dg_job.as_ref().is_some_and(|j| j.active) {
            return;
        }
        let data_dir = self.data_dir.clone();
        let host_exe = self.supervisor.host_exe().to_path_buf();
        let tx = self.dg_job_tx.clone();
        self.dg_job = Some(DgVoodooProgress {
            active: true,
            step: "Starting dgVoodoo2 download…".into(),
            percent: 2,
            error: None,
        });
        self.logs
            .info("graphics", "Downloading and verifying managed dgVoodoo2…");
        std::thread::Builder::new()
            .name("crystal-dgvoodoo".into())
            .spawn(move || {
                let cancel = AtomicBool::new(false);
                let res = graphics::install_dgvoodoo_with_progress(
                    &data_dir,
                    &host_exe,
                    &cancel,
                    |step, pct| {
                        let _ = tx.send(DgVoodooProgress {
                            active: true,
                            step: step.into(),
                            percent: pct,
                            error: None,
                        });
                    },
                );
                match res {
                    Ok(dir) => {
                        let _ = tx.send(DgVoodooProgress {
                            active: false,
                            step: format!("Installed verified dgVoodoo2 into {}", dir.display()),
                            percent: 100,
                            error: None,
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(DgVoodooProgress {
                            active: false,
                            step: "dgVoodoo2 install failed".into(),
                            percent: 0,
                            error: Some(err.to_string()),
                        });
                    }
                }
            })
            .ok();
    }

    pub(super) fn open_dgvoodoo_cpl(&self) {
        let dir = graphics::dgvoodoo_dir(&self.data_dir);
        let cpl = match graphics::verify_dgvoodoo_cpl(&self.data_dir) {
            Ok(valid) => valid,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.logs.warn(
                    "graphics",
                    "Install dgVoodoo2 first before opening dgVoodooCpl.exe",
                );
                return;
            }
            Err(err) => {
                self.logs.error(
                    "graphics",
                    format!(
                        "Blocked dgVoodooCpl.exe launch: {err} — reinstall dgVoodoo2 in Settings -> Graphics"
                    ),
                );
                return;
            }
        };
        #[cfg(target_os = "windows")]
        {
            match std::process::Command::new(&cpl).current_dir(&dir).spawn() {
                Ok(_) => self.logs.info("graphics", "Launched dgVoodooCpl.exe"),
                Err(err) => self
                    .logs
                    .error("graphics", format!("Failed to launch dgVoodooCpl.exe: {err}")),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let (pfx_s, proton) = self.primary_wine_prefix_and_proton();
            let pfx = pfx_s.as_deref().map(Path::new);
            let existing_active = self
                .config
                .installations
                .iter()
                .find(|i| i.wine_prefix == pfx_s)
                .map(|i| self.supervisor.has_active_host_in_prefix(i))
                .unwrap_or_else(|| self.supervisor.active_count() > 0);
            match crate::runner::build_linux_compat_command(
                &cpl,
                pfx,
                proton.as_deref(),
                GraphicsWrapper::Native,
                existing_active,
            ) {
                Ok(mut cmd) => {
                    cmd.current_dir(&dir);
                    match cmd.spawn() {
                        Ok(_) => self.logs.info("graphics", "Launched dgVoodooCpl.exe"),
                        Err(err) => self.logs.error(
                            "graphics",
                            format!("Failed to launch dgVoodooCpl.exe: {err}"),
                        ),
                    }
                }
                Err(err) => self.logs.error(
                    "graphics",
                    format!("Cannot launch dgVoodooCpl.exe via Wine/Proton: {err}"),
                ),
            }
        }
    }

    pub(super) fn remove_dgvoodoo_action(&mut self) {
        if !self.stop_and_wait_idle_hosts_for_wrapper(GraphicsWrapper::DgVoodoo2, "dgVoodoo2") {
            return;
        }
        match graphics::remove_dgvoodoo(&self.data_dir) {
            Ok(()) => {
                self.dg_job = None;
                if !graphics::reshade_preset_staged(&self.data_dir) {
                    self.config.settings.reshade_preset_name = None;
                }
                self.refresh_fs_probe_cache();
                self.save_config();
                self.logs
                    .info("graphics", "Removed managed dgVoodoo2 wrapper folder");
            }
            Err(err) => self
                .logs
                .error("graphics", format!("Failed to remove dgVoodoo2: {err}")),
        }
    }

    pub(super) fn check_xiris_update(&mut self) {
        if self.xiris_update == XIrisUpdateState::Checking
            || self.xiris_job.as_ref().is_some_and(|j| j.active)
        {
            return;
        }
        let installed_ver = self.cached_xiris_version.clone();
        let tx = self.xiris_update_tx.clone();
        self.xiris_update = XIrisUpdateState::Checking;
        std::thread::Builder::new()
            .name("crystal-xiris-check".into())
            .spawn(move || match graphics::fetch_latest_xiris_release() {
                Ok(latest) => {
                    let state = match installed_ver.as_deref() {
                        Some(cur) if !graphics::is_xiris_release_newer(cur, &latest.tag) => {
                            XIrisUpdateState::UpToDate {
                                version: cur.to_string(),
                            }
                        }
                        _ => XIrisUpdateState::Available(latest),
                    };
                    let _ = tx.send(state);
                }
                Err(err) => {
                    let _ = tx.send(XIrisUpdateState::Failed(err.to_string()));
                }
            })
            .ok();
    }

    pub(super) fn install_xiris_action(&mut self) {
        if self.xiris_job.as_ref().is_some_and(|j| j.active) {
            return;
        }
        let data_dir = self.data_dir.clone();
        let host_exe = self.supervisor.host_exe().to_path_buf();
        let target_release = match &self.xiris_update {
            XIrisUpdateState::Available(rel) => Some(rel.clone()),
            _ => None,
        };
        let windower_dir = self.resolved_hook_dir(HookLayer::Windower4);
        let ashita_dir = self.resolved_hook_dir(HookLayer::Ashita4);
        let tx = self.xiris_job_tx.clone();
        self.xiris_job = Some(DgVoodooProgress {
            active: true,
            step: "Starting XIris download…".into(),
            percent: 2,
            error: None,
        });
        self.logs.info(
            "graphics",
            "Downloading and verifying official XIris release from KraturLabs/XIris…",
        );
        std::thread::Builder::new()
            .name("crystal-xiris".into())
            .spawn(move || {
                let cancel = AtomicBool::new(false);
                let res = graphics::install_xiris_with_progress(
                    &data_dir,
                    &host_exe,
                    target_release.as_ref(),
                    windower_dir.as_deref(),
                    ashita_dir.as_deref(),
                    &cancel,
                    |step, pct| {
                        let _ = tx.send((
                            DgVoodooProgress {
                                active: true,
                                step: step.into(),
                                percent: pct,
                                error: None,
                            },
                            None,
                        ));
                    },
                );
                match res {
                    Ok(outcome) => {
                        let addon_note = format_xiris_addon_note(&outcome.refreshed_addons);
                        let _ = tx.send((
                            DgVoodooProgress {
                                active: false,
                                step: format!(
                                    "Installed verified XIris {} into {}{addon_note}",
                                    outcome.version,
                                    outcome.dir.display()
                                ),
                                percent: 100,
                                error: None,
                            },
                            Some(outcome.version),
                        ));
                    }
                    Err(err) => {
                        let _ = tx.send((
                            DgVoodooProgress {
                                active: false,
                                step: "XIris install failed".into(),
                                percent: 0,
                                error: Some(err.to_string()),
                            },
                            None,
                        ));
                    }
                }
            })
            .ok();
    }

    pub(super) fn import_manual_xiris_action(&mut self, src_dir: Option<&Path>) {
        if self.xiris_job.as_ref().is_some_and(|j| j.active) {
            return;
        }
        let Some(src_dir) = src_dir
            .map(Path::to_path_buf)
            .or_else(|| self.cached_manual_xiris_dir.clone())
        else {
            self.logs
                .warn("graphics", "No manual XIris folder detected to import");
            return;
        };
        let data_dir = self.data_dir.clone();
        let host_exe = self.supervisor.host_exe().to_path_buf();
        let windower_dir = self.resolved_hook_dir(HookLayer::Windower4);
        let ashita_dir = self.resolved_hook_dir(HookLayer::Ashita4);
        let tx = self.xiris_job_tx.clone();
        self.xiris_job = Some(DgVoodooProgress {
            active: true,
            step: "Importing existing XIris…".into(),
            percent: 25,
            error: None,
        });
        self.logs.info(
            "graphics",
            format!("Importing existing XIris from '{}'…", src_dir.display()),
        );
        std::thread::Builder::new()
            .name("crystal-xiris-import".into())
            .spawn(move || {
                match graphics::import_xiris_from_dir(
                    &src_dir,
                    &data_dir,
                    &host_exe,
                    windower_dir.as_deref(),
                    ashita_dir.as_deref(),
                ) {
                    Ok(outcome) => {
                        let addon_note = format_xiris_addon_note(&outcome.refreshed_addons);
                        let _ = tx.send((
                            DgVoodooProgress {
                                active: false,
                                step: format!(
                                    "Imported XIris ({}) into {}{addon_note}",
                                    outcome.version,
                                    outcome.dir.display()
                                ),
                                percent: 100,
                                error: None,
                            },
                            None,
                        ));
                    }
                    Err(err) => {
                        let _ = tx.send((
                            DgVoodooProgress {
                                active: false,
                                step: "XIris import failed".into(),
                                percent: 0,
                                error: Some(err.to_string()),
                            },
                            None,
                        ));
                    }
                }
            })
            .ok();
    }

    pub(super) fn remove_xiris_action(&mut self) {
        if !self.stop_and_wait_idle_hosts_for_wrapper(GraphicsWrapper::XIris, "XIris") {
            return;
        }
        match graphics::remove_xiris(&self.data_dir) {
            Ok(()) => {
                self.xiris_job = None;
                self.xiris_update = XIrisUpdateState::Idle;
                self.refresh_fs_probe_cache();
                self.logs
                    .info("graphics", "Removed managed XIris wrapper binaries");
            }
            Err(err) => self
                .logs
                .error("graphics", format!("Failed to remove XIris: {err}")),
        }
    }

    pub(super) fn install_xiris_addons_action(&mut self) {
        let windower_dir = self.resolved_hook_dir(HookLayer::Windower4);
        let ashita_dir = self.resolved_hook_dir(HookLayer::Ashita4);
        match graphics::install_xiris_addons(
            &self.data_dir,
            windower_dir.as_deref(),
            ashita_dir.as_deref(),
        ) {
            Ok(targets) => {
                if let Some(ref wdir) = windower_dir {
                    let skip_autoload = self.config.settings.windower_prefer_init_txt
                        || hook_manager::windower_init_loads_item(wdir, HookItemKind::Addon, "xiris");
                    if !skip_autoload
                        && let Err(err) = hook_manager::toggle_windower_autoload(
                            wdir,
                            HookItemKind::Addon,
                            "xiris",
                            true,
                        )
                    {
                        self.logs.warn(
                            "graphics",
                            format!("Could not enable Windower autoload for XIris addon: {err}"),
                        );
                    }
                    let has_luacore = find_case_insensitive_dir(wdir, "plugins")
                        .and_then(|d| find_case_insensitive_file(&d, "LuaCore.dll"))
                        .is_some();
                    if !has_luacore {
                        self.ensure_windower_luacore_async(wdir.clone());
                    }
                }
                if let Some(ref adir) = ashita_dir {
                    let ini_hint = self.ashita_boot_ini_hint();
                    let (_, active_ini, _, _, _) =
                        hook_manager::scan_ashita_inventory(adir, ini_hint.as_deref());
                    if !active_ini.is_empty()
                        && let Err(err) = hook_manager::toggle_ashita_item(
                            adir,
                            &active_ini,
                            HookItemKind::Addon,
                            "xiris",
                            true,
                        )
                    {
                        self.logs.warn(
                            "graphics",
                            format!(
                                "Could not enable Ashita autoload for XIris addon in '{active_ini}': {err}"
                            ),
                        );
                    }
                }
                self.refresh_fs_probe_cache();
                self.logs.info(
                    "graphics",
                    format!("Installed XIris settings addon for {}", targets.join(" & ")),
                );
            }
            Err(err) => self.logs.error("graphics", err.to_string()),
        }
    }

    pub(super) fn set_reshade_preset(&mut self, path: &Path) {
        match graphics::apply_reshade_preset(&self.data_dir, path) {
            Ok(dst) => {
                let label = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("CrystalPreset.ini")
                    .to_string();
                self.config.settings.reshade_preset_name = Some(label.clone());
                self.config.settings.reshade_enabled = true;
                let _ = graphics::set_reshade_enabled(&self.data_dir, true);
                self.save_config();
                self.refresh_fs_probe_cache();
                self.logs.info(
                    "graphics",
                    format!("Staged ReShade preset '{label}' to '{}'", dst.display()),
                );
            }
            Err(err) => self.logs.error("graphics", err.to_string()),
        }
    }

    pub(super) fn toggle_reshade(&mut self) {
        let next = !self.config.settings.reshade_enabled;
        self.config.settings.reshade_enabled = next;
        if let Err(err) = graphics::set_reshade_enabled(&self.data_dir, next) {
            self.logs
                .warn("graphics", format!("ReShade toggle note: {err}"));
        }
        self.save_config();
        self.refresh_fs_probe_cache();
        self.logs.info(
            "graphics",
            if next {
                "Enabled ReShade overlay in managed wrapper folder"
            } else {
                "Disabled ReShade overlay in managed wrapper folder"
            },
        );
    }

    // ─── Windows prerequisites & Crystal Launcher self-update ────────────────

    pub(super) fn install_prereq_action(&mut self, component: PrereqComponent) {
        if self.prereq_job.as_ref().is_some_and(|j| j.active) {
            return;
        }
        self.prereq_cancel.store(false, Ordering::Relaxed);
        self.prereq_job = Some(PrereqJobProgress {
            component,
            active: true,
            stage: "Preparing…".into(),
            detail: component.action_label().into(),
            percent: 2,
            restart_required: false,
            error: None,
        });
        self.logs.info(
            "system",
            format!("Starting guided setup for {}", component.title()),
        );
        prereqs::spawn_install_prereq(
            component,
            Arc::clone(&self.prereq_cancel),
            self.prereq_tx.clone(),
        );
    }

    pub(super) fn check_launcher_update(&mut self) {
        if matches!(
            self.release_update,
            ReleaseUpdateState::Checking
                | ReleaseUpdateState::Downloading { .. }
                | ReleaseUpdateState::Applying { .. }
        ) {
            return;
        }
        self.release_update = ReleaseUpdateState::Checking;
        let tx = self.release_tx.clone();
        std::thread::Builder::new()
            .name("crystal-release-check".into())
            .spawn(move || {
                let next = match release::check_for_update() {
                    Ok(ReleaseCheck::Unpublished) => ReleaseUpdateState::Unpublished,
                    Ok(ReleaseCheck::Current) => ReleaseUpdateState::UpToDate,
                    Ok(ReleaseCheck::Available(rel)) => ReleaseUpdateState::Available(rel),
                    Err(msg) => ReleaseUpdateState::Failed(msg.to_string()),
                };
                let _ = tx.send(next);
            })
            .ok();
    }

    pub(super) fn download_launcher_update(&mut self) {
        let ReleaseUpdateState::Available(rel) = self.release_update.clone() else {
            return;
        };
        self.release_update = ReleaseUpdateState::Downloading {
            version: rel.version.clone(),
        };
        let updates_dir = release::updates_dir(&self.data_dir);
        let tx = self.release_tx.clone();
        std::thread::Builder::new()
            .name("crystal-release-dl".into())
            .spawn(move || {
                let sha256 = rel.sha256;
                let next = match rel.download(&updates_dir) {
                    Ok(path) => ReleaseUpdateState::Downloaded {
                        version: rel.version,
                        path,
                        sha256,
                    },
                    Err(msg) => ReleaseUpdateState::Failed(msg.to_string()),
                };
                let _ = tx.send(next);
            })
            .ok();
    }

    pub(super) fn apply_launcher_update(&mut self) {
        let ReleaseUpdateState::Downloaded {
            version,
            path,
            sha256,
        } = self.release_update.clone()
        else {
            return;
        };
        self.release_update = ReleaseUpdateState::Applying { version };
        let updates_dir = release::updates_dir(&self.data_dir);
        let tx = self.release_apply_tx.clone();
        std::thread::Builder::new()
            .name("crystal-release-apply".into())
            .spawn(move || {
                let _ = tx.send(release::start_apply_update(&path, &sha256, &updates_dir));
            })
            .ok();
    }

    pub(super) fn open_updates_folder(&self) {
        ensure_and_open_dir(&release::updates_dir(&self.data_dir));
    }
}

