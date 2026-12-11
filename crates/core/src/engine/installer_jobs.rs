use super::types::{AccountLamp, ToolJobSpec};
use super::Engine;
use crate::installer::{
    probe_local_installer, resolve_ashita_install_dir, resolve_windower_install_dir,
    run_download_official_installer, run_download_windower4, run_extract_official_installer,
    run_install_ashita_v4, run_install_windower_linux_deps, run_official_setup,
    run_windower4_bootstrapper, InstallJobProgress, InstallStage, InstallerError,
    ToolInstallProgress,
};
use crystal_ipc::{HookLayer, HostCommand};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;


use super::updates_tools::tool_progress;

struct InstallerJobSpec {
    thread_name: &'static str,
    log_msg: String,
    parts_total: usize,
    initial_stage: InstallStage,
    initial_step: &'static str,
    cancelled_step: &'static str,
    err_step: &'static str,
}

impl Engine {
    pub(super) fn refresh_installer_status(&mut self) {
        self.installer_status = probe_local_installer(
            self.installer_region,
            self.config.settings.installer_dir.as_deref(),
            self.config.settings.install_prefix_dir.as_deref(),
        );
    }

    fn spawn_installer_job<T, F>(&mut self, spec: InstallerJobSpec, job: F)
    where
        F: FnOnce(Arc<AtomicBool>, Sender<InstallJobProgress>) -> Result<T, InstallerError>
            + Send
            + 'static,
    {
        if self.install_job.as_ref().is_some_and(|j| j.active) {
            self.logs
                .warn("installer", "An official installer task is already running");
            return;
        }
        let region = self.installer_region;
        self.install_cancel.store(false, Ordering::Release);
        self.install_job = Some(InstallJobProgress {
            region,
            stage: spec.initial_stage,
            active: true,
            percent: 0,
            step: spec.initial_step.into(),
            detail: String::new(),
            parts_done: 0,
            parts_total: spec.parts_total,
            bytes_done: 0,
            bytes_total: 0,
            part_percents: Vec::new(),
            rescan_installs: false,
        });
        let cancel = Arc::clone(&self.install_cancel);
        let tx = self.install_tx.clone();
        self.logs.info("installer", spec.log_msg);
        let parts_total = spec.parts_total;
        let cancelled_step = spec.cancelled_step;
        let err_step = spec.err_step;
        if let Err(err) = std::thread::Builder::new()
            .name(spec.thread_name.into())
            .spawn(move || {
                if let Err(err) = job(cancel, tx.clone()) {
                    let (stage, step) = if matches!(err, InstallerError::Cancelled)
                        && cancelled_step != err_step
                    {
                        (InstallStage::Cancelled, cancelled_step)
                    } else {
                        (InstallStage::Error, err_step)
                    };
                    let _ = tx.send(InstallJobProgress {
                        region,
                        stage,
                        active: false,
                        percent: 0,
                        step: step.into(),
                        detail: err.to_string(),
                        parts_done: 0,
                        parts_total,
                        bytes_done: 0,
                        bytes_total: 0,
                        part_percents: Vec::new(),
                        rescan_installs: false,
                    });
                }
            })
        {
            self.install_job = None;
            self.logs
                .error("installer", format!("Failed to spawn installer thread: {err}"));
        }
    }

    pub(super) fn spawn_tool_job<T, F>(&mut self, spec: ToolJobSpec<'_>, job: F)
    where
        F: FnOnce(Arc<AtomicBool>, Sender<ToolInstallProgress>) -> Result<T, InstallerError>
            + Send
            + 'static,
    {
        if self.tool_install_job.as_ref().is_some_and(|j| j.active) {
            self.logs
                .warn("tools", "A launch-tool task is already running");
            return;
        }
        self.tool_install_cancel.store(false, Ordering::Release);
        let cancel = Arc::clone(&self.tool_install_cancel);
        let tx = self.tool_install_tx.clone();
        self.tool_install_job = Some(tool_progress(
            spec.tool_name,
            true,
            spec.initial_pct,
            spec.initial_step,
            spec.initial_detail,
        ));
        self.logs.info("tools", spec.log_msg);
        let tool_name = spec.tool_name;
        let cancelled_step = spec.cancelled_step;
        let err_step = spec.err_step;
        std::thread::Builder::new()
            .name(spec.thread_name.into())
            .spawn(move || {
                if let Err(err) = job(cancel, tx.clone()) {
                    let step = match err {
                        InstallerError::Cancelled => cancelled_step,
                        _ => err_step,
                    };
                    let _ = tx.send(tool_progress(
                        tool_name,
                        false,
                        0,
                        step,
                        err.to_string(),
                    ));
                }
            })
            .ok();
    }

    pub(super) fn start_download_official_installer(&mut self) {
        let region = self.installer_region;
        let custom_dir = self.config.settings.installer_dir.clone();
        self.spawn_installer_job(
            InstallerJobSpec {
                thread_name: "crystal-installer-dl",
                log_msg: format!("Starting official FFXI {} installer download", region.label()),
                parts_total: 5,
                initial_stage: InstallStage::Resolving,
                initial_step: "Starting download…",
                cancelled_step: "Download paused",
                err_step: "Download failed",
            },
            move |cancel, tx| {
                run_download_official_installer(region, custom_dir.as_deref(), cancel, tx)
            },
        );
    }

    pub(super) fn start_extract_official_installer(&mut self) {
        let region = self.installer_region;
        let custom_dir = self.config.settings.installer_dir.clone();
        let custom_prefix = self.config.settings.install_prefix_dir.clone();
        self.spawn_installer_job(
            InstallerJobSpec {
                thread_name: "crystal-installer-extract",
                log_msg: format!("Extracting official FFXI {} installer archive", region.label()),
                parts_total: 1,
                initial_stage: InstallStage::Extracting,
                initial_step: "Starting extraction…",
                cancelled_step: "Extraction cancelled",
                err_step: "Extraction failed",
            },
            move |cancel, tx| {
                run_extract_official_installer(
                    region,
                    custom_dir.as_deref(),
                    custom_prefix.as_deref(),
                    cancel,
                    tx,
                )
            },
        );
    }

    pub(super) fn start_run_official_setup(&mut self) {
        let region = self.installer_region;
        let custom_dir = self.config.settings.installer_dir.clone();
        let custom_prefix = self.config.settings.install_prefix_dir.clone();
        self.spawn_installer_job(
            InstallerJobSpec {
                thread_name: "crystal-installer-setup",
                log_msg: format!("Launching official FFXI {} setup wizard", region.label()),
                parts_total: 1,
                initial_stage: InstallStage::RunningSetup,
                initial_step: "Launching setup…",
                cancelled_step: "Setup launch failed",
                err_step: "Setup launch failed",
            },
            move |cancel, tx| {
                run_official_setup(
                    region,
                    custom_dir.as_deref(),
                    custom_prefix.as_deref(),
                    cancel,
                    tx,
                )
            },
        );
    }

    pub(super) fn install_windower4(&mut self) {
        if self.is_hook_updating(HookLayer::Windower4) {
            self.logs
                .warn("tools", "Windower 4 update is already in progress");
            return;
        }
        let (prefix, _) = self.primary_wine_prefix_and_proton();
        let dest_dir = resolve_windower_install_dir(prefix.as_deref(), &self.data_dir);
        let detail = format!("Target: {}", dest_dir.display());
        let log_msg = format!(
            "Downloading official Windower.exe from windower.net into {}",
            dest_dir.display()
        );
        self.spawn_tool_job(
            ToolJobSpec {
                tool_name: "Windower 4",
                thread_name: "crystal-windower-install",
                initial_pct: 2,
                initial_step: "Starting Windower 4 download…",
                initial_detail: detail,
                log_msg,
                cancelled_step: "Download cancelled",
                err_step: "Windower 4 download failed",
            },
            move |cancel, tx| run_download_windower4(&dest_dir, cancel, tx),
        );
    }

    pub(super) fn install_windower_linux_deps(&mut self) {
        if self.tool_install_job.as_ref().is_some_and(|j| j.active)
            || self.is_hook_updating(HookLayer::Windower4)
        {
            self.logs
                .warn("tools", "A launch-tool task is already running");
            return;
        }
        let (wine_prefix, proton_path) = self.primary_wine_prefix_and_proton();
        let Some(prefix_str) = wine_prefix else {
            self.logs.warn(
                "tools",
                "No Linux Wine/Proton prefix found — install or detect FFXI first",
            );
            self.tool_install_job = Some(tool_progress(
                "Windower 4",
                false,
                0,
                "No Linux Wine prefix configured",
                "Install or detect your FFXI prefix first, then install Linux deps.",
            ));
            return;
        };

        // Never interrupt an active in-game FFXI session; stop idle pre-sign-in
        // hosts first so `winetricks dotnet48` does not collide with an active wineserver.
        let any_in_game = self.sessions.values().any(|s| {
            matches!(s.lamp, AccountLamp::Game | AccountLamp::Working | AccountLamp::Code)
        });
        if any_in_game {
            self.logs.warn(
                "tools",
                "Close active FFXI sessions before installing .NET 4.8 into the Wine prefix",
            );
            self.tool_install_job = Some(tool_progress(
                "Windower 4",
                false,
                0,
                "Close running FFXI sessions first",
                "Installing .NET 4.8 updates the Wine prefix registry and requires FFXI to be closed.",
            ));
            return;
        }

        let mut stopped_idle_hosts = false;
        if self.supervisor.active_count() > 0 {
            let idle_ids: Vec<String> = self
                .config
                .accounts
                .iter()
                .filter(|a| self.supervisor.has_host(&a.id))
                .map(|a| a.id.clone())
                .collect();
            for id in idle_ids {
                let _ = self.supervisor.send(&id, HostCommand::Shutdown);
                if let Some(sess) = self.sessions.get_mut(&id) {
                    sess.shutdown_requested = true;
                    sess.parked = false;
                    sess.signed_in = false;
                }
                stopped_idle_hosts = true;
            }
            if stopped_idle_hosts {
                self.logs.info(
                    "tools",
                    "Stopping idle pre-sign-in host so winetricks can install .NET 4.8 cleanly",
                );
            }
        }

        let logs = self.logs.clone();
        let prefix_path = PathBuf::from(&prefix_str);
        let detail = format!("Prefix: {}", prefix_path.display());
        let log_msg = format!(
            "Installing Linux Windower 4 deps (dotnet48, gdiplus, corefonts) in {}",
            prefix_path.display()
        );
        self.spawn_tool_job(
            ToolJobSpec {
                tool_name: "Windower 4",
                thread_name: "crystal-windower-deps",
                initial_pct: 2,
                initial_step: "Preparing Linux Windower deps (.NET 4.8)…",
                initial_detail: detail,
                log_msg,
                cancelled_step: "Linux deps install cancelled",
                err_step: "Linux deps install failed",
            },
            move |cancel, tx| {
                if stopped_idle_hosts {
                    std::thread::sleep(Duration::from_millis(1500));
                }
                run_install_windower_linux_deps(
                    &prefix_path,
                    proton_path.as_deref(),
                    false,
                    cancel,
                    logs,
                    tx,
                )
            },
        );
    }

    pub(super) fn run_windower_setup(&mut self) {
        if self.tool_install_job.as_ref().is_some_and(|j| j.active)
            || self.is_hook_updating(HookLayer::Windower4)
        {
            self.logs.warn(
                "tools",
                "Wait for Windower 4 update/task to finish before opening Windower.exe",
            );
            return;
        }
        let Some(windower_exe) = self.find_windower_exe() else {
            self.logs.warn(
                "tools",
                "Windower.exe not found yet — download Windower 4 first",
            );
            return;
        };
        let (wine_prefix, proton_path) = self.primary_wine_prefix_and_proton();
        let existing_prefix_active = self.supervisor.active_count() > 0;
        let logs = self.logs.clone();
        let detail = windower_exe.display().to_string();
        let log_msg = format!(
            "Launching Windower 4 updater ({}, runinprefix={existing_prefix_active})",
            windower_exe.display()
        );
        self.spawn_tool_job(
            ToolJobSpec {
                tool_name: "Windower 4",
                thread_name: "crystal-windower-run",
                initial_pct: 50,
                initial_step: "Launching Windower.exe…",
                initial_detail: detail,
                log_msg,
                cancelled_step: "Windower updater cancelled",
                err_step: "Could not launch Windower.exe",
            },
            move |cancel, tx| {
                run_windower4_bootstrapper(
                    &windower_exe,
                    wine_prefix.as_deref(),
                    proton_path.as_deref(),
                    existing_prefix_active,
                    cancel,
                    logs,
                    tx,
                )
            },
        );
    }

    pub(super) fn install_ashita_v4(&mut self) {
        if self.is_hook_updating(HookLayer::Ashita4) {
            self.logs
                .warn("tools", "Ashita v4 update is already in progress");
            return;
        }
        let (prefix, _) = self.primary_wine_prefix_and_proton();
        let dest_dir = resolve_ashita_install_dir(prefix.as_deref(), &self.data_dir);
        let detail = format!("Target: {}", dest_dir.display());
        let log_msg = format!(
            "Installing official Ashita v4 from github.com/AshitaXI/Ashita-v4beta into {}",
            dest_dir.display()
        );
        self.spawn_tool_job(
            ToolJobSpec {
                tool_name: "Ashita v4",
                thread_name: "crystal-ashita-install",
                initial_pct: 2,
                initial_step: "Starting Ashita v4 download…",
                initial_detail: detail,
                log_msg,
                cancelled_step: "Download cancelled",
                err_step: "Ashita v4 install failed",
            },
            move |cancel, tx| run_install_ashita_v4(&dest_dir, cancel, tx),
        );
    }

    // ─── Graphics wrappers (dgVoodoo2, XIris, ReShade) ───────────────────────

}
