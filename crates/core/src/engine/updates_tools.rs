use super::types::{AccountLamp, PrelaunchUpdateGate};
use super::Engine;
use crate::backups::{create_backup, list_backups};
use crate::config::Installation;
use crate::installer::ToolInstallProgress;
use crate::updater::{
    check_retail_updates, has_patch_ver_files, read_install_versions, run_parallel_retail_verify,
    run_retail_polp_repair, run_retail_polp_update, InstallUpdateStatus, UpdateJobProgress,
    UpdaterError,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;


impl Engine {
    pub(super) fn install_exists_on_disk(inst: &Installation) -> bool {
        Path::new(&inst.ffxi_dir).is_dir() && Path::new(&inst.pol_dir).is_dir()
    }

    pub(super) fn prelaunch_update_gate(&self, inst: &Installation) -> PrelaunchUpdateGate {
        if inst.patch_locked || !Self::install_exists_on_disk(inst) {
            return PrelaunchUpdateGate::Ready;
        }
        if self
            .update_job
            .as_ref()
            .is_some_and(|j| j.active && j.install_id == inst.id)
        {
            return PrelaunchUpdateGate::NeedsUpdate;
        }
        if !has_patch_ver_files(inst) {
            return PrelaunchUpdateGate::NeedsUpdate;
        }
        match self.install_update_status.get(&inst.id) {
            Some(InstallUpdateStatus::UpToDate { .. }) | Some(InstallUpdateStatus::Error(_)) => {
                PrelaunchUpdateGate::Ready
            }
            Some(InstallUpdateStatus::Checking) => PrelaunchUpdateGate::WaitForInFlightCheck,
            Some(InstallUpdateStatus::UpdateAvailable { .. }) => PrelaunchUpdateGate::NeedsUpdate,
            Some(InstallUpdateStatus::Unknown) | None => PrelaunchUpdateGate::StartCheckAndWait,
        }
    }

    pub(super) fn install_needs_prelaunch_update(&self, inst: &Installation) -> bool {
        !matches!(self.prelaunch_update_gate(inst), PrelaunchUpdateGate::Ready)
    }

    pub(super) fn picked_retail_needs_update(&self) -> bool {
        self.config.accounts.iter().any(|acc| {
            if !acc.checked || acc.target.is_private() {
                return false;
            }
            let Some(inst) = self
                .config
                .installations
                .iter()
                .find(|i| i.id == acc.install_id)
            else {
                return false;
            };
            if inst.patch_locked
                || !self
                    .cached_install_exists
                    .get(&inst.id)
                    .copied()
                    .unwrap_or(false)
            {
                return false;
            }
            !self
                .cached_install_has_patch_ver
                .get(&inst.id)
                .copied()
                .unwrap_or(false)
                || self
                    .install_update_status
                    .get(&inst.id)
                    .is_some_and(InstallUpdateStatus::needs_update)
        })
    }

    pub(super) fn ready_retail_install_ids(&self) -> Vec<String> {
        self.config
            .installations
            .iter()
            .filter(|i| {
                !i.patch_locked
                    && !self
                        .install_update_status
                        .get(&i.id)
                        .is_some_and(InstallUpdateStatus::needs_update)
            })
            .map(|i| i.id.clone())
            .collect()
    }

    pub(super) fn reset_session_status_prefix(&mut self, indices: &[usize], prefix: &str) {
        for &idx in indices {
            if let Some(acc) = self.config.accounts.get(idx)
                && let Some(sess) = self.sessions.get_mut(&acc.id)
                && sess.status_text.starts_with(prefix)
            {
                sess.lamp = AccountLamp::Ready;
                sess.status_text = "Ready".into();
            }
        }
    }

    pub(super) fn verify_install(&mut self, inst_id: &str) {
        if self.update_job.as_ref().is_some_and(|j| j.active) {
            self.logs
                .warn("updater", "A verification job is already running");
            return;
        }
        let Some(inst) = self
            .config
            .installations
            .iter()
            .find(|i| i.id == inst_id)
            .cloned()
        else {
            return;
        };
        if inst.patch_locked {
            self.logs.warn(
                "updater",
                format!("Blocked verification on patch-locked install '{}'", inst.name),
            );
            return;
        }
        self.update_cancel.store(false, Ordering::Release);
        self.update_job = Some(UpdateJobProgress {
            install_id: inst.id.clone(),
            install_name: inst.name.clone(),
            active: true,
            is_verify: true,
            step: "Starting file verification…".into(),
            current_file: String::new(),
            checked: 0,
            total: 0,
            ok_count: 0,
            missing_count: 0,
            mismatch_count: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0,
            percent: 0,
            succeeded: false,
            failed: false,
            summary: None,
        });
        let cancel = Arc::clone(&self.update_cancel);
        let tx = self.update_tx.clone();
        let logs = self.logs.clone();
        self.logs.info(
            "updater",
            format!("Starting parallel Retail file check for '{}'", inst.name),
        );
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-updater".into())
            .spawn(move || {
                if let Err(err) = run_parallel_retail_verify(&inst, cancel, tx.clone()) {
                    let msg = match err {
                        UpdaterError::PatchLocked(name) => {
                            let m = format!("Blocked verification on patch-locked install '{name}'");
                            logs.warn("updater", m.clone());
                            m
                        }
                        other => {
                            let m = format!("Verify failed: {other}");
                            logs.error("updater", m.clone());
                            m
                        }
                    };
                    let mut term = UpdateJobProgress::terminal(
                        inst.id.clone(),
                        inst.name.clone(),
                        "Verify failed",
                        false,
                        0,
                        Some(msg),
                    );
                    term.is_verify = true;
                    let _ = tx.send(term);
                }
            })
        {
            self.update_job = None;
            self.logs
                .error("updater", format!("Failed to spawn verify thread: {err}"));
        }
    }

    pub(super) fn spawn_retail_update_check_for(&mut self, inst: Installation) {
        self.install_update_status
            .insert(inst.id.clone(), InstallUpdateStatus::Checking);
        let tx = self.update_status_tx.clone();
        std::thread::Builder::new()
            .name("crystal-polp-check".into())
            .spawn(move || {
                let status = match check_retail_updates(&inst) {
                    Ok(s) => s,
                    Err(err) => InstallUpdateStatus::Error(err.to_string()),
                };
                let _ = tx.send((inst.id, status));
            })
            .ok();
    }

    pub(super) fn spawn_retail_update_checks(&mut self) {
        let retail_installs: Vec<Installation> = self
            .config
            .installations
            .iter()
            .filter(|i| !i.patch_locked && Self::install_exists_on_disk(i))
            .cloned()
            .collect();
        if retail_installs.is_empty() {
            return;
        }
        for inst in &retail_installs {
            self.install_update_status
                .insert(inst.id.clone(), InstallUpdateStatus::Checking);
        }
        let tx = self.update_status_tx.clone();
        std::thread::Builder::new()
            .name("crystal-polp-check".into())
            .spawn(move || {
                for inst in retail_installs {
                    let status = match check_retail_updates(&inst) {
                        Ok(s) => s,
                        Err(err) => InstallUpdateStatus::Error(err.to_string()),
                    };
                    let _ = tx.send((inst.id, status));
                }
            })
            .ok();
    }

    pub(super) fn start_retail_job(
        &mut self,
        inst_id: String,
        launch_after: Vec<usize>,
        force_repair: bool,
    ) {
        if self.update_job.as_ref().is_some_and(|j| j.active) {
            if !launch_after.is_empty() {
                let entry = self
                    .pending_launch_after_update
                    .entry(inst_id)
                    .or_default();
                for idx in launch_after {
                    if !entry.contains(&idx) {
                        entry.push(idx);
                    }
                    if let Some(acc) = self.config.accounts.get(idx) {
                        let sess = self.sessions.entry(acc.id.clone()).or_default();
                        sess.lamp = AccountLamp::Working;
                        sess.status_text = "Updating…".into();
                    }
                }
            } else {
                self.logs
                    .warn("updater", "An update or verification job is already running");
            }
            return;
        }

        let Some(inst) = self
            .config
            .installations
            .iter()
            .find(|i| i.id == inst_id)
            .cloned()
        else {
            self.reset_session_status_prefix(&launch_after, "Updating");
            self.logs
                .error("updater", format!("Installation '{inst_id}' not found"));
            return;
        };
        if inst.patch_locked {
            self.reset_session_status_prefix(&launch_after, "Updating");
            self.logs.warn(
                "updater",
                format!("Blocked Retail update on patch-locked install '{}'", inst.name),
            );
            return;
        }

        // Refuse to overwrite files while any account on this installation is currently in-game.
        // Background pre-sign-in / warm-standby / OTP-waiting hosts are stopped cleanly below.
        let active_on_install = self.config.accounts.iter().any(|a| {
            a.install_id == inst.id
                && self.sessions.get(&a.id).is_some_and(|s| {
                    s.is_live_game() && !s.status_text.starts_with("Updating")
                })
        });
        if active_on_install {
            self.reset_session_status_prefix(&launch_after, "Updating");
            self.logs.warn(
                "updater",
                format!(
                    "Close running FFXI windows using '{}' before updating",
                    inst.name
                ),
            );
            return;
        }

        // Release any warm-standby or pre-signed-in idle hosts so Windows never holds a DLL lock while patching.
        self.stop_and_wait_idle_hosts_for_install(&inst.id);

        let known_needs_patch = !has_patch_ver_files(&inst)
            || self
                .install_update_status
                .get(&inst.id)
                .is_some_and(InstallUpdateStatus::needs_update);
        if self.config.settings.backup_before_update && known_needs_patch {
            let ffxi_dirs = vec![PathBuf::from(&inst.ffxi_dir)];
            let hook_dirs = self.resolved_hook_dirs();
            let keep = self.config.settings.backup_keep_count as usize;
            if let Ok(rec) =
                create_backup(&self.data_dir, &ffxi_dirs, &hook_dirs, "Before update", keep)
            {
                self.logs.info(
                    "backups",
                    format!(
                        "Auto-backed up user files before update ({} files, {})",
                        rec.file_count,
                        rec.size_label()
                    ),
                );
                self.backups = list_backups(&self.data_dir);
            }
        }

        if !launch_after.is_empty() {
            let entry = self
                .pending_launch_after_update
                .entry(inst.id.clone())
                .or_default();
            for idx in launch_after {
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
                if let Some(acc) = self.config.accounts.get(idx) {
                    let sess = self.sessions.entry(acc.id.clone()).or_default();
                    sess.lamp = AccountLamp::Working;
                    sess.status_text = "Updating…".into();
                }
            }
        }

        self.install_update_status
            .insert(inst.id.clone(), InstallUpdateStatus::Checking);
        self.update_cancel.store(false, Ordering::Release);
        self.update_job = Some(UpdateJobProgress {
            install_id: inst.id.clone(),
            install_name: inst.name.clone(),
            active: true,
            is_verify: false,
            step: "Connecting to PlayOnline patch server…".into(),
            current_file: String::new(),
            checked: 0,
            total: 0,
            ok_count: 0,
            missing_count: 0,
            mismatch_count: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0,
            percent: 1,
            succeeded: false,
            failed: false,
            summary: None,
        });

        let cancel = Arc::clone(&self.update_cancel);
        let tx = self.update_tx.clone();
        let status_tx = self.update_status_tx.clone();
        let logs = self.logs.clone();
        let label = if force_repair { "repair" } else { "auto-update" };
        self.logs.info(
            "updater",
            format!("Starting native POLP {label} for '{}'", inst.name),
        );
        let inst_id_for_fallback = inst.id.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-polp-updater".into())
            .spawn(move || {
                let res = if force_repair {
                    run_retail_polp_repair(&inst, cancel, tx.clone())
                } else {
                    run_retail_polp_update(&inst, cancel, tx.clone())
                };
                match res {
                    Ok(status) => {
                        let _ = status_tx.send((inst.id, status));
                    }
                    Err(UpdaterError::Cancelled) => {
                        let _ = tx.send(UpdateJobProgress::terminal(
                            inst.id.clone(),
                            inst.name.clone(),
                            "Update cancelled",
                            false,
                            0,
                            Some("Update cancelled".into()),
                        ));
                        let _ = status_tx.send((inst.id, InstallUpdateStatus::Unknown));
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        logs.error("updater", format!("Auto-update failed: {msg}"));
                        let _ = tx.send(UpdateJobProgress::terminal(
                            inst.id.clone(),
                            inst.name.clone(),
                            "Update failed",
                            false,
                            0,
                            Some(format!("Update failed: {msg}")),
                        ));
                        let _ = status_tx.send((inst.id, InstallUpdateStatus::Error(msg)));
                    }
                }
            })
        {
            self.update_job = None;
            if let Some(queued) = self.pending_launch_after_update.remove(&inst_id_for_fallback) {
                self.reset_session_status_prefix(&queued, "Updating");
            }
            self.logs
                .error("updater", format!("Failed to spawn updater thread: {err}"));
        }
    }

    pub(super) fn start_next_queued_retail_update(&mut self) -> bool {
        let mut started_any = false;
        while !self.update_job.as_ref().is_some_and(|j| j.active) {
            let Some(next_inst_id) = self.pending_launch_after_update.keys().min().cloned() else {
                break;
            };
            let Some(queued) = self.pending_launch_after_update.remove(&next_inst_id) else {
                break;
            };
            if queued.is_empty() {
                continue;
            }
            self.start_retail_job(next_inst_id, queued, false);
            started_any = true;
        }
        started_any
    }

    pub(super) fn cancel_update_job(&mut self) {
        self.update_cancel.store(true, Ordering::Release);
        let queued: Vec<usize> = self
            .pending_launch_after_update
            .drain()
            .flat_map(|(_, v)| v)
            .collect();
        self.reset_session_status_prefix(&queued, "Updating");
        let queued_checks: Vec<usize> = self
            .pending_launch_after_check
            .drain()
            .flat_map(|(_, (v, _))| v)
            .collect();
        self.reset_session_status_prefix(&queued_checks, "Checking for updates");
        self.logs
            .info("updater", "Cancelling active update / verification job...");
    }

    // ─── Hook layers (Windower 4 & Ashita v4) ────────────────────────────────

}

pub(super) fn tool_progress(
    tool_name: &'static str,
    active: bool,
    percent: u8,
    step: impl Into<String>,
    detail: impl Into<String>,
) -> ToolInstallProgress {
    ToolInstallProgress {
        tool_name,
        active,
        succeeded: false,
        percent,
        step: step.into(),
        detail: detail.into(),
        installed_dll: None,
        rescan_tools: false,
    }
}

pub(super) fn resolve_custom_tool_path(
    raw: Option<String>,
    dll_name: &str,
    exe_name: &str,
) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        let p = PathBuf::from(trimmed);
        let dll_os = std::ffi::OsStr::new(dll_name);
        let exe_os = std::ffi::OsStr::new(exe_name);
        if p.is_dir() {
            let dll = crate::util::join_case_insensitive(&p, dll_os);
            if dll.is_file() {
                return Some(dll.to_string_lossy().into_owned());
            }
            if crate::util::join_case_insensitive(&p, exe_os).is_file() {
                return Some(p.join(dll_name).to_string_lossy().into_owned());
            }
            return None;
        }
        if p.is_file() {
            if p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(dll_name))
            {
                return Some(p.to_string_lossy().into_owned());
            }
            if let Some(parent) = p.parent() {
                let dll = crate::util::join_case_insensitive(parent, dll_os);
                if dll.is_file() {
                    return Some(dll.to_string_lossy().into_owned());
                }
                if p.file_name()
                    .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(exe_name))
                {
                    return Some(parent.join(dll_name).to_string_lossy().into_owned());
                }
            }
        }
        None
    })
}

pub(super) fn probe_install_versions(
    installations: &[Installation],
) -> HashMap<String, (Option<String>, Option<String>)> {
    installations
        .iter()
        .map(|inst| (inst.id.clone(), read_install_versions(inst)))
        .collect()
}
