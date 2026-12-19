use super::types::{AccountLamp, LastUpdateResult};
use super::Engine;
use super::launch_ops::reason_indicates_maintenance;
use super::totp_pacing::drain_due_deferred_totp;
use super::types::SocialWorkerResult;
use super::updates_tools::probe_install_versions;

use crate::discord::DiscordStatus;
use crate::discovery::{
    has_live_ffxi_window_for_account, probe_game_compat_for_install, probe_system_health,
};
use crate::graphics::XIrisUpdateState;
use crate::installer::InstallStage;
use crate::pol::PolSocialState;
use crate::release::ReleaseUpdateState;
use crate::updater::InstallUpdateStatus;
use crystal_ipc::GraphicsWrapper;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};


impl Engine {
    pub fn poll_events(&mut self) -> bool {
        self.poll_events_with_visibility(true)
    }

    /// Drain all asynchronous events pushed by running 32-bit `pol.exe` hosts and background workers.
    /// When `ui_visible` is `false` (unfocused, minimized, or hidden in tray), routine 1 Hz FPS
    /// telemetry ticks update internal session state without flagging a UI redraw.
    pub fn poll_events_with_visibility(&mut self, ui_visible: bool) -> bool {
        let mut changed = false;
        self.drain_hotkey_errors();
        while let Ok(hk) = self.hotkey_rx.try_recv() {
            self.handle_hotkey(hk);
            changed = true;
        }
        while let Ok(items) = self.news_rx.try_recv() {
            self.news_loading = false;
            if !items.is_empty() {
                self.news = items;
                self.news_is_live = true;
            }
            changed = true;
        }
        while let Ok((seq, res)) = self.market_rx.try_recv() {
            if seq == self.market_search_gen {
                self.market_searching = false;
                self.market_search = Some(res);
                changed = true;
            }
        }
        while let Ok(status) = self.discord_rx.try_recv() {
            let next = if self.config.settings.discord_rpc {
                status
            } else {
                DiscordStatus::Disabled
            };
            if self.discord_status != next {
                self.discord_status = next;
                changed = true;
            }
        }
        while let Ok(prog) = self.dg_job_rx.try_recv() {
            let mut finished_ok = false;
            if !prog.active {
                if let Some(ref err) = prog.error {
                    self.logs.error("graphics", err.clone());
                } else {
                    self.logs.info("graphics", prog.step.clone());
                    finished_ok = true;
                }
                self.refresh_fs_probe_cache();
            }
            self.dg_job = (prog.active || prog.error.is_some()).then_some(prog);
            if finished_ok {
                self.on_wrapper_ready(GraphicsWrapper::DgVoodoo2);
            }
            changed = true;
        }
        while let Ok((prog, installed_ver)) = self.xiris_job_rx.try_recv() {
            let mut should_check_xiris = false;
            let mut finished_ok = false;
            if !prog.active {
                if let Some(ref err) = prog.error {
                    self.logs.error("graphics", err.clone());
                } else {
                    self.logs.info("graphics", prog.step.clone());
                    finished_ok = true;
                    if let Some(version) = installed_ver {
                        self.xiris_update = XIrisUpdateState::UpToDate { version };
                    } else {
                        self.xiris_update = XIrisUpdateState::Idle;
                        should_check_xiris = true;
                    }
                }
                self.refresh_fs_probe_cache();
            }
            self.xiris_job = (prog.active || prog.error.is_some()).then_some(prog);
            if finished_ok {
                self.on_wrapper_ready(GraphicsWrapper::XIris);
            }
            #[cfg(not(test))]
            if should_check_xiris && self.cached_xiris_installed {
                self.check_xiris_update();
            }
            #[cfg(test)]
            let _ = should_check_xiris;
            changed = true;
        }
        while let Ok(state) = self.xiris_update_rx.try_recv() {
            match &state {
                XIrisUpdateState::Available(rel) => self.logs.info(
                    "graphics",
                    format!(
                        "XIris {} is available on GitHub ({})",
                        rel.tag, rel.asset_name
                    ),
                ),
                XIrisUpdateState::Failed(err) => {
                    self.logs
                        .warn("graphics", format!("XIris update check failed: {err}"));
                }
                _ => {}
            }
            self.xiris_update = state;
            changed = true;
        }
        let (hook_changed, hook_launches) = self.drain_hook_update_msgs();
        changed |= hook_changed;
        if !hook_launches.is_empty() {
            self.request_launch_indices(hook_launches);
            changed = true;
        }
        let mut auto_download_release = false;
        while let Ok(state) = self.release_rx.try_recv() {
            match &state {
                ReleaseUpdateState::Available(rel) => {
                    self.logs.info(
                        "release",
                        format!("Crystal Launcher v{} is available", rel.version),
                    );
                    if self.config.settings.auto_install_updates {
                        auto_download_release = true;
                    }
                }
                ReleaseUpdateState::Downloaded { version, path, .. } => self.logs.info(
                    "release",
                    format!(
                        "Verified Crystal Launcher v{version} saved to {}",
                        path.display()
                    ),
                ),
                ReleaseUpdateState::Failed(err) => self.logs.warn("release", err),
                _ => {}
            }
            self.release_update = state;
            changed = true;
        }
        if auto_download_release {
            self.download_launcher_update();
        }
        while let Ok(res) = self.release_apply_rx.try_recv() {
            match res {
                Ok(()) => {
                    self.logs.info(
                        "release",
                        "Self-update helper launched — restarting Crystal Launcher into the new version",
                    );
                    self.restart_requested = true;
                }
                Err(err) => {
                    self.logs.warn("release", &err);
                    self.release_update = ReleaseUpdateState::Failed(err);
                }
            }
            changed = true;
        }
        while let Ok(prog) = self.prereq_rx.try_recv() {
            if !prog.active {
                if let Some(ref err) = prog.error {
                    self.logs.warn(
                        "system",
                        format!("{} install did not finish: {err}", prog.component.title()),
                    );
                } else if prog.restart_required {
                    self.logs.info(
                        "system",
                        format!(
                            "{} installed (Windows restart required to finish)",
                            prog.component.title()
                        ),
                    );
                } else {
                    self.logs.info(
                        "system",
                        format!("{} setup finished", prog.component.title()),
                    );
                }
                self.system_health = probe_system_health();
            }
            self.prereq_job = Some(prog);
            changed = true;
        }

        changed |= self.poll_updater_and_installer_events();
        changed |= self.poll_social_events();
        changed |= self.poll_private_lsb_events();
        changed |= self.poll_hook_manager_events();
        changed |= self.poll_host_events(ui_visible);
        changed |= self.poll_scheduled_timers();
        self.sync_hotkey_tracked_games();

        // Keep Linux Wayland compositors' authoritative window focus synced into live Wine hosts
        // so Eco / Zero-GPU / Ghost activate immediately whenever focus moves to native apps.
        self.sync_compositor_focus(false);
        changed
    }

    fn poll_updater_and_installer_events(&mut self) -> bool {
        let mut changed = false;
        let mut settled_installs: Vec<(String, bool, bool)> = Vec::new();
        let mut launch_after_check_ready: Vec<usize> = Vec::new();
        let mut start_update_after_check: Vec<(String, Vec<usize>)> = Vec::new();
        while let Ok((inst_id, status)) = self.update_status_rx.try_recv() {
            let mut is_up_to_date = false;
            let mut allow_local_park = false;
            let mut needs_update = false;
            match &status {
                InstallUpdateStatus::UpToDate { pol_ver, ffxi_ver } => {
                    is_up_to_date = true;
                    allow_local_park = true;
                    self.logs.info(
                        "updater",
                        format!("'{inst_id}' up to date (POL {pol_ver} · FFXI {ffxi_ver})"),
                    );
                }
                InstallUpdateStatus::UpdateAvailable {
                    pol_local,
                    pol_server,
                    pol_needs_update,
                    ffxi_local,
                    ffxi_server,
                    ffxi_needs_update,
                } => {
                    needs_update = true;
                    self.logs.warn(
                        "updater",
                        format!(
                            "Update available for '{inst_id}': POL {} -> {} (need={pol_needs_update}), FFXI {} -> {} (need={ffxi_needs_update})",
                            pol_local.as_deref().unwrap_or("unpatched"),
                            pol_server,
                            ffxi_local.as_deref().unwrap_or("unpatched"),
                            ffxi_server,
                        ),
                    );
                }
                InstallUpdateStatus::Error(err) => {
                    allow_local_park = true;
                    if reason_indicates_maintenance(err) || err.contains("503") {
                        self.record_maintenance_detected(err);
                    }
                    self.logs
                        .warn("updater", format!("Update check failed for '{inst_id}': {err}"));
                }
                _ => {}
            }
            if needs_update {
                self.sign_out_parked_hosts(Some(&inst_id));
            }
            if allow_local_park {
                settled_installs.push((inst_id.clone(), is_up_to_date, allow_local_park));
            }
            self.install_update_status.insert(inst_id.clone(), status);
            if let Some((queued, _)) = self.pending_launch_after_check.remove(&inst_id) {
                self.reset_session_status_prefix(&queued, "Checking for updates");
                let update_active_for_inst = self
                    .update_job
                    .as_ref()
                    .is_some_and(|j| j.active && j.install_id == inst_id);
                if needs_update || update_active_for_inst {
                    start_update_after_check.push((inst_id, queued));
                } else {
                    for idx in queued {
                        if !launch_after_check_ready.contains(&idx) {
                            launch_after_check_ready.push(idx);
                        }
                    }
                }
            }
            self.install_versions = probe_install_versions(&self.config.installations);
            self.refresh_fs_probe_cache();
            changed = true;
        }
        // Guard against a stalled network update probe holding Play clicks indefinitely,
        // without ever expiring launches while an active update/repair/verify job owns the install.
        let check_timeout = Duration::from_secs(5);
        let active_update_install = self
            .update_job
            .as_ref()
            .filter(|j| j.active)
            .map(|j| j.install_id.as_str());
        let timed_out_checks: Vec<String> = self
            .pending_launch_after_check
            .iter()
            .filter(|(inst_id, (_, started))| {
                active_update_install != Some(inst_id.as_str())
                    && started.elapsed() >= check_timeout
            })
            .map(|(id, _)| id.clone())
            .collect();
        for inst_id in timed_out_checks {
            if let Some((queued, _)) = self.pending_launch_after_check.remove(&inst_id) {
                self.logs.warn(
                    "updater",
                    format!(
                        "In-flight update check for '{inst_id}' exceeded {}s — launching queued account(s) now",
                        check_timeout.as_secs()
                    ),
                );
                self.reset_session_status_prefix(&queued, "Checking for updates");
                for idx in queued {
                    if !launch_after_check_ready.contains(&idx) {
                        launch_after_check_ready.push(idx);
                    }
                }
                changed = true;
            }
        }
        for idx in launch_after_check_ready {
            self.launch_index(idx);
            changed = true;
        }
        let mut launch_after_update: Vec<usize> = Vec::new();
        let mut requeue_after_verify: Vec<usize> = Vec::new();
        let mut update_finished = false;
        while let Ok(prog) = self.update_rx.try_recv() {
            if let Some(ref summary) = prog.summary {
                if prog.succeeded {
                    self.logs
                        .info("updater", format!("{}: {summary}", prog.install_name));
                } else {
                    self.logs
                        .warn("updater", format!("{}: {summary}", prog.install_name));
                }
            }
            if !prog.active {
                update_finished = true;
                self.install_versions = probe_install_versions(&self.config.installations);
                self.game_compat = probe_game_compat_for_install(
                    &self.config.installations,
                    self.selected_install_id(),
                );
                self.refresh_fs_probe_cache();
                let summary_text = prog
                    .summary
                    .clone()
                    .unwrap_or_else(|| prog.step.clone());
                self.last_update_result = Some(LastUpdateResult {
                    install_name: prog.install_name.clone(),
                    succeeded: prog.succeeded,
                    summary: summary_text,
                    files_checked: prog.checked.max(prog.total),
                    missing_count: prog.missing_count,
                    mismatch_count: prog.mismatch_count,
                    completed_at: chrono::Local::now().format("%H:%M").to_string(),
                });
                if let Some(queued) = self.pending_launch_after_update.remove(&prog.install_id) {
                    self.reset_session_status_prefix(&queued, "Updating");
                    if prog.succeeded {
                        let target = if prog.is_verify {
                            &mut requeue_after_verify
                        } else {
                            &mut launch_after_update
                        };
                        for idx in queued {
                            if !target.contains(&idx) {
                                target.push(idx);
                            }
                        }
                    }
                }
            }
            self.update_job = Some(prog);
            changed = true;
        }
        for idx in launch_after_update {
            self.launch_index(idx);
            changed = true;
        }
        if !requeue_after_verify.is_empty() {
            self.request_launch_indices(requeue_after_verify);
            changed = true;
        }
        for (inst_id, queued) in start_update_after_check {
            self.start_retail_job(inst_id, queued, false);
            changed = true;
        }
        if update_finished && !self.update_job.as_ref().is_some_and(|j| j.active) {
            changed |= self.start_next_queued_retail_update();
        }
        if !self.update_job.as_ref().is_some_and(|j| j.active) {
            for (inst_id, is_up_to_date, allow_local_park) in settled_installs {
                if self.has_eligible_auto_presign_for_install(&inst_id) && is_up_to_date {
                    self.queue_auto_presign_for_install(&inst_id);
                }
                if self.config.settings.warm_standby && allow_local_park {
                    self.maybe_park_warm_standby_for_install(&inst_id);
                }
            }
        }
        let mut should_rescan_installs = false;
        let mut install_job_finished = false;
        while let Ok(prog) = self.install_rx.try_recv() {
            if !prog.active {
                install_job_finished = true;
                self.refresh_installer_status();
                match prog.stage {
                    InstallStage::Completed => {
                        self.logs
                            .info("installer", format!("{}: {}", prog.step, prog.detail));
                    }
                    InstallStage::Cancelled => {
                        self.logs.info("installer", prog.detail.clone());
                    }
                    InstallStage::Error => {
                        self.logs
                            .error("installer", format!("{}: {}", prog.step, prog.detail));
                    }
                    _ => {}
                }
                if prog.rescan_installs {
                    should_rescan_installs = true;
                }
            }
            self.install_job = Some(prog);
            changed = true;
        }
        if should_rescan_installs {
            self.discover_installs();
        } else if install_job_finished {
            self.refresh_fs_probe_cache();
        }
        let mut ashita_installed_dll: Option<PathBuf> = None;
        let mut windower_installed_dll: Option<PathBuf> = None;
        let mut should_rescan_tools = false;
        let mut tool_job_finished = false;
        while let Ok(prog) = self.tool_install_rx.try_recv() {
            if !prog.active {
                tool_job_finished = true;
                if prog.succeeded {
                    self.logs.info(
                        "tools",
                        format!("{}: {} ({})", prog.tool_name, prog.step, prog.detail),
                    );
                    if let Some(ref dll) = prog.installed_dll {
                        if prog.tool_name == "Windower 4" {
                            windower_installed_dll = Some(dll.clone());
                        } else {
                            ashita_installed_dll = Some(dll.clone());
                        }
                    }
                } else {
                    self.logs.warn(
                        "tools",
                        format!("{}: {} ({})", prog.tool_name, prog.step, prog.detail),
                    );
                }
                if prog.rescan_tools {
                    should_rescan_tools = true;
                }
            }
            self.tool_install_job = Some(prog);
            changed = true;
        }
        if let Some(dll) = ashita_installed_dll {
            self.config.settings.ashita_path = Some(dll.to_string_lossy().into_owned());
            self.save_config();
            should_rescan_tools = true;
        }
        if let Some(dll) = windower_installed_dll {
            self.config.settings.windower_path = Some(dll.to_string_lossy().into_owned());
            self.save_config();
            should_rescan_tools = true;
        }
        if should_rescan_tools {
            self.discover_installs();
            #[cfg(not(test))]
            self.check_hook_updates();
        } else if tool_job_finished {
            self.refresh_fs_probe_cache();
        }
        changed
    }

    fn poll_social_events(&mut self) -> bool {
        let mut changed = false;
        while let Ok(res) = self.social_rx.try_recv() {
            match res {
                SocialWorkerResult::Connected {
                    account_id,
                    pol_id,
                    endpoint_note,
                    updated_at,
                    mut store,
                } => {
                    store.recompute_friend_unreads();
                    self.social_account_id = Some(account_id.clone());
                    self.social_store = store;
                    let running = self.is_account_running(&account_id);
                    self.social_state = if running {
                        PolSocialState::InGameSuspended {
                            account_id: account_id.clone(),
                            pol_id,
                            updated_at,
                        }
                    } else {
                        PolSocialState::SignedIn {
                            account_id: account_id.clone(),
                            pol_id,
                            updated_at,
                            endpoint_note: endpoint_note.clone(),
                        }
                    };
                    self.logs.info(
                        "pol",
                        format!("PlayOnline social ready for '{account_id}' ({endpoint_note})"),
                    );
                }
                SocialWorkerResult::Failed { account_id, message } => {
                    self.social_state = PolSocialState::Error {
                        account_id: account_id.clone(),
                        message: message.clone(),
                    };
                    self.logs.warn(
                        "pol",
                        format!("PlayOnline sign-in failed for '{account_id}': {message}"),
                    );
                }
            }
            changed = true;
        }
        changed
    }


    fn poll_scheduled_timers(&mut self) -> bool {
        let mut changed = false;
        // Periodically verify detected external/pre-reattach FFXI windows so they return
        // to Ready once the user exits FFXI.
        let ext_poll_interval = if self
            .sessions
            .values()
            .any(|s| s.external_live && s.shutdown_requested)
        {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(3)
        };
        if self.last_external_window_poll.elapsed() >= ext_poll_interval
            && self.sessions.values().any(|s| s.external_live)
        {
            self.last_external_window_poll = Instant::now();
            let comp = self.linux_compositor;
            for acc in &self.config.accounts {
                let is_ext = self
                    .sessions
                    .get(&acc.id)
                    .is_some_and(|s| s.external_live && !self.supervisor.has_host(&acc.id));
                if is_ext && !has_live_ffxi_window_for_account(comp, &acc.name) {
                    if let Some(s) = self.sessions.get_mut(&acc.id) {
                        s.external_live = false;
                        s.shutdown_requested = false;
                        s.lamp = AccountLamp::Ready;
                        s.status_text = "Ready".into();
                        s.started_at = None;
                        s.started_clock = None;
                    }
                    self.logs.info(
                        "engine",
                        format!(
                            "Detected FFXI window for '{}' closed — returning to Ready",
                            acc.name
                        ),
                    );
                    changed = true;
                }
            }
        }

        let now_inst = Instant::now();
        let mut due_crash_relaunches: Vec<String> = Vec::new();
        self.pending_crash_relaunches.retain(|id, due| {
            if now_inst >= *due {
                due_crash_relaunches.push(id.clone());
                false
            } else {
                true
            }
        });
        if !self.pending_crash_relaunches.is_empty()
            && self.last_crash_countdown_tick.elapsed() >= Duration::from_millis(500)
        {
            self.last_crash_countdown_tick = now_inst;
            changed = true;
        }
        let mut crash_relaunch_indices: Vec<usize> = Vec::new();
        for id in due_crash_relaunches {
            if self.is_maintenance_active_for_account(&id) {
                self.logs.warn(
                    "recovery",
                    format!("Cancelled scheduled auto-relaunch for '{id}': maintenance detected"),
                );
                if let Some(c) = self.crashed.iter_mut().find(|c| c.account_id == id) {
                    c.relaunch_in_secs = None;
                }
                changed = true;
                continue;
            }
            self.crashed.retain(|c| c.account_id != id);
            if let Some(idx) = self.config.accounts.iter().position(|a| a.id == id) {
                self.sessions
                    .entry(id.clone())
                    .or_default()
                    .auto_relaunch_times
                    .push(now_inst);
                self.logs.warn(
                    "recovery",
                    format!(
                        "Auto-relaunching '{}' after unexpected exit",
                        self.config.accounts[idx].name
                    ),
                );
                crash_relaunch_indices.push(idx);
                changed = true;
            }
        }
        if !crash_relaunch_indices.is_empty() {
            self.request_launch_indices(crash_relaunch_indices);
        }

        // Flush scheduled native Wayland post-launch placements once XWayland surfaces have mapped.
        for idx in drain_due(&mut self.pending_wayland_arranges, now_inst) {
            self.apply_saved_or_preset_rect_live(idx, true, false);
        }

        // Strict bucket-head FIFO priority for shared-OTP queues so live hosts NEVER starve:
        // 1. Live hosts waiting on NeedOtp retry (`pending_otp_resends`)
        // 2. Live pre-staged hosts paused at PumpLogin state 27 (`pending_deferred_sqex_auth`)
        // 3. Deferred cold Play / manual & auto Sign-In accounts (`deferred_totp_launches`)
        // 4. Background auto-pre-sign-in stagger (`pending_presigns`)
        changed |= self.flush_due_otp_resends(now_inst);
        changed |= self.flush_due_deferred_sqex_auth(now_inst);

        for item in drain_due_deferred_totp(&mut self.deferred_totp_launches, now_inst) {
            if let Some(idx) = self
                .config
                .accounts
                .iter()
                .position(|a| a.id == item.account_id)
            {
                if let Some(sess) = self.sessions.get_mut(&item.account_id)
                    && sess.status_text.starts_with("Next OTP")
                {
                    sess.lamp = AccountLamp::Ready;
                    sess.pre_signing_in = false;
                    sess.status_text = "Ready".into();
                }
                if item.start_game {
                    self.launch_index(idx);
                } else {
                    self.pre_sign_in_index(idx, item.auto_presign);
                }
                changed = true;
            }
        }

        // Drain any staggered background (or deferred manual) Pre-Sign-In requests whose due time arrived.
        let mut due_presigns = Vec::new();
        self.pending_presigns.retain(|p| {
            if now_inst >= p.due {
                due_presigns.push(*p);
                false
            } else {
                true
            }
        });
        for item in due_presigns {
            let idx = item.idx;
            if let Some(acc) = self.config.accounts.get(idx)
                && (!item.auto_presign
                    || acc.effective_pre_sign_in(self.config.settings.pre_sign_in))
            {
                if self.is_hook_write_busy(acc.hook) {
                    self.pending_presigns.push(super::types::PendingPresign {
                        idx,
                        due: now_inst + Duration::from_secs(2),
                        auto_presign: item.auto_presign,
                        anchor_wait_started: item.anchor_wait_started,
                    });
                } else {
                    // On Linux, if a cold Wine/Proton host with the same graphics wrapper is still
                    // booting on this prefix (not yet connected via `Hello`), hold sibling
                    // pre-sign-ins briefly (capped at 15s) so they launch via instant
                    // `HostCommand::SpawnSibling` once the anchor connects.
                    #[cfg(not(target_os = "windows"))]
                    let wait_for_cold_anchor = !self.supervisor.has_host(&acc.id)
                        && item
                            .anchor_wait_started
                            .is_none_or(|t| now_inst.duration_since(t) < Duration::from_secs(15))
                        && self
                            .config
                            .installations
                            .iter()
                            .find(|i| i.id == acc.install_id)
                            .is_some_and(|inst| {
                                self.supervisor.has_connecting_anchor_in_prefix(inst)
                                    && !self.supervisor.has_connected_anchor_in_prefix(inst)
                            });
                    #[cfg(target_os = "windows")]
                    let wait_for_cold_anchor = false;
                    if wait_for_cold_anchor {
                        self.pending_presigns.push(super::types::PendingPresign {
                            idx,
                            due: now_inst + Duration::from_millis(100),
                            auto_presign: item.auto_presign,
                            anchor_wait_started: Some(item.anchor_wait_started.unwrap_or(now_inst)),
                        });
                    } else {
                        self.pre_sign_in_index(idx, item.auto_presign);
                        changed = true;
                    }
                }
            }
        }

        changed |= self.tick_otp_countdowns(now_inst);

        // Flush debounced `remember_windows` config saves once settled (avoids per-move disk syncs).
        if let Some(due) = self.pending_layout_save_due
            && now_inst >= due
        {
            self.pending_layout_save_due = None;
            self.save_config();
        }
        changed
    }

}

pub(super) fn drain_due<T: Clone>(items: &mut Vec<(T, Instant)>, now: Instant) -> Vec<T> {
    let mut ready = Vec::new();
    items.retain(|(item, due)| {
        if now >= *due {
            ready.push(item.clone());
            false
        } else {
            true
        }
    });
    ready
}

pub(super) fn format_compact_duration(secs: u64) -> String {
    let mins = secs / 60;
    if mins >= 60 {
        format!("{}h {}m", mins / 60, mins % 60)
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        "<1m".into()
    }
}

pub(super) fn ensure_and_open_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    open_path_in_shell(dir);
}

pub(super) fn open_path_in_shell(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(mut child) = std::process::Command::new("xdg-open").arg(path).spawn() {
            let _ = std::thread::Builder::new()
                .name("crystal-xdg-open-reap".into())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}

pub(super) fn allow_foreground_handoff() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }
}
