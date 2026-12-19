use super::types::{AccountLamp, LiveSession};
use super::Engine;
use crate::config::{AccountProfile, Installation};
use crate::graphics;
use crate::pol::is_valid_pol_id;
use crate::prefetch::spawn_startup_prefetch_with_extras;
#[cfg(not(target_os = "windows"))]
use crate::runner;
use crate::updater::InstallUpdateStatus;
use crystal_ipc::{
    GraphicsWrapper, HookLayer, HostCommand, ParkSpec, ServerTarget,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::launch_ops::{plan_presign_order, resolve_hook_dll_path};

impl Engine {
    pub(super) fn sign_out_idle_session(&mut self, id: &str) {
        if let Some(s) = self.sessions.get_mut(id) {
            s.shutdown_requested = true;
            s.parked = false;
            s.signed_in = false;
            s.reattach_port = None;
            s.reattach_token = None;
            s.lamp = AccountLamp::Ready;
            s.status_text = "Ready".into();
        }
        if self.supervisor.has_host(id) {
            let _ = self.supervisor.send(id, HostCommand::SignOut);
        }
    }

    pub fn shutdown_idle_hosts(&mut self) {
        let idle_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                (s.parked || s.signed_in || s.pre_signing_in || s.lamp == AccountLamp::SignedIn)
                    && !matches!(s.lamp, AccountLamp::Game)
                    && !(s.lamp == AccountLamp::Working && !s.pre_signing_in)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let had_signed_in = idle_ids.iter().any(|id| {
            self.sessions
                .get(id)
                .is_some_and(|s| s.signed_in || s.lamp == AccountLamp::SignedIn)
        });
        for id in &idle_ids {
            if let Some(s) = self.sessions.get_mut(id) {
                s.shutdown_requested = true;
                s.parked = false;
                s.signed_in = false;
                s.pre_signing_in = false;
                s.attached_hook = None;
                s.reattach_port = None;
                s.reattach_token = None;
                s.lamp = AccountLamp::Ready;
                s.status_text = "Ready".into();
            }
        }
        if had_signed_in {
            self.sync_live_sessions_file();
        }
        if !idle_ids.is_empty() {
            let _ = self.supervisor.stop_and_wait_many(
                &idle_ids,
                || HostCommand::SignOut,
                Duration::from_millis(900),
            );
        }
    }

    /// Flush graceful `Shutdown` to every live game host in parallel with a bounded wait so
    /// closing the launcher never tears down IPC sockets before `pol.exe` receives `Shutdown`.
    pub fn shutdown_running_hosts_and_wait(&mut self) {
        let running_ids: Vec<String> = self
            .running_account_indices()
            .into_iter()
            .filter_map(|idx| self.config.accounts.get(idx).map(|a| a.id.clone()))
            .collect();
        for id in &running_ids {
            if let Some(s) = self.sessions.get_mut(id) {
                s.shutdown_requested = true;
                s.reattach_port = None;
                s.reattach_token = None;
            }
        }
        if !running_ids.is_empty() {
            self.sync_live_sessions_file();
            let _ = self.supervisor.stop_and_wait_many(
                &running_ids,
                || HostCommand::Shutdown,
                Duration::from_millis(1500),
            );
        }
    }

    pub(super) fn spawn_startup_prefetch_all(&self) {
        let windower_dll = resolve_hook_dll_path(
            self.config.settings.windower_path.as_deref(),
            "Hook.dll",
        )
        .or_else(|| self.discovered.windower_hook_dll.clone());
        let ashita_dll = resolve_hook_dll_path(
            self.config.settings.ashita_path.as_deref(),
            "Ashita.dll",
        )
        .or_else(|| self.discovered.ashita_dll.clone());

        for inst in &self.config.installations {
            if !Self::install_exists_on_disk(inst) {
                continue;
            }
            let mut extra_files: Vec<PathBuf> = Vec::with_capacity(6);
            extra_files.push(self.supervisor.host_exe().to_path_buf());
            if let Some(ref p) = windower_dll {
                extra_files.push(p.clone());
            }
            if let Some(ref p) = ashita_dll {
                extra_files.push(p.clone());
            }
            match inst.wrapper {
                GraphicsWrapper::DgVoodoo2 => {
                    let dg = graphics::dgvoodoo_dir(&self.data_dir);
                    extra_files.push(dg.join("D3D8.dll"));
                    extra_files.push(dg.join("pol.exe"));
                }
                GraphicsWrapper::XIris => {
                    let xi = graphics::xiris_dir(&self.data_dir);
                    extra_files.push(xi.join("d3d8.dll"));
                    extra_files.push(xi.join("pol.exe"));
                }
                GraphicsWrapper::DxvkD3d8 => {
                    #[cfg(not(target_os = "windows"))]
                    if let Some(dxvk_d3d8) = runner::find_linux_dxvk_d3d8_dll(inst) {
                        extra_files.push(dxvk_d3d8);
                    }
                }
                GraphicsWrapper::Native => {}
            }
            spawn_startup_prefetch_with_extras(
                PathBuf::from(&inst.ffxi_dir),
                PathBuf::from(&inst.pol_dir),
                extra_files,
                self.logs.clone(),
            );
        }
    }

    pub(super) fn sign_out_parked_hosts(&mut self, install_filter: Option<&str>) {
        let is_parked = |s: &LiveSession| {
            s.parked
                && !s.signed_in
                && !matches!(s.lamp, AccountLamp::Game | AccountLamp::Working)
        };
        let parked_ids: Vec<String> = match install_filter {
            None => self
                .sessions
                .iter()
                .filter(|(_, s)| is_parked(s))
                .map(|(id, _)| id.clone())
                .collect(),
            Some(inst_id) => self
                .config
                .accounts
                .iter()
                .filter(|a| a.install_id == inst_id)
                .filter(|a| self.sessions.get(&a.id).is_some_and(is_parked))
                .map(|a| a.id.clone())
                .collect(),
        };
        for id in parked_ids {
            self.sign_out_idle_session(&id);
        }
    }

    fn stop_and_wait_idle_ids(&mut self, ids: Vec<String>, only_idle_lamps: bool) {
        let stop_ids: Vec<String> = ids
            .into_iter()
            .filter(|id| {
                !self
                    .sessions
                    .get(id)
                    .is_some_and(LiveSession::is_live_game)
            })
            .collect();
        let live_host_ids: Vec<String> = stop_ids
            .iter()
            .filter(|id| self.supervisor.has_host(id))
            .cloned()
            .collect();
        if !live_host_ids.is_empty() {
            let _ = self.supervisor.stop_and_wait_many(
                &live_host_ids,
                || HostCommand::SignOut,
                Duration::from_secs(3),
            );
        }
        for id in stop_ids {
            if let Some(s) = self.sessions.get_mut(&id) {
                let should_reset = !only_idle_lamps
                    || s.parked
                    || s.signed_in
                    || s.pre_signing_in
                    || matches!(s.lamp, AccountLamp::SignedIn | AccountLamp::Code);
                if should_reset {
                    s.shutdown_requested = false;
                    s.parked = false;
                    s.signed_in = false;
                    s.pre_signing_in = false;
                    s.pending_start_after_signin = false;
                    s.attached_hook = None;
                    s.deferred_sqex_otp_bucket_key = None;
                    s.waiting_sqex_auth = false;
                    s.totp_auth_in_flight = false;
                    s.needs_otp = false;
                    s.lamp = AccountLamp::Ready;
                    s.status_text = "Ready".into();
                }
            }
            self.pending_deferred_sqex_auth.retain(|(aid, _)| aid != &id);
            self.pending_otp_resends.retain(|(aid, _)| aid != &id);
            self.deferred_totp_launches
                .retain(|d| d.account_id != id || (only_idle_lamps && d.start_game));
        }
    }

    pub(super) fn stop_and_wait_idle_hosts_for_install(&mut self, inst_id: &str) {
        let matching_indices: Vec<usize> = self
            .config
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.install_id == inst_id)
            .map(|(i, _)| i)
            .collect();
        self.pending_presigns
            .retain(|p| !matching_indices.contains(&p.idx));
        let ids: Vec<String> = matching_indices
            .into_iter()
            .filter_map(|idx| self.config.accounts.get(idx).map(|a| a.id.clone()))
            .collect();
        self.stop_and_wait_idle_ids(ids, true);
    }

    pub(super) fn stop_and_wait_idle_hosts_for_wrapper(
        &mut self,
        wrapper: GraphicsWrapper,
        label: &str,
    ) -> bool {
        if self
            .sessions
            .values()
            .any(|s| s.is_live_game() && s.host_wrapper == wrapper)
        {
            self.logs.warn(
                "graphics",
                format!("Close running FFXI windows using {label} before removing it"),
            );
            return false;
        }
        let idle_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.is_live_game() && s.host_wrapper == wrapper)
            .map(|(id, _)| id.clone())
            .collect();
        self.stop_and_wait_idle_ids(idle_ids, false);
        true
    }

    pub(super) fn is_wrapper_ready_for_auto_presign(&self, wrapper: GraphicsWrapper) -> bool {
        match wrapper {
            GraphicsWrapper::Native | GraphicsWrapper::DxvkD3d8 => true,
            GraphicsWrapper::DgVoodoo2 => {
                !self.dg_job.as_ref().is_some_and(|j| j.active)
                    && graphics::dgvoodoo_installed(&graphics::dgvoodoo_dir(&self.data_dir))
            }
            GraphicsWrapper::XIris => {
                !self.xiris_job.as_ref().is_some_and(|j| j.active)
                    && graphics::xiris_installed(&graphics::xiris_dir(&self.data_dir))
            }
        }
    }

    pub(super) fn clear_wrapper_errors_for_install(&mut self, inst_id: &str) {
        let matching_ids: Vec<String> = self
            .config
            .accounts
            .iter()
            .filter(|a| a.install_id == inst_id)
            .map(|a| a.id.clone())
            .collect();
        for id in matching_ids {
            if let Some(s) = self.sessions.get_mut(&id)
                && !s.is_live_game()
                && s.is_wrapper_missing_error()
            {
                s.lamp = AccountLamp::Ready;
                s.status_text = "Ready".into();
            }
        }
    }

    pub(super) fn resume_background_for_ready_install(&mut self, inst_id: &str) {
        if self.update_job.as_ref().is_some_and(|j| j.active) {
            return;
        }
        let is_up_to_date = matches!(
            self.install_update_status.get(inst_id),
            Some(InstallUpdateStatus::UpToDate { .. })
        );
        if is_up_to_date && self.has_eligible_auto_presign_for_install(inst_id) {
            self.queue_auto_presign_for_install(inst_id);
        }
        if self.config.settings.warm_standby {
            self.maybe_park_warm_standby_for_install(inst_id);
        }
    }

    pub(super) fn on_wrapper_ready(&mut self, wrapper: GraphicsWrapper) {
        let matching_installs: Vec<String> = self
            .config
            .installations
            .iter()
            .filter(|i| i.wrapper == wrapper)
            .map(|i| i.id.clone())
            .collect();
        for inst_id in matching_installs {
            self.clear_wrapper_errors_for_install(&inst_id);
            self.resume_background_for_ready_install(&inst_id);
        }
    }

    pub(super) fn resolve_wrapper_host(
        &self,
        inst: &Installation,
    ) -> Result<Option<PathBuf>, String> {
        match inst.wrapper {
            GraphicsWrapper::DgVoodoo2 => graphics::sync_wrapper_host(
                &graphics::dgvoodoo_dir(&self.data_dir),
                self.supervisor.host_exe(),
            )
            .map(Some)
            .map_err(|err| err.to_string()),
            GraphicsWrapper::XIris => graphics::sync_xiris_host(
                &graphics::xiris_dir(&self.data_dir),
                self.supervisor.host_exe(),
            )
            .map(Some)
            .map_err(|err| err.to_string()),
            GraphicsWrapper::Native | GraphicsWrapper::DxvkD3d8 => Ok(None),
        }
    }

    pub(super) fn resolve_wrapper_host_or_fail(
        &mut self,
        acc: &AccountProfile,
        inst: &Installation,
        verb: &str,
    ) -> Option<Option<PathBuf>> {
        match self.resolve_wrapper_host(inst) {
            Ok(host) => {
                if inst.wrapper == GraphicsWrapper::XIris {
                    self.sync_xiris_fps_limits_if_installed(
                        self.config.settings.eco_policy.foreground_fps_cap,
                        acc.eco.target_fps(),
                    );
                }
                Some(host)
            }
            Err(err) => {
                let name = if inst.wrapper == GraphicsWrapper::XIris {
                    "XIris"
                } else {
                    "dgVoodoo2"
                };
                let session = self.sessions.entry(acc.id.clone()).or_default();
                session.lamp = AccountLamp::Error;
                session.status_text = format!("Install {name} in Settings -> Graphics");
                self.logs.error(
                    "graphics",
                    format!("Cannot {verb} '{}' with {name}: {err}", acc.name),
                );
                None
            }
        }
    }

    pub(super) fn account_has_eligible_auto_presign(&self, acc: &AccountProfile) -> bool {
        let global = self.config.settings.pre_sign_in;
        acc.effective_pre_sign_in(global)
            && !acc.target.is_private()
            && is_valid_pol_id(&acc.pol_id)
            && self.vault.has_credentials(&acc.id)
    }

    /// Select up to `min(eligible_checked_count, 8)` (or 1 fallback unchecked account when none
    /// are checked) non-pre-sign-in, non-Ashita retail accounts eligible for zero-network Warm
    /// Standby parking on `inst_id`.
    pub(super) fn warm_standby_candidates(&self, inst_id: &str) -> Vec<AccountProfile> {
        const MAX_WARM_STANDBY_SLOTS: usize = 8;
        let is_eligible = |a: &&AccountProfile| -> bool {
            a.install_id == inst_id
                && !a.target.is_private()
                && a.hook != HookLayer::Ashita4
                && !self.account_has_eligible_auto_presign(a)
        };
        let checked: Vec<AccountProfile> = self
            .config
            .accounts
            .iter()
            .filter(|a| a.checked && is_eligible(a))
            .take(MAX_WARM_STANDBY_SLOTS)
            .cloned()
            .collect();
        if !checked.is_empty() {
            return checked;
        }
        // When this install already has eligible auto-pre-sign-in accounts, do not park an
        // unchecked placeholder account that would contend for the cold Wine/Proton boot.
        if self.has_eligible_auto_presign_for_install(inst_id) {
            return Vec::new();
        }
        self.config
            .accounts
            .iter()
            .find(is_eligible)
            .cloned()
            .into_iter()
            .collect()
    }

    pub(super) fn maybe_park_warm_standby_for_install(&mut self, inst_id: &str) {
        if !self.config.settings.warm_standby
            || !self.supervisor.host_exe_exists()
            || self.update_job.as_ref().is_some_and(|j| j.active)
            || self
                .install_update_status
                .get(inst_id)
                .is_some_and(InstallUpdateStatus::needs_update)
        {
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
        if !Self::install_exists_on_disk(&inst)
            || !self.is_wrapper_ready_for_auto_presign(inst.wrapper)
        {
            return;
        }
        let candidates = self.warm_standby_candidates(inst_id);
        if candidates.is_empty() {
            return;
        }
        let to_park: Vec<AccountProfile> = candidates
            .into_iter()
            .filter(|acc| {
                !self.supervisor.has_host(&acc.id)
                    && !self.sessions.get(&acc.id).is_some_and(|s| {
                        s.is_live_game()
                            || s.signed_in
                            || s.pre_signing_in
                            || s.external_live
                            || s.parked
                            || matches!(s.lamp, AccountLamp::SignedIn | AccountLamp::Code)
                    })
            })
            .collect();
        if to_park.is_empty() {
            return;
        }

        // On Linux, avoid racing multiple cold `umu-run` startups against an unbooted prefix:
        // park 1 anchor first; once it connects (`Hello`/`Parked`), top up the remaining slots
        // instantaneously through `HostCommand::SpawnSibling`.
        #[cfg(not(target_os = "windows"))]
        let park_limit = if self.supervisor.has_connected_anchor_in_prefix(&inst) {
            to_park.len()
        } else if self.supervisor.has_active_host_in_prefix(&inst) {
            return;
        } else {
            1
        };
        #[cfg(target_os = "windows")]
        let park_limit = to_park.len();

        let wrapper_host = match self.resolve_wrapper_host(&inst) {
            Ok(host) => {
                if inst.wrapper == GraphicsWrapper::XIris {
                    self.sync_xiris_fps_limits_if_installed(
                        self.config.settings.eco_policy.foreground_fps_cap,
                        None,
                    );
                }
                host
            }
            Err(err) => {
                self.logs.info(
                    "graphics",
                    format!("Warm standby skipped for '{}': {err}", inst.name),
                );
                return;
            }
        };

        for acc in to_park.into_iter().take(park_limit) {
            let region = match acc.target {
                ServerTarget::Retail { region } => region,
                _ => inst.region,
            };
            let park_spec = ParkSpec {
                account_id: acc.id.clone(),
                display_name: acc.name.clone(),
                region,
                pol_dir: inst.pol_dir.clone(),
                ffxi_dir: inst.ffxi_dir.clone(),
            };
            let sess = self.sessions.entry(acc.id.clone()).or_default();
            sess.parked = true;
            sess.host_wrapper = inst.wrapper;
            sess.host_low_va_compat = false;
            sess.shutdown_requested = false;
            if let Err(err) = self
                .supervisor
                .park_with_host(park_spec, &inst, wrapper_host.as_deref())
            {
                sess.parked = false;
                self.logs.warn(
                    "supervisor",
                    format!("Warm standby skipped for '{}': {err}", acc.name),
                );
            }
        }
    }

    /// True only when at least one retail account on `inst_id` has auto pre-sign-in enabled AND
    /// actually has a valid PlayOnline ID + vaulted credentials so it will spawn a host.
    pub(super) fn has_eligible_auto_presign_for_install(&self, inst_id: &str) -> bool {
        self.config
            .accounts
            .iter()
            .any(|a| a.install_id == inst_id && self.account_has_eligible_auto_presign(a))
    }

    pub(super) fn queue_auto_presign_for_install(&mut self, inst_id: &str) {
        if !self.supervisor.host_exe_exists() {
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
        if !Self::install_exists_on_disk(&inst)
            || !self.is_wrapper_ready_for_auto_presign(inst.wrapper)
        {
            return;
        }
        let mut eligible: Vec<(usize, String)> = Vec::new();
        for (idx, acc) in self.config.accounts.iter().enumerate() {
            if acc.install_id != inst_id || !self.account_has_eligible_auto_presign(acc) {
                continue;
            }
            let already_active = self.sessions.get(&acc.id).is_some_and(|s| {
                s.signed_in
                    || s.external_live
                    || matches!(
                        s.lamp,
                        AccountLamp::Game
                            | AccountLamp::Working
                            | AccountLamp::SignedIn
                            | AccountLamp::Code
                    )
            });
            if already_active
                || self.pending_presigns.iter().any(|p| p.idx == idx)
                || self
                    .deferred_totp_launches
                    .iter()
                    .any(|d| d.account_id == acc.id)
            {
                continue;
            }
            let bucket_key = self.account_otp_bucket_key(&acc.id);
            eligible.push((idx, bucket_key));
        }
        let now = Instant::now();
        for (idx, delay_ms) in plan_presign_order(&eligible) {
            self.pending_presigns.push(super::types::PendingPresign {
                idx,
                due: now + Duration::from_millis(delay_ms),
                auto_presign: true,
                anchor_wait_started: None,
            });
        }
    }

    pub(super) fn sync_presign_and_standby_after_toggle(&mut self, clear_all_pending: bool) {
        if self.config.settings.pre_sign_in {
            for inst_id in self.ready_retail_install_ids() {
                if self.has_eligible_auto_presign_for_install(&inst_id) {
                    self.queue_auto_presign_for_install(&inst_id);
                }
                if self.config.settings.warm_standby {
                    self.maybe_park_warm_standby_for_install(&inst_id);
                }
            }
        } else {
            let global = self.config.settings.pre_sign_in;
            if clear_all_pending {
                self.pending_presigns.retain(|p| !p.auto_presign);
            } else {
                let accounts = &self.config.accounts;
                self.pending_presigns.retain(|p| {
                    !p.auto_presign
                        || accounts
                            .get(p.idx)
                            .is_some_and(|a| a.effective_pre_sign_in(global))
                });
            }
            let mut cancelled_ids: Vec<String> = Vec::new();
            let accounts = &self.config.accounts;
            self.deferred_totp_launches.retain(|d| {
                if !d.auto_presign {
                    return true;
                }
                let keep = !clear_all_pending
                    && accounts
                        .iter()
                        .find(|a| a.id == d.account_id)
                        .is_some_and(|a| a.effective_pre_sign_in(global));
                if !keep {
                    cancelled_ids.push(d.account_id.clone());
                }
                keep
            });
            for id in cancelled_ids {
                if let Some(s) = self.sessions.get_mut(&id)
                    && !self.supervisor.has_host(&id)
                    && s.status_text.starts_with("Next OTP")
                {
                    s.reset_to_ready();
                    s.shutdown_requested = false;
                }
            }
            if self.config.settings.warm_standby {
                for inst_id in self.ready_retail_install_ids() {
                    self.maybe_park_warm_standby_for_install(&inst_id);
                }
            }
        }
    }
}
