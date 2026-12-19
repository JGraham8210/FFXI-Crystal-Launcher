use super::types::{AccountLamp, LiveSession, PendingPresign, PrelaunchUpdateGate};
use super::Engine;
use crate::companion;
use crate::config::{AccountProfile, Installation};
use crate::discovery::{
    has_live_ffxi_window_for_account, LinuxCompositor, WindowControlMode,
};
use crate::pol::is_valid_pol_id;
use crate::prefetch::cancel_startup_prefetch;
use crate::supervisor::SupervisorError;
use crate::updater::InstallUpdateStatus;
use crystal_ipc::{HookLayer, HostCommand, LaunchSpec, ServerTarget};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::launch_ops::{prepare_wire_spec, resolve_hook_dll_path};

impl Engine {
    pub(super) fn build_launch_spec(
        &mut self,
        idx: usize,
        start_game_immediately: bool,
        already_signed_in: bool,
    ) -> Option<(AccountProfile, Installation, LaunchSpec)> {
        self.build_launch_spec_inner(idx, start_game_immediately, already_signed_in, false)
    }

    fn build_launch_spec_inner(
        &mut self,
        idx: usize,
        start_game_immediately: bool,
        already_signed_in: bool,
        auto_presign: bool,
    ) -> Option<(AccountProfile, Installation, LaunchSpec)> {
        let acc = self.config.accounts.get(idx)?.clone();
        let Some(inst) = self
            .config
            .installations
            .iter()
            .find(|i| i.id == acc.install_id)
            .cloned()
        else {
            self.logs.error(
                "engine",
                format!("Installation '{}' missing for '{}'", acc.install_id, acc.name),
            );
            return None;
        };

        let hook_dll_path = match acc.hook {
            HookLayer::Vanilla => None,
            HookLayer::Windower4 => resolve_hook_dll_path(
                acc.windower_path
                    .as_deref()
                    .or(self.config.settings.windower_path.as_deref()),
                "Hook.dll",
            )
            .or_else(|| self.discovered.windower_hook_dll.clone())
            .map(|p| p.to_string_lossy().into_owned()),
            HookLayer::Ashita4 => resolve_hook_dll_path(
                self.config.settings.ashita_path.as_deref(),
                "Ashita.dll",
            )
            .or_else(|| self.discovered.ashita_dll.clone())
            .map(|p| p.to_string_lossy().into_owned()),
        };

        let retail_auth = if matches!(acc.target, ServerTarget::Retail { .. }) && !already_signed_in {
            Some(self.build_retail_auth_spec(&acc, start_game_immediately, auto_presign)?)
        } else {
            None
        };

        let crash_path = self.data_dir.join("crashes");
        if self.config.settings.crash_minidumps {
            let _ = std::fs::create_dir_all(&crash_path);
        }
        let crash_dir = Some(crash_path.to_string_lossy().into_owned());
        let mut spec = acc.to_launch_spec(
            &inst,
            hook_dll_path,
            retail_auth,
            &self.config.settings,
            crash_dir,
        );
        spec.start_game_immediately = start_game_immediately;
        spec.keep_signed_in = self.config.settings.keep_signed_in
            && !acc.target.is_private()
            && acc.pre_sign_in != Some(false);
        // Wayland compositors own window placement natively; sending saved XWayland coordinates
        // into `SetWindowPos` causes Wine's winex11 driver to unmap borderless fullscreen windows.
        // On tiling Wayland (`CompositorIpc`), `pending_wayland_arranges` handles placement/size
        // post-map. On non-tiling Wayland (`WaylandSizeOnly`: KDE/GNOME/COSMIC), keep `window_size`
        // when `restore_window_size` is enabled so `runner.rs` applies HiDPI scaling and `pol.exe`
        // resizes via `SWP_NOMOVE`.
        let win_ctrl = self
            .linux_compositor
            .map(LinuxCompositor::window_control_mode)
            .unwrap_or(WindowControlMode::DirectWin32);
        let keep_pos_for_wayland_dpi = win_ctrl == WindowControlMode::WaylandSizeOnly
            && self.config.settings.restore_window_size;
        let is_wayland = !matches!(win_ctrl, WindowControlMode::DirectWin32);
        if !keep_pos_for_wayland_dpi
            && (is_wayland || !self.config.settings.restore_windows_on_launch)
        {
            spec.virtual_config.window_pos = None;
        }
        match win_ctrl {
            WindowControlMode::DirectWin32 if self.config.settings.restore_window_size => {
                if let Some((w, h)) = spec.virtual_config.window_size {
                    spec.virtual_config.dwords.insert("0001".into(), w);
                    spec.virtual_config.dwords.insert("0002".into(), h);
                }
            }
            WindowControlMode::WaylandSizeOnly if self.config.settings.restore_window_size => {}
            _ => {
                spec.virtual_config.window_size = None;
            }
        }
        Some((acc, inst, spec))
    }

    pub(super) fn pre_sign_in_index(&mut self, idx: usize, auto_presign: bool) {
        let Some(acc) = self.config.accounts.get(idx).cloned() else {
            return;
        };
        if acc.target.is_private() {
            self.logs.warn(
                "engine",
                format!(
                    "Pre-sign-in is only supported for Retail PlayOnline accounts ('{}')",
                    acc.name
                ),
            );
            return;
        }
        if !is_valid_pol_id(&acc.pol_id) || !self.vault.has_credentials(&acc.id) {
            self.logs.warn(
                "engine",
                format!(
                    "Save a PlayOnline ID and credentials for '{}' before signing in",
                    acc.name
                ),
            );
            return;
        }
        if self.is_hook_write_busy(acc.hook) {
            if let Some(existing) = self.pending_presigns.iter_mut().find(|p| p.idx == idx) {
                if !auto_presign {
                    existing.auto_presign = false;
                }
            } else {
                self.pending_presigns.push(PendingPresign {
                    idx,
                    due: Instant::now() + Duration::from_secs(2),
                    auto_presign,
                    anchor_wait_started: None,
                });
            }
            return;
        }
        let already_busy = self.sessions.get(&acc.id).is_some_and(|s| {
            s.signed_in
                || matches!(
                    s.lamp,
                    AccountLamp::Game
                        | AccountLamp::Working
                        | AccountLamp::SignedIn
                        | AccountLamp::Code
                )
        });
        if already_busy {
            return;
        }
        if !self.supervisor.has_host(&acc.id)
            && has_live_ffxi_window_for_account(self.linux_compositor, &acc.name)
        {
            let sess = self.sessions.entry(acc.id.clone()).or_default();
            sess.lamp = AccountLamp::Game;
            sess.status_text = "In game (detected)".into();
            sess.external_live = true;
            sess.started_at = Some(Instant::now());
            sess.started_clock = Some(chrono::Local::now().format("%H:%M").to_string());
            self.logs.info(
                "engine",
                format!(
                    "Skipped pre-sign-in for '{}': live FFXI window already detected",
                    acc.name
                ),
            );
            return;
        }
        if let Some(inst) = self
            .config
            .installations
            .iter()
            .find(|i| i.id == acc.install_id)
        {
            if self.install_needs_prelaunch_update(inst) {
                self.logs.info(
                    "updater",
                    format!(
                        "Skipping pre-sign-in for '{}' while retail install needs update",
                        acc.name
                    ),
                );
                return;
            }
            if auto_presign && !self.is_wrapper_ready_for_auto_presign(inst.wrapper) {
                self.logs.info(
                    "graphics",
                    format!(
                        "Deferring automatic pre-sign-in for '{}' until {} is ready",
                        acc.name,
                        inst.wrapper.label()
                    ),
                );
                return;
            }
        }

        let Some((acc, inst, spec)) =
            self.build_launch_spec_inner(idx, false, false, auto_presign)
        else {
            return;
        };
        let spec_had_initial_otp = spec
            .retail_auth
            .as_ref()
            .is_some_and(|a| a.initial_otp.is_some());
        let prestaged_bucket_key = self.prestaged_otp_bucket_key(&spec, &acc.id);
        self.crashed.retain(|c| c.account_id != acc.id);
        let Some(wrapper_host) = self.resolve_wrapper_host_or_fail(&acc, &inst, "pre-sign-in")
        else {
            if spec_had_initial_otp {
                self.rollback_totp_claim(&acc.id);
            }
            return;
        };

        let desired_low_va_compat = self.config.settings.low_va_compat;
        let reuse_parked = self.supervisor.has_host(&acc.id)
            && self.sessions.get(&acc.id).is_some_and(|s| {
                !s.reattached
                    && s.parked
                    && s.host_wrapper == inst.wrapper
                    && s.host_low_va_compat == desired_low_va_compat
            })
            && acc.hook != HookLayer::Ashita4;

        let res = if reuse_parked {
            self.send_warm_or_cold_launch(&acc, &inst, wrapper_host.as_deref(), spec, false, true)
                .map(|(used_ashita, _)| used_ashita)
        } else {
            let detached_old = self.supervisor.detach_and_sign_out(&acc.id);
            self.supervisor.launch_with_host(
                wrapper_host.as_deref(),
                spec,
                &inst,
                detached_old,
            )
        };

        let failed_spawn = res.is_err();
        let session = self.sessions.entry(acc.id.clone()).or_default();
        session.shutdown_requested = false;
        session.parked = false;
        session.reattached = false;
        session.pending_start_after_signin = false;
        session.waiting_sqex_auth = false;
        match res {
            Ok(used_ashita_cli) => {
                session.bootstrapped_with_ashita = used_ashita_cli;
                session.attached_hook = None;
                session.host_wrapper = inst.wrapper;
                session.host_low_va_compat = desired_low_va_compat;
                session.pre_signing_in = true;
                session.deferred_sqex_otp_bucket_key = prestaged_bucket_key;
                session.totp_auth_in_flight = spec_had_initial_otp;
                session.launch_started_at = Some(Instant::now());
                session.launch_mode_tag = "pre-sign-in-bg";
                session.logged_d3d_milestone = false;
                session.lamp = AccountLamp::Working;
                session.status_text = "Signing in".into();
                self.suspend_social_for_account(&acc.id);
            }
            Err(err) => {
                session.bootstrapped_with_ashita = false;
                session.pre_signing_in = false;
                session.deferred_sqex_otp_bucket_key = None;
                session.totp_auth_in_flight = false;
                session.lamp = AccountLamp::Error;
                session.status_text = "Host error".into();
                self.logs
                    .error("supervisor", format!("Pre-sign-in '{}' failed: {err}", acc.name));
            }
        }
        if failed_spawn && spec_had_initial_otp {
            self.rollback_totp_claim(&acc.id);
        }
    }

    pub(super) fn sign_out_index(&mut self, idx: usize) {
        let Some(acc) = self.config.accounts.get(idx).cloned() else {
            return;
        };
        let was_queued = self.cancel_pending_totp_queues(idx, &acc.id);
        let (freed_bucket, was_in_flight) = self
            .sessions
            .get(&acc.id)
            .map(|s| (s.deferred_sqex_otp_bucket_key.clone(), s.totp_auth_in_flight))
            .unwrap_or((None, false));
        let is_signed_or_parked = self.sessions.get(&acc.id).is_some_and(|s| {
            s.signed_in
                || s.parked
                || s.pre_signing_in
                || matches!(s.lamp, AccountLamp::SignedIn | AccountLamp::Code)
        });
        if !is_signed_or_parked && !self.supervisor.has_host(&acc.id) {
            if was_queued {
                if let Some(s) = self.sessions.get_mut(&acc.id) {
                    s.reset_to_ready();
                    s.shutdown_requested = false;
                }
                let now = Instant::now();
                if let Some(bucket) = freed_bucket {
                    self.wake_next_deferred_totp_for_bucket(&bucket, now);
                }
                if was_in_flight {
                    self.wake_in_flight_totp_waiters(&acc.id, now);
                }
                self.logs
                    .info("engine", format!("Cancelled queued sign-in for '{}'", acc.name));
            }
            return;
        }
        let _ = self.supervisor.send(&acc.id, HostCommand::SignOut);
        if let Some(s) = self.sessions.get_mut(&acc.id) {
            s.shutdown_requested = true;
            s.signed_in = false;
            s.parked = false;
            s.pre_signing_in = false;
            s.pending_start_after_signin = false;
            s.deferred_sqex_otp_bucket_key = None;
            s.waiting_sqex_auth = false;
            s.totp_auth_in_flight = false;
            s.bootstrapped_with_ashita = false;
            s.needs_otp = false;
            s.lamp = AccountLamp::Ready;
            s.status_text = "Ready".into();
        }
        let now = Instant::now();
        if let Some(bucket) = freed_bucket {
            self.wake_next_deferred_totp_for_bucket(&bucket, now);
        }
        if was_in_flight {
            self.wake_in_flight_totp_waiters(&acc.id, now);
        }
        self.logs
            .info("engine", format!("Signing out '{}' from PlayOnline", acc.name));
    }

    pub(super) fn launch_index(&mut self, idx: usize) {
        let Some(acc_probe) = self.config.accounts.get(idx).cloned() else {
            return;
        };
        if self
            .sessions
            .get(&acc_probe.id)
            .is_some_and(LiveSession::is_live_game)
        {
            return;
        }
        if self.is_hook_write_busy(acc_probe.hook) {
            if !self.pending_hook_update_launches.contains(&idx) {
                self.pending_hook_update_launches.push(idx);
            }
            let sess = self.sessions.entry(acc_probe.id.clone()).or_default();
            sess.lamp = AccountLamp::Working;
            sess.pre_signing_in = false;
            sess.status_text = format!("Updating {}…", acc_probe.hook.label());
            return;
        }

        self.pending_presigns.retain(|p| p.idx != idx);
        if let Some(existing) = self
            .deferred_totp_launches
            .iter_mut()
            .find(|d| d.account_id == acc_probe.id)
        {
            if !existing.start_game {
                existing.start_game = true;
                existing.auto_presign = false;
                if let Some(sess) = self.sessions.get_mut(&acc_probe.id) {
                    sess.pre_signing_in = false;
                }
                self.logs.info(
                    "engine",
                    format!(
                        "Upgraded queued pre-sign-in for '{}' to start FFXI on next OTP window",
                        acc_probe.name
                    ),
                );
            }
            return;
        }
        // Stop any active startup page-cache prefetch so it never contends with FFXI `.DAT` reads.
        cancel_startup_prefetch();
        match &acc_probe.target {
            ServerTarget::LandSandBoat { .. } => {
                self.start_lsb_private_launch(idx);
                return;
            }
            ServerTarget::ExternalBootloader { name, .. } => {
                let sess = self.sessions.entry(acc_probe.id.clone()).or_default();
                sess.lamp = AccountLamp::Error;
                sess.status_text = "Switch to LandSandBoat".into();
                self.logs.error(
                    "engine",
                    format!(
                        "Cannot launch '{}' with legacy External Bootloader ('{name}'): edit this account and switch its target to native LandSandBoat",
                        acc_probe.name
                    ),
                );
                return;
            }
            ServerTarget::Retail { .. } => {}
        }

        let has_host = self.supervisor.has_host(&acc_probe.id);
        let prev_ashita_bootstrapped = self
            .sessions
            .get(&acc_probe.id)
            .is_some_and(|s| s.bootstrapped_with_ashita);
        let wants_ashita_cli = if acc_probe.hook == HookLayer::Ashita4 {
            let ashita_dll = resolve_hook_dll_path(
                self.config.settings.ashita_path.as_deref(),
                "Ashita.dll",
            )
            .or_else(|| self.discovered.ashita_dll.clone())
            .map(|p| p.to_string_lossy().into_owned());
            crate::runner::resolve_ashita_cli_exe(ashita_dll.as_deref()).is_some()
        } else {
            false
        };
        let ashita_hook_mismatch = has_host && prev_ashita_bootstrapped != wants_ashita_cli;
        let desired_windower_profile = (acc_probe.hook == HookLayer::Windower4)
            .then(|| acc_probe.windower_profile.clone())
            .flatten();
        let attached_hook_mismatch = has_host
            && self
                .sessions
                .get(&acc_probe.id)
                .and_then(|s| s.attached_hook.as_ref())
                .is_some_and(|(prev_hook, prev_profile)| {
                    *prev_hook != acc_probe.hook
                        || (acc_probe.hook == HookLayer::Windower4
                            && *prev_profile != desired_windower_profile)
                });
        let desired_wrapper = self
            .config
            .installations
            .iter()
            .find(|i| i.id == acc_probe.install_id)
            .map(|i| i.wrapper)
            .unwrap_or_default();
        let prev_wrapper = self.sessions.get(&acc_probe.id).map(|s| s.host_wrapper);
        let wrapper_mismatch = has_host && prev_wrapper != Some(desired_wrapper);
        let desired_low_va_compat = self.config.settings.low_va_compat;
        let prev_low_va_compat = self
            .sessions
            .get(&acc_probe.id)
            .map(|s| s.host_low_va_compat);
        let low_va_compat_mismatch =
            has_host && prev_low_va_compat != Some(desired_low_va_compat);
        let host_mismatch = ashita_hook_mismatch
            || attached_hook_mismatch
            || wrapper_mismatch
            || low_va_compat_mismatch;
        let is_pre_signing = has_host
            && !host_mismatch
            && self
                .sessions
                .get(&acc_probe.id)
                .is_some_and(|s| s.pre_signing_in);
        if is_pre_signing {
            if let Some(sess) = self.sessions.get_mut(&acc_probe.id) {
                sess.pre_signing_in = false;
                sess.pending_start_after_signin = true;
                sess.launch_mode_tag = "cold";
                sess.status_text = "Starting game".into();
            }
            self.logs.info(
                "engine",
                format!(
                    "Queued immediate FFXI start for '{}' once pre-sign-in finishes",
                    acc_probe.name
                ),
            );
            return;
        }
        // If hook or graphics wrapper changed, tear down the mismatched old host and any
        // queued OTP timers BEFORE building the new launch spec so a deferred launch never
        // leaves both the old and new lifecycles alive for the same account.
        let detached_mismatch = if has_host && host_mismatch {
            if ashita_hook_mismatch || attached_hook_mismatch {
                self.logs.info(
                    "engine",
                    format!(
                        "Hook configuration changed ({}) — restarting '{}' host cleanly",
                        acc_probe.hook.label(),
                        acc_probe.name
                    ),
                );
            } else if wrapper_mismatch {
                self.logs.info(
                    "graphics",
                    format!(
                        "Graphics wrapper changed to {} — restarting '{}' host cleanly",
                        desired_wrapper.label(),
                        acc_probe.name
                    ),
                );
            } else if low_va_compat_mismatch {
                self.logs.info(
                    "engine",
                    format!(
                        "Low-VA compatibility mode changed ({}) — restarting '{}' host cleanly",
                        if desired_low_va_compat {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        acc_probe.name
                    ),
                );
            }
            self.pending_deferred_sqex_auth
                .retain(|(id, _)| id != &acc_probe.id);
            self.pending_otp_resends
                .retain(|(id, _)| id != &acc_probe.id);
            let (freed_bucket, was_in_flight) = self
                .sessions
                .get_mut(&acc_probe.id)
                .map(|s| {
                    let b = s.deferred_sqex_otp_bucket_key.take();
                    s.waiting_sqex_auth = false;
                    s.pre_signing_in = false;
                    s.signed_in = false;
                    s.parked = false;
                    s.attached_hook = None;
                    let inflight = std::mem::take(&mut s.totp_auth_in_flight);
                    (b, inflight)
                })
                .unwrap_or((None, false));
            let detached = self.supervisor.detach_and_sign_out(&acc_probe.id);
            let now = Instant::now();
            if let Some(bucket) = freed_bucket {
                self.wake_next_deferred_totp_for_bucket(&bucket, now);
            }
            if was_in_flight {
                self.wake_in_flight_totp_waiters(&acc_probe.id, now);
            }
            detached
        } else {
            false
        };
        let has_host = has_host && !host_mismatch;

        let is_reattached = self
            .sessions
            .get(&acc_probe.id)
            .is_some_and(|s| s.reattached);
        let mut already_signed_in = has_host
            && !is_reattached
            && self
                .sessions
                .get(&acc_probe.id)
                .is_some_and(|s| s.signed_in || s.lamp == AccountLamp::SignedIn);
        let mut is_parked = has_host
            && !is_reattached
            && !already_signed_in
            && self.sessions.get(&acc_probe.id).is_some_and(|s| s.parked);

        let Some((acc, inst, spec)) = self.build_launch_spec(idx, true, already_signed_in) else {
            return;
        };
        let mut spec_had_initial_otp = spec
            .retail_auth
            .as_ref()
            .is_some_and(|a| a.initial_otp.is_some());
        let mut prestaged_bucket_key = self.prestaged_otp_bucket_key(&spec, &acc.id);
        self.crashed.retain(|c| c.account_id != acc.id);

        if self.config.settings.launch_companions
            && !self.config.settings.companion_programs.is_empty()
        {
            companion::start_companions(&self.config.settings.companion_programs, &self.logs);
        }

        let Some(wrapper_host) = self.resolve_wrapper_host_or_fail(&acc, &inst, "launch") else {
            if spec_had_initial_otp {
                self.rollback_totp_claim(&acc.id);
            }
            return;
        };

        let res = if already_signed_in {
            let wire_spec = prepare_wire_spec(spec, &inst, &self.monitors);
            self.logs.info(
                "engine",
                format!(
                    "Instant launch: entering FFXI from live PlayOnline session for '{}'",
                    acc.name
                ),
            );
            match self
                .supervisor
                .send(&acc.id, HostCommand::StartGame(Box::new(wire_spec)))
            {
                Ok(()) => Ok(prev_ashita_bootstrapped),
                Err(SupervisorError::NotRunning(_)) => {
                    self.logs.info(
                        "engine",
                        format!(
                            "Pre-signed-in host for '{}' exited — falling back to cold launch",
                            acc.name
                        ),
                    );
                    already_signed_in = false;
                    let detached_dead = self.supervisor.detach_and_sign_out(&acc.id);
                    if let Some(s) = self.sessions.get_mut(&acc.id) {
                        s.signed_in = false;
                        s.parked = false;
                        s.pre_signing_in = false;
                        s.reattached = false;
                        s.lamp = AccountLamp::Ready;
                        s.status_text = "Ready".into();
                    }
                    let Some((_, _, cold_spec)) = self.build_launch_spec(idx, true, false) else {
                        return;
                    };
                    spec_had_initial_otp = cold_spec
                        .retail_auth
                        .as_ref()
                        .is_some_and(|a| a.initial_otp.is_some());
                    prestaged_bucket_key = self.prestaged_otp_bucket_key(&cold_spec, &acc.id);
                    self.supervisor.launch_with_host(
                        wrapper_host.as_deref(),
                        cold_spec,
                        &inst,
                        detached_mismatch || detached_dead,
                    )
                }
                Err(err) => Err(err),
            }
        } else if is_parked && acc.hook != HookLayer::Ashita4 {
            self.send_warm_or_cold_launch(
                &acc,
                &inst,
                wrapper_host.as_deref(),
                spec,
                detached_mismatch,
                false,
            )
            .map(|(used_ashita, reused_warm)| {
                is_parked = reused_warm;
                used_ashita
            })
        } else {
            let detached_old = detached_mismatch
                || (has_host && self.supervisor.detach_and_sign_out(&acc.id));
            self.supervisor
                .launch_with_host(wrapper_host.as_deref(), spec, &inst, detached_old)
        };

        let failed_spawn = res.is_err();
        let session = self.sessions.entry(acc.id.clone()).or_default();
        session.shutdown_requested = false;
        session.parked = false;
        session.signed_in = false;
        session.pre_signing_in = false;
        session.reattached = false;
        session.pending_start_after_signin = false;
        session.waiting_sqex_auth = false;
        match res {
            Ok(used_ashita_cli) => {
                session.bootstrapped_with_ashita = used_ashita_cli;
                session.attached_hook = Some((acc.hook, desired_windower_profile));
                session.host_wrapper = inst.wrapper;
                session.host_low_va_compat = desired_low_va_compat;
                session.deferred_sqex_otp_bucket_key = prestaged_bucket_key;
                session.totp_auth_in_flight = spec_had_initial_otp;
                session.launch_started_at = Some(Instant::now());
                session.launch_mode_tag = if already_signed_in {
                    "pre-signed-in"
                } else if is_parked && acc.hook != HookLayer::Ashita4 {
                    "warm-standby"
                } else {
                    "cold"
                };
                session.logged_d3d_milestone = false;
                session.lamp = AccountLamp::Working;
                session.status_text = if already_signed_in {
                    "Starting game".into()
                } else {
                    "Starting".into()
                };
                self.suspend_social_for_account(&acc.id);
            }
            Err(err) => {
                session.bootstrapped_with_ashita = false;
                session.attached_hook = None;
                session.deferred_sqex_otp_bucket_key = None;
                session.totp_auth_in_flight = false;
                session.lamp = AccountLamp::Error;
                session.status_text = "Host error".into();
                self.logs
                    .error("supervisor", format!("Launch '{}' failed: {err}", acc.name));
            }
        }
        if failed_spawn && spec_had_initial_otp {
            self.rollback_totp_claim(&acc.id);
        }
    }

    pub(super) fn request_launch_indices(&mut self, indices: Vec<usize>) {
        let mut ready_now = Vec::new();
        let mut wait_check: BTreeMap<String, (Vec<usize>, bool)> = BTreeMap::new();
        let mut gated: BTreeMap<String, Vec<usize>> = BTreeMap::new();

        for idx in indices {
            let Some(acc) = self.config.accounts.get(idx).cloned() else {
                continue;
            };
            if self
                .sessions
                .get(&acc.id)
                .is_some_and(LiveSession::is_live_game)
            {
                continue;
            }
            if self.is_hook_write_busy(acc.hook) {
                if !self.pending_hook_update_launches.contains(&idx) {
                    self.pending_hook_update_launches.push(idx);
                }
                let sess = self.sessions.entry(acc.id.clone()).or_default();
                sess.lamp = AccountLamp::Working;
                sess.pre_signing_in = false;
                sess.status_text = format!("Updating {}…", acc.hook.label());
                self.logs.info(
                    "tools",
                    format!(
                        "Queued '{}' until active {} update completes",
                        acc.name,
                        acc.hook.label()
                    ),
                );
                continue;
            }
            let gate = if acc.target.is_private() {
                PrelaunchUpdateGate::Ready
            } else {
                self.config
                    .installations
                    .iter()
                    .find(|i| i.id == acc.install_id)
                    .map(|inst| self.prelaunch_update_gate(inst))
                    .unwrap_or(PrelaunchUpdateGate::Ready)
            };
            match gate {
                PrelaunchUpdateGate::Ready => ready_now.push(idx),
                PrelaunchUpdateGate::WaitForInFlightCheck => {
                    wait_check
                        .entry(acc.install_id.clone())
                        .or_insert_with(|| (Vec::new(), false))
                        .0
                        .push(idx);
                }
                PrelaunchUpdateGate::StartCheckAndWait => {
                    let entry = wait_check
                        .entry(acc.install_id.clone())
                        .or_insert_with(|| (Vec::new(), true));
                    entry.0.push(idx);
                    entry.1 = true;
                }
                PrelaunchUpdateGate::NeedsUpdate => {
                    gated.entry(acc.install_id.clone()).or_default().push(idx);
                }
            }
        }

        for idx in ready_now {
            self.launch_index(idx);
        }

        for (inst_id, (queued, needs_probe)) in wait_check {
            if needs_probe
                && let Some(inst) = self
                    .config
                    .installations
                    .iter()
                    .find(|i| i.id == inst_id)
                    .cloned()
            {
                self.spawn_retail_update_check_for(inst);
            }
            let entry = self
                .pending_launch_after_check
                .entry(inst_id.clone())
                .or_insert_with(|| (Vec::new(), Instant::now()));
            for idx in queued {
                if !entry.0.contains(&idx) {
                    entry.0.push(idx);
                }
                if let Some(acc) = self.config.accounts.get(idx) {
                    let sess = self.sessions.entry(acc.id.clone()).or_default();
                    sess.lamp = AccountLamp::Working;
                    sess.pre_signing_in = false;
                    sess.status_text = "Checking for updates…".into();
                }
            }
            self.logs.info(
                "updater",
                format!(
                    "Waiting briefly for in-flight update check on '{inst_id}' before launching"
                ),
            );
        }

        for (inst_id, queued) in gated {
            self.start_retail_job(inst_id, queued, false);
        }
    }

    pub(super) fn record_maintenance_detected(&mut self, source: &str) {
        self.maintenance_detected_until = Some(Instant::now() + Duration::from_secs(10 * 60));
        if !self.pending_crash_relaunches.is_empty() {
            self.pending_crash_relaunches.clear();
            for c in &mut self.crashed {
                c.relaunch_in_secs = None;
            }
            self.logs.warn(
                "recovery",
                format!("Cancelled pending auto-relaunches due to maintenance ({source})"),
            );
        }
    }

    pub(super) fn is_maintenance_active_for_account(&self, account_id: &str) -> bool {
        let acc = self.config.accounts.iter().find(|a| a.id == account_id);
        if acc.is_some_and(|a| a.target.is_private()) {
            return false;
        }
        if self
            .maintenance_detected_until
            .is_some_and(|until| Instant::now() < until)
            || self.update_job.as_ref().is_some_and(|j| j.active)
        {
            return true;
        }
        acc.is_some_and(|acc| {
            self.install_update_status
                .get(&acc.install_id)
                .is_some_and(InstallUpdateStatus::needs_update)
        })
    }
}

