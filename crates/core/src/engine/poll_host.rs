use super::types::{AccountLamp, CrashedAccountView};
use super::Engine;
use super::launch_ops::{
    auto_relaunch_block_reason, network_disconnect_backoff_secs, reason_indicates_auth_refusal,
    reason_indicates_maintenance, reason_indicates_network_disconnect, record_account_playtime,
};
use super::types::TotpClaim;

use crate::discovery::LinuxCompositor;
use crate::pol::{PolSocialState, PolSocialStore};
use crate::supervisor::SessionEvent;
use crystal_ipc::{
    HostCommand, HostEvent, RuntimeStage, Telemetry,
};
use std::time::{Duration, Instant};


impl Engine {
    fn clear_host_totp_state(
        &mut self,
        account_id: &str,
        clear_queues: bool,
        freed_prestage_buckets: &mut Vec<String>,
        settled_totp_ids: &mut Vec<String>,
    ) {
        if clear_queues {
            self.pending_deferred_sqex_auth
                .retain(|(id, _)| id != account_id);
            self.pending_otp_resends
                .retain(|(id, _)| id != account_id);
        }
        if let Some(session) = self.sessions.get_mut(account_id) {
            if let Some(bucket) = session.deferred_sqex_otp_bucket_key.take() {
                freed_prestage_buckets.push(bucket);
            }
            session.waiting_sqex_auth = false;
            if std::mem::take(&mut session.totp_auth_in_flight) {
                settled_totp_ids.push(account_id.to_string());
            }
        }
    }

    pub(super) fn poll_host_events(&mut self, ui_visible: bool) -> bool {
        let mut changed = false;
        let mut auto_start_after_signin_ids: Vec<String> = Vec::new();
        let mut auto_roster_ids: Vec<String> = Vec::new();
        let mut top_up_warm_standby_installs: Vec<String> = Vec::new();
        let mut freed_prestage_buckets: Vec<String> = Vec::new();
        let mut settled_totp_ids: Vec<String> = Vec::new();
        let mut live_sessions_dirty = false;
        let mut discord_presence_dirty = false;

        while let Ok(SessionEvent {
            account_id,
            mut event,
        }) = self.evt_rx.try_recv()
        {
            let (acc_label, acc_install_id) = self
                .config
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .map(|a| (a.name.clone(), Some(a.install_id.clone())))
                .unwrap_or_else(|| (account_id.clone(), None));
            match &mut event {
                HostEvent::Hello {
                    supports_friend_roster: _,
                    supports_eco_policy,
                    pid,
                    wine_version,
                    reattach_port,
                    reattach_token,
                    start_time,
                } => {
                    let supports_eco_policy = *supports_eco_policy;
                    let pid = *pid;
                    let start_time = *start_time;
                    let reattach_port = *reattach_port;
                    let reattach_token = reattach_token.take();
                    changed = true;
                    let session = self.sessions.entry(account_id.clone()).or_default();
                    session.shutdown_requested = false;
                    session.external_live = false;
                    session.supports_eco_policy = supports_eco_policy;
                    session.host_pid = pid;
                    if start_time > 0 {
                        session.host_start_time = start_time;
                    }
                    if reattach_token.is_some() {
                        session.reattach_token = reattach_token;
                    }
                    if reattach_port.is_some() {
                        session.reattach_port = reattach_port;
                        if session.is_live_game()
                            || session.signed_in
                            || session.lamp == AccountLamp::SignedIn
                        {
                            live_sessions_dirty = true;
                        }
                    }
                    let reattached = session.reattached;
                    if !session.parked
                        && !matches!(session.lamp, AccountLamp::Game | AccountLamp::SignedIn)
                    {
                        session.lamp = AccountLamp::Working;
                        session.status_text = match wine_version.as_deref() {
                            Some(w) => format!("Wine {w} (pid {pid})"),
                            None => "Connected".into(),
                        };
                    }
                    if reattached && supports_eco_policy {
                        let _ = self.supervisor.send(
                            &account_id,
                            HostCommand::SetEcoPolicy(self.config.settings.eco_policy),
                        );
                        let _ = self.supervisor.send(
                            &account_id,
                            HostCommand::SetNativeFps {
                                mode: self.config.settings.native_fps,
                            },
                        );
                        let (mute_bg, block_pad) = self
                            .config
                            .accounts
                            .iter()
                            .find(|a| a.id == account_id)
                            .map(|a| {
                                (
                                    a.mute_in_background || self.config.settings.mute_bg_boxes,
                                    a.block_unfocused_pad,
                                )
                            })
                            .unwrap_or((self.config.settings.mute_bg_boxes, true));
                        let _ = self.supervisor.send(
                            &account_id,
                            HostCommand::SetMuteInBackground { enabled: mute_bg },
                        );
                        let _ = self.supervisor.send(
                            &account_id,
                            HostCommand::SetBlockUnfocusedPad { enabled: block_pad },
                        );
                    }
                    if let Some(ref inst_id) = acc_install_id {
                        if supports_eco_policy
                            && self.config.settings.warm_standby
                            && !top_up_warm_standby_installs.contains(inst_id)
                        {
                            top_up_warm_standby_installs.push(inst_id.clone());
                        }
                        // Wake any sibling pre-sign-ins held briefly for this cold anchor to connect
                        // (leave genuine multi-second TOTP window waits untouched).
                        let now = Instant::now();
                        let wake_horizon = now + Duration::from_millis(250);
                        for item in &mut self.pending_presigns {
                            if item.due > now
                                && item.due <= wake_horizon
                                && self
                                    .config
                                    .accounts
                                    .get(item.idx)
                                    .is_some_and(|a| a.install_id == *inst_id)
                            {
                                item.due = now;
                            }
                        }
                    }
                }
                HostEvent::Stage(stage) => {
                    changed = true;
                    match stage {
                        RuntimeStage::Parked => {
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = false;
                            if session.reattached {
                                self.logs.warn(
                                    format!("host::{account_id}"),
                                    "Ignored Parked transition on reattached session",
                                );
                            } else {
                                session.parked = true;
                                session.signed_in = false;
                                session.pre_signing_in = false;
                                session.pending_start_after_signin = false;
                                session.external_live = false;
                                session.lamp = AccountLamp::Ready;
                                session.status_text = "Ready".into();
                                self.clear_host_totp_state(
                                    &account_id,
                                    false,
                                    &mut freed_prestage_buckets,
                                    &mut settled_totp_ids,
                                );
                                if self.config.settings.warm_standby
                                    && let Some(ref inst_id) = acc_install_id
                                    && !top_up_warm_standby_installs.contains(inst_id)
                                {
                                    top_up_warm_standby_installs.push(inst_id.clone());
                                }
                            }
                        }
                        RuntimeStage::SignedIn => {
                            live_sessions_dirty = true;
                            discord_presence_dirty = true;
                            self.maintenance_detected_until = None;
                            self.clear_host_totp_state(
                                &account_id,
                                true,
                                &mut freed_prestage_buckets,
                                &mut settled_totp_ids,
                            );
                            let (elapsed, will_auto_start) = {
                                let session = self.sessions.entry(account_id.clone()).or_default();
                                session.needs_otp = false;
                                if let Some(t0) = session.launch_started_at.take() {
                                    self.logs.info(
                                        "timing",
                                        format!(
                                            "'{acc_label}' pre-sign-in ready in {:.2}s (instant play armed)",
                                            t0.elapsed().as_secs_f64()
                                        ),
                                    );
                                }
                                session.logged_d3d_milestone = false;
                                // Record playtime when returning from an FFXI session (Keep Signed In).
                                let elapsed = session
                                    .started_at
                                    .take()
                                    .map(|t| t.elapsed().as_secs())
                                    .unwrap_or(0);
                                session.started_unix = None;
                                session.started_clock = None;
                                session.telemetry = Telemetry::default();
                                session.parked = false;
                                session.signed_in = true;
                                session.pre_signing_in = false;
                                session.reattached = false;
                                session.external_live = false;
                                session.shutdown_requested = false;
                                session.consecutive_auth_failures = 0;
                                session.lamp = AccountLamp::SignedIn;
                                session.status_text = stage.label();
                                let will_auto_start = session.pending_start_after_signin;
                                if will_auto_start {
                                    session.pending_start_after_signin = false;
                                }
                                (elapsed, will_auto_start)
                            };
                            self.crashed.retain(|c| c.account_id != account_id);

                            if will_auto_start {
                                auto_start_after_signin_ids.push(account_id.clone());
                            } else {
                                auto_roster_ids.push(account_id.clone());
                                // Reopen PlayOnline Friends messaging when returning from FFXI
                                // (Keep Signed In) or finishing an idle PlayOnline pre-sign-in.
                                if let PolSocialState::InGameSuspended {
                                    account_id: ref sid,
                                    ref pol_id,
                                    ..
                                } = self.social_state
                                    && sid == &account_id
                                {
                                    self.social_state = PolSocialState::SignedIn {
                                        account_id: sid.clone(),
                                        pol_id: pol_id.clone(),
                                        updated_at: chrono::Local::now()
                                            .format("%H:%M:%S")
                                            .to_string(),
                                        endpoint_note: "Reopened after FFXI exit".into(),
                                    };
                                }
                            }

                            if elapsed > 0 {
                                record_account_playtime(
                                    &mut self.config,
                                    &self.data_dir,
                                    &account_id,
                                    elapsed,
                                );
                            }
                        }
                        RuntimeStage::InGame { .. } => {
                            live_sessions_dirty = true;
                            discord_presence_dirty = true;
                            self.maintenance_detected_until = None;
                            self.clear_host_totp_state(
                                &account_id,
                                true,
                                &mut freed_prestage_buckets,
                                &mut settled_totp_ids,
                            );
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = false;
                            if let Some(t0) = session.launch_started_at.take() {
                                self.logs.info(
                                    "timing",
                                    format!(
                                        "'{acc_label}' in game in {:.2}s end-to-end (mode={})",
                                        t0.elapsed().as_secs_f64(),
                                        session.launch_mode_tag
                                    ),
                                );
                            }
                            session.parked = false;
                            session.signed_in = false;
                            session.pre_signing_in = false;
                            session.pending_start_after_signin = false;
                            session.external_live = false;
                            session.last_pushed_focus = None;
                            session.consecutive_auth_failures = 0;
                            session.disconnect_backoff_streak = 0;
                            session.status_text = stage.label();
                            session.lamp = AccountLamp::Game;
                            if session.started_at.is_none() {
                                session.started_at = Some(Instant::now());
                                session.started_unix = Some(crate::util::unix_now_secs());
                                session.started_clock =
                                    Some(chrono::Local::now().format("%H:%M").to_string());
                            }
                            self.crashed.retain(|c| c.account_id != account_id);
                        }
                        RuntimeStage::Exited { code } => {
                            let code = *code;
                            live_sessions_dirty = true;
                            discord_presence_dirty = true;
                            self.clear_host_totp_state(
                                &account_id,
                                true,
                                &mut freed_prestage_buckets,
                                &mut settled_totp_ids,
                            );
                            let (elapsed, was_presign_only, error_reason) = {
                                let session = self.sessions.entry(account_id.clone()).or_default();
                                let prev_lamp = session.lamp;
                                let prev_status = session.status_text.clone();
                                let elapsed = session
                                    .started_at
                                    .take()
                                    .map(|t| t.elapsed().as_secs())
                                    .unwrap_or(0);
                                let was_shutdown = session.shutdown_requested;
                                let was_presign_only =
                                    session.pre_signing_in && !session.pending_start_after_signin;
                                let was_idle_host = session.parked || session.signed_in;
                                session.reset_to_ready();
                                session.shutdown_requested = false;
                                let error_reason = if code == 0 || was_shutdown || was_idle_host {
                                    None
                                } else {
                                    let reason =
                                        if prev_lamp == AccountLamp::Error && !prev_status.is_empty()
                                        {
                                            prev_status
                                        } else {
                                            format!("Exited ({code})")
                                        };
                                    session.lamp = AccountLamp::Error;
                                    session.status_text = reason.clone();
                                    Some(reason)
                                };
                                (elapsed, was_presign_only, error_reason)
                            };

                            // Reopen PlayOnline Friends messaging once this account's FFXI process exits.
                            if let PolSocialState::InGameSuspended {
                                account_id: ref sid,
                                ref pol_id,
                                ..
                            } = self.social_state
                                && sid == &account_id
                            {
                                self.social_state = PolSocialState::SignedIn {
                                    account_id: sid.clone(),
                                    pol_id: pol_id.clone(),
                                    updated_at: chrono::Local::now().format("%H:%M:%S").to_string(),
                                    endpoint_note: "Reopened after FFXI exit".into(),
                                };
                            }

                            if elapsed > 0 {
                                record_account_playtime(
                                    &mut self.config,
                                    &self.data_dir,
                                    &account_id,
                                    elapsed,
                                );
                            }

                            if let Some(reason) = error_reason {
                                if reason_indicates_auth_refusal(&reason) {
                                    let streak = {
                                        let session =
                                            self.sessions.entry(account_id.clone()).or_default();
                                        session.consecutive_auth_failures =
                                            session.consecutive_auth_failures.saturating_add(1);
                                        session.consecutive_auth_failures
                                    };
                                    if streak >= 2 {
                                        self.logs.warn(
                                            "auth",
                                            format!(
                                                "{streak} consecutive PlayOnline auth failures for '{acc_label}' — double-check password/OTP before retrying to avoid temporary Square Enix lockout"
                                            ),
                                        );
                                    }
                                }
                                if reason_indicates_maintenance(&reason) {
                                    self.record_maintenance_detected(&reason);
                                }
                                // Never promote a background pre-sign-in failure into a full FFXI
                                // crash auto-relaunch.
                                if !was_presign_only {
                                    let maintenance_active =
                                        self.is_maintenance_active_for_account(&account_id);
                                    let is_net_disconnect =
                                        reason_indicates_network_disconnect(&reason);
                                    let mut scheduled_delay: Option<u64> = None;
                                    if self.config.settings.auto_relaunch_crashes {
                                        if let Some(block_reason) =
                                            auto_relaunch_block_reason(&reason, maintenance_active)
                                        {
                                            self.logs.warn(
                                                "recovery",
                                                format!(
                                                    "Blocked auto-relaunch for '{acc_label}': {block_reason}"
                                                ),
                                            );
                                        } else {
                                            let now = Instant::now();
                                            let (window_secs, max_attempts) = if is_net_disconnect {
                                                (45 * 60, 6usize)
                                            } else {
                                                (30 * 60, 3usize)
                                            };
                                            let session = self
                                                .sessions
                                                .entry(account_id.clone())
                                                .or_default();
                                            session.auto_relaunch_times.retain(|t| {
                                                now.duration_since(*t).as_secs() < window_secs
                                            });
                                            if session.auto_relaunch_times.len() < max_attempts {
                                                let delay_secs = if is_net_disconnect {
                                                    let d = network_disconnect_backoff_secs(
                                                        session.disconnect_backoff_streak,
                                                    );
                                                    session.disconnect_backoff_streak = session
                                                        .disconnect_backoff_streak
                                                        .saturating_add(1);
                                                    d
                                                } else {
                                                    5
                                                };
                                                self.pending_crash_relaunches.insert(
                                                    account_id.clone(),
                                                    now + Duration::from_secs(delay_secs),
                                                );
                                                scheduled_delay = Some(delay_secs);
                                                let kind = if is_net_disconnect {
                                                    "network disconnect"
                                                } else {
                                                    "unexpected exit"
                                                };
                                                self.logs.warn(
                                                    "recovery",
                                                    format!(
                                                        "Scheduled auto-relaunch for '{acc_label}' in {delay_secs}s after {kind}"
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    if self.config.settings.offer_relaunch
                                        || scheduled_delay.is_some()
                                    {
                                        self.crashed.retain(|c| c.account_id != account_id);
                                        self.crashed.push(CrashedAccountView {
                                            account_id: account_id.clone(),
                                            display_name: acc_label.clone(),
                                            reason,
                                            relaunch_in_secs: scheduled_delay,
                                        });
                                    }
                                }
                            }
                        }
                        RuntimeStage::Disconnected => {
                            self.clear_host_totp_state(
                                &account_id,
                                true,
                                &mut freed_prestage_buckets,
                                &mut settled_totp_ids,
                            );
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = false;
                            session.launch_started_at = None;
                            session.logged_d3d_milestone = false;
                            let was_idle_or_presign = session.signed_in
                                || (session.pre_signing_in && !session.pending_start_after_signin);
                            session.parked = false;
                            session.signed_in = false;
                            session.pre_signing_in = false;
                            session.pending_start_after_signin = false;
                            session.attached_hook = None;
                            if was_idle_or_presign {
                                session.status_text = "Ready".into();
                                session.lamp = AccountLamp::Ready;
                            } else {
                                session.status_text = stage.label();
                                session.lamp = AccountLamp::Error;
                            }
                        }
                        _ => {
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = false;
                            if let Some(t0) = session.launch_started_at {
                                let milestone = match stage {
                                    RuntimeStage::Authenticating => {
                                        Some("Authenticating".to_string())
                                    }
                                    RuntimeStage::WaitingTotpWindow => {
                                        Some("Waiting for OTP window".to_string())
                                    }
                                    RuntimeStage::LoadingGame => Some("Loading FFXI".to_string()),
                                    RuntimeStage::Lobby => Some("Lobby / GameStart".to_string()),
                                    RuntimeStage::Characters { slot, total } => {
                                        Some(format!("Character select ({slot}/{total})"))
                                    }
                                    RuntimeStage::Confirm => {
                                        Some("Confirm character".to_string())
                                    }
                                    _ => None,
                                };
                                if let Some(label) = milestone {
                                    self.logs.info(
                                        "timing",
                                        format!(
                                            "'{acc_label}' {label} (+{:.2}s)",
                                            t0.elapsed().as_secs_f64()
                                        ),
                                    );
                                }
                            }
                            if matches!(
                                stage,
                                RuntimeStage::LoadingGame
                                    | RuntimeStage::Lobby
                                    | RuntimeStage::Characters { .. }
                                    | RuntimeStage::Confirm
                            ) && std::mem::take(&mut session.totp_auth_in_flight)
                            {
                                settled_totp_ids.push(account_id.clone());
                            }
                            if matches!(
                                stage,
                                RuntimeStage::LoadingGame | RuntimeStage::Lobby
                            ) {
                                live_sessions_dirty = true;
                            }
                            session.parked = false;
                            if matches!(stage, RuntimeStage::SigningOut) {
                                live_sessions_dirty = true;
                                session.signed_in = false;
                                session.pre_signing_in = false;
                                session.pending_start_after_signin = false;
                                session.launch_started_at = None;
                                let keep_game_lamp =
                                    session.shutdown_requested && session.lamp == AccountLamp::Game;
                                if keep_game_lamp {
                                    // Keep AccountLamp::Game so the rail row keeps its Force stop button
                                    // clickable while graceful WM_CLOSE / 3.5s watchdog completes.
                                    session.status_text = "Shutting down…".into();
                                }
                                self.clear_host_totp_state(
                                    &account_id,
                                    true,
                                    &mut freed_prestage_buckets,
                                    &mut settled_totp_ids,
                                );
                                if keep_game_lamp {
                                    continue;
                                }
                                if let Some(session) = self.sessions.get_mut(&account_id) {
                                    session.status_text = stage.label();
                                    session.lamp = AccountLamp::Working;
                                }
                                continue;
                            }
                            session.status_text = stage.label();
                            session.lamp = AccountLamp::Working;
                        }
                    }
                }
                HostEvent::NeedOtp => {
                    // Drop stale in-flight events after cancellation, shutdown, or account removal.
                    let active_account = self.config.accounts.iter().any(|a| a.id == account_id)
                        && self.supervisor.has_host(&account_id)
                        && !self
                            .sessions
                            .get(&account_id)
                            .is_some_and(|s| s.shutdown_requested);
                    if !active_account {
                        continue;
                    }
                    changed = true;
                    // Auto-submit RFC 6238 TOTP if saved in Vault, preserving FIFO behind any
                    // earlier NeedOtp waiter in the same OTP bucket (avoids POL-5311 & starvation).
                    let bucket = self.account_otp_bucket_key(&account_id);
                    let has_totp = self
                        .vault
                        .get(&account_id)
                        .and_then(|c| c.totp_secret.as_deref())
                        .is_some_and(|s| !s.trim().is_empty());
                    let claim = if !has_totp {
                        TotpClaim::Unavailable
                    } else if self.has_earlier_in_bucket(
                        &self.pending_otp_resends,
                        &bucket,
                        &account_id,
                    ) {
                        TotpClaim::WaitNextWindow {
                            wait_ms: self.next_totp_wait_ms_now(),
                        }
                    } else {
                        self.claim_fresh_totp_for_account(&account_id)
                    };
                    let was_in_flight = {
                        let session = self.sessions.entry(account_id.clone()).or_default();
                        std::mem::take(&mut session.totp_auth_in_flight)
                    };
                    match claim {
                        TotpClaim::Ready(code) => {
                            self.pending_otp_resends.retain(|(id, _)| id != &account_id);
                            if self
                                .supervisor
                                .send(&account_id, HostCommand::SubmitOtp { code })
                                .is_ok()
                            {
                                let session = self.sessions.entry(account_id.clone()).or_default();
                                session.needs_otp = false;
                                session.totp_auth_in_flight = true;
                                session.lamp = AccountLamp::Working;
                                session.status_text = "Auto-OTP sent".into();
                                self.logs
                                    .info("vault", format!("Auto-submitted TOTP for '{account_id}'"));
                            } else {
                                self.handle_totp_send_failure(
                                    &account_id,
                                    true,
                                    None,
                                    Instant::now(),
                                );
                                if was_in_flight {
                                    settled_totp_ids.push(account_id.clone());
                                }
                            }
                        }
                        TotpClaim::WaitNextWindow { wait_ms } => {
                            let wait_secs = wait_ms.div_ceil(1_000).max(1);
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = false;
                            session.lamp = AccountLamp::Working;
                            session.status_text = format!("Next OTP in {wait_secs}s");
                            let due = Instant::now() + Duration::from_millis(wait_ms);
                            if let Some((_, existing_due)) = self
                                .pending_otp_resends
                                .iter_mut()
                                .find(|(id, _)| id == &account_id)
                            {
                                *existing_due = due;
                            } else {
                                self.pending_otp_resends.push((account_id.clone(), due));
                            }
                            self.logs.info(
                                "vault",
                                format!(
                                    "Waiting {wait_secs}s for fresh TOTP window on '{account_id}' to avoid POL-5311"
                                ),
                            );
                            if was_in_flight {
                                settled_totp_ids.push(account_id.clone());
                            }
                        }
                        TotpClaim::Unavailable => {
                            let session = self.sessions.entry(account_id.clone()).or_default();
                            session.needs_otp = true;
                            session.lamp = AccountLamp::Code;
                            session.status_text = "One-time code".into();
                            if was_in_flight {
                                settled_totp_ids.push(account_id.clone());
                            }
                        }
                    }
                }
                HostEvent::ReadyForSqexAuth => {
                    let active_prestaged = self.config.accounts.iter().any(|a| a.id == account_id)
                        && self.supervisor.has_host(&account_id)
                        && self.sessions.get(&account_id).is_some_and(|s| {
                            !s.shutdown_requested && s.deferred_sqex_otp_bucket_key.is_some()
                        });
                    if !active_prestaged {
                        continue;
                    }
                    changed |= self.try_submit_deferred_sqex_auth(
                        &account_id,
                        &acc_label,
                        Instant::now(),
                        true,
                    );
                }
                HostEvent::SiblingSpawnResult {
                    request_id,
                    ok,
                    pid,
                    error,
                } => {
                    if *ok {
                        self.logs.push(
                            crystal_ipc::LogLevel::Debug,
                            "supervisor",
                            format!(
                                "Anchor '{acc_label}' sibling spawn #{request_id} succeeded (win32 pid {:?})",
                                pid
                            ),
                        );
                    } else {
                        self.logs.warn(
                            "supervisor",
                            format!(
                                "Anchor '{acc_label}' sibling spawn #{request_id} failed: {}",
                                error.as_deref().unwrap_or("unknown error")
                            ),
                        );
                    }
                }
                HostEvent::FriendRoster {
                    entries,
                    own_status,
                } => {
                    let entries = entries.take();
                    let own_status = own_status.take();
                    changed = true;
                    if self.social_account_id.as_deref() == Some(account_id.as_str()) {
                        self.social_store.apply_host_roster(entries, own_status);
                        self.save_social_store();
                    } else {
                        let mut store =
                            PolSocialStore::load_or_default(&self.data_dir, &account_id);
                        store.apply_host_roster(entries, own_status);
                        let _ = store.save(&self.data_dir, &account_id);
                    }
                }
                HostEvent::Telemetry(t) => {
                    let prev = {
                        let session = self.sessions.entry(account_id.clone()).or_default();
                        let prev = session.telemetry.clone();
                        session.telemetry = t.clone();
                        prev
                    };
                    let first_frame = prev.frame_count == 0 && t.frame_count > 0;
                    let state_changed = prev.focused != t.focused
                        || prev.window_hidden != t.window_hidden
                        || prev.gpu_draw_skipped != t.gpu_draw_skipped
                        || prev.eco_state != t.eco_state
                        || prev.audio_muted != t.audio_muted
                        || prev.cpu_skip_active != t.cpu_skip_active
                        || prev.asset_pool_mib != t.asset_pool_mib
                        || prev.asset_pool_verified != t.asset_pool_verified;
                    let metrics_changed_visible = ui_visible
                        && ((prev.fps.round() as u32) != (t.fps.round() as u32)
                            || (prev.draw_fps * 10.0).round() as u32
                                != (t.draw_fps * 10.0).round() as u32
                            || (prev.cpu_percent * 10.0).round() as u32
                                != (t.cpu_percent * 10.0).round() as u32
                            || prev.ram_mb != t.ram_mb);
                    if first_frame || state_changed || metrics_changed_visible {
                        changed = true;
                    }
                    self.remember_live_window_rect_from_telemetry(&account_id, t);
                }
                HostEvent::FatalError { message } => {
                    changed = true;
                    self.clear_host_totp_state(
                        &account_id,
                        true,
                        &mut freed_prestage_buckets,
                        &mut settled_totp_ids,
                    );
                    let is_maint = reason_indicates_maintenance(message);
                    {
                        let session = self.sessions.entry(account_id.clone()).or_default();
                        session.launch_started_at = None;
                        session.logged_d3d_milestone = false;
                        session.lamp = AccountLamp::Error;
                        session.status_text = message.clone();
                    }
                    if is_maint {
                        self.record_maintenance_detected(message);
                    }
                }
                HostEvent::CrashNotice { summary, .. } => {
                    changed = true;
                    self.clear_host_totp_state(
                        &account_id,
                        true,
                        &mut freed_prestage_buckets,
                        &mut settled_totp_ids,
                    );
                    let session = self.sessions.entry(account_id.clone()).or_default();
                    session.launch_started_at = None;
                    session.logged_d3d_milestone = false;
                    session.lamp = AccountLamp::Error;
                    session.status_text = format!("Crashed: {summary}");
                }
                HostEvent::Log {
                    target, message, ..
                } => {
                    changed = true;
                    let session = self.sessions.entry(account_id.clone()).or_default();
                    if target == "d3d8"
                        && !session.logged_d3d_milestone
                        && message.starts_with("D3D8 CreateDevice active")
                    {
                        session.logged_d3d_milestone = true;
                        if let Some(t0) = session.launch_started_at {
                            self.logs.info(
                                "timing",
                                format!(
                                    "'{acc_label}' D3D8 window live (+{:.2}s)",
                                    t0.elapsed().as_secs_f64()
                                ),
                            );
                        }
                        if self
                            .linux_compositor
                            .is_some_and(LinuxCompositor::is_tiling_wayland)
                            && self.config.settings.restore_windows_on_launch
                            && let Some(acc_idx) =
                                self.config.accounts.iter().position(|a| a.id == account_id)
                        {
                            let acc = &self.config.accounts[acc_idx];
                            if acc.virtual_config.window_pos.is_some()
                                || self.config.settings.layout_monitor.is_some()
                            {
                                self.pending_wayland_arranges.retain(|&(i, _)| i != acc_idx);
                                self.pending_wayland_arranges
                                    .push((acc_idx, Instant::now() + Duration::from_millis(350)));
                            }
                        }
                    }
                }
            }
        }
        if live_sessions_dirty {
            self.sync_live_sessions_file();
            self.sync_hotkey_tracked_games();
        }
        #[cfg(not(test))]
        if discord_presence_dirty && self.config.settings.discord_rpc {
            self.sync_discord_presence();
        }
        #[cfg(test)]
        let _ = discord_presence_dirty;
        let wake_now = Instant::now();
        for bucket in freed_prestage_buckets {
            self.wake_next_deferred_totp_for_bucket(&bucket, wake_now);
        }
        for id in settled_totp_ids {
            self.wake_in_flight_totp_waiters(&id, wake_now);
        }
        for inst_id in top_up_warm_standby_installs {
            if self.config.settings.warm_standby {
                self.maybe_park_warm_standby_for_install(&inst_id);
            }
        }
        for acc_id in auto_roster_ids {
            let _ = self.supervisor.send(&acc_id, HostCommand::ReadFriendRoster);
        }
        for id in auto_start_after_signin_ids {
            if let Some(idx) = self.config.accounts.iter().position(|a| a.id == id) {
                self.launch_index(idx);
            }
        }
        changed
    }

}
