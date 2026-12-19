use super::types::{AccountLamp, LiveSessionRecord};
use super::Engine;
use crate::config::{AccountProfile, Installation, LauncherConfig};
use crate::discovery::{
    close_live_ffxi_window_for_account, has_live_ffxi_window_for_account,
    MonitorInfo,
};
#[cfg(not(target_os = "windows"))]
use crate::runner;
use crate::supervisor::{ReattachTarget, SupervisorError};
use crystal_ipc::{HostCommand, LaunchSpec};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Instant;

const PRESIGN_SYN_SPACING_MS: u64 = 75;


impl Engine {
    /// Send `HostCommand::Launch` to a live warm-standby host, or cleanly detach and fall back to
    /// a cold `Supervisor::launch_with_host` spawn if the standby host exited (`NotRunning`).
    /// Returns `Ok((used_ashita_cli, reused_warm_standby))`.
    pub(super) fn send_warm_or_cold_launch(
        &mut self,
        acc: &AccountProfile,
        inst: &Installation,
        wrapper_host: Option<&Path>,
        spec: LaunchSpec,
        detached_prior: bool,
        is_presign: bool,
    ) -> Result<(bool, bool), SupervisorError> {
        let wire_spec = prepare_wire_spec(spec.clone(), inst, &self.monitors);
        self.logs.info(
            "engine",
            if is_presign {
                format!("Pre-signing in '{}' on warm standby host", acc.name)
            } else {
                format!(
                    "Launching '{}' on warm standby host (0ms process spawn)",
                    acc.name
                )
            },
        );
        match self
            .supervisor
            .send(&acc.id, HostCommand::Launch(Box::new(wire_spec)))
        {
            Ok(()) => Ok((false, true)),
            Err(SupervisorError::NotRunning(_)) => {
                self.logs.info(
                    "engine",
                    format!(
                        "Warm standby host for '{}' exited — falling back to cold {}",
                        acc.name,
                        if is_presign { "pre-sign-in" } else { "launch" }
                    ),
                );
                let detached_dead = self.supervisor.detach_and_sign_out(&acc.id);
                self.supervisor
                    .launch_with_host(wrapper_host, spec, inst, detached_prior || detached_dead)
                    .map(|used_ashita| (used_ashita, false))
            }
            Err(err) => Err(err),
        }
    }

    /// Broadcast a `HostCommand` to every live host that supports modern eco policy commands
    /// (skipping older reattached hosts until `Hello { supports_eco_policy: true }`).
    /// Returns the number of active hosts that accepted the command.
    pub(super) fn broadcast_eco_command(
        &self,
        mut make_cmd: impl FnMut(&AccountProfile) -> HostCommand,
    ) -> usize {
        let mut sent = 0usize;
        for acc in &self.config.accounts {
            if self.supervisor.has_host(&acc.id)
                && self
                    .sessions
                    .get(&acc.id)
                    .is_none_or(|s| s.supports_eco_policy)
                && self.supervisor.send(&acc.id, make_cmd(acc)).is_ok()
            {
                sent += 1;
            }
        }
        sent
    }

    pub(super) fn shutdown_index(&mut self, idx: usize) {
        let Some(acc) = self.config.accounts.get(idx).cloned() else {
            return;
        };
        let mut was_queued = self.cancel_pending_totp_queues(idx, &acc.id)
            || self.cancel_pending_lsb_launch(&acc.id);
        let mut removed_deferred_launch = false;
        self.pending_launch_after_check.retain(|_, (queued, _)| {
            let before = queued.len();
            queued.retain(|&i| i != idx);
            if queued.len() < before {
                removed_deferred_launch = true;
            }
            !queued.is_empty()
        });
        self.pending_launch_after_update.retain(|_, queued| {
            let before = queued.len();
            queued.retain(|&i| i != idx);
            if queued.len() < before {
                removed_deferred_launch = true;
            }
            !queued.is_empty()
        });
        let before_hooks = self.pending_hook_update_launches.len();
        self.pending_hook_update_launches.retain(|&i| i != idx);
        if self.pending_hook_update_launches.len() < before_hooks {
            removed_deferred_launch = true;
        }
        was_queued |= removed_deferred_launch;
        let (freed_bucket, was_in_flight) = self
            .sessions
            .get(&acc.id)
            .map(|s| (s.deferred_sqex_otp_bucket_key.clone(), s.totp_auth_in_flight))
            .unwrap_or((None, false));
        let is_live = self.supervisor.has_host(&acc.id)
            || self.sessions.get(&acc.id).is_some_and(|s| {
                matches!(
                    s.lamp,
                    AccountLamp::Game | AccountLamp::Working | AccountLamp::Code
                ) || s.external_live
            });
        if !is_live && !was_queued {
            return;
        }
        if !self.supervisor.has_host(&acc.id)
            && !self.sessions.get(&acc.id).is_some_and(|s| s.external_live)
        {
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
            self.logs.info(
                "engine",
                format!("Cancelled queued launch for '{}'", acc.name),
            );
            return;
        }
        let already_shutting_down = self
            .sessions
            .get(&acc.id)
            .is_some_and(|s| s.shutdown_requested);
        let force_now = self.config.settings.close_games_instantly || already_shutting_down;

        if !self.supervisor.has_host(&acc.id)
            && self.sessions.get(&acc.id).is_some_and(|s| s.external_live)
        {
            let closed = close_live_ffxi_window_for_account(
                self.linux_compositor,
                &acc.name,
                force_now,
            );
            if force_now || !closed {
                if let Some(s) = self.sessions.get_mut(&acc.id) {
                    s.external_live = false;
                    s.shutdown_requested = false;
                    s.reattach_port = None;
                    s.lamp = AccountLamp::Ready;
                    s.status_text = "Ready".into();
                    s.started_at = None;
                    s.started_clock = None;
                }
                self.logs.info(
                    "engine",
                    if closed {
                        format!("Force-stopped detected FFXI window for '{}'", acc.name)
                    } else {
                        format!("Detected FFXI window for '{}' is already closed", acc.name)
                    },
                );
            } else {
                if let Some(s) = self.sessions.get_mut(&acc.id) {
                    s.shutdown_requested = true;
                    s.status_text = "Shutting down…".into();
                }
                self.logs.info(
                    "engine",
                    format!(
                        "Closing detected FFXI window for '{}' (click Force stop to kill immediately)",
                        acc.name
                    ),
                );
            }
            self.sync_live_sessions_file();
            return;
        }

        let cmd = if force_now {
            HostCommand::ForceTerminate
        } else {
            HostCommand::Shutdown
        };
        let sent_ok = self.supervisor.send(&acc.id, cmd).is_ok();
        if !sent_ok {
            let _ =
                close_live_ffxi_window_for_account(self.linux_compositor, &acc.name, force_now);
        }
        if let Some(s) = self.sessions.get_mut(&acc.id) {
            s.shutdown_requested = true;
            s.reattach_port = None;
            s.reattach_token = None;
            s.deferred_sqex_otp_bucket_key = None;
            s.waiting_sqex_auth = false;
            s.totp_auth_in_flight = false;
            if force_now || !sent_ok || s.lamp != AccountLamp::Game {
                s.parked = false;
                s.signed_in = false;
                s.pre_signing_in = false;
                s.pending_start_after_signin = false;
                s.needs_otp = false;
                s.lamp = AccountLamp::Ready;
                s.status_text = "Ready".into();
            } else {
                s.status_text = "Shutting down…".into();
            }
        }
        let now = Instant::now();
        if let Some(bucket) = freed_bucket {
            self.wake_next_deferred_totp_for_bucket(&bucket, now);
        }
        if was_in_flight {
            self.wake_in_flight_totp_waiters(&acc.id, now);
        }
        self.sync_live_sessions_file();
    }

    pub(super) fn live_sessions_path(&self) -> PathBuf {
        self.data_dir.join("live_sessions.json")
    }

    pub(super) fn sync_live_sessions_file(&self) {
        let records: Vec<LiveSessionRecord> = self
            .sessions
            .iter()
            .filter_map(|(acc_id, s)| {
                let is_signed_in = s.signed_in || s.lamp == AccountLamp::SignedIn;
                if (!s.is_live_game() && !is_signed_in) || s.shutdown_requested {
                    return None;
                }
                let port = s.reattach_port?;
                let (reattach_token, fallback_token) = if let Some(ref rtok) = s.reattach_token {
                    (Some(rtok.clone()), String::new())
                } else {
                    (None, self.supervisor.session_token_hex(acc_id)?)
                };
                Some(LiveSessionRecord {
                    account_id: acc_id.clone(),
                    reattach_port: port,
                    token_hex: fallback_token,
                    reattach_token,
                    pid: s.host_pid,
                    start_time: s.host_start_time,
                    bootstrapped_with_ashita: s.bootstrapped_with_ashita,
                    attached_hook: s.attached_hook.clone(),
                    host_wrapper: s.host_wrapper,
                    host_low_va_compat: s.host_low_va_compat,
                    started_clock: s.started_clock.clone(),
                    signed_in: is_signed_in && !s.is_live_game(),
                })
            })
            .collect();
        let path = self.live_sessions_path();
        if records.is_empty() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        if let Ok(json) = serde_json::to_vec_pretty(&records) {
            let _ = crate::util::write_private_atomic(&path, &json);
        }
    }

    /// Reattach to any live `pol.exe` hosts left running from a previous Crystal Launcher session,
    /// and detect unmanaged live FFXI windows so background pre-sign-in never kicks an active player.
    pub(super) fn reattach_live_sessions(&mut self) {
        let path = self.live_sessions_path();
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(records) = serde_json::from_slice::<Vec<LiveSessionRecord>>(&bytes)
        {
            for rec in records {
                let Some(acc) = self
                    .config
                    .accounts
                    .iter()
                    .find(|a| a.id == rec.account_id)
                    .cloned()
                else {
                    continue;
                };
                let auth_token = rec
                    .reattach_token
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&rec.token_hex);
                if auth_token.is_empty() {
                    continue;
                }
                let inst = self
                    .config
                    .installations
                    .iter()
                    .find(|i| i.id == acc.install_id);
                let target = ReattachTarget {
                    account_id: rec.account_id.clone(),
                    display_name: &acc.name,
                    reattach_port: rec.reattach_port,
                    token_hex: auth_token,
                    expected_pid: rec.pid,
                    expected_start_time: rec.start_time,
                    install: inst,
                    bootstrapped_with_ashita: rec.bootstrapped_with_ashita,
                    host_wrapper: rec.host_wrapper,
                };
                if self.supervisor.reattach(target).is_ok() {
                    let sess = self.sessions.entry(rec.account_id).or_default();
                    sess.bootstrapped_with_ashita = rec.bootstrapped_with_ashita;
                    sess.attached_hook = rec.attached_hook;
                    sess.host_wrapper = rec.host_wrapper;
                    sess.host_low_va_compat = rec.host_low_va_compat;
                    sess.reattach_port = Some(rec.reattach_port);
                    sess.reattach_token = Some(auth_token.to_string());
                    sess.host_pid = rec.pid;
                    sess.host_start_time = rec.start_time;
                    sess.reattached = true;
                    // Wait for `HostEvent::Hello { supports_eco_policy, .. }` before pushing newer
                    // `SetEcoPolicy` / `SetMuteInBackground` frames so older live `pol.exe` hosts
                    // don't disconnect on unrecognized JSON command variants.
                    sess.supports_eco_policy = false;
                    sess.external_live = false;
                    sess.last_pushed_focus = None;
                    if rec.signed_in {
                        sess.lamp = AccountLamp::SignedIn;
                        sess.signed_in = true;
                        sess.status_text = "Signed in".into();
                        sess.started_at = None;
                        sess.started_clock = None;
                    } else {
                        sess.lamp = AccountLamp::Game;
                        sess.status_text = "In game".into();
                        sess.started_at = Some(Instant::now());
                        sess.started_clock = rec
                            .started_clock
                            .or_else(|| Some(chrono::Local::now().format("%H:%M").to_string()));
                        let _ = self.supervisor.send(&acc.id, HostCommand::SetEcoMode(acc.eco));
                        self.suspend_social_for_account(&acc.id);
                    }
                }
            }
            self.sync_live_sessions_file();
        }

        // Layer 2 safety net: detect any already-open FFXI window matching a configured account
        // name (e.g. launched externally or by a pre-reattach host) so auto pre-sign-in won't
        // log in a second time and disconnect the live character.
        let comp = self.linux_compositor;
        for acc in self.config.accounts.clone() {
            if self.supervisor.has_host(&acc.id) {
                continue;
            }
            if has_live_ffxi_window_for_account(comp, &acc.name) {
                let sess = self.sessions.entry(acc.id.clone()).or_default();
                sess.lamp = AccountLamp::Game;
                sess.status_text = "In game (detected)".into();
                sess.external_live = true;
                sess.started_at = Some(Instant::now());
                sess.started_unix = Some(crate::util::unix_now_secs());
                sess.started_clock = Some(chrono::Local::now().format("%H:%M").to_string());
                self.logs.info(
                    "engine",
                    format!(
                        "Detected live FFXI window for '{}' — skipping pre-sign-in to protect active session",
                        acc.name
                    ),
                );
            }
        }
    }

}


#[cfg(not(target_os = "windows"))]
pub(super) fn prepare_wire_spec(
    mut spec: LaunchSpec,
    inst: &Installation,
    monitors: &[MonitorInfo],
) -> LaunchSpec {
    runner::prepare_spec_for_wine_with_monitors(&mut spec, inst, Some(monitors));
    spec
}

#[cfg(target_os = "windows")]
pub(super) fn prepare_wire_spec(
    spec: LaunchSpec,
    _inst: &Installation,
    _monitors: &[MonitorInfo],
) -> LaunchSpec {
    spec
}

pub(super) fn record_account_playtime(
    config: &mut LauncherConfig,
    data_dir: &Path,
    account_id: &str,
    elapsed: u64,
) {
    if !config.settings.record_playtime {
        return;
    }
    let now_stamp = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    if let Some(acc) = config.accounts.iter_mut().find(|a| a.id == account_id) {
        acc.playtime_secs = acc.playtime_secs.saturating_add(elapsed);
        acc.sessions_count = acc.sessions_count.saturating_add(1);
        acc.last_played = Some(now_stamp);
    }
    let _ = config.save(data_dir);
}

pub(super) fn resolve_hook_dll_path(raw: Option<&str>, dll_name: &str) -> Option<PathBuf> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_file()
        && p.file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(dll_name))
    {
        return Some(p.to_path_buf());
    }
    let dll_os = std::ffi::OsStr::new(dll_name);
    if p.is_dir() {
        let found = crate::util::join_case_insensitive(p, dll_os);
        if found.is_file() {
            return Some(found);
        }
    }
    if let Some(parent) = p.parent() {
        let found = crate::util::join_case_insensitive(parent, dll_os);
        if found.is_file() {
            return Some(found);
        }
    }
    None
}

pub(super) fn extract_pol_error_codes(text: &str) -> Vec<u32> {
    let bytes = text.as_bytes();
    let mut codes = Vec::new();
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if bytes[i].eq_ignore_ascii_case(&b'p')
            && bytes[i + 1].eq_ignore_ascii_case(&b'o')
            && bytes[i + 2].eq_ignore_ascii_case(&b'l')
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
        {
            let mut j = i + 4;
            let mut val = 0u32;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                val = val
                    .saturating_mul(10)
                    .saturating_add(u32::from(bytes[j] - b'0'));
                j += 1;
            }
            codes.push(val);
            i = j;
        } else {
            i += 1;
        }
    }
    codes
}

pub(super) fn reason_indicates_maintenance(reason: &str) -> bool {
    if reason.to_ascii_lowercase().contains("maintenance") {
        return true;
    }
    extract_pol_error_codes(reason)
        .into_iter()
        .any(|c| c == 1037 || (1152..=1186).contains(&c))
}

/// Returns `Some(block_reason)` when automatic crash relaunch must be suppressed to honor
/// "Never during maintenance" and prevent Square Enix authentication lockouts.
pub(super) fn auto_relaunch_block_reason(
    reason: &str,
    maintenance_active: bool,
) -> Option<&'static str> {
    if maintenance_active || reason_indicates_maintenance(reason) {
        return Some("PlayOnline maintenance detected");
    }
    for code in extract_pol_error_codes(reason) {
        if matches!(
            code,
            202..=205 | 221..=252 | 1039 | 5311..=5365
        ) {
            return Some("authentication or account lockout error detected");
        }
    }
    None
}

/// True when `reason` reports a PlayOnline / Square Enix password or OTP refusal that counts
/// toward Square Enix's temporary account lockout threshold.
pub(super) fn reason_indicates_auth_refusal(reason: &str) -> bool {
    extract_pol_error_codes(reason)
        .into_iter()
        .any(|c| matches!(c, 202..=204 | 221..=252 | 5311 | 5312))
}

/// True when `reason` indicates an in-game or PlayOnline network disconnect (`FFXI-4001`,
/// `FFXI-3001`, `POL-0011`, R0 drop, connection timeout) that should reconnect with backoff.
pub(super) fn reason_indicates_network_disconnect(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    if [
        "ffxi-4001",
        "ffxi-3001",
        "ffxi-3305",
        "ffxi-3322",
        "disconnected",
        "connection lost",
        "session ended during gameplay",
        "timed out",
        "unreachable",
        "failed to connect",
        "connection reset",
        "network error",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return true;
    }
    extract_pol_error_codes(reason)
        .into_iter()
        .any(|c| matches!(c, 11 | 19 | 33 | 1160 | 1161 | 3001 | 3305 | 3322 | 4001))
}

/// Escalating reconnect delay (`5s -> 1m -> 2m -> 5m`) for in-game network disconnects.
pub(super) const fn network_disconnect_backoff_secs(streak: u8) -> u64 {
    match streak {
        0 => 5,
        1 => 60,
        2 => 120,
        _ => 300,
    }
}

/// Order pre-sign-in candidates in `75ms` SYN-spaced waves grouped by canonical OTP pacing
/// bucket (`totp:<sha256>` / `se:...` / `acc:...`) so every distinct bucket claims wave 0 first.
pub(super) fn plan_presign_order(candidates: &[(usize, String)]) -> Vec<(usize, u64)> {
    let mut group_order: Vec<&str> = Vec::new();
    let mut buckets: HashMap<&str, VecDeque<usize>> = HashMap::new();
    for (idx, se_key) in candidates {
        let key = se_key.as_str();
        if !buckets.contains_key(key) {
            group_order.push(key);
        }
        buckets.entry(key).or_default().push_back(*idx);
    }
    let mut ordered: Vec<(usize, u64)> = Vec::with_capacity(candidates.len());
    let mut slot = 0u64;
    loop {
        let mut progressed = false;
        for &key in &group_order {
            if let Some(q) = buckets.get_mut(key)
                && let Some(idx) = q.pop_front()
            {
                ordered.push((idx, slot * PRESIGN_SYN_SPACING_MS));
                slot += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    ordered
}
