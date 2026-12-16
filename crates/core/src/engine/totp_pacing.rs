//! Shared-OTP multibox TOTP pacing, state-27 pre-staging, and strict bucket-head FIFO queues.
//!
//! Accounts sharing a single RFC 6238 authenticator seed (even with differing `se_id` values such
//! as Forest imports) or sharing a Square Enix ID are grouped into one canonical pacing bucket
//! (`totp:<sha256>` / `se:<lower>` / `acc:<lower>`). Zero plaintext secrets are stored in memory
//! maps. Accounts in distinct buckets launch with zero stagger.

use super::types::{AccountLamp, DeferredTotpLaunch, LiveSession, TotpClaim, UsedTotpWindow};
use super::Engine;
use crate::config::AccountProfile;
use crate::vault::{generate_totp, normalize_totp_secret};
use crystal_ipc::{HostCommand, LaunchSpec, RetailAuthSpec};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub(super) const TOTP_WINDOW_MS: u64 = 30_000;
const TOTP_BOUNDARY_BUFFER_MS: u64 = 1_000;
pub(super) const TOTP_IN_FLIGHT_WAIT_MS: u64 = 2_000;
const TOTP_IN_FLIGHT_MAX_AGE_SECS: u64 = 12;
const MAX_PRESTAGED_TOTP_WAVES: usize = 2;

impl Engine {
    pub(super) fn current_unix_ms(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(ms) = self.test_clock_unix_ms {
            return Some(ms);
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as u64)
    }

    pub(super) fn next_totp_wait_ms_now(&self) -> u64 {
        self.current_unix_ms()
            .map(next_totp_window_wait_ms)
            .unwrap_or(TOTP_WINDOW_MS + TOTP_BOUNDARY_BUFFER_MS)
    }

    pub(super) fn rollback_totp_claim(&mut self, account_id: &str) {
        self.used_totp_codes
            .retain(|_, entry| entry.account_id != account_id);
    }

    pub(super) fn cancel_pending_totp_queues(&mut self, idx: usize, account_id: &str) -> bool {
        let before = self.deferred_totp_launches.len()
            + self.pending_otp_resends.len()
            + self.pending_deferred_sqex_auth.len()
            + self.pending_presigns.len();
        self.deferred_totp_launches
            .retain(|d| d.account_id != account_id);
        self.pending_otp_resends.retain(|(id, _)| id != account_id);
        self.pending_deferred_sqex_auth
            .retain(|(id, _)| id != account_id);
        self.pending_presigns.retain(|p| p.idx != idx);
        let after = self.deferred_totp_launches.len()
            + self.pending_otp_resends.len()
            + self.pending_deferred_sqex_auth.len()
            + self.pending_presigns.len();
        after < before
    }

    pub(super) fn account_otp_bucket_key(&self, account_id: &str) -> String {
        match self.vault.get(account_id) {
            Some(c) => otp_pacing_bucket_key(&c.se_id, c.totp_secret.as_deref(), account_id),
            None => format!("acc:{}", account_id.to_ascii_lowercase()),
        }
    }

    pub(super) fn has_pending_otp_resend_for_bucket(
        &self,
        bucket_key: &str,
        exclude_account_id: &str,
    ) -> bool {
        self.pending_otp_resends.iter().any(|(id, _)| {
            id != exclude_account_id && self.account_otp_bucket_key(id) == bucket_key
        })
    }

    pub(super) fn has_earlier_in_bucket(
        &self,
        queue: &[(String, Instant)],
        bucket_key: &str,
        account_id: &str,
    ) -> bool {
        for (id, _) in queue {
            if id == account_id {
                return false;
            }
            if self.account_otp_bucket_key(id) == bucket_key {
                return true;
            }
        }
        false
    }

    pub(super) fn prestaged_otp_bucket_key(
        &self,
        spec: &LaunchSpec,
        account_id: &str,
    ) -> Option<String> {
        spec.retail_auth
            .as_ref()
            .filter(|a| a.defer_sqex_auth)
            .map(|_| self.account_otp_bucket_key(account_id))
    }

    pub(super) fn count_prestaged_totp_for_bucket(
        &self,
        bucket_key: &str,
        exclude_account_id: &str,
    ) -> usize {
        self.sessions
            .iter()
            .filter(|(id, s)| {
                id.as_str() != exclude_account_id
                    && s.deferred_sqex_otp_bucket_key.as_deref() == Some(bucket_key)
            })
            .count()
    }

    pub(super) fn claim_fresh_totp_for_account(&mut self, account_id: &str) -> TotpClaim {
        let Some(now_unix_ms) = self.current_unix_ms() else {
            return TotpClaim::Unavailable;
        };
        let Some(creds) = self.vault.get(account_id) else {
            return TotpClaim::Unavailable;
        };
        let Some(secret) = creds
            .totp_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return TotpClaim::Unavailable;
        };
        let sessions = &self.sessions;
        claim_fresh_totp_at(
            &mut self.used_totp_codes,
            &creds.se_id,
            secret,
            account_id,
            now_unix_ms,
            Instant::now(),
            |other_id| sessions.get(other_id).is_some_and(|s| s.totp_auth_in_flight),
        )
    }

    /// Reserve the active 30s TOTP bucket window when the user manually types an OTP code so
    /// sibling accounts sharing the same authenticator/SE ID wait for the next window instead
    /// of colliding with the same code.
    pub(super) fn record_manual_otp_submission(&mut self, account_id: &str, code: &str) {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return;
        }
        let Some(now_unix_ms) = self.current_unix_ms() else {
            return;
        };
        let window_step = (now_unix_ms / 1_000) / 30;
        let now_inst = Instant::now();
        self.used_totp_codes
            .retain(|_, entry| now_inst.duration_since(entry.claimed_at) < Duration::from_secs(120));
        let record = UsedTotpWindow {
            window_step,
            code: trimmed.to_string(),
            claimed_at: now_inst,
            account_id: account_id.to_string(),
        };
        let bucket = self.account_otp_bucket_key(account_id);
        self.used_totp_codes.insert(bucket, record.clone());
        if let Some(creds) = self.vault.get(account_id) {
            let se_norm = creds.se_id.trim().to_ascii_lowercase();
            if !se_norm.is_empty() {
                self.used_totp_codes.insert(format!("se:{se_norm}"), record);
            }
        }
    }

    /// Build `RetailAuthSpec` for `acc`, pacing shared-OTP launches across 30s TOTP windows,
    /// pre-staging up to 2 waves ahead at `PumpLogin` state 27, or deferring cleanly when full.
    /// Returns `None` when the launch has been deferred to `deferred_totp_launches`.
    pub(super) fn build_retail_auth_spec(
        &mut self,
        acc: &AccountProfile,
        start_game_immediately: bool,
        auto_presign: bool,
    ) -> Option<RetailAuthSpec> {
        let mut creds = self.vault.get(&acc.id).cloned();
        let (pol_password, mut se_id, mut se_password) = match creds.as_mut() {
            Some(c) => (
                std::mem::take(&mut c.pol_password),
                std::mem::take(&mut c.se_id),
                std::mem::take(&mut c.se_password),
            ),
            None => (String::new(), String::new(), String::new()),
        };
        let mut defer_sqex_auth = false;
        let initial_otp = if let Some(secret) = creds
            .as_ref()
            .and_then(|c| c.totp_secret.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bucket_key = otp_pacing_bucket_key(&se_id, Some(secret), &acc.id);
            let in_flight_prestaged =
                self.count_prestaged_totp_for_bucket(&bucket_key, &acc.id);
            let has_waiting_live_otp = in_flight_prestaged > 0
                || self.has_pending_otp_resend_for_bucket(&bucket_key, &acc.id);
            // Never let a cold/deferred account steal a fresh TOTP window ahead of an
            // already-live pre-staged or NeedOtp host in the same OTP bucket.
            let claim = if has_waiting_live_otp {
                TotpClaim::WaitNextWindow {
                    wait_ms: self.next_totp_wait_ms_now(),
                }
            } else if let Some(now_unix_ms) = self.current_unix_ms() {
                let sessions = &self.sessions;
                claim_fresh_totp_at(
                    &mut self.used_totp_codes,
                    &se_id,
                    secret,
                    &acc.id,
                    now_unix_ms,
                    Instant::now(),
                    |other_id| sessions.get(other_id).is_some_and(|s| s.totp_auth_in_flight),
                )
            } else {
                TotpClaim::Unavailable
            };
            match claim {
                TotpClaim::Ready(code) => Some(code),
                TotpClaim::WaitNextWindow { wait_ms } => {
                    let wait_secs = wait_ms.div_ceil(1_000).max(1);
                    if !pol_password.is_empty()
                        && !se_id.trim().is_empty()
                        && !se_password.is_empty()
                        && in_flight_prestaged < MAX_PRESTAGED_TOTP_WAVES
                    {
                        // Pre-stage up to 2 TOTP waves ahead (<= 60s): scrub SQEX credentials
                        // so they are NEVER sent while waiting for the next 30s TOTP window.
                        crate::util::zeroize_string(&mut se_id);
                        crate::util::zeroize_string(&mut se_password);
                        defer_sqex_auth = true;
                        let wave = in_flight_prestaged + 1;
                        self.logs.info(
                            "vault",
                            format!(
                                "Pre-staging '{}' (TOTP wave {wave}/{MAX_PRESTAGED_TOTP_WAVES}, ~{wait_secs}s to next window) with deferred SQEX auth",
                                acc.name
                            ),
                        );
                        None
                    } else {
                        crate::util::zeroize_string(&mut se_id);
                        crate::util::zeroize_string(&mut se_password);
                        let mut pol_pw_scrub = pol_password;
                        crate::util::zeroize_string(&mut pol_pw_scrub);
                        let due = Instant::now() + Duration::from_millis(wait_ms);
                        self.deferred_totp_launches
                            .retain(|d| d.account_id != acc.id);
                        self.deferred_totp_launches.push(DeferredTotpLaunch {
                            account_id: acc.id.clone(),
                            due,
                            start_game: start_game_immediately,
                            auto_presign: !start_game_immediately && auto_presign,
                        });
                        let session = self.sessions.entry(acc.id.clone()).or_default();
                        session.pre_signing_in = !start_game_immediately;
                        session.lamp = AccountLamp::Working;
                        session.status_text = format!("Next OTP in {wait_secs}s");
                        self.logs.info(
                            "vault",
                            format!(
                                "Deferring '{}' by {wait_secs}s to wait for fresh TOTP window (pre-stage cap {MAX_PRESTAGED_TOTP_WAVES} reached)",
                                acc.name
                            ),
                        );
                        return None;
                    }
                }
                TotpClaim::Unavailable => None,
            }
        } else {
            None
        };
        Some(RetailAuthSpec {
            pol_id: acc.pol_id.clone(),
            pol_password,
            se_id,
            se_password,
            initial_otp,
            requires_otp: false,
            defer_sqex_auth,
        })
    }

    /// Promote the earliest still-sleeping deferred account in `bucket_key` immediately when a
    /// pre-stage slot frees up so it parks at `PumpLogin` state 27 ahead of the next 30s boundary.
    pub(super) fn wake_next_deferred_totp_for_bucket(&mut self, bucket_key: &str, now: Instant) {
        let target_id = self
            .deferred_totp_launches
            .iter()
            .find(|d| d.due > now && self.account_otp_bucket_key(&d.account_id) == bucket_key)
            .map(|d| d.account_id.clone());
        if let Some(id) = target_id
            && let Some(item) = self
                .deferred_totp_launches
                .iter_mut()
                .find(|d| d.account_id == id)
        {
            item.due = now;
        }
    }

    /// Once an account finishes its in-flight TOTP auth, immediately wake any sibling in the same
    /// OTP bucket that was only held by the brief monotonic-order guard (`TOTP_IN_FLIGHT_WAIT_MS`).
    pub(super) fn wake_in_flight_totp_waiters(&mut self, settled_account_id: &str, now: Instant) {
        let bucket = self.account_otp_bucket_key(settled_account_id);
        let horizon = now + Duration::from_millis(TOTP_IN_FLIGHT_WAIT_MS + 250);
        let wake_ids: Vec<String> = self
            .pending_otp_resends
            .iter()
            .chain(self.pending_deferred_sqex_auth.iter())
            .filter(|(id, due)| *due > now && *due <= horizon && id != settled_account_id)
            .map(|(id, _)| id.clone())
            .chain(
                self.deferred_totp_launches
                    .iter()
                    .filter(|d| {
                        d.due > now && d.due <= horizon && d.account_id != settled_account_id
                    })
                    .map(|d| d.account_id.clone()),
            )
            .filter(|id| self.account_otp_bucket_key(id) == bucket)
            .collect();
        if wake_ids.is_empty() {
            return;
        }
        for (id, due) in &mut self.pending_otp_resends {
            if wake_ids.iter().any(|w| w == id) {
                *due = now;
            }
        }
        for (id, due) in &mut self.pending_deferred_sqex_auth {
            if wake_ids.iter().any(|w| w == id) {
                *due = now;
            }
        }
        for item in &mut self.deferred_totp_launches {
            if wake_ids.iter().any(|w| w == &item.account_id) {
                item.due = now;
            }
        }
    }

    /// Roll back a claimed 30s TOTP window when `Supervisor::send` fails, keep
    /// `totp_auth_in_flight = false`, and immediately wake any waiting sibling in the bucket.
    pub(super) fn handle_totp_send_failure(
        &mut self,
        account_id: &str,
        claimed_otp: bool,
        freed_prestage_bucket: Option<String>,
        now: Instant,
    ) {
        if claimed_otp {
            self.rollback_totp_claim(account_id);
        }
        let was_in_flight = self.sessions.get_mut(account_id).is_some_and(|s| {
            s.deferred_sqex_otp_bucket_key = None;
            s.waiting_sqex_auth = false;
            std::mem::take(&mut s.totp_auth_in_flight)
        });
        let bucket =
            freed_prestage_bucket.unwrap_or_else(|| self.account_otp_bucket_key(account_id));
        if let Some(pos) = self
            .pending_otp_resends
            .iter()
            .position(|(id, _)| id != account_id && self.account_otp_bucket_key(id) == bucket)
        {
            self.pending_otp_resends[pos].1 = now;
        } else if let Some(pos) = self
            .pending_deferred_sqex_auth
            .iter()
            .position(|(id, _)| id != account_id && self.account_otp_bucket_key(id) == bucket)
        {
            self.pending_deferred_sqex_auth[pos].1 = now;
        }
        self.wake_next_deferred_totp_for_bucket(&bucket, now);
        if was_in_flight || claimed_otp {
            self.wake_in_flight_totp_waiters(account_id, now);
        }
    }

    fn collect_due_bucket_heads(
        &self,
        queue: &[(String, Instant)],
        now: Instant,
        block_on_resend: bool,
    ) -> Vec<String> {
        let mut seen_buckets: Vec<String> = Vec::new();
        let mut head_ids: Vec<String> = Vec::new();
        for (id, due) in queue {
            let bucket = self.account_otp_bucket_key(id);
            if seen_buckets.contains(&bucket) {
                continue;
            }
            if now >= *due && (!block_on_resend || !self.has_pending_otp_resend_for_bucket(&bucket, id)) {
                head_ids.push(id.clone());
            }
            seen_buckets.push(bucket);
        }
        head_ids
    }

    fn sign_out_missing_deferred_creds(
        &mut self,
        account_id: &str,
        acc_label: &str,
        now: Instant,
        from_ready_event: bool,
        status: &str,
    ) {
        let _ = self.supervisor.send(account_id, HostCommand::SignOut);
        self.pending_deferred_sqex_auth
            .retain(|(id, _)| id != account_id);
        let freed_bucket = self
            .sessions
            .get(account_id)
            .and_then(|s| s.deferred_sqex_otp_bucket_key.clone());
        let sess = self.sessions.entry(account_id.to_string()).or_default();
        sess.waiting_sqex_auth = false;
        sess.deferred_sqex_otp_bucket_key = None;
        sess.totp_auth_in_flight = false;
        sess.shutdown_requested = true;
        sess.lamp = AccountLamp::Error;
        sess.status_text = status.into();
        if let Some(bucket) = freed_bucket {
            self.wake_next_deferred_totp_for_bucket(&bucket, now);
        }
        self.logs.warn(
            "vault",
            format!(
                "{} '{acc_label}' lacked Square Enix credentials — signing out pre-staged host",
                if from_ready_event {
                    "Host"
                } else {
                    "Vault credentials missing while flushing deferred SQEX auth for"
                }
            ),
        );
    }

    /// Submit deferred SQEX credentials + fresh TOTP (or schedule a wake-up at the next 30s
    /// window boundary) for a pre-staged host paused at `ReadyForSqexAuth`.
    /// Preserves strict bucket-head FIFO order across `pending_otp_resends` and
    /// `pending_deferred_sqex_auth` by updating `due` in-place when re-waiting.
    pub(super) fn try_submit_deferred_sqex_auth(
        &mut self,
        account_id: &str,
        acc_label: &str,
        now: Instant,
        from_ready_event: bool,
    ) -> bool {
        let Some(mut creds) = self.vault.get(account_id).cloned() else {
            self.sign_out_missing_deferred_creds(
                account_id, acc_label, now, from_ready_event, "Missing saved credentials",
            );
            return true;
        };

        let mut se_id = std::mem::take(&mut creds.se_id);
        let mut se_password = std::mem::take(&mut creds.se_password);
        if se_id.trim().is_empty() || se_password.is_empty() {
            crate::util::zeroize_string(&mut se_id);
            crate::util::zeroize_string(&mut se_password);
            self.sign_out_missing_deferred_creds(
                account_id, acc_label, now, from_ready_event, "Missing Square Enix credentials",
            );
            return true;
        }

        let has_totp = creds
            .totp_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let otp_to_send = if has_totp {
            let bucket = self.account_otp_bucket_key(account_id);
            let blocked_by_earlier_waiter = self
                .has_pending_otp_resend_for_bucket(&bucket, account_id)
                || self.has_earlier_in_bucket(
                    &self.pending_deferred_sqex_auth,
                    &bucket,
                    account_id,
                );
            let claim = if blocked_by_earlier_waiter {
                TotpClaim::WaitNextWindow {
                    wait_ms: self.next_totp_wait_ms_now(),
                }
            } else {
                self.claim_fresh_totp_for_account(account_id)
            };
            match claim {
                TotpClaim::Ready(code) => Some(code),
                TotpClaim::WaitNextWindow { wait_ms } => {
                    crate::util::zeroize_string(&mut se_id);
                    crate::util::zeroize_string(&mut se_password);
                    let wait_secs = wait_ms.div_ceil(1_000).max(1);
                    let sess = self.sessions.entry(account_id.to_string()).or_default();
                    sess.waiting_sqex_auth = true;
                    sess.totp_auth_in_flight = false;
                    sess.lamp = AccountLamp::Working;
                    sess.status_text = format!("Next OTP in {wait_secs}s");
                    let due = now + Duration::from_millis(wait_ms);
                    if let Some((_, existing_due)) = self
                        .pending_deferred_sqex_auth
                        .iter_mut()
                        .find(|(id, _)| id == account_id)
                    {
                        *existing_due = due;
                    } else {
                        self.pending_deferred_sqex_auth
                            .push((account_id.to_string(), due));
                    }
                    if from_ready_event {
                        self.logs.info(
                            "vault",
                            format!(
                                "Pre-staged '{acc_label}' at SQEX auth gate; waiting {wait_secs}s for fresh TOTP window"
                            ),
                        );
                    }
                    return true;
                }
                TotpClaim::Unavailable => None,
            }
        } else {
            None
        };

        let had_otp = otp_to_send.is_some();
        self.pending_deferred_sqex_auth
            .retain(|(id, _)| id != account_id);
        let freed_bucket = self
            .sessions
            .get(account_id)
            .and_then(|s| s.deferred_sqex_otp_bucket_key.clone());
        if self
            .supervisor
            .send(
                account_id,
                HostCommand::SubmitDeferredSqexAuth {
                    se_id,
                    se_password,
                    otp: otp_to_send,
                },
            )
            .is_err()
        {
            self.handle_totp_send_failure(account_id, had_otp, freed_bucket, now);
            return true;
        }
        let sess = self.sessions.entry(account_id.to_string()).or_default();
        sess.deferred_sqex_otp_bucket_key = None;
        sess.waiting_sqex_auth = false;
        sess.totp_auth_in_flight = had_otp;
        sess.lamp = AccountLamp::Working;
        sess.status_text = "Signing in".into();
        if let Some(bucket) = freed_bucket {
            self.wake_next_deferred_totp_for_bucket(&bucket, now);
        }
        if had_otp {
            let msg = if from_ready_event {
                "Submitted deferred SQEX auth + fresh TOTP immediately"
            } else {
                "Sent deferred SQEX auth with fresh-window TOTP"
            };
            self.logs.info("vault", format!("{msg} for '{acc_label}'"));
        }
        true
    }

    /// Priority 1: Flush due `NeedOtp` resends strictly at bucket-head (FIFO per OTP bucket).
    pub(super) fn flush_due_otp_resends(&mut self, now: Instant) -> bool {
        let mut changed = false;
        self.pending_otp_resends
            .retain(|(id, _)| self.supervisor.has_host(id));
        loop {
            let prev_len = self.pending_otp_resends.len();
            let head_ids = self.collect_due_bucket_heads(&self.pending_otp_resends, now, false);
            if head_ids.is_empty() {
                break;
            }
            let mut any_send_failed = false;
            for acc_id in head_ids {
                match self.claim_fresh_totp_for_account(&acc_id) {
                    TotpClaim::Ready(code) => {
                        self.pending_otp_resends.retain(|(id, _)| id != &acc_id);
                        if self
                            .supervisor
                            .send(&acc_id, HostCommand::SubmitOtp { code })
                            .is_ok()
                        {
                            if let Some(sess) = self.sessions.get_mut(&acc_id) {
                                sess.needs_otp = false;
                                sess.totp_auth_in_flight = true;
                                sess.lamp = AccountLamp::Working;
                                sess.status_text = "Auto-OTP sent".into();
                            }
                            self.logs
                                .info("vault", format!("Sent fresh-window TOTP for '{acc_id}'"));
                        } else {
                            self.handle_totp_send_failure(&acc_id, true, None, now);
                            any_send_failed = true;
                        }
                        changed = true;
                    }
                    TotpClaim::WaitNextWindow { wait_ms } => {
                        let wait_secs = wait_ms.div_ceil(1_000).max(1);
                        if let Some((_, due)) = self
                            .pending_otp_resends
                            .iter_mut()
                            .find(|(id, _)| id == &acc_id)
                        {
                            *due = now + Duration::from_millis(wait_ms);
                        }
                        if let Some(sess) = self.sessions.get_mut(&acc_id) {
                            sess.needs_otp = false;
                            sess.totp_auth_in_flight = false;
                            sess.lamp = AccountLamp::Working;
                            sess.status_text = format!("Next OTP in {wait_secs}s");
                        }
                        changed = true;
                    }
                    TotpClaim::Unavailable => {
                        self.pending_otp_resends.retain(|(id, _)| id != &acc_id);
                        if let Some(sess) = self.sessions.get_mut(&acc_id) {
                            sess.needs_otp = true;
                            sess.totp_auth_in_flight = false;
                            sess.lamp = AccountLamp::Code;
                            sess.status_text = "One-time code".into();
                        }
                        changed = true;
                    }
                }
            }
            if !any_send_failed || self.pending_otp_resends.len() >= prev_len {
                break;
            }
        }
        changed
    }

    /// Priority 2: Flush due pre-staged state-27 hosts strictly at bucket-head (and never ahead
    /// of a live Priority-1 `NeedOtp` host in the same OTP bucket).
    pub(super) fn flush_due_deferred_sqex_auth(&mut self, now: Instant) -> bool {
        let mut changed = false;
        self.pending_deferred_sqex_auth.retain(|(id, _)| {
            self.supervisor.has_host(id)
                && self.sessions.get(id).is_some_and(|s| s.waiting_sqex_auth)
        });
        loop {
            let prev_len = self.pending_deferred_sqex_auth.len();
            let head_ids =
                self.collect_due_bucket_heads(&self.pending_deferred_sqex_auth, now, true);
            if head_ids.is_empty() {
                break;
            }
            for acc_id in head_ids {
                let acc_label = self
                    .config
                    .accounts
                    .iter()
                    .find(|a| a.id == acc_id)
                    .map(|a| a.name.clone())
                    .unwrap_or_else(|| acc_id.clone());
                changed |= self.try_submit_deferred_sqex_auth(&acc_id, &acc_label, now, false);
            }
            if self.pending_deferred_sqex_auth.len() >= prev_len {
                break;
            }
        }
        changed
    }

    /// Refresh 1 Hz countdown text (`"Next OTP in Ns"`) for accounts waiting in any TOTP queue.
    pub(super) fn tick_otp_countdowns(&mut self, now: Instant) -> bool {
        if self.deferred_totp_launches.is_empty()
            && self.pending_deferred_sqex_auth.is_empty()
            && self.pending_otp_resends.is_empty()
        {
            return false;
        }
        if now.duration_since(self.last_otp_countdown_tick) < Duration::from_secs(1) {
            return false;
        }
        self.last_otp_countdown_tick = now;
        let mut changed = false;
        let mut update = |sessions: &mut HashMap<String, LiveSession>, id: &str, due: Instant| {
            if let Some(sess) = sessions.get_mut(id)
                && sess.lamp == AccountLamp::Working
                && (sess.status_text.starts_with("Next OTP") || sess.waiting_sqex_auth)
            {
                let rem = due.saturating_duration_since(now).as_secs().max(1);
                let next = format!("Next OTP in {rem}s");
                if sess.status_text != next {
                    sess.status_text = next;
                    changed = true;
                }
            }
        };
        for item in &self.deferred_totp_launches {
            update(&mut self.sessions, &item.account_id, item.due);
        }
        for (id, due) in &self.pending_deferred_sqex_auth {
            update(&mut self.sessions, id, *due);
        }
        for (id, due) in &self.pending_otp_resends {
            update(&mut self.sessions, id, *due);
        }
        changed
    }
}

pub(super) fn totp_secret_bucket_key(secret: &str) -> Option<String> {
    let mut normalized = normalize_totp_secret(secret)?;
    let digest = crate::util::sha256_hex(normalized.as_bytes());
    crate::util::zeroize_string(&mut normalized);
    Some(format!("totp:{digest}"))
}

pub(super) fn otp_pacing_bucket_key(
    se_id: &str,
    totp_secret: Option<&str>,
    fallback_account_id: &str,
) -> String {
    if let Some(secret) = totp_secret
        && let Some(key) = totp_secret_bucket_key(secret)
    {
        return key;
    }
    let se = se_id.trim();
    if !se.is_empty() {
        format!("se:{}", se.to_ascii_lowercase())
    } else {
        format!("acc:{}", fallback_account_id.to_ascii_lowercase())
    }
}

pub(super) fn next_totp_window_wait_ms(now_unix_ms: u64) -> u64 {
    let rem_ms = TOTP_WINDOW_MS - (now_unix_ms % TOTP_WINDOW_MS);
    rem_ms + TOTP_BOUNDARY_BUFFER_MS
}

pub(super) fn drain_due_deferred_totp(
    items: &mut Vec<DeferredTotpLaunch>,
    now: Instant,
) -> Vec<DeferredTotpLaunch> {
    let mut ready = Vec::new();
    items.retain(|item| {
        if now >= item.due {
            ready.push(item.clone());
            false
        } else {
            true
        }
    });
    ready
}

pub(super) fn claim_fresh_totp_at(
    used: &mut HashMap<String, UsedTotpWindow>,
    se_id: &str,
    secret: &str,
    account_id: &str,
    now_unix_ms: u64,
    now_inst: Instant,
    is_in_flight: impl Fn(&str) -> bool,
) -> TotpClaim {
    used.retain(|_, entry| now_inst.duration_since(entry.claimed_at) < Duration::from_secs(120));
    let Some(totp_key) = totp_secret_bucket_key(secret) else {
        return TotpClaim::Unavailable;
    };
    let now_unix = now_unix_ms / 1_000;
    let Some(code) = generate_totp(secret, now_unix) else {
        return TotpClaim::Unavailable;
    };
    let window_step = now_unix / 30;
    let se_norm = se_id.trim().to_ascii_lowercase();
    let se_key = (!se_norm.is_empty()).then(|| format!("se:{se_norm}"));

    let mut in_flight_wait = false;
    for key in std::iter::once(&totp_key).chain(se_key.iter()) {
        if let Some(prev) = used.get(key) {
            if prev.window_step == window_step || prev.code == code {
                return TotpClaim::WaitNextWindow {
                    wait_ms: next_totp_window_wait_ms(now_unix_ms),
                };
            }
            if prev.window_step.saturating_add(1) == window_step
                && prev.account_id != account_id
                && now_inst.duration_since(prev.claimed_at)
                    < Duration::from_secs(TOTP_IN_FLIGHT_MAX_AGE_SECS)
                && is_in_flight(&prev.account_id)
            {
                in_flight_wait = true;
            }
        }
    }
    if in_flight_wait {
        return TotpClaim::WaitNextWindow {
            wait_ms: TOTP_IN_FLIGHT_WAIT_MS,
        };
    }

    let record = UsedTotpWindow {
        window_step,
        code: code.clone(),
        claimed_at: now_inst,
        account_id: account_id.to_string(),
    };
    used.insert(totp_key, record.clone());
    if let Some(sk) = se_key {
        used.insert(sk, record);
    }
    TotpClaim::Ready(code)
}
