use super::types::{AccountLamp, LsbOpStatus};
use super::Engine;
use crate::companion;
use crate::config::{AccountProfile, Installation};
use crate::lsb::{
    authenticate_lsb, change_lsb_password, create_lsb_account, KnownServers, LsbAccountOpOutcome,
    LsbAuthOutcome, LsbEndpoint, LsbError,
};
use crate::lsb_proxy::{LsbLobbyProxy, LsbProxyConfig};
use crate::util::{unix_now_secs, zeroize_string};
use crate::vault::generate_totp;
use crystal_ipc::{LaunchSpec, PrivateSessionSpec, ServerTarget};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

struct SecretString(String);
impl SecretString {
    fn new(s: String) -> Self { Self(s) }
    fn as_str(&self) -> &str { &self.0 }
}
impl Drop for SecretString {
    fn drop(&mut self) { zeroize_string(&mut self.0); }
}

struct PreparedLsbLaunch {
    outcome: LsbAuthOutcome,
    proxy: LsbLobbyProxy,
}

#[derive(Clone, Copy)]
enum LsbAccountOpKind { CreateAccount, ChangePassword }

enum LsbWorkerMsg {
    LaunchReady { account_id: String, gen_id: u64, result: Result<PreparedLsbLaunch, LsbError> },
    AccountOpDone { account_id: String, kind: LsbAccountOpKind, saved_username: SecretString, saved_password: SecretString, result: Result<LsbAccountOpOutcome, LsbError> },
}

struct PendingLsbLaunch {
    gen_id: u64, cancel: Arc<AtomicBool>, acc: AccountProfile, inst: Installation,
    spec: LaunchSpec, wrapper_host: Option<PathBuf>, hairpin: bool,
}

pub(super) struct LsbEngineState {
    pub(super) known_servers: KnownServers, pub(super) op_status: Option<LsbOpStatus>,
    pending_launches: HashMap<String, PendingLsbLaunch>, next_gen: u64,
    tx: Sender<LsbWorkerMsg>, rx: Receiver<LsbWorkerMsg>,
}

impl LsbEngineState {
    pub(super) fn new(data_dir: &Path) -> Self {
        let (tx, rx) = mpsc::channel();
        Self { known_servers: KnownServers::load_or_default(data_dir), op_status: None, pending_launches: HashMap::new(), next_gen: 1, tx, rx }
    }

    pub(super) fn is_op_busy(&self) -> bool {
        self.op_status.as_ref().is_some_and(|s| s.busy)
    }

    fn set_status(&mut self, account_id: String, busy: bool, ok: bool, msg: impl Into<String>) {
        self.op_status = Some(LsbOpStatus { account_id, busy, ok, message: msg.into() });
    }

    pub(super) fn fingerprint_for_target(&self, target: &ServerTarget) -> Option<String> {
        let ServerTarget::LandSandBoat { host, auth_port, fingerprint_sha256, .. } = target else {
            return None;
        };
        let (clean_host, eff_port) = normalize_host_and_port(host, *auth_port);
        self.known_servers.get_fingerprint(&clean_host, eff_port).map(str::to_string).or_else(|| {
            fingerprint_sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
        })
    }
}

fn normalize_host_and_port(raw_host: &str, fallback_port: u16) -> (String, u16) {
    let trimmed = raw_host.trim();
    if let Some((h, p_str)) = trimmed.rsplit_once(':')
        && !h.is_empty()
        && !h.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
        && port > 0
    {
        return (h.trim().to_string(), port);
    }
    (trimmed.to_string(), fallback_port)
}

fn concise_lsb_status(err: &LsbError) -> String {
    match err {
        LsbError::EmptyCredentials => "Save server login first".into(),
        LsbError::CredentialTooLong | LsbError::InvalidCredentialChars => "Invalid login format".into(),
        LsbError::FingerprintMismatch { .. } => "TLS cert mismatch".into(),
        LsbError::Rejected(_) => "Login rejected".into(),
        LsbError::VersionMismatch => "Server version mismatch".into(),
        LsbError::InsecurePlaintextEndpoint(_) => "Enable TLS for remote host".into(),
        LsbError::InvalidEndpoint(_) => "Cannot resolve server".into(),
        LsbError::Tls(_) => "TLS handshake failed".into(),
        LsbError::ServerMessage(_) => "Auth rejected".into(),
        LsbError::Io(_) => "Server unreachable".into(),
    }
}

impl Engine {
    fn resolve_lsb_credentials_with_vault(
        &self,
        account_id: &str,
        in_username: &str,
        in_password: &str,
    ) -> (SecretString, SecretString) {
        let saved = self.vault.get(account_id);
        let user_trim = in_username.trim();
        let username = if user_trim.is_empty() || user_trim == "••••••••" {
            saved.map(|c| {
                let lsb = c.lsb_username.trim();
                if !lsb.is_empty() { lsb.to_string() } else { c.se_id.trim().to_string() }
            }).unwrap_or_default()
        } else {
            user_trim.to_string()
        };
        let password = if in_password.is_empty() || in_password == "••••••••" {
            saved.map(|c| {
                if !c.lsb_password.is_empty() { c.lsb_password.clone() } else { c.se_password.clone() }
            }).unwrap_or_default()
        } else {
            in_password.to_string()
        };
        (SecretString::new(username), SecretString::new(password))
    }

    fn extract_lsb_endpoint(&self, account_id: &str) -> Result<LsbEndpoint, String> {
        let Some(acc) = self.config.accounts.iter().find(|a| a.id == account_id) else {
            return Err("Account profile not found.".into());
        };
        let ServerTarget::LandSandBoat { host, auth_port, tls, fingerprint_sha256, .. } = &acc.target else {
            return Err("Select a LandSandBoat private server target first.".into());
        };
        let (clean_host, eff_auth_port) = normalize_host_and_port(host, *auth_port);
        if clean_host.is_empty() || clean_host == "••••••••" {
            return Err("Enter a private server host or IP first.".into());
        }
        Ok(LsbEndpoint {
            host: clean_host,
            auth_port: eff_auth_port,
            tls: *tls,
            pinned_fingerprint_sha256: fingerprint_sha256.clone(),
        })
    }

    pub(super) fn cancel_pending_lsb_launch(&mut self, account_id: &str) -> bool {
        if let Some(pending) = self.lsb_state.pending_launches.remove(account_id) {
            pending.cancel.store(true, Ordering::Release);
            return true;
        }
        false
    }

    pub(super) fn start_lsb_private_launch(&mut self, idx: usize) {
        let Some(acc_probe) = self.config.accounts.get(idx).cloned() else { return };
        let ServerTarget::LandSandBoat {
            host: raw_host, auth_port: raw_auth_port, data_port, view_port, tls, hairpin, fingerprint_sha256, ..
        } = &acc_probe.target else {
            return;
        };
        let (host, auth_port) = normalize_host_and_port(raw_host, *raw_auth_port);
        if host.is_empty() || host == "••••••••" {
            let sess = self.sessions.entry(acc_probe.id.clone()).or_default();
            sess.lamp = AccountLamp::Error;
            sess.status_text = "Enter server host first".into();
            self.logs.warn("lsb", format!("Configure a server host for '{}' first", acc_probe.name));
            return;
        }
        let (data_port, view_port, tls, hairpin, pinned_fp) =
            (*data_port, *view_port, *tls, *hairpin, fingerprint_sha256.clone());

        let (username, password) = self.resolve_lsb_credentials_with_vault(&acc_probe.id, "", "");
        if username.as_str().is_empty() || password.as_str().is_empty() {
            let sess = self.sessions.entry(acc_probe.id.clone()).or_default();
            sess.lamp = AccountLamp::Error;
            sess.status_text = "Save server login first".into();
            self.logs.warn("lsb", format!("Save server login for '{}' before launching", acc_probe.name));
            return;
        }

        let otp = self.vault.get(&acc_probe.id)
            .and_then(|c| c.totp_secret.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|secret| generate_totp(secret, unix_now_secs()))
            .map(SecretString::new);

        let Some((acc, inst, spec)) = self.build_launch_spec(idx, true, false) else { return };
        let Some(wrapper_host) = self.resolve_wrapper_host_or_fail(&acc, &inst, "launch") else { return };

        self.crashed.retain(|c| c.account_id != acc.id);
        let _ = self.cancel_pending_lsb_launch(&acc.id);

        let gen_id = self.lsb_state.next_gen;
        self.lsb_state.next_gen = self.lsb_state.next_gen.wrapping_add(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let account_id = acc.id.clone();

        self.lsb_state.pending_launches.insert(
            account_id.clone(),
            PendingLsbLaunch { gen_id, cancel: Arc::clone(&cancel), acc, inst, spec, wrapper_host, hairpin },
        );

        let session = self.sessions.entry(account_id.clone()).or_default();
        session.reset_to_ready();
        session.shutdown_requested = false;
        session.launch_started_at = Some(Instant::now());
        session.launch_mode_tag = "private-lsb";
        session.lamp = AccountLamp::Working;
        session.status_text = "Authenticating…".into();

        let (data_dir, tx) = (self.data_dir.clone(), self.lsb_state.tx.clone());
        let endpoint = LsbEndpoint { host: host.clone(), auth_port, tls, pinned_fingerprint_sha256: pinned_fp };

        let _ = thread::Builder::new().name("crystal-lsb-launch".into()).spawn(move || {
            let auth_res = authenticate_lsb(
                &data_dir, &endpoint, username.as_str(), password.as_str(), otp.as_ref().map(SecretString::as_str),
            );
            drop((username, password, otp));
            if cancel.load(Ordering::Acquire) {
                return;
            }
            let result = auth_res.and_then(|outcome| {
                let expected_cert_sha256 = outcome.fingerprint_sha256.clone()
                    .or_else(|| endpoint.pinned_fingerprint_sha256.clone());
                let proxy = LsbLobbyProxy::start(LsbProxyConfig {
                    host, resolved_ipv4: outcome.resolved_ipv4, data_port, view_port, tls, hairpin,
                    account_id: outcome.session.account_id, session_hash: outcome.session.session_hash,
                    expected_cert_sha256,
                })?;
                Ok(PreparedLsbLaunch { outcome, proxy })
            });
            if !cancel.load(Ordering::Acquire) {
                let _ = tx.send(LsbWorkerMsg::LaunchReady { account_id, gen_id, result });
            }
        });
    }

    pub(super) fn create_lsb_account_action(&mut self, account_id: String, mut raw_username: String, mut raw_password: String) {
        let (username, password) = self.resolve_lsb_credentials_with_vault(&account_id, &raw_username, &raw_password);
        zeroize_string(&mut raw_username);
        zeroize_string(&mut raw_password);
        self.spawn_lsb_account_op(account_id, LsbAccountOpKind::CreateAccount, username, None, password);
    }

    pub(super) fn change_lsb_password_action(&mut self, account_id: String, mut raw_username: String, mut raw_current_password: String, mut raw_new_password: String) {
        let (username, current_password) = self.resolve_lsb_credentials_with_vault(&account_id, &raw_username, &raw_current_password);
        let new_password = SecretString::new(std::mem::take(&mut raw_new_password));
        zeroize_string(&mut raw_username);
        zeroize_string(&mut raw_current_password);
        self.spawn_lsb_account_op(account_id, LsbAccountOpKind::ChangePassword, username, Some(current_password), new_password);
    }

    fn spawn_lsb_account_op(&mut self, account_id: String, kind: LsbAccountOpKind, username: SecretString, current_password: Option<SecretString>, target_password: SecretString) {
        if self.lsb_state.is_op_busy() {
            return;
        }
        let endpoint = match self.extract_lsb_endpoint(&account_id) {
            Ok(ep) => ep,
            Err(msg) => return self.lsb_state.set_status(account_id, false, false, msg),
        };
        let missing = username.as_str().is_empty()
            || target_password.as_str().trim().is_empty()
            || current_password.as_ref().is_some_and(|p| p.as_str().is_empty());
        if missing {
            let prompt = match kind {
                LsbAccountOpKind::CreateAccount => "Enter a server username and password first.",
                LsbAccountOpKind::ChangePassword => "Enter username, current password, and new password first.",
            };
            return self.lsb_state.set_status(account_id, false, false, prompt);
        }
        let busy_msg = match kind {
            LsbAccountOpKind::CreateAccount => "Creating account on private server…",
            LsbAccountOpKind::ChangePassword => "Updating password on private server…",
        };
        self.lsb_state.set_status(account_id.clone(), true, false, busy_msg);
        let (data_dir, tx) = (self.data_dir.clone(), self.lsb_state.tx.clone());
        let _ = thread::Builder::new().name("crystal-lsb-op".into()).spawn(move || {
            let result = match current_password {
                None => create_lsb_account(&data_dir, &endpoint, username.as_str(), target_password.as_str()),
                Some(cur) => {
                    change_lsb_password(&data_dir, &endpoint, username.as_str(), cur.as_str(), target_password.as_str())
                }
            };
            let _ = tx.send(LsbWorkerMsg::AccountOpDone {
                account_id, kind, saved_username: username, saved_password: target_password, result,
            });
        });
    }

    pub(super) fn reset_lsb_server_trust_action(&mut self, account_id: String) {
        let mut target_info: Option<(String, u16, bool)> = None;
        if let Some(acc) = self.config.accounts.iter_mut().find(|a| a.id == account_id)
            && let ServerTarget::LandSandBoat { host, auth_port, fingerprint_sha256, .. } = &mut acc.target
        {
            let (clean_host, eff_port) = normalize_host_and_port(host, *auth_port);
            target_info = Some((clean_host, eff_port, fingerprint_sha256.take().is_some()));
        }
        let Some((clean_host, eff_port, cleared_inline)) = target_info else {
            return self.lsb_state.set_status(
                account_id, false, false, "Account does not use a LandSandBoat server target.",
            );
        };
        if cleared_inline {
            self.save_config();
        }
        let removed_tofu = self.lsb_state.known_servers.remove_fingerprint(&clean_host, eff_port).is_some();
        match self.lsb_state.known_servers.save(&self.data_dir) {
            Ok(()) => {
                let msg = if removed_tofu || cleared_inline {
                    format!("Reset pinned TLS certificate trust for {clean_host}:{eff_port}.")
                } else {
                    format!("No pinned TLS certificate was stored for {clean_host}:{eff_port}.")
                };
                self.logs.info("lsb", &msg);
                self.lsb_state.set_status(account_id, false, true, msg);
            }
            Err(err) => {
                let msg = format!("Failed to update known_servers.toml: {err}");
                self.logs.error("lsb", &msg);
                self.lsb_state.set_status(account_id, false, false, msg);
            }
        }
    }

    fn persist_lsb_vault_credentials(&mut self, account_id: &str, account_name: &str, user: &str, pass: &str) {
        let mut merged = self.vault.get(account_id).cloned().unwrap_or_default();
        if !user.trim().is_empty() {
            merged.lsb_username = user.trim().to_string();
        }
        if !pass.is_empty() {
            merged.lsb_password = pass.to_string();
        }
        if self.vault.access_error.is_some() {
            self.vault.set_temporary(account_id.to_string(), merged);
        } else {
            self.vault.set(account_id.to_string(), merged.clone());
            if let Err(err) = self.vault.save(&self.data_dir) {
                let msg = format!("Failed to seal credential vault: {err}");
                self.vault.access_error = Some(msg.clone());
                self.vault.set_temporary(account_id.to_string(), merged);
                self.logs.error("vault", format!("{msg} ('{account_name}' kept in memory)"));
            }
        }
    }

    pub(super) fn poll_private_lsb_events(&mut self) -> bool {
        let mut msgs = Vec::new();
        while let Ok(msg) = self.lsb_state.rx.try_recv() {
            msgs.push(msg);
        }
        if msgs.is_empty() {
            return false;
        }
        self.lsb_state.known_servers = KnownServers::load_or_default(&self.data_dir);
        for msg in msgs {
            match msg {
                LsbWorkerMsg::LaunchReady { account_id, gen_id, result } => {
                    self.finish_lsb_launch_ready(account_id, gen_id, result);
                }
                LsbWorkerMsg::AccountOpDone { account_id, kind, saved_username, saved_password, result } => {
                    self.finish_lsb_account_op(account_id, kind, saved_username, saved_password, result);
                }
            }
        }
        true
    }

    fn finish_lsb_launch_ready(&mut self, account_id: String, gen_id: u64, result: Result<PreparedLsbLaunch, LsbError>) {
        if !self.lsb_state.pending_launches.get(&account_id).is_some_and(|p| p.gen_id == gen_id) {
            return;
        }
        let Some(mut pending) = self.lsb_state.pending_launches.remove(&account_id) else { return };
        if pending.cancel.load(Ordering::Acquire) || !self.config.accounts.iter().any(|a| a.id == account_id) {
            return;
        }
        match result {
            Ok(prepared) => {
                if prepared.outcome.first_seen_tofu
                    && let Some(ref fp) = prepared.outcome.fingerprint_sha256
                    && fp.len() >= 12
                {
                    self.logs.info(
                        "lsb",
                        format!("Pinned first-seen TLS certificate for '{}' ({}…{})", pending.acc.name, &fp[..6], &fp[fp.len() - 6..]),
                    );
                }
                pending.spec.private_session = Some(PrivateSessionSpec {
                    account_id: prepared.outcome.session.account_id,
                    session_hash: prepared.outcome.session.session_hash,
                    resolved_server_ip: prepared.outcome.resolved_ipv4.octets(),
                    local_view_port: prepared.proxy.local_view_port(),
                    hairpin: pending.hairpin,
                    view_proxy_token: Some(prepared.proxy.view_proxy_token()),
                });
                if self.config.settings.launch_companions && !self.config.settings.companion_programs.is_empty() {
                    companion::start_companions(&self.config.settings.companion_programs, &self.logs);
                }
                let detached_old = self.supervisor.detach_and_sign_out(&account_id);
                let spawn_res = self.supervisor.launch_with_host_and_proxy(
                    pending.wrapper_host.as_deref(),
                    pending.spec,
                    &pending.inst,
                    detached_old,
                    Some(prepared.proxy),
                );
                let session = self.sessions.entry(account_id.clone()).or_default();
                match spawn_res {
                    Ok(used_ashita_cli) => {
                        session.bootstrapped_with_ashita = used_ashita_cli;
                        session.host_wrapper = pending.inst.wrapper;
                        session.host_low_va_compat = self.config.settings.low_va_compat;
                        session.lamp = AccountLamp::Working;
                        session.status_text = "Starting".into();
                        self.suspend_social_for_account(&account_id);
                    }
                    Err(err) => {
                        session.bootstrapped_with_ashita = false;
                        session.lamp = AccountLamp::Error;
                        session.status_text = "Host error".into();
                        self.logs.error("supervisor", format!("Launch '{}' failed: {err}", pending.acc.name));
                    }
                }
            }
            Err(err) => {
                let (short, full) = (concise_lsb_status(&err), err.to_string());
                self.logs.error("lsb", format!("Private-server login failed for '{}': {full}", pending.acc.name));
                if matches!(err, LsbError::FingerprintMismatch { .. }) {
                    self.lsb_state.set_status(account_id.clone(), false, false, full);
                }
                let session = self.sessions.entry(account_id).or_default();
                session.lamp = AccountLamp::Error;
                session.status_text = short;
            }
        }
    }

    fn finish_lsb_account_op(&mut self, account_id: String, kind: LsbAccountOpKind, saved_username: SecretString, saved_password: SecretString, result: Result<LsbAccountOpOutcome, LsbError>) {
        let acc_name = self.config.accounts.iter().find(|a| a.id == account_id)
            .map(|a| a.name.clone())
            .unwrap_or_else(|| account_id.clone());
        match result {
            Ok(outcome) => {
                self.persist_lsb_vault_credentials(&account_id, &acc_name, saved_username.as_str(), saved_password.as_str());
                let base_msg = match kind {
                    LsbAccountOpKind::CreateAccount => "Server account created and credentials saved to vault.",
                    LsbAccountOpKind::ChangePassword => "Server password updated and saved to vault.",
                };
                let msg = if outcome.first_seen_tofu {
                    format!("{base_msg} Pinned server TLS certificate (TOFU).")
                } else {
                    base_msg.into()
                };
                self.logs.info("lsb", format!("'{acc_name}': {msg}"));
                self.lsb_state.set_status(account_id, false, true, msg);
            }
            Err(err) => {
                let msg = err.to_string();
                self.logs.warn("lsb", format!("'{acc_name}' account action failed: {msg}"));
                self.lsb_state.set_status(account_id, false, false, msg);
            }
        }
    }
}
