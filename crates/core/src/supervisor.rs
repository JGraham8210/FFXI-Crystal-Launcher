mod drive;
mod process;
mod reattach;
#[cfg(test)]
mod tests;

use crate::config::Installation;
use crate::logging::LogRing;
use crate::lsb_proxy::LsbLobbyProxy;
use crate::runner::{self, RunnerError};
use crystal_ipc::{
    encode_token_hex, GraphicsWrapper, HostCommand, HostEvent, LaunchSpec, ParkSpec, RuntimeStage,
    WireError,
};
use drive::{accept_and_drive, SessionDriveCtx};
use process::{
    canonical_prefix_key, force_terminate_host_pid, reap_child_without_blocking_siblings,
    signal_host_exited, terminate_spawned_child,
};
use rand::RngCore;
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("account '{0}' already has an active host")]
    AlreadyRunning(String),
    #[error("IPC listener error: {0}")]
    Io(#[from] std::io::Error),
    #[error("runner error: {0}")]
    Runner(#[from] RunnerError),
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("account '{0}' is not running")]
    NotRunning(String),
}

#[derive(Debug, Clone)]
pub struct SessionEvent {
    pub account_id: String,
    pub event: HostEvent,
}

/// Connection target for reattaching to an already-running `pol.exe` from a previous session.
pub struct ReattachTarget<'a> {
    pub account_id: String,
    pub display_name: &'a str,
    pub reattach_port: u16,
    pub token_hex: &'a str,
    pub expected_pid: u32,
    pub expected_start_time: u64,
    pub install: Option<&'a Installation>,
    pub bootstrapped_with_ashita: bool,
    pub host_wrapper: GraphicsWrapper,
}

#[cfg(not(target_os = "windows"))]
pub(super) fn has_remaining_prefix_sibling(
    guard: &HashMap<String, ActiveHost>,
    prefix_key: Option<&PathBuf>,
    exclude_account_id: Option<&str>,
) -> bool {
    guard.iter().any(|(id, h)| {
        if exclude_account_id.is_some_and(|ex| ex == id) {
            return false;
        }
        match prefix_key {
            Some(key) => h.prefix_key.as_ref() == Some(key),
            None => true,
        }
    })
}

pub(super) struct ActiveHost {
    pub session_id: u64,
    pub cmd_tx: Sender<Option<HostCommand>>,
    pub detached: Arc<AtomicBool>,
    pub connected: Arc<AtomicBool>,
    pub supports_sibling_spawn: Arc<AtomicBool>,
    pub token_hex: String,
    pub prefix_key: Option<PathBuf>,
    pub wrapper: GraphicsWrapper,
    #[cfg(not(target_os = "windows"))]
    pub used_ashita_cli: bool,
    pub child_pid: Option<u32>,
    pub exited: Arc<(Mutex<bool>, Condvar)>,
    pub lsb_proxy: Option<LsbLobbyProxy>,
}

impl ActiveHost {
    pub(super) fn matches_anchor(
        &self,
        target_prefix_key: &Option<PathBuf>,
        wrapper: GraphicsWrapper,
        disallow_ashita_anchor: bool,
    ) -> bool {
        let prefix_ok = match target_prefix_key {
            Some(key) => self.prefix_key.as_ref() == Some(key),
            None => true,
        };
        #[cfg(not(target_os = "windows"))]
        let ashita_ok = !(disallow_ashita_anchor && self.used_ashita_cli);
        #[cfg(target_os = "windows")]
        let ashita_ok = {
            let _ = disallow_ashita_anchor;
            true
        };
        prefix_ok
            && self.wrapper == wrapper
            && self.connected.load(Ordering::Acquire)
            && self.supports_sibling_spawn.load(Ordering::Acquire)
            && !self.detached.load(Ordering::Acquire)
            && ashita_ok
    }
}

enum SessionStart {
    Launch(Box<LaunchSpec>),
    Park(ParkSpec),
}

#[cfg(not(target_os = "windows"))]
#[derive(Debug, Clone)]
pub(super) struct SiblingSpawnOutcome {
    pub ok: bool,
    pub pid: Option<u32>,
    pub error: Option<String>,
}

#[cfg(not(target_os = "windows"))]
pub(super) struct PendingSiblingRequest {
    pub anchor_session_id: u64,
    pub reply_tx: Sender<SiblingSpawnOutcome>,
}

#[cfg(not(target_os = "windows"))]
pub(super) type PendingSiblingsMap = Arc<Mutex<HashMap<u64, PendingSiblingRequest>>>;

#[cfg(not(target_os = "windows"))]
pub(super) type SiblingAnchorHandle = (String, u64, Sender<Option<HostCommand>>, Arc<AtomicBool>);

#[cfg(not(target_os = "windows"))]
pub(super) enum SiblingSpawnAttempt {
    Spawned {
        anchor_id: String,
        win32_pid: Option<u32>,
        used_ashita_cli: bool,
    },
    Declined,
    TimedOut,
}

#[cfg(not(target_os = "windows"))]
pub(super) const SIBLING_SPAWN_TIMEOUT: Duration = Duration::from_millis(2500);

/// Direct 2-tier supervisor: owns one authenticated `127.0.0.1` loopback connection per 32-bit `pol.exe`.
pub struct Supervisor {
    host_exe: PathBuf,
    data_dir: Option<PathBuf>,
    logs: LogRing,
    hosts: Arc<Mutex<HashMap<String, ActiveHost>>>,
    #[cfg(not(target_os = "windows"))]
    pending_siblings: PendingSiblingsMap,
    evt_tx: Sender<SessionEvent>,
    next_session_id: AtomicU64,
    #[cfg(not(target_os = "windows"))]
    next_sibling_req_id: AtomicU64,
}

impl Supervisor {
    pub fn new(host_exe: PathBuf, logs: LogRing) -> (Self, Receiver<SessionEvent>) {
        let (evt_tx, evt_rx) = mpsc::channel();
        (
            Self {
                host_exe,
                data_dir: None,
                logs,
                hosts: Arc::new(Mutex::new(HashMap::new())),
                #[cfg(not(target_os = "windows"))]
                pending_siblings: Arc::new(Mutex::new(HashMap::new())),
                evt_tx,
                next_session_id: AtomicU64::new(1),
                #[cfg(not(target_os = "windows"))]
                next_sibling_req_id: AtomicU64::new(1),
            },
            evt_rx,
        )
    }

    pub fn with_data_dir(mut self, data_dir: PathBuf) -> Self {
        self.data_dir = Some(data_dir);
        self
    }

    pub fn detach_and_sign_out(&self, account_id: &str) -> bool {
        let removed = self.hosts.lock().ok().and_then(|mut g| g.remove(account_id));
        if let Some(mut host) = removed {
            host.detached.store(true, Ordering::Release);
            host.connected.store(false, Ordering::Release);
            let _ = host.cmd_tx.send(Some(HostCommand::SignOut));
            drop(host.lsb_proxy.take());
            true
        } else {
            false
        }
    }

    /// Gracefully stop multiple hosts in parallel against one shared `timeout` deadline so
    /// shutting down N accounts never freezes the UI for `N * timeout`.
    pub fn stop_and_wait_many(
        &self,
        account_ids: &[String],
        make_cmd: impl Fn() -> HostCommand,
        timeout: Duration,
    ) -> usize {
        if account_ids.is_empty() {
            return 0;
        }
        let mut hosts: Vec<ActiveHost> = Vec::with_capacity(account_ids.len());
        if let Ok(mut guard) = self.hosts.lock() {
            for id in account_ids {
                if let Some(host) = guard.remove(id) {
                    hosts.push(host);
                }
            }
        }
        let count = hosts.len();
        if count == 0 {
            return 0;
        }
        for host in &hosts {
            host.detached.store(true, Ordering::Release);
            host.connected.store(false, Ordering::Release);
            let _ = host.cmd_tx.send(Some(make_cmd()));
        }

        let grace = ((timeout * 2) / 3)
            .max(Duration::from_millis(200))
            .min(timeout);
        let started = Instant::now();
        let grace_deadline = started + grace;
        let final_deadline = started + timeout;

        let mut pending_force: Vec<ActiveHost> = Vec::new();
        for mut host in hosts {
            let remaining = grace_deadline.saturating_duration_since(Instant::now());
            let (lock, cvar) = &*host.exited;
            let exited_gracefully = if let Ok(guard) = lock.lock() {
                if *guard || remaining.is_zero() {
                    *guard
                } else {
                    cvar.wait_timeout_while(guard, remaining, |done| !*done)
                        .map(|(g, _)| *g)
                        .unwrap_or(false)
                }
            } else {
                false
            };
            if exited_gracefully {
                drop(host.cmd_tx);
                drop(host.lsb_proxy.take());
            } else {
                let _ = host.cmd_tx.send(Some(HostCommand::ForceTerminate));
                #[cfg(not(target_os = "windows"))]
                let has_prefix_sibling = self.hosts.lock().ok().is_some_and(|guard| {
                    has_remaining_prefix_sibling(&guard, host.prefix_key.as_ref(), None)
                });
                #[cfg(target_os = "windows")]
                let has_prefix_sibling = false;
                if !has_prefix_sibling
                    && let Some(pid) = host.child_pid
                {
                    force_terminate_host_pid(pid);
                }
                pending_force.push(host);
            }
        }
        for mut host in pending_force {
            drop(host.cmd_tx);
            let remaining = final_deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero()
                && let Ok(guard) = host.exited.0.lock()
                && !*guard
            {
                let _ = host
                    .exited
                    .1
                    .wait_timeout_while(guard, remaining, |done| !*done);
            }
            drop(host.lsb_proxy.take());
        }
        count
    }

    pub(super) fn lock_hosts(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<String, ActiveHost>>, SupervisorError> {
        self.hosts
            .lock()
            .map_err(|_| SupervisorError::Io(std::io::Error::other("host table lock poisoned")))
    }

    pub fn host_exe(&self) -> &std::path::Path {
        &self.host_exe
    }

    pub fn launch(
        &self,
        spec: LaunchSpec,
        install: &Installation,
    ) -> Result<bool, SupervisorError> {
        self.launch_with_host(None, spec, install, false)
    }

    pub fn launch_with_host(
        &self,
        host_override: Option<&std::path::Path>,
        spec: LaunchSpec,
        install: &Installation,
        force_prefix_active: bool,
    ) -> Result<bool, SupervisorError> {
        self.launch_with_host_and_proxy(host_override, spec, install, force_prefix_active, None)
    }

    pub fn launch_with_host_and_proxy(
        &self,
        host_override: Option<&std::path::Path>,
        spec: LaunchSpec,
        install: &Installation,
        force_prefix_active: bool,
        lsb_proxy: Option<LsbLobbyProxy>,
    ) -> Result<bool, SupervisorError> {
        self.spawn_session_host(
            host_override,
            SessionStart::Launch(Box::new(spec)),
            install,
            force_prefix_active,
            lsb_proxy,
        )
    }

    pub fn park_with_host(
        &self,
        spec: ParkSpec,
        install: &Installation,
        host_override: Option<&std::path::Path>,
    ) -> Result<(), SupervisorError> {
        let _ =
            self.spawn_session_host(host_override, SessionStart::Park(spec), install, false, None)?;
        Ok(())
    }

    fn spawn_session_host(
        &self,
        host_override: Option<&Path>,
        start: SessionStart,
        install: &Installation,
        force_prefix_active: bool,
        lsb_proxy: Option<LsbLobbyProxy>,
    ) -> Result<bool, SupervisorError> {
        let (account_id, display_name, is_launch) = match &start {
            SessionStart::Launch(s) => (s.account_id.clone(), s.display_name.clone(), true),
            SessionStart::Park(s) => (s.account_id.clone(), s.display_name.clone(), false),
        };
        let target_prefix_key = canonical_prefix_key(install);
        let existing_prefix_active = {
            let guard = self.lock_hosts()?;
            if guard.contains_key(&account_id) {
                return Err(SupervisorError::AlreadyRunning(account_id));
            }
            force_prefix_active
                || match &target_prefix_key {
                    Some(key) => guard.values().any(|h| h.prefix_key.as_ref() == Some(key)),
                    None => !guard.is_empty(),
                }
        };

        let effective_host = host_override.unwrap_or(&self.host_exe);
        let (listener, addr, token, token_hex, sibling_spawned) = {
            let mut listener = TcpListener::bind("127.0.0.1:0")?;
            let mut addr = listener.local_addr()?.to_string();
            let mut token = [0u8; 32];
            rand::rng().fill_bytes(&mut token);
            let mut token_hex = encode_token_hex(&token);

            #[cfg(not(target_os = "windows"))]
            let sibling_spawned: Option<(String, Option<u32>, bool)> = {
                let sibling_attempt = match &start {
                    SessionStart::Launch(spec) => {
                        let plan = runner::plan_linux_sibling_launch(
                            effective_host,
                            spec,
                            install,
                            &addr,
                            &token_hex,
                        )?;
                        let disallow_ashita_anchor =
                            spec.hook == crystal_ipc::HookLayer::Ashita4 && !plan.used_ashita_cli;
                        self.try_spawn_via_sibling_anchor(
                            &target_prefix_key,
                            install.wrapper,
                            disallow_ashita_anchor,
                            plan,
                        )
                    }
                    SessionStart::Park(_) => {
                        let plan = runner::plan_linux_sibling_park(
                            effective_host,
                            install,
                            &addr,
                            &token_hex,
                        )?;
                        self.try_spawn_via_sibling_anchor(
                            &target_prefix_key,
                            install.wrapper,
                            false,
                            plan,
                        )
                    }
                };
                match sibling_attempt {
                    SiblingSpawnAttempt::Spawned {
                        anchor_id,
                        win32_pid,
                        used_ashita_cli,
                    } => Some((anchor_id, win32_pid, used_ashita_cli)),
                    SiblingSpawnAttempt::TimedOut => {
                        // Drop the timed-out listener and allocate a fresh loopback port + token so any
                        // late-arriving sibling process fails fast instead of racing the direct fallback.
                        drop(listener);
                        listener = TcpListener::bind("127.0.0.1:0")?;
                        addr = listener.local_addr()?.to_string();
                        rand::rng().fill_bytes(&mut token);
                        token_hex = encode_token_hex(&token);
                        None
                    }
                    SiblingSpawnAttempt::Declined => None,
                }
            };
            #[cfg(target_os = "windows")]
            let sibling_spawned: Option<(String, Option<u32>, bool)> = {
                let _ = (&mut listener, &mut addr, &mut token_hex);
                None
            };
            (listener, addr, token, token_hex, sibling_spawned)
        };

        let (mut child_opt, used_ashita_cli, sibling_anchor_info) =
            if let Some((anchor_id, win32_pid, ashita_cli)) = sibling_spawned {
                (None, ashita_cli, Some((anchor_id, win32_pid)))
            } else {
                match &start {
                    SessionStart::Launch(spec) => {
                        let spawned = runner::spawn_host_in_data_dir(
                            effective_host,
                            spec,
                            install,
                            &addr,
                            &token_hex,
                            existing_prefix_active,
                            self.data_dir.as_deref(),
                        )?;
                        (Some(spawned.child), spawned.used_ashita_cli, None)
                    }
                    SessionStart::Park(_) => {
                        let child = runner::spawn_parked_host_in_data_dir(
                            effective_host,
                            install,
                            &addr,
                            &token_hex,
                            existing_prefix_active,
                            self.data_dir.as_deref(),
                        )?;
                        (Some(child), false, None)
                    }
                }
            };

        let (cmd_tx, cmd_rx) = mpsc::channel::<Option<HostCommand>>();
        let writer_close_tx = cmd_tx.clone();
        let initial_cmd = match start {
            SessionStart::Launch(spec) => {
                #[cfg(not(target_os = "windows"))]
                let spec = {
                    let mut spec = spec;
                    runner::prepare_spec_for_wine(&mut spec, install);
                    spec
                };
                HostCommand::Launch(spec)
            }
            SessionStart::Park(spec) => {
                #[cfg(not(target_os = "windows"))]
                let wire_spec = {
                    let mut translated = spec;
                    runner::prepare_park_for_wine(&mut translated, install);
                    translated
                };
                #[cfg(target_os = "windows")]
                let wire_spec = spec;
                HostCommand::Park(Box::new(wire_spec))
            }
        };
        let _ = cmd_tx.send(Some(initial_cmd));

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let detached = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let supports_sibling_spawn = Arc::new(AtomicBool::new(false));
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let child_pid = if cfg!(target_os = "windows") && used_ashita_cli {
            None
        } else {
            child_opt.as_ref().map(std::process::Child::id)
        };
        #[cfg(not(target_os = "windows"))]
        let prefix_key_for_reap = target_prefix_key.clone();
        {
            let mut guard = self.lock_hosts()?;
            if guard.contains_key(&account_id) {
                #[cfg(not(target_os = "windows"))]
                let skip_kill = has_remaining_prefix_sibling(
                    &guard,
                    target_prefix_key.as_ref(),
                    None,
                );
                #[cfg(target_os = "windows")]
                let skip_kill = false;
                if !skip_kill
                    && let Some(ref mut proc_child) = child_opt
                {
                    terminate_spawned_child(proc_child);
                }
                return Err(SupervisorError::AlreadyRunning(account_id));
            }
            guard.insert(
                account_id.clone(),
                ActiveHost {
                    session_id,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    connected: Arc::clone(&connected),
                    supports_sibling_spawn: Arc::clone(&supports_sibling_spawn),
                    token_hex: token_hex.clone(),
                    prefix_key: target_prefix_key,
                    wrapper: install.wrapper,
                    #[cfg(not(target_os = "windows"))]
                    used_ashita_cli,
                    child_pid,
                    exited: Arc::clone(&exited),
                    lsb_proxy,
                },
            );
        }

        let via_note = if used_ashita_cli {
            " via Ashita-cli.exe"
        } else if host_override.is_some() {
            " via wrapper host"
        } else {
            ""
        };
        let kind_label = if is_launch { "host" } else { "warm standby host" };
        let verb = if is_launch { "Spawned" } else { "Parked" };
        if let Some((anchor_id, win32_pid)) = sibling_anchor_info {
            let pid_str = win32_pid
                .map(|p| format!("win32 pid {p}"))
                .unwrap_or_else(|| "win32 pid pending".into());
            self.logs.info(
                "supervisor",
                format!(
                    "{verb} sibling {kind_label} for '{display_name}'{via_note} via anchor '{anchor_id}' ({pid_str}) on {addr}"
                ),
            );
        } else {
            self.logs.info(
                "supervisor",
                format!(
                    "{verb} {kind_label} for '{display_name}'{via_note} (pid {}) on {addr}",
                    child_pid.unwrap_or(0)
                ),
            );
        }
        if is_launch {
            let _ = self.evt_tx.send(SessionEvent {
                account_id: account_id.clone(),
                event: HostEvent::Stage(RuntimeStage::Spawning),
            });
        }

        let hosts = Arc::clone(&self.hosts);
        #[cfg(not(target_os = "windows"))]
        let pending_siblings = Arc::clone(&self.pending_siblings);
        let evt_tx = self.evt_tx.clone();
        let logs = self.logs.clone();
        let ended_label = if is_launch {
            "IPC session ended"
        } else {
            "Warm standby IPC ended"
        };

        thread::spawn(move || {
            let ctx = SessionDriveCtx {
                account_id: &account_id,
                session_id,
                detached: &detached,
                connected: &connected,
                supports_sibling_spawn: &supports_sibling_spawn,
                hosts: &hosts,
                #[cfg(not(target_os = "windows"))]
                prefix_key: prefix_key_for_reap.as_ref(),
                #[cfg(not(target_os = "windows"))]
                pending_siblings: &pending_siblings,
                evt_tx: &evt_tx,
                logs: &logs,
            };
            let outcome = accept_and_drive(
                listener,
                token,
                child_opt.as_mut(),
                used_ashita_cli,
                cmd_rx,
                writer_close_tx,
                &ctx,
            );
            let (clean_exit_seen, reported_code) = match outcome {
                Ok(pair) => pair,
                Err(err) => {
                    if !detached.load(Ordering::Acquire) {
                        logs.error(format!("host::{account_id}"), format!("{ended_label}: {err}"));
                    }
                    (false, None)
                }
            };
            #[cfg(not(target_os = "windows"))]
            let has_prefix_sibling = if let Ok(mut guard) = hosts.lock() {
                if guard
                    .get(&account_id)
                    .is_some_and(|h| h.session_id == session_id)
                {
                    guard.remove(&account_id);
                }
                match prefix_key_for_reap.as_ref() {
                    Some(key) => guard.values().any(|h| h.prefix_key.as_ref() == Some(key)),
                    None => !guard.is_empty(),
                }
            } else {
                false
            };
            #[cfg(target_os = "windows")]
            if let Ok(mut guard) = hosts.lock()
                && guard
                    .get(&account_id)
                    .is_some_and(|h| h.session_id == session_id)
            {
                guard.remove(&account_id);
            }
            let raw_wait_code = reap_child_without_blocking_siblings(
                child_opt,
                #[cfg(not(target_os = "windows"))]
                has_prefix_sibling,
            );
            signal_host_exited(&exited);
            let exit_code = if let Some(code) = reported_code {
                code
            } else if let Some(code) = raw_wait_code
                && code != 0
            {
                code
            } else if clean_exit_seen {
                0
            } else {
                -1
            };
            if !detached.load(Ordering::Acquire) {
                let _ = evt_tx.send(SessionEvent {
                    account_id: account_id.clone(),
                    event: HostEvent::Stage(RuntimeStage::Exited { code: exit_code }),
                });
                logs.info(
                    "supervisor",
                    format!("Host '{account_id}' exited with code {exit_code}"),
                );
            }
        });

        Ok(used_ashita_cli)
    }

    pub fn host_exe_exists(&self) -> bool {
        self.host_exe.is_file()
    }

    pub fn has_host(&self, account_id: &str) -> bool {
        self.hosts
            .lock()
            .map(|g| g.contains_key(account_id))
            .unwrap_or(false)
    }

    pub fn session_token_hex(&self, account_id: &str) -> Option<String> {
        self.hosts
            .lock()
            .ok()
            .and_then(|g| g.get(account_id).map(|h| h.token_hex.clone()))
    }

    pub fn send(&self, account_id: &str, mut cmd: HostCommand) -> Result<(), SupervisorError> {
        let guard = match self.lock_hosts() {
            Ok(g) => g,
            Err(err) => {
                cmd.zeroize_secrets();
                return Err(err);
            }
        };
        let Some(host) = guard.get(account_id) else {
            cmd.zeroize_secrets();
            return Err(SupervisorError::NotRunning(account_id.to_string()));
        };
        if let Err(mpsc::SendError(failed)) = host.cmd_tx.send(Some(cmd)) {
            if let Some(mut failed) = failed {
                failed.zeroize_secrets();
            }
            return Err(SupervisorError::NotRunning(account_id.to_string()));
        }
        Ok(())
    }

    pub fn active_count(&self) -> usize {
        self.hosts.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn has_active_host_in_prefix(&self, install: &Installation) -> bool {
        let target = canonical_prefix_key(install);
        let Ok(guard) = self.hosts.lock() else {
            return false;
        };
        match target {
            Some(ref key) => guard.values().any(|h| h.prefix_key.as_ref() == Some(key)),
            None => !guard.is_empty(),
        }
    }

    pub fn has_connected_anchor_in_prefix(&self, install: &Installation) -> bool {
        let target = canonical_prefix_key(install);
        let Ok(guard) = self.hosts.lock() else {
            return false;
        };
        guard
            .values()
            .any(|h| h.matches_anchor(&target, install.wrapper, false))
    }

    /// True only when a non-detached host matching this prefix and graphics wrapper is still
    /// booting (has not completed its `Hello` handshake yet). Prevents `wait_for_cold_anchor`
    /// from starving indefinitely behind a connected host that lacks sibling-spawn support or
    /// runs under a different wrapper.
    pub fn has_connecting_anchor_in_prefix(&self, install: &Installation) -> bool {
        let target = canonical_prefix_key(install);
        let Ok(guard) = self.hosts.lock() else {
            return false;
        };
        guard.values().any(|h| {
            let prefix_ok = match &target {
                Some(key) => h.prefix_key.as_ref() == Some(key),
                None => true,
            };
            prefix_ok
                && h.wrapper == install.wrapper
                && !h.connected.load(Ordering::Acquire)
                && !h.detached.load(Ordering::Acquire)
        })
    }
}
