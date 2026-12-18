use super::drive::{drive_connected_stream, SessionDriveCtx};
use super::process::{
    canonical_prefix_key, signal_host_exited, verify_reattach_target_process,
};
#[cfg(not(target_os = "windows"))]
use super::{PendingSiblingRequest, SiblingAnchorHandle, SiblingSpawnAttempt, SIBLING_SPAWN_TIMEOUT};
use super::{ActiveHost, ReattachTarget, SessionEvent, Supervisor, SupervisorError};
#[cfg(not(target_os = "windows"))]
use crate::runner;
#[cfg(not(target_os = "windows"))]
use crystal_ipc::GraphicsWrapper;
use crystal_ipc::{
    decode_token_hex, write_client_handshake, HostCommand, HostEvent, RuntimeStage,
};
use std::net::{SocketAddr, TcpStream};
#[cfg(not(target_os = "windows"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

impl Supervisor {
    #[cfg(not(target_os = "windows"))]
    pub(super) fn find_sibling_anchor(
        &self,
        target_prefix_key: &Option<PathBuf>,
        wrapper: GraphicsWrapper,
        disallow_ashita_anchor: bool,
    ) -> Option<SiblingAnchorHandle> {
        let guard = self.hosts.lock().ok()?;
        let picked = guard
            .iter()
            .find(|(_, h)| {
                h.matches_anchor(target_prefix_key, wrapper, disallow_ashita_anchor)
                    && !h.used_ashita_cli
            })
            .or_else(|| {
                guard.iter().find(|(_, h)| {
                    h.matches_anchor(target_prefix_key, wrapper, disallow_ashita_anchor)
                })
            });
        picked.map(|(id, h)| {
            (
                id.clone(),
                h.session_id,
                h.cmd_tx.clone(),
                Arc::clone(&h.supports_sibling_spawn),
            )
        })
    }

    #[cfg(not(target_os = "windows"))]
    pub(super) fn try_spawn_via_sibling_anchor(
        &self,
        target_prefix_key: &Option<PathBuf>,
        wrapper: GraphicsWrapper,
        disallow_ashita_anchor: bool,
        mut plan: runner::SiblingLaunchPlan,
    ) -> SiblingSpawnAttempt {
        let Some((anchor_id, anchor_session_id, anchor_cmd_tx, anchor_supports)) =
            self.find_sibling_anchor(target_prefix_key, wrapper, disallow_ashita_anchor)
        else {
            return SiblingSpawnAttempt::Declined;
        };
        let request_id = self.next_sibling_req_id.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = mpsc::channel();
        if let Ok(mut pending) = self.pending_siblings.lock() {
            pending.insert(
                request_id,
                PendingSiblingRequest {
                    anchor_session_id,
                    reply_tx,
                },
            );
        } else {
            return SiblingSpawnAttempt::Declined;
        }
        let used_ashita_cli = plan.used_ashita_cli;
        if let Err(mpsc::SendError(failed)) = anchor_cmd_tx.send(Some(HostCommand::SpawnSibling {
            request_id,
            exe: std::mem::take(&mut plan.exe),
            args: std::mem::take(&mut plan.args),
            cwd: std::mem::take(&mut plan.cwd),
            env: std::mem::take(&mut plan.env),
        })) {
            if let Some(mut failed) = failed {
                failed.zeroize_secrets();
            }
            if let Ok(mut pending) = self.pending_siblings.lock() {
                pending.remove(&request_id);
            }
            return SiblingSpawnAttempt::Declined;
        }

        let wait_res = reply_rx.recv_timeout(SIBLING_SPAWN_TIMEOUT);
        if let Ok(mut pending) = self.pending_siblings.lock() {
            pending.remove(&request_id);
        }
        match wait_res {
            Ok(outcome) if outcome.ok => SiblingSpawnAttempt::Spawned {
                anchor_id,
                win32_pid: outcome.pid,
                used_ashita_cli,
            },
            Ok(outcome) => {
                let err_msg = outcome
                    .error
                    .unwrap_or_else(|| "CreateProcessW failed".into());
                let lower = err_msg.to_ascii_lowercase();
                if lower.contains("unavailable") || lower.contains("not implemented") {
                    anchor_supports.store(false, Ordering::Release);
                }
                self.logs.info(
                    "supervisor",
                    format!(
                        "Sibling spawn via anchor '{anchor_id}' declined ({err_msg}); falling back to direct Linux runner"
                    ),
                );
                SiblingSpawnAttempt::Declined
            }
            Err(_) => {
                // Transient Wine/Proton stutter — keep anchor eligible for future launches,
                // and signal caller to bind a fresh IPC listener/token for the direct fallback.
                self.logs.warn(
                    "supervisor",
                    format!(
                        "Sibling spawn via anchor '{anchor_id}' timed out; falling back to direct Linux runner on a fresh IPC listener"
                    ),
                );
                SiblingSpawnAttempt::TimedOut
            }
        }
    }

    /// Reattach to an already-running live `pol.exe` from a previous Crystal Launcher session
    /// using its ephemeral loopback port and 32-byte authenticated reattach token.
    pub fn reattach(&self, target: ReattachTarget<'_>) -> Result<(), SupervisorError> {
        let ReattachTarget {
            account_id,
            display_name,
            reattach_port,
            token_hex,
            expected_pid,
            expected_start_time,
            install,
            bootstrapped_with_ashita,
            host_wrapper,
        } = target;
        #[cfg(target_os = "windows")]
        let _ = bootstrapped_with_ashita;
        {
            let guard = self.lock_hosts()?;
            if guard.contains_key(&account_id) {
                return Err(SupervisorError::AlreadyRunning(account_id));
            }
        }
        verify_reattach_target_process(expected_pid, expected_start_time)?;
        let token = decode_token_hex(token_hex)?;
        let addr = SocketAddr::from(([127, 0, 0, 1], reattach_port));
        let mut last_err = None;
        let mut connected = None;
        for attempt in 0..4 {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(350)) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt < 3 {
                        thread::sleep(Duration::from_millis(150));
                    }
                }
            }
        }
        let mut stream = match connected {
            Some(s) => s,
            None => {
                return Err(SupervisorError::Io(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "reattach connect failed",
                    )
                })));
            }
        };
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        write_client_handshake(&mut stream, &token)?;
        stream.set_write_timeout(None)?;
        stream.set_read_timeout(None)?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<Option<HostCommand>>();
        let writer_close_tx = cmd_tx.clone();
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let detached = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let supports_sibling_spawn = Arc::new(AtomicBool::new(false));
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let prefix_key = install.and_then(canonical_prefix_key);
        #[cfg(not(target_os = "windows"))]
        let prefix_key_for_drive = prefix_key.clone();
        {
            let mut guard = self.lock_hosts()?;
            guard.insert(
                account_id.clone(),
                ActiveHost {
                    session_id,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    connected: Arc::clone(&connected),
                    supports_sibling_spawn: Arc::clone(&supports_sibling_spawn),
                    token_hex: token_hex.to_string(),
                    prefix_key,
                    wrapper: host_wrapper,
                    #[cfg(not(target_os = "windows"))]
                    used_ashita_cli: bootstrapped_with_ashita,
                    child_pid: (cfg!(windows) && expected_pid > 0).then_some(expected_pid),
                    exited: Arc::clone(&exited),
                    lsb_proxy: None,
                },
            );
        }

        self.logs.info(
            "supervisor",
            format!(
                "Reattached to live FFXI host for '{display_name}' on 127.0.0.1:{reattach_port}"
            ),
        );

        let hosts = Arc::clone(&self.hosts);
        #[cfg(not(target_os = "windows"))]
        let pending_siblings = Arc::clone(&self.pending_siblings);
        let evt_tx = self.evt_tx.clone();
        let logs = self.logs.clone();
        thread::spawn(move || {
            let ctx = SessionDriveCtx {
                account_id: &account_id,
                session_id,
                detached: &detached,
                connected: &connected,
                supports_sibling_spawn: &supports_sibling_spawn,
                hosts: &hosts,
                #[cfg(not(target_os = "windows"))]
                prefix_key: prefix_key_for_drive.as_ref(),
                #[cfg(not(target_os = "windows"))]
                pending_siblings: &pending_siblings,
                evt_tx: &evt_tx,
                logs: &logs,
            };
            let outcome = drive_connected_stream(stream, cmd_rx, writer_close_tx, &ctx);
            let (clean_exit_seen, reported_code) = match outcome {
                Ok(pair) => pair,
                Err(err) => {
                    if !detached.load(Ordering::Acquire) {
                        logs.warn(
                            format!("host::{account_id}"),
                            format!("Reattached IPC session ended: {err}"),
                        );
                    }
                    (false, None)
                }
            };
            signal_host_exited(&exited);
            let exit_code = reported_code.unwrap_or(if clean_exit_seen { 0 } else { -1 });
            if !detached.load(Ordering::Acquire) {
                let _ = evt_tx.send(SessionEvent {
                    account_id: account_id.clone(),
                    event: HostEvent::Stage(RuntimeStage::Exited { code: exit_code }),
                });
                logs.info(
                    "supervisor",
                    format!("Reattached host '{account_id}' exited with code {exit_code}"),
                );
            }
        });

        Ok(())
    }
}
