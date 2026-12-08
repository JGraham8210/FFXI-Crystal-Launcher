use crate::config::Installation;
use crate::logging::LogRing;
use crate::runner::{self, RunnerError};
use crystal_ipc::{
    accept_server_handshake, decode_token_hex, encode_token_hex, read_frame,
    write_client_handshake, write_frame, HostCommand, HostEvent, LaunchSpec, LogLevel, ParkSpec,
    RuntimeStage, WireError,
};
use rand::RngCore;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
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

struct ActiveHost {
    session_id: u64,
    cmd_tx: Sender<HostCommand>,
    detached: Arc<AtomicBool>,
    token_hex: String,
    prefix_key: Option<PathBuf>,
    child_pid: Option<u32>,
    exited: Arc<(Mutex<bool>, Condvar)>,
}

/// Normalize an installation's Linux Wine/Proton prefix root so `existing_prefix_active`
/// (`PROTON_VERB=runinprefix` vs `waitforexitandrun`) is tracked per prefix rather than globally,
/// unifying `<root>` and `<root>/pfx` for Proton layouts.
fn canonical_prefix_key(install: &Installation) -> Option<PathBuf> {
    if cfg!(target_os = "windows") {
        return None;
    }
    let raw = install
        .wine_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| infer_prefix_from_install_dir(&install.ffxi_dir))
        .or_else(|| infer_prefix_from_install_dir(&install.pol_dir))
        .or_else(|| std::env::var_os("WINEPREFIX").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wine")))?;
    Some(normalize_prefix_root_path(&raw))
}

fn infer_prefix_from_install_dir(dir: &str) -> Option<PathBuf> {
    let path = Path::new(dir.trim());
    for ancestor in path.ancestors() {
        if ancestor
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("drive_c"))
        {
            return ancestor.parent().map(Path::to_path_buf);
        }
    }
    None
}

fn normalize_prefix_root_path(path: &Path) -> PathBuf {
    let base = if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("pfx"))
    {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf())
}

fn signal_host_exited(exited: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, cvar) = &**exited;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cvar.notify_all();
    }
}

fn force_terminate_host_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if !handle.is_null() {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let allowed = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
            {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                let base = full.rsplit(['\\', '/']).next().unwrap_or("");
                base.eq_ignore_ascii_case("pol.exe")
                    || base.eq_ignore_ascii_case("ashita-cli.exe")
                    || base.eq_ignore_ascii_case("xiloader.exe")
            } else {
                false
            };
            if allowed {
                let _ = TerminateProcess(handle, 0);
            }
            let _ = CloseHandle(handle);
        }
    }
    #[cfg(all(unix, target_os = "linux"))]
    {
        let self_pid = std::process::id();
        if crate::discovery::is_safe_ffxi_kill_target_linux(pid, self_pid) {
            let pid_s = pid.to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid_s])
                .status();
            thread::sleep(Duration::from_millis(150));
            if crate::discovery::is_safe_ffxi_kill_target_linux(pid, self_pid) {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", &pid_s])
                    .status();
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = pid;
    }
}

fn terminate_spawned_child(child: &mut std::process::Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(unix)]
    {
        let pid_s = child.id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid_s])
            .status();
        for _ in 0..8 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
}

fn verify_reattach_target_process(
    expected_pid: u32,
    expected_start_time: u64,
) -> Result<(), SupervisorError> {
    #[cfg(windows)]
    {
        if expected_pid == 0 {
            return Ok(());
        }
        unsafe {
            use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
            use windows_sys::Win32::System::Threading::{
                GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
                PROCESS_QUERY_LIMITED_INFORMATION,
            };
            const STILL_ACTIVE_CODE: u32 = 259;

            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, expected_pid);
            if handle.is_null() {
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("saved host pid {expected_pid} is no longer running"),
                )));
            }
            let mut exit_code: u32 = 0;
            let alive = GetExitCodeProcess(handle, &mut exit_code) != 0
                && exit_code == STILL_ACTIVE_CODE;
            if !alive {
                let _ = CloseHandle(handle);
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("saved host pid {expected_pid} has already exited"),
                )));
            }

            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let is_pol = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
                && {
                    let full = String::from_utf16_lossy(&buf[..len as usize]);
                    full.rsplit(['\\', '/'])
                        .next()
                        .is_some_and(|b| b.eq_ignore_ascii_case("pol.exe"))
                };
            if !is_pol {
                let _ = CloseHandle(handle);
                return Err(SupervisorError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("saved pid {expected_pid} is not pol.exe (PID reused)"),
                )));
            }

            if expected_start_time > 0 {
                let mut creation = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut exit_ft = creation;
                let mut kernel_ft = creation;
                let mut user_ft = creation;
                if GetProcessTimes(
                    handle,
                    &mut creation,
                    &mut exit_ft,
                    &mut kernel_ft,
                    &mut user_ft,
                ) != 0
                {
                    let actual = ((creation.dwHighDateTime as u64) << 32)
                        | (creation.dwLowDateTime as u64);
                    if actual != 0 && actual != expected_start_time {
                        let _ = CloseHandle(handle);
                        return Err(SupervisorError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "saved pid {expected_pid} creation time mismatch (PID reused)"
                            ),
                        )));
                    }
                }
            }

            let _ = CloseHandle(handle);
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        // Under Linux Wine/Proton, `Hello.pid` is a Win32 PID inside the Wine prefix rather
        // than a host `/proc/<pid>`, so reattach relies on the dedicated per-session
        // `reattach_token` mutual HMAC handshake.
        let _ = (expected_pid, expected_start_time);
        Ok(())
    }
}

/// Direct 2-tier supervisor: owns one authenticated `127.0.0.1` loopback connection per 32-bit `pol.exe`.
pub struct Supervisor {
    host_exe: PathBuf,
    logs: LogRing,
    hosts: Arc<Mutex<HashMap<String, ActiveHost>>>,
    evt_tx: Sender<SessionEvent>,
    next_session_id: AtomicU64,
}

impl Supervisor {
    pub fn new(host_exe: PathBuf, logs: LogRing) -> (Self, Receiver<SessionEvent>) {
        let (evt_tx, evt_rx) = mpsc::channel();
        (
            Self {
                host_exe,
                logs,
                hosts: Arc::new(Mutex::new(HashMap::new())),
                evt_tx,
                next_session_id: AtomicU64::new(1),
            },
            evt_rx,
        )
    }

    /// Detach an existing host for `account_id` and ask it to sign out in the background so
    /// a replacement host (e.g. switching into or out of `Ashita-cli.exe`) can spawn immediately
    /// without hitting `AlreadyRunning` or stale `Exited` events.
    pub fn detach_and_sign_out(&self, account_id: &str) -> bool {
        let removed = self.hosts.lock().ok().and_then(|mut g| g.remove(account_id));
        if let Some(host) = removed {
            host.detached.store(true, Ordering::Release);
            let _ = host.cmd_tx.send(HostCommand::SignOut);
            true
        } else {
            false
        }
    }

    /// Stop an active (warm-standby, pre-sign-in, or idle lobby) host for `account_id` and
    /// wait up to `timeout` for its OS process to exit so file locks on `pol.exe`, wrapper DLLs,
    /// and `polcore.dll` are released before wrapper updates or `POLP` patching.
    pub fn stop_and_wait(&self, account_id: &str, timeout: Duration) -> bool {
        let removed = self.hosts.lock().ok().and_then(|mut g| g.remove(account_id));
        let Some(host) = removed else {
            return false;
        };
        host.detached.store(true, Ordering::Release);
        let _ = host.cmd_tx.send(HostCommand::SignOut);
        drop(host.cmd_tx);

        let grace = ((timeout * 2) / 3)
            .max(Duration::from_millis(200))
            .min(timeout);
        let (lock, cvar) = &*host.exited;
        let exited_gracefully = if let Ok(guard) = lock.lock() {
            cvar.wait_timeout_while(guard, grace, |done| !*done)
                .map(|(g, _)| *g)
                .unwrap_or(false)
        } else {
            false
        };
        if !exited_gracefully {
            if let Some(pid) = host.child_pid {
                force_terminate_host_pid(pid);
            }
            let remaining = timeout.saturating_sub(grace);
            if !remaining.is_zero()
                && let Ok(guard) = lock.lock()
            {
                let _ = cvar.wait_timeout_while(guard, remaining, |done| !*done);
            }
        }
        true
    }

    pub fn host_exe(&self) -> &std::path::Path {
        &self.host_exe
    }

    /// Spawn a host process for `spec` and return `Ok(true)` if bootstrapped through `Ashita-cli.exe`.
    pub fn launch(
        &self,
        spec: LaunchSpec,
        install: &Installation,
    ) -> Result<bool, SupervisorError> {
        self.launch_with_host(None, spec, install, false)
    }

    /// Same as `launch`, allowing the caller to indicate an outgoing process is still closing in
    /// the same Linux Wine/Proton prefix (`PROTON_VERB=runinprefix`).
    pub fn launch_with_prefix_hint(
        &self,
        spec: LaunchSpec,
        install: &Installation,
        force_prefix_active: bool,
    ) -> Result<bool, SupervisorError> {
        self.launch_with_host(None, spec, install, force_prefix_active)
    }

    /// Spawn a host process using an optional isolated wrapper `pol.exe` override (e.g. `dgVoodoo2`).
    pub fn launch_with_host(
        &self,
        host_override: Option<&std::path::Path>,
        spec: LaunchSpec,
        install: &Installation,
        force_prefix_active: bool,
    ) -> Result<bool, SupervisorError> {
        let account_id = spec.account_id.clone();
        let target_prefix_key = canonical_prefix_key(install);
        let existing_prefix_active = {
            let guard = self.hosts.lock().unwrap();
            if guard.contains_key(&account_id) {
                return Err(SupervisorError::AlreadyRunning(account_id));
            }
            force_prefix_active
                || match &target_prefix_key {
                    Some(key) => guard.values().any(|h| h.prefix_key.as_ref() == Some(key)),
                    None => !guard.is_empty(),
                }
        };

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?.to_string();

        let mut token = [0u8; 32];
        rand::rng().fill_bytes(&mut token);
        let token_hex = encode_token_hex(&token);

        let effective_host = host_override.unwrap_or(&self.host_exe);
        let spawned = runner::spawn_host(
            effective_host,
            &spec,
            install,
            &addr,
            &token_hex,
            existing_prefix_active,
        )?;
        let mut child = spawned.child;
        let used_ashita_cli = spawned.used_ashita_cli;

        let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
        #[cfg(not(target_os = "windows"))]
        let wire_spec = {
            let mut translated = spec.clone();
            runner::prepare_spec_for_wine(&mut translated, install);
            translated
        };
        #[cfg(target_os = "windows")]
        let wire_spec = spec.clone();
        let _ = cmd_tx.send(HostCommand::Launch(Box::new(wire_spec)));

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let detached = Arc::new(AtomicBool::new(false));
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let child_pid = child.id();
        {
            let mut guard = self.hosts.lock().unwrap();
            guard.insert(
                account_id.clone(),
                ActiveHost {
                    session_id,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    token_hex: token_hex.clone(),
                    prefix_key: target_prefix_key,
                    child_pid: Some(child_pid),
                    exited: Arc::clone(&exited),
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
        self.logs.info(
            "supervisor",
            format!(
                "Spawned host for '{}'{via_note} (pid {}) on {}",
                spec.display_name,
                child.id(),
                addr
            ),
        );
        let _ = self.evt_tx.send(SessionEvent {
            account_id: account_id.clone(),
            event: HostEvent::Stage(RuntimeStage::Spawning),
        });

        let hosts = Arc::clone(&self.hosts);
        let evt_tx = self.evt_tx.clone();
        let logs = self.logs.clone();

        thread::spawn(move || {
            let outcome = accept_and_drive(
                listener,
                token,
                &account_id,
                session_id,
                &detached,
                Some(&mut child),
                used_ashita_cli,
                cmd_rx,
                &hosts,
                &evt_tx,
                &logs,
            );
            let (clean_exit_seen, reported_code) = match outcome {
                Ok(pair) => pair,
                Err(err) => {
                    if !detached.load(Ordering::Acquire) {
                        logs.error(
                            format!("host::{account_id}"),
                            format!("IPC session ended: {err}"),
                        );
                    }
                    (false, None)
                }
            };
            if let Ok(mut guard) = hosts.lock()
                && guard
                    .get(&account_id)
                    .is_some_and(|h| h.session_id == session_id)
            {
                guard.remove(&account_id);
            }
            let raw_wait_code = child
                .wait()
                .ok()
                .and_then(|s| s.code())
                .unwrap_or(-1);
            signal_host_exited(&exited);
            let exit_code = if let Some(code) = reported_code {
                code
            } else if raw_wait_code != 0 {
                raw_wait_code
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

    /// Return the 64-hex-char session auth token for an active host (used to persist reattach info).
    pub fn session_token_hex(&self, account_id: &str) -> Option<String> {
        self.hosts
            .lock()
            .ok()
            .and_then(|g| g.get(account_id).map(|h| h.token_hex.clone()))
    }

    /// Reattach to an already-running live `pol.exe` from a previous Crystal Launcher session
    /// using its ephemeral loopback port and 32-byte authenticated reattach token.
    #[allow(clippy::too_many_arguments)]
    pub fn reattach(
        &self,
        account_id: String,
        display_name: &str,
        reattach_port: u16,
        token_hex: &str,
        expected_pid: u32,
        expected_start_time: u64,
        install: Option<&Installation>,
    ) -> Result<(), SupervisorError> {
        {
            let guard = self.hosts.lock().unwrap();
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
            None => return Err(SupervisorError::Io(last_err.unwrap())),
        };
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        write_client_handshake(&mut stream, &token)?;
        stream.set_write_timeout(None)?;
        stream.set_read_timeout(None)?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let detached = Arc::new(AtomicBool::new(false));
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let prefix_key = install.and_then(canonical_prefix_key);
        {
            let mut guard = self.hosts.lock().unwrap();
            guard.insert(
                account_id.clone(),
                ActiveHost {
                    session_id,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    token_hex: token_hex.to_string(),
                    prefix_key,
                    child_pid: (expected_pid > 0).then_some(expected_pid),
                    exited: Arc::clone(&exited),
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
        let evt_tx = self.evt_tx.clone();
        let logs = self.logs.clone();
        thread::spawn(move || {
            let outcome = drive_connected_stream(
                stream,
                &account_id,
                session_id,
                &detached,
                cmd_rx,
                &hosts,
                &evt_tx,
                &logs,
            );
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

    /// Spawn a warm-standby 32-bit `pol.exe` host with zero credentials and zero network traffic,
    /// keeping the OS / Wine prefix and `polcore.dll` hot until `Launch` arrives.
    pub fn park(&self, spec: ParkSpec, install: &Installation) -> Result<(), SupervisorError> {
        self.park_with_host(spec, install, None)
    }

    /// Spawn a warm-standby 32-bit `pol.exe` host using an optional isolated wrapper `pol.exe`
    /// override (e.g. `dgVoodoo2`), keeping the OS / Wine prefix and `polcore.dll` hot until
    /// `Launch` arrives.
    pub fn park_with_host(
        &self,
        spec: ParkSpec,
        install: &Installation,
        host_override: Option<&std::path::Path>,
    ) -> Result<(), SupervisorError> {
        let account_id = spec.account_id.clone();
        let target_prefix_key = canonical_prefix_key(install);
        let existing_prefix_active = {
            let guard = self.hosts.lock().unwrap();
            if guard.contains_key(&account_id) {
                return Err(SupervisorError::AlreadyRunning(account_id));
            }
            match &target_prefix_key {
                Some(key) => guard.values().any(|h| h.prefix_key.as_ref() == Some(key)),
                None => !guard.is_empty(),
            }
        };

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?.to_string();

        let mut token = [0u8; 32];
        rand::rng().fill_bytes(&mut token);
        let token_hex = encode_token_hex(&token);

        let effective_host = host_override.unwrap_or(&self.host_exe);
        let mut child = runner::spawn_parked_host(
            effective_host,
            install,
            &addr,
            &token_hex,
            existing_prefix_active,
        )?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
        #[cfg(not(target_os = "windows"))]
        let wire_spec = {
            let mut translated = spec.clone();
            runner::prepare_park_for_wine(&mut translated, install);
            translated
        };
        #[cfg(target_os = "windows")]
        let wire_spec = spec.clone();
        let _ = cmd_tx.send(HostCommand::Park(Box::new(wire_spec)));

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let detached = Arc::new(AtomicBool::new(false));
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let child_pid = child.id();
        {
            let mut guard = self.hosts.lock().unwrap();
            guard.insert(
                account_id.clone(),
                ActiveHost {
                    session_id,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    token_hex: token_hex.clone(),
                    prefix_key: target_prefix_key,
                    child_pid: Some(child_pid),
                    exited: Arc::clone(&exited),
                },
            );
        }

        let wrapper_note = if host_override.is_some() {
            " via wrapper host"
        } else {
            ""
        };
        self.logs.info(
            "supervisor",
            format!(
                "Parked warm standby host for '{}'{wrapper_note} (pid {}) on {}",
                spec.display_name,
                child.id(),
                addr
            ),
        );

        let hosts = Arc::clone(&self.hosts);
        let evt_tx = self.evt_tx.clone();
        let logs = self.logs.clone();

        thread::spawn(move || {
            let outcome = accept_and_drive(
                listener,
                token,
                &account_id,
                session_id,
                &detached,
                Some(&mut child),
                false,
                cmd_rx,
                &hosts,
                &evt_tx,
                &logs,
            );
            if let Err(err) = outcome
                && !detached.load(Ordering::Acquire)
            {
                logs.error(
                    format!("host::{account_id}"),
                    format!("Warm standby IPC ended: {err}"),
                );
            }
            if let Ok(mut guard) = hosts.lock()
                && guard
                    .get(&account_id)
                    .is_some_and(|h| h.session_id == session_id)
            {
                guard.remove(&account_id);
            }
            let exit_code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
            signal_host_exited(&exited);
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

        Ok(())
    }

    pub fn send(&self, account_id: &str, cmd: HostCommand) -> Result<(), SupervisorError> {
        let guard = self.hosts.lock().unwrap();
        let host = guard
            .get(account_id)
            .ok_or_else(|| SupervisorError::NotRunning(account_id.to_string()))?;
        let _ = host.cmd_tx.send(cmd);
        Ok(())
    }

    pub fn active_count(&self) -> usize {
        self.hosts.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// True when at least one active host is running inside the same canonical Wine/Proton prefix
    /// as `install` (or any active host if `install` has no resolvable prefix).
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
}

#[allow(clippy::too_many_arguments)]
fn accept_and_drive(
    listener: TcpListener,
    token: [u8; 32],
    account_id: &str,
    session_id: u64,
    detached: &AtomicBool,
    mut child: Option<&mut std::process::Child>,
    used_ashita_cli: bool,
    cmd_rx: Receiver<HostCommand>,
    hosts: &Arc<Mutex<HashMap<String, ActiveHost>>>,
    evt_tx: &Sender<SessionEvent>,
    logs: &LogRing,
) -> Result<(bool, Option<i32>), WireError> {
    listener.set_nonblocking(true)?;
    let connect_budget_secs = if cfg!(target_os = "linux") { 90 } else { 30 };
    let connect_deadline = Instant::now() + Duration::from_secs(connect_budget_secs);
    let mut child_exit_at: Option<(Instant, i32)> = None;
    let stream = loop {
        if detached.load(Ordering::Acquire) {
            if let Some(proc_child) = child.as_deref_mut() {
                terminate_spawned_child(proc_child);
            }
            return Ok((true, Some(0)));
        }
        match listener.accept() {
            Ok((mut s, peer_addr)) => {
                if let Err(err) = s.set_nonblocking(false) {
                    logs.warn(
                        format!("host::{account_id}"),
                        format!("Bootstrap socket configuration failed from {peer_addr}: {err}"),
                    );
                    continue;
                }
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                match accept_server_handshake(&mut s, &token) {
                    Ok(()) => {
                        let _ = s.set_read_timeout(None);
                        let _ = s.set_write_timeout(None);
                        break s;
                    }
                    Err(err) => {
                        logs.warn(
                            format!("host::{account_id}"),
                            format!(
                                "Ignored unauthenticated connection on bootstrap listener from {peer_addr}: {err}"
                            ),
                        );
                        continue;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if child_exit_at.is_none()
                    && let Some(proc_child) = child.as_deref_mut()
                    && let Ok(Some(status)) = proc_child.try_wait()
                {
                    child_exit_at = Some((Instant::now(), status.code().unwrap_or(-1)));
                }
                if let Some((exited_at, code)) = child_exit_at {
                    // `Ashita-cli.exe` exits with code 0 right after resuming `pol.exe`, so allow
                    // a generous window for the spawned `pol.exe` to connect (45s on cold Linux
                    // Wine/umu-run boots, 15s on Windows).
                    let grace = if used_ashita_cli && code == 0 {
                        Duration::from_secs(if cfg!(target_os = "linux") { 45 } else { 15 })
                    } else {
                        Duration::from_secs(3)
                    };
                    if exited_at.elapsed() >= grace {
                        return Err(WireError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            if used_ashita_cli {
                                format!(
                                    "Ashita-cli.exe exited ({code}) before pol.exe connected over IPC (on Linux ensure vcrun2022/dotnet48 are installed)"
                                )
                            } else {
                                format!("host process exited ({code}) before connecting over IPC")
                            },
                        )));
                    }
                }
                if Instant::now() >= connect_deadline {
                    if let Some(proc_child) = child.as_deref_mut() {
                        terminate_spawned_child(proc_child);
                    }
                    return Err(WireError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out waiting for pol.exe IPC connection",
                    )));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                if let Some(proc_child) = child.as_deref_mut() {
                    terminate_spawned_child(proc_child);
                }
                return Err(WireError::Io(err));
            }
        }
    };

    drive_connected_stream(
        stream,
        account_id,
        session_id,
        detached,
        cmd_rx,
        hosts,
        evt_tx,
        logs,
    )
}

#[allow(clippy::too_many_arguments)]
fn drive_connected_stream(
    mut stream: TcpStream,
    account_id: &str,
    session_id: u64,
    detached: &AtomicBool,
    cmd_rx: Receiver<HostCommand>,
    hosts: &Arc<Mutex<HashMap<String, ActiveHost>>>,
    evt_tx: &Sender<SessionEvent>,
    logs: &LogRing,
) -> Result<(bool, Option<i32>), WireError> {
    let mut writer: TcpStream = stream.try_clone()?;
    let acct_for_writer = account_id.to_string();
    let logs_for_writer = logs.clone();
    let explicit_shutdown_sent = Arc::new(AtomicBool::new(false));
    let shutdown_flag_for_writer = Arc::clone(&explicit_shutdown_sent);

    let writer_thread = thread::spawn(move || {
        while let Ok(cmd) = cmd_rx.recv() {
            let is_shutdown = matches!(
                cmd,
                HostCommand::Shutdown | HostCommand::SignOut | HostCommand::ForceTerminate
            );
            if is_shutdown {
                shutdown_flag_for_writer.store(true, Ordering::Release);
            }
            if let Err(err) = write_frame(&mut writer, &cmd) {
                logs_for_writer.warn(
                    format!("host::{acct_for_writer}"),
                    format!("Command write failed: {err}"),
                );
                if matches!(err, WireError::Io(_)) {
                    break;
                }
            }
            if is_shutdown {
                break;
            }
        }
    });

    let mut clean_exit_seen = false;
    let mut reported_exit_code: Option<i32> = None;
    let mut read_err: Option<WireError> = None;
    loop {
        let event = match read_frame::<_, HostEvent>(&mut stream) {
            Ok(Some(ev)) => ev,
            Ok(None) => break,
            Err(WireError::Io(ref io_err))
                if (clean_exit_seen || explicit_shutdown_sent.load(Ordering::Acquire))
                    && matches!(
                        io_err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
            {
                break;
            }
            Err(err) => {
                read_err = Some(err);
                break;
            }
        };

        if let HostEvent::Stage(RuntimeStage::Exited { code }) = event {
            reported_exit_code = Some(code);
        } else if matches!(event, HostEvent::CrashNotice { .. } | HostEvent::FatalError { .. }) {
            reported_exit_code.get_or_insert(-1);
        }
        if matches!(
            event,
            HostEvent::Stage(
                RuntimeStage::Exited { code: 0 }
                    | RuntimeStage::SigningOut
                    | RuntimeStage::Disconnected
            )
        ) {
            clean_exit_seen = true;
        }
        if !detached.load(Ordering::Acquire) {
            if let HostEvent::Log {
                level,
                ref target,
                ref message,
            } = event
            {
                logs.push(level, format!("{account_id}::{target}"), message.clone());
            } else if let HostEvent::FatalError { ref message } = event {
                logs.push(LogLevel::Error, format!("host::{account_id}"), message.clone());
            } else if let HostEvent::CrashNotice { ref summary, .. } = event {
                logs.push(LogLevel::Error, format!("crash::{account_id}"), summary.clone());
            }
            let _ = evt_tx.send(SessionEvent {
                account_id: account_id.to_string(),
                event,
            });
        }
    }

    // Drop `cmd_tx` from the active map BEFORE joining `writer_thread` so an in-game `/shutdown`
    // (where Crystal never sent `HostCommand::Shutdown`) immediately unblocks `cmd_rx.recv()`.
    if let Ok(mut guard) = hosts.lock()
        && guard
            .get(account_id)
            .is_some_and(|h| h.session_id == session_id)
    {
        guard.remove(account_id);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let _ = writer_thread.join();

    if let Some(err) = read_err {
        return Err(err);
    }
    let clean_exit = clean_exit_seen || explicit_shutdown_sent.load(Ordering::Acquire);
    Ok((clean_exit, reported_exit_code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::{
        EcoMode, GraphicsWrapper, HookLayer, Region, ServerTarget, VirtualGameConfig,
    };

    #[test]
    fn spawns_real_32bit_host_and_completes_full_ipc_lifecycle() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace_root.join("target"));
        let Some(host_exe) = [
            target_dir.join("i686-pc-windows-msvc/debug/pol.exe"),
            target_dir.join("i686-pc-windows-msvc/release/pol.exe"),
        ]
        .into_iter()
        .find(|p| p.exists()) else {
            // Only runs when 32-bit `pol.exe` has been built
            return;
        };

        let logs = LogRing::default();
        let (sup, rx) = Supervisor::new(host_exe, logs);
        let install = Installation {
            id: "test-lsb".into(),
            name: "Test LSB".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Nonexistent\FFXI-DryRun".into(),
            pol_dir: r"C:\Nonexistent\POL-DryRun".into(),
            patch_locked: true,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let spec = LaunchSpec {
            account_id: "e2e-1".into(),
            display_name: "E2EBox".into(),
            target: ServerTarget::LandSandBoat {
                name: "TestLSB".into(),
                host: "127.0.0.1".into(),
                auth_port: 54231,
                data_port: 54230,
                view_port: 54001,
                tls: true,
                hairpin: true,
                fingerprint_sha256: None,
            },
            hook: HookLayer::Vanilla,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: None,
            wrapper: GraphicsWrapper::DxvkD3d8,
            eco: EcoMode::Full,
            auto_login_slot: Some(1),
            prevent_idle_priority: true,
            block_unfocused_pad: true,
            mute_in_background: false,
            virtual_config: VirtualGameConfig {
                ffxi_dir: install.ffxi_dir.clone(),
                pol_dir: install.pol_dir.clone(),
                ..Default::default()
            },
            retail_auth: None,
            start_game_immediately: true,
            keep_signed_in: false,
        };

        sup.launch(spec, &install).expect("launch 32-bit pol.exe");

        let mut got_hello = false;
        let mut got_regvirt_log = false;
        let mut got_hosting_pol = false;

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !(got_hello && got_regvirt_log && got_hosting_pol) {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
                match ev.event {
                    HostEvent::Hello { pid, .. } => {
                        assert!(pid > 0);
                        got_hello = true;
                    }
                    HostEvent::Log { target, .. } if target == "regvirt" => {
                        got_regvirt_log = true;
                    }
                    HostEvent::Stage(RuntimeStage::HostingPol) => {
                        got_hosting_pol = true;
                    }
                    _ => {}
                }
            }
        }

        assert!(got_hello, "expected HostEvent::Hello from 32-bit pol.exe");
        assert!(got_regvirt_log, "expected regvirt log from 32-bit pol.exe");
        assert!(got_hosting_pol, "expected HostingPol stage from 32-bit pol.exe");

        sup.send("e2e-1", HostCommand::SetEcoMode(EcoMode::default_zero_gpu()))
            .expect("live eco update");
        sup.send("e2e-1", HostCommand::Shutdown)
            .expect("clean shutdown");

        let mut exited_clean = false;
        let shutdown_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < shutdown_deadline {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200))
                && let HostEvent::Stage(RuntimeStage::Exited { code }) = ev.event {
                    assert_eq!(code, 0);
                    exited_clean = true;
                    break;
                }
        }
        assert!(exited_clean, "expected clean exit code 0 from 32-bit pol.exe");
    }

    #[test]
    fn host_self_exit_unblocks_writer_without_deadlock_or_reset_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let token = [0x42u8; 32];
        let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
        let (evt_tx, _evt_rx) = mpsc::channel::<SessionEvent>();
        let hosts = Arc::new(Mutex::new(HashMap::new()));
        let detached = Arc::new(AtomicBool::new(false));
        hosts.lock().unwrap().insert(
            "self-exit".into(),
            ActiveHost {
                session_id: 1,
                cmd_tx,
                detached: Arc::clone(&detached),
                token_hex: encode_token_hex(&token),
                prefix_key: None,
                child_pid: None,
                exited: Arc::new((Mutex::new(false), Condvar::new())),
            },
        );
        let logs = LogRing::default();

        let peer = thread::spawn(move || {
            // First simulate a stray unauthenticated local probe: listener must reject
            // it and continue waiting for the authenticated host instead of aborting the launch.
            let mut probe = TcpStream::connect(addr).unwrap();
            let _ = std::io::Write::write_all(&mut probe, b"NOPE");
            drop(probe);

            let mut client = TcpStream::connect(addr).unwrap();
            crystal_ipc::write_client_handshake(&mut client, &token).unwrap();
            write_frame(&mut client, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
            // Simulate abrupt TerminateProcess(0) socket close with no Shutdown command sent
            drop(client);
        });

        let result = accept_and_drive(
            listener,
            token,
            "self-exit",
            1,
            &detached,
            None,
            false,
            cmd_rx,
            &hosts,
            &evt_tx,
            &logs,
        );
        peer.join().unwrap();

        assert!(result.is_ok(), "clean self-exit must return Ok(()), got {result:?}");
        assert!(
            hosts.lock().unwrap().is_empty(),
            "active host entry must be cleared before writer_thread joins"
        );
    }

    #[test]
    fn reattach_connects_to_live_host_listener_and_exchanges_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = [0x7Au8; 32];
        let token_hex = encode_token_hex(&token);

        let fake_host = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            accept_server_handshake(&mut s, &token).unwrap();
            write_frame(
                &mut s,
                &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
            )
            .unwrap();
            let cmd: HostCommand = read_frame(&mut s).unwrap().unwrap();
            assert_eq!(cmd, HostCommand::FocusWindow);
            write_frame(&mut s, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
        });

        let (sup, rx) = Supervisor::new(PathBuf::from("unused"), LogRing::default());
        sup.reattach("acct-1".into(), "Main", port, &token_hex, 0, 0, None)
            .expect("reattach to live listener");
        assert!(sup.has_host("acct-1"));

        let ev = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(ev.account_id, "acct-1");
        assert_eq!(ev.event, HostEvent::Stage(RuntimeStage::InGame { zone: None }));

        sup.send("acct-1", HostCommand::FocusWindow).unwrap();
        fake_host.join().unwrap();
    }

    #[test]
    fn explicit_shutdown_without_exited_frame_maps_to_clean_exit_while_abrupt_eof_flags_crash() {
        // 1. User-initiated Shutdown where peer closes socket before flushing RuntimeStage::Exited -> clean_exit == true
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let token = [0x33u8; 32];
            let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
            let (evt_tx, _evt_rx) = mpsc::channel::<SessionEvent>();
            let hosts = Arc::new(Mutex::new(HashMap::new()));
            let detached = Arc::new(AtomicBool::new(false));
            hosts.lock().unwrap().insert(
                "explicit-stop".into(),
                ActiveHost {
                    session_id: 1,
                    cmd_tx: cmd_tx.clone(),
                    detached: Arc::clone(&detached),
                    token_hex: encode_token_hex(&token),
                    prefix_key: None,
                    child_pid: None,
                    exited: Arc::new((Mutex::new(false), Condvar::new())),
                },
            );
            let peer = thread::spawn(move || {
                let mut client = TcpStream::connect(addr).unwrap();
                crystal_ipc::write_client_handshake(&mut client, &token).unwrap();
                write_frame(&mut client, &HostEvent::Stage(RuntimeStage::HostingPol)).unwrap();
                let _ = cmd_tx.send(HostCommand::Shutdown);
                let cmd: HostCommand = read_frame(&mut client).unwrap().unwrap();
                assert_eq!(cmd, HostCommand::Shutdown);
                // Close socket immediately without sending RuntimeStage::Exited { code: 0 }
                drop(client);
            });
            let (clean_exit, reported_code) = accept_and_drive(
                listener,
                token,
                "explicit-stop",
                1,
                &detached,
                None,
                false,
                cmd_rx,
                &hosts,
                &evt_tx,
                &LogRing::default(),
            )
            .expect("explicit shutdown stream must end cleanly");
            peer.join().unwrap();
            assert!(clean_exit, "explicit Shutdown must mark clean_exit = true");
            assert_eq!(reported_code, None);
        }

        // 2. Unexpected peer EOF without Shutdown/SignOut or Exited frame -> clean_exit == false
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let token = [0x44u8; 32];
            let (cmd_tx, cmd_rx) = mpsc::channel::<HostCommand>();
            let (evt_tx, _evt_rx) = mpsc::channel::<SessionEvent>();
            let hosts = Arc::new(Mutex::new(HashMap::new()));
            let detached = Arc::new(AtomicBool::new(false));
            hosts.lock().unwrap().insert(
                "abrupt-crash".into(),
                ActiveHost {
                    session_id: 2,
                    cmd_tx,
                    detached: Arc::clone(&detached),
                    token_hex: encode_token_hex(&token),
                    prefix_key: None,
                    child_pid: None,
                    exited: Arc::new((Mutex::new(false), Condvar::new())),
                },
            );
            let peer = thread::spawn(move || {
                let mut client = TcpStream::connect(addr).unwrap();
                crystal_ipc::write_client_handshake(&mut client, &token).unwrap();
                write_frame(
                    &mut client,
                    &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
                )
                .unwrap();
                drop(client);
            });
            let (clean_exit, reported_code) = accept_and_drive(
                listener,
                token,
                "abrupt-crash",
                2,
                &detached,
                None,
                false,
                cmd_rx,
                &hosts,
                &evt_tx,
                &LogRing::default(),
            )
            .expect("EOF between frames returns Ok");
            peer.join().unwrap();
            assert!(
                !clean_exit,
                "unexpected EOF without Shutdown/Exited must leave clean_exit = false for crash recovery"
            );
            assert_eq!(reported_code, None);
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn canonical_prefix_key_isolates_distinct_prefixes_and_unifies_proton_pfx() {
        let inst_a_root = Installation {
            id: "a1".into(),
            name: "A1".into(),
            region: Region::Us,
            ffxi_dir: "/tmp/crystal-pfx-a/pfx/drive_c/FFXI".into(),
            pol_dir: "/tmp/crystal-pfx-a/pfx/drive_c/POL".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: Some("/tmp/crystal-pfx-a".into()),
            proton_path: None,
        };
        let inst_a_pfx = Installation {
            wine_prefix: Some("/tmp/crystal-pfx-a/pfx".into()),
            ..inst_a_root.clone()
        };
        let inst_b = Installation {
            id: "b1".into(),
            wine_prefix: Some("/tmp/crystal-pfx-b".into()),
            ffxi_dir: "/tmp/crystal-pfx-b/drive_c/FFXI".into(),
            pol_dir: "/tmp/crystal-pfx-b/drive_c/POL".into(),
            ..inst_a_root.clone()
        };
        assert_eq!(
            canonical_prefix_key(&inst_a_root),
            canonical_prefix_key(&inst_a_pfx)
        );
        assert_ne!(
            canonical_prefix_key(&inst_a_root),
            canonical_prefix_key(&inst_b)
        );
    }
}
