//! IPC framing helpers, OTP/deferred-SQEX mailboxes, telemetry worker thread, and command loop.

mod telemetry;

pub use telemetry::spawn_telemetry_thread;

use crate::com::HostControl;
use crate::d3d8::GfxRuntimeState;
use crate::eco::EcoController;
use crate::sibling_spawn::{spawn_sibling_process, SecretEnvList};
use crate::{audio, com, dsound_proxy, polcore_bridge, runtime};
use crystal_ipc::{
    accept_server_handshake, read_frame, write_frame, zeroize_byte_slice, zeroize_string_in_place,
    HostCommand, HostEvent, LogLevel, RuntimeStage,
};
use std::io::Write;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Grace period for an idle `SignedIn` host (no live game window) to be reattached after an
/// unexpected launcher exit before signing out cleanly so it never leaks as an orphaned process.
const IDLE_ORPHAN_REATTACH_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Default)]
pub struct OtpMailbox {
    pub pending_code: Option<String>,
    pub cancelled: bool,
}

impl OtpMailbox {
    pub fn clear_code(&mut self) {
        if let Some(ref mut code) = self.pending_code {
            zeroize_string_in_place(code);
        }
        self.pending_code = None;
    }

    pub fn store_code(&mut self, code: String) {
        self.clear_code();
        self.pending_code = Some(code);
    }
}

impl Drop for OtpMailbox {
    fn drop(&mut self) {
        self.clear_code();
    }
}

pub struct DeferredSqexPayload {
    pub se_id: String,
    pub se_password: String,
    pub otp: Option<String>,
}

impl Drop for DeferredSqexPayload {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.se_id);
        zeroize_string_in_place(&mut self.se_password);
        if let Some(ref mut code) = self.otp {
            zeroize_string_in_place(code);
        }
    }
}

#[derive(Default)]
pub struct DeferredSqexMailbox {
    pending: Option<DeferredSqexPayload>,
    cancelled: bool,
}

impl DeferredSqexMailbox {
    pub fn clear(&mut self) {
        self.pending = None;
    }

    pub fn store_payload(&mut self, payload: DeferredSqexPayload) {
        if self.cancelled {
            drop(payload);
            return;
        }
        self.clear();
        self.pending = Some(payload);
    }

    pub fn cancel(&mut self) {
        self.clear();
        self.cancelled = true;
    }

    pub fn poll(&mut self) -> polcore_bridge::DeferredSqexPoll {
        if self.cancelled {
            self.clear();
            return polcore_bridge::DeferredSqexPoll::Cancelled;
        }
        if let Some(mut payload) = self.pending.take() {
            let se_id = std::mem::take(&mut payload.se_id);
            let se_password = std::mem::take(&mut payload.se_password);
            let otp = payload.otp.take();
            return polcore_bridge::DeferredSqexPoll::Ready {
                se_id,
                se_password,
                otp,
            };
        }
        polcore_bridge::DeferredSqexPoll::Pending
    }
}

impl Drop for DeferredSqexMailbox {
    fn drop(&mut self) {
        self.clear();
    }
}

fn write_and_flush(slot: &mut Option<TcpStream>, event: &HostEvent) {
    if let Some(ref mut stream) = *slot
        && (write_frame(stream, event).is_err() || stream.flush().is_err())
    {
        *slot = None;
    }
}

pub fn send_event(writer: &Arc<Mutex<Option<TcpStream>>>, event: &HostEvent) {
    if let Ok(mut guard) = writer.lock() {
        write_and_flush(&mut guard, event);
    }
}

/// Atomically write `RuntimeStage::Exited { code }`, flush, send a graceful TCP `FIN`
/// (`Shutdown::Write`), and close the writer socket so Winsock never drops or `RST`s the final
/// `Exited` frame when `ExitProcess` / `TerminateProcess` runs immediately afterward.
pub fn send_exit_and_close(writer: &Arc<Mutex<Option<TcpStream>>>, code: i32) {
    if let Ok(mut guard) = writer.lock()
        && let Some(mut stream) = guard.take()
    {
        let _ = write_frame(&mut stream, &HostEvent::Stage(RuntimeStage::Exited { code }));
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
    }
}

/// Non-blocking IPC send used inside crash handlers so a fault on a thread already holding
/// `writer` can never self-deadlock.
pub fn try_send_event(writer: &Arc<Mutex<Option<TcpStream>>>, event: &HostEvent) {
    if let Ok(mut guard) = writer.try_lock() {
        write_and_flush(&mut guard, event);
    }
}

pub fn make_hello_event(
    wine_version: Option<String>,
    reattach_port: Option<u16>,
    reattach_token: Option<String>,
    start_time: u64,
) -> HostEvent {
    HostEvent::Hello {
        supports_friend_roster: cfg!(all(windows, target_arch = "x86")),
        supports_eco_policy: true,
        pid: std::process::id(),
        wine_version,
        reattach_port: reattach_token.as_ref().and(reattach_port),
        reattach_token,
        start_time,
    }
}

pub(crate) fn send_log(
    writer: &Arc<Mutex<Option<TcpStream>>>,
    level: LogLevel,
    target: &str,
    message: String,
) {
    send_event(
        writer,
        &HostEvent::Log {
            level,
            target: target.into(),
            message,
        },
    );
}

fn cancel_deferred_sqex(mailbox: &Mutex<DeferredSqexMailbox>) {
    if let Ok(mut guard) = mailbox.lock() {
        guard.cancel();
    }
}

/// Emit a live telemetry snapshot (strictly using `gfx.snapshot_telemetry()` with timed
/// `SMTO_ABORTIFHUNG` title reads so `crystal-ipc-rx` can never deadlock on a hung game window).
fn emit_telemetry_if_hwnd(writer: &Arc<Mutex<Option<TcpStream>>>, gfx: &GfxRuntimeState) {
    if gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
        send_event(writer, &HostEvent::Telemetry(gfx.snapshot_telemetry()));
    }
}

/// True when `HostCommand::StartGame` may be accepted on the current IPC stream:
/// allowed on primary streams, and on reattached streams whenever the host is idle in `SignedIn`
/// (`Keep Signed In` after launcher restart).
pub(crate) const fn can_accept_start_game(is_reattached_stream: bool, signed_in_idle: bool) -> bool {
    !is_reattached_stream || signed_in_idle
}

/// Synthesize the initial [`RuntimeStage`] emitted upon TCP reattachment after a launcher restart,
/// matching `telemetry.rs` so an active or stalled 3D lobby / character-select session reports
/// [`RuntimeStage::Lobby`] instead of prematurely claiming [`RuntimeStage::InGame`].
pub(crate) const fn reattach_runtime_stage(
    has_game_hwnd: bool,
    frame_count: u64,
    signed_in_idle: bool,
    auto_login_active: bool,
    auto_login_stalled: bool,
) -> RuntimeStage {
    if has_game_hwnd && frame_count > 0 {
        if !auto_login_active && !auto_login_stalled {
            RuntimeStage::InGame { zone: None }
        } else {
            RuntimeStage::Lobby
        }
    } else if signed_in_idle {
        RuntimeStage::SignedIn
    } else {
        RuntimeStage::LoadingGame
    }
}

pub struct IpcRxContext {
    pub reader: TcpStream,
    pub reattach_listener: Option<TcpListener>,
    pub reattach_port: Option<u16>,
    pub reattach_token: [u8; 32],
    pub reattach_token_hex: Option<String>,
    pub start_time: u64,
    pub wine_version: Option<String>,
    pub eco: Arc<EcoController>,
    pub gfx: Arc<GfxRuntimeState>,
    pub writer: Arc<Mutex<Option<TcpStream>>>,
    pub ctrl_tx: mpsc::Sender<HostControl>,
    pub otp_box: Arc<(Mutex<OtpMailbox>, Condvar)>,
    pub deferred_sqex_box: Arc<Mutex<DeferredSqexMailbox>>,
    pub keep_signed_in: Arc<AtomicBool>,
    pub shutdown_requested: Arc<AtomicBool>,
    pub game_started: Arc<AtomicBool>,
    pub signed_in_idle: Arc<AtomicBool>,
}

fn sibling_spawn_event(request_id: u64, res: Result<u32, String>) -> HostEvent {
    match res {
        Ok(pid) => HostEvent::SiblingSpawnResult {
            request_id,
            ok: true,
            pid: Some(pid),
            error: None,
        },
        Err(msg) => HostEvent::SiblingSpawnResult {
            request_id,
            ok: false,
            pid: None,
            error: Some(msg),
        },
    }
}

/// Shared graceful stop path for `HostCommand::Shutdown` and `HostCommand::SignOut`.
/// Returns `true` when a live game window exists and `crystal-ipc-rx` MUST stay open to
/// process a follow-up `HostCommand::ForceTerminate` while the 3.5 s watchdog runs.
fn initiate_graceful_stop(
    ctx: &IpcRxContext,
    control: HostControl,
    watchdog_armed: &mut bool,
) -> bool {
    ctx.eco.set_mute_in_background(false);
    dsound_proxy::notify_audio_state_changed();
    ctx.shutdown_requested.store(true, Ordering::Release);
    cancel_deferred_sqex(&ctx.deferred_sqex_box);
    let _ = ctx.ctrl_tx.send(control);
    if ctx.gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
        ctx.gfx.set_window_visible(true);
        send_event(&ctx.writer, &HostEvent::Stage(RuntimeStage::SigningOut));
        let _ = ctx.gfx.post_close();
        if !*watchdog_armed {
            *watchdog_armed = true;
            let wd_writer = ctx.writer.clone();
            let _ = std::thread::Builder::new()
                .name("crystal-shutdown-watchdog".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(3500));
                    audio::force_unmute_current_process();
                    send_exit_and_close(&wd_writer, 0);
                    com::force_exit();
                });
        }
        return true;
    }
    false
}

fn take_launch_spec(spec: &mut crystal_ipc::LaunchSpec) -> crystal_ipc::LaunchSpec {
    let auth = spec.retail_auth.take();
    let mut cloned = spec.clone();
    cloned.retail_auth = auth;
    cloned
}

pub fn spawn_ipc_rx_thread(mut ctx: IpcRxContext) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("crystal-ipc-rx".into())
        .spawn(move || {
            #[cfg(windows)]
            let mut saved_placement = None;
            let mut explicit_stop = false;
            let mut watchdog_armed = false;
            let mut is_reattached_stream = false;
            loop {
                loop {
                    let mut cmd = match read_frame::<_, HostCommand>(&mut ctx.reader) {
                        Ok(Some(cmd)) => cmd,
                        Ok(None) => break,
                        Err(crystal_ipc::WireError::Json(err)) => {
                            send_log(
                                &ctx.writer,
                                LogLevel::Warn,
                                "ipc",
                                format!("Ignored unrecognized host command: {err}"),
                            );
                            continue;
                        }
                        Err(_) => break,
                    };
                    match &mut cmd {
                        HostCommand::Park(spec) => {
                            if !is_reattached_stream {
                                let _ = ctx.ctrl_tx.send(HostControl::Park((**spec).clone()));
                            }
                        }
                        HostCommand::Launch(spec) => {
                            if !is_reattached_stream {
                                if spec.start_game_immediately {
                                    ctx.game_started.store(true, Ordering::Release);
                                }
                                let _ = ctx
                                    .ctrl_tx
                                    .send(HostControl::Launch(take_launch_spec(spec)));
                            }
                        }
                        HostCommand::StartGame(spec) => {
                            if can_accept_start_game(
                                is_reattached_stream,
                                ctx.signed_in_idle.load(Ordering::Acquire),
                            ) {
                                ctx.game_started.store(true, Ordering::Release);
                                let _ = ctx
                                    .ctrl_tx
                                    .send(HostControl::StartGame(take_launch_spec(spec)));
                            }
                        }
                        HostCommand::SpawnSibling {
                            request_id,
                            exe,
                            args,
                            cwd,
                            env,
                        } => {
                            let request_id = *request_id;
                            let exe = std::mem::take(exe);
                            let args = std::mem::take(args);
                            let cwd = std::mem::take(cwd);
                            let env = SecretEnvList(std::mem::take(env));
                            let spawn_writer = ctx.writer.clone();
                            if let Err(err) = std::thread::Builder::new()
                                .name(format!("crystal-spawn-{request_id}"))
                                .spawn(move || {
                                    let ev = sibling_spawn_event(
                                        request_id,
                                        spawn_sibling_process(exe, args, cwd, env),
                                    );
                                    send_event(&spawn_writer, &ev);
                                })
                            {
                                let ev = sibling_spawn_event(
                                    request_id,
                                    Err(format!("failed to spawn worker thread: {err}")),
                                );
                                send_event(&ctx.writer, &ev);
                            }
                        }
                        HostCommand::ReadFriendRoster => {
                            let _ = ctx.ctrl_tx.send(HostControl::ReadFriendRoster);
                        }
                        HostCommand::SignOut => {
                            explicit_stop = true;
                            if initiate_graceful_stop(&ctx, HostControl::SignOut, &mut watchdog_armed)
                            {
                                continue;
                            }
                            break;
                        }
                        HostCommand::SetKeepSignedIn { enabled } => {
                            ctx.keep_signed_in.store(*enabled, Ordering::Release);
                        }
                        HostCommand::SubmitOtp { code } => {
                            let code = std::mem::take(code);
                            let (lock, cvar) = &*ctx.otp_box;
                            if let Ok(mut guard) = lock.lock() {
                                guard.store_code(code);
                                cvar.notify_all();
                            }
                        }
                        HostCommand::SubmitDeferredSqexAuth {
                            se_id,
                            se_password,
                            otp,
                        } => {
                            let payload = DeferredSqexPayload {
                                se_id: std::mem::take(se_id),
                                se_password: std::mem::take(se_password),
                                otp: otp.take(),
                            };
                            if let Ok(mut guard) = ctx.deferred_sqex_box.lock() {
                                guard.store_payload(payload);
                            }
                        }
                        HostCommand::SetEcoMode(mode) => {
                            ctx.eco.clear_summon_grace();
                            let effective = if ctx.gfx.is_passthrough_only() {
                                crystal_ipc::EcoMode::Full
                            } else {
                                *mode
                            };
                            ctx.eco.set_mode(effective);
                            dsound_proxy::notify_audio_state_changed();
                            ctx.gfx.sync_window_visibility();
                            emit_telemetry_if_hwnd(&ctx.writer, &ctx.gfx);
                        }
                        HostCommand::SetEcoPolicy(policy) => {
                            ctx.eco.set_policy(*policy);
                            emit_telemetry_if_hwnd(&ctx.writer, &ctx.gfx);
                        }
                        HostCommand::SetNativeFps { mode } => {
                            ctx.gfx.set_native_fps(*mode);
                        }
                        HostCommand::ReconnectController => {
                            runtime::request_controller_reconnect();
                        }
                        HostCommand::SetMuteInBackground { enabled } => {
                            ctx.eco.set_mute_in_background(*enabled);
                            dsound_proxy::notify_audio_state_changed();
                            emit_telemetry_if_hwnd(&ctx.writer, &ctx.gfx);
                        }
                        HostCommand::SetExternalFocus { focused } => {
                            ctx.eco.set_external_focus(*focused);
                            dsound_proxy::notify_audio_state_changed();
                            ctx.gfx.sync_window_visibility();
                            emit_telemetry_if_hwnd(&ctx.writer, &ctx.gfx);
                        }
                        HostCommand::SetPreventIdlePriority { prevent } => {
                            ctx.eco.set_prevent_idle_priority(*prevent);
                            #[cfg(windows)]
                            if *prevent {
                                unsafe {
                                    use windows_sys::Win32::System::Threading::{
                                        GetCurrentProcess, SetPriorityClass, NORMAL_PRIORITY_CLASS,
                                    };
                                    let _ = SetPriorityClass(
                                        GetCurrentProcess(),
                                        NORMAL_PRIORITY_CLASS,
                                    );
                                }
                            }
                        }
                        HostCommand::ConsumePadButtons { mask } => {
                            com::consume_pad_buttons(*mask);
                        }
                        HostCommand::FocusWindow => {
                            ctx.gfx.summon_window();
                            dsound_proxy::notify_audio_state_changed();
                            emit_telemetry_if_hwnd(&ctx.writer, &ctx.gfx);
                        }
                        HostCommand::CaptureWindowPlacement => {
                            #[cfg(windows)]
                            {
                                saved_placement = ctx.gfx.capture_window_placement();
                            }
                        }
                        HostCommand::RestoreWindowPlacement => {
                            #[cfg(windows)]
                            if let Some((hwnd, placement)) = saved_placement.take() {
                                ctx.gfx.restore_window_placement(hwnd, &placement);
                            }
                        }
                        HostCommand::MoveWindow {
                            x,
                            y,
                            width,
                            height,
                        } => {
                            ctx.gfx.arrange_window(*x, *y, *width, *height);
                        }
                        HostCommand::ResizeWindow { width, height } => {
                            ctx.gfx.resize_window_only(*width, *height);
                        }
                        HostCommand::SetWindowVisible { visible } => {
                            ctx.gfx.set_window_visible(*visible);
                        }
                        HostCommand::Shutdown => {
                            explicit_stop = true;
                            if initiate_graceful_stop(
                                &ctx,
                                HostControl::Shutdown,
                                &mut watchdog_armed,
                            ) {
                                continue;
                            }
                            break;
                        }
                        HostCommand::ForceTerminate => {
                            ctx.eco.set_mute_in_background(false);
                            dsound_proxy::notify_audio_state_changed();
                            audio::force_unmute_current_process();
                            send_exit_and_close(&ctx.writer, 0);
                            com::force_exit();
                        }
                    }
                }

                if !explicit_stop
                    && !ctx.shutdown_requested.load(Ordering::Acquire)
                    && let Ok(mut g) = ctx.writer.lock()
                {
                    *g = None;
                }

                let live_or_idle = ctx.game_started.load(Ordering::Acquire)
                    || ctx.gfx.game_hwnd.load(Ordering::Acquire) != 0
                    || ctx.signed_in_idle.load(Ordering::Acquire);
                if explicit_stop
                    || ctx.shutdown_requested.load(Ordering::Acquire)
                    || !live_or_idle
                    || ctx.reattach_token_hex.is_none()
                {
                    break;
                }

                let Some(ref listener) = ctx.reattach_listener else {
                    break;
                };
                let _ = listener.set_nonblocking(true);
                let disconnected_at = Instant::now();
                let next_stream = loop {
                    let in_game = ctx.game_started.load(Ordering::Acquire)
                        || ctx.gfx.game_hwnd.load(Ordering::Acquire) != 0;
                    let still_live = in_game || ctx.signed_in_idle.load(Ordering::Acquire);
                    if ctx.shutdown_requested.load(Ordering::Acquire)
                        || !still_live
                        || (!in_game && disconnected_at.elapsed() >= IDLE_ORPHAN_REATTACH_TIMEOUT)
                    {
                        break None;
                    }
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_nodelay(true);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                            if accept_server_handshake(&mut s, &ctx.reattach_token).is_ok() {
                                let _ = s.set_read_timeout(None);
                                let _ = s.set_write_timeout(None);
                                break Some(s);
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(250));
                        }
                    }
                };

                let Some(stream) = next_stream else {
                    break;
                };
                let Ok(new_reader) = stream.try_clone() else {
                    break;
                };
                is_reattached_stream = true;
                if let Ok(mut g) = ctx.writer.lock() {
                    *g = Some(stream);
                }
                send_event(
                    &ctx.writer,
                    &make_hello_event(
                        ctx.wine_version.clone(),
                        ctx.reattach_port,
                        ctx.reattach_token_hex.clone(),
                        ctx.start_time,
                    ),
                );
                let snap = ctx.gfx.snapshot_telemetry();
                let stage = reattach_runtime_stage(
                    ctx.gfx.game_hwnd.load(Ordering::Acquire) != 0,
                    snap.frame_count,
                    ctx.signed_in_idle.load(Ordering::Acquire),
                    ctx.gfx.eco.is_auto_login_active(),
                    runtime::is_auto_login_stalled(),
                );
                send_event(&ctx.writer, &HostEvent::Stage(stage));
                if snap.frame_count > 0 {
                    send_event(&ctx.writer, &HostEvent::Telemetry(snap));
                }
                ctx.reader = new_reader;
            }

            zeroize_byte_slice(&mut ctx.reattach_token);
            ctx.shutdown_requested.store(true, Ordering::Release);
            let _ = ctx.ctrl_tx.send(HostControl::Shutdown);
            {
                let (lock, cvar) = &*ctx.otp_box;
                if let Ok(mut guard) = lock.lock() {
                    guard.clear_code();
                    guard.cancelled = true;
                    cvar.notify_all();
                }
            }
            cancel_deferred_sqex(&ctx.deferred_sqex_box);
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reattached_stream_permits_start_game_only_when_signed_in_idle() {
        assert!(can_accept_start_game(false, false));
        assert!(can_accept_start_game(false, true));
        assert!(!can_accept_start_game(true, false));
        assert!(can_accept_start_game(true, true));
    }

    #[test]
    fn reattach_stage_gates_in_game_on_auto_login_inactive_and_unstalled() {
        assert_eq!(
            reattach_runtime_stage(true, 42, false, false, false),
            RuntimeStage::InGame { zone: None }
        );
        assert_eq!(
            reattach_runtime_stage(true, 42, false, true, false),
            RuntimeStage::Lobby
        );
        assert_eq!(
            reattach_runtime_stage(true, 42, false, false, true),
            RuntimeStage::Lobby
        );
        assert_eq!(
            reattach_runtime_stage(true, 42, false, true, true),
            RuntimeStage::Lobby
        );
        assert_eq!(
            reattach_runtime_stage(false, 42, true, false, false),
            RuntimeStage::SignedIn
        );
        assert_eq!(
            reattach_runtime_stage(true, 0, true, false, false),
            RuntimeStage::SignedIn
        );
        assert_eq!(
            reattach_runtime_stage(true, 0, false, true, false),
            RuntimeStage::LoadingGame
        );
        assert_eq!(
            reattach_runtime_stage(false, 0, false, false, false),
            RuntimeStage::LoadingGame
        );
    }

    #[test]
    fn explicit_shutdown_keeps_writer_alive_and_flushes_exited_before_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");

        let server = std::thread::spawn(move || {
            let (mut srv, _) = listener.accept().expect("accept");
            write_frame(&mut srv, &HostCommand::Shutdown).expect("write Shutdown");
            srv.flush().expect("flush Shutdown");

            let ev: Option<HostEvent> = read_frame(&mut srv).expect("read Exited");
            let eof: Option<HostEvent> = read_frame(&mut srv).expect("read clean EOF");
            (ev, eof)
        });

        let stream = TcpStream::connect(addr).expect("connect");
        let mut reader = stream.try_clone().expect("clone reader");
        let writer: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(Some(stream)));
        let shutdown = Arc::new(AtomicBool::new(false));

        let rx_writer = writer.clone();
        let rx_shutdown = shutdown.clone();
        let rx = std::thread::spawn(move || {
            let mut explicit_stop = false;
            while let Ok(Some(cmd)) = read_frame::<_, HostCommand>(&mut reader) {
                if matches!(cmd, HostCommand::Shutdown | HostCommand::SignOut) {
                    explicit_stop = true;
                    rx_shutdown.store(true, Ordering::Release);
                    break;
                }
            }
            if !explicit_stop
                && !rx_shutdown.load(Ordering::Acquire)
                && let Ok(mut g) = rx_writer.lock()
            {
                *g = None;
            }
        });

        rx.join().expect("rx thread join");
        send_exit_and_close(&writer, 0);

        let (ev, eof) = server.join().expect("server join");
        assert!(matches!(
            ev,
            Some(HostEvent::Stage(RuntimeStage::Exited { code: 0 }))
        ));
        assert!(eof.is_none());
    }

    #[test]
    fn deferred_sqex_mailbox_delivers_once_and_cancels_cleanly() {
        let mut box_state = DeferredSqexMailbox::default();
        assert!(matches!(
            box_state.poll(),
            polcore_bridge::DeferredSqexPoll::Pending
        ));

        box_state.store_payload(DeferredSqexPayload {
            se_id: "adventurer".into(),
            se_password: "SePassword".into(),
            otp: Some("123456".into()),
        });
        match box_state.poll() {
            polcore_bridge::DeferredSqexPoll::Ready {
                ref se_id,
                ref se_password,
                ref otp,
            } => {
                assert_eq!(se_id, "adventurer");
                assert_eq!(se_password, "SePassword");
                assert_eq!(otp.as_deref(), Some("123456"));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
        assert!(matches!(
            box_state.poll(),
            polcore_bridge::DeferredSqexPoll::Pending
        ));

        box_state.store_payload(DeferredSqexPayload {
            se_id: "second".into(),
            se_password: "Secret".into(),
            otp: None,
        });
        box_state.cancel();
        assert!(box_state.pending.is_none());
        assert!(matches!(
            box_state.poll(),
            polcore_bridge::DeferredSqexPoll::Cancelled
        ));

        box_state.store_payload(DeferredSqexPayload {
            se_id: "late".into(),
            se_password: "LateSecret".into(),
            otp: None,
        });
        assert!(box_state.pending.is_none());
        assert!(matches!(
            box_state.poll(),
            polcore_bridge::DeferredSqexPoll::Cancelled
        ));
    }
}
