#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
#![cfg_attr(not(all(windows, target_arch = "x86")), allow(dead_code))]

mod com;
mod config_guard;
mod crash;
mod d3d8;
mod eco;
mod iat;
mod input;
mod layout;
mod polcore_bridge;
mod private;
mod regvirt;
mod runtime;
mod windower_mmf;

use com::HostControl;
use crystal_ipc::{
    accept_server_handshake, decode_token_hex, encode_token_hex, fill_os_random, read_frame,
    write_client_handshake, write_frame, zeroize_byte_slice, zeroize_string_in_place, HostCommand,
    HostEvent, LogLevel, RuntimeStage, Telemetry, ENV_IPC_ADDR, ENV_IPC_TOKEN,
};
use d3d8::init_gfx_state;
use eco::EcoController;
use std::io::Write;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Default)]
struct OtpMailbox {
    pending_code: Option<String>,
    cancelled: bool,
}

impl OtpMailbox {
    fn clear_code(&mut self) {
        if let Some(ref mut code) = self.pending_code {
            zeroize_string_in_place(code);
        }
        self.pending_code = None;
    }

    fn store_code(&mut self, code: String) {
        self.clear_code();
        self.pending_code = Some(code);
    }
}

impl Drop for OtpMailbox {
    fn drop(&mut self) {
        self.clear_code();
    }
}

fn main() {
    #[cfg(windows)]
    if let Some(code) = maybe_exec_hidden_helper() {
        std::process::exit(code);
    }
    let outcome = {
        let _timer_guard = enable_high_res_timer();
        opt_out_win11_timer_throttling();
        enable_high_dpi_awareness();
        set_unified_taskbar_group();
        run()
    };
    let exit_code = match outcome {
        Ok((windower_attached, code)) => {
            if code == 0 {
                com::clean_exit(windower_attached);
            }
            code
        }
        Err(err) => {
            eprintln!("crystal-host fatal: {err}");
            1
        }
    };
    std::process::exit(exit_code);
}

/// Remove an environment variable from both the Win32 PEB environment block and Rust `std::env`
/// so child processes (`xiris-helper.exe`, addon helpers, browsers) never inherit IPC secrets.
fn scrub_env_var(name: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let _ = SetEnvironmentVariableW(wide.as_ptr(), std::ptr::null());
    }
    // SAFETY: Called synchronously at process startup on the main thread before spawning threads.
    unsafe {
        std::env::remove_var(name);
    }
}

/// Validate `CRYSTAL_EXEC_HIDDEN_EXE` + `CRYSTAL_EXEC_HIDDEN_ARG` so `pol.exe` can never be
/// abused as an unauthenticated hidden-process execution proxy (LOLBin).
pub(crate) fn is_allowed_hidden_helper_target(exe: &str, arg: Option<&str>) -> bool {
    let base = exe.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("");
    if !base.eq_ignore_ascii_case("ashita-cli.exe") {
        return false;
    }
    if let Some(a) = arg
        && (a.is_empty()
            || a.contains(['\\', '/', '\0', '\r', '\n'])
            || a.contains("..")
            || !a.to_ascii_lowercase().ends_with(".ini"))
    {
        return false;
    }
    true
}

/// GUI-subsystem (`#![windows_subsystem = "windows"]`) trampoline strictly for spawning
/// `Ashita-cli.exe` under Wine/Proton with `CREATE_NO_WINDOW` so `conhost.exe` never flashes.
#[cfg(windows)]
fn maybe_exec_hidden_helper() -> Option<i32> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_EXE")?;
    let arg_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_ARG");
    let dir_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_DIR");

    scrub_env_var("CRYSTAL_EXEC_HIDDEN_EXE");
    scrub_env_var("CRYSTAL_EXEC_HIDDEN_ARG");
    scrub_env_var("CRYSTAL_EXEC_HIDDEN_DIR");

    // Refuse execution on native Windows (never used there) or without a valid Crystal IPC token,
    // or for any binary other than an existing `Ashita-cli.exe`.
    let has_valid_ipc = std::env::var_os(ENV_IPC_ADDR).is_some_and(|a| !a.is_empty())
        && std::env::var(ENV_IPC_TOKEN)
            .ok()
            .and_then(|mut hex| {
                let ok = decode_token_hex(&hex).ok();
                zeroize_string_in_place(&mut hex);
                ok
            })
            .is_some();
    let exe_str = exe_os.to_string_lossy();
    let arg_str = arg_os.as_ref().map(|a| a.to_string_lossy());
    if detect_wine_version().is_none()
        || !has_valid_ipc
        || !is_allowed_hidden_helper_target(&exe_str, arg_str.as_deref())
        || !std::path::Path::new(&exe_os).is_file()
    {
        scrub_env_var(ENV_IPC_ADDR);
        scrub_env_var(ENV_IPC_TOKEN);
        return Some(1);
    }

    let mut cmd = Command::new(exe_os);
    if let Some(arg) = arg_os
        && !arg.is_empty()
    {
        cmd.arg(arg);
    }
    if let Some(dir) = dir_os
        && !dir.is_empty()
    {
        cmd.current_dir(dir);
    }
    cmd.env_remove("CRYSTAL_EXEC_HIDDEN_EXE")
        .env_remove("CRYSTAL_EXEC_HIDDEN_ARG")
        .env_remove("CRYSTAL_EXEC_HIDDEN_DIR")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Some(cmd.status().ok().and_then(|s| s.code()).unwrap_or(1))
}

fn send_event(writer: &Arc<Mutex<Option<TcpStream>>>, event: &HostEvent) {
    if let Ok(mut guard) = writer.lock()
        && let Some(ref mut stream) = *guard
        && (write_frame(stream, event).is_err() || stream.flush().is_err())
    {
        *guard = None;
    }
}

/// Atomically write `RuntimeStage::Exited { code }`, flush, send a graceful TCP `FIN`
/// (`Shutdown::Write`), and close the writer socket so Winsock never drops or `RST`s the final
/// `Exited` frame when `ExitProcess` / `TerminateProcess` runs immediately afterward.
fn send_exit_and_close(writer: &Arc<Mutex<Option<TcpStream>>>, code: i32) {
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
fn try_send_event(writer: &Arc<Mutex<Option<TcpStream>>>, event: &HostEvent) {
    if let Ok(mut guard) = writer.try_lock()
        && let Some(ref mut stream) = *guard
        && (write_frame(stream, event).is_err() || stream.flush().is_err())
    {
        *guard = None;
    }
}

#[cfg(windows)]
fn query_hwnd_title(raw_hwnd: isize) -> Option<String> {
    if raw_hwnd == 0 {
        return None;
    }
    unsafe {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW;
        let mut buf = [0u16; 256];
        let len = GetWindowTextW(raw_hwnd as HWND, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 && (len as usize) < buf.len() {
            let title = String::from_utf16_lossy(&buf[..len as usize])
                .trim()
                .to_string();
            if !title.is_empty() {
                return Some(title);
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn query_hwnd_title(_raw_hwnd: isize) -> Option<String> {
    None
}

/// Query the live game window title via `GetWindowTextW` (e.g. character name set by Windower 4
/// or Ashita v4) and attach it to `GfxRuntimeState::snapshot_telemetry()`.
fn snapshot_telemetry_with_title(gfx: &d3d8::GfxRuntimeState) -> Telemetry {
    let mut snap = gfx.snapshot_telemetry();
    if snap.window_title.is_none() {
        snap.window_title = query_hwnd_title(gfx.game_hwnd.load(Ordering::Relaxed));
    }
    snap
}

/// Read the OS process creation timestamp (`GetProcessTimes` 64-bit `FILETIME` on Windows) so
/// `Supervisor::reattach` can verify PID identity before connecting.
fn current_process_start_time() -> u64 {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        if GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        ) != 0
        {
            return ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
        }
        0
    }
    #[cfg(not(windows))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

fn run() -> Result<(bool, i32), Box<dyn std::error::Error>> {
    let addr = std::env::var(ENV_IPC_ADDR)
        .map_err(|_| format!("missing {ENV_IPC_ADDR} (pol.exe must be spawned by Crystal)"))?;
    let mut token_hex =
        std::env::var(ENV_IPC_TOKEN).map_err(|_| format!("missing {ENV_IPC_TOKEN}"))?;

    // Immediately scrub IPC bootstrap variables from our process environment block.
    scrub_env_var(ENV_IPC_ADDR);
    scrub_env_var(ENV_IPC_TOKEN);

    let decode_res = decode_token_hex(&token_hex);
    zeroize_string_in_place(&mut token_hex);
    let mut bootstrap_token = decode_res?;

    let mut stream = TcpStream::connect(&addr)?;
    stream.set_nodelay(true)?;
    let hs_res = write_client_handshake(&mut stream, &bootstrap_token);
    zeroize_byte_slice(&mut bootstrap_token);
    hs_res?;

    // Generate a distinct in-process 256-bit `reattach_token` (never stored in environment vars)
    // exclusively for authenticating launcher reattachments on `reattach_listener`.
    let reattach_listener = TcpListener::bind("127.0.0.1:0").ok();
    let reattach_port = reattach_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port());
    let mut reattach_token = [0u8; 32];
    let reattach_token_hex = if reattach_port.is_some() && fill_os_random(&mut reattach_token).is_ok()
    {
        Some(encode_token_hex(&reattach_token))
    } else {
        None
    };
    let start_time = current_process_start_time();

    let reader = stream.try_clone()?;
    let writer: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(Some(stream)));

    let eco = Arc::new(EcoController::new());
    let gfx = init_gfx_state(eco.clone());
    let wine_version = detect_wine_version();

    // Install unhandled exception reporter (Windows + Wine/Proton).
    {
        let crash_writer = writer.clone();
        let wine_tag = wine_version.clone();
        crash::install_crash_handler(move |summary| {
            let full = match &wine_tag {
                Some(w) => format!("{summary} [Wine {w}]"),
                None => summary,
            };
            try_send_event(
                &crash_writer,
                &HostEvent::CrashNotice {
                    dump_path: None,
                    summary: full,
                },
            );
        });
    }

    send_event(
        &writer,
        &HostEvent::Hello {
            supports_friend_roster: cfg!(all(windows, target_arch = "x86")),
            pid: std::process::id(),
            wine_version: wine_version.clone(),
            reattach_port: reattach_token_hex.as_ref().and(reattach_port),
            reattach_token: reattach_token_hex.clone(),
            start_time,
        },
    );

    let game_started = Arc::new(AtomicBool::new(false));
    let signed_in_idle = Arc::new(AtomicBool::new(false));

    // 1 Hz telemetry thread pushing FPS / Zero-GPU / Ghost / window-title state while frames run
    // and flipping RuntimeStage to InGame once D3D8 begins presenting frames (unless Auto-Login stalled).
    let stop_telemetry = Arc::new(AtomicBool::new(false));
    {
        let stop_flag = stop_telemetry.clone();
        let telem_gfx = gfx.clone();
        let telem_writer = writer.clone();
        let telem_game_started = game_started.clone();
        std::thread::Builder::new()
            .name("crystal-telemetry".into())
            .spawn(move || {
                let mut last_frames = 0u64;
                let mut last_flags = (false, false, true);
                let mut last_title: Option<String> = None;
                let mut reported_in_game = false;
                let mut logged_d3d = false;
                while !stop_flag.load(Ordering::Relaxed) {
                    let poll_delay = if logged_d3d || !telem_game_started.load(Ordering::Relaxed) {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_millis(100)
                    };
                    std::thread::sleep(poll_delay);
                    let snap = snapshot_telemetry_with_title(&telem_gfx);
                    if snap.frame_count == 0
                        && (logged_d3d || reported_in_game || last_frames != 0)
                    {
                        logged_d3d = false;
                        reported_in_game = false;
                        last_frames = 0;
                        last_flags = (false, false, true);
                        last_title = None;
                    }
                    if !logged_d3d
                        && let Some((bb_w, bb_h, windowed)) = telem_gfx.d3d_present_info()
                    {
                        logged_d3d = true;
                        let rect_note = match snap.window_rect {
                            Some((x, y, rw, rh)) => format!("window={rw}x{rh}@({x},{y})"),
                            None => "window=pending".into(),
                        };
                        let hook_note = telem_gfx.d3d_hook_summary();
                        send_event(
                            &telem_writer,
                            &HostEvent::Log {
                                level: LogLevel::Info,
                                target: "d3d8".into(),
                                message: format!(
                                    "D3D8 CreateDevice active: backbuffer={bb_w}x{bb_h}, windowed={windowed}, {rect_note}, {hook_note}"
                                ),
                            },
                        );
                    }
                    if snap.frame_count > 0
                        && !reported_in_game
                        && !telem_gfx.eco.is_auto_login_active()
                        && !runtime::is_auto_login_stalled()
                    {
                        reported_in_game = true;
                        send_event(
                            &telem_writer,
                            &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
                        );
                    }
                    let cur_flags = (snap.gpu_draw_skipped, snap.window_hidden, snap.focused);
                    let title_changed = snap.window_title != last_title;
                    if snap.frame_count != last_frames
                        || (logged_d3d && (cur_flags != last_flags || title_changed))
                    {
                        last_frames = snap.frame_count;
                        last_flags = cur_flags;
                        last_title = snap.window_title.clone();
                        send_event(&telem_writer, &HostEvent::Telemetry(snap));
                    }
                }
            })
            .ok();
    }

    let (ctrl_tx, ctrl_rx) = mpsc::channel::<HostControl>();
    let otp_box = Arc::new((Mutex::new(OtpMailbox::default()), Condvar::new()));
    let keep_signed_in = Arc::new(AtomicBool::new(false));
    let shutdown_requested = Arc::new(AtomicBool::new(false));

    {
        let rx_eco = eco.clone();
        let rx_gfx = gfx.clone();
        let rx_writer = writer.clone();
        let rx_otp = otp_box.clone();
        let rx_keep = keep_signed_in.clone();
        let rx_shutdown = shutdown_requested.clone();
        let rx_game_started = game_started.clone();
        let rx_signed_in_idle = signed_in_idle.clone();
        let rx_wine_version = wine_version.clone();
        let rx_reattach_tok_hex = reattach_token_hex.clone();
        std::thread::Builder::new()
            .name("crystal-ipc-rx".into())
            .spawn(move || {
                let mut cur_reader = reader;
                #[cfg(windows)]
                let mut saved_placement = None;
                let mut explicit_stop = false;
                let mut is_reattached_stream = false;
                loop {
                    while let Ok(Some(cmd)) = read_frame::<_, HostCommand>(&mut cur_reader) {
                        match cmd {
                            HostCommand::Park(spec) => {
                                if !is_reattached_stream {
                                    let _ = ctrl_tx.send(HostControl::Park(*spec));
                                }
                            }
                            HostCommand::Launch(spec) => {
                                if !is_reattached_stream {
                                    if spec.start_game_immediately {
                                        rx_game_started.store(true, Ordering::Release);
                                    }
                                    let _ = ctrl_tx.send(HostControl::Launch(*spec));
                                }
                            }
                            HostCommand::StartGame(spec) => {
                                if !is_reattached_stream {
                                    rx_game_started.store(true, Ordering::Release);
                                    let _ = ctrl_tx.send(HostControl::StartGame(*spec));
                                }
                            }
                            HostCommand::ReadFriendRoster => {
                                let _ = ctrl_tx.send(HostControl::ReadFriendRoster);
                            }
                            HostCommand::SignOut => {
                                explicit_stop = true;
                                rx_shutdown.store(true, Ordering::Release);
                                let _ = ctrl_tx.send(HostControl::SignOut);
                                if rx_gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
                                    send_event(
                                        &rx_writer,
                                        &HostEvent::Stage(RuntimeStage::SigningOut),
                                    );
                                    let _ = rx_gfx.post_close();
                                }
                                break;
                            }
                            HostCommand::SetKeepSignedIn { enabled } => {
                                rx_keep.store(enabled, Ordering::Release);
                            }
                            HostCommand::SubmitOtp { code } => {
                                let (lock, cvar) = &*rx_otp;
                                if let Ok(mut guard) = lock.lock() {
                                    guard.store_code(code);
                                    cvar.notify_all();
                                }
                            }
                            HostCommand::SetEcoMode(mode) => {
                                rx_eco.clear_summon_grace();
                                let effective = if rx_gfx.is_passthrough_only() {
                                    crystal_ipc::EcoMode::Full
                                } else {
                                    mode
                                };
                                rx_eco.set_mode(effective);
                                rx_gfx.sync_window_visibility();
                                if rx_gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
                                    send_event(
                                        &rx_writer,
                                        &HostEvent::Telemetry(snapshot_telemetry_with_title(
                                            &rx_gfx,
                                        )),
                                    );
                                }
                            }
                            HostCommand::SetExternalFocus { focused } => {
                                rx_eco.set_external_focus(focused);
                                rx_gfx.sync_window_visibility();
                                if rx_gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
                                    send_event(
                                        &rx_writer,
                                        &HostEvent::Telemetry(snapshot_telemetry_with_title(
                                            &rx_gfx,
                                        )),
                                    );
                                }
                            }
                            HostCommand::SetPreventIdlePriority { prevent } => {
                                rx_eco.set_prevent_idle_priority(prevent);
                                #[cfg(windows)]
                                if prevent {
                                    unsafe {
                                        use windows_sys::Win32::System::Threading::{
                                            GetCurrentProcess, SetPriorityClass,
                                            NORMAL_PRIORITY_CLASS,
                                        };
                                        let _ = SetPriorityClass(
                                            GetCurrentProcess(),
                                            NORMAL_PRIORITY_CLASS,
                                        );
                                    }
                                }
                            }
                            HostCommand::ConsumePadButtons { mask } => {
                                com::consume_pad_buttons(mask);
                            }
                            HostCommand::FocusWindow => {
                                rx_gfx.summon_window();
                                if rx_gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
                                    send_event(
                                        &rx_writer,
                                        &HostEvent::Telemetry(snapshot_telemetry_with_title(
                                            &rx_gfx,
                                        )),
                                    );
                                }
                            }
                            HostCommand::CaptureWindowPlacement => {
                                #[cfg(windows)]
                                {
                                    saved_placement = rx_gfx.capture_window_placement();
                                }
                            }
                            HostCommand::RestoreWindowPlacement => {
                                #[cfg(windows)]
                                if let Some((hwnd, placement)) = saved_placement.take() {
                                    rx_gfx.restore_window_placement(hwnd, &placement);
                                }
                            }
                            HostCommand::MoveWindow {
                                x,
                                y,
                                width,
                                height,
                            } => {
                                rx_gfx.arrange_window(x, y, width, height);
                            }
                            HostCommand::ResizeWindow { width, height } => {
                                rx_gfx.resize_window_only(width, height);
                            }
                            HostCommand::SetWindowVisible { visible } => {
                                rx_gfx.set_window_visible(visible);
                            }
                            HostCommand::Shutdown => {
                                explicit_stop = true;
                                rx_shutdown.store(true, Ordering::Release);
                                let _ = ctrl_tx.send(HostControl::Shutdown);
                                if rx_gfx.game_hwnd.load(Ordering::Relaxed) != 0 {
                                    rx_gfx.set_window_visible(true);
                                    send_event(
                                        &rx_writer,
                                        &HostEvent::Stage(RuntimeStage::SigningOut),
                                    );
                                    let _ = rx_gfx.post_close();
                                    let wd_writer = rx_writer.clone();
                                    let _ = std::thread::Builder::new()
                                        .name("crystal-shutdown-watchdog".into())
                                        .spawn(move || {
                                            std::thread::sleep(Duration::from_millis(3500));
                                            send_exit_and_close(&wd_writer, 0);
                                            com::force_exit();
                                        });
                                    continue;
                                }
                                break;
                            }
                            HostCommand::ForceTerminate => {
                                send_exit_and_close(&rx_writer, 0);
                                com::force_exit();
                            }
                        }
                    }

                    // Keep `rx_writer` alive across user-initiated `Shutdown` / `SignOut` so the
                    // main thread can still flush `HostEvent::Stage(RuntimeStage::Exited { code })`
                    // before process exit; only drop it here when the peer disconnected first.
                    if !explicit_stop
                        && !rx_shutdown.load(Ordering::Acquire)
                        && let Ok(mut g) = rx_writer.lock()
                    {
                        *g = None;
                    }

                    let in_game = rx_game_started.load(Ordering::Acquire)
                        || rx_gfx.game_hwnd.load(Ordering::Acquire) != 0;
                    if explicit_stop
                        || rx_shutdown.load(Ordering::Acquire)
                        || !in_game
                        || rx_reattach_tok_hex.is_none()
                    {
                        break;
                    }

                    let Some(ref listener) = reattach_listener else {
                        break;
                    };
                    let _ = listener.set_nonblocking(true);
                    let next_stream = loop {
                        // Also exit cleanly if FFXI exited (`/shutdown`) to idle Keep-Signed-In
                        // while Crystal Launcher was closed, preventing headless zombies.
                        let still_in_game = rx_game_started.load(Ordering::Acquire)
                            || rx_gfx.game_hwnd.load(Ordering::Acquire) != 0;
                        if rx_shutdown.load(Ordering::Acquire) || !still_in_game {
                            break None;
                        }
                        match listener.accept() {
                            Ok((mut s, _)) => {
                                let _ = s.set_nonblocking(false);
                                let _ = s.set_nodelay(true);
                                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                                let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                                if accept_server_handshake(&mut s, &reattach_token).is_ok() {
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
                    if let Ok(mut g) = rx_writer.lock() {
                        *g = Some(stream);
                    }
                    send_event(
                        &rx_writer,
                        &HostEvent::Hello {
                            supports_friend_roster: cfg!(all(windows, target_arch = "x86")),
                            pid: std::process::id(),
                            wine_version: rx_wine_version.clone(),
                            reattach_port: rx_reattach_tok_hex.as_ref().and(reattach_port),
                            reattach_token: rx_reattach_tok_hex.clone(),
                            start_time,
                        },
                    );
                    let snap = snapshot_telemetry_with_title(&rx_gfx);
                    let stage = if rx_gfx.game_hwnd.load(Ordering::Acquire) != 0
                        && snap.frame_count > 0
                    {
                        RuntimeStage::InGame { zone: None }
                    } else if rx_signed_in_idle.load(Ordering::Acquire) {
                        RuntimeStage::SignedIn
                    } else {
                        RuntimeStage::LoadingGame
                    };
                    send_event(&rx_writer, &HostEvent::Stage(stage));
                    if snap.frame_count > 0 {
                        send_event(&rx_writer, &HostEvent::Telemetry(snap));
                    }
                    cur_reader = new_reader;
                }

                zeroize_byte_slice(&mut reattach_token);
                rx_shutdown.store(true, Ordering::Release);
                let _ = ctrl_tx.send(HostControl::Shutdown);
                {
                    let (lock, cvar) = &*rx_otp;
                    if let Ok(mut guard) = lock.lock() {
                        guard.clear_code();
                        guard.cancelled = true;
                        cvar.notify_all();
                    }
                }
            })?;
    }

    let mut windower_attached = false;
    let mut exit_code = 0i32;

    let log_writer = writer.clone();
    let stage_writer = writer.clone();
    let stage_game_started = game_started.clone();
    let stage_signed_in = signed_in_idle.clone();
    let otp_writer = writer.clone();
    let otp_waiter = otp_box.clone();

    let stage_cb: Arc<dyn Fn(RuntimeStage) + Send + Sync> = Arc::new(move |stage| {
        match stage {
            RuntimeStage::SignedIn => {
                stage_game_started.store(false, Ordering::Release);
                stage_signed_in.store(true, Ordering::Release);
            }
            RuntimeStage::Parked => {
                stage_game_started.store(false, Ordering::Release);
                stage_signed_in.store(false, Ordering::Release);
            }
            RuntimeStage::LoadingGame | RuntimeStage::Lobby | RuntimeStage::InGame { .. } => {
                stage_game_started.store(true, Ordering::Release);
                stage_signed_in.store(false, Ordering::Release);
            }
            RuntimeStage::Disconnected | RuntimeStage::SigningOut | RuntimeStage::Exited { .. } => {
                stage_signed_in.store(false, Ordering::Release);
            }
            _ => {}
        }
        send_event(&stage_writer, &HostEvent::Stage(stage));
    });

    let shutdown_for_com = shutdown_requested.clone();
    if let Err(err) = com::run_host_session(
        &ctrl_rx,
        gfx.clone(),
        keep_signed_in,
        shutdown_for_com,
        &mut windower_attached,
        move |level, target, message| {
            send_event(
                &log_writer,
                &HostEvent::Log {
                    level,
                    target: target.into(),
                    message,
                },
            );
        },
        stage_cb,
        {
            let roster_writer = writer.clone();
            move |entries, own_status| {
                send_event(
                    &roster_writer,
                    &HostEvent::FriendRoster {
                        entries,
                        own_status,
                    },
                );
            }
        },
        move || {
            let (lock, cvar) = &*otp_waiter;
            let mut guard = lock.lock().ok()?;
            guard.clear_code();
            if guard.cancelled {
                return None;
            }
            send_event(&otp_writer, &HostEvent::NeedOtp);
            let timeout = Duration::from_secs(300);
            while guard.pending_code.is_none() && !guard.cancelled {
                let (next_guard, wait_res) = cvar.wait_timeout(guard, timeout).ok()?;
                guard = next_guard;
                if wait_res.timed_out() {
                    return None;
                }
            }
            if guard.cancelled {
                guard.clear_code();
                None
            } else {
                guard.pending_code.take()
            }
        },
    ) {
        send_event(&writer, &HostEvent::FatalError { message: err });
        exit_code = 1;
        std::thread::sleep(Duration::from_millis(80));
    }

    shutdown_requested.store(true, Ordering::Release);
    stop_telemetry.store(true, Ordering::Relaxed);
    send_exit_and_close(&writer, exit_code);
    Ok((windower_attached, exit_code))
}

/// RAII guard for 1 ms Windows multimedia timer resolution (`winmm.dll!timeBeginPeriod(1)`).
struct HighResTimerGuard {
    #[cfg(windows)]
    end_period: Option<unsafe extern "system" fn(u32) -> u32>,
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(end_fn) = self.end_period {
            unsafe {
                let _ = end_fn(1);
            }
        }
    }
}

/// Request 1 ms Windows scheduler timer resolution, loading `winmm.dll` strictly from `System32`
/// (`LOAD_LIBRARY_SEARCH_SYSTEM32`) to prevent non-KnownDLL CWD/app-dir hijacking.
fn enable_high_res_timer() -> HighResTimerGuard {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        let winmm = LoadLibraryExA(
            c"winmm.dll".as_ptr().cast(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if !winmm.is_null()
            && let Some(p_begin) = GetProcAddress(winmm, c"timeBeginPeriod".as_ptr().cast())
            && let Some(p_end) = GetProcAddress(winmm, c"timeEndPeriod".as_ptr().cast())
        {
            let begin_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(p_begin);
            let end_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(p_end);
            if begin_fn(1) == 0 {
                return HighResTimerGuard {
                    end_period: Some(end_fn),
                };
            }
        }
        HighResTimerGuard { end_period: None }
    }
    #[cfg(not(windows))]
    {
        HighResTimerGuard {}
    }
}

/// Opt out of Windows 11's occluded/background timer-resolution throttling
/// (`PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`).
fn opt_out_win11_timer_throttling() {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{BOOL, HANDLE};
        use windows_sys::Win32::System::LibraryLoader::{
            GetModuleHandleA, GetProcAddress, LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        #[repr(C)]
        struct ProcessPowerThrottlingState {
            version: u32,
            control_mask: u32,
            state_mask: u32,
        }

        const PROCESS_POWER_THROTTLING: u32 = 4;
        const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
        const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

        let mut k32 = GetModuleHandleA(c"kernel32.dll".as_ptr().cast());
        if k32.is_null() {
            k32 = LoadLibraryExA(
                c"kernel32.dll".as_ptr().cast(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
        }
        if k32.is_null() {
            return;
        }
        if let Some(proc) = GetProcAddress(k32, c"SetProcessInformation".as_ptr().cast()) {
            let set_info: unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> BOOL =
                std::mem::transmute(proc);
            let state = ProcessPowerThrottlingState {
                version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                control_mask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                state_mask: 0,
            };
            let _ = set_info(
                GetCurrentProcess(),
                PROCESS_POWER_THROTTLING,
                &state as *const ProcessPowerThrottlingState as *const c_void,
                std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
            );
        }
    }
}

/// Assign an explicit AppUserModelID so launched FFXI windows group under one taskbar stack.
fn set_unified_taskbar_group() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        let shell32 = LoadLibraryExA(
            c"shell32.dll".as_ptr().cast(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if shell32.is_null() {
            return;
        }
        if let Some(proc) = GetProcAddress(
            shell32,
            c"SetCurrentProcessExplicitAppUserModelID".as_ptr().cast(),
        ) {
            let set_id: unsafe extern "system" fn(*const u16) -> i32 = std::mem::transmute(proc);
            let wide: Vec<u16> = "CrystalLauncher.FFXI"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let _ = set_id(wide.as_ptr());
        }
    }
}

/// Opt into Per-Monitor V2 DPI awareness before Windower/FFXiMain create any windows.
fn enable_high_dpi_awareness() {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        use windows_sys::Win32::System::LibraryLoader::{
            GetModuleHandleA, GetProcAddress, LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let mut user32 = GetModuleHandleA(c"user32.dll".as_ptr().cast());
        if user32.is_null() {
            user32 = LoadLibraryExA(
                c"user32.dll".as_ptr().cast(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
        }
        if user32.is_null() {
            return;
        }
        if let Some(proc) = GetProcAddress(user32, c"SetProcessDpiAwarenessContext".as_ptr().cast())
        {
            let set_ctx: unsafe extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(proc);
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
            if set_ctx((-4isize) as *mut c_void) != 0 {
                return;
            }
        }
        if let Some(proc) = GetProcAddress(user32, c"SetProcessDPIAware".as_ptr().cast()) {
            let set_aware: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
            let _ = set_aware();
        }
    }
}

/// Detect Wine/Proton via `ntdll!wine_get_version`.
fn detect_wine_version() -> Option<String> {
    #[cfg(windows)]
    unsafe {
        use std::ffi::CStr;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        if ntdll.is_null() {
            return None;
        }
        let proc = GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast())?;
        let get_ver: unsafe extern "C" fn() -> *const std::ffi::c_char = std::mem::transmute(proc);
        let ptr = get_ver();
        if ptr.is_null() {
            return None;
        }
        Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_helper_allowlist_permits_only_ashita_cli_and_safe_boot_ini_arg() {
        assert!(is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some("crystal-v2-acct-1.ini")
        ));
        assert!(is_allowed_hidden_helper_target(
            r"Z:\home\user\Ashita4\ashita-cli.exe",
            None
        ));
        // Must reject arbitrary LOLBin executables and path-traversal / non-INI args
        assert!(!is_allowed_hidden_helper_target("powershell.exe", Some("-enc AAA")));
        assert!(!is_allowed_hidden_helper_target(r"C:\Windows\System32\cmd.exe", None));
        assert!(!is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some(r"..\..\evil.ini")
        ));
        assert!(!is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some("payload.exe")
        ));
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
        // Even after the reader thread has exited and dropped its cloned reader socket,
        // the main thread must still deliver `Exited { code: 0 }` followed by clean EOF.
        send_exit_and_close(&writer, 0);

        let (ev, eof) = server.join().expect("server join");
        assert!(matches!(
            ev,
            Some(HostEvent::Stage(RuntimeStage::Exited { code: 0 }))
        ));
        assert!(eof.is_none());
    }
}
