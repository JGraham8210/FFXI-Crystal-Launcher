#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod asset_pool;
mod asset_pool_split;
mod audio;
mod com;
#[cfg(all(windows, target_arch = "x86"))]
mod com_game;
#[cfg(all(windows, target_arch = "x86"))]
mod com_session;
#[cfg(any(test, windows))]
mod com_util;
#[cfg(any(test, all(windows, target_arch = "x86")))]
mod config_guard;
mod crash;
mod d3d8;
#[cfg(all(windows, target_arch = "x86"))]
mod d3d8_hooks;
mod d3d8_policy;
#[cfg(all(windows, target_arch = "x86"))]
mod d3d8_present;
#[cfg(all(windows, target_arch = "x86"))]
mod dsound_buffer;
#[cfg(all(windows, target_arch = "x86"))]
mod dsound_device;
mod dsound_proxy;
mod eco;
#[cfg(all(windows, target_arch = "x86"))]
mod iat;
mod input;
mod ipc_loop;
#[cfg(any(test, all(windows, target_arch = "x86")))]
mod layout;
#[cfg(all(windows, target_arch = "x86"))]
mod os_hooks;
#[cfg(all(windows, target_arch = "x86"))]
mod os_xinput;
#[cfg(all(windows, target_arch = "x86"))]
mod polcore_auth;
mod polcore_bridge;
#[cfg(all(windows, target_arch = "x86"))]
mod polcore_hooks;
#[cfg(all(windows, target_arch = "x86"))]
mod polcore_rpc;
#[cfg(all(windows, target_arch = "x86"))]
mod polcore_session;
mod private;
#[cfg(all(windows, target_arch = "x86"))]
mod private_hooks;
mod regvirt;
#[cfg(all(windows, target_arch = "x86"))]
mod regvirt_hooks;
mod runtime;
mod sibling_spawn;
mod win32_util;
mod window;
#[cfg(any(test, all(windows, target_arch = "x86")))]
mod windower_init;
#[cfg(any(test, all(windows, target_arch = "x86")))]
mod windower_mmf;

use com::{HostControl, HostSessionCallbacks};
use crystal_ipc::{
    decode_token_hex, write_client_handshake, zeroize_byte_slice, zeroize_string_in_place,
    HostEvent, RuntimeStage, ENV_IPC_ADDR, ENV_IPC_TOKEN,
};
use d3d8::init_gfx_state;
use eco::EcoController;
use ipc_loop::{
    clear_reattach_token, init_reattach_token, scrub_reattach_token_for_crash, send_event,
    send_exit_and_close, send_hello_with_ephemeral_token, spawn_ipc_rx_thread,
    spawn_telemetry_thread, try_send_event, try_send_exit_and_close, try_send_stack_crash_notice,
    try_send_stack_warn_log, DeferredSqexMailbox, IpcRxContext, OtpMailbox,
};
use sibling_spawn::scrub_env_var;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

fn main() {
    #[cfg(windows)]
    if let Some(code) = sibling_spawn::maybe_exec_hidden_helper() {
        std::process::exit(code);
    }
    let outcome = {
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

/// Read the OS process creation timestamp (`GetProcessTimes` 64-bit `FILETIME` on Windows) so
/// `Supervisor::reattach` can verify PID identity before connecting.
fn current_process_start_time() -> u64 {
    #[cfg(windows)]
    {
        unsafe { win32_util::win::query_process_times().map_or(0, |(c, _)| c) }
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

    // Generate a distinct in-process 256-bit `reattach_token` strictly off thread stacks
    // (heap-backed store scrubbed before any crash minidump) exclusively for authenticating
    // launcher reattachments on `reattach_listener`.
    let reattach_listener = TcpListener::bind("127.0.0.1:0").ok();
    let reattach_port = reattach_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .filter(|_| init_reattach_token());
    crash::register_pre_dump_scrubber(scrub_reattach_token_for_crash);
    let start_time = current_process_start_time();

    let reader = stream.try_clone()?;
    let writer: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(Some(stream)));

    let eco = Arc::new(EcoController::new());
    let gfx = init_gfx_state(eco.clone());
    let wine_version = win32_util::detect_wine_version();
    dsound_proxy::install_dsound_proxy_context(eco.clone(), true, wine_version.is_some());

    {
        let crash_writer = writer.clone();
        let shutdown_writer = writer.clone();
        let wine_tag = wine_version.clone();
        let shutdown_wine_tag = wine_version.clone();
        crash::install_crash_handler_with_dump(
            move |summary, dump_path| {
                if dump_path.is_none() && summary.len() <= 384 {
                    try_send_stack_crash_notice(&crash_writer, summary, wine_tag.as_deref());
                } else {
                    let full = match &wine_tag {
                        Some(w) => format!("{summary} [Wine {w}]"),
                        None => summary.to_string(),
                    };
                    try_send_event(
                        &crash_writer,
                        &HostEvent::CrashNotice {
                            dump_path: dump_path.map(str::to_string),
                            summary: full,
                        },
                    );
                }
            },
            move |summary| {
                try_send_stack_warn_log(
                    &shutdown_writer,
                    "Shutdown-teardown fault suppressed (exiting cleanly with code 0): ",
                    summary,
                    shutdown_wine_tag.as_deref(),
                );
                try_send_exit_and_close(&shutdown_writer, 0);
            },
        );
    }

    send_hello_with_ephemeral_token(&writer, wine_version.clone(), reattach_port, start_time);

    let game_started = Arc::new(AtomicBool::new(false));
    let signed_in_idle = Arc::new(AtomicBool::new(false));
    let stop_telemetry = Arc::new(AtomicBool::new(false));
    let telemetry_handle = spawn_telemetry_thread(
        stop_telemetry.clone(),
        gfx.clone(),
        writer.clone(),
        game_started.clone(),
    );

    let (ctrl_tx, ctrl_rx) = mpsc::channel::<HostControl>();
    let otp_box = Arc::new((Mutex::new(OtpMailbox::default()), Condvar::new()));
    let deferred_sqex_box = Arc::new(Mutex::new(DeferredSqexMailbox::default()));
    let keep_signed_in = Arc::new(AtomicBool::new(false));
    let shutdown_requested = Arc::new(AtomicBool::new(false));

    spawn_ipc_rx_thread(IpcRxContext {
        reader,
        reattach_listener,
        reattach_port,
        start_time,
        wine_version,
        eco,
        gfx: gfx.clone(),
        writer: writer.clone(),
        ctrl_tx,
        otp_box: otp_box.clone(),
        deferred_sqex_box: deferred_sqex_box.clone(),
        keep_signed_in: keep_signed_in.clone(),
        shutdown_requested: shutdown_requested.clone(),
        game_started: game_started.clone(),
        signed_in_idle: signed_in_idle.clone(),
    })?;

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
    let ready_writer = writer.clone();
    let ready_stage_cb = stage_cb.clone();
    let deferred_stage_cb = stage_cb.clone();
    let deferred_waiter = deferred_sqex_box.clone();
    let roster_writer = writer.clone();
    if let Err(err) = com::run_host_session(
        &ctrl_rx,
        gfx,
        keep_signed_in,
        shutdown_for_com,
        &mut windower_attached,
        HostSessionCallbacks {
            emit_log: move |level, target, message| {
                send_event(
                    &log_writer,
                    &HostEvent::Log {
                        level,
                        target: target.into(),
                        message,
                    },
                );
            },
            emit_stage: stage_cb,
            emit_roster: move |entries, own_status| {
                send_event(
                    &roster_writer,
                    &HostEvent::FriendRoster {
                        entries,
                        own_status,
                    },
                );
            },
            wait_otp: move || {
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
            on_ready_for_sqex: move || {
                ready_stage_cb(RuntimeStage::WaitingTotpWindow);
                send_event(&ready_writer, &HostEvent::ReadyForSqexAuth);
            },
            poll_deferred_sqex: move || {
                let Ok(mut guard) = deferred_waiter.lock() else {
                    return polcore_bridge::DeferredSqexPoll::Cancelled;
                };
                let poll = guard.poll();
                if matches!(poll, polcore_bridge::DeferredSqexPoll::Ready { .. }) {
                    deferred_stage_cb(RuntimeStage::Authenticating);
                }
                poll
            },
        },
    ) {
        send_event(&writer, &HostEvent::FatalError { message: err });
        exit_code = 1;
        std::thread::sleep(Duration::from_millis(80));
    }

    shutdown_requested.store(true, Ordering::Release);
    clear_reattach_token();
    stop_telemetry.store(true, Ordering::Relaxed);
    if let Some(h) = telemetry_handle {
        let _ = h.join();
    }
    send_exit_and_close(&writer, exit_code);
    Ok((windower_attached, exit_code))
}

/// RAII guard for 1 ms Windows multimedia timer resolution (`winmm.dll!timeBeginPeriod(1)`).
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) struct HighResTimerGuard {
    end_period: Option<unsafe extern "system" fn(u32) -> u32>,
}

#[cfg(all(windows, target_arch = "x86"))]
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if let Some(end_fn) = self.end_period {
            unsafe {
                let _ = end_fn(1);
            }
        }
    }
}

/// Request 1 ms Windows scheduler timer resolution scoped to active gameplay (`GameStart`),
/// loading `winmm.dll` strictly from `System32`.
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn enable_high_res_timer() -> HighResTimerGuard {
    unsafe {
        if let (Some(p_begin), Some(p_end)) = (
            win32_util::win::resolve_system_proc(c"winmm.dll", c"timeBeginPeriod"),
            win32_util::win::resolve_system_proc(c"winmm.dll", c"timeEndPeriod"),
        ) {
            let begin_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(p_begin);
            let end_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(p_end);
            if begin_fn(1) == 0 {
                return HighResTimerGuard { end_period: Some(end_fn) };
            }
        }
        HighResTimerGuard { end_period: None }
    }
}

/// Opt out of Windows 11's occluded/background timer-resolution throttling
/// (`PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`).
fn opt_out_win11_timer_throttling() {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{BOOL, HANDLE};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        #[repr(C)]
        struct ProcessPowerThrottlingState {
            version: u32,
            control_mask: u32,
            state_mask: u32,
        }

        if let Some(proc) =
            win32_util::win::resolve_system_proc(c"kernel32.dll", c"SetProcessInformation")
        {
            let set_info: unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> BOOL =
                std::mem::transmute(proc);
            let state = ProcessPowerThrottlingState { version: 1, control_mask: 0x4, state_mask: 0 };
            let _ = set_info(
                GetCurrentProcess(),
                4, // ProcessPowerThrottling
                &state as *const _ as *const c_void,
                std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
            );
        }
    }
}

/// Assign an explicit AppUserModelID so launched FFXI windows group under one taskbar stack.
fn set_unified_taskbar_group() {
    #[cfg(windows)]
    unsafe {
        if let Some(proc) = win32_util::win::resolve_system_proc(
            c"shell32.dll",
            c"SetCurrentProcessExplicitAppUserModelID",
        ) {
            let set_id: unsafe extern "system" fn(*const u16) -> i32 = std::mem::transmute(proc);
            let wide = win32_util::win::to_wide_nul("CrystalLauncher.FFXI");
            let _ = set_id(wide.as_ptr());
        }
    }
}

/// Opt into Per-Monitor V2 DPI awareness before Windower/FFXiMain create any windows.
fn enable_high_dpi_awareness() {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        if let Some(proc) =
            win32_util::win::resolve_system_proc(c"user32.dll", c"SetProcessDpiAwarenessContext")
        {
            let set_ctx: unsafe extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(proc);
            if set_ctx((-4isize) as *mut c_void) != 0 {
                return;
            }
        }
        if let Some(proc) =
            win32_util::win::resolve_system_proc(c"user32.dll", c"SetProcessDPIAware")
        {
            let set_aware: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
            let _ = set_aware();
        }
    }
}
