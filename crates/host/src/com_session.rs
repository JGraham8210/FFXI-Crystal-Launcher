//! 32-bit x86 COM STA session lifecycle loop: warm standby park, PlayOnline authentication,
//! Pre-Sign-In / Keep-Signed-In idle keepalive, and repeated `IFFXiEntry::GameStart` handoffs.

use crate::com::{
    apply_spec_runtime, init_hook_context, wait_for_standby_exit, HostControl,
    HostSessionCallbacks, InitialSessionCmd,
};
use crate::com_game::{
    attach_hook_layer_once, preload_d3d8_proxy, pump_win32_messages, run_single_game,
    PreloadedGameDlls,
};
use crate::com_util::win::ComInitGuard;
use crate::d3d8::GfxRuntimeState;
use crate::os_hooks::{install_module_hooks, install_os_hooks};
use crate::polcore_bridge::win32::PolCoreSession;
use crate::private::{PrivateLaunchPlan, POLCORE_DIRECT_GAME_PARAM};
use crate::regvirt::init_virtual_registry;
use crate::windower_mmf::win32::WindowerMmfGuard;
use crystal_ipc::{LogLevel, Region, RuntimeStage, VirtualGameConfig};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn sign_out_and_finish(
    preloaded: &mut Option<PreloadedGameDlls>,
    pol_session: &mut PolCoreSession,
    emit_stage: &Arc<dyn Fn(RuntimeStage) + Send + Sync>,
) {
    drop(preloaded.take());
    emit_stage(RuntimeStage::SigningOut);
    pol_session.logout_if_needed();
}

pub(crate) unsafe fn run_session_loop<FLog, FRoster, FOtp, FReady, FDeferred>(
    initial: InitialSessionCmd,
    ctrl_rx: &mpsc::Receiver<HostControl>,
    gfx: &Arc<GfxRuntimeState>,
    keep_signed_in: &Arc<AtomicBool>,
    shutdown_requested: &Arc<AtomicBool>,
    windower_attached: &mut bool,
    callbacks: &mut HostSessionCallbacks<FLog, FRoster, FOtp, FReady, FDeferred>,
) -> Result<(), String>
where
    FLog: FnMut(LogLevel, &str, String),
    FRoster: Fn(Option<Vec<crystal_ipc::RosterEntry>>, Option<u8>),
    FOtp: FnMut() -> Option<String>,
    FReady: FnMut(),
    FDeferred: FnMut() -> crate::polcore_bridge::DeferredSqexPoll,
{
    unsafe {
        install_os_hooks();
        crate::crash::install_filter_hook_all();
        crate::regvirt::win32_hooks::install_all();
        crate::d3d8_hooks::install_all();
        crate::dsound_proxy::win32::install_all();

        let _com_guard = ComInitGuard::init_sta()
            .map_err(|hr| format!("CoInitialize failed: 0x{:08X}", hr as u32))?;

        let mut parked_pol: Option<(PathBuf, Region, PolCoreSession)> = None;

        let mut spec = match initial {
            InitialSessionCmd::Launch(spec) => *spec,
            InitialSessionCmd::Park(park) => {
                let park_cfg = VirtualGameConfig {
                    ffxi_dir: park.ffxi_dir.clone(),
                    pol_dir: park.pol_dir.clone(),
                    ..Default::default()
                };
                init_virtual_registry(park.region, &park_cfg);
                let _ = init_hook_context(gfx.clone(), false);

                let pol_dir = PathBuf::from(&park.pol_dir);
                match PolCoreSession::create(
                    &pol_dir,
                    park.region,
                    "",
                    |h_pol| install_module_hooks(h_pol),
                    &mut callbacks.emit_log,
                ) {
                    Ok(sess) => {
                        parked_pol = Some((pol_dir, park.region, sess));
                        (callbacks.emit_log)(
                            LogLevel::Info,
                            "host",
                            format!(
                                "Warm standby host parked for '{}' (polcore.dll preloaded, zero network traffic)",
                                park.display_name
                            ),
                        );
                    }
                    Err(err) => {
                        (callbacks.emit_log)(
                            LogLevel::Warn,
                            "host",
                            format!("Warm standby parked without polcore preload: {err}"),
                        );
                    }
                }
                (callbacks.emit_stage)(RuntimeStage::Parked);

                loop {
                    pump_win32_messages();
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    match ctrl_rx.recv_timeout(Duration::from_millis(5)) {
                        Ok(HostControl::Launch(s) | HostControl::StartGame(s)) => break s,
                        Ok(HostControl::Park(_) | HostControl::ReadFriendRoster) => continue,
                        Ok(HostControl::SignOut | HostControl::Shutdown)
                        | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    }
                }
            }
        };

        let region = apply_spec_runtime(
            &spec,
            gfx,
            keep_signed_in,
            windower_attached,
            &mut callbacks.emit_log,
        );

        let ffxi_dll = Path::new(&spec.virtual_config.ffxi_dir).join("FFXi.dll");
        if !ffxi_dll.exists() {
            let _ = spec.retail_auth.take();
            let _ = spec.private_session.take();
            drop(parked_pol);
            (callbacks.emit_log)(
                LogLevel::Warn,
                "com",
                format!(
                    "FFXi.dll not found at '{}' — host standby mode until valid install path is configured",
                    ffxi_dll.display()
                ),
            );
            (callbacks.emit_stage)(RuntimeStage::HostingPol);
            wait_for_standby_exit(ctrl_rx, shutdown_requested);
            return Ok(());
        }

        let pol_dir = PathBuf::from(&spec.virtual_config.pol_dir);
        let private_plan = PrivateLaunchPlan::from_target(&spec.target);
        let private_session_spec = spec.private_session.take();
        if private_plan.is_some() && private_session_spec.is_none() {
            let _ = spec.retail_auth.take();
            drop(parked_pol);
            return Err(
                "LandSandBoat launch requires a pre-authenticated private_session from crystal-core"
                    .into(),
            );
        }
        let cmd_line = if spec.target.is_private()
            && (private_plan.is_some() || private_session_spec.is_some())
        {
            POLCORE_DIRECT_GAME_PARAM
        } else {
            ""
        };

        let mut _private_guard = None;
        if spec.target.is_private()
            && let Some(ps) = private_session_spec
        {
            _private_guard = Some(crate::private_hooks::activate_private_session(&ps));
        }

        let mut loaded_h_pol: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut pol_session = if cmd_line.is_empty()
            && parked_pol
                .as_ref()
                .is_some_and(|(p, r, _)| p == &pol_dir && *r == region)
        {
            let (_, _, sess) = parked_pol.take().unwrap();
            (callbacks.emit_log)(
                LogLevel::Info,
                "polcore",
                "Reused warm-parked POLCoreCom session (0ms local preload)".into(),
            );
            sess
        } else {
            drop(parked_pol);
            PolCoreSession::create(
                &pol_dir,
                region,
                cmd_line,
                |h_pol| {
                    loaded_h_pol = h_pol;
                    install_module_hooks(h_pol);
                },
                &mut callbacks.emit_log,
            )?
        };

        if _private_guard.is_some() {
            crate::private_hooks::install_polcore_private_hooks(
                loaded_h_pol,
                pol_session.fn_table,
                &mut callbacks.emit_log,
            )?;
            let inet_rc = crate::polcore_hooks::pol_call_if!(
                pol_session.fn_table,
                crate::polcore_hooks::SLOT_INET_MUTEX,
                () -> i32
            )
            .unwrap_or(-1);
            if inet_rc < 0 {
                return Err(format!(
                    "polcore SLOT_INET_MUTEX (806) failed: {}",
                    crate::polcore_bridge::describe_pol_error(inet_rc)
                ));
            }
            (callbacks.emit_log)(
                LogLevel::Info,
                "private",
                format!(
                    "Initialized offline polcore Winsock subsystem (SLOT_INET_MUTEX={inet_rc}, zero *.pol.com traffic)"
                ),
            );
        }

        if !spec.target.is_private() {
            let auth = spec.retail_auth.take().ok_or_else(|| {
                "Retail launch requires PlayOnline + Square Enix credentials in Crystal Vault (edit account to configure credentials)".to_string()
            })?;
            (callbacks.emit_stage)(RuntimeStage::Authenticating);
            let login_res = if auth.defer_sqex_auth {
                pol_session.login_headless_with_deferred(
                    &auth,
                    !spec.start_game_immediately,
                    shutdown_requested,
                    &mut callbacks.wait_otp,
                    &mut callbacks.on_ready_for_sqex,
                    &mut callbacks.poll_deferred_sqex,
                    &mut callbacks.emit_log,
                )
            } else {
                pol_session.login_headless(
                    &auth,
                    !spec.start_game_immediately,
                    shutdown_requested,
                    &mut callbacks.wait_otp,
                    &mut callbacks.emit_log,
                )
            };
            drop(auth);
            if let Err(err) = login_res {
                if shutdown_requested.load(Ordering::Acquire) {
                    pol_session.logout_if_needed();
                    return Ok(());
                }
                return Err(err);
            }
        } else {
            let _ = spec.retail_auth.take();
        }

        let mut windower_guard: Option<WindowerMmfGuard> = None;
        let mut preloaded: Option<PreloadedGameDlls> = None;
        let mut hooks_attached = false;
        let mut start_game_now = spec.start_game_immediately || spec.target.is_private();

        loop {
            if shutdown_requested.load(Ordering::Acquire) {
                sign_out_and_finish(&mut preloaded, &mut pol_session, &callbacks.emit_stage);
                return Ok(());
            }

            if !start_game_now {
                (callbacks.emit_stage)(RuntimeStage::SignedIn);
                if preloaded.is_none() && !shutdown_requested.load(Ordering::Acquire) {
                    preloaded = Some(PreloadedGameDlls::preload(
                        &spec,
                        hooks_attached,
                        &mut callbacks.emit_log,
                    ));
                }
                let mut should_launch = false;
                loop {
                    pump_win32_messages();
                    if shutdown_requested.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(err) = pol_session.pump_idle_session() {
                        drop(preloaded.take());
                        (callbacks.emit_log)(
                            LogLevel::Warn,
                            "polcore",
                            format!("Idle PlayOnline session disconnected: {err}"),
                        );
                        (callbacks.emit_stage)(RuntimeStage::Disconnected);
                        return Ok(());
                    }
                    match ctrl_rx.recv_timeout(Duration::from_millis(5)) {
                        Ok(HostControl::StartGame(mut fresh) | HostControl::Launch(mut fresh)) => {
                            let _ = fresh.retail_auth.take();
                            let _ = fresh.private_session.take();
                            spec = fresh;
                            let _ = apply_spec_runtime(
                                &spec,
                                gfx,
                                keep_signed_in,
                                windower_attached,
                                &mut callbacks.emit_log,
                            );
                            should_launch = true;
                            break;
                        }
                        Ok(HostControl::ReadFriendRoster) => {
                            (callbacks.emit_roster)(
                                pol_session.friend_roster(),
                                pol_session.own_status(),
                            );
                        }
                        Ok(HostControl::SignOut | HostControl::Shutdown)
                        | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Ok(HostControl::Park(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }

                if !should_launch || shutdown_requested.load(Ordering::Acquire) {
                    sign_out_and_finish(&mut preloaded, &mut pol_session, &callbacks.emit_stage);
                    return Ok(());
                }

                if !spec.target.is_private() {
                    pol_session.begin_game_status_transition();
                }
            }

            if let Some(ref cached) = preloaded
                && !cached.key.matches(spec.wrapper, &spec.virtual_config.ffxi_dir, hooks_attached)
            {
                (callbacks.emit_log)(
                    LogLevel::Info,
                    "com",
                    "Refreshing preloaded game modules (install directory or graphics wrapper changed before Play)".into(),
                );
                drop(preloaded.take());
            }

            if !hooks_attached {
                if preloaded.as_ref().is_none_or(|p| !p.d3d8_preloaded) {
                    let _ = preload_d3d8_proxy(spec.wrapper, &mut callbacks.emit_log);
                }
                attach_hook_layer_once(&spec, &mut windower_guard, &mut callbacks.emit_log)?;
                hooks_attached = true;
                if let Some(ref mut cached) = preloaded {
                    cached.detach_d3d8_ownership();
                }
            }

            if shutdown_requested.load(Ordering::Acquire) {
                sign_out_and_finish(&mut preloaded, &mut pol_session, &callbacks.emit_stage);
                return Ok(());
            }

            let exit = run_single_game(
                &spec,
                &mut pol_session,
                preloaded.take(),
                gfx,
                &mut callbacks.emit_log,
                &callbacks.emit_stage,
            )?;

            let mut exit_queued = shutdown_requested.load(Ordering::Acquire);
            while let Ok(cmd) = ctrl_rx.try_recv() {
                if matches!(cmd, HostControl::SignOut | HostControl::Shutdown) {
                    exit_queued = true;
                }
            }

            if !spec.target.is_private()
                && !exit.is_error_exit
                && !exit_queued
                && keep_signed_in.load(Ordering::Acquire)
            {
                match pol_session.return_from_game(shutdown_requested, &mut callbacks.emit_log) {
                    Ok(()) => {
                        start_game_now = false;
                        continue;
                    }
                    Err(err) => {
                        (callbacks.emit_log)(
                            LogLevel::Warn,
                            "polcore",
                            format!("Keep Signed In ended ({err}) — signing out"),
                        );
                    }
                }
            }

            (callbacks.emit_stage)(RuntimeStage::SigningOut);
            pol_session.logout_if_needed();
            drop(pol_session);
            drop(_private_guard);
            if exit.pol_exit_code != 0 && !exit.pol_exit_msg.is_empty() {
                return Err(format!(
                    "FFXI exited ({}): {}",
                    exit.pol_exit_code, exit.pol_exit_msg
                ));
            }
            return Ok(());
        }
    }
}
