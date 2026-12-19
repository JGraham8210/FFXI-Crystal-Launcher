use super::*;
use crate::discovery::unique_install_id;
use crate::graphics::DgVoodooProgress;
use crate::hook_manager::{
    HookItemKind, HookItemSource, HookManagedItem, HookManagerTool, TrackedGithubItem,
    WindowerProfileSummary,
};
use crate::market::MarketSearchResult;
use crate::tool_updates::HookUpdateState;
use crate::updater::{InstallUpdateStatus, UpdateJobProgress};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

fn make_retail_dirs(dir: &TestDir, tag: &str) -> (PathBuf, PathBuf) {
    let ffxi_dir = dir.join(format!("FFXI-{tag}"));
    let pol_dir = dir.join(format!("POL-{tag}"));
    std::fs::create_dir_all(&ffxi_dir).unwrap();
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::write(ffxi_dir.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(pol_dir.join("polcore.dll"), b"MZ").unwrap();
    std::fs::write(ffxi_dir.join("patch.ver"), b"ver").unwrap();
    std::fs::write(pol_dir.join("patch.ver"), b"ver").unwrap();
    (ffxi_dir, pol_dir)
}

fn make_install(id: &str, name: &str, root: &str) -> Installation {
    Installation {
        id: id.into(),
        name: name.into(),
        region: Region::Us,
        ffxi_dir: format!("{root}/FFXI"),
        pol_dir: format!("{root}/POL"),
        patch_locked: false,
        wrapper: GraphicsWrapper::Native,
        wine_prefix: None,
        proton_path: None,
    }
}

fn make_hook_item(kind: HookItemKind, name: &str) -> HookManagedItem {
    HookManagedItem {
        id: format!("{}:{name}", kind.label().to_ascii_lowercase()),
        name: name.into(),
        kind,
        source: HookItemSource::Custom,
        installed: true,
        enabled: true,
        via_init_txt: false,
        autoload_order: None,
        init_txt_order: None,
        version: String::new(),
        author: String::new(),
        description: String::new(),
        has_data_dir: false,
        url: None,
        github: None,
    }
}

fn attach_mock_host(
    engine: &Engine,
    acc_id: &str,
    token_byte: u8,
    expected_cmds: usize,
) -> (mpsc::Receiver<HostCommand>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [token_byte; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        for _ in 0..expected_cmds {
            if let Ok(Some(cmd)) = crystal_ipc::read_frame::<_, HostCommand>(&mut s) {
                let _ = cmd_tx.send(cmd);
            }
        }
    });
    reattach_mock(engine, acc_id, "Main", port, &token_hex);
    (cmd_rx, handle)
}

#[test]
fn account_windower_path_overrides_global_and_falls_back_after_removal() {
    let dir = TestDir::new("account-windower-path");
    let mut engine = new_seeded_for_test(&dir);
    let global_dir = dir.join("Windower-global");
    let account_dir = dir.join("Windower-account");
    std::fs::create_dir_all(&global_dir).unwrap();
    std::fs::create_dir_all(&account_dir).unwrap();
    let global_hook = global_dir.join("Hook.dll");
    let account_hook = account_dir.join("Hook.dll");
    std::fs::write(&global_hook, b"global").unwrap();
    std::fs::write(&account_hook, b"account").unwrap();
    engine.config.settings.windower_path = Some(global_hook.to_string_lossy().into_owned());

    engine.dispatch(EngineAction::AddWindowerPath(
        account_dir.to_string_lossy().into_owned(),
    ));
    assert_eq!(
        engine.config.settings.windower_paths,
        vec![account_hook.to_string_lossy().into_owned()]
    );
    engine.dispatch(EngineAction::SetAccountWindowerPath {
        idx: 0,
        path_index: Some(0),
    });
    let (_, _, selected_spec) = engine.build_launch_spec(0, true, true).unwrap();
    assert_eq!(
        selected_spec.hook_dll_path.as_deref(),
        Some(account_hook.to_string_lossy().as_ref())
    );

    engine.dispatch(EngineAction::RemoveWindowerPath(0));
    assert!(engine.config.accounts[0].windower_path.is_none());
    let (_, _, fallback_spec) = engine.build_launch_spec(0, true, true).unwrap();
    assert_eq!(
        fallback_spec.hook_dll_path.as_deref(),
        Some(global_hook.to_string_lossy().as_ref())
    );
}

#[test]
fn beta4_wrapper_startup_race_gates_auto_presign_clears_errors_and_resumes_on_ready() {
    let dir = TestDir::new("b5-wrapper-race");
    let fake_host = dir.join("pol.exe");
    std::fs::write(&fake_host, b"MZ-HOST").unwrap();
    let mut engine = Engine::new(dir.to_path_buf(), fake_host);
    seed_starter_workspace(&mut engine.config);

    let (ffxi_dir, pol_dir) = make_retail_dirs(&dir, "dg");
    let inst_id = engine.config.installations[0].id.clone();
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine.config.installations[0].wrapper = GraphicsWrapper::DgVoodoo2;
    engine.config.settings.pre_sign_in = true;
    engine.config.settings.warm_standby = false;
    engine.config.accounts[0].install_id = inst_id.clone();
    engine.config.accounts[0].pol_id = "ABCD1234".into();
    engine.config.accounts[0].hook = HookLayer::Windower4;
    let acc_id = engine.config.accounts[0].id.clone();
    engine.vault.set(
        &acc_id,
        make_creds("hero_se", "SePass123", "PolPass123", None),
    );
    engine.windower_update = HookUpdateState::Updating {
        percent: 50,
        step: "Updating…".into(),
    };
    engine.install_update_status.insert(
        inst_id.clone(),
        InstallUpdateStatus::UpToDate {
            pol_ver: "20261022_0".into(),
            ffxi_ver: "30261102_1".into(),
        },
    );
    engine.refresh_fs_probe_cache();

    // 1. Missing dgVoodoo2 skips auto-presign cleanly; manual PreSignInOne still reports error.
    assert!(!engine.is_wrapper_ready_for_auto_presign(GraphicsWrapper::DgVoodoo2));
    engine.queue_auto_presign_for_install(&inst_id);
    assert!(engine.pending_presigns.is_empty());

    engine.windower_update = HookUpdateState::NotInstalled;
    engine.pre_sign_in_index(0, true);
    assert_ne!(
        engine.sessions.get(&acc_id).map(|s| s.lamp),
        Some(AccountLamp::Error)
    );
    engine.pre_sign_in_index(0, false);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Error);
    assert!(engine.sessions[&acc_id].is_wrapper_missing_error());

    // 2. dg_job completion while Checking clears stale error without queueing presign.
    let dg_dir = crate::graphics::dgvoodoo_dir(&dir);
    std::fs::create_dir_all(&dg_dir).unwrap();
    std::fs::write(dg_dir.join("D3D8.dll"), b"MZ-DG").unwrap();
    std::fs::write(dg_dir.join("dgVoodoo.conf"), b"[DirectX]\n").unwrap();
    std::fs::write(dg_dir.join("pol.exe"), b"MZ-HOST").unwrap();
    engine.windower_update = HookUpdateState::Updating {
        percent: 50,
        step: "Updating…".into(),
    };
    engine
        .install_update_status
        .insert(inst_id.clone(), InstallUpdateStatus::Checking);
    engine.dg_job = Some(DgVoodooProgress {
        active: true,
        step: "Downloading…".into(),
        percent: 50,
        error: None,
    });
    engine
        .dg_job_tx
        .send(DgVoodooProgress {
            active: false,
            step: "Installed verified dgVoodoo2".into(),
            percent: 100,
            error: None,
        })
        .unwrap();
    engine.poll_events();
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine.pending_presigns.is_empty());

    // 3. dg_job completion when UpToDate clears stale error and resumes auto-pre-sign-in.
    engine.sessions.get_mut(&acc_id).unwrap().lamp = AccountLamp::Error;
    engine.sessions.get_mut(&acc_id).unwrap().status_text =
        "Install dgVoodoo2 in Settings -> Graphics".into();
    engine.install_update_status.insert(
        inst_id.clone(),
        InstallUpdateStatus::UpToDate {
            pol_ver: "20261022_0".into(),
            ffxi_ver: "30261102_1".into(),
        },
    );
    engine
        .dg_job_tx
        .send(DgVoodooProgress {
            active: false,
            step: "Installed verified dgVoodoo2".into(),
            percent: 100,
            error: None,
        })
        .unwrap();
    engine.poll_events();
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine.pending_presigns.iter().any(|p| p.idx == 0 && p.auto_presign));

    // 4. Switching to missing XIris clears errors without presign; xiris_job completion resumes.
    engine.pending_presigns.clear();
    engine.sessions.get_mut(&acc_id).unwrap().lamp = AccountLamp::Error;
    engine.sessions.get_mut(&acc_id).unwrap().status_text =
        "Install dgVoodoo2 in Settings -> Graphics".into();
    engine.set_install_wrapper(&inst_id, GraphicsWrapper::XIris);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine.pending_presigns.is_empty());

    let xi_dir = crate::graphics::xiris_dir(&dir);
    std::fs::create_dir_all(&xi_dir).unwrap();
    std::fs::write(xi_dir.join("d3d8.dll"), b"MZ-XIRIS").unwrap();
    std::fs::write(xi_dir.join("xiris-helper.exe"), b"MZ-HELPER").unwrap();
    std::fs::write(xi_dir.join("pol.exe"), b"MZ-HOST").unwrap();
    engine.sessions.get_mut(&acc_id).unwrap().lamp = AccountLamp::Error;
    engine.sessions.get_mut(&acc_id).unwrap().status_text =
        "Install XIris in Settings -> Graphics".into();
    engine
        .xiris_job_tx
        .send((
            DgVoodooProgress {
                active: false,
                step: "Installed verified XIris".into(),
                percent: 100,
                error: None,
            },
            Some("v1.0.17".into()),
        ))
        .unwrap();
    engine.poll_events();
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine.pending_presigns.iter().any(|p| p.idx == 0 && p.auto_presign));

    // 5. Switching to ready Native wrapper clears error and resumes auto-pre-sign-in.
    engine.pending_presigns.clear();
    engine.sessions.get_mut(&acc_id).unwrap().lamp = AccountLamp::Error;
    engine.sessions.get_mut(&acc_id).unwrap().status_text =
        "Install XIris in Settings -> Graphics".into();
    engine.set_install_wrapper(&inst_id, GraphicsWrapper::Native);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine.pending_presigns.iter().any(|p| p.idx == 0 && p.auto_presign));
}

#[test]
fn beta4_install_xiris_addons_enables_autoload_and_defers_missing_luacore_off_ui_thread() {
    let dir = TestDir::new("b5-xiris-addons");
    let mut engine = new_seeded_for_test(&dir);

    let xi_dir = crate::graphics::xiris_dir(&dir);
    std::fs::create_dir_all(xi_dir.join("windower").join("xiris")).unwrap();
    std::fs::create_dir_all(xi_dir.join("addons").join("xiris")).unwrap();
    std::fs::write(xi_dir.join("d3d8.dll"), b"MZ-XIRIS").unwrap();
    std::fs::write(xi_dir.join("xiris-helper.exe"), b"MZ-HELPER").unwrap();
    std::fs::write(xi_dir.join("windower/xiris/xiris.lua"), b"-- windower xiris\n").unwrap();
    std::fs::write(xi_dir.join("addons/xiris/xiris.lua"), b"-- ashita xiris\n").unwrap();

    let wdir = dir.join("Windower4");
    std::fs::create_dir_all(wdir.join("plugins")).unwrap();
    std::fs::write(wdir.join("Hook.dll"), b"MZ").unwrap();
    std::fs::write(wdir.join("plugins/LuaCore.dll"), b"MZ").unwrap();
    engine.config.settings.windower_path =
        Some(wdir.join("Hook.dll").to_string_lossy().into_owned());

    let adir = dir.join("Ashita4");
    std::fs::create_dir_all(adir.join("config/boot")).unwrap();
    std::fs::create_dir_all(adir.join("scripts")).unwrap();
    std::fs::write(adir.join("Ashita.dll"), b"MZ").unwrap();
    std::fs::write(
        adir.join("config/boot/example-retail.ini"),
        "[ashita.boot]\nscript = default.txt\n",
    )
    .unwrap();
    std::fs::write(adir.join("scripts/default.txt"), "/wait 3\n/exec init.txt\n").unwrap();
    engine.config.settings.ashita_path =
        Some(adir.join("Ashita.dll").to_string_lossy().into_owned());

    engine.install_xiris_addons_action();

    assert!(wdir.join("addons/xiris/xiris.lua").is_file());
    let settings_xml = std::fs::read_to_string(wdir.join("settings.xml")).unwrap();
    assert!(settings_xml.contains("<plugin>LuaCore</plugin>"));
    assert!(settings_xml.contains("<addon>xiris</addon>"));
    assert!(engine.hook_mgr.busy_item.is_none());

    assert!(adir.join("addons/xiris/xiris.lua").is_file());
    let ashita_script = std::fs::read_to_string(adir.join("scripts/default.txt")).unwrap();
    let load_addons = ashita_script.find("/load addons").unwrap();
    let addon_xiris = ashita_script.find("/addon load xiris").unwrap();
    let wait_pos = ashita_script.find("/wait 3").unwrap();
    assert!(load_addons < wait_pos && addon_xiris < wait_pos);

    // Must-Fix #4: When LuaCore.dll is missing and a Windower update is busy, action completes
    // immediately without blocking on network while keeping autoload enabled and logging guidance.
    std::fs::remove_file(wdir.join("plugins/LuaCore.dll")).unwrap();
    engine.windower_update = HookUpdateState::Updating {
        percent: 10,
        step: "Updating…".into(),
    };
    engine.install_xiris_addons_action();
    assert!(
        engine
            .logs
            .snapshot()
            .iter()
            .any(|e| e.message.contains("LuaCore.dll is missing"))
    );
}

#[test]
fn shutdown_index_handles_error_lamp_with_live_host_and_prunes_all_deferred_queues() {
    let dir = TestDir::new("b5-shutdown-live-and-queues");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    engine
        .pending_launch_after_check
        .insert("retail-us".into(), (vec![0, 1], Instant::now()));
    engine
        .pending_launch_after_update
        .insert("retail-us".into(), vec![0]);
    engine.pending_hook_update_launches.push(0);
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::Working;
        sess.status_text = "Checking for updates…".into();
    }
    engine.shutdown_index(0);
    assert_eq!(
        engine
            .pending_launch_after_check
            .get("retail-us")
            .map(|(q, _)| q.as_slice()),
        Some(&[1][..])
    );
    assert!(!engine.pending_launch_after_update.contains_key("retail-us"));
    assert!(engine.pending_hook_update_launches.is_empty());
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);

    let (cmd_rx, host_thread) = attach_mock_host(&engine, &acc_id, 0x61, 2);
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::Error;
        sess.status_text = "Crashed".into();
        sess.shutdown_requested = false;
    }
    engine.shutdown_index(0);
    engine.shutdown_index(0);

    assert_eq!(cmd_rx.recv_timeout(Duration::from_secs(2)).unwrap(), HostCommand::Shutdown);
    assert_eq!(
        cmd_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        HostCommand::ForceTerminate
    );
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    host_thread.join().unwrap();
}

#[test]
fn p0_2_active_update_job_blocks_prelaunch_gate_and_prevents_check_timeout_launch() {
    let dir = TestDir::new("b5-p0-2-update-gate");
    let mut engine = new_seeded_for_test(&dir);
    let (ffxi_dir, pol_dir) = make_retail_dirs(&dir, "p02");
    let inst_id = engine.config.installations[0].id.clone();
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine.config.installations[0].patch_locked = false;
    engine
        .install_update_status
        .insert(inst_id.clone(), InstallUpdateStatus::Checking);
    engine.update_job = Some(UpdateJobProgress {
        install_id: inst_id.clone(),
        install_name: "PlayOnline US".into(),
        active: true,
        is_verify: false,
        step: "Patching…".into(),
        ..Default::default()
    });

    assert_eq!(
        engine.prelaunch_update_gate(&engine.config.installations[0]),
        super::types::PrelaunchUpdateGate::NeedsUpdate
    );
    engine.request_launch_indices(vec![0]);
    assert_eq!(engine.pending_launch_after_update.get(&inst_id), Some(&vec![0]));
    assert!(!engine.pending_launch_after_check.contains_key(&inst_id));

    engine.pending_launch_after_check.insert(
        inst_id.clone(),
        (vec![1], Instant::now() - Duration::from_secs(10)),
    );
    engine.poll_events();
    assert!(engine.pending_launch_after_check.contains_key(&inst_id));
    assert!(!engine.supervisor.has_host(&engine.config.accounts[1].id));
}

#[test]
fn p1_8_external_bootloader_rejected_with_actionable_error() {
    let dir = TestDir::new("b5-p1-8-extboot");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();
    engine.config.accounts[0].target = ServerTarget::ExternalBootloader {
        name: "LegacyPriv".into(),
        exe_path: r"C:\Games\xiloader.exe".into(),
        args: vec!["--server".into(), "example.org".into()],
    };

    engine.launch_index(0);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Error);
    assert_eq!(engine.sessions[&acc_id].status_text, "Switch to LandSandBoat");
    assert!(!engine.supervisor.has_host(&acc_id));
    assert!(engine.logs.snapshot().iter().any(|e| e.message.contains("LandSandBoat")));
}

#[test]
fn p1_9_hook_manager_done_resets_updating_status_and_drains_queued_launch() {
    let dir = TestDir::new("b5-p1-9-hook-drain");
    let mut engine = new_seeded_for_test(&dir);
    let (ffxi_dir, pol_dir) = make_retail_dirs(&dir, "p19");
    let inst_id = engine.config.installations[0].id.clone();
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine
        .install_update_status
        .insert(inst_id.clone(), InstallUpdateStatus::Checking);
    engine.config.accounts[0].hook = HookLayer::Windower4;
    let acc_id = engine.config.accounts[0].id.clone();

    engine.hook_mgr.busy_item = Some((HookManagerTool::Windower4, HookItemKind::Addon, "test".into()));
    engine.request_launch_indices(vec![0]);
    assert_eq!(engine.pending_hook_update_launches, vec![0]);
    assert!(engine.sessions[&acc_id].status_text.starts_with("Updating"));

    engine
        .hook_mgr
        .tx
        .send(super::hook_manager_ops::HookManagerWorkerMsg::WindowerInstallDone {
            kind: HookItemKind::Addon,
            name: "test".into(),
            result: Ok(()),
        })
        .unwrap();
    engine.poll_events();

    assert!(engine.pending_hook_update_launches.is_empty());
    assert_eq!(
        engine
            .pending_launch_after_check
            .get(&inst_id)
            .map(|(q, _)| q.as_slice()),
        Some(&[0][..])
    );
}

#[test]
fn p1_10_verify_completion_routes_through_request_launch_indices_instead_of_direct_launch() {
    let dir = TestDir::new("b5-p1-10-verify");
    let mut engine = new_seeded_for_test(&dir);
    let (ffxi_dir, pol_dir) = make_retail_dirs(&dir, "p110");
    let inst_id = engine.config.installations[0].id.clone();
    let acc_id = engine.config.accounts[0].id.clone();
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine
        .install_update_status
        .insert(inst_id.clone(), InstallUpdateStatus::Checking);

    engine.update_job = Some(UpdateJobProgress {
        install_id: inst_id.clone(),
        install_name: "PlayOnline US".into(),
        active: true,
        is_verify: true,
        step: "Verifying…".into(),
        ..Default::default()
    });
    engine.request_launch_indices(vec![0]);
    assert_eq!(engine.pending_launch_after_update.get(&inst_id), Some(&vec![0]));

    engine
        .update_tx
        .send(UpdateJobProgress {
            install_id: inst_id.clone(),
            install_name: "PlayOnline US".into(),
            active: false,
            is_verify: true,
            step: "Verification complete".into(),
            percent: 100,
            succeeded: true,
            ..Default::default()
        })
        .unwrap();
    engine.poll_events();
    assert!(!engine.supervisor.has_host(&acc_id));
    assert_eq!(
        engine
            .pending_launch_after_check
            .get(&inst_id)
            .map(|(q, _)| q.as_slice()),
        Some(&[0][..])
    );

    engine.pending_launch_after_check.clear();
    engine.sessions.get_mut(&acc_id).unwrap().reset_to_ready();
    engine.install_update_status.insert(
        inst_id.clone(),
        InstallUpdateStatus::UpdateAvailable {
            pol_local: Some("old".into()),
            pol_server: "new".into(),
            pol_needs_update: true,
            ffxi_local: Some("old".into()),
            ffxi_server: "new".into(),
            ffxi_needs_update: true,
        },
    );
    engine.update_job = Some(UpdateJobProgress {
        install_id: inst_id.clone(),
        install_name: "PlayOnline US".into(),
        active: true,
        is_verify: true,
        step: "Verifying…".into(),
        ..Default::default()
    });
    engine.request_launch_indices(vec![0]);
    engine
        .update_tx
        .send(UpdateJobProgress {
            install_id: inst_id.clone(),
            install_name: "PlayOnline US".into(),
            active: false,
            is_verify: true,
            step: "Verification found missing files".into(),
            missing_count: 3,
            percent: 100,
            succeeded: false,
            ..Default::default()
        })
        .unwrap();
    engine.poll_events();
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Ready);
    assert!(engine
        .install_update_status
        .get(&inst_id)
        .is_some_and(InstallUpdateStatus::needs_update));
}

#[test]
fn p1_11_identity_and_credential_changes_sign_out_idle_host_without_touching_live_game() {
    let dir = TestDir::new("b5-p1-11-signout-idle");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    let arm_signed_in = |engine: &mut Engine, tok: u8| {
        let pair = attach_mock_host(engine, &acc_id, tok, 1);
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.signed_in = true;
        sess.lamp = AccountLamp::SignedIn;
        sess.status_text = "Signed in".into();
        pair
    };

    // 1. Editing `pol_id` signs out idle host.
    let (rx1, th1) = arm_signed_in(&mut engine, 0x71);
    engine.update_account_identity(
        0,
        "Main".into(),
        "WXYZ9999".into(),
        engine.config.accounts[0].install_id.clone(),
        engine.config.accounts[0].target.clone(),
    );
    assert_eq!(rx1.recv_timeout(Duration::from_secs(2)).unwrap(), HostCommand::SignOut);
    assert!(!engine.sessions[&acc_id].signed_in);
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    th1.join().unwrap();

    // 2. Clearing credentials signs out idle host.
    let (rx2, th2) = arm_signed_in(&mut engine, 0x72);
    engine.dispatch(EngineAction::ClearAccountCredentials(0));
    assert_eq!(rx2.recv_timeout(Duration::from_secs(2)).unwrap(), HostCommand::SignOut);
    assert!(!engine.sessions[&acc_id].signed_in);
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    th2.join().unwrap();

    // 3. Saving changed credentials signs out idle host.
    let (rx3, th3) = arm_signed_in(&mut engine, 0x73);
    engine.save_account_credentials(0, make_creds("new_se", "NewPass!", "NewPol!", None));
    assert_eq!(rx3.recv_timeout(Duration::from_secs(2)).unwrap(), HostCommand::SignOut);
    assert!(!engine.sessions[&acc_id].signed_in);
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    th3.join().unwrap();

    // 4. Live in-game session is NEVER signed out when credentials are edited.
    let (rx4, th4) = attach_mock_host(&engine, &acc_id, 0x74, 1);
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.signed_in = false;
        sess.lamp = AccountLamp::Game;
        sess.status_text = "In game".into();
    }
    engine.save_account_credentials(0, make_creds("other_se", "Other!", "Other!", None));
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Game);
    assert!(rx4.recv_timeout(Duration::from_millis(80)).is_err());
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    let _ = rx4.recv_timeout(Duration::from_secs(2));
    th4.join().unwrap();
}

#[test]
fn p1_18_deduplicates_colliding_installation_ids_across_startup_and_merge() {
    let mut installs = vec![
        make_install("retail-us", "First", "/a"),
        make_install("retail-us", "Second", "/b"),
        make_install("retail-us-2", "Third", "/c"),
    ];
    assert!(super::import_merge::deduplicate_installation_ids(&mut installs));
    assert_eq!(installs[0].id, "retail-us");
    assert_eq!(installs[1].id, "retail-us-3");
    assert_eq!(installs[2].id, "retail-us-2");
    assert_eq!(unique_install_id("retail-us", &installs), "retail-us-4");
}

#[test]
fn p2_ah_clear_github_batch_policy_eco_cycle_and_windower_profile_rename() {
    let dir = TestDir::new("b5-p2-ah-gh-profile");
    let mut engine = new_seeded_for_test(&dir);

    // 1. EcoMode::next_cycle cycles Full -> Eco -> ZeroGpu -> Ghost -> Full.
    assert_eq!(EcoMode::Full.next_cycle(), EcoMode::default_eco());
    assert_eq!(EcoMode::default_eco().next_cycle(), EcoMode::default_zero_gpu());
    assert_eq!(EcoMode::default_zero_gpu().next_cycle(), EcoMode::default_ghost());
    assert_eq!(EcoMode::default_ghost().next_cycle(), EcoMode::Full);

    // 2. SetAhServer & CycleAhServer clear stale market_search and invalidate in-flight gen.
    engine.config.settings.ah_server = "Asura".into();
    let old_gen = engine.market_search_gen;
    engine.market_searching = true;
    engine.market_search = Some(Ok(MarketSearchResult {
        query: "Behemoth Hide".into(),
        world_id: 28,
        stack: false,
        items: Vec::new(),
        truncated: false,
    }));
    engine.dispatch(EngineAction::SetAhServer("Bahamut".into()));
    assert_eq!(engine.config.settings.ah_server, "Bahamut");
    assert!(engine.market_search.is_none());
    assert!(!engine.market_searching);
    assert_ne!(engine.market_search_gen, old_gen);
    engine.market_tx.send((old_gen, Err("stale".into()))).unwrap();
    engine.poll_events();
    assert!(engine.market_search.is_none());
    engine.market_search = Some(Err("old".into()));
    engine.dispatch(EngineAction::CycleAhServer);
    assert!(engine.market_search.is_none());

    // 3. Pure Lua GitHub batch updates allowed while Windower host active; github_batch_busy exposed.
    let wdir = dir.join("Windower4");
    std::fs::create_dir_all(wdir.join("addons/myaddon")).unwrap();
    std::fs::write(wdir.join("Hook.dll"), b"MZ").unwrap();
    std::fs::write(wdir.join("addons/myaddon/myaddon.lua"), b"-- v1\n").unwrap();
    engine.config.settings.windower_path =
        Some(wdir.join("Hook.dll").to_string_lossy().into_owned());
    let acc_id = engine.config.accounts[0].id.clone();
    engine.config.accounts[0].hook = HookLayer::Windower4;
    engine.sessions.entry(acc_id).or_default().lamp = AccountLamp::Game;

    let plugin_item = TrackedGithubItem {
        owner: "example".into(),
        repo: "myplugin".into(),
        branch: "main".into(),
        subpath: String::new(),
        tool: HookManagerTool::Windower4,
        kind: HookItemKind::Plugin,
        name: "myplugin".into(),
        installed_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        latest_remote_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
        installed_content_hash: String::new(),
        approved_capabilities: Vec::new(),
        pending_capability_review: Vec::new(),
        last_checked_unix: 0,
    };
    let addon_item = TrackedGithubItem {
        kind: HookItemKind::Addon,
        name: "myaddon".into(),
        repo: "myaddon".into(),
        ..plugin_item.clone()
    };
    engine.hook_mgr.tracked_github.push(plugin_item.clone());
    engine
        .hook_mgr
        .cached
        .windower_items
        .push(make_hook_item(HookItemKind::Plugin, "myplugin"));
    engine
        .hook_mgr
        .cached
        .windower_items
        .push(make_hook_item(HookItemKind::Addon, "myaddon"));
    assert!(!engine.can_batch_update_github_item(&plugin_item));
    assert!(engine.can_batch_update_github_item(&addon_item));
    engine.update_all_github_addons_action(true);
    assert!(!engine.hook_mgr.github_batch_busy);

    // Must-Fix #5: `github_batch_busy` propagates into `HookManagerInventory` snapshot.
    engine.hook_mgr.github_batch_busy = true;
    engine.hook_mgr.sync_transient_flags();
    assert!(engine.snapshot().hook_manager.github_batch_busy);
    engine.hook_mgr.github_batch_busy = false;
    engine.hook_mgr.sync_transient_flags();
    assert!(!engine.snapshot().hook_manager.github_batch_busy);

    // 4. `SaveWindowerProfile { rename_from }` renames in place, preserves non-summary tags,
    // refreshes `cached_windower_profile_displays`, and rebinds accounts.
    let old_prof = WindowerProfileSummary {
        name: "MainProfile".into(),
        ..Default::default()
    };
    engine.dispatch(EngineAction::SaveWindowerProfile {
        profile: old_prof,
        rename_from: None,
    });
    crate::hook_manager::sync_windower_profile_display(&wdir, "MainProfile", 2560, 1440, 3)
        .unwrap();
    engine.config.accounts[0].windower_profile = Some("MainProfile".into());
    engine.dispatch(EngineAction::SaveWindowerProfile {
        profile: WindowerProfileSummary {
            name: "RenamedProfile".into(),
            ui_scale: 1.5,
            ..Default::default()
        },
        rename_from: Some("MainProfile".into()),
    });
    assert_eq!(
        engine.config.accounts[0].windower_profile.as_deref(),
        Some("RenamedProfile")
    );
    let xml = std::fs::read_to_string(wdir.join("settings.xml")).unwrap();
    assert!(xml.contains("name=\"RenamedProfile\""));
    assert!(!xml.contains("name=\"MainProfile\""));
    assert!(xml.contains("<width>2560</width>"));
    assert!(xml.contains("<height>1440</height>"));
    assert!(engine
        .cached_windower_profile_displays
        .iter()
        .any(|d| d.name == "RenamedProfile" && d.width == Some(2560) && d.height == Some(1440)));
    assert!(!engine
        .cached_windower_profile_displays
        .iter()
        .any(|d| d.name == "MainProfile"));
    assert!(engine
        .snapshot()
        .hook_manager
        .status_notice
        .is_some_and(|(ok, msg)| ok && msg.contains("Saved Windower profile 'RenamedProfile'")));

    // Deleting the profile also clears it from `cached_windower_profile_displays`.
    engine.dispatch(EngineAction::DeleteWindowerProfile {
        name: "RenamedProfile".into(),
    });
    assert!(!engine
        .cached_windower_profile_displays
        .iter()
        .any(|d| d.name == "RenamedProfile"));
}
