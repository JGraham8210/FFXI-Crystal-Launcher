use super::seed_starter_workspace;
use super::super::types::HookUpdateMsg;
use super::*;
use crate::config::{AccountGroup, Installation};
use crate::discovery::LinuxCompositor;
use crate::pol::PolSocialState;
use crate::release::ReleaseUpdateState;
use crate::tool_updates::HookUpdateState;
use crate::updater::{InstallUpdateStatus, UpdateJobProgress};
use crystal_ipc::{GraphicsWrapper, HookLayer};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

fn attach_dead_writer_host(engine: &Engine, account_id: &str) -> (mpsc::Sender<()>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0xC7u8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let (ready_tx, ready_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        assert_eq!(cmd, HostCommand::ForceTerminate);
        let _ = ready_tx.send(());
        let _ = done_rx.recv();
    });
    reattach_mock(engine, account_id, account_id, port, &token_hex);
    engine
        .supervisor
        .send(account_id, HostCommand::ForceTerminate)
        .unwrap();
    ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while engine
        .supervisor
        .send(account_id, HostCommand::FocusWindow)
        .is_ok()
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(engine.supervisor.has_host(account_id));
    (done_tx, handle)
}

#[test]
fn dead_signed_in_and_warm_standby_hosts_fall_back_to_cold_launch_and_presign() {
    let dir = TestDir::new("p1-1-dead-host-fallback");
    let mut engine = new_seeded_for_test(&dir);
    engine.test_clock_unix_ms = Some(10_000);
    engine.config.accounts[0].id = "acct-1".into();
    engine.config.accounts[0].pol_id = "ABCD1234".into();
    engine.config.accounts[0].hook = HookLayer::Vanilla;
    let inst_wrapper = engine.config.installations[0].wrapper;
    // Use isolated non-existent dirs + Native wrapper so live host installs never gate pre-sign-in.
    engine.config.installations[0].ffxi_dir = dir.join("FFXI").to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = dir.join("POL").to_string_lossy().into_owned();
    engine.config.installations[0].wrapper = GraphicsWrapper::Native;
    engine.refresh_fs_probe_cache();
    engine.vault.set(
        "acct-1",
        make_creds("hero_se", "SePass123", "PolPass123", Some("JBSWY3DPEHPK3PXP")),
    );

    // 1. Dead pre-signed-in host (`already_signed_in == true`) detaches, rebuilds cold auth spec,
    //    attempts cold spawn (`nonexistent-pol.exe` fails), and rolls back the rebuilt TOTP claim.
    let (done1, h1) = attach_dead_writer_host(&engine, "acct-1");
    {
        let sess = engine.sessions.entry("acct-1".into()).or_default();
        sess.signed_in = true;
        sess.lamp = AccountLamp::SignedIn;
        sess.host_wrapper = GraphicsWrapper::Native;
    }
    engine.launch_index(0);
    assert!(
        !engine.supervisor.has_host("acct-1"),
        "dead pre-signed-in host must be detached on NotRunning fallback"
    );
    assert!(
        engine
            .logs
            .snapshot()
            .iter()
            .any(|e| e.message.contains("Pre-signed-in host") && e.message.contains("falling back to cold launch")),
        "expected cold-launch fallback log entry"
    );
    assert!(
        engine.used_totp_codes.is_empty(),
        "cold fallback failure must roll back TOTP claimed during cold spec rebuild"
    );
    let _ = done1.send(());
    h1.join().unwrap();

    // 2. Dead warm-standby host (`is_parked == true` / `reuse_parked == true`) detaches and falls back
    //    in both `launch_index` and `pre_sign_in_index`.
    for is_presign in [false, true] {
        engine.used_totp_codes.clear();
        let (done_p, hp) = attach_dead_writer_host(&engine, "acct-1");
        {
            let sess = engine.sessions.entry("acct-1".into()).or_default();
            sess.reset_to_ready();
            sess.parked = true;
            sess.host_wrapper = GraphicsWrapper::Native;
        }
        if is_presign {
            engine.pre_sign_in_index(0, false);
        } else {
            engine.launch_index(0);
        }
        assert!(!engine.supervisor.has_host("acct-1"));
        assert!(engine.used_totp_codes.is_empty());
        let expected_phrase = if is_presign {
            "falling back to cold pre-sign-in"
        } else {
            "falling back to cold launch"
        };
        assert!(
            engine
                .logs
                .snapshot()
                .iter()
                .any(|e| e.message.contains("Warm standby host") && e.message.contains(expected_phrase)),
            "missing log phrase: {expected_phrase}"
        );
        let _ = done_p.send(());
        hp.join().unwrap();
    }
    engine.config.installations[0].wrapper = inst_wrapper;
}

#[test]
fn poll_updater_drains_terminal_update_rx_before_gating_settled_install_presign() {
    let dir = TestDir::new("p1-2-drain-order");
    let fake_pol = dir.join("pol.exe");
    std::fs::write(&fake_pol, b"MZ").unwrap();
    let ffxi_dir = dir.join("FFXI");
    let pol_dir = dir.join("POL");
    std::fs::create_dir_all(&ffxi_dir).unwrap();
    std::fs::create_dir_all(&pol_dir).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), fake_pol);
    seed_starter_workspace(&mut engine.config);
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine.config.installations[0].patch_locked = false;
    let inst_id = engine.config.installations[0].id.clone();
    let inst_name = engine.config.installations[0].name.clone();
    engine.config.settings.pre_sign_in = true;
    engine.config.accounts[0].id = "acct-1".into();
    engine.config.accounts[0].pol_id = "ABCD1234".into();
    engine.config.accounts[0].install_id = inst_id.clone();
    engine.config.accounts[0].target = ServerTarget::Retail { region: Region::Us };
    engine.config.accounts[0].hook = HookLayer::Windower4;
    // Hold hook update active so `poll_scheduled_timers` keeps the armed `PendingPresign`
    // in `pending_presigns` without attempting an OS process spawn.
    engine.windower_update = HookUpdateState::Updating {
        percent: 50,
        step: "Updating…".into(),
    };
    engine.vault.set(
        "acct-1",
        make_creds("hero_se", "SePass123", "PolPass123", None),
    );

    // Simulate active retail POLP update job completing on the worker thread:
    // worker pushes terminal `UpdateJobProgress { active: false }` on `update_tx` and
    // `InstallUpdateStatus::UpToDate` on `update_status_tx`.
    engine.update_job = Some(UpdateJobProgress::terminal(
        inst_id.clone(),
        inst_name.clone(),
        "Patching…",
        false,
        50,
        None,
    ));
    engine.update_job.as_mut().unwrap().active = true;

    engine
        .update_tx
        .send(UpdateJobProgress::terminal(
            inst_id.clone(),
            inst_name,
            "Up to date",
            true,
            100,
            Some("Updated 12 files".into()),
        ))
        .unwrap();
    engine
        .update_status_tx
        .send((
            inst_id,
            InstallUpdateStatus::UpToDate {
                pol_ver: "20261022_0".into(),
                ffxi_ver: "30261102_1".into(),
            },
        ))
        .unwrap();

    assert!(engine.poll_events());
    assert!(!engine.update_job.as_ref().unwrap().active);
    assert!(
        engine.pending_presigns.iter().any(|p| p.idx == 0 && p.auto_presign),
        "terminal update_rx + UpToDate status on the same poll must arm auto-pre-sign-in"
    );
}

#[test]
fn submit_otp_clears_pending_resend_and_transitions_session_on_send_ok() {
    let dir = TestDir::new("p1-3-submit-otp");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x42u8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let host_thread = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        cmd_tx.send(cmd).unwrap();
    });
    reattach_mock(&engine, &acc_id, "Main", port, &token_hex);

    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.needs_otp = true;
        sess.lamp = AccountLamp::Code;
        sess.status_text = "One-time code".into();
    }
    engine
        .pending_otp_resends
        .push((acc_id.clone(), Instant::now() + Duration::from_secs(20)));

    engine.dispatch(EngineAction::SubmitOtp {
        idx: 0,
        code: "654321".into(),
    });

    let received = cmd_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(
        received,
        HostCommand::SubmitOtp {
            code: "654321".into()
        }
    );
    assert!(
        !engine.pending_otp_resends.iter().any(|(id, _)| id == &acc_id),
        "SubmitOtp must remove account from pending_otp_resends"
    );
    let sess = &engine.sessions[&acc_id];
    assert!(!sess.needs_otp);
    assert_eq!(sess.lamp, AccountLamp::Working);
    assert_eq!(sess.status_text, "Signing in");

    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    host_thread.join().unwrap();
}

#[test]
fn hook_update_and_crash_relaunches_route_through_prelaunch_update_gate() {
    let dir = TestDir::new("p1-4-update-gate");
    let mut engine = new_seeded_for_test(&dir);
    let inst_id = engine.config.installations[0].id.clone();
    let ffxi_dir = dir.join("FFXI");
    let pol_dir = dir.join("POL");
    std::fs::create_dir_all(&ffxi_dir).unwrap();
    std::fs::create_dir_all(&pol_dir).unwrap();
    std::fs::write(ffxi_dir.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(pol_dir.join("polcore.dll"), b"MZ").unwrap();
    std::fs::write(ffxi_dir.join("patch.ver"), b"ver").unwrap();
    std::fs::write(pol_dir.join("patch.ver"), b"ver").unwrap();
    engine.config.installations[0].ffxi_dir = ffxi_dir.to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = pol_dir.to_string_lossy().into_owned();
    engine.config.installations[0].patch_locked = false;
    engine.refresh_fs_probe_cache();

    let acc_id = engine.config.accounts[0].id.clone();
    engine.config.accounts[0].install_id = inst_id.clone();
    engine.config.accounts[0].target = ServerTarget::Retail { region: Region::Us };
    engine.config.accounts[0].hook = HookLayer::Windower4;

    // Put retail install in `Checking` so `prelaunch_update_gate` returns `WaitForInFlightCheck`
    // (pure in-memory gate into `pending_launch_after_check`, zero network traffic).
    engine
        .install_update_status
        .insert(inst_id.clone(), InstallUpdateStatus::Checking);

    // 1. Queued launch behind active Windower 4 update -> completion routes through `request_launch_indices`.
    engine.windower_update = HookUpdateState::Updating {
        percent: 50,
        step: "Updating…".into(),
    };
    engine.request_launch_indices(vec![0]);
    assert_eq!(engine.pending_hook_update_launches, vec![0]);

    engine
        .hook_update_tx
        .send(HookUpdateMsg::WindowerDone {
            result: Ok("Updated".into()),
            version_label: "4.3".into(),
            windower_dir: dir.join("Windower4"),
        })
        .unwrap();
    engine.poll_events();
    assert!(
        engine
            .pending_launch_after_check
            .get(&inst_id)
            .is_some_and(|(q, _)| q == &vec![0]),
        "hook-update completion must route through prelaunch_update_gate"
    );

    // 2. Manual `EngineAction::RelaunchCrashed` routes through `request_launch_indices`.
    engine.pending_launch_after_check.clear();
    engine.sessions.entry(acc_id.clone()).or_default().reset_to_ready();
    engine.dispatch(EngineAction::RelaunchCrashed(acc_id.clone()));
    assert!(
        engine
            .pending_launch_after_check
            .get(&inst_id)
            .is_some_and(|(q, _)| q == &vec![0]),
        "RelaunchCrashed must route through prelaunch_update_gate"
    );

    // 3. Scheduled `pending_crash_relaunches` timer routes through `request_launch_indices`.
    engine.pending_launch_after_check.clear();
    engine.sessions.entry(acc_id.clone()).or_default().reset_to_ready();
    engine
        .pending_crash_relaunches
        .insert(acc_id, Instant::now() - Duration::from_millis(10));
    engine.poll_events();
    assert!(
        engine
            .pending_launch_after_check
            .get(&inst_id)
            .is_some_and(|(q, _)| q == &vec![0]),
        "scheduled crash auto-relaunch must route through prelaunch_update_gate"
    );
}

#[test]
fn privacy_group_rename_sentinels_snapshot_redaction_and_social_revalidation() {
    let dir = TestDir::new("p1-8-9-11");
    let mut engine = new_seeded_for_test(&dir);

    // P1-8: Group rename sentinel checks
    engine.config.groups = vec![
        AccountGroup {
            id: "grp-1".into(),
            name: "Dynamis Crew".into(),
            account_ids: vec![engine.config.accounts[0].id.clone()],
        },
        AccountGroup {
            id: "grp-2".into(),
            name: "Odyssey Trio".into(),
            account_ids: vec![engine.config.accounts[0].id.clone()],
        },
    ];
    engine.config.settings.privacy_mode = true;
    engine.rename_account_group("grp-1", "••••••••".into());
    engine.rename_account_group("grp-1", "Group 1".into());
    engine.rename_account_group("grp-2", "  Group 2  ".into());
    assert_eq!(engine.config.groups[0].name, "Dynamis Crew");
    assert_eq!(engine.config.groups[1].name, "Odyssey Trio");
    // Renaming to a genuine new name in Privacy Mode succeeds:
    engine.rename_account_group("grp-1", "Sortie Static".into());
    assert_eq!(engine.config.groups[0].name, "Sortie Static");
    // Outside Privacy Mode, literal "Group 2" is allowed while "••••••••" is still rejected:
    engine.config.settings.privacy_mode = false;
    engine.rename_account_group("grp-2", "••••••••".into());
    assert_eq!(engine.config.groups[1].name, "Odyssey Trio");
    engine.rename_account_group("grp-2", "Group 2".into());
    assert_eq!(engine.config.groups[1].name, "Group 2");

    // P1-9: Snapshot redacts InstallUpdateStatus::Error, ReleaseUpdateState::Failed, and ExternalBootloader
    engine.config.accounts[0].name = "SecretHero".into();
    engine.config.accounts[0].pol_id = "QWER5678".into();
    let ext_idx = engine
        .config
        .accounts
        .iter()
        .position(|a| a.target.is_private())
        .unwrap();
    engine.config.accounts[ext_idx].target = ServerTarget::ExternalBootloader {
        name: "MyPrivateRealm".into(),
        exe_path: r"C:\Games\CustomLoader\boot_secret.exe".into(),
        args: vec!["--server".into(), "login.myrealm.example".into(), "--user".into(), "CustomToken99".into()],
    };
    let inst_id = engine.config.installations[0].id.clone();
    engine.install_update_status.insert(
        inst_id.clone(),
        InstallUpdateStatus::Error(
            "Patch check failed for SecretHero QWER5678 on login.myrealm.example".into(),
        ),
    );
    engine.release_update = ReleaseUpdateState::Failed(
        r"Update failed: SecretHero CustomToken99 C:\Games\CustomLoader\boot_secret.exe MyPrivateRealm"
            .into(),
    );
    engine.logs.warn(
        "boot",
        r"Bootloader MyPrivateRealm C:\Games\CustomLoader\boot_secret.exe login.myrealm.example CustomToken99",
    );

    engine.config.settings.privacy_mode = true;
    let snap = engine.snapshot();
    assert_eq!(
        snap.accounts[ext_idx].target,
        ServerTarget::ExternalBootloader {
            name: "Private Server".into(),
            exe_path: "••••••••".into(),
            args: Vec::new(),
        }
    );
    match &snap.install_update_status[&inst_id] {
        InstallUpdateStatus::Error(msg) => {
            for secret in ["SecretHero", "QWER5678", "login.myrealm.example"] {
                assert!(!msg.contains(secret), "leaked {secret} in InstallUpdateStatus::Error: {msg}");
            }
        }
        other => panic!("expected Error, got {other:?}"),
    }
    match &snap.release_update {
        ReleaseUpdateState::Failed(msg) => {
            for secret in [
                "SecretHero",
                "CustomToken99",
                "boot_secret.exe",
                "MyPrivateRealm",
            ] {
                assert!(!msg.contains(secret), "leaked {secret} in ReleaseUpdateState::Failed: {msg}");
            }
        }
        other => panic!("expected Failed, got {other:?}"),
    }
    for entry in &snap.logs {
        for secret in [
            "MyPrivateRealm",
            "boot_secret.exe",
            "login.myrealm.example",
            "CustomToken99",
        ] {
            assert!(!entry.message.contains(secret), "leaked {secret} in log: {}", entry.message);
        }
    }

    // P1-11: `revalidate_social_account_id` on Retail -> Private switch and account removal
    engine.config.settings.privacy_mode = false;
    let retail_id = engine.config.accounts[0].id.clone();
    engine.social_account_id = Some(retail_id.clone());
    engine.social_state = PolSocialState::SignedIn {
        account_id: retail_id.clone(),
        pol_id: "QWER5678".into(),
        updated_at: "12:00:00".into(),
        endpoint_note: "test".into(),
    };
    // Ensure only account 0 was retail; keep only [retail_0, private_1].
    engine.config.accounts.truncate(2);
    engine.config.accounts[1].target = ServerTarget::ExternalBootloader {
        name: "Priv".into(),
        exe_path: "boot.exe".into(),
        args: Vec::new(),
    };
    // Switch account 0 from Retail -> Private: `social_account_id` must become `None` (not private_1!)
    let priv_target = engine.config.accounts[1].target.clone();
    engine.update_account_identity(
        0,
        "SecretHero".into(),
        "QWER5678".into(),
        inst_id.clone(),
        priv_target,
    );
    assert_eq!(engine.social_account_id, None);
    assert_eq!(engine.social_state, PolSocialState::SignedOut);

    // Switch account 0 back to Retail: `social_account_id` rebinds to `retail_id`.
    engine.update_account_identity(
        0,
        "SecretHero".into(),
        "QWER5678".into(),
        inst_id,
        ServerTarget::Retail { region: Region::Us },
    );
    assert_eq!(engine.social_account_id.as_deref(), Some(retail_id.as_str()));

    // Removing the sole Retail account clears `social_account_id` to `None` instead of dangling or picking private_1.
    engine.remove_account(0);
    assert_eq!(engine.social_account_id, None);
}

#[test]
fn prefix_target_reattach_metadata_and_wayland_size_only_window_pos() {
    let dir = TestDir::new("p2-1-4-5");
    let mut engine = new_seeded_for_test(&dir);

    // P2-1: `resolve_prefix_target_install_idx` matches `system_pane.rs` `primary_inst`
    engine.config.installations.push(Installation {
        id: "retail-eu".into(),
        name: "Retail EU".into(),
        region: Region::Eu,
        ffxi_dir: dir.join("FFXI-EU").to_string_lossy().into_owned(),
        pol_dir: dir.join("POL-EU").to_string_lossy().into_owned(),
        patch_locked: false,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: Some("/tmp/pfx-eu".into()),
        proton_path: None,
    });
    engine.config.accounts[0].install_id = "retail-eu".into();
    engine.selected_account = 0;
    let expected_idx = engine
        .config
        .installations
        .iter()
        .position(|i| i.id == "retail-eu")
        .unwrap();
    assert_eq!(engine.resolve_prefix_target_install_idx(), Some(expected_idx));

    // P2-4: `reattach_live_sessions` carries `bootstrapped_with_ashita` and `host_wrapper`
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x7Eu8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let fake_host = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        let _ = crystal_ipc::read_frame::<_, HostCommand>(&mut s);
    });
    let acc_id = engine.config.accounts[0].id.clone();
    let rec_json = serde_json::json!([{
        "account_id": acc_id,
        "reattach_port": port,
        "reattach_token": token_hex,
        "pid": 0,
        "start_time": 0,
        "bootstrapped_with_ashita": true,
        "host_wrapper": "xiris"
    }]);
    std::fs::write(
        engine.live_sessions_path(),
        serde_json::to_vec(&rec_json).unwrap(),
    )
    .unwrap();
    engine.reattach_live_sessions();
    assert!(engine.sessions[&acc_id].bootstrapped_with_ashita);
    assert_eq!(engine.sessions[&acc_id].host_wrapper, GraphicsWrapper::XIris);
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    fake_host.join().unwrap();

    // P2-5: `WaylandSizeOnly` keeps `window_pos` intact in `build_launch_spec` when `restore_window_size`
    // is enabled so `prepare_spec_for_wine_with_monitors` can resolve target monitor HiDPI scale first.
    engine.config.accounts[0].target = ServerTarget::LandSandBoat {
        name: "Local".into(),
        host: "127.0.0.1".into(),
        auth_port: 54231,
        data_port: 54230,
        view_port: 54001,
        tls: false,
        hairpin: false,
        fingerprint_sha256: None,
    };
    engine.config.accounts[0].virtual_config.window_pos = Some((2560, 120));
    engine.config.accounts[0].virtual_config.window_size = Some((1600, 900));
    engine.config.settings.restore_window_size = true;
    engine.config.settings.restore_windows_on_launch = true;

    engine.linux_compositor = Some(LinuxCompositor::KdePlasma);
    let (_, _, kde_spec) = engine.build_launch_spec(0, true, false).unwrap();
    assert_eq!(kde_spec.virtual_config.window_pos, Some((2560, 120)));
    assert_eq!(kde_spec.virtual_config.window_size, Some((1600, 900)));

    engine.config.settings.restore_window_size = false;
    let (_, _, kde_no_size) = engine.build_launch_spec(0, true, false).unwrap();
    assert_eq!(kde_no_size.virtual_config.window_pos, None);
    assert_eq!(kde_no_size.virtual_config.window_size, None);

    engine.config.settings.restore_window_size = true;
    engine.linux_compositor = Some(LinuxCompositor::Niri);
    let (_, _, niri_spec) = engine.build_launch_spec(0, true, false).unwrap();
    assert_eq!(niri_spec.virtual_config.window_pos, None);
    assert_eq!(niri_spec.virtual_config.window_size, None);
}

#[test]
fn deep_audit_engine_low_va_reattach_layout_dwords_pool_and_social_exit() {
    use crystal_ipc::AssetPoolSize;

    let dir = TestDir::new("deep-audit-engine");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    // 1. P1 #3 & P2 #4: persist & restore `host_low_va_compat` + `attached_hook` across reattach.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x42u8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let fake_host = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        // Wait for detach / shutdown command when low_va_compat mismatch tears down the host.
        let _ = crystal_ipc::read_frame::<_, HostCommand>(&mut s);
    });
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::SignedIn;
        sess.signed_in = true;
        sess.reattach_port = Some(port);
        sess.reattach_token = Some(token_hex.clone());
        sess.host_wrapper = engine.config.installations[0].wrapper;
        sess.host_low_va_compat = true;
        sess.attached_hook = Some((HookLayer::Windower4, Some("MainProf".into())));
    }
    engine.sync_live_sessions_file();
    engine.sessions.clear();
    engine.reattach_live_sessions();
    assert!(engine.sessions[&acc_id].host_low_va_compat);
    assert_eq!(
        engine.sessions[&acc_id].attached_hook,
        Some((HookLayer::Windower4, Some("MainProf".into())))
    );
    // Flip `low_va_compat` to false and call `launch_index`: `low_va_compat_mismatch` MUST detach
    // the mismatched host cleanly (instead of reusing it via StartGame).
    engine.config.accounts[0].windower_profile = Some("MainProf".into());
    engine.config.settings.low_va_compat = false;
    engine.launch_index(0);
    assert!(!engine.supervisor.has_host(&acc_id));
    fake_host.join().unwrap();

    // 2. P1 #8 & P1 #14 (layout): layout reads `effective_dwords` & includes live `window_title`.
    engine.config.accounts[0].virtual_config.dwords.remove("0034");
    engine.config.accounts[0].virtual_config.window_pos = None;
    engine.config.accounts[0].virtual_config.window_size = None;
    engine.dispatch(EngineAction::SetGlobalDword {
        key: "0034".into(),
        value: 0, // Fullscreen inherited from Global
    });
    assert!(
        !super::super::layout::remember_window_rect_in_memory(
            &mut engine.config,
            0,
            100,
            200,
            1280,
            720
        ),
        "remember_window_rect_in_memory must honor Global Fullscreen (0034 = 0)"
    );
    assert_eq!(engine.config.accounts[0].virtual_config.window_pos, None);

    engine.sessions.entry(acc_id.clone()).or_default().telemetry.window_title =
        Some("CharacterTitle".into());
    let query_names = engine.compositor_query_window_names();
    assert!(query_names.iter().any(|n| n == "CharacterTitle"));
    assert!(query_names.iter().any(|n| n == &engine.config.accounts[0].name));

    // 3. P1 #9 & P2 #29: account DWORD setters prune entries equal to global defaults;
    // SetAccountMenuResolution(None) writes 0 when global != 0 and prunes when global == 0;
    // SetAssetPool prunes matching per-account asset_pool overrides.
    engine.dispatch(EngineAction::SetGlobalDwords(vec![
        ("0001".into(), 2560),
        ("0002".into(), 1440),
        ("0003".into(), 4096),
        ("0034".into(), 3),
        ("0037".into(), 1280),
        ("0038".into(), 720),
    ]));
    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 2560,
        height: 1440,
    });
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0001"));
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0002"));
    engine.dispatch(EngineAction::SetAccountDword {
        idx: 0,
        key: "0003".into(),
        value: 4096,
    });
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0003"));
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0004"));
    engine.dispatch(EngineAction::SetAccountWindowMode { idx: 0, mode: 3 });
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0034"));

    // Global menu res is 1280x720 -> setting account menu res to None (Auto) writes explicit 0.
    engine.dispatch(EngineAction::SetAccountMenuResolution { idx: 0, size: None });
    assert_eq!(engine.config.accounts[0].virtual_config.dwords.get("0037"), Some(&0));
    assert_eq!(engine.config.accounts[0].virtual_config.dwords.get("0038"), Some(&0));
    // Resetting global menu res to 0 then setting account menu res to None prunes 0037/0038.
    engine.dispatch(EngineAction::SetGlobalDwords(vec![
        ("0037".into(), 0),
        ("0038".into(), 0),
    ]));
    engine.dispatch(EngineAction::SetAccountMenuResolution { idx: 0, size: None });
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0037"));
    assert!(!engine.config.accounts[0].virtual_config.dwords.contains_key("0038"));

    // SetAssetPool prunes matching per-account override.
    engine.dispatch(EngineAction::SetAccountAssetPool {
        idx: 0,
        pool: Some(AssetPoolSize::Mb512),
    });
    assert_eq!(engine.config.accounts[0].asset_pool, Some(AssetPoolSize::Mb512));
    engine.dispatch(EngineAction::SetAssetPool(AssetPoolSize::Mb512));
    assert_eq!(engine.config.accounts[0].asset_pool, None);

    // 4. P2 #6: Keep-Signed-In exit (`InGame -> SignedIn`) restores `PolSocialState::SignedIn`.
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let token2 = [0x55u8; 32];
    let hex2 = crystal_ipc::encode_token_hex(&token2);
    let host2 = thread::spawn(move || {
        let (mut s, _) = listener2.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        crystal_ipc::accept_server_handshake(&mut s, &token2).unwrap();
        crystal_ipc::write_frame(&mut s, &HostEvent::Stage(RuntimeStage::SignedIn)).unwrap();
        let _ = crystal_ipc::read_frame::<_, HostCommand>(&mut s);
    });
    engine.social_state = PolSocialState::InGameSuspended {
        account_id: acc_id.clone(),
        pol_id: "ABCD1234".into(),
        updated_at: "12:00:00".into(),
    };
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::Game;
        sess.started_at = Some(Instant::now());
    }
    let acc_name = engine.config.accounts[0].name.clone();
    reattach_mock(&engine, &acc_id, &acc_name, port2, &hex2);
    let mut transitioned = false;
    for _ in 0..40 {
        engine.poll_events();
        if matches!(
            engine.social_state,
            PolSocialState::SignedIn { ref account_id, .. } if account_id == &acc_id
        ) {
            transitioned = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        transitioned,
        "InGame -> SignedIn (Keep Signed In) must restore PolSocialState::SignedIn"
    );
    let _ = engine.supervisor.detach_and_sign_out(&acc_id);
    host2.join().unwrap();
}
