use super::*;
use crate::config::{CompanionProgram, Installation};
use crate::import::{ImportBundle, ImportedAccount};
use crate::prereqs::PrereqComponent;

#[test]
fn import_while_vault_locked_preserves_vault_file_and_stages_temporary_creds() {
    let dir = TestDir::new("b2-vault-lock");
    let mut engine = new_seeded_for_test(&dir);
    // Use a non-starter ID so `apply_bundle_to_state` exercises BOTH the existing-account merge
    // (`merge_temporary`) and new-account add (`set_temporary`) paths instead of starter replacement.
    engine.config.accounts[0].id = "acct-main".into();

    let sentinel = b"CRV2VLT1-DO-NOT-OVERWRITE";
    let vault_path = dir.join("vault.bin");
    std::fs::write(&vault_path, sentinel).unwrap();
    engine.vault.access_error = Some("keyring locked or DPAPI error".into());

    // 1. ClearAccountCredentials while vault has access_error must NEVER overwrite vault.bin.
    engine.dispatch(EngineAction::ClearAccountCredentials(0));
    assert_eq!(std::fs::read(&vault_path).unwrap(), sentinel);

    // Pre-seed a session-only POL password so we also verify `merge_temporary` preserves it.
    engine.vault.set_temporary(
        "acct-main",
        make_creds("existing_se", "", "OriginalPolPass", None),
    );

    // 2. apply_import_bundle while locked must stage imported creds into temporary (so unlock
    //    merges them instead of wiping them) and must NOT overwrite vault.bin.
    let mut imported_existing = engine.config.accounts[0].clone();
    imported_existing.id = "imp-existing".into();
    let mut imported_new = engine.config.accounts[0].clone();
    imported_new.id = "imp-new".into();
    imported_new.name = "ImportedAlt".into();
    imported_new.pol_id = "WXYZ9876".into();

    let bundle = ImportBundle {
        source_name: "Forest",
        accounts: vec![
            ImportedAccount {
                profile: imported_existing,
                credentials: make_creds("existing_se", "ExistingSePass", "", None),
            },
            ImportedAccount {
                profile: imported_new,
                credentials: make_creds(
                    "new_se",
                    "NewSePass",
                    "NewPolPass",
                    Some("JBSWY3DPEHPK3PXP"),
                ),
            },
        ],
        ..Default::default()
    };
    engine.apply_import_bundle(bundle);
    assert_eq!(
        std::fs::read(&vault_path).unwrap(),
        sentinel,
        "apply_import_bundle must not overwrite vault.bin while access_error is set"
    );
    assert!(engine.vault.is_session_only("acct-main"));
    assert!(engine.vault.is_session_only("imp-new"));
    assert_eq!(
        engine.vault.get("acct-main").map(|c| c.se_password.as_str()),
        Some("ExistingSePass")
    );
    assert_eq!(
        engine.vault.get("acct-main").map(|c| c.pol_password.as_str()),
        Some("OriginalPolPass")
    );
    assert_eq!(
        engine.vault.get("imp-new").map(|c| c.se_password.as_str()),
        Some("NewSePass")
    );
    let temp = engine.vault.take_temporary();
    assert!(temp.contains_key("acct-main"));
    assert!(temp.contains_key("imp-new"));
}

#[test]
fn privacy_mode_identity_preservation_and_snapshot_redaction_rules() {
    let dir = TestDir::new("b2-privacy");
    let mut engine = new_seeded_for_test(&dir);

    engine.config.accounts[0].name = "RealHero".into();
    engine.config.accounts[0].pol_id = "ABCD1234".into();
    let lsb_idx = engine
        .config
        .accounts
        .iter()
        .position(|a| a.target.is_private())
        .expect("seeded LSB account");
    engine.config.accounts[lsb_idx].name = "HorizonBox".into();
    engine.config.accounts[lsb_idx].target = ServerTarget::LandSandBoat {
        name: "HorizonXI".into(),
        host: "play.horizon.example".into(),
        auth_port: 54231,
        data_port: 54230,
        view_port: 54001,
        tls: true,
        hairpin: false,
        fingerprint_sha256: Some("deadbeefcafebabe".into()),
    };

    let comp_path = dir.join("helper.exe");
    engine
        .config
        .settings
        .companion_programs
        .push(CompanionProgram {
            path: comp_path.clone(),
            arguments: "--quiet".into(),
            enabled: true,
        });
    let portrait_dir = dir.join("portraits");
    engine.pol_portrait_dir = Some(portrait_dir.clone());
    engine.config.installations[0].ffxi_dir = dir.join("FFXI").to_string_lossy().into_owned();
    engine.config.installations[0].pol_dir = dir.join("POL").to_string_lossy().into_owned();

    engine.last_update_result = Some(LastUpdateResult {
        install_name: "RealHero Retail".into(),
        succeeded: false,
        summary: "Failed for RealHero ABCD1234".into(),
        files_checked: 10,
        missing_count: 1,
        mismatch_count: 0,
        completed_at: "12:00".into(),
    });
    engine.xiris_update = XIrisUpdateState::Failed("Error for RealHero ABCD1234".into());
    engine.prereq_job = Some(PrereqJobProgress {
        component: PrereqComponent::DirectPlay,
        active: false,
        stage: "Failed for RealHero".into(),
        detail: "Detail ABCD1234".into(),
        percent: 0,
        restart_required: false,
        error: Some("Err ABCD1234".into()),
    });
    engine.game_compat = Some(GameCompatReport {
        install_name: "RealHero Install".into(),
        polcore_ok: true,
        ffximain_ok: true,
        d3d8_eco_ok: true,
        auto_login_ok: true,
        menus_found: 4,
        checked_at: "12:00".into(),
        detail: "Checked RealHero ABCD1234".into(),
    });

    engine.dispatch(EngineAction::TogglePrivacy);
    let snap = engine.snapshot();

    // Machine-used paths must stay intact (never rewritten to `[redacted]`).
    assert_eq!(snap.installations[0].ffxi_dir, engine.config.installations[0].ffxi_dir);
    assert_eq!(snap.installations[0].pol_dir, engine.config.installations[0].pol_dir);
    assert_eq!(snap.settings.companion_programs[0].path, comp_path);
    assert_eq!(snap.pol_portrait_dir.as_deref(), Some(portrait_dir.as_path()));
    assert_eq!(
        snap.installer_status.installer_dir,
        engine.installer_status.installer_dir
    );

    // Free-text status/error strings must be scrubbed in Privacy Mode.
    let res = snap.last_update_result.as_ref().unwrap();
    assert!(!res.summary.contains("ABCD1234") && !res.summary.contains("RealHero"));
    assert!(matches!(
        snap.xiris_update,
        XIrisUpdateState::Failed(ref err) if !err.contains("ABCD1234") && !err.contains("RealHero")
    ));
    let pj = snap.prereq_job.as_ref().unwrap();
    assert!(!pj.detail.contains("ABCD1234"));
    assert!(!pj.error.as_deref().unwrap_or("").contains("ABCD1234"));
    let gc = snap.game_compat.as_ref().unwrap();
    assert!(!gc.detail.contains("ABCD1234") && !gc.detail.contains("RealHero"));

    // Editing Region in Privacy Mode with blank or masked sentinel fields must NOT corrupt
    // real name / pol_id.
    engine.dispatch(EngineAction::UpdateAccountIdentity {
        idx: 0,
        name: "Account 1".into(),
        pol_id: "••••••••".into(),
        install_id: engine.config.accounts[0].install_id.clone(),
        target: ServerTarget::Retail { region: Region::Eu },
    });
    assert_eq!(engine.config.accounts[0].name, "RealHero");
    assert_eq!(engine.config.accounts[0].pol_id, "ABCD1234");
    assert_eq!(
        engine.config.accounts[0].target,
        ServerTarget::Retail { region: Region::Eu }
    );

    // Same with empty strings (UI privacy-mode contract).
    engine.dispatch(EngineAction::UpdateAccountIdentity {
        idx: 0,
        name: String::new(),
        pol_id: String::new(),
        install_id: engine.config.accounts[0].install_id.clone(),
        target: ServerTarget::Retail { region: Region::Jp },
    });
    assert_eq!(engine.config.accounts[0].name, "RealHero");
    assert_eq!(engine.config.accounts[0].pol_id, "ABCD1234");
    assert_eq!(
        engine.config.accounts[0].target,
        ServerTarget::Retail { region: Region::Jp }
    );

    // Editing LSB hairpin in Privacy Mode must preserve host, server name, and TLS fingerprint.
    engine.dispatch(EngineAction::UpdateAccountIdentity {
        idx: lsb_idx,
        name: String::new(),
        pol_id: String::new(),
        install_id: engine.config.accounts[lsb_idx].install_id.clone(),
        target: ServerTarget::LandSandBoat {
            name: "Private Server".into(),
            host: String::new(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        },
    });
    assert_eq!(engine.config.accounts[lsb_idx].name, "HorizonBox");
    match &engine.config.accounts[lsb_idx].target {
        ServerTarget::LandSandBoat {
            name,
            host,
            hairpin,
            fingerprint_sha256,
            ..
        } => {
            assert_eq!(name, "HorizonXI");
            assert_eq!(host, "play.horizon.example");
            assert!(*hairpin);
            assert_eq!(fingerprint_sha256.as_deref(), Some("deadbeefcafebabe"));
        }
        other => panic!("expected LandSandBoat, got {other:?}"),
    }

    // Explicit non-sentinel edit in Privacy Mode still applies.
    engine.dispatch(EngineAction::UpdateAccountIdentity {
        idx: 0,
        name: "RenamedHero".into(),
        pol_id: "WXYZ5678".into(),
        install_id: engine.config.accounts[0].install_id.clone(),
        target: ServerTarget::Retail { region: Region::Us },
    });
    assert_eq!(engine.config.accounts[0].name, "RenamedHero");
    assert_eq!(engine.config.accounts[0].pol_id, "WXYZ5678");
}

#[test]
fn move_and_remove_account_remap_all_index_queues_hotkeys_and_crashes() {
    let dir = TestDir::new("b2-remap");
    let mut engine = new_seeded_for_test(&dir);
    assert_eq!(engine.config.accounts.len(), 3);
    let id0 = engine.config.accounts[0].id.clone();
    let id1 = engine.config.accounts[1].id.clone();
    let id2 = engine.config.accounts[2].id.clone();

    let now = Instant::now();
    engine.pending_presigns.push(PendingPresign {
        idx: 0,
        due: now,
        auto_presign: true,
        anchor_wait_started: None,
    });
    engine.pending_presigns.push(PendingPresign {
        idx: 2,
        due: now,
        auto_presign: false,
        anchor_wait_started: None,
    });
    engine
        .pending_launch_after_update
        .insert("retail-us".into(), vec![0, 1, 2]);
    engine
        .pending_launch_after_check
        .insert("retail-us".into(), (vec![0, 2], now));
    engine.pending_hook_update_launches = vec![0, 1, 2];
    engine.pending_wayland_arranges = vec![(0, now), (1, now), (2, now)];
    engine.last_focused_running = 0;

    engine
        .config
        .settings
        .hotkeys
        .per_account
        .insert(id2.clone(), KeyBinding::new(1, 0x70));
    engine
        .config
        .settings
        .hotkeys
        .pad_per_account
        .insert(id2.clone(), PadBinding::new(0x0300));
    engine.crashed.push(CrashedAccountView {
        account_id: id2.clone(),
        display_name: "Box2".into(),
        reason: "Exited (-1)".into(),
        relaunch_in_secs: Some(5),
    });
    engine
        .pending_crash_relaunches
        .insert(id2.clone(), now + Duration::from_secs(5));

    // Move index 0 (`id0`) -> 2: order becomes [id1, id2, id0].
    engine.dispatch(EngineAction::MoveAccount { from: 0, to: 2 });
    assert_eq!(engine.config.accounts[0].id, id1);
    assert_eq!(engine.config.accounts[1].id, id2);
    assert_eq!(engine.config.accounts[2].id, id0);
    assert_eq!(
        engine
            .pending_presigns
            .iter()
            .map(|p| p.idx)
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert_eq!(engine.pending_launch_after_update["retail-us"], vec![2, 0, 1]);
    assert_eq!(engine.pending_launch_after_check["retail-us"].0, vec![2, 1]);
    assert_eq!(engine.pending_hook_update_launches, vec![2, 0, 1]);
    assert_eq!(
        engine
            .pending_wayland_arranges
            .iter()
            .map(|&(i, _)| i)
            .collect::<Vec<_>>(),
        vec![2, 0, 1]
    );
    assert_eq!(engine.last_focused_running, 2);

    // Remove index 1 (`id2`): order becomes [id1, id0]; index 1 dropped, index 2 -> 1.
    engine.dispatch(EngineAction::RemoveAccount(1));
    assert_eq!(engine.config.accounts.len(), 2);
    assert_eq!(engine.config.accounts[0].id, id1);
    assert_eq!(engine.config.accounts[1].id, id0);
    assert_eq!(
        engine
            .pending_presigns
            .iter()
            .map(|p| p.idx)
            .collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(engine.pending_launch_after_update["retail-us"], vec![1, 0]);
    assert_eq!(engine.pending_launch_after_check["retail-us"].0, vec![1]);
    assert_eq!(engine.pending_hook_update_launches, vec![1, 0]);
    assert_eq!(
        engine
            .pending_wayland_arranges
            .iter()
            .map(|&(i, _)| i)
            .collect::<Vec<_>>(),
        vec![1, 0]
    );
    assert_eq!(engine.last_focused_running, 1);
    assert!(!engine.config.settings.hotkeys.per_account.contains_key(&id2));
    assert!(!engine.config.settings.hotkeys.pad_per_account.contains_key(&id2));
    assert!(engine.crashed.iter().all(|c| c.account_id != id2));
    assert!(!engine.pending_crash_relaunches.contains_key(&id2));
}

#[test]
fn multi_install_update_gating_queues_all_installs_and_chains_second_install() {
    let dir = TestDir::new("b2-multi-inst");
    let mut engine = new_seeded_for_test(&dir);

    let dir_a = dir.join("FFXI-US");
    let dir_b = dir.join("FFXI-EU");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    engine.config.installations = vec![
        Installation {
            id: "inst-a".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: dir_a.to_string_lossy().into_owned(),
            pol_dir: dir_a.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::Native,
            wine_prefix: None,
            proton_path: None,
        },
        Installation {
            id: "inst-b".into(),
            name: "Retail EU".into(),
            region: Region::Eu,
            ffxi_dir: dir_b.to_string_lossy().into_owned(),
            pol_dir: dir_b.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::Native,
            wine_prefix: None,
            proton_path: None,
        },
    ];
    engine.config.accounts[0].install_id = "inst-a".into();
    engine.config.accounts[0].target = ServerTarget::Retail { region: Region::Us };
    engine.config.accounts[1].install_id = "inst-b".into();
    engine.config.accounts[1].target = ServerTarget::Retail { region: Region::Eu };
    engine.config.accounts[2].install_id = "inst-b".into();
    engine.config.accounts[2].target = ServerTarget::Retail { region: Region::Eu };

    let needs_update = InstallUpdateStatus::UpdateAvailable {
        pol_local: None,
        pol_server: "1".into(),
        pol_needs_update: false,
        ffxi_local: Some("20250101".into()),
        ffxi_server: "20260101".into(),
        ffxi_needs_update: true,
    };
    engine
        .install_update_status
        .insert("inst-a".into(), needs_update.clone());
    engine
        .install_update_status
        .insert("inst-b".into(), needs_update);
    engine.config.settings.auto_install_updates = true;

    // Simulate an already-active update job on inst-a so neither spawns a network thread.
    engine.update_job = Some(UpdateJobProgress {
        install_id: "inst-a".into(),
        install_name: "Retail US".into(),
        active: true,
        is_verify: false,
        step: "Updating…".into(),
        current_file: String::new(),
        checked: 0,
        total: 0,
        ok_count: 0,
        missing_count: 0,
        mismatch_count: 0,
        bytes_done: 0,
        bytes_total: 0,
        speed_bps: 0,
        percent: 10,
        succeeded: false,
        failed: false,
        summary: None,
    });

    // Launching accounts on BOTH inst-a (idx 0) and inst-b (idx 1) must queue BOTH installs.
    engine.request_launch_indices(vec![0, 1]);
    assert_eq!(engine.pending_launch_after_update.get("inst-a"), Some(&vec![0]));
    assert_eq!(engine.pending_launch_after_update.get("inst-b"), Some(&vec![1]));
    assert_eq!(
        engine.sessions[&engine.config.accounts[1].id].status_text,
        "Updating…"
    );

    // Mark account 2 (also on inst-b) as InGame so chaining inst-b hits the in-game guard
    // deterministically without touching the network, and resets idx 1 out of `"Updating…"`.
    engine
        .sessions
        .entry(engine.config.accounts[2].id.clone())
        .or_default()
        .lamp = AccountLamp::Game;

    engine
        .update_tx
        .send(UpdateJobProgress::terminal(
            "inst-a".into(),
            "Retail US".into(),
            "Done",
            false,
            100,
            Some("Finished".into()),
        ))
        .unwrap();
    let _ = engine.poll_events();

    assert!(
        engine.pending_launch_after_update.is_empty(),
        "inst-b must be dequeued and attempted once inst-a finishes"
    );
    assert_eq!(
        engine.sessions[&engine.config.accounts[1].id].lamp,
        AccountLamp::Ready,
        "account on second install must never stay permanently wedged in Updating"
    );
    assert!(engine.logs.snapshot().iter().any(|e| {
        e.message
            .contains("Close running FFXI windows using 'Retail EU' before updating")
    }));
}

#[test]
fn account_group_ids_remain_unique_after_deleting_earlier_group() {
    let dir = TestDir::new("b2-groups");
    let mut engine = new_seeded_for_test(&dir);

    engine.dispatch(EngineAction::SaveAccountGroup("Alpha".into()));
    engine.dispatch(EngineAction::SaveAccountGroup("Beta".into()));
    assert_eq!(engine.config.groups.len(), 2);
    let alpha_id = engine.config.groups[0].id.clone();
    let beta_id = engine.config.groups[1].id.clone();
    assert_ne!(alpha_id, beta_id);

    engine.dispatch(EngineAction::DeleteAccountGroup(alpha_id));
    engine.dispatch(EngineAction::SaveAccountGroup("Gamma".into()));
    assert_eq!(engine.config.groups.len(), 2);
    assert_ne!(
        engine.config.groups[0].id, engine.config.groups[1].id,
        "newly created group must never reuse an existing group ID"
    );

    engine.dispatch(EngineAction::DeleteAccountGroup(beta_id));
    assert_eq!(engine.config.groups.len(), 1);
    assert_eq!(engine.config.groups[0].name, "Gamma");
}

#[test]
fn layout_undo_preserved_while_running_and_reattached_signed_in_clears_reattached() {
    let dir = TestDir::new("b2-layout-reattach");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    engine.config.accounts[0].virtual_config.window_pos = Some((120, 80));
    engine.config.accounts[0].virtual_config.window_size = Some((1280, 720));
    engine.sessions.entry(acc_id.clone()).or_default().lamp = AccountLamp::Game;

    engine.dispatch(EngineAction::SetLayoutPreset("side_by_side".into()));
    assert_ne!(
        engine.config.accounts[0].virtual_config.window_pos,
        Some((120, 80))
    );
    assert!(!engine.layout_undo_saved.is_empty());

    engine.dispatch(EngineAction::RestorePreviousLayout);
    assert_eq!(
        engine.config.accounts[0].virtual_config.window_pos,
        Some((120, 80)),
        "auto_tile_running inside apply_layout_change must not clobber undo snapshot"
    );
    assert_eq!(
        engine.config.accounts[0].virtual_config.window_size,
        Some((1280, 720))
    );

    let (tx, rx) = mpsc::channel();
    engine.evt_rx = rx;
    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.reattached = true;
        sess.lamp = AccountLamp::Game;
    }
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Stage(RuntimeStage::SignedIn),
    })
    .unwrap();
    let _ = engine.poll_events();
    assert!(!engine.sessions[&acc_id].reattached);
    assert!(engine.sessions[&acc_id].signed_in);
}

#[test]
fn wayland_size_only_restores_window_size_and_manual_presign_survives_hook_update() {
    let dir = TestDir::new("b2-wayland-presign");
    let mut engine = new_seeded_for_test(&dir);

    engine.config.settings.restore_window_size = true;
    engine.config.settings.restore_windows_on_launch = true;
    engine.config.accounts[0].virtual_config.window_pos = Some((50, 60));
    engine.config.accounts[0].virtual_config.window_size = Some((1600, 900));

    engine.linux_compositor = Some(LinuxCompositor::KdePlasma);
    let (_, _, spec_kde) = engine.build_launch_spec(0, true, true).unwrap();
    assert_eq!(spec_kde.virtual_config.window_pos, Some((50, 60)));
    assert_eq!(spec_kde.virtual_config.window_size, Some((1600, 900)));

    engine.linux_compositor = Some(LinuxCompositor::Niri);
    let (_, _, spec_niri) = engine.build_launch_spec(0, true, true).unwrap();
    assert_eq!(spec_niri.virtual_config.window_pos, None);
    assert_eq!(spec_niri.virtual_config.window_size, None);

    // Manual sign-in queued during an active hook update must not be dropped when auto pre-sign-in is off.
    engine.config.settings.pre_sign_in = false;
    engine.config.accounts[0].pol_id = "ABCD1234".into();
    engine.config.accounts[0].hook = HookLayer::Windower4;
    engine.vault.set_temporary(
        engine.config.accounts[0].id.clone(),
        make_creds("hero", "SePass123", "PolPass123", None),
    );
    engine.windower_update = HookUpdateState::Updating {
        percent: 50,
        step: "Downloading".into(),
    };
    engine.dispatch(EngineAction::PreSignInOne(0));
    assert_eq!(engine.pending_presigns.len(), 1);
    assert!(!engine.pending_presigns[0].auto_presign);

    // Clearing auto pre-sign-ins must keep manual sign-ins intact.
    engine.sync_presign_and_standby_after_toggle(true);
    assert_eq!(engine.pending_presigns.len(), 1);
    assert!(!engine.pending_presigns[0].auto_presign);
}

#[test]
fn signed_in_session_persists_reattaches_and_cleans_up_on_idle_shutdown() {
    let dir = TestDir::new("b2-signed-in-reattach");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    let token = [0x42u8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(250));
    });

    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::SignedIn;
        sess.signed_in = true;
        sess.reattach_port = Some(port);
        sess.reattach_token = Some(token_hex);
    }
    engine.sync_live_sessions_file();
    assert!(
        engine.live_sessions_path().is_file(),
        "SignedIn host must be persisted to live_sessions.json so crash/kill restarts reattach"
    );

    let mut restarted = new_seeded_for_test(&dir);
    restarted.reattach_live_sessions();
    let reattached = restarted
        .sessions
        .get(&acc_id)
        .expect("SignedIn session restored");
    assert_eq!(reattached.lamp, AccountLamp::SignedIn);
    assert!(reattached.signed_in);
    assert!(reattached.reattached);
    assert!(reattached.started_at.is_none());

    restarted.shutdown_idle_hosts();
    assert!(
        !restarted.live_sessions_path().exists(),
        "clean idle shutdown must remove SignedIn entries from live_sessions.json"
    );
    let _ = server.join();
}
