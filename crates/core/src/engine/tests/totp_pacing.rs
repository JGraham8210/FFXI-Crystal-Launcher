use super::super::totp_pacing::{
    claim_fresh_totp_at, otp_pacing_bucket_key, TOTP_IN_FLIGHT_WAIT_MS,
};
use super::super::types::{AccountLamp, DeferredTotpLaunch, TotpClaim};
use super::*;

fn seed_six_shared_otp_accounts(engine: &mut Engine, differing_se_ids: bool, secret: &str) {
    engine.config.accounts.clear();
    let inst_id = engine.config.installations[0].id.clone();
    for i in 0..6 {
        let id = format!("box-{i}");
        engine.config.accounts.push(AccountProfile {
            id: id.clone(),
            name: format!("Box {i}"),
            pol_id: format!("ABCD123{i}"),
            install_id: inst_id.clone(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: true,
            auto_login_slot: Some(1),
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            windower_path: None,
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        });
        let se_id = if differing_se_ids {
            format!("ForestNick{i}")
        } else {
            "SharedServiceAcct".into()
        };
        let secret_variant = match i {
            1 => format!("otpauth://totp/SQEX:Box1?secret={secret}&issuer=SQEX"),
            2 => secret.to_ascii_lowercase(),
            _ => secret.to_string(),
        };
        engine.vault.set(
            id,
            make_creds(&se_id, "SePass999", "PolPass123", Some(&secret_variant)),
        );
    }
}

#[test]
fn shared_totp_secret_paces_across_differing_se_ids_and_guards_monotonic_boundary() {
    let mut used = HashMap::new();
    let now_inst = Instant::now();
    let secret_a = "JBSWY3DPEHPK3PXP";
    let secret_b = "GEZDGNBVGY3TQOJQ";

    let c0 = claim_fresh_totp_at(&mut used, "ForestNick0", secret_a, "box-0", 29_500, now_inst, |_| false);
    assert!(matches!(c0, TotpClaim::Ready(_)));

    let uri_a = format!("otpauth://totp/FFXI:Box1?secret={secret_a}");
    let c1 = claim_fresh_totp_at(&mut used, "ForestNick1", &uri_a, "box-1", 29_600, now_inst, |_| false);
    assert!(matches!(c1, TotpClaim::WaitNextWindow { wait_ms } if wait_ms == 1_400));

    // Distinct SE ID + distinct secret -> zero stagger in the exact same window!
    let other = claim_fresh_totp_at(&mut used, "OtherSE", secret_b, "other-0", 29_600, now_inst, |_| false);
    assert!(matches!(other, TotpClaim::Ready(_)));

    // Window 1 (t = 30.5s): while box-0 is STILL in-flight with Window 0, box-1 holds briefly
    // so Window 1 never lands at Square Enix ahead of Window 0 (strict monotonic order).
    let c1_inflight = claim_fresh_totp_at(
        &mut used,
        "ForestNick1",
        secret_a,
        "box-1",
        30_500,
        now_inst + Duration::from_secs(1),
        |id| id == "box-0",
    );
    assert!(matches!(
        c1_inflight,
        TotpClaim::WaitNextWindow { wait_ms } if wait_ms == TOTP_IN_FLIGHT_WAIT_MS
    ));

    // Once box-0 settles (`is_in_flight == false`), box-1 claims Window 1 immediately!
    let c1_ready = claim_fresh_totp_at(
        &mut used,
        "ForestNick1",
        secret_a,
        "box-1",
        30_600,
        now_inst + Duration::from_millis(1_100),
        |_| false,
    );
    assert!(matches!(c1_ready, TotpClaim::Ready(_)));

    assert_eq!(
        otp_pacing_bucket_key("ForestNick0", Some(secret_a), "box-0"),
        otp_pacing_bucket_key("ForestNick1", Some(&uri_a), "box-1")
    );
    assert_ne!(
        otp_pacing_bucket_key("ForestNick0", Some(secret_a), "box-0"),
        otp_pacing_bucket_key("OtherSE", Some(secret_b), "other-0")
    );
}

#[test]
fn six_forest_accounts_sharing_one_otp_never_starve_prestaged_waves() {
    let dir = TestDir::new("six-shared-otp-fifo");
    let mut engine = new_seeded_for_test(&dir);
    engine.test_clock_unix_ms = Some(10_000);
    seed_six_shared_otp_accounts(&mut engine, true, "JBSWY3DPEHPK3PXP");

    let (_, _, spec0) = engine.build_launch_spec(0, true, false).expect("wave 0");
    assert!(spec0.retail_auth.as_ref().unwrap().initial_otp.is_some());
    assert!(!spec0.retail_auth.as_ref().unwrap().defer_sqex_auth);

    for idx in 1..=2 {
        let (_, _, spec) = engine.build_launch_spec(idx, true, false).expect("pre-stage wave");
        let auth = spec.retail_auth.as_ref().unwrap();
        assert!(auth.defer_sqex_auth, "box-{idx} must pre-stage");
        assert!(auth.initial_otp.is_none());
        let key = engine.prestaged_otp_bucket_key(&spec, &format!("box-{idx}"));
        engine
            .sessions
            .entry(format!("box-{idx}"))
            .or_default()
            .deferred_sqex_otp_bucket_key = key;
    }

    for idx in 3..=5 {
        assert!(
            engine.build_launch_spec(idx, true, false).is_none(),
            "box-{idx} must defer once 2 pre-stage slots are full"
        );
    }
    assert_eq!(engine.deferred_totp_launches.len(), 3);

    let spawn_prestaged_host = |tok_byte: u8, expected_se_id: &'static str| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = [tok_byte; 32];
        let hex = crystal_ipc::encode_token_hex(&token);
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
            crystal_ipc::write_frame(&mut s, &HostEvent::ReadyForSqexAuth).unwrap();
            let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
            match &cmd {
                HostCommand::SubmitDeferredSqexAuth { se_id, otp, .. } => {
                    assert_eq!(se_id, expected_se_id);
                    assert!(otp.as_deref().is_some_and(|c| c.len() == 6));
                }
                other => panic!("expected SubmitDeferredSqexAuth for {expected_se_id}, got {other:?}"),
            }
        });
        (port, hex, handle)
    };
    let (port1, hex1, mock_host1) = spawn_prestaged_host(0x81, "ForestNick1");
    let (port2, hex2, mock_host2) = spawn_prestaged_host(0x82, "ForestNick2");
    reattach_mock(&engine, "box-1", "Box 1", port1, &hex1);
    let deadline1 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline1
        && !engine.sessions.get("box-1").is_some_and(|s| s.waiting_sqex_auth)
    {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(engine.sessions["box-1"].waiting_sqex_auth);

    reattach_mock(&engine, "box-2", "Box 2", port2, &hex2);

    let listener3 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port3 = listener3.local_addr().unwrap().port();
    let token3 = [0x83u8; 32];
    let hex3 = crystal_ipc::encode_token_hex(&token3);
    let mock_host3 = std::thread::spawn(move || {
        let (mut s, _) = listener3.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token3).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        match &cmd {
            HostCommand::Launch(spec) => {
                let auth = spec.retail_auth.as_ref().expect("retail auth");
                assert!(auth.defer_sqex_auth, "promoted box-3 must pre-stage at state 27");
                assert!(auth.se_id.is_empty());
                assert!(auth.se_password.is_empty());
                assert!(auth.initial_otp.is_none());
            }
            other => panic!("expected pre-staged Launch for box-3, got {other:?}"),
        }
    });
    reattach_mock(&engine, "box-3", "Box 3", port3, &hex3);
    if let Some(s) = engine.sessions.get_mut("box-3") {
        s.parked = true;
        s.reattached = false;
        s.host_wrapper = engine.config.installations[0].wrapper;
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline
        && !(engine.sessions.get("box-1").is_some_and(|s| s.waiting_sqex_auth)
            && engine.sessions.get("box-2").is_some_and(|s| s.waiting_sqex_auth))
    {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(engine.sessions["box-1"].waiting_sqex_auth);
    assert!(engine.sessions["box-2"].waiting_sqex_auth);

    // Advance to Window 1 (t = 41s) with BOTH pre-staged and deferred due simultaneously:
    // box-1 claims Window 1, box-2 stays queued, box-3 promotes into slot 2/2, box-4 & box-5 stay deferred.
    engine.test_clock_unix_ms = Some(41_000);
    let past = Instant::now() - Duration::from_secs(1);
    for (_, due) in &mut engine.pending_deferred_sqex_auth {
        *due = past;
    }
    for item in &mut engine.deferred_totp_launches {
        item.due = past;
    }

    let _ = engine.poll_events();
    mock_host1.join().unwrap();
    mock_host3.join().unwrap();
    assert!(!engine.sessions["box-1"].waiting_sqex_auth);
    assert!(engine.sessions["box-1"].deferred_sqex_otp_bucket_key.is_none());
    assert!(engine.sessions["box-1"].totp_auth_in_flight);
    assert!(engine.sessions["box-2"].waiting_sqex_auth);
    assert!(engine.sessions["box-3"].deferred_sqex_otp_bucket_key.is_some());
    assert_eq!(engine.deferred_totp_launches.len(), 2);
    assert!(engine.deferred_totp_launches.iter().any(|d| d.account_id == "box-4"));
    assert!(engine.deferred_totp_launches.iter().any(|d| d.account_id == "box-5"));

    // Window 2 (t = 71s): box-1 settled, box-2 claims Window 2 cleanly!
    engine.sessions.get_mut("box-1").unwrap().totp_auth_in_flight = false;
    engine.test_clock_unix_ms = Some(71_000);
    for (_, due) in &mut engine.pending_deferred_sqex_auth {
        *due = Instant::now() - Duration::from_secs(1);
    }
    let _ = engine.poll_events();
    mock_host2.join().unwrap();
    assert!(!engine.sessions["box-2"].waiting_sqex_auth);
    assert!(engine.sessions["box-2"].deferred_sqex_otp_bucket_key.is_none());
}

#[test]
fn pending_otp_resends_requeues_second_account_and_enforces_bucket_head_fifo() {
    let dir = TestDir::new("otp-resends-requeue");
    let mut engine = new_seeded_for_test(&dir);
    engine.test_clock_unix_ms = Some(10_000);
    seed_six_shared_otp_accounts(&mut engine, false, "JBSWY3DPEHPK3PXP");

    assert!(matches!(
        engine.claim_fresh_totp_for_account("box-5"),
        TotpClaim::Ready(_)
    ));

    let spawn_need_otp_host = |tok_byte: u8| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = [tok_byte; 32];
        let hex = crystal_ipc::encode_token_hex(&token);
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
            crystal_ipc::write_frame(&mut s, &HostEvent::NeedOtp).unwrap();
            let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
            match &cmd {
                HostCommand::SubmitOtp { code } => assert_eq!(code.len(), 6),
                other => panic!("expected SubmitOtp, got {other:?}"),
            }
        });
        (port, hex, handle)
    };

    let (port0, hex0, host0) = spawn_need_otp_host(0x91);
    let (port1, hex1, host1) = spawn_need_otp_host(0x92);
    reattach_mock(&engine, "box-0", "Box 0", port0, &hex0);
    reattach_mock(&engine, "box-1", "Box 1", port1, &hex1);

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && engine.pending_otp_resends.len() < 2 {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(engine.pending_otp_resends.len(), 2);
    let first_id = engine.pending_otp_resends[0].0.clone();
    let second_id = engine.pending_otp_resends[1].0.clone();

    // Simulate due-jitter where item #2 has an EARLIER `due` than item #1 at Window 1 (t = 41s):
    // item #2 MUST NOT jump ahead of bucket-head item #1!
    engine.test_clock_unix_ms = Some(41_000);
    let now = Instant::now();
    engine.pending_otp_resends[0].1 = now + Duration::from_secs(5);
    engine.pending_otp_resends[1].1 = now - Duration::from_secs(1);
    let _ = engine.poll_events();
    assert_eq!(
        engine.pending_otp_resends.len(),
        2,
        "item #2 must not jump ahead when bucket-head item #1 is not due yet"
    );
    assert_eq!(engine.pending_otp_resends[0].0, first_id);

    // Once bucket-head item #1 becomes due, ONLY item #1 drains; item #2 stays queued for Window 2!
    engine.pending_otp_resends[0].1 = now - Duration::from_secs(1);
    let _ = engine.poll_events();
    assert_eq!(engine.pending_otp_resends.len(), 1);
    assert_eq!(engine.pending_otp_resends[0].0, second_id);

    // Window 2 (t = 71s): first host settled, second host receives SubmitOtp cleanly!
    engine.sessions.get_mut(&first_id).unwrap().totp_auth_in_flight = false;
    engine.test_clock_unix_ms = Some(71_000);
    engine.pending_otp_resends[0].1 = Instant::now() - Duration::from_secs(1);
    let _ = engine.poll_events();
    host0.join().unwrap();
    host1.join().unwrap();
    assert!(engine.pending_otp_resends.is_empty());
}

#[test]
fn boundary_arrival_stale_events_double_slot_wake_and_auto_presign_toggle() {
    let dir = TestDir::new("totp-edge-guards");
    let mut engine = new_seeded_for_test(&dir);
    engine.test_clock_unix_ms = Some(10_000);
    seed_six_shared_otp_accounts(&mut engine, false, "JBSWY3DPEHPK3PXP");

    // 1. Boundary [30_000, 31_000): Wave 1 has a live host queued in pending_deferred_sqex_auth;
    //    Wave 2 arrives at ReadyForSqexAuth at t = 30_500ms -> MUST defer behind Wave 1, NEVER steal Window 1!
    let _ = engine.build_launch_spec(0, true, false).expect("wave 0");
    let (_, _, spec1) = engine.build_launch_spec(1, true, false).expect("wave 1");
    let (_, _, spec2) = engine.build_launch_spec(2, true, false).expect("wave 2");
    engine.sessions.entry("box-1".into()).or_default().deferred_sqex_otp_bucket_key =
        engine.prestaged_otp_bucket_key(&spec1, "box-1");
    engine.sessions.entry("box-2".into()).or_default().deferred_sqex_otp_bucket_key =
        engine.prestaged_otp_bucket_key(&spec2, "box-2");

    let listener1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port1 = listener1.local_addr().unwrap().port();
    let tok1 = [0xa1u8; 32];
    let hex1 = crystal_ipc::encode_token_hex(&tok1);
    let (tx1_done, rx1_done) = std::sync::mpsc::channel::<()>();
    let mock1 = std::thread::spawn(move || {
        let (mut s, _) = listener1.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &tok1).unwrap();
        crystal_ipc::write_frame(&mut s, &HostEvent::ReadyForSqexAuth).unwrap();
        let _ = rx1_done.recv_timeout(Duration::from_secs(2));
    });
    reattach_mock(&engine, "box-1", "Box 1", port1, &hex1);
    let deadline1 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline1 && !engine.sessions["box-1"].waiting_sqex_auth {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(engine.sessions["box-1"].waiting_sqex_auth);

    engine.test_clock_unix_ms = Some(30_500);
    let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let tok2 = [0xa2u8; 32];
    let hex2 = crystal_ipc::encode_token_hex(&tok2);
    let (tx2_done, rx2_done) = std::sync::mpsc::channel::<()>();
    let mock2 = std::thread::spawn(move || {
        let (mut s, _) = listener2.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &tok2).unwrap();
        crystal_ipc::write_frame(&mut s, &HostEvent::ReadyForSqexAuth).unwrap();
        let _ = rx2_done.recv_timeout(Duration::from_secs(2));
    });
    reattach_mock(&engine, "box-2", "Box 2", port2, &hex2);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !engine.sessions["box-2"].waiting_sqex_auth {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(engine.sessions["box-2"].waiting_sqex_auth);
    assert_eq!(engine.pending_deferred_sqex_auth[0].0, "box-1");
    assert_eq!(engine.pending_deferred_sqex_auth[1].0, "box-2");
    let _ = tx1_done.send(());
    let _ = tx2_done.send(());
    mock1.join().unwrap();
    mock2.join().unwrap();

    // 2. Stale ReadyForSqexAuth / NeedOtp arriving AFTER SignOutOne MUST NOT resurrect or burn OTP.
    let listener_stale = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port_s = listener_stale.local_addr().unwrap().port();
    let tok_s = [0xa3u8; 32];
    let hex_s = crystal_ipc::encode_token_hex(&tok_s);
    let mock_stale = std::thread::spawn(move || {
        let (mut s, _) = listener_stale.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &tok_s).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        assert_eq!(cmd, HostCommand::SignOut);
        // Simulate already-in-flight NeedOtp + ReadyForSqexAuth frames arriving right after SignOut.
        crystal_ipc::write_frame(&mut s, &HostEvent::NeedOtp).unwrap();
        crystal_ipc::write_frame(&mut s, &HostEvent::ReadyForSqexAuth).unwrap();
        std::thread::sleep(Duration::from_millis(60));
    });
    reattach_mock(&engine, "box-1", "Box 1", port_s, &hex_s);
    engine.test_clock_unix_ms = Some(61_000);
    let used_before = engine.used_totp_codes.len();
    engine.sign_out_index(1);
    assert!(engine.sessions["box-1"].shutdown_requested);
    for _ in 0..10 {
        let _ = engine.poll_events();
        std::thread::sleep(Duration::from_millis(10));
    }
    mock_stale.join().unwrap();
    assert_eq!(engine.used_totp_codes.len(), used_before);
    assert!(!engine.pending_otp_resends.iter().any(|(id, _)| id == "box-1"));
    assert!(!engine.pending_deferred_sqex_auth.iter().any(|(id, _)| id == "box-1"));

    // 3. Two pre-stage slots freeing in one tick wake BOTH deferred accounts #1 and #2.
    let future = Instant::now() + Duration::from_secs(25);
    engine.deferred_totp_launches.clear();
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-3".into(),
        due: future,
        start_game: true,
        auto_presign: false,
    });
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-4".into(),
        due: future,
        start_game: true,
        auto_presign: false,
    });
    let bucket = engine.account_otp_bucket_key("box-3");
    let now = Instant::now();
    engine.wake_next_deferred_totp_for_bucket(&bucket, now);
    engine.wake_next_deferred_totp_for_bucket(&bucket, now);
    assert!(engine.deferred_totp_launches[0].due <= now);
    assert!(engine.deferred_totp_launches[1].due <= now);

    // 4. TogglePreSignIn OFF cancels auto_presign deferred entries while preserving manual PreSignInOne.
    engine.config.settings.pre_sign_in = true;
    engine.deferred_totp_launches.clear();
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-3".into(),
        due: future,
        start_game: false,
        auto_presign: true,
    });
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-4".into(),
        due: future,
        start_game: false,
        auto_presign: false,
    });
    engine.sessions.entry("box-3".into()).or_default().status_text = "Next OTP in 25s".into();
    engine.dispatch(EngineAction::TogglePreSignIn);
    assert!(!engine.deferred_totp_launches.iter().any(|d| d.account_id == "box-3"));
    assert!(engine.deferred_totp_launches.iter().any(|d| d.account_id == "box-4"));
    assert_eq!(engine.sessions["box-3"].status_text, "Ready");

    // 5. Empty se_id/se_password refuses to waste a pre-stage slot; spawn failure rolls back TOTP claim.
    engine.test_clock_unix_ms = Some(91_000);
    engine.used_totp_codes.clear();
    let _ = engine.claim_fresh_totp_for_account("box-0");
    engine.vault.set(
        "box-5",
        make_creds("", "", "PolPass123", Some("JBSWY3DPEHPK3PXP")),
    );
    assert!(engine.build_launch_spec(5, true, false).is_none());
    engine.rollback_totp_claim("box-0");
    assert!(engine.used_totp_codes.is_empty());
}

#[test]
fn manual_presign_defers_work_with_global_presign_off_upgrade_to_play_and_tick_countdown() {
    let dir = TestDir::new("manual-presign-defer");
    let mut engine = new_seeded_for_test(&dir);
    engine.test_clock_unix_ms = Some(10_000);
    engine.config.settings.pre_sign_in = false;
    seed_six_shared_otp_accounts(&mut engine, false, "JBSWY3DPEHPK3PXP");

    let _ = engine.build_launch_spec(0, false, false).expect("wave 0");
    for idx in 1..=2 {
        let (_, _, spec) = engine.build_launch_spec(idx, false, false).expect("pre-stage");
        let key = engine.prestaged_otp_bucket_key(&spec, &format!("box-{idx}"));
        engine
            .sessions
            .entry(format!("box-{idx}"))
            .or_default()
            .deferred_sqex_otp_bucket_key = key;
    }

    assert!(engine.build_launch_spec(3, false, false).is_none());
    assert!(engine.build_launch_spec(4, false, false).is_none());
    assert!(engine.pending_presigns.is_empty());
    assert_eq!(engine.deferred_totp_launches.len(), 2);
    assert!(!engine.deferred_totp_launches[0].start_game);
    assert!(!engine.deferred_totp_launches[0].auto_presign);
    assert!(engine.sessions["box-3"].pre_signing_in);

    engine.deferred_totp_launches[0].due = Instant::now() + Duration::from_secs(12);
    engine.last_otp_countdown_tick = Instant::now() - Duration::from_secs(2);
    assert!(engine.tick_otp_countdowns(Instant::now()));
    assert!(
        engine.sessions["box-3"].status_text == "Next OTP in 11s"
            || engine.sessions["box-3"].status_text == "Next OTP in 12s",
        "unexpected countdown: {:?}",
        engine.sessions["box-3"].status_text
    );

    engine.launch_index(3);
    let b3 = engine
        .deferred_totp_launches
        .iter()
        .find(|d| d.account_id == "box-3")
        .unwrap();
    assert!(b3.start_game);
    assert!(!engine.sessions["box-3"].pre_signing_in);

    engine.sign_out_index(4);
    assert!(!engine.deferred_totp_launches.iter().any(|d| d.account_id == "box-4"));
    assert_eq!(engine.sessions["box-4"].lamp, AccountLamp::Ready);
    assert_eq!(engine.sessions["box-4"].status_text, "Ready");

    engine.shutdown_index(3);
    assert!(engine.deferred_totp_launches.is_empty());
    assert_eq!(engine.sessions["box-3"].lamp, AccountLamp::Ready);
    assert_eq!(engine.sessions["box-3"].status_text, "Ready");
}

fn spawn_writer_closed_host(
    engine: &Engine,
    account_id: &str,
) -> (std::sync::mpsc::Sender<Option<HostEvent>>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0xA5u8; 32];
    let token_hex = crystal_ipc::encode_token_hex(&token);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (ctrl_tx, ctrl_rx) = std::sync::mpsc::channel::<Option<HostEvent>>();
    let handle = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        assert_eq!(cmd, HostCommand::ForceTerminate);
        let _ = ready_tx.send(());
        while let Ok(Some(ev)) = ctrl_rx.recv() {
            let _ = crystal_ipc::write_frame(&mut s, &ev);
        }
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
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        engine.supervisor.has_host(account_id),
        "reader thread still holds ActiveHost while writer_thread has exited"
    );
    (ctrl_tx, handle)
}

#[test]
fn failed_supervisor_send_rolls_back_totp_claim_and_wakes_bucket_siblings() {
    let dir = TestDir::new("totp-send-rollback");
    let mut engine = new_seeded_for_test(&dir);
    seed_six_shared_otp_accounts(&mut engine, false, "JBSWY3DPEHPK3PXP");

    // 1. `try_submit_deferred_sqex_auth`: send failure rolls back TOTP claim, keeps
    //    `totp_auth_in_flight = false`, and immediately wakes a deferred sibling in the bucket.
    engine.test_clock_unix_ms = Some(10_000);
    engine.used_totp_codes.clear();
    let now = Instant::now();
    let bucket = engine.account_otp_bucket_key("box-0");
    engine
        .sessions
        .entry("box-0".into())
        .or_default()
        .deferred_sqex_otp_bucket_key = Some(bucket);
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-1".into(),
        due: now + Duration::from_secs(25),
        start_game: true,
        auto_presign: false,
    });
    assert!(engine.try_submit_deferred_sqex_auth("box-0", "Box 0", now, true));
    assert!(
        engine.used_totp_codes.is_empty(),
        "failed SubmitDeferredSqexAuth must roll back the 30s TOTP claim"
    );
    assert!(!engine.sessions["box-0"].totp_auth_in_flight);
    assert!(
        engine.deferred_totp_launches[0].due <= now,
        "deferred sibling in the same bucket must wake immediately"
    );
    engine.deferred_totp_launches.clear();

    // 2. `flush_due_otp_resends`: dead writer on bucket-head `box-0` rolls back claim and
    //    delivers the fresh-window TOTP to waiting live sibling `box-1` in the same tick.
    engine.test_clock_unix_ms = Some(40_000);
    engine.used_totp_codes.clear();
    let (ctrl0, h0) = spawn_writer_closed_host(&engine, "box-0");

    let listener1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port1 = listener1.local_addr().unwrap().port();
    let tok1 = [0xB6u8; 32];
    let tok1_hex = crystal_ipc::encode_token_hex(&tok1);
    let (otp_tx, otp_rx) = std::sync::mpsc::channel();
    let h1 = std::thread::spawn(move || {
        let (mut s, _) = listener1.accept().unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &tok1).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        otp_tx.send(cmd).unwrap();
    });
    reattach_mock(&engine, "box-1", "Box 1", port1, &tok1_hex);
    engine.sessions.entry("box-0".into()).or_default();
    engine.sessions.entry("box-1".into()).or_default();

    let now2 = Instant::now();
    engine.pending_otp_resends = vec![
        ("box-0".into(), now2),
        ("box-1".into(), now2 + Duration::from_secs(28)),
    ];
    assert!(engine.flush_due_otp_resends(now2));
    assert!(
        !engine.sessions["box-0"].totp_auth_in_flight,
        "failed SubmitOtp must never mark dead host totp_auth_in_flight"
    );
    assert!(
        engine.sessions["box-1"].totp_auth_in_flight,
        "woken sibling box-1 must claim and send the rolled-back TOTP window immediately"
    );
    let sent_cmd = otp_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(sent_cmd, HostCommand::SubmitOtp { .. }));
    assert!(engine.pending_otp_resends.is_empty());
    let _ = engine.supervisor.detach_and_sign_out("box-1");
    h1.join().unwrap();

    // 3. `HostEvent::NeedOtp`: send failure rolls back TOTP claim, keeps `totp_auth_in_flight`
    //    false, and wakes waiting bucket sibling.
    engine.test_clock_unix_ms = Some(70_000);
    engine.used_totp_codes.clear();
    engine.sessions.get_mut("box-1").unwrap().totp_auth_in_flight = false;
    let future_due = Instant::now() + Duration::from_secs(25);
    engine.deferred_totp_launches.push(DeferredTotpLaunch {
        account_id: "box-2".into(),
        due: future_due,
        start_game: false,
        auto_presign: false,
    });
    ctrl0.send(Some(HostEvent::NeedOtp)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while engine.deferred_totp_launches[0].due == future_due && Instant::now() < deadline {
        let _ = engine.poll_host_events(true);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        engine.used_totp_codes.is_empty(),
        "NeedOtp send failure must roll back the claimed 30s TOTP window"
    );
    assert!(!engine.sessions["box-0"].totp_auth_in_flight);
    assert!(
        engine.deferred_totp_launches[0].due < future_due,
        "NeedOtp send failure must wake waiting sibling in the same OTP bucket"
    );

    let _ = ctrl0.send(None);
    let _ = engine.supervisor.detach_and_sign_out("box-0");
    h0.join().unwrap();
}
