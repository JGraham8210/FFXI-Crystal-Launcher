use super::*;

#[test]
fn rail_filters_crash_countdown_cancel_and_discord_status_work() {
    let dir = TestDir::new("sprint1");
    let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    engine.dispatch(EngineAction::AddStarterRetailAccount);
    engine.dispatch(EngineAction::AddStarterRetailAccount);
    engine.dispatch(EngineAction::AddAccount(Box::new(starter_profile(
        "lsb-1".into(),
        "Adventurer 3".into(),
        "lsb-private".into(),
        ServerTarget::LandSandBoat {
            name: "LandSandBoat".into(),
            host: "127.0.0.1".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: false,
            fingerprint_sha256: None,
        },
        HookLayer::Ashita4,
        EcoMode::default_zero_gpu(),
        3,
    ))));
    let ids: Vec<String> = engine.config.accounts.iter().map(|a| a.id.clone()).collect();

    {
        let s0 = engine.sessions.entry(ids[0].clone()).or_default();
        s0.signed_in = true;
        s0.lamp = AccountLamp::SignedIn;
        let s1 = engine.sessions.entry(ids[1].clone()).or_default();
        s1.lamp = AccountLamp::Game;
    }

    engine.dispatch(EngineAction::SelectAccountsFilter(
        AccountSelectionFilter::SignedIn,
    ));
    let snap = engine.snapshot();
    assert!(snap.accounts[0].checked);
    assert!(!snap.accounts[1].checked);
    assert!(!snap.accounts[2].checked);

    engine.dispatch(EngineAction::SelectAccountsFilterAdd(
        AccountSelectionFilter::InGame,
    ));
    let snap = engine.snapshot();
    assert!(snap.accounts[0].checked);
    assert!(snap.accounts[1].checked);
    assert!(!snap.accounts[2].checked);
    assert_eq!(snap.picked_running_count, 1);

    engine.dispatch(EngineAction::SelectAccountsFilter(
        AccountSelectionFilter::NotSignedIn,
    ));
    let snap = engine.snapshot();
    assert!(!snap.accounts[0].checked);
    assert!(!snap.accounts[1].checked);
    assert!(snap.accounts[2].checked);

    engine.pending_crash_relaunches.insert(
        ids[0].clone(),
        Instant::now() + Duration::from_secs(5),
    );
    engine.crashed.push(CrashedAccountView {
        account_id: ids[0].clone(),
        display_name: "Main".into(),
        reason: "Exited (1)".into(),
        relaunch_in_secs: Some(5),
    });
    assert!(engine.snapshot().crashed[0].relaunch_in_secs.is_some());

    engine.dispatch(EngineAction::CancelScheduledRelaunch(ids[0].clone()));
    let s_canceled = engine.snapshot();
    assert_eq!(s_canceled.crashed.len(), 1);
    assert_eq!(s_canceled.crashed[0].relaunch_in_secs, None);

    assert_eq!(s_canceled.discord_status, DiscordStatus::Disabled);
    engine.dispatch(EngineAction::ToggleDiscordRpc);
    assert_eq!(engine.snapshot().discord_status, DiscordStatus::Waiting);
    engine.dispatch(EngineAction::ToggleDiscordRpc);
    assert_eq!(engine.snapshot().discord_status, DiscordStatus::Disabled);

    engine.dispatch(EngineAction::SetAccountCheckedRange {
        from: 0,
        to: 2,
        checked: true,
    });
    assert!(engine.snapshot().accounts.iter().all(|a| a.checked));
    engine.dispatch(EngineAction::SetAccountCheckedRange {
        from: 2,
        to: 1,
        checked: false,
    });
    let s_paint = engine.snapshot();
    assert!(s_paint.accounts[0].checked);
    assert!(!s_paint.accounts[1].checked);
    assert!(!s_paint.accounts[2].checked);

    engine.dispatch(EngineAction::SetPadSwapBindings {
        next: Some(PadBinding::new(
            crate::gamepad::PAD_LB | crate::gamepad::PAD_DPAD_RIGHT,
        )),
        prev: Some(PadBinding::new(
            crate::gamepad::PAD_LB | crate::gamepad::PAD_DPAD_LEFT,
        )),
    });
    assert!(engine.has_active_pad_hotkeys());

    for id in &ids {
        let s = engine.sessions.entry(id.clone()).or_default();
        s.lamp = AccountLamp::Game;
        s.telemetry.focused = false;
    }
    engine.sessions.get_mut(&ids[1]).unwrap().telemetry.focused = true;
    engine.last_focused_running = 0;
    engine.handle_hotkey(FiredHotkey {
        event: HotkeyEvent::CycleNext,
        pad_mask: crate::gamepad::PAD_LB | crate::gamepad::PAD_DPAD_RIGHT,
    });
    assert_eq!(engine.last_focused_running, 2);
}

#[test]
fn account_pad_remapping_swaps_unbinds_resets_and_persists() {
    let dir = TestDir::new("pad-remap");
    {
        let mut engine = new_seeded_for_test(&dir);
        let s0 = engine.snapshot();
        assert_eq!(
            s0.accounts[0].padsin,
            crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN
        );
        assert_eq!(s0.accounts[0].padsin[7], 3);
        assert_eq!(s0.accounts[0].padsin[5], 0);

        engine.dispatch(EngineAction::SetAccountPadButton {
            idx: 0,
            slot: 7,
            code: 0,
        });
        let s1 = engine.snapshot();
        assert_eq!(s1.accounts[0].padsin[7], 0);
        assert_eq!(s1.accounts[0].padsin[5], 3);

        engine.dispatch(EngineAction::SetAccountPadButton {
            idx: 0,
            slot: 30,
            code: 11,
        });
        let s2 = engine.snapshot();
        assert_eq!(s2.accounts[0].padsin[30], 11);
        assert_eq!(s2.accounts[0].padsin[25], -1);

        engine.dispatch(EngineAction::SetAccountPadButton {
            idx: 0,
            slot: 13,
            code: 2,
        });
        assert_eq!(engine.snapshot().accounts[0].padsin[13], -33);

        engine.dispatch(EngineAction::SetAccountPadButton {
            idx: 0,
            slot: 30,
            code: -1,
        });
        assert_eq!(engine.snapshot().accounts[0].padsin[30], -1);

        engine.dispatch(EngineAction::SwapAccountPadConfirmCancel(0));
        let s3 = engine.snapshot();
        assert_eq!(s3.accounts[0].padsin[7], 3);
        assert_eq!(s3.accounts[0].padsin[5], 0);

        engine.dispatch(EngineAction::SetAccountPadButton {
            idx: 0,
            slot: 31,
            code: 15,
        });
        assert_eq!(engine.snapshot().accounts[0].padsin[31], 15);
        assert_eq!(engine.snapshot().accounts[0].padsin[9], -1);
    }

    let mut reloaded = Engine::new(dir.path().to_path_buf(), PathBuf::from("pol.exe"));
    let sr = reloaded.snapshot();
    assert_eq!(sr.accounts[0].padsin[31], 15);
    assert_eq!(sr.accounts[0].padsin[9], -1);

    reloaded.dispatch(EngineAction::ResetAccountPadBindings(0));
    assert_eq!(
        reloaded.snapshot().accounts[0].padsin,
        crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN
    );
}

#[test]
fn first_boot_automatically_migrates_v1_2_9_settings_once_and_preserves_subsequent_edits() {
    let dir = TestDir::new("auto-migrate-v1");
    let v1_data = dir.join("Data");
    std::fs::create_dir_all(&v1_data).unwrap();
    std::fs::write(
        v1_data.join("settings.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "light_theme": true,
            "privacy": true,
            "auto_sign_in": true,
            "sign_in_after_game": true,
            "close_games_instantly": true,
            "item_search": false,
            "ah_server": "Odin",
            "windower_profile": "dyna_prof",
            "open_with_game": [{ "path": "/usr/bin/true", "args": "--flag", "enabled": true }]
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        v1_data.join("features.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "no_default_hotkeys": true,
            "hotkeys": { "cycle": "Ctrl+Alt+F9", "pad_cycle": "LT+RB" },
            "recovery": { "offer": true, "auto_relaunch": true },
            "backups": { "keep": 18, "before_update": false },
            "perf": { "mute_background": true },
            "playtime": { "discord": true, "record": false }
        }))
        .unwrap(),
    )
    .unwrap();

    {
        let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
        assert!(dir.join("crystal.toml").is_file());
        let snap = engine.snapshot();
        assert!(snap.settings.light_theme);
        assert!(snap.settings.privacy_mode);
        assert!(snap.settings.pre_sign_in);
        assert!(snap.settings.keep_signed_in);
        assert!(snap.settings.close_games_instantly);
        assert!(!snap.settings.show_lookbar);
        assert_eq!(snap.settings.ah_server, "Odin");
        assert_eq!(
            snap.settings.default_windower_profile.as_deref(),
            Some("dyna_prof")
        );
        assert!(snap.settings.launch_companions);
        assert_eq!(snap.settings.companion_programs.len(), 1);
        assert!(snap.settings.auto_relaunch_crashes);
        assert_eq!(snap.settings.backup_keep_count, 18);
        assert!(!snap.settings.backup_before_update);
        assert!(snap.settings.mute_bg_boxes);
        assert!(snap.settings.discord_rpc);
        assert!(!snap.settings.record_playtime);
        assert_eq!(
            snap.settings.hotkeys.cycle_next,
            Some(KeyBinding::new(
                crate::hotkeys::MOD_MASK_CTRL | crate::hotkeys::MOD_MASK_ALT,
                0x78
            ))
        );

        engine.dispatch(EngineAction::ToggleTheme);
        assert!(!engine.snapshot().settings.light_theme);
    }

    assert!(v1_data.join("settings.json").is_file());
    let engine2 = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let snap2 = engine2.snapshot();
    assert!(
        !snap2.settings.light_theme,
        "subsequent launch must keep user edits"
    );
    assert_eq!(snap2.settings.ah_server, "Odin");
}

#[cfg(windows)]
#[test]
fn windows_dpapi_first_boot_migrates_v1_2_9_vault_and_settings_end_to_end() {
    use crate::import::legacy_v1_tests::push_str;

    let dir = TestDir::new("win-dpapi-v1");
    let v1_data = dir.join("Data");
    std::fs::create_dir_all(&v1_data).unwrap();

    let mut plain = Vec::new();
    plain.extend_from_slice(b"XIAC003\n");
    plain.extend_from_slice(&1u32.to_le_bytes());
    plain.push(1);
    plain.push(0);
    push_str(&mut plain, "WinHero");
    push_str(&mut plain, "");
    push_str(&mut plain, "ABCD1234");
    push_str(&mut plain, "PolSecret!");
    push_str(&mut plain, "win_se_user");
    push_str(&mut plain, "SeSecret!");
    plain.push(2);
    push_str(&mut plain, "");
    push_str(&mut plain, "default");
    push_str(&mut plain, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    let sealed = crate::vault::dpapi_protect(&plain).expect("Windows DPAPI protect");
    std::fs::write(v1_data.join("accounts.dpapi"), &sealed).unwrap();

    let key = crate::import::crystal_v1_account_key(true, "", "ABCD1234");
    std::fs::write(
        v1_data.join("settings.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "selected_accounts": [&key],
            "account_order": [&key],
            "account_groups": [{ "name": "WinGroup", "keys": [&key] }],
            "account_auto_login": { &key: { "enabled": true, "character_slot": 2 } },
            "auto_sign_in": true,
            "account_no_otp": [&key],
            "ah_server": "Bahamut"
        }))
        .unwrap(),
    )
    .unwrap();

    let engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let snap = engine.snapshot();
    assert_eq!(snap.accounts.len(), 1);
    assert_eq!(snap.accounts[0].raw_name, "WinHero");
    assert_eq!(snap.accounts[0].pol_id, "ABCD1234");
    assert_eq!(snap.accounts[0].auto_login_slot, Some(2));
    assert_eq!(snap.accounts[0].pre_sign_in, Some(true));
    assert!(snap.accounts[0].has_saved_credentials);
    assert!(snap.accounts[0].has_totp);
    assert_eq!(snap.groups.len(), 1);
    assert_eq!(snap.groups[0].name, "WinGroup");
    assert_eq!(snap.settings.ah_server, "Bahamut");

    let reloaded_vault = CredentialVault::load_or_default(&dir).expect("reload vault.bin");
    let creds = reloaded_vault
        .get(&snap.accounts[0].id)
        .expect("migrated credentials");
    assert_eq!(creds.se_id, "win_se_user");
    assert_eq!(creds.se_password, "SeSecret!");
    assert_eq!(creds.pol_password, "PolSecret!");
    assert_eq!(
        creds.totp_secret.as_deref(),
        Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    );
    assert_eq!(
        std::fs::read(v1_data.join("accounts.dpapi")).unwrap(),
        sealed
    );
}

#[test]
fn zero_alloc_getters_visibility_telemetry_and_debounced_window_save() {
    let dir = TestDir::new("vis-telemetry");
    let mut engine = new_seeded_for_test(&dir);
    let acc_id = engine.config.accounts[0].id.clone();

    assert_eq!(engine.running_count(), 0);
    assert!(!engine.any_working());
    assert_eq!(
        engine.controller_navigation_enabled(),
        engine.config.settings.controller_navigation
    );
    engine.dispatch(EngineAction::ToggleControllerNavigation);
    assert_eq!(
        engine.controller_navigation_enabled(),
        engine.snapshot().settings.controller_navigation
    );

    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.lamp = AccountLamp::Working;
        sess.pre_signing_in = true;
    }
    assert_eq!(engine.running_count(), 0);
    assert!(engine.any_working());

    {
        let sess = engine.sessions.get_mut(&acc_id).unwrap();
        sess.pre_signing_in = false;
        sess.lamp = AccountLamp::Game;
    }
    assert_eq!(engine.running_count(), 1);
    assert!(!engine.any_working());

    let (tx, rx) = mpsc::channel();
    engine.evt_rx = rx;
    engine.linux_compositor = None;
    engine.config.settings.remember_windows = true;
    let _ = engine.poll_events_with_visibility(false);

    let t1 = Telemetry {
        fps: 59.6,
        frame_count: 1,
        focused: true,
        window_hidden: false,
        gpu_draw_skipped: false,
        window_rect: Some((120, 80, 1280, 720)),
        window_title: None,
        ..Default::default()
    };
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Telemetry(t1),
    })
    .unwrap();
    assert!(engine.poll_events_with_visibility(false));

    let t2 = Telemetry {
        fps: 60.4,
        frame_count: 61,
        focused: true,
        window_hidden: false,
        gpu_draw_skipped: false,
        window_rect: Some((120, 80, 1280, 720)),
        window_title: None,
        ..Default::default()
    };
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Telemetry(t2),
    })
    .unwrap();
    assert!(
        !engine.poll_events_with_visibility(false),
        "routine 1 Hz FPS jitter while unfocused must not trigger GPUI repaint"
    );

    let t3 = Telemetry {
        fps: 59.9,
        frame_count: 121,
        focused: true,
        window_hidden: false,
        gpu_draw_skipped: false,
        window_rect: Some((120, 80, 1280, 720)),
        window_title: None,
        ..Default::default()
    };
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Telemetry(t3.clone()),
    })
    .unwrap();
    assert!(!engine.poll_events_with_visibility(false));
    assert_eq!(
        engine.config.accounts[0].virtual_config.window_pos,
        Some((120, 80))
    );
    assert_eq!(
        engine.config.accounts[0].virtual_config.window_size,
        Some((1280, 720))
    );
    assert!(engine.pending_layout_save_due.is_some());
    let on_disk_before = LauncherConfig::load_or_default(&dir).unwrap();
    assert_ne!(
        on_disk_before.accounts[0].virtual_config.window_pos,
        Some((120, 80))
    );
    engine.pending_layout_save_due = Some(Instant::now() - Duration::from_millis(10));
    let _ = engine.poll_events_with_visibility(false);
    assert!(engine.pending_layout_save_due.is_none());
    let on_disk_after = LauncherConfig::load_or_default(&dir).unwrap();
    assert_eq!(
        on_disk_after.accounts[0].virtual_config.window_pos,
        Some((120, 80))
    );

    let t4 = Telemetry {
        focused: false,
        gpu_draw_skipped: true,
        ..t3
    };
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Telemetry(t4.clone()),
    })
    .unwrap();
    assert!(engine.poll_events_with_visibility(false));

    let t5 = Telemetry {
        fps: 59.7,
        frame_count: 181,
        ..t4
    };
    tx.send(SessionEvent {
        account_id: acc_id.clone(),
        event: HostEvent::Telemetry(t5.clone()),
    })
    .unwrap();
    assert!(!engine.poll_events_with_visibility(true));

    let t6 = Telemetry {
        fps: 58.1,
        frame_count: 241,
        ..t5
    };
    tx.send(SessionEvent {
        account_id: acc_id,
        event: HostEvent::Telemetry(t6),
    })
    .unwrap();
    assert!(engine.poll_events_with_visibility(true));
}

#[test]
fn wrapper_mismatch_blocks_unwrapped_reuse_and_snapshot_uses_cached_fs_probes() {
    let dir = TestDir::new("wrapper-cache");
    let fake_host = dir.join("pol.exe");
    std::fs::write(&fake_host, b"MZ-FAKE-HOST").unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), fake_host);
    seed_starter_workspace(&mut engine.config);
    let acc_id = engine.config.accounts[0].id.clone();
    let inst_id = engine.config.accounts[0].install_id.clone();
    let fake_ffxi = dir.join("ffxi");
    let fake_pol = dir.join("pol");
    std::fs::create_dir_all(&fake_ffxi).unwrap();
    std::fs::create_dir_all(&fake_pol).unwrap();
    if let Some(inst) = engine
        .config
        .installations
        .iter_mut()
        .find(|i| i.id == inst_id)
    {
        inst.ffxi_dir = fake_ffxi.to_string_lossy().into_owned();
        inst.pol_dir = fake_pol.to_string_lossy().into_owned();
        inst.wrapper = GraphicsWrapper::DgVoodoo2;
    }
    engine.refresh_fs_probe_cache();

    engine.maybe_park_warm_standby_for_install(&inst_id);
    assert!(!engine.sessions.get(&acc_id).is_some_and(|s| s.parked));

    {
        let sess = engine.sessions.entry(acc_id.clone()).or_default();
        sess.signed_in = true;
        sess.lamp = AccountLamp::SignedIn;
        sess.host_wrapper = GraphicsWrapper::Native;
    }
    engine.launch_index(0);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Error);
    assert_eq!(
        engine.sessions[&acc_id].status_text,
        "Install dgVoodoo2 in Settings -> Graphics"
    );

    assert!(!engine.snapshot().dgvoodoo_installed);
    let dg_dir = graphics::dgvoodoo_dir(&dir);
    std::fs::create_dir_all(&dg_dir).unwrap();
    std::fs::write(dg_dir.join("D3D8.dll"), b"MZ-DG").unwrap();
    std::fs::write(dg_dir.join("dgVoodoo.conf"), b"[DirectX]\nVRAM = 1024\n").unwrap();
    std::fs::write(dg_dir.join("pol.exe"), b"MZ-FAKE-HOST").unwrap();
    assert!(!engine.snapshot().dgvoodoo_installed);
    engine.refresh_fs_probe_cache();
    assert!(engine.snapshot().dgvoodoo_installed);

    let inst = engine
        .config
        .installations
        .iter()
        .find(|i| i.id == inst_id)
        .cloned()
        .unwrap();
    let resolved = engine.resolve_wrapper_host(&inst).expect("wrapper host");
    assert_eq!(resolved.as_deref(), Some(dg_dir.join("pol.exe").as_path()));

    if let Some(i) = engine
        .config
        .installations
        .iter_mut()
        .find(|i| i.id == inst_id)
    {
        i.wrapper = GraphicsWrapper::XIris;
    }
    engine.launch_index(0);
    assert_eq!(engine.sessions[&acc_id].lamp, AccountLamp::Error);
    assert_eq!(
        engine.sessions[&acc_id].status_text,
        "Install XIris in Settings -> Graphics"
    );
    assert!(!engine.snapshot().xiris_installed);
    let xi_dir = graphics::xiris_dir(&dir);
    std::fs::create_dir_all(&xi_dir).unwrap();
    std::fs::write(xi_dir.join("d3d8.dll"), b"MZ-XIRIS").unwrap();
    std::fs::write(xi_dir.join("xiris-helper.exe"), b"MZ-HELPER").unwrap();
    std::fs::write(xi_dir.join("pol.exe"), b"MZ-FAKE-HOST").unwrap();
    std::fs::write(
        xi_dir.join("xiris-manifest.json"),
        r#"{"version":"v1.0.3","asset_name":"XIris-1.0.3.zip","files":[]}"#,
    )
    .unwrap();
    assert!(!engine.snapshot().xiris_installed);
    engine.refresh_fs_probe_cache();
    let snap = engine.snapshot();
    assert!(snap.xiris_installed);
    assert_eq!(snap.xiris_version.as_deref(), Some("v1.0.3"));
    let inst_xiris = engine
        .config
        .installations
        .iter()
        .find(|i| i.id == inst_id)
        .cloned()
        .unwrap();
    let resolved_xi = engine.resolve_wrapper_host(&inst_xiris).expect("xiris host");
    assert_eq!(
        resolved_xi.as_deref(),
        Some(xi_dir.join("pol.exe").as_path())
    );
}

#[test]
fn heal_windows_legacy_dxvk_migrates_early_1_3_0_without_user_deleting_files() {
    let root = TestDir::new("heal-130");
    let v1_data = root.join("Data");
    let v1_dg = root.join("Runtime").join("dgvoodoo").join("2.87.6");
    std::fs::create_dir_all(&v1_data).unwrap();
    std::fs::create_dir_all(&v1_dg).unwrap();
    std::fs::write(v1_data.join("settings.json"), r#"{"dgvoodoo": true}"#).unwrap();
    let mut fake_pe = vec![0u8; 128];
    fake_pe[0..2].copy_from_slice(b"MZ");
    fake_pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    fake_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    std::fs::write(v1_dg.join("D3D8.dll"), &fake_pe).unwrap();
    std::fs::write(
        v1_dg.join("dgVoodoo.conf"),
        "[DirectX]\nVRAM = 1024\nFastVideoMemoryAccess = true\n",
    )
    .unwrap();
    let fake_host = root.join("runtime").join("pol.exe");
    std::fs::create_dir_all(fake_host.parent().unwrap()).unwrap();
    std::fs::write(&fake_host, b"MZ-HOST").unwrap();

    let logs = LogRing::new(64);
    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    cfg.installations[0].wrapper = GraphicsWrapper::DxvkD3d8;
    cfg.accounts[1].id = "cv1-alt".into();
    cfg.accounts[1].eco = EcoMode::default_zero_gpu();
    cfg.accounts[1].block_unfocused_pad = true;

    let (changed_untrusted, auto_untrusted) =
        heal_windows_legacy_dxvk_config(&mut cfg, &root, &fake_host, Some(&v1_data), &logs);
    assert!(changed_untrusted);
    assert!(auto_untrusted);
    assert!(!graphics::dgvoodoo_installed(&graphics::dgvoodoo_dir(&root)));

    let staged_dg = graphics::dgvoodoo_dir(&root);
    std::fs::create_dir_all(&staged_dg).unwrap();
    std::fs::write(staged_dg.join("D3D8.dll"), &fake_pe).unwrap();
    std::fs::write(staged_dg.join("pol.exe"), b"MZ-HOST").unwrap();
    std::fs::write(staged_dg.join("dgVoodoo.conf"), "[DirectX]\nVRAM = 1024\n").unwrap();
    cfg.installations[0].wrapper = GraphicsWrapper::DxvkD3d8;
    cfg.accounts[1].eco = EcoMode::default_zero_gpu();
    cfg.accounts[1].block_unfocused_pad = true;
    let (changed, auto_install) =
        heal_windows_legacy_dxvk_config(&mut cfg, &root, &fake_host, Some(&v1_data), &logs);
    assert!(changed);
    assert!(!auto_install);
    assert_eq!(cfg.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);
    assert_eq!(cfg.accounts[1].eco, EcoMode::Full);
    assert!(!cfg.accounts[1].block_unfocused_pad);
    assert!(graphics::dgvoodoo_installed(&graphics::dgvoodoo_dir(&root)));

    cfg.accounts[1].eco = EcoMode::default_zero_gpu();
    let (changed_again, auto_again) =
        heal_windows_legacy_dxvk_config(&mut cfg, &root, &fake_host, Some(&v1_data), &logs);
    assert!(!changed_again);
    assert!(!auto_again);
    assert_eq!(cfg.accounts[1].eco, EcoMode::default_zero_gpu());

    let root_b = root.join("case-b");
    std::fs::create_dir_all(&root_b).unwrap();
    cfg.installations[0].wrapper = GraphicsWrapper::DxvkD3d8;
    let (changed_b, auto_b) =
        heal_windows_legacy_dxvk_config(&mut cfg, &root_b, &fake_host, None, &logs);
    assert!(changed_b);
    assert!(auto_b);
    assert_eq!(cfg.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);

    let v1_off = root.join("v1-off").join("Data");
    std::fs::create_dir_all(&v1_off).unwrap();
    std::fs::write(
        v1_off.join("settings.json"),
        "\u{feff}{\"dgvoodoo\": false}",
    )
    .unwrap();
    cfg.installations[0].wrapper = GraphicsWrapper::DxvkD3d8;
    let (changed_c, auto_c) =
        heal_windows_legacy_dxvk_config(&mut cfg, &root_b, &fake_host, Some(&v1_off), &logs);
    assert!(changed_c);
    assert!(!auto_c);
    assert_eq!(cfg.installations[0].wrapper, GraphicsWrapper::Native);
}

