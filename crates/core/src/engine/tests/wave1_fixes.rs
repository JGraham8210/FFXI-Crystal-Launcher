use super::*;
use crate::engine::{CopySettingsScope, PadPreset};
use crate::hook_manager::{HookItemKind, HookManagerTool};
use crystal_ipc::{
    AssetPoolSize, EcoMode, EcoPolicy, GraphicsWrapper, HookLayer, HostCommand, NativeFpsMode,
};
use std::sync::mpsc;

#[test]
fn global_ffxi_dwords_apply_to_all_copy_from_and_clear_overrides() {
    let dir = TestDir::new("wave1-global-dwords");
    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));
    // Set global defaults (2560x1440, 0003=4096 mirrors 0004, sound off 0007=0).
    engine.dispatch(EngineAction::SetGlobalDwords(vec![
        ("0001".into(), 2560),
        ("0002".into(), 1440),
        ("0003".into(), 4096),
    ]));
    engine.dispatch(EngineAction::SetGlobalDword {
        key: "0007".into(),
        value: 0,
    });
    engine.dispatch(EngineAction::SetLowVaCompat(true));

    // Seed starter accounts have explicit 0001/0002 in virtual_config; clear overrides on account 0.
    engine.dispatch(EngineAction::ClearAccountDwordOverride {
        idx: 0,
        keys: vec!["0001".into(), "0002".into(), "0003".into(), "0007".into()],
    });
    let snap = engine.snapshot();
    assert!(snap.low_va_compat);
    assert_eq!(snap.default_ffxi_dwords.get("0001"), Some(&2560));
    assert_eq!(snap.default_ffxi_dwords.get("0004"), Some(&4096));
    assert_eq!(snap.accounts[0].resolution, (2560, 1440));
    assert!(!snap.accounts[0].sound_enabled);
    assert_eq!(snap.accounts[0].effective_dwords.get("0004"), Some(&4096));

    // ToggleAccountSound reads effective_dwords (currently 0) and flips it to 1!
    engine.dispatch(EngineAction::ToggleAccountSound(0));
    assert!(engine.snapshot().accounts[0].sound_enabled);

    // Customize account 0 graphics/sound/controller and ApplyAccountSettingsToAll.
    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 3440,
        height: 1440,
    });
    engine.dispatch(EngineAction::ToggleAccountMuteBg(0));
    engine.dispatch(EngineAction::ApplyPadPreset {
        idx: 0,
        preset: PadPreset::SteamDeck,
    });
    engine.dispatch(EngineAction::ApplyAccountSettingsToAll {
        source_idx: 0,
        scope: CopySettingsScope::All,
    });
    let after_all = engine.snapshot();
    assert_eq!(after_all.default_ffxi_dwords.get("0001"), Some(&3440));
    assert_eq!(after_all.accounts[0].resolution, (3440, 1440));
    assert_eq!(after_all.accounts[1].resolution, (3440, 1440));
    assert_eq!(after_all.accounts[0].overrides.custom_graphics_override_count, 0);
    assert_eq!(after_all.accounts[1].overrides.custom_graphics_override_count, 0);
    assert_eq!(after_all.accounts[1].mute_in_background, after_all.accounts[0].mute_in_background);
    assert_eq!(after_all.accounts[1].pad_flags, after_all.accounts[0].pad_flags);

    // CopyAccountSettingsFrom copies per-account overrides without altering global defaults.
    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 1600,
        height: 900,
    });
    engine.dispatch(EngineAction::CopyAccountSettingsFrom {
        target_idx: 1,
        source_idx: 0,
        scope: CopySettingsScope::Graphics,
    });
    let after_copy = engine.snapshot();
    assert_eq!(after_copy.default_ffxi_dwords.get("0001"), Some(&3440));
    assert_eq!(after_copy.accounts[1].resolution, (1600, 900));
    assert!(after_copy.accounts[1].overrides.custom_graphics_override_count >= 2);

    // ResetGlobalGraphicsDefaults / ResetGlobalSoundDefaults restore stock managed defaults.
    engine.dispatch(EngineAction::ResetGlobalGraphicsDefaults);
    engine.dispatch(EngineAction::ResetGlobalSoundDefaults);
    let after_reset = engine.snapshot();
    assert_eq!(after_reset.default_ffxi_dwords.get("0001"), Some(&1920));
    assert_eq!(after_reset.default_ffxi_dwords.get("0007"), Some(&1));

    // ApplyEcoToAll unifies EcoMode across all accounts.
    let eco = EcoMode::ZeroGpu { target_fps: 10 };
    engine.dispatch(EngineAction::ApplyEcoToAll(eco));
    let after_eco = engine.snapshot();
    assert!(after_eco.accounts.iter().all(|a| a.eco == eco));
}

#[test]
fn account_override_diagnostics_detects_conflicts_and_syncs_windower_profile() {
    let dir = TestDir::new("wave1-override-diags");
    let wdir = dir.join("Windower4");
    std::fs::create_dir_all(&wdir).unwrap();
    std::fs::write(wdir.join("Hook.dll"), b"MZ").unwrap();
    std::fs::write(
        wdir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <autoload />
  <profile name="">
    <width>1280</width>
    <height>720</height>
    <windowmode>Windowed</windowmode>
    <uiscale>1.5</uiscale>
  </profile>
</settings>"#,
    )
    .unwrap();

    // Seed dgVoodoo2 with forced resolution.
    let dg_dir = crate::graphics::dgvoodoo_dir(dir.path());
    std::fs::create_dir_all(&dg_dir).unwrap();
    std::fs::write(dg_dir.join("D3D8.dll"), b"MZ").unwrap();
    std::fs::write(dg_dir.join("pol.exe"), b"MZ").unwrap();
    std::fs::write(
        dg_dir.join("dgVoodoo.conf"),
        "[DirectX]\nResolution = 2560x1440\n",
    )
    .unwrap();

    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    // Give installs 0 & 1 real temp directories on disk so Engine::new doesn't rebind them to local installs.
    let fake_ffxi = dir.join("ffxi-test");
    let fake_pol = dir.join("pol-test");
    let fake_ffxi2 = dir.join("ffxi-test-2");
    let fake_pol2 = dir.join("pol-test-2");
    std::fs::create_dir_all(&fake_ffxi).unwrap();
    std::fs::create_dir_all(&fake_pol).unwrap();
    std::fs::create_dir_all(&fake_ffxi2).unwrap();
    std::fs::create_dir_all(&fake_pol2).unwrap();
    std::fs::write(fake_ffxi.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(fake_pol.join("polcore.dll"), b"MZ").unwrap();
    std::fs::write(fake_ffxi2.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(fake_pol2.join("polcore.dll"), b"MZ").unwrap();
    cfg.installations[0].ffxi_dir = fake_ffxi.to_string_lossy().into_owned();
    cfg.installations[0].pol_dir = fake_pol.to_string_lossy().into_owned();
    cfg.installations[1].ffxi_dir = fake_ffxi2.to_string_lossy().into_owned();
    cfg.installations[1].pol_dir = fake_pol2.to_string_lossy().into_owned();
    cfg.settings.windower_path = Some(wdir.join("Hook.dll").to_string_lossy().into_owned());
    cfg.settings.restore_window_size = true;
    cfg.settings.mute_bg_boxes = true;
    cfg.settings.native_fps = NativeFpsMode::Fps60SafeCutscenes;
    cfg.settings.eco_policy.foreground_fps_cap = Some(144);
    cfg.installations[0].wrapper = GraphicsWrapper::DgVoodoo2;
    cfg.installations[1].wrapper = GraphicsWrapper::XIris;
    cfg.accounts[0].hook = HookLayer::Windower4;
    cfg.accounts[0].mute_in_background = false;
    cfg.accounts[0].virtual_config.window_size = Some((1600, 900));
    cfg.accounts[0].virtual_config.dwords.insert("0001".into(), 1920);
    cfg.accounts[0].virtual_config.dwords.insert("0002".into(), 1080);
    cfg.accounts[0].virtual_config.dwords.insert("0034".into(), 3);
    cfg.accounts[1].install_id = cfg.installations[1].id.clone();
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));
    let snap = engine.snapshot();
    let d0 = &snap.accounts[0].overrides;
    assert_eq!(d0.windower_overrides_res, Some((1280, 720, "Default".into())));
    assert_eq!(
        d0.windower_overrides_mode,
        Some(("Windowed".into(), "Default".into()))
    );
    assert!(
        d0.windower_controls_menu_scale
            .as_ref()
            .is_some_and(|(s, name)| (*s - 1.5).abs() < 0.01 && name == "Default")
    );
    assert_eq!(d0.dgvoodoo_forced_resolution.as_deref(), Some("2560x1440"));
    assert_eq!(d0.saved_window_size_override, Some((1600, 900)));
    assert!(!d0.xiris_bypasses_crystal_gfx);
    assert!(d0.native_fps_clamps_fg_cap);
    assert!(d0.global_mute_forces_bg_mute);

    // Account 1 on XIris sets xiris_bypasses_crystal_gfx.
    assert!(snap.accounts[1].overrides.xiris_bypasses_crystal_gfx);

    // 1-click SyncCrystalDisplayToWindowerProfile eliminates both res & mode conflicts!
    engine.dispatch(EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx: 0 });
    let snap2 = engine.snapshot();
    assert_eq!(snap2.accounts[0].overrides.windower_overrides_res, None);
    assert_eq!(snap2.accounts[0].overrides.windower_overrides_mode, None);

    // Fps30 clamps 60 cap; Off does not clamp 144 cap.
    engine.dispatch(EngineAction::SetNativeFps(NativeFpsMode::Fps30));
    engine.dispatch(EngineAction::SetEcoPolicy(EcoPolicy {
        foreground_fps_cap: Some(60),
        ..EcoPolicy::default()
    }));
    assert!(engine.snapshot().accounts[0].overrides.native_fps_clamps_fg_cap);
    engine.dispatch(EngineAction::SetNativeFps(NativeFpsMode::Off));
    assert!(!engine.snapshot().accounts[0].overrides.native_fps_clamps_fg_cap);
}

#[test]
fn controller_defaults_pad_preset_bit4_and_live_pad_block_toggle() {
    // All starter accounts (including Account #1) default block_unfocused_pad = true.
    let acc1 = starter_profile(
        "box-1".into(),
        "Box 1".into(),
        "retail-us".into(),
        ServerTarget::Retail { region: Region::Us },
        HookLayer::Windower4,
        EcoMode::Full,
        0,
    );
    let acc2 = starter_profile(
        "box-2".into(),
        "Box 2".into(),
        "retail-us".into(),
        ServerTarget::Retail { region: Region::Us },
        HookLayer::Windower4,
        EcoMode::Full,
        1,
    );
    assert!(acc1.block_unfocused_pad);
    assert!(acc2.block_unfocused_pad);
    // Presets leave bit 4 (background controller) = 0.
    assert_eq!(PadPreset::XInputDefault.pad_mode_string(), "1,1,1,1,0,1");
    assert_eq!(PadPreset::SteamDeck.pad_mode_string(), "1,0,1,1,0,1");

    let dir = TestDir::new("wave1-pad-block-live");
    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    cfg.accounts[0].mute_in_background = true;
    cfg.accounts[0].block_unfocused_pad = true;
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));

    // ResetAccountSoundDefaults must NOT clobber mute_in_background.
    engine.dispatch(EngineAction::ResetAccountSoundDefaults(0));
    assert!(engine.snapshot().accounts[0].mute_in_background);

    // Attach a mock host to verify ToggleAccountPadBlock sends HostCommand::SetBlockUnfocusedPad live!
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x61u8; 32];
    let hex = crystal_ipc::encode_token_hex(&token);
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let host = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        crystal_ipc::accept_server_handshake(&mut s, &token).unwrap();
        let cmd: HostCommand = crystal_ipc::read_frame(&mut s).unwrap().unwrap();
        let _ = cmd_tx.send(cmd);
    });
    let acc_id = engine.config.accounts[0].id.clone();
    let acc_name = engine.config.accounts[0].name.clone();
    reattach_mock(&engine, &acc_id, &acc_name, port, &hex);

    engine.dispatch(EngineAction::ToggleAccountPadBlock(0));
    assert!(!engine.snapshot().accounts[0].block_unfocused_pad);
    let received = cmd_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        received,
        HostCommand::SetBlockUnfocusedPad { enabled: false }
    ));
    host.join().unwrap();

    // SetHotkeyCaptureSuspended does not panic and leaves snapshot intact.
    engine.dispatch(EngineAction::SetHotkeyCaptureSuspended(true));
    engine.dispatch(EngineAction::SetHotkeyCaptureSuspended(false));
}

#[test]
fn windower_hook_manager_actions_and_xiris_fps_sync_work_cleanly() {
    let dir = TestDir::new("wave1-hm-xiris-sync");
    let wdir = dir.join("Windower4");
    std::fs::create_dir_all(wdir.join("plugins")).unwrap();
    std::fs::create_dir_all(wdir.join("addons/Distance")).unwrap();
    std::fs::create_dir_all(wdir.join("addons/GearSwap")).unwrap();
    std::fs::create_dir_all(wdir.join("addons/Send")).unwrap();
    std::fs::create_dir_all(wdir.join("scripts")).unwrap();
    std::fs::write(wdir.join("Hook.dll"), b"MZ").unwrap();
    std::fs::write(wdir.join("plugins/LuaCore.dll"), b"MZ").unwrap();
    std::fs::write(wdir.join("plugins/Timers.dll"), b"MZ").unwrap();
    std::fs::write(wdir.join("addons/Distance/Distance.lua"), "_addon.name='Distance'").unwrap();
    std::fs::write(wdir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    std::fs::write(wdir.join("addons/Send/Send.lua"), "_addon.name='Send'").unwrap();
    std::fs::write(
        wdir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <autoload>
    <plugin>LuaCore</plugin>
    <plugin>Timers</plugin>
    <addon>Distance</addon>
    <addon>GearSwap</addon>
    <addon>Send</addon>
  </autoload>
  <profile name="" />
</settings>"#,
    )
    .unwrap();
    std::fs::write(wdir.join("scripts/init.txt"), "lua load GearSwap\n").unwrap();

    // Seed managed XIris directory.
    let xdir = crate::graphics::xiris_dir(dir.path());
    std::fs::create_dir_all(&xdir).unwrap();
    std::fs::write(xdir.join("d3d8.dll"), b"MZ").unwrap();
    std::fs::write(xdir.join("xiris-helper.exe"), b"MZ").unwrap();
    std::fs::write(xdir.join("xiris.ini"), "[native]\nfps_limit = 90\n").unwrap();

    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    // Give install 0 a real temp directory on disk so Engine::new doesn't rebind it to a local install.
    let fake_ffxi = dir.join("ffxi-test");
    let fake_pol = dir.join("pol-test");
    std::fs::create_dir_all(&fake_ffxi).unwrap();
    std::fs::create_dir_all(&fake_pol).unwrap();
    std::fs::write(fake_ffxi.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(fake_pol.join("polcore.dll"), b"MZ").unwrap();
    cfg.installations[0].ffxi_dir = fake_ffxi.to_string_lossy().into_owned();
    cfg.installations[0].pol_dir = fake_pol.to_string_lossy().into_owned();
    cfg.settings.windower_path = Some(wdir.join("Hook.dll").to_string_lossy().into_owned());
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));
    let snap0 = engine.snapshot();
    assert_eq!(snap0.hook_manager.windower_init_txt_count, 1);
    assert_eq!(snap0.hook_manager.windower_overlap_count, 1);

    // ReorderHookItem moves Send ahead of Distance, skipping via_init_txt overlap GearSwap.
    engine.dispatch(EngineAction::ReorderHookItem {
        tool: HookManagerTool::Windower4,
        kind: HookItemKind::Addon,
        name: "Send".into(),
        move_up: true,
    });
    let snap_reordered = engine.snapshot();
    assert_eq!(
        snap_reordered
            .hook_manager
            .windower_items
            .iter()
            .find(|i| i.id == "send")
            .unwrap()
            .autoload_order,
        Some(1)
    );
    assert_eq!(
        snap_reordered
            .hook_manager
            .windower_items
            .iter()
            .find(|i| i.id == "distance")
            .unwrap()
            .autoload_order,
        Some(3)
    );

    // CleanWindowerInitDuplicates removes GearSwap from <autoload> while keeping LuaCore + Send.
    engine.dispatch(EngineAction::CleanWindowerInitDuplicates);
    let snap_cleaned = engine.snapshot();
    assert_eq!(snap_cleaned.hook_manager.windower_overlap_count, 0);

    // SetWindowerPreferInitTxt persists and surfaces on AppSnapshot.
    engine.dispatch(EngineAction::SetWindowerPreferInitTxt(true));
    assert!(engine.snapshot().windower_prefer_init_txt);

    // SetEcoPolicy with None leaves existing xiris.ini fps_limit = 90 untouched.
    engine.dispatch(EngineAction::SetEcoPolicy(EcoPolicy {
        foreground_fps_cap: None,
        ..EcoPolicy::default()
    }));
    assert!(std::fs::read_to_string(xdir.join("xiris.ini")).unwrap().contains("fps_limit = 90"));

    // Explicit foreground cap + eco mode sync into xiris.ini.
    engine.dispatch(EngineAction::SetEcoPolicy(EcoPolicy {
        foreground_fps_cap: Some(120),
        ..EcoPolicy::default()
    }));
    engine.dispatch(EngineAction::SetAccountEco {
        idx: 0,
        mode: EcoMode::EcoFps { target_fps: 15 },
    });
    let xini = std::fs::read_to_string(xdir.join("xiris.ini")).unwrap();
    assert!(xini.contains("fps_limit = 120"));
    assert!(xini.contains("fps_background = 15"));
}

#[test]
fn sync_windower_display_normalizes_default_profile_name_to_empty_tag() {
    let dir = TestDir::new("wave1-windower-default-norm");
    let wdir = dir.join("Windower4");
    std::fs::create_dir_all(&wdir).unwrap();
    std::fs::write(wdir.join("Hook.dll"), b"MZ").unwrap();
    std::fs::write(
        wdir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <autoload />
  <profile name="">
    <width>1280</width>
    <height>720</height>
    <windowmode>Windowed</windowmode>
  </profile>
</settings>"#,
    )
    .unwrap();

    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    let fake_ffxi = dir.join("ffxi-test");
    let fake_pol = dir.join("pol-test");
    std::fs::create_dir_all(&fake_ffxi).unwrap();
    std::fs::create_dir_all(&fake_pol).unwrap();
    std::fs::write(fake_ffxi.join("FFXiMain.dll"), b"MZ").unwrap();
    std::fs::write(fake_pol.join("polcore.dll"), b"MZ").unwrap();
    cfg.installations[0].ffxi_dir = fake_ffxi.to_string_lossy().into_owned();
    cfg.installations[0].pol_dir = fake_pol.to_string_lossy().into_owned();
    cfg.settings.windower_path = Some(wdir.join("Hook.dll").to_string_lossy().into_owned());
    cfg.accounts[0].hook = HookLayer::Windower4;
    cfg.accounts[0].windower_profile = Some("Default".into());
    cfg.accounts[0].virtual_config.dwords.insert("0001".into(), 2560);
    cfg.accounts[0].virtual_config.dwords.insert("0002".into(), 1440);
    cfg.accounts[0].virtual_config.dwords.insert("0034".into(), 3);
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));
    let before = engine.snapshot();
    assert_eq!(
        before.accounts[0].overrides.windower_overrides_res,
        Some((1280, 720, "Default".into()))
    );
    assert_eq!(
        before.accounts[0].overrides.windower_overrides_mode,
        Some(("Windowed".into(), "Default".into()))
    );

    engine.dispatch(EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx: 0 });

    let xml = std::fs::read_to_string(wdir.join("settings.xml")).unwrap();
    assert!(
        !xml.contains("name=\"Default\""),
        "must update <profile name=\"\"> instead of creating bogus <profile name=\"Default\">: {xml}"
    );
    assert!(xml.contains("<width>2560</width>"));
    assert!(xml.contains("<height>1440</height>"));
    assert!(xml.contains("<windowmode>Borderless</windowmode>"));

    let after = engine.snapshot();
    assert_eq!(after.accounts[0].overrides.windower_overrides_res, None);
    assert_eq!(after.accounts[0].overrides.windower_overrides_mode, None);
}

#[test]
fn graphics_scope_apply_to_all_and_copy_from_sync_asset_pool() {
    let dir = TestDir::new("wave1-gfx-asset-pool-sync");
    let mut cfg = LauncherConfig::default();
    seed_starter_workspace(&mut cfg);
    cfg.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), dir.join("missing-pol.exe"));
    // Start with global Stock; override account 0 to Mb512.
    engine.dispatch(EngineAction::SetAccountAssetPool {
        idx: 0,
        pool: Some(AssetPoolSize::Mb512),
    });
    assert_eq!(engine.snapshot().settings.asset_pool, AssetPoolSize::Stock);
    assert_eq!(engine.snapshot().accounts[0].asset_pool, Some(AssetPoolSize::Mb512));
    assert_eq!(engine.snapshot().accounts[1].asset_pool, None);

    // CopyAccountSettingsFrom (Graphics) copies asset_pool to target without altering global.
    engine.dispatch(EngineAction::CopyAccountSettingsFrom {
        target_idx: 1,
        source_idx: 0,
        scope: CopySettingsScope::Graphics,
    });
    let after_copy = engine.snapshot();
    assert_eq!(after_copy.settings.asset_pool, AssetPoolSize::Stock);
    assert_eq!(after_copy.accounts[1].asset_pool, Some(AssetPoolSize::Mb512));
    assert_eq!(after_copy.accounts[1].effective_asset_pool, AssetPoolSize::Mb512);

    // Change account 0 to Gb1 and ApplyAccountSettingsToAll (Graphics): promotes global & clears per-account overrides.
    engine.dispatch(EngineAction::SetAccountAssetPool {
        idx: 0,
        pool: Some(AssetPoolSize::Gb1),
    });
    engine.dispatch(EngineAction::ApplyAccountSettingsToAll {
        source_idx: 0,
        scope: CopySettingsScope::Graphics,
    });
    let after_all = engine.snapshot();
    assert_eq!(after_all.settings.asset_pool, AssetPoolSize::Gb1);
    assert_eq!(after_all.accounts[0].asset_pool, None);
    assert_eq!(after_all.accounts[1].asset_pool, None);
    assert_eq!(after_all.accounts[0].effective_asset_pool, AssetPoolSize::Gb1);
    assert_eq!(after_all.accounts[1].effective_asset_pool, AssetPoolSize::Gb1);

    // Override account 1 to Mb384, then copy from account 0 (inheriting global Gb1) -> clears target override back to None.
    engine.dispatch(EngineAction::SetAccountAssetPool {
        idx: 1,
        pool: Some(AssetPoolSize::Mb384),
    });
    engine.dispatch(EngineAction::CopyAccountSettingsFrom {
        target_idx: 1,
        source_idx: 0,
        scope: CopySettingsScope::Graphics,
    });
    let after_copy_clear = engine.snapshot();
    assert_eq!(after_copy_clear.settings.asset_pool, AssetPoolSize::Gb1);
    assert_eq!(after_copy_clear.accounts[1].asset_pool, None);
    assert_eq!(after_copy_clear.accounts[1].effective_asset_pool, AssetPoolSize::Gb1);
}
