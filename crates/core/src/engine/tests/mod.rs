use super::accounts::starter_profile;
use super::import_merge::heal_windows_legacy_dxvk_config;
use super::launch_ops::{
    auto_relaunch_block_reason, network_disconnect_backoff_secs, plan_presign_order,
    reason_indicates_network_disconnect,
};
use super::totp_pacing::claim_fresh_totp_at;
use super::types::TotpClaim;
mod b2_fixes;
mod b5_fixes;
mod migrations;
mod private_lsb;
mod runtime;
mod sweep_r2;
mod totp_pacing;
mod wave1_fixes;

use super::*;
use crate::config::{AccountProfile, Installation};
use crate::discovery::compute_multi_monitor_layout_rects;
use crate::hotkeys::{HotkeyAction, HotkeyEvent, KeyBinding, PadBinding};
use crate::pol::PresenceMode;
use crate::supervisor::ReattachTarget;
use crate::util::TestDir;
use crate::vault::AccountCredentials;
use crystal_ipc::{
    AnisoMode, EcoMode, HostCommand, HostEvent, NativeFpsMode, RuntimeStage, ServerTarget,
    Telemetry, VirtualGameConfig,
};
use std::path::Path;
use std::time::Duration;

pub(super) fn seed_starter_workspace(config: &mut LauncherConfig) {
    config.installations = vec![
        Installation {
            id: "retail-us".into(),
            name: "PlayOnline US (Retail)".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI".into(),
            pol_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        },
        Installation {
            id: "lsb-private".into(),
            name: "LandSandBoat (Private)".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Games\FFXI-LSB".into(),
            pol_dir: r"C:\Games\FFXI-LSB\PlayOnlineViewer".into(),
            patch_locked: true,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        },
    ];
    let mut main = starter_profile(
        "main".into(),
        "Main".into(),
        "retail-us".into(),
        ServerTarget::Retail { region: Region::Us },
        HookLayer::Windower4,
        EcoMode::Full,
        1,
    );
    main.pol_id = "ABCD1234".into();
    let mut alt = starter_profile(
        "alt-1".into(),
        "Support Box".into(),
        "retail-us".into(),
        ServerTarget::Retail { region: Region::Us },
        HookLayer::Windower4,
        EcoMode::default_zero_gpu(),
        2,
    );
    alt.pol_id = "EFGH5678".into();
    alt.mute_in_background = false;
    let mut priv_acc = starter_profile(
        "lsb-1".into(),
        "Private Server".into(),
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
        EcoMode::default_ghost(),
        3,
    );
    priv_acc.mute_in_background = false;
    config.accounts = vec![main, alt, priv_acc];
}

pub(super) fn new_seeded_for_test(dir: &Path) -> Engine {
    let mut engine = Engine::new(dir.to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    seed_starter_workspace(&mut engine.config);
    engine.save_config();
    engine.refresh_fs_probe_cache();
    engine
}

pub(super) fn make_creds(
    se_id: &str,
    se_password: &str,
    pol_password: &str,
    totp: Option<&str>,
) -> AccountCredentials {
    AccountCredentials {
        se_id: se_id.into(),
        se_password: se_password.into(),
        pol_password: pol_password.into(),
        totp_secret: totp.map(str::to_string),
        lsb_username: String::new(),
        lsb_password: String::new(),
    }
}

pub(super) fn reattach_mock(engine: &Engine, account_id: &str, display_name: &str, port: u16, token_hex: &str) {
    engine
        .supervisor
        .reattach(ReattachTarget {
            account_id: account_id.into(),
            display_name,
            reattach_port: port,
            token_hex,
            expected_pid: 0,
            expected_start_time: 0,
            install: None,
            bootstrapped_with_ashita: false,
            host_wrapper: GraphicsWrapper::default(),
        })
        .unwrap();
}

#[test]
fn fresh_install_starts_empty_and_unreadable_config_is_preserved() {
    let dir = TestDir::new("fresh");
    let engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let snap = engine.snapshot();
    assert!(
        snap.accounts.is_empty(),
        "fresh workspace should start empty for onboarding"
    );
    assert!(!snap.can_undo_layout);

    // Corrupt crystal.toml must never be clobbered by subsequent settings actions.
    let corrupt = "this = [not valid toml";
    std::fs::write(dir.join("crystal.toml"), corrupt).unwrap();
    let mut broken = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    assert!(broken.config_load_error.is_some());
    broken.dispatch(EngineAction::ToggleTheme);
    assert_eq!(
        std::fs::read_to_string(dir.join("crystal.toml")).unwrap(),
        corrupt
    );
}

#[test]
fn layout_undo_companions_game_settings_and_dgvoodoo_gating() {
    let dir = TestDir::new("features");
    let mut engine = new_seeded_for_test(&dir);

    // 1. Layout preset captures undo and RestorePreviousLayout reverts it.
    engine.dispatch(EngineAction::SetAccountWindowRect {
        idx: 0,
        x: 123,
        y: 456,
        width: 1920,
        height: 1080,
        resize_live: false,
    });
    assert!(!engine.snapshot().can_undo_layout);
    engine.dispatch(EngineAction::SetLayoutPreset("main_large".into()));
    assert!(engine.snapshot().can_undo_layout);
    assert_ne!(engine.snapshot().accounts[0].window_pos, Some((123, 456)));
    engine.dispatch(EngineAction::RestorePreviousLayout);
    assert!(!engine.snapshot().can_undo_layout);
    assert_eq!(engine.snapshot().accounts[0].window_pos, Some((123, 456)));

    // 2. Game settings snapshot save & restore preserves resolution and graphics keys.
    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 2560,
        height: 1440,
    });
    engine.dispatch(EngineAction::SaveGameSettingsBackup(0));
    let backup_id = engine.snapshot().game_settings_backups[0].id.clone();
    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 800,
        height: 600,
    });
    engine.dispatch(EngineAction::RestoreGameSettingsBackup {
        account_idx: 0,
        backup_id,
    });
    assert_eq!(engine.snapshot().accounts[0].resolution, (2560, 1440));

    // 3. Companion program management.
    let tool = std::env::current_exe().unwrap();
    engine.dispatch(EngineAction::ToggleLaunchCompanions);
    engine.dispatch(EngineAction::AddCompanionProgram(tool.clone()));
    engine.dispatch(EngineAction::SaveCompanionArguments {
        path: tool.clone(),
        arguments: "--minimized".into(),
    });
    assert_eq!(engine.snapshot().settings.companion_programs.len(), 1);
    assert_eq!(
        engine.snapshot().settings.companion_programs[0].arguments,
        "--minimized"
    );
    engine.dispatch(EngineAction::ToggleCompanionProgram(tool.clone()));
    assert!(!engine.snapshot().settings.companion_programs[0].enabled);
    engine.dispatch(EngineAction::RemoveCompanionProgram(tool));
    assert!(engine.snapshot().settings.companion_programs.is_empty());

    // 4. dgVoodoo2 launch gating fails when managed dgVoodoo2 is not installed.
    let inst_id = engine.config.accounts[0].install_id.clone();
    if let Some(inst) = engine
        .config
        .installations
        .iter_mut()
        .find(|i| i.id == inst_id)
    {
        inst.ffxi_dir = dir.join("missing-ffxi").to_string_lossy().into_owned();
        inst.pol_dir = dir.join("missing-pol").to_string_lossy().into_owned();
        inst.wrapper = GraphicsWrapper::DgVoodoo2;
    }
    engine.dispatch(EngineAction::LaunchOne(0));
    assert_eq!(
        engine.snapshot().accounts[0].status_text,
        "Install dgVoodoo2 in Settings -> Graphics"
    );

    // 5. Locked keyring stores session-only credentials without overwriting vault.bin.
    engine.vault.access_error = Some("Keyring locked".into());
    engine.dispatch(EngineAction::SaveAccountCredentials {
        idx: 0,
        creds: make_creds("", "", "temp", None),
    });
    assert!(engine.vault.is_session_only("main"));
    assert!(!dir.join("vault.bin").exists());
}

#[test]
fn engine_dispatches_actions_headlessly_without_ui() {
    let dir = TestDir::new("headless");
    let mut engine = new_seeded_for_test(&dir);

    let s0 = engine.snapshot();
    assert_eq!(s0.accounts.len(), 3);
    assert_eq!(s0.picked_count, 2);
    assert!(!s0.settings.privacy_mode);

    engine.dispatch(EngineAction::TogglePrivacy);
    let s1 = engine.snapshot();
    assert!(s1.settings.privacy_mode);
    assert_eq!(s1.accounts[0].display_name, "Account 1");

    engine.dispatch(EngineAction::CycleAccountEco(0));
    let s2 = engine.snapshot();
    assert!(matches!(s2.accounts[0].eco, EcoMode::EcoFps { .. }));

    engine.dispatch(EngineAction::SetAccountResolution {
        idx: 0,
        width: 1280,
        height: 800,
    });
    engine.dispatch(EngineAction::ApplyPadPreset {
        idx: 0,
        preset: PadPreset::SteamDeck,
    });
    engine.dispatch(EngineAction::TogglePadModeBit { idx: 0, bit: 1 });
    engine.dispatch(EngineAction::CycleAhServer);
    let s3 = engine.snapshot();
    assert_eq!(s3.accounts[0].resolution, (1280, 800));
    assert!(s3.accounts[0].pad_flags[1]);
    assert_eq!(s3.settings.ah_server, "Bahamut");
}

#[test]
fn simultaneous_launch_starts_all_picked_with_zero_delay_and_updates_hook_profiles() {
    let dir = TestDir::new("instant");
    let mut engine = new_seeded_for_test(&dir);
    for inst in &mut engine.config.installations {
        inst.ffxi_dir = dir.join("missing-ffxi").to_string_lossy().into_owned();
        inst.pol_dir = dir.join("missing-pol").to_string_lossy().into_owned();
        engine.install_update_status.insert(
            inst.id.clone(),
            InstallUpdateStatus::UpToDate {
                ffxi_ver: "30261102_0".into(),
                pol_ver: "30261102_0".into(),
            },
        );
    }

    engine.dispatch(EngineAction::SetAccountWindowerProfile {
        idx: 0,
        profile: Some("MainBox".into()),
    });
    engine.dispatch(EngineAction::SetAccountAshitaIni {
        idx: 2,
        ini: Some("retailmain.ini".into()),
    });
    let s0 = engine.snapshot();
    assert_eq!(s0.accounts[0].windower_profile.as_deref(), Some("MainBox"));
    assert_eq!(s0.accounts[2].ashita_ini.as_deref(), Some("retailmain.ini"));

    // Starter workspace has 2 checked accounts: both attempt launch immediately (0 ms delay).
    engine.dispatch(EngineAction::LaunchPicked);
    let s1 = engine.snapshot();
    assert_eq!(s1.accounts[0].lamp, AccountLamp::Error);
    assert_eq!(s1.accounts[1].lamp, AccountLamp::Error);
}

#[test]
fn outdated_retail_install_gates_play_into_autoupdate() {
    let dir = TestDir::new("gate");
    let fake_ffxi = dir.join("ffxi");
    let fake_pol = dir.join("pol");
    let mut engine = new_seeded_for_test(&dir);
    std::fs::create_dir_all(&fake_ffxi).unwrap();
    std::fs::create_dir_all(&fake_pol).unwrap();
    engine.config.settings.backup_before_update = false;
    let inst_id = engine.config.accounts[0].install_id.clone();
    engine.config.accounts[1].install_id = inst_id.clone();
    if let Some(inst) = engine
        .config
        .installations
        .iter_mut()
        .find(|i| i.id == inst_id)
    {
        inst.ffxi_dir = fake_ffxi.to_string_lossy().into_owned();
        inst.pol_dir = fake_pol.to_string_lossy().into_owned();
        inst.patch_locked = false;
    }
    engine.refresh_fs_probe_cache();
    engine.install_update_status.insert(
        inst_id.clone(),
        InstallUpdateStatus::UpdateAvailable {
            pol_local: Some("30250101_0".into()),
            pol_server: "30261102_0".into(),
            pol_needs_update: true,
            ffxi_local: Some("30250101_0".into()),
            ffxi_server: "30261102_0".into(),
            ffxi_needs_update: true,
        },
    );

    assert!(engine.picked_retail_needs_update());
    engine.dispatch(EngineAction::LaunchPicked);
    let s1 = engine.snapshot();
    assert_eq!(s1.accounts[0].lamp, AccountLamp::Working);
    assert_eq!(s1.accounts[0].status_text, "Updating…");
    assert_eq!(s1.accounts[1].lamp, AccountLamp::Working);
    assert_eq!(s1.accounts[1].status_text, "Updating…");
    assert_eq!(
        engine
            .pending_launch_after_update
            .get(&inst_id)
            .map(Vec::as_slice),
        Some(&[0usize, 1usize][..])
    );

    engine.dispatch(EngineAction::CancelUpdateJob);
    let s2 = engine.snapshot();
    assert_eq!(s2.accounts[0].lamp, AccountLamp::Ready);
    assert_eq!(s2.accounts[1].lamp, AccountLamp::Ready);
}

#[test]
fn smart_vault_merge_preserves_existing_secrets_and_layout_actions_persist() {
    let dir = TestDir::new("vault-merge");
    let mut engine = new_seeded_for_test(&dir);

    engine.dispatch(EngineAction::SaveAccountCredentials {
        idx: 0,
        creds: make_creds("hero_se", "se-secret-1", "pol-secret-1", Some("JBSWY3DPEHPK3PXP")),
    });
    engine.dispatch(EngineAction::SaveAccountCredentials {
        idx: 0,
        creds: make_creds("", "", "", Some("KRUGS4ZANFZSAYJA")),
    });

    let saved = engine.vault.get("main").expect("vault entry should exist");
    assert_eq!(saved.pol_password, "pol-secret-1");
    assert_eq!(saved.se_id, "hero_se");
    assert_eq!(saved.se_password, "se-secret-1");
    assert_eq!(saved.totp_secret.as_deref(), Some("KRUGS4ZANFZSAYJA"));

    engine.dispatch(EngineAction::SetAccountWindowRect {
        idx: 0,
        x: 1920,
        y: 0,
        width: 1920,
        height: 1080,
        resize_live: false,
    });
    engine.dispatch(EngineAction::ToggleGlobalHotkeys);
    engine.dispatch(EngineAction::AddStarterRetailAccount);
    engine.dispatch(EngineAction::AddStarterRetailAccount);

    let snap = engine.snapshot();
    assert_eq!(snap.accounts[0].window_pos, Some((1920, 0)));
    assert!(!snap.settings.global_hotkeys);
    assert_eq!(snap.accounts.len(), 5);
    assert_ne!(snap.accounts[3].id, snap.accounts[4].id);
}

#[test]
fn saved_groups_selection_filters_and_range_pick_work_cleanly() {
    let dir = TestDir::new("groups");
    let mut engine = new_seeded_for_test(&dir);

    engine.dispatch(EngineAction::SelectAccountsFilter(
        AccountSelectionFilter::None,
    ));
    assert_eq!(engine.snapshot().picked_count, 0);

    engine.dispatch(EngineAction::SetAccountCheckedRange {
        from: 0,
        to: 1,
        checked: true,
    });
    assert_eq!(engine.snapshot().picked_count, 2);

    engine.dispatch(EngineAction::SaveAccountGroup("Main Duo".into()));
    let s1 = engine.snapshot();
    assert_eq!(s1.groups.len(), 1);
    let grp_id = s1.groups[0].id.clone();

    engine.dispatch(EngineAction::RenameAccountGroup {
        group_id: grp_id.clone(),
        new_name: "Static Duo".into(),
    });
    assert_eq!(engine.snapshot().groups[0].name, "Static Duo");

    engine.dispatch(EngineAction::SelectAccountsFilter(
        AccountSelectionFilter::Invert,
    ));
    assert_eq!(engine.snapshot().picked_count, 1);

    engine.dispatch(EngineAction::ApplyAccountGroup(grp_id.clone()));
    assert_eq!(engine.snapshot().picked_count, 2);

    engine.dispatch(EngineAction::DeleteAccountGroup(grp_id));
    assert!(engine.snapshot().groups.is_empty());

    engine.dispatch(EngineAction::SetKeyBinding {
        action: HotkeyAction::FocusAccount("main".into()),
        binding: Some(KeyBinding::new(
            crate::MOD_MASK_CTRL | crate::MOD_MASK_ALT,
            b'8' as u32,
        )),
    });
    engine.dispatch(EngineAction::SetPadBinding {
        action: HotkeyAction::CycleNext,
        binding: Some(PadBinding::new(crate::gamepad::PAD_GUIDE)),
    });
    let orig_res = engine.snapshot().accounts[0].resolution;
    engine.dispatch(EngineAction::SetAccountWindowRect {
        idx: 0,
        x: 100,
        y: 200,
        width: 1600,
        height: 900,
        resize_live: true,
    });
    engine.dispatch(EngineAction::NudgeAccountWindow {
        idx: 0,
        dx: 1,
        dy: -1,
    });
    let s2 = engine.snapshot();
    assert_eq!(
        s2.settings
            .hotkeys
            .key_for(&HotkeyAction::FocusAccount("main".into()))
            .map(|b| b.label.as_str()),
        Some("Ctrl+Alt+8")
    );
    assert_eq!(
        s2.settings
            .hotkeys
            .pad_for(&HotkeyAction::CycleNext)
            .map(|b| b.label.as_str()),
        Some("Guide")
    );
    assert_eq!(s2.accounts[0].window_pos, Some((101, 199)));
    assert_eq!(s2.accounts[0].window_size, Some((1600, 900)));
    assert_eq!(s2.accounts[0].resolution, orig_res);

    engine.dispatch(EngineAction::SetLayoutPreset("main_large".into()));
    let s3 = engine.snapshot();
    assert!(s3.accounts[0].window_pos.is_some());
    assert!(s3.accounts[0].window_size.is_some());

    engine.dispatch(EngineAction::ResetAllWindowLayouts);
    let s4 = engine.snapshot();
    assert!(s4
        .accounts
        .iter()
        .all(|a| a.window_pos.is_none() && a.window_size.is_none()));

    let expected_preview = compute_multi_monitor_layout_rects(
        s4.settings.layout_preset.as_str(),
        s4.accounts.len(),
        &s4.monitors,
        s4.settings.layout_monitor,
    );
    if let Some(&(px, py, _, _)) = expected_preview.get(1) {
        engine.dispatch(EngineAction::NudgeAccountWindow {
            idx: 1,
            dx: 10,
            dy: 5,
        });
        let s5 = engine.snapshot();
        assert_eq!(s5.accounts[1].window_pos, Some((px + 10, py + 5)));
    }
}

#[test]
fn social_actions_respect_validation_privacy_and_persistence() {
    let dir = TestDir::new("social");
    let mut engine = new_seeded_for_test(&dir);

    let s0 = engine.snapshot();
    assert_eq!(s0.social.state, PolSocialState::SignedOut);
    assert_eq!(s0.social.unread_count, 0);

    engine.dispatch(EngineAction::SocialSignIn {
        account_id: "lsb-1".into(),
        otp: None,
    });
    assert!(matches!(
        engine.snapshot().social.state,
        PolSocialState::Error { .. }
    ));

    engine.dispatch(EngineAction::SocialSignIn {
        account_id: "main".into(),
        otp: None,
    });
    assert!(matches!(
        engine.snapshot().social.state,
        PolSocialState::Error { .. }
    ));

    engine.dispatch(EngineAction::SocialSetPresence(PresenceMode::Away));
    engine.dispatch(EngineAction::SocialToggleApplyGroups);
    engine.dispatch(EngineAction::SocialCycleAutoAway);
    engine.dispatch(EngineAction::SocialAddFriend("Alyria".into()));
    engine.dispatch(EngineAction::SocialSendMessage {
        peer_handle: "Alyria".into(),
        subject: "Dynamis".into(),
        body: "Meet in Jeuno!".into(),
    });

    let s1 = engine.snapshot();
    assert_eq!(s1.social.presence, PresenceMode::Away);
    assert!(s1.social.apply_to_groups);
    assert_eq!(s1.social.auto_away_mins, 15);
    assert_eq!(s1.social.friends.len(), 1);
    assert_eq!(s1.social.messages.len(), 1);

    engine.dispatch(EngineAction::TogglePrivacy);
    let s_priv = engine.snapshot();
    assert_eq!(s_priv.social.friends[0].handle, "Friend 1");
    assert!(s_priv.social.messages[0].body.contains("privacy mode"));

    engine.dispatch(EngineAction::SocialBlockFriend("alyria".into()));
    assert_eq!(engine.snapshot().social.blocked.len(), 1);
    engine.dispatch(EngineAction::SocialUnblock("alyria".into()));
    assert!(engine.snapshot().social.blocked.is_empty());

    engine.dispatch(EngineAction::TogglePrivacy);
    engine.dispatch(EngineAction::SetAccountPortrait {
        idx: 0,
        portrait: Some("RDM".into()),
    });
    engine.dispatch(EngineAction::SetAhServer("Bahamut".into()));
    engine.dispatch(EngineAction::SetAccountMenuResolution {
        idx: 0,
        size: Some((1280, 720)),
    });
    let s2 = engine.snapshot();
    assert_eq!(s2.accounts[0].portrait.as_deref(), Some("RDM"));
    assert_eq!(s2.settings.ah_server, "Bahamut");
    assert_eq!(ffxiah_server_id(&s2.settings.ah_server), 1);
    assert_eq!(s2.accounts[0].virtual_dwords.get("0037"), Some(&1280));
    assert_eq!(s2.accounts[0].virtual_dwords.get("0038"), Some(&720));

    engine.dispatch(EngineAction::ResetAccountGraphicsDefaults(0));
    let s3 = engine.snapshot();
    assert_eq!(s3.accounts[0].resolution, (1920, 1080));
    assert_eq!(s3.accounts[0].window_mode, 3);
    assert_eq!(s3.accounts[0].effective_dwords.get("0000"), Some(&6));
    assert_eq!(s3.accounts[0].effective_dwords.get("0044"), Some(&1));
    assert_eq!(s3.accounts[0].virtual_dwords.get("0000"), None);
    assert_eq!(s3.accounts[0].virtual_dwords.get("0044"), None);
    assert_eq!(s3.accounts[0].virtual_dwords.get("0037"), None);
}

#[test]
fn installer_region_and_platform_display_sync_work_cleanly() {
    let dir = TestDir::new("inst");
    let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));

    engine.dispatch(EngineAction::SetInstallerRegion(Region::Eu));
    let s1 = engine.snapshot();
    assert_eq!(s1.installer_region, Region::Eu);
    assert!(s1
        .installer_status
        .installer_dir
        .to_string_lossy()
        .ends_with("eu"));

    engine.dispatch(EngineAction::SetInstallerRegion(Region::Jp));
    assert_eq!(engine.snapshot().installer_region, Region::Jp);

    let simulated = vec![
        MonitorInfo {
            index: 0,
            output_name: Some("DP-1".into()),
            label: "Display 1 (DP-1 · Primary)".into(),
            x: 0,
            y: 0,
            width: 2560,
            height: 1440,
            scale_percent: 100,
            primary: true,
        },
        MonitorInfo {
            index: 1,
            output_name: Some("HDMI-A-1".into()),
            label: "Display 2 (HDMI-A-1)".into(),
            x: 2560,
            y: 0,
            width: 1920,
            height: 1080,
            scale_percent: 100,
            primary: false,
        },
        MonitorInfo {
            index: 2,
            output_name: Some("DP-2".into()),
            label: "Display 3 (DP-2)".into(),
            x: 4480,
            y: 0,
            width: 1920,
            height: 1080,
            scale_percent: 100,
            primary: false,
        },
    ];
    engine.dispatch(EngineAction::SyncPlatformDisplays(simulated));
    assert!(engine.snapshot().monitors.len() >= 3);

    engine.dispatch(EngineAction::RefreshMonitors);
    assert!(!engine.snapshot().monitors.is_empty());

    let mut used = HashMap::new();
    let now_inst = Instant::now();
    let first = claim_fresh_totp_at(
        &mut used,
        "HeroSE",
        "JBSWY3DPEHPK3PXP",
        "acc-1",
        10_000,
        now_inst,
        |_| false,
    );
    assert!(matches!(first, TotpClaim::Ready(_)));
    let second = claim_fresh_totp_at(
        &mut used,
        "herose",
        "JBSWY3DPEHPK3PXP",
        "acc-2",
        10_100,
        now_inst,
        |_| false,
    );
    assert!(matches!(second, TotpClaim::WaitNextWindow { wait_ms } if wait_ms == 20_900));
    // Different SE ID sharing the EXACT SAME TOTP secret (e.g. Forest import) must STILL pace.
    let shared_seed = claim_fresh_totp_at(
        &mut used,
        "AltSE",
        "JBSWY3DPEHPK3PXP",
        "acc-3",
        10_200,
        now_inst,
        |_| false,
    );
    assert!(matches!(shared_seed, TotpClaim::WaitNextWindow { .. }));
    // Distinct SE ID + distinct TOTP secret launches immediately with zero stagger.
    let other = claim_fresh_totp_at(
        &mut used,
        "AltSE",
        "GEZDGNBVGY3TQOJQ",
        "acc-4",
        10_200,
        now_inst,
        |_| false,
    );
    assert!(matches!(other, TotpClaim::Ready(_)));
}

#[test]
fn fast_launch_toggles_persist_and_signed_in_state_keeps_play_enabled() {
    let dir = TestDir::new("fastlaunch");
    let mut engine = new_seeded_for_test(&dir);

    let s0 = engine.snapshot();
    assert!(s0.settings.warm_standby);
    assert!(!s0.settings.pre_sign_in);
    assert!(!s0.settings.keep_signed_in);
    assert_eq!(s0.signed_in_count, 0);

    engine.dispatch(EngineAction::ToggleWarmStandby);
    engine.dispatch(EngineAction::TogglePreSignIn);
    engine.dispatch(EngineAction::ToggleKeepSignedIn);

    let s1 = engine.snapshot();
    assert!(!s1.settings.warm_standby);
    assert!(s1.settings.pre_sign_in);
    assert!(s1.settings.keep_signed_in);

    let mut reloaded = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let sr = reloaded.snapshot();
    assert!(!sr.settings.warm_standby);
    assert!(sr.settings.pre_sign_in);
    assert!(sr.settings.keep_signed_in);

    {
        let sess = reloaded.sessions.entry("main".into()).or_default();
        sess.pre_signing_in = true;
        sess.lamp = AccountLamp::Working;
        sess.status_text = "Signing in".into();
    }
    let s_signing = reloaded.snapshot();
    assert_eq!(s_signing.signing_in_count, 1);
    assert_eq!(s_signing.running_count, 0);
    assert!(!s_signing.all_picked_running);
    assert!(s_signing.accounts[0].pre_signing_in);

    {
        let sess = reloaded.sessions.entry("main".into()).or_default();
        sess.pre_signing_in = false;
        sess.signed_in = true;
        sess.lamp = AccountLamp::SignedIn;
        sess.status_text = "Signed in".into();
    }
    let s_signed = reloaded.snapshot();
    assert_eq!(s_signed.signed_in_count, 1);
    assert_eq!(s_signed.running_count, 0);
    assert!(!s_signed.all_picked_running);
    assert_eq!(s_signed.accounts[0].lamp, AccountLamp::SignedIn);

    reloaded.dispatch(EngineAction::SignOutAllSignedIn);
    let s_out = reloaded.snapshot();
    assert_eq!(s_out.signed_in_count, 0);
    assert_eq!(s_out.accounts[0].lamp, AccountLamp::Ready);

    reloaded.dispatch(EngineAction::SetAccountPreSignIn {
        idx: 1,
        mode: Some(false),
    });
    let s_shared = reloaded.snapshot();
    assert!(s_shared.accounts[0].effective_pre_sign_in);
    assert!(!s_shared.accounts[1].effective_pre_sign_in);

    reloaded.dispatch(EngineAction::TogglePreSignIn);
    reloaded.dispatch(EngineAction::SetAccountPreSignIn {
        idx: 0,
        mode: Some(true),
    });
    let s_optin = reloaded.snapshot();
    assert!(!s_optin.settings.pre_sign_in);
    assert!(s_optin.accounts[0].effective_pre_sign_in);
    assert!(!s_optin.accounts[1].effective_pre_sign_in);

    let mut reloaded2 = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let sr2 = reloaded2.snapshot();
    assert_eq!(sr2.accounts[0].pre_sign_in, Some(true));
    assert_eq!(sr2.accounts[1].pre_sign_in, Some(false));
    assert!(sr2.accounts[0].effective_pre_sign_in);
    assert!(!sr2.accounts[1].effective_pre_sign_in);
    assert!(!reloaded2.has_eligible_auto_presign_for_install(&sr2.accounts[0].install_id));

    reloaded2.dispatch(EngineAction::TogglePreSignIn);
    reloaded2.dispatch(EngineAction::ClearPreSignInOverrides);
    let sr3 = reloaded2.snapshot();
    assert_eq!(sr3.accounts[0].pre_sign_in, None);
    assert_eq!(sr3.accounts[1].pre_sign_in, None);
    assert!(sr3.accounts[0].effective_pre_sign_in);
    assert!(sr3.accounts[1].effective_pre_sign_in);
}

