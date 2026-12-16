use crate::gamepad::{PAD_GUIDE, PAD_LB, PAD_LT, PAD_RB};
use crate::hotkeys::{KeyBinding, PadBinding, MOD_MASK_ALT, MOD_MASK_CTRL};
use crystal_ipc::{EcoMode, HookLayer, Region, ServerTarget};
use std::path::{Path, PathBuf};
use super::legacy_forest::*;
use super::legacy_v1::*;
use super::legacy_v1_parse::*;
use super::*;

    
    use crate::util::TestDir;

    pub(crate) fn push_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn parses_xiac_v1_v2_v3_binary_payloads_accurately() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"XIAC003\n");
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.push(1);
        buf.push(0);
        push_str(&mut buf, "HeroMain");
        push_str(&mut buf, "");
        push_str(&mut buf, "ABCD1234");
        push_str(&mut buf, "PolPass");
        push_str(&mut buf, "hero_se");
        push_str(&mut buf, "SePass!");
        buf.push(2);
        push_str(&mut buf, "");
        push_str(&mut buf, "default");
        push_str(&mut buf, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        buf.push(0);
        buf.push(2);
        push_str(&mut buf, "HorizonAlt");
        push_str(&mut buf, "play.example.net:54230");
        push_str(&mut buf, "lsb_user");
        push_str(&mut buf, "lsb_pass");
        push_str(&mut buf, "");
        push_str(&mut buf, "");
        buf.push(0);
        push_str(&mut buf, "");
        push_str(&mut buf, "");
        push_str(&mut buf, "");

        let recs = parse_xiac(&buf).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].mode, 1);
        assert_eq!(recs[0].region_code, 0);
        assert_eq!(recs[0].name, "HeroMain");
        assert_eq!(recs[0].pol_id, "ABCD1234");
        assert_eq!(recs[0].se_id, "hero_se");
        assert_eq!(recs[0].launcher_code, 2);
        assert_eq!(recs[0].totp_secret.len(), 32);
        assert_eq!(recs[1].mode, 0);
        assert_eq!(recs[1].region_code, 2);
        assert_eq!(recs[1].server, "play.example.net:54230");

        let mut v1 = Vec::new();
        v1.extend_from_slice(b"XIAC001\n");
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.push(1);
        v1.push(1);
        push_str(&mut v1, "EuBox");
        push_str(&mut v1, "");
        push_str(&mut v1, "EFGH5678");
        push_str(&mut v1, "PolEu");
        push_str(&mut v1, "eu_se");
        push_str(&mut v1, "EuPass");
        let v1_recs = parse_xiac(&v1).unwrap();
        assert_eq!(v1_recs.len(), 1);
        assert_eq!(v1_recs[0].region_code, 1);
        assert_eq!(v1_recs[0].launcher_code, 0);
        assert!(v1_recs[0].totp_secret.is_empty());

        let mut v2 = Vec::new();
        v2.extend_from_slice(b"XIAC002\n");
        v2.extend_from_slice(&1u32.to_le_bytes());
        v2.push(1);
        v2.push(0);
        push_str(&mut v2, "AshitaBox");
        push_str(&mut v2, "");
        push_str(&mut v2, "ZZZZ1111");
        push_str(&mut v2, "Pol");
        push_str(&mut v2, "se");
        push_str(&mut v2, "pass");
        v2.push(3);
        push_str(&mut v2, "main.ini");
        push_str(&mut v2, "");
        let v2_recs = parse_xiac(&v2).unwrap();
        assert_eq!(v2_recs.len(), 1);
        assert_eq!(v2_recs[0].launcher_code, 3);
        assert_eq!(v2_recs[0].ashita_ini, "main.ini");
    }

    #[test]
    fn imports_complete_crystal_v1_2_9_settings_features_layouts_hotkeys_groups_and_playtime() {
        let dir = TestDir::new("v1-import");

        let key_main = crystal_v1_account_key(true, "", "abcd1234");
        let key_alt = crystal_v1_account_key(true, "", "WXYZ9876");
        assert_eq!(key_main, crystal_v1_account_key(true, "", "ABCD1234"));

        let settings_json = serde_json::json!({
            "install_path": r"\\?\C:\FFXI\FINAL FANTASY XI",
            "light_theme": true,
            "installer_path": r"C:\FFXI-Install",
            "installer_selected": true,
            "selected_accounts": [key_alt],
            "account_order": [key_alt, key_main],
            "account_groups": [{ "name": "Dyna Party", "keys": [key_main, key_alt] }],
            "launch_with": "Windower",
            "windower_path": r"C:\Windower4\Windower.exe",
            "ashita_path": r"C:\Ashita4\Ashita-cli.exe",
            "windower_profile": "main_prof",
            "ashita_boot_ini": "custom.ini",
            "account_installs": { &key_alt: r"C:\FFXI-EU\FINAL FANTASY XI" },
            "account_auto_login": {
                &key_main: { "enabled": true, "character_slot": 3 },
                &key_alt: { "enabled": false, "character_slot": 1 }
            },
            "account_otp": [&key_alt],
            "account_no_otp": [&key_main],
            "auto_sign_in": true,
            "sign_in_after_game": true,
            "close_games_instantly": true,
            "language": "ja",
            "privacy": true,
            "dgvoodoo": true,
            "reshade": { "enabled": true },
            "launcher_auto_updates": true,
            "launcher_auto_restart": true,
            "controller_navigation": false,
            "item_search": false,
            "close_to_tray": true,
            "start_with_windows": true,
            "open_with_game": [{ "path": r"C:\Tools\discord.exe", "args": "--minimized", "enabled": true }],
            "ah_server": "Bahamut"
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();

        let features_json = serde_json::json!({
            "no_default_hotkeys": true,
            "layouts": {
                "remember": true,
                "restore": true,
                "launch_at_saved_size": true,
                "saved": {
                    format!("{key_main}#3"): { "rect": { "x": 100, "y": 50, "w": 1600, "h": 900 } }
                },
                "start": {
                    format!("{key_main}#3"): { "client": [1600, 900], "mode": "Windowed" }
                }
            },
            "hotkeys": {
                "cycle": "Ctrl+Alt+Right",
                "cycle_back": "Ctrl+Alt+Left",
                "accounts": { &key_main: "Ctrl+Num1" },
                "pad_cycle": "LT+RB",
                "pad_cycle_back": "LT+LB",
                "pad_accounts": { &key_alt: "Guide" }
            },
            "recovery": { "offer": true, "auto_relaunch": true },
            "backups": { "keep": 15, "before_update": false },
            "perf": {
                "mute_background": true,
                "accounts": { &key_alt: { "mute_in_background": true } }
            },
            "playtime": { "discord": true, "record": true }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_json).unwrap(),
        )
        .unwrap();

        let playtime_json = serde_json::json!({
            "clients": {
                format!("{key_main}#3"): { "total_secs": 3600, "sessions": 4, "last_played": 1735689600 },
                format!("{key_main}#1"): { "total_secs": 1800, "sessions": 2, "last_played": 1735693200 }
            }
        });
        std::fs::write(
            dir.join("playtime.json"),
            serde_json::to_vec_pretty(&playtime_json).unwrap(),
        )
        .unwrap();

        let records = vec![
            XiacRecord {
                mode: 1,
                region_code: 0,
                name: "MainHero".into(),
                server: String::new(),
                pol_id: "ABCD1234".into(),
                pol_password: "Pol1".into(),
                se_id: "se1".into(),
                se_password: "Pass1".into(),
                launcher_code: 0,
                ashita_ini: String::new(),
                windower_profile: "main_w4".into(),
                totp_secret: String::new(),
            },
            XiacRecord {
                mode: 1,
                region_code: 1,
                name: "AltBox".into(),
                server: String::new(),
                pol_id: "WXYZ9876".into(),
                pol_password: "Pol2".into(),
                se_id: "se2".into(),
                se_password: "Pass2".into(),
                launcher_code: 4,
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
        ];

        let bundle = import_crystal_v1_from_records(dir.path(), records).unwrap();
        assert_eq!(bundle.accounts.len(), 2);
        assert_eq!(bundle.accounts[0].profile.name, "AltBox");
        assert_eq!(bundle.accounts[1].profile.name, "MainHero");

        let alt = &bundle.accounts[0].profile;
        let main = &bundle.accounts[1].profile;
        assert!(alt.checked);
        assert!(!main.checked);
        assert_eq!(alt.target, ServerTarget::Retail { region: Region::Eu });
        assert_eq!(alt.hook, HookLayer::Vanilla);
        assert_eq!(alt.auto_login_slot, None);
        assert_eq!(alt.pre_sign_in, Some(false));
        assert!(alt.mute_in_background);
        assert_eq!(alt.eco, EcoMode::Full);
        assert!(!alt.block_unfocused_pad);

        assert_eq!(main.target, ServerTarget::Retail { region: Region::Us });
        assert_eq!(main.hook, HookLayer::Windower4);
        assert_eq!(main.auto_login_slot, Some(3));
        assert_eq!(main.pre_sign_in, Some(true));
        assert_eq!(main.eco, EcoMode::Full);
        assert!(!main.block_unfocused_pad);
        assert_eq!(main.playtime_secs, 5400);
        assert_eq!(main.sessions_count, 6);
        assert!(main.last_played.is_some());
        assert_eq!(main.virtual_config.window_pos, Some((100, 50)));
        assert_eq!(main.virtual_config.window_size, Some((1600, 900)));
        assert_eq!(main.virtual_config.dwords.get("0001"), Some(&1600));
        assert_eq!(main.virtual_config.dwords.get("0002"), Some(&900));
        assert_eq!(main.virtual_config.dwords.get("0034"), Some(&1));

        assert_eq!(bundle.installations.len(), 2);
        assert_eq!(bundle.installations[0].ffxi_dir, r"C:\FFXI\FINAL FANTASY XI");
        assert_eq!(bundle.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);
        assert_ne!(alt.install_id, main.install_id);

        assert_eq!(bundle.groups.len(), 1);
        assert_eq!(bundle.groups[0].name, "Dyna Party");
        assert_eq!(
            bundle.groups[0].account_ids,
            vec![main.id.clone(), alt.id.clone()]
        );

        let s = &bundle.settings;
        assert_eq!(s.light_theme, Some(true));
        assert_eq!(s.language, Some(UiLanguage::Japanese));
        assert_eq!(s.privacy_mode, Some(true));
        assert_eq!(s.pre_sign_in, Some(true));
        assert_eq!(s.keep_signed_in, Some(true));
        assert_eq!(s.close_games_instantly, Some(true));
        assert_eq!(s.auto_relaunch_crashes, Some(true));
        assert_eq!(s.backup_keep_count, Some(15));
        assert_eq!(s.backup_before_update, Some(false));
        assert_eq!(s.mute_bg_boxes, Some(true));
        assert_eq!(s.discord_rpc, Some(true));
        assert_eq!(s.ah_server.as_deref(), Some("Bahamut"));
        assert_eq!(s.default_windower_profile.as_deref(), Some("main_prof"));
        assert_eq!(s.default_ashita_ini.as_deref(), Some("custom.ini"));
        assert_eq!(s.installer_dir.as_deref(), Some(r"C:\FFXI-Install"));
        assert_eq!(s.companion_programs.as_ref().unwrap().len(), 1);
        assert_eq!(
            s.companion_programs.as_ref().unwrap()[0].arguments,
            "--minimized"
        );

        let hk = s.hotkeys.as_ref().unwrap();
        assert_eq!(
            hk.cycle_next,
            Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0x27))
        );
        assert_eq!(
            hk.cycle_prev,
            Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0x25))
        );
        assert_eq!(
            hk.per_account.get(&main.id),
            Some(&KeyBinding::new(MOD_MASK_CTRL, 0x61))
        );
        assert_eq!(hk.pad_cycle_next, Some(PadBinding::new(PAD_LT | PAD_RB)));
        assert_eq!(hk.pad_cycle_prev, Some(PadBinding::new(PAD_LT | PAD_LB)));
        assert_eq!(
            hk.pad_per_account.get(&alt.id),
            Some(&PadBinding::new(PAD_GUIDE))
        );
    }

    #[test]
    fn v1_import_wrapper_layout_size_and_launcher_codes_behave_accurately() {
        let dir = TestDir::new("v1-edge");

        let key_retail = crystal_v1_account_key(true, "", "AAAA1111");
        let key_priv = crystal_v1_account_key(false, "play.example.net:54230", "privuser");

        let settings_json = serde_json::json!({
            "install_path": r"C:\FFXI\FINAL FANTASY XI",
            "launch_with": "Ashita",
            "dgvoodoo": true
        });
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&settings_json).unwrap(),
        )
        .unwrap();

        let features_json = serde_json::json!({
            "layouts": {
                "remember": true,
                "restore": true,
                "launch_at_saved_size": false,
                "saved": {
                    &key_retail: { "rect": { "x": 40, "y": 20, "w": 1936, "h": 1119 } }
                },
                "start": {
                    &key_retail: { "client": [1920, 1080], "mode": "Windowed" }
                }
            }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_json).unwrap(),
        )
        .unwrap();

        let records = vec![
            XiacRecord {
                mode: 1,
                region_code: 0,
                name: "NativeBox".into(),
                server: String::new(),
                pol_id: "AAAA1111".into(),
                pol_password: "p".into(),
                se_id: "s".into(),
                se_password: "sp".into(),
                launcher_code: 1,
                ashita_ini: String::new(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
            XiacRecord {
                mode: 0,
                region_code: 0,
                name: "PrivateAshita".into(),
                server: "play.example.net:54230".into(),
                pol_id: "privuser".into(),
                pol_password: "pp".into(),
                se_id: String::new(),
                se_password: String::new(),
                launcher_code: 3,
                ashita_ini: "private.ini".into(),
                windower_profile: String::new(),
                totp_secret: String::new(),
            },
        ];

        let bundle = import_crystal_v1_from_records(dir.path(), records.clone()).unwrap();
        assert_eq!(bundle.installations[0].wrapper, GraphicsWrapper::DgVoodoo2);
        assert_eq!(bundle.accounts[0].profile.hook, HookLayer::Vanilla);
        assert_eq!(bundle.accounts[0].profile.eco, EcoMode::Full);
        assert!(!bundle.accounts[0].profile.block_unfocused_pad);
        assert_eq!(
            bundle.accounts[0].profile.virtual_config.window_pos,
            Some((40, 20))
        );
        assert_eq!(bundle.accounts[0].profile.virtual_config.window_size, None);

        assert_eq!(bundle.accounts[1].profile.hook, HookLayer::Ashita4);
        assert_eq!(bundle.accounts[1].profile.eco, EcoMode::Full);
        assert!(!bundle.accounts[1].profile.block_unfocused_pad);
        assert_eq!(key_priv.len(), 40);

        let features_with_size = serde_json::json!({
            "layouts": {
                "launch_at_saved_size": true,
                "saved": {
                    &key_retail: { "rect": { "x": 40, "y": 20, "w": 1936, "h": 1119 } }
                },
                "start": {
                    &key_retail: { "client": [1920, 1080], "mode": "Windowed" }
                }
            }
        });
        std::fs::write(
            dir.join("features.json"),
            serde_json::to_vec_pretty(&features_with_size).unwrap(),
        )
        .unwrap();
        let sized = import_crystal_v1_from_records(dir.path(), records.clone()).unwrap();
        assert_eq!(
            sized.accounts[0].profile.virtual_config.window_pos,
            Some((40, 20))
        );
        assert_eq!(
            sized.accounts[0].profile.virtual_config.window_size,
            Some((1920, 1080))
        );

        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "install_path": r"C:\FFXI\FINAL FANTASY XI",
                "dgvoodoo": false
            }))
            .unwrap(),
        )
        .unwrap();
        let native = import_crystal_v1_from_records(dir.path(), records).unwrap();
        assert_eq!(native.installations[0].wrapper, GraphicsWrapper::Native);
        assert_eq!(
            native.settings.preferred_wrapper,
            Some(GraphicsWrapper::Native)
        );

        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "dgvoodoo": false
            }))
            .unwrap(),
        )
        .unwrap();
        let reg_only = import_crystal_v1_from_records(dir.path(), Vec::new()).unwrap();
        assert!(reg_only.installations.is_empty());
        assert_eq!(
            reg_only.settings.preferred_wrapper,
            Some(GraphicsWrapper::Native)
        );

        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/Data")),
            Some(PathBuf::from("/home/user/Crystal Launcher"))
        );
        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/data")),
            Some(PathBuf::from("/home/user/Crystal Launcher"))
        );
        assert_eq!(
            crystal_v1_root_dir(Path::new("/home/user/Crystal Launcher/iced-launcher")),
            Some(PathBuf::from("/home/user/Crystal Launcher/iced-launcher"))
        );
    }

    #[test]
    fn padguid_reg_sz_parses_win32_guid_correctly() {
        assert_eq!(
            parse_padguid_reg_sz("{01020304-0506-0708-090A-0B0C0D0E0F10}").as_deref(),
            Some("0403020106050807090a0b0c0d0e0f10")
        );
        assert_eq!(
            parse_padguid_reg_sz("{00000000-0000-0000-0000-000000000000}"),
            None
        );
        assert_eq!(parse_padguid_reg_sz("not-a-guid"), None);
    }

    #[test]
    #[ignore]
    fn verify_live_readonly_imports_without_exposing_secrets() {
        if let Some(dir) = crystal_v1_data_dir() {
            let b = import_from_crystal_v1(&dir).expect("Crystal v1 import should succeed");
            let totps = b
                .accounts
                .iter()
                .filter(|a| a.credentials.totp_secret.is_some())
                .count();
            let creds = b
                .accounts
                .iter()
                .filter(|a| !a.credentials.se_password.is_empty())
                .count();
            println!(
                "Crystal 1.2.x OK: {} accounts ({} passwords, {} TOTP), installs={}, ashita={}",
                b.accounts.len(),
                creds,
                totps,
                b.installations.len(),
                b.ashita_path.is_some()
            );
            assert!(!b.accounts.is_empty());
        }
        if let Some(dir) = forest_data_dir() {
            let b = import_from_forest(&dir).expect("Forest import should succeed");
            let creds = b
                .accounts
                .iter()
                .filter(|a| !a.credentials.se_password.is_empty())
                .count();
            println!(
                "Forest OK: {} accounts ({} passwords), windower={}",
                b.accounts.len(),
                creds,
                b.windower_path.is_some()
            );
            assert!(!b.accounts.is_empty());
        }
    }
