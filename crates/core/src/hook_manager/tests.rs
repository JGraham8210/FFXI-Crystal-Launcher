use super::ashita::sanitize_ashita_script_name;
use super::*;
use crate::discovery::is_valid_ashita_boot_ini;
use crate::util::TestDir;
use std::fs;

fn fake_pe_with_version(a: u16, b: u16, c: u16, d: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(b"MZ");
    let off = 0x40;
    buf[off..off + 4].copy_from_slice(&[0xBD, 0x04, 0xEF, 0xFE]);
    buf[off + 4..off + 8].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    let fms = ((a as u32) << 16) | (b as u32);
    let fls = ((c as u32) << 16) | (d as u32);
    buf[off + 8..off + 12].copy_from_slice(&fms.to_le_bytes());
    buf[off + 12..off + 16].copy_from_slice(&fls.to_le_bytes());
    buf
}

#[test]
fn safe_hook_item_name_rejects_traversal_devices_and_metacharacters() {
    for good in ["LuaCore", "DistancePlus", "findAll", "my-addon_2", "xiris", "v1.2_plug"] {
        assert!(is_safe_hook_item_name(good), "expected valid name: {good}");
    }
    let too_long = "a".repeat(65);
    for bad in [
        "",
        ".",
        "..",
        "../evil",
        "foo/bar",
        "foo\\bar",
        "foo..bar",
        "-flag",
        ".hidden",
        "trailing.",
        "<addon>",
        "foo&bar",
        "foo;bar",
        "has space",
        "a\0b",
        "a\nb",
        "CON",
        "nul.txt",
        "COM1",
        "lpt9",
        too_long.as_str(),
    ] {
        assert!(!is_safe_hook_item_name(bad), "expected rejected name: {bad:?}");
    }
    assert_eq!(sanitize_ashita_script_name("default.txt ; comment").as_deref(), Some("default.txt"));
    assert_eq!(sanitize_ashita_script_name("../evil.txt"), None);
    assert_eq!(sanitize_ashita_script_name("sub/evil.txt"), None);
    assert_eq!(sanitize_ashita_script_name("default.ini"), None);
    for dev in ["CON.txt", "nul.txt", "COM1.txt", "LPT9.txt"] {
        assert_eq!(sanitize_ashita_script_name(dev), None, "expected rejected device script: {dev}");
    }
    for dev_ini in ["CON.ini", "nul.ini", "PRN.ini", "COM1.ini", "LPT1.ini"] {
        assert!(!is_valid_ashita_boot_ini(dev_ini), "expected rejected device ini: {dev_ini}");
    }
    assert!(is_valid_ashita_boot_ini("retail.ini"));
}

#[test]
fn lua_addon_meta_parses_windower_ashita_comments_and_utf8_truncation() {
    let windower_lua = r#"
-- _addon.name = 'CommentedLine'
--[=[
_addon.author = 'CommentedBlock'
]=]
_addon.name = 'DistancePlus'
_addon.author = "Byrth"
_addon.version = '1.4.0.2'
_addon.description = [[
Shows exact target distance
and elevation offset.
]]
"#;
    let wm = parse_lua_addon_meta(windower_lua);
    assert_eq!(wm.name, "DistancePlus");
    assert_eq!(wm.author, "Byrth");
    assert_eq!(wm.version, "1.4.0.2");
    assert_eq!(wm.description, "Shows exact target distance and elevation offset.");
    assert_eq!(wm.url, None);

    let ashita_lua = r#"
addon.name    = 'xiris';
addon.author  = 'atom0s';
addon.version = 1.25;
addon.desc    = 'High-FPS camera & UI日本語テスト';
addon.link    = 'https://ashitaxi.com/tools/xiris';
"#;
    let am = parse_lua_addon_meta(ashita_lua);
    assert_eq!(am.name, "xiris");
    assert_eq!(am.author, "atom0s");
    assert_eq!(am.version, "1.25");
    assert_eq!(am.description, "High-FPS camera & UI日本語テスト");
    assert_eq!(am.url.as_deref(), Some("https://ashitaxi.com/tools/xiris"));

    let unsafe_link = parse_lua_addon_meta("addon.name = 'x'; addon.link = 'javascript:alert(1)'");
    assert_eq!(unsafe_link.url, None);

    // Multi-byte UTF-8 straddling the 16 KiB boundary must never panic.
    let mut huge = String::from("_addon.name = 'SafeUTF8'\n-- ");
    while huge.len() < 16 * 1024 - 2 {
        huge.push('a');
    }
    huge.push_str("🦀日本語_addon.author = 'IgnoredPast16KiB'");
    let hm = parse_lua_addon_meta(&huge);
    assert_eq!(hm.name, "SafeUTF8");
    assert_eq!(hm.author, "");
}

#[test]
fn windower_inventory_merges_catalog_init_txt_hidden_and_custom_items() {
    let dir = TestDir::new("hm-windower-scan");
    fs::create_dir_all(dir.join("updates")).unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::create_dir_all(dir.join("plugins/settings")).unwrap();
    fs::create_dir_all(dir.join("addons/libs")).unwrap();
    fs::create_dir_all(dir.join("addons/DistancePlus/data")).unwrap();
    fs::create_dir_all(dir.join("addons/MyLocalAddon")).unwrap();

    fs::write(
        dir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <!-- <autoload><plugin>GhostComment</plugin></autoload> -->
  <autoload>
    <plugin>LuaCore</plugin>
    <addon>DistancePlus</addon>
  </autoload>
  <profile name="">
    <consolekey>Insert</consolekey>
    <uiscale>1</uiscale>
  </profile>
  <profile name="Multibox">
    <consolekey>F12</consolekey>
    <uiscale>1.25</uiscale>
    <alwaysenablegamepad>true</alwaysenablegamepad>
    <allowwinkey>true</allowwinkey>
  </profile>
</settings>"#,
    )
    .unwrap();

    fs::write(
        dir.join("scripts/init.txt"),
        "// load CommentedPlug\nload Config.DLL\nlua l findAll\nlua load MyLocalAddon\n",
    )
    .unwrap();

    fs::write(
        dir.join("updates/manifest.xml"),
        r#"<manifest><hook><version>4.7.9.8</version></hook><plugins>
  <plugin><name>LuaCore</name><version>4.3.0.0</version><required>true</required></plugin>
  <plugin><name>Config</name><version>1.2.0.0</version><description>Frame rate &amp; clipping</description></plugin>
  <plugin><name>SecretUninstalled</name><version>1.0.0.0</version><hidden>true</hidden></plugin>
  <plugin><name>SecretInstalled</name><version>1.1.0.0</version><hidden>true</hidden></plugin>
</plugins></manifest>"#,
    )
    .unwrap();

    fs::write(
        dir.join("updates/addons.xml"),
        r#"<addons>
  <addon><name>Example</name><author>Windower</author><description>Template</description></addon>
  <addon>
    <name>DistancePlus</name>
    <author>Byrth</author>
    <description>Exact target distance</description>
    <support>author@example.com</support>
    <bugtracker>https://github.com/Windower/Lua</bugtracker>
  </addon>
  <addon><name>findAll</name><author>Zohno</author><description>Cross-character search</description></addon>
</addons>"#,
    )
    .unwrap();

    fs::write(dir.join("plugins/LuaCore.dll"), fake_pe_with_version(4, 3, 2, 1)).unwrap();
    fs::write(dir.join("plugins/SecretInstalled.dll"), fake_pe_with_version(1, 1, 0, 5)).unwrap();
    fs::write(dir.join("plugins/CustomPlug.dll"), fake_pe_with_version(9, 8, 7, 6)).unwrap();
    fs::write(dir.join("plugins/settings/CustomPlug.xml"), "<settings/>").unwrap();
    fs::write(dir.join("addons/libs/packets.lua"), "-- helper lib").unwrap();
    fs::write(
        dir.join("addons/DistancePlus/DistancePlus.lua"),
        "_addon.version = '1.9.0'",
    )
    .unwrap();
    fs::write(dir.join("addons/DistancePlus/data/settings.xml"), "<settings/>").unwrap();
    fs::write(
        dir.join("addons/MyLocalAddon/MyLocalAddon.lua"),
        "_addon.name = 'MyLocalAddon'\n_addon.author = 'Taru'\n_addon.version = '0.5'\n_addon.desc = 'Custom helper'\n",
    )
    .unwrap();

    let (items, profiles, catalog_loaded) = scan_windower_inventory(&dir);
    assert!(catalog_loaded);
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0].name, "");
    assert_eq!(profiles[1].name, "Multibox");
    assert_eq!(profiles[1].console_key, "F12");
    assert!((profiles[1].ui_scale - 1.25).abs() < 1e-4);
    assert!(profiles[1].always_enable_gamepad);
    assert!(profiles[1].allow_win_key);

    assert!(!items.iter().any(|i| i.name.eq_ignore_ascii_case("SecretUninstalled")));
    assert!(!items.iter().any(|i| i.name.eq_ignore_ascii_case("Example")));
    assert!(!items.iter().any(|i| i.name.eq_ignore_ascii_case("libs")));

    let luacore = items.iter().find(|i| i.id == "luacore").unwrap();
    assert_eq!(luacore.source, HookItemSource::Required);
    assert!(luacore.installed && luacore.enabled);
    assert_eq!(luacore.version, "4.3.2.1");
    assert!(!luacore.description.is_empty());

    let cfg = items.iter().find(|i| i.id == "config").unwrap();
    assert!(!cfg.installed && !cfg.enabled && cfg.via_init_txt);
    assert_eq!(cfg.description, "Frame rate & clipping");

    let custom_p = items.iter().find(|i| i.id == "customplug").unwrap();
    assert_eq!(custom_p.source, HookItemSource::Custom);
    assert_eq!(custom_p.version, "9.8.7.6");
    assert!(custom_p.has_data_dir);

    let dp = items.iter().find(|i| i.id == "distanceplus").unwrap();
    assert!(dp.installed && dp.enabled && dp.has_data_dir);
    assert_eq!(dp.version, "1.9.0");
    assert_eq!(dp.url.as_deref(), Some("https://github.com/Windower/Lua"));

    let local_a = items.iter().find(|i| i.id == "mylocaladdon").unwrap();
    assert_eq!(local_a.source, HookItemSource::Custom);
    assert!(local_a.via_init_txt && local_a.installed);
    assert_eq!(local_a.author, "Taru");
}

#[test]
fn windower_autoload_preserves_comments_creates_orig_backup_and_guards_luacore() {
    let dir = TestDir::new("hm-windower-autoload");
    let initial = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<!-- header comment preserved -->\r\n",
        "<settings>\r\n",
        "  <!-- <autoload><plugin>CommentedOut</plugin></autoload> -->\r\n",
        "  <launcher>\r\n    <branch>stable</branch>\r\n  </launcher>\r\n",
        "  <profile name=\"\">\r\n    <width>1920</width>\r\n    <consolekey>Insert</consolekey>\r\n  </profile>\r\n",
        "</settings>\r\n"
    );
    fs::write(dir.join("settings.xml"), initial).unwrap();

    toggle_windower_autoload(&dir, HookItemKind::Addon, "GearSwap", true).unwrap();
    assert_eq!(fs::read_to_string(dir.join("settings.xml.crystal-orig")).unwrap(), initial);

    let after_en = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(after_en.contains("<!-- header comment preserved -->"));
    assert!(after_en.contains("<!-- <autoload><plugin>CommentedOut</plugin></autoload> -->"));
    assert!(after_en.contains("<width>1920</width>"));
    assert!(after_en.contains("<plugin>LuaCore</plugin>"));
    assert!(after_en.contains("<addon>GearSwap</addon>"));

    // Disabling LuaCore while GearSwap is enabled must be refused.
    assert!(toggle_windower_autoload(&dir, HookItemKind::Plugin, "LuaCore", false).is_err());

    // Disabling GearSwap keeps the original backup untouched and allows disabling LuaCore afterward.
    toggle_windower_autoload(&dir, HookItemKind::Addon, "GearSwap", false).unwrap();
    assert_eq!(fs::read_to_string(dir.join("settings.xml.crystal-orig")).unwrap(), initial);
    toggle_windower_autoload(&dir, HookItemKind::Plugin, "LuaCore", false).unwrap();
    let (items, _, _) = scan_windower_inventory(&dir);
    assert!(items.is_empty());
}

#[test]
fn windower_profile_save_delete_and_uninstall_preserves_addon_data() {
    let dir = TestDir::new("hm-windower-prof-uninst");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/GearSwap/data")).unwrap();
    fs::create_dir_all(dir.join("addons/GearSwap/libs")).unwrap();
    fs::create_dir_all(dir.join("addons/StatelessAddon")).unwrap();

    fs::write(
        dir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <autoload>
    <plugin>LuaCore</plugin>
    <plugin>Timers</plugin>
    <addon>GearSwap</addon>
  </autoload>
  <profile name="">
    <width>2560</width>
    <height>1440</height>
    <consolekey>Insert</consolekey>
  </profile>
</settings>"#,
    )
    .unwrap();
    fs::write(dir.join("plugins/LuaCore.dll"), b"MZ").unwrap();
    fs::write(dir.join("plugins/Timers.dll"), b"MZ").unwrap();
    fs::write(dir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    fs::write(dir.join("addons/GearSwap/libs/helper.lua"), "return {}").unwrap();
    fs::write(dir.join("addons/GearSwap/data/WHM.lua"), "-- user gearswap").unwrap();
    fs::write(dir.join("addons/StatelessAddon/StatelessAddon.lua"), "_addon.name='StatelessAddon'").unwrap();

    save_windower_profile(
        &dir,
        &WindowerProfileSummary {
            name: String::new(),
            console_key: "Home".into(),
            ui_scale: 1.5,
            always_enable_gamepad: true,
            allow_win_key: false,
        },
    )
    .unwrap();
    save_windower_profile(
        &dir,
        &WindowerProfileSummary {
            name: "DualBox".into(),
            console_key: "F11".into(),
            ui_scale: 1.0,
            always_enable_gamepad: false,
            allow_win_key: true,
        },
    )
    .unwrap();
    let xml = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(xml.contains("<width>2560</width>"));
    assert!(xml.contains("<uiscale>1.5</uiscale>"));
    assert!(xml.contains("<profile name=\"DualBox\">"));
    assert!(delete_windower_profile(&dir, "").is_err());
    delete_windower_profile(&dir, "DualBox").unwrap();
    assert!(!fs::read_to_string(dir.join("settings.xml")).unwrap().contains("DualBox"));

    // Cannot uninstall LuaCore while GearSwap is still enabled.
    assert!(uninstall_windower_item(&dir, HookItemKind::Plugin, "LuaCore").is_err());

    // Uninstalling GearSwap removes code & subdirs but strictly preserves data/WHM.lua.
    uninstall_windower_item(&dir, HookItemKind::Addon, "GearSwap").unwrap();
    assert!(!dir.join("addons/GearSwap/GearSwap.lua").exists());
    assert!(!dir.join("addons/GearSwap/libs").exists());
    assert_eq!(fs::read_to_string(dir.join("addons/GearSwap/data/WHM.lua")).unwrap(), "-- user gearswap");

    // Uninstalling an addon without data/ removes its folder completely.
    uninstall_windower_item(&dir, HookItemKind::Addon, "StatelessAddon").unwrap();
    assert!(!dir.join("addons/StatelessAddon").exists());

    // Uninstalling Timers plugin removes Timers.dll.
    uninstall_windower_item(&dir, HookItemKind::Plugin, "Timers").unwrap();
    assert!(!dir.join("plugins/Timers.dll").exists());
    assert!(uninstall_windower_item(&dir, HookItemKind::Addon, "../GearSwap").is_err());
}

#[test]
fn ashita_inventory_polplugins_ini_and_script_editing_before_wait_preserve_crlf() {
    let dir = TestDir::new("hm-ashita");
    fs::create_dir_all(dir.join("config/boot")).unwrap();
    fs::create_dir_all(dir.join("config/addons/xiris")).unwrap();
    fs::create_dir_all(dir.join("polplugins")).unwrap();
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/libs")).unwrap();
    fs::create_dir_all(dir.join("addons/xiris")).unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();

    let ini_initial = concat!(
        "; Retail Boot Config\r\n",
        "[ashita.boot]\r\n",
        "script = multibox.txt\r\n",
        "\r\n",
        "[ashita.polplugins]\r\n",
        "sandbox = 0\r\n",
        "\r\n",
        "[ashita.polplugins.args]\r\n",
        "sandbox = --isolated\r\n"
    );
    fs::write(dir.join("config/boot/retail.ini"), ini_initial).unwrap();
    let script_initial = concat!(
        "# Ashita startup\r\n",
        "/load minimap\r\n",
        "/bind F12 /fps\r\n",
        "/wait 3\r\n",
        "/exec after_login.txt\r\n"
    );
    fs::write(dir.join("scripts/multibox.txt"), script_initial).unwrap();
    fs::write(dir.join("polplugins/sandbox.dll"), fake_pe_with_version(1, 0, 2, 0)).unwrap();
    fs::write(dir.join("plugins/addons.dll"), fake_pe_with_version(4, 1, 0, 0)).unwrap();
    fs::write(dir.join("plugins/minimap.dll"), fake_pe_with_version(4, 0, 1, 2)).unwrap();
    fs::write(dir.join("addons/libs/common.lua"), "-- lib").unwrap();
    fs::write(
        dir.join("addons/xiris/xiris.lua"),
        "addon.name = 'xiris'; addon.author = 'atom0s'; addon.version = '1.2'; addon.desc = 'Camera';",
    )
    .unwrap();

    let (inis, active_ini, script_name, items, addons_en) = scan_ashita_inventory(&dir, None);
    assert_eq!(inis, vec!["retail.ini".to_string()]);
    assert_eq!(active_ini, "retail.ini");
    assert_eq!(script_name, "multibox.txt");
    assert!(!addons_en);
    assert!(!items.iter().any(|i| i.id == "libs"));
    assert!(items.iter().find(|i| i.id == "minimap").unwrap().enabled);
    assert!(items.iter().find(|i| i.id == "xiris").unwrap().has_data_dir);

    // Toggle POL plugin in INI: updates [ashita.polplugins] without touching [ashita.polplugins.args].
    toggle_ashita_item(&dir, "retail.ini", HookItemKind::PolPlugin, "sandbox", true).unwrap();
    assert_eq!(fs::read_to_string(dir.join("config/boot/retail.ini.crystal-orig")).unwrap(), ini_initial);
    let updated_ini = fs::read_to_string(dir.join("config/boot/retail.ini")).unwrap();
    assert!(updated_ini.contains("sandbox = 1\r\n"));
    assert!(updated_ini.contains("sandbox = --isolated\r\n"));

    // Enabling an addon auto-inserts `/load addons` AND `/addon load xiris` strictly before `/wait 3` (and `/bind`).
    toggle_ashita_item(&dir, "retail.ini", HookItemKind::Addon, "xiris", true).unwrap();
    assert_eq!(fs::read_to_string(dir.join("scripts/multibox.txt.crystal-orig")).unwrap(), script_initial);
    let updated_script = fs::read_to_string(dir.join("scripts/multibox.txt")).unwrap();
    let p_addons = updated_script.find("/load addons\r\n").expect("auto /load addons");
    let p_xiris = updated_script.find("/addon load xiris\r\n").expect("/addon load xiris");
    let p_bind = updated_script.find("/bind F12 /fps\r\n").expect("/bind preserved");
    let p_wait = updated_script.find("/wait 3\r\n").expect("/wait preserved");
    assert!(p_addons < p_xiris && p_xiris < p_bind && p_bind < p_wait);
    assert!(updated_script.contains("# Ashita startup\r\n"));
    assert!(updated_script.contains("/exec after_login.txt\r\n"));

    // Disabling xiris removes `/addon load xiris` cleanly; traversal ini/name are rejected.
    toggle_ashita_item(&dir, "retail.ini", HookItemKind::Addon, "xiris", false).unwrap();
    assert!(!fs::read_to_string(dir.join("scripts/multibox.txt")).unwrap().contains("xiris"));
    assert!(toggle_ashita_item(&dir, "../evil.ini", HookItemKind::Plugin, "minimap", true).is_err());
    assert!(toggle_ashita_item(&dir, "retail.ini", HookItemKind::Plugin, "../evil", true).is_err());
}

#[test]
fn edge_cases_self_closing_uppercase_autoload_missing_section_dup_keys_dll_ci_and_bom() {
    // 1. Windower self-closing `<autoload />` and uppercase `<AUTOLOAD>` tags.
    let wdir = TestDir::new("hm-windower-edges");
    fs::create_dir_all(wdir.join("plugins")).unwrap();
    fs::write(wdir.join("plugins/Config.dll"), fake_pe_with_version(1, 0, 0, 0)).unwrap();
    fs::write(
        wdir.join("settings.xml"),
        "<?xml version=\"1.0\"?>\n<settings>\n  <autoload />\n  <profile name=\"\" />\n</settings>\n",
    )
    .unwrap();
    toggle_windower_autoload(&wdir, HookItemKind::Plugin, "Config", true).unwrap();
    assert!(fs::read_to_string(wdir.join("settings.xml")).unwrap().contains("<plugin>Config</plugin>"));

    fs::write(
        wdir.join("settings.xml"),
        "<?xml version=\"1.0\"?>\n<SETTINGS>\n  <AUTOLOAD>\n    <PLUGIN>Config</PLUGIN>\n  </AUTOLOAD>\n</SETTINGS>\n",
    )
    .unwrap();
    let (w_items, _, _) = scan_windower_inventory(&wdir);
    assert!(w_items.iter().find(|i| i.id == "config").unwrap().enabled);
    toggle_windower_autoload(&wdir, HookItemKind::Plugin, "Config", false).unwrap();
    let (w_items2, _, _) = scan_windower_inventory(&wdir);
    assert!(!w_items2.iter().find(|i| i.id == "config").unwrap().enabled);

    // 2. Ashita missing [ashita.polplugins] creation, duplicate key disable, .DLL case-insensitive, & UTF-8 BOM.
    let adir = TestDir::new("hm-ashita-edges");
    fs::create_dir_all(adir.join("config/boot")).unwrap();
    fs::create_dir_all(adir.join("polplugins")).unwrap();
    fs::create_dir_all(adir.join("plugins")).unwrap();
    fs::create_dir_all(adir.join("scripts")).unwrap();
    fs::write(adir.join("polplugins/sandbox.dll"), fake_pe_with_version(1, 0, 0, 0)).unwrap();
    fs::write(adir.join("plugins/minimap.dll"), fake_pe_with_version(4, 0, 0, 0)).unwrap();

    // UTF-8 BOM + no [ashita.polplugins] section yet.
    fs::write(adir.join("config/boot/bom.ini"), "\u{FEFF}[ashita.boot]\r\nscript = bom.txt\r\n").unwrap();
    fs::write(adir.join("scripts/bom.txt"), "\u{FEFF}/load MiniMap.DLL\r\n/wait 3\r\n").unwrap();

    let (_, active, script, a_items, _) = scan_ashita_inventory(&adir, Some("bom.ini"));
    assert_eq!(active, "bom.ini");
    assert_eq!(script, "bom.txt");
    assert!(a_items.iter().find(|i| i.id == "minimap").unwrap().enabled);

    // Disabling minimap removes `/load MiniMap.DLL` (case-insensitive .DLL match + BOM).
    toggle_ashita_item(&adir, "bom.ini", HookItemKind::Plugin, "minimap", false).unwrap();
    let (_, _, _, a_items2, _) = scan_ashita_inventory(&adir, Some("bom.ini"));
    assert!(!a_items2.iter().find(|i| i.id == "minimap").unwrap().enabled);

    // Enabling sandbox creates [ashita.polplugins] when absent.
    toggle_ashita_item(&adir, "bom.ini", HookItemKind::PolPlugin, "sandbox", true).unwrap();
    let ini_after = fs::read_to_string(adir.join("config/boot/bom.ini")).unwrap();
    assert!(ini_after.contains("[ashita.polplugins]\r\nsandbox = 1\r\n"));

    // Duplicate key lines in [ashita.polplugins]: disabling must set ALL occurrences to 0.
    fs::write(
        adir.join("config/boot/bom.ini"),
        "\u{FEFF}[ashita.polplugins]\r\nsandbox = 1\r\nSANDBOX = 1\r\n",
    )
    .unwrap();
    toggle_ashita_item(&adir, "bom.ini", HookItemKind::PolPlugin, "sandbox", false).unwrap();
    let dup_after = fs::read_to_string(adir.join("config/boot/bom.ini")).unwrap();
    assert!(dup_after.contains("sandbox = 0\r\n"));
    assert!(dup_after.contains("SANDBOX = 0\r\n"));
    let (_, _, _, a_items3, _) = scan_ashita_inventory(&adir, Some("bom.ini"));
    assert!(!a_items3.iter().find(|i| i.id == "sandbox").unwrap().enabled);
}

#[test]
fn ashita_default_boot_ini_prefers_example_retail_over_privateserver() {
    let dir = TestDir::new("hm-ashita-retail-ini");
    fs::create_dir_all(dir.join("config/boot")).unwrap();
    fs::write(dir.join("config/boot/example-privateserver.ini"), "[ashita.boot]\nscript = priv.txt\n").unwrap();
    fs::write(dir.join("config/boot/example-retail.ini"), "[ashita.boot]\nscript = retail.txt\n").unwrap();
    fs::write(dir.join("config/boot/example.ini"), "[ashita.boot]\nscript = default.txt\n").unwrap();

    let (_, active, script, _, _) = scan_ashita_inventory(&dir, None);
    assert_eq!(active, "example-retail.ini");
    assert_eq!(script, "retail.txt");

    // Non-example user INI still takes priority over example-retail.ini.
    fs::write(dir.join("config/boot/custom.ini"), "[ashita.boot]\nscript = custom.txt\n").unwrap();
    let (_, active2, script2, _, _) = scan_ashita_inventory(&dir, None);
    assert_eq!(active2, "custom.ini");
    assert_eq!(script2, "custom.txt");
}

#[test]
fn windower_init_txt_recursive_exec_semicolon_reload_and_confinement() {
    let dir = TestDir::new("hm-windower-init-rec");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/GearSwap")).unwrap();
    fs::create_dir_all(dir.join("addons/Send")).unwrap();
    fs::create_dir_all(dir.join("addons/TimersA")).unwrap();
    fs::create_dir_all(dir.join("addons/Escaped")).unwrap();
    fs::create_dir_all(dir.join("scripts/sub")).unwrap();

    fs::write(dir.join("plugins/LuaCore.dll"), b"MZ").unwrap();
    fs::write(dir.join("plugins/Config.dll"), b"MZ").unwrap();
    fs::write(dir.join("plugins/DelayMeNot.dll"), b"MZ").unwrap();
    fs::write(dir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    fs::write(dir.join("addons/Send/Send.lua"), "_addon.name='Send'").unwrap();
    fs::write(dir.join("addons/TimersA/TimersA.lua"), "_addon.name='TimersA'").unwrap();
    fs::write(dir.join("addons/Escaped/Escaped.lua"), "_addon.name='Escaped'").unwrap();
    // Outside scripts/ — traversal exec MUST ignore this.
    fs::write(dir.join("escaped.txt"), "lua load Escaped\n").unwrap();

    fs::write(
        dir.join("settings.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <autoload>
    <plugin>LuaCore</plugin>
    <plugin>DelayMeNot</plugin>
    <addon>Send</addon>
  </autoload>
  <profile name="">
    <initcommand>load Config.dll; lua reload GearSwap; exec init.txt</initcommand>
  </profile>
</settings>"#,
    )
    .unwrap();
    fs::write(
        dir.join("scripts/init.txt"),
        "// top comment\nexec sub/extra.txt\nexec ../escaped.txt\nexec loop_a.txt\n",
    )
    .unwrap();
    fs::write(
        dir.join("scripts/sub/extra.txt"),
        "lua r TimersA; load DelayMeNot\n",
    )
    .unwrap();
    // Mutual cycle must terminate cleanly without hanging.
    fs::write(dir.join("scripts/loop_a.txt"), "exec loop_b.txt\n").unwrap();
    fs::write(dir.join("scripts/loop_b.txt"), "exec loop_a.txt\n").unwrap();

    let (items, _, _) = scan_windower_inventory(&dir);
    let find = |id: &str| items.iter().find(|i| i.id == id).unwrap();

    assert_eq!(find("luacore").autoload_order, Some(1));
    assert_eq!(find("delaymenot").autoload_order, Some(2));
    assert_eq!(find("send").autoload_order, Some(1));

    assert!(find("config").via_init_txt);
    assert_eq!(find("config").init_txt_order, Some(1));
    assert!(find("delaymenot").via_init_txt);
    assert_eq!(find("delaymenot").init_txt_order, Some(2));

    assert!(find("gearswap").via_init_txt);
    assert_eq!(find("gearswap").init_txt_order, Some(1));
    assert!(find("timersa").via_init_txt);
    assert_eq!(find("timersa").init_txt_order, Some(2));

    // Traversal outside scripts/ was blocked.
    assert!(!find("escaped").via_init_txt);
    assert!(windower_init_loads_item(&dir, HookItemKind::Addon, "GearSwap"));
    assert!(windower_init_loads_item(&dir, HookItemKind::Plugin, "Config"));
    assert!(!windower_init_loads_item(&dir, HookItemKind::Addon, "Escaped"));
}

#[test]
fn windower_autoload_preserves_inline_comments_reorders_cleans_duplicates_and_syncs_display() {
    let dir = TestDir::new("hm-windower-order-clean");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/GearSwap")).unwrap();
    fs::create_dir_all(dir.join("addons/Send")).unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();

    fs::write(dir.join("plugins/LuaCore.dll"), b"MZ").unwrap();
    fs::write(dir.join("plugins/Config.dll"), b"MZ").unwrap();
    fs::write(dir.join("plugins/Timers.dll"), b"MZ").unwrap();
    fs::write(dir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    fs::write(dir.join("addons/Send/Send.lua"), "_addon.name='Send'").unwrap();

    fs::write(
        dir.join("settings.xml"),
        concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
            "<settings>\r\n",
            "  <autoload>\r\n",
            "    <plugin>LuaCore</plugin>\r\n",
            "    <!-- keep this comment between plugins -->\r\n",
            "    <plugin>Config</plugin>\r\n",
            "    <plugin>Timers</plugin>\r\n",
            "    <!-- addon comment stays near addons -->\r\n",
            "    <addon>GearSwap</addon>\r\n",
            "    <addon>Send</addon>\r\n",
            "  </autoload>\r\n",
            "  <profile name=\"\">\r\n",
            "    <width>1280</width>\r\n",
            "    <height>720</height>\r\n",
            "    <windowmode>Windowed</windowmode>\r\n",
            "    <uiscale>1.25</uiscale>\r\n",
            "  </profile>\r\n",
            "</settings>\r\n"
        ),
    )
    .unwrap();
    // Reordering Timers up swaps it with Config and keeps inline comments in place.
    reorder_windower_autoload(&dir, HookItemKind::Plugin, "Timers", true).unwrap();
    let after_reorder = fs::read_to_string(dir.join("settings.xml")).unwrap();
    let p_luacore = after_reorder.find("<plugin>LuaCore</plugin>").unwrap();
    let p_comment = after_reorder.find("<!-- keep this comment between plugins -->").unwrap();
    let p_timers = after_reorder.find("<plugin>Timers</plugin>").unwrap();
    let p_config = after_reorder.find("<plugin>Config</plugin>").unwrap();
    let p_addon_comment = after_reorder.find("<!-- addon comment stays near addons -->").unwrap();
    assert!(p_luacore < p_comment && p_comment < p_timers && p_timers < p_config && p_config < p_addon_comment);

    // init.txt loads LuaCore, Config, and GearSwap (while Send stays ONLY in <autoload>).
    fs::write(
        dir.join("scripts/init.txt"),
        "load LuaCore\nload Config\nlua load GearSwap\n",
    )
    .unwrap();

    // Overlap count excludes LuaCore because non-init.txt addon `Send` still needs it.
    let (init_cnt, overlap_before) = windower_init_and_overlap_counts(&dir);
    assert_eq!(init_cnt, 3);
    assert_eq!(overlap_before, 2); // Config + GearSwap

    // Clean duplicates removes Config and GearSwap from <autoload>, keeps LuaCore + Timers + Send!
    let removed = clean_windower_init_duplicates(&dir).unwrap();
    assert_eq!(removed, 2);
    let after_clean = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(after_clean.contains("<plugin>LuaCore</plugin>"));
    assert!(after_clean.contains("<plugin>Timers</plugin>"));
    assert!(after_clean.contains("<addon>Send</addon>"));
    assert!(!after_clean.contains("<plugin>Config</plugin>"));
    assert!(!after_clean.contains("<addon>GearSwap</addon>"));
    assert_eq!(windower_init_and_overlap_counts(&dir).1, 0);

    // Profile display parsing & 1-click display sync.
    let displays_before = parse_windower_profile_displays(&dir);
    assert_eq!(displays_before[0].width, Some(1280));
    assert_eq!(displays_before[0].height, Some(720));
    assert_eq!(displays_before[0].window_mode.as_deref(), Some("Windowed"));
    assert!((displays_before[0].ui_scale - 1.25).abs() < 0.01);

    sync_windower_profile_display(&dir, "", 2560, 1440, 3).unwrap();
    let displays_after = parse_windower_profile_displays(&dir);
    assert_eq!(displays_after[0].width, Some(2560));
    assert_eq!(displays_after[0].height, Some(1440));
    assert_eq!(displays_after[0].window_mode.as_deref(), Some("Borderless"));
}

#[test]
fn ashita_script_preserves_wait_ordering_scans_exec_and_reorders_in_place() {
    let dir = TestDir::new("hm-ashita-order-exec");
    fs::create_dir_all(dir.join("config/boot")).unwrap();
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/fps")).unwrap();
    fs::create_dir_all(dir.join("addons/luashitacast")).unwrap();
    fs::create_dir_all(dir.join("addons/subaddon")).unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();

    fs::write(dir.join("plugins/addons.dll"), fake_pe_with_version(4, 1, 0, 0)).unwrap();
    fs::write(dir.join("plugins/minimap.dll"), fake_pe_with_version(4, 0, 0, 0)).unwrap();
    fs::write(dir.join("addons/fps/fps.lua"), "addon.name='fps'").unwrap();
    fs::write(dir.join("addons/luashitacast/luashitacast.lua"), "addon.name='luashitacast'").unwrap();
    fs::write(dir.join("addons/subaddon/subaddon.lua"), "addon.name='subaddon'").unwrap();

    fs::write(
        dir.join("config/boot/retail.ini"),
        "[ashita.boot]\r\nscript = main.txt\r\n",
    )
    .unwrap();
    fs::write(
        dir.join("scripts/main.txt"),
        concat!(
            "# header\r\n",
            "/load minimap\r\n",
            "/wait 3\r\n",
            "/load addons\r\n",
            "/addon load fps\r\n",
            "/addon load luashitacast\r\n",
            "/bind F12 /fps\r\n",
            "/exec extra.txt\r\n"
        ),
    )
    .unwrap();
    fs::write(dir.join("scripts/extra.txt"), "/addon load subaddon\r\n").unwrap();

    // Enabling an already-present addon placed AFTER /wait must NEVER delete or relocate it or /load addons!
    toggle_ashita_item(&dir, "retail.ini", HookItemKind::Addon, "fps", true).unwrap();
    let after_noop = fs::read_to_string(dir.join("scripts/main.txt")).unwrap();
    assert!(after_noop.find("/wait 3").unwrap() < after_noop.find("/load addons").unwrap());
    assert!(after_noop.find("/load addons").unwrap() < after_noop.find("/addon load fps").unwrap());

    // Sub-script /exec item shows via_init_txt with init_txt_order = 1.
    let (_, _, _, items, addons_en) = scan_ashita_inventory(&dir, Some("retail.ini"));
    assert!(addons_en);
    let sub = items.iter().find(|i| i.id == "subaddon").unwrap();
    assert!(sub.via_init_txt);
    assert_eq!(sub.init_txt_order, Some(1));
    assert_eq!(items.iter().find(|i| i.id == "fps").unwrap().autoload_order, Some(1));
    assert_eq!(items.iter().find(|i| i.id == "luashitacast").unwrap().autoload_order, Some(2));

    // Reordering luashitacast up swaps it in-place with fps without disturbing /wait, /bind, or /exec.
    reorder_ashita_item(&dir, "retail.ini", HookItemKind::Addon, "luashitacast", true).unwrap();
    let after_swap = fs::read_to_string(dir.join("scripts/main.txt")).unwrap();
    let p_wait = after_swap.find("/wait 3\r\n").unwrap();
    let p_lsc = after_swap.find("/addon load luashitacast\r\n").unwrap();
    let p_fps = after_swap.find("/addon load fps\r\n").unwrap();
    let p_bind = after_swap.find("/bind F12 /fps\r\n").unwrap();
    let p_exec = after_swap.find("/exec extra.txt\r\n").unwrap();
    assert!(p_wait < p_lsc && p_lsc < p_fps && p_fps < p_bind && p_bind < p_exec);
}

#[test]
fn windower_and_ashita_exec_tokenize_first_arg_with_quotes_extra_args_and_comments() {
    // 1. Windower `exec sub.txt arg1`, quoted path with extra arg, and `input /exec sub2.txt arg1`.
    let wdir = TestDir::new("hm-windower-exec-args");
    fs::create_dir_all(wdir.join("plugins")).unwrap();
    fs::create_dir_all(wdir.join("addons/ArgAddon")).unwrap();
    fs::create_dir_all(wdir.join("addons/QuotedAddon")).unwrap();
    fs::create_dir_all(wdir.join("addons/InputAddon")).unwrap();
    fs::create_dir_all(wdir.join("scripts/my sub")).unwrap();
    fs::write(wdir.join("addons/ArgAddon/ArgAddon.lua"), "_addon.name='ArgAddon'").unwrap();
    fs::write(
        wdir.join("addons/QuotedAddon/QuotedAddon.lua"),
        "_addon.name='QuotedAddon'",
    )
    .unwrap();
    fs::write(
        wdir.join("addons/InputAddon/InputAddon.lua"),
        "_addon.name='InputAddon'",
    )
    .unwrap();
    fs::write(
        wdir.join("scripts/init.txt"),
        concat!(
            "exec sub.txt arg1 arg2\n",
            "exec \"my sub/quoted.txt\" extra_arg\n",
            "input /exec via_input.txt arg1\n",
        ),
    )
    .unwrap();
    fs::write(wdir.join("scripts/sub.txt"), "lua load ArgAddon\n").unwrap();
    fs::write(wdir.join("scripts/my sub/quoted.txt"), "lua load QuotedAddon\n").unwrap();
    fs::write(wdir.join("scripts/via_input.txt"), "lua load InputAddon\n").unwrap();

    let (w_items, _, _) = scan_windower_inventory(&wdir);
    for (id, expected_order) in [
        ("argaddon", Some(1)),
        ("quotedaddon", Some(2)),
        ("inputaddon", Some(3)),
    ] {
        let item = w_items.iter().find(|i| i.id == id).unwrap();
        assert!(item.via_init_txt, "expected {id} tracked via init/exec");
        assert_eq!(item.init_txt_order, expected_order);
    }

    // 2. Ashita `/exec sub.txt # comment`, `; comment`, and quoted path with trailing comment.
    let adir = TestDir::new("hm-ashita-exec-comments");
    fs::create_dir_all(adir.join("config/boot")).unwrap();
    fs::create_dir_all(adir.join("addons/HashSub")).unwrap();
    fs::create_dir_all(adir.join("addons/SemiSub")).unwrap();
    fs::create_dir_all(adir.join("addons/QuotedSub")).unwrap();
    fs::create_dir_all(adir.join("scripts/sub dir")).unwrap();
    fs::write(adir.join("addons/HashSub/HashSub.lua"), "addon.name='HashSub'").unwrap();
    fs::write(adir.join("addons/SemiSub/SemiSub.lua"), "addon.name='SemiSub'").unwrap();
    fs::write(adir.join("addons/QuotedSub/QuotedSub.lua"), "addon.name='QuotedSub'").unwrap();
    fs::write(
        adir.join("config/boot/retail.ini"),
        "[ashita.boot]\nscript = main.txt\n",
    )
    .unwrap();
    fs::write(
        adir.join("scripts/main.txt"),
        concat!(
            "/exec sub.txt # trailing comment\n",
            "/exec semi.txt;inline semicolon comment\n",
            "/exec \"sub dir/quoted.txt\" # quoted target\n",
        ),
    )
    .unwrap();
    fs::write(adir.join("scripts/sub.txt"), "/addon load HashSub\n").unwrap();
    fs::write(adir.join("scripts/semi.txt"), "/addon load SemiSub\n").unwrap();
    fs::write(
        adir.join("scripts/sub dir/quoted.txt"),
        "/addon load QuotedSub\n",
    )
    .unwrap();

    let (_, _, _, a_items, _) = scan_ashita_inventory(&adir, Some("retail.ini"));
    for (id, expected_order) in [
        ("hashsub", Some(1)),
        ("semisub", Some(2)),
        ("quotedsub", Some(3)),
    ] {
        let item = a_items.iter().find(|i| i.id == id).unwrap();
        assert!(item.via_init_txt, "expected {id} tracked via /exec");
        assert_eq!(item.init_txt_order, expected_order);
    }
}

#[test]
fn windower_init_quote_aware_semicolon_and_comment_parsing_protects_autoload() {
    let dir = TestDir::new("hm-windower-quote-init");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::create_dir_all(dir.join("addons/GearSwap")).unwrap();
    fs::create_dir_all(dir.join("addons/FakeAddon")).unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(dir.join("plugins/Config.dll"), b"MZ").unwrap();
    fs::write(dir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    fs::write(dir.join("addons/FakeAddon/FakeAddon.lua"), "_addon.name='FakeAddon'").unwrap();
    fs::write(
        dir.join("settings.xml"),
        concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
            "<settings>\n",
            "  <autoload>\n",
            "    <plugin>LuaCore</plugin>\n",
            "    <addon>GearSwap</addon>\n",
            "  </autoload>\n",
            "  <profile name=\"\"></profile>\n",
            "</settings>\n"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("scripts/init.txt"),
        concat!(
            "bind ^r \"lua unload gearswap; lua load gearswap\" // reload bind\n",
            "alias gs \"echo https://windower.net; lua load FakeAddon\"\n",
            "echo https://windower.net; load Config // lua load FakeAddon\n",
            "// lua load GearSwap\n",
        ),
    )
    .unwrap();

    assert!(!windower_init_loads_item(&dir, HookItemKind::Addon, "GearSwap"));
    assert!(!windower_init_loads_item(&dir, HookItemKind::Addon, "FakeAddon"));
    assert!(windower_init_loads_item(&dir, HookItemKind::Plugin, "Config"));
    assert_eq!(clean_windower_init_duplicates(&dir).unwrap(), 0);
    let xml = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(xml.contains("<addon>GearSwap</addon>"));
}

#[test]
fn windower_profile_rename_in_place_preserves_all_non_summary_tags() {
    let dir = TestDir::new("hm-windower-rename-preserve");
    fs::write(
        dir.join("settings.xml"),
        concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
            "<settings>\r\n",
            "  <profile name=\"\">\r\n",
            "    <consolekey>Insert</consolekey>\r\n",
            "  </profile>\r\n",
            "  <profile name=\"MainBox\">\r\n",
            "    <width>2560</width>\r\n",
            "    <height>1440</height>\r\n",
            "    <windowmode>Borderless</windowmode>\r\n",
            "    <uiwidth>1920</uiwidth>\r\n",
            "    <uiheight>1080</uiheight>\r\n",
            "    <supersampling>2</supersampling>\r\n",
            "    <initcommand>exec custom.txt</initcommand>\r\n",
            "    <consolekey>Insert</consolekey>\r\n",
            "    <uiscale>1</uiscale>\r\n",
            "  </profile>\r\n",
            "  <profile name=\"AltBox\">\r\n",
            "    <width>1280</width>\r\n",
            "  </profile>\r\n",
            "</settings>\r\n"
        ),
    )
    .unwrap();

    // Collision with an existing profile is rejected cleanly without mutating settings.xml.
    let collide = WindowerProfileSummary {
        name: "AltBox".into(),
        ..Default::default()
    };
    assert!(save_windower_profile_with_rename(&dir, &collide, Some("MainBox")).is_err());

    // Renaming MainBox -> MainRenamed updates only name + 4 summary tags, preserving all others.
    let renamed = WindowerProfileSummary {
        name: "MainRenamed".into(),
        console_key: "F11".into(),
        ui_scale: 1.5,
        always_enable_gamepad: true,
        allow_win_key: true,
    };
    save_windower_profile_with_rename(&dir, &renamed, Some("MainBox")).unwrap();
    let xml = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(xml.contains("<profile name=\"MainRenamed\">"));
    assert!(!xml.contains("<profile name=\"MainBox\">"));
    assert!(xml.contains("<width>2560</width>"));
    assert!(xml.contains("<height>1440</height>"));
    assert!(xml.contains("<windowmode>Borderless</windowmode>"));
    assert!(xml.contains("<uiwidth>1920</uiwidth>"));
    assert!(xml.contains("<uiheight>1080</uiheight>"));
    assert!(xml.contains("<supersampling>2</supersampling>"));
    assert!(xml.contains("<initcommand>exec custom.txt</initcommand>"));
    assert!(xml.contains("<consolekey>F11</consolekey>"));
    assert!(xml.contains("<uiscale>1.5</uiscale>"));
    assert!(xml.contains("<alwaysenablegamepad>true</alwaysenablegamepad>"));
    assert!(xml.contains("<allowwinkey>true</allowwinkey>"));

    // Case-only rename works in place without colliding with itself.
    let recased = WindowerProfileSummary {
        name: "mainrenamed".into(),
        ..renamed
    };
    save_windower_profile_with_rename(&dir, &recased, Some("MainRenamed")).unwrap();
    let xml2 = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(xml2.contains("<profile name=\"mainrenamed\">"));
    assert!(xml2.contains("<supersampling>2</supersampling>"));
}

#[test]
fn windower_default_initcommand_never_falls_back_to_named_profile() {
    let dir = TestDir::new("hm-windower-default-initcmd");
    fs::create_dir_all(dir.join("addons/GearSwap")).unwrap();
    fs::write(dir.join("addons/GearSwap/GearSwap.lua"), "_addon.name='GearSwap'").unwrap();
    fs::write(
        dir.join("settings.xml"),
        concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
            "<settings>\n",
            "  <autoload>\n",
            "    <plugin>LuaCore</plugin>\n",
            "    <addon>GearSwap</addon>\n",
            "  </autoload>\n",
            "  <profile name=\"\">\n",
            "    <consolekey>Insert</consolekey>\n",
            "  </profile>\n",
            "  <profile name=\"SpecialBox\">\n",
            "    <initcommand>lua load GearSwap</initcommand>\n",
            "  </profile>\n",
            "</settings>\n"
        ),
    )
    .unwrap();

    assert!(!windower_init_loads_item(&dir, HookItemKind::Addon, "GearSwap"));
    assert_eq!(windower_init_and_overlap_counts(&dir), (0, 0));
    assert_eq!(clean_windower_init_duplicates(&dir).unwrap(), 0);
    let xml = fs::read_to_string(dir.join("settings.xml")).unwrap();
    assert!(xml.contains("<addon>GearSwap</addon>"));
}

#[test]
fn windower_and_ashita_reorder_skips_via_init_txt_overlap_and_guards_ashita_dependencies() {
    // 1. Windower: [Zeta, DupPlug, Alpha] where DupPlug is also in init.txt.
    // Moving Zeta down skips DupPlug and swaps directly with Alpha, avoiding any trap.
    let wdir = TestDir::new("hm-windower-skip-overlap");
    fs::create_dir_all(wdir.join("scripts")).unwrap();
    fs::write(
        wdir.join("settings.xml"),
        concat!(
            "<settings>\n",
            "  <autoload>\n",
            "    <plugin>Zeta</plugin>\n",
            "    <plugin>DupPlug</plugin>\n",
            "    <plugin>Alpha</plugin>\n",
            "  </autoload>\n",
            "  <profile name=\"\"></profile>\n",
            "</settings>\n"
        ),
    )
    .unwrap();
    fs::write(wdir.join("scripts/init.txt"), "load DupPlug\n").unwrap();

    reorder_windower_autoload(&wdir, HookItemKind::Plugin, "Zeta", false).unwrap();
    let after_down = fs::read_to_string(wdir.join("settings.xml")).unwrap();
    assert!(
        after_down.find("<plugin>Alpha</plugin>").unwrap()
            < after_down.find("<plugin>DupPlug</plugin>").unwrap()
            && after_down.find("<plugin>DupPlug</plugin>").unwrap()
                < after_down.find("<plugin>Zeta</plugin>").unwrap()
    );
    reorder_windower_autoload(&wdir, HookItemKind::Plugin, "Zeta", true).unwrap();
    let after_up = fs::read_to_string(wdir.join("settings.xml")).unwrap();
    assert!(
        after_up.find("<plugin>Zeta</plugin>").unwrap()
            < after_up.find("<plugin>DupPlug</plugin>").unwrap()
            && after_up.find("<plugin>DupPlug</plugin>").unwrap()
                < after_up.find("<plugin>Alpha</plugin>").unwrap()
    );

    // 2. Ashita: skips /exec overlap, deduplicates repeated /load lines, blocks /wait crossings,
    // and keeps `/load addons` pinned above `/addon load`.
    let adir = TestDir::new("hm-ashita-reorder-guards");
    fs::create_dir_all(adir.join("config/boot")).unwrap();
    fs::create_dir_all(adir.join("scripts")).unwrap();
    fs::write(adir.join("config/boot/retail.ini"), "[ashita.boot]\nscript = main.txt\n").unwrap();
    fs::write(adir.join("scripts/sub.txt"), "/load dupplug\n").unwrap();
    fs::write(
        adir.join("scripts/main.txt"),
        concat!(
            "/load addons\n",
            "/load zeta\n",
            "/load zeta\n",
            "/load dupplug\n",
            "/load alpha\n",
            "/addon load fps\n",
            "/load afteraddon\n",
            "/wait 3\n",
            "/load lateplug\n",
            "/exec sub.txt\n",
        ),
    )
    .unwrap();

    // Moving zeta down deduplicates the repeated `/load zeta` AND skips `dupplug` (from /exec)
    // so `alpha` immediately moves ahead of `zeta` in one click.
    reorder_ashita_item(&adir, "retail.ini", HookItemKind::Plugin, "zeta", false).unwrap();
    let s1 = fs::read_to_string(adir.join("scripts/main.txt")).unwrap();
    assert!(s1.find("/load alpha\n").unwrap() < s1.find("/load zeta\n").unwrap());

    // Moving `lateplug` up across `/wait 3` is rejected.
    assert!(reorder_ashita_item(&adir, "retail.ini", HookItemKind::Plugin, "lateplug", true).is_err());

    // Moving `/load addons` down below `/addon load fps` is rejected.
    fs::write(
        adir.join("scripts/main.txt"),
        concat!(
            "/load addons\n",
            "/addon load fps\n",
            "/load minimap\n",
        ),
    )
    .unwrap();
    assert!(reorder_ashita_item(&adir, "retail.ini", HookItemKind::Plugin, "addons", false).is_err());
    assert!(reorder_ashita_item(&adir, "retail.ini", HookItemKind::Plugin, "minimap", true).is_err());
}
