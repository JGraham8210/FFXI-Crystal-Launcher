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
