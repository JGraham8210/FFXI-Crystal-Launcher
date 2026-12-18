//! Unit tests for GitHub repository parsing, Smart HTTP `info/refs`, PE32 export
//! classification, static Lua capability scanning, framework classification, and persistence.

use super::github::{apply_unpacked_github_update, copy_github_addon_tree};
use super::*;
use crate::util::TestDir;
use std::collections::BTreeSet;
use std::fs;

fn synthetic_pe32_with_exports(exports: &[&str]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
    buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    let opt_size = 224u16;
    buf[pe + 20..pe + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt = pe + 24;
    buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32
    // NumberOfRvaAndSizes = 16
    buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    // Export directory at RVA 0x1000 (file offset 0x400)
    buf[opt + 96..opt + 100].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 100..opt + 104].copy_from_slice(&0x200u32.to_le_bytes());
    // Section header: VSize=0x400, VAddr=0x1000, RawSize=0x400, RawPtr=0x400
    let sec = opt + opt_size as usize;
    buf[sec..sec + 6].copy_from_slice(b".edata");
    buf[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());

    let exp = 0x400usize;
    buf[exp + 24..exp + 28].copy_from_slice(&(exports.len() as u32).to_le_bytes());
    let names_off = exp + 0x40;
    let names_rva = 0x1040u32;
    buf[exp + 32..exp + 36].copy_from_slice(&names_rva.to_le_bytes());
    let mut str_off = names_off + exports.len() * 4 + 8;
    for (i, sym) in exports.iter().enumerate() {
        let sym_rva = 0x1000u32 + (str_off - exp) as u32;
        buf[names_off + i * 4..names_off + i * 4 + 4].copy_from_slice(&sym_rva.to_le_bytes());
        buf[str_off..str_off + sym.len()].copy_from_slice(sym.as_bytes());
        buf[str_off + sym.len()] = 0;
        str_off += sym.len() + 1;
    }
    buf
}

fn pkt_line(payload: &str) -> Vec<u8> {
    let total = payload.len() + 4;
    let mut out = format!("{total:04x}").into_bytes();
    out.extend_from_slice(payload.as_bytes());
    out
}

#[test]
fn parses_github_slugs_and_urls_and_rejects_unsafe_inputs() {
    let r1 = parse_github_repo_input("AkadenTK/superwarp").unwrap();
    assert_eq!((r1.owner.as_str(), r1.repo.as_str(), r1.branch.as_deref()), ("AkadenTK", "superwarp", None));

    let r2 = parse_github_repo_input("https://github.com/ThornyFFXI/LuAshitacast.git").unwrap();
    assert_eq!((r2.owner.as_str(), r2.repo.as_str(), r2.branch.as_deref()), ("ThornyFFXI", "LuAshitacast", None));

    let r3 = parse_github_repo_input("https://github.com/KenshiDRK/Addons/tree/release/v2").unwrap();
    assert_eq!((r3.owner.as_str(), r3.repo.as_str(), r3.branch.as_deref()), ("KenshiDRK", "Addons", Some("release/v2")));

    // Multi-byte UTF-8 inputs must return clean errors and never panic on char boundaries.
    assert!(parse_github_repo_input("owner/日本語").is_err());
    assert!(parse_github_repo_input("https://github.com/owner/repo/tree/bad..ref").is_err());
    assert!(parse_github_repo_input("https://gitlab.com/foo/bar").is_err());
    assert!(parse_github_repo_input("https://user@github.com/foo/bar").is_err());
    assert!(parse_github_repo_input("owner/..").is_err());
    assert!(parse_github_repo_input("onlyone").is_err());
    assert!(is_safe_subpath(""));
    assert!(is_safe_subpath("addons/PartyBuffs"));
    assert!(!is_safe_subpath("../escape"));
    assert!(!is_safe_subpath("/abs/path"));
    assert!(!is_safe_subpath("addons/CON"));
    assert!(!is_safe_subpath("addons/bad."));
}

#[test]
fn parses_git_smart_http_info_refs_with_symref_and_branch_selection() {
    let sha_main = "0123456789abcdef0123456789abcdef01234567";
    let sha_dev = "fedcba9876543210fedcba9876543210fedcba98";
    let mut body = Vec::new();
    body.extend(pkt_line("# service=git-upload-pack\n"));
    body.extend(b"0000");
    body.extend(pkt_line(&format!("{sha_main} HEAD\0multi_ack symref=HEAD:refs/heads/live agent=git/github\n")));
    body.extend(pkt_line(&format!("{sha_main} refs/heads/live\n")));
    body.extend(pkt_line(&format!("{sha_dev} refs/heads/dev\n")));
    body.extend(b"0000");

    assert_eq!(parse_git_smart_http_refs(&body, None).unwrap(), ("live".into(), sha_main.into()));
    assert_eq!(parse_git_smart_http_refs(&body, Some("dev")).unwrap(), ("dev".into(), sha_dev.into()));
    assert!(parse_git_smart_http_refs(&body, Some("nonexistent")).is_err());
}

#[test]
fn classifies_pe32_dlls_by_export_table_without_executing() {
    assert_eq!(
        classify_pe32_bytes(&synthetic_pe32_with_exports(&["expCreatePlugin", "expDestroyPlugin", "expGetInterfaceVersion"])),
        PeDllClassification::AshitaV4Plugin
    );
    assert_eq!(
        classify_pe32_bytes(&synthetic_pe32_with_exports(&["expCreatePolPlugin", "expDestroyPlugin", "expGetInterfaceVersion"])),
        PeDllClassification::AshitaV4PolPlugin
    );
    assert_eq!(
        classify_pe32_bytes(&synthetic_pe32_with_exports(&["CreatePlugin", "CreatePluginInfo", "GetInterfaceVersion"])),
        PeDllClassification::AshitaV3Legacy
    );
    assert_eq!(
        classify_pe32_bytes(&synthetic_pe32_with_exports(&["CreateInstance", "GetInterfaceVersion"])),
        PeDllClassification::Windower4Plugin
    );
    assert_eq!(classify_pe32_bytes(b"not a pe"), PeDllClassification::Unknown);
}

#[test]
fn static_capability_scanner_ignores_comments_and_flags_rce_and_bytecode() {
    let safe_lua = b"-- windower.execute('calc.exe') in comment\n_addon.name = 'Safe'\nwindower.add_to_chat(1, 'hi')\n";
    let mut safe_flags = BTreeSet::new();
    scan_lua_bytes_capabilities(safe_lua, &mut safe_flags);
    assert!(safe_flags.is_empty());

    let risky_lua = br#"
        local ffi = require('ffi')
        local http = require('socket.http')
        ashita.misc.execute('powershell.exe', '')
        local f = io.open('secret.txt', 'r')
        local clip = windower.get_from_clipboard()
    "#;
    let mut risky_flags = BTreeSet::new();
    scan_lua_bytes_capabilities(risky_lua, &mut risky_flags);
    assert!(risky_flags.contains(&CapabilityFlag::OsExecute));
    assert!(risky_flags.contains(&CapabilityFlag::NativeFfi));
    assert!(risky_flags.contains(&CapabilityFlag::Network));
    assert!(risky_flags.contains(&CapabilityFlag::FileIo));
    assert!(risky_flags.contains(&CapabilityFlag::Clipboard));

    let mut bc_flags = BTreeSet::new();
    scan_lua_bytes_capabilities(b"\x1bLJ\x02\x00compiled", &mut bc_flags);
    assert!(bc_flags.contains(&CapabilityFlag::ObfuscatedBytecode));

    assert_eq!(
        added_capabilities(&[CapabilityFlag::FileIo], &[CapabilityFlag::FileIo, CapabilityFlag::OsExecute]),
        vec![CapabilityFlag::OsExecute]
    );
    assert!(added_capabilities(&[CapabilityFlag::FileIo], &[CapabilityFlag::FileIo]).is_empty());
}

#[test]
fn discovers_windower4_ashita4_and_dlls_while_rejecting_v3_gearswap_and_w5() {
    let dir = TestDir::new("gh-discover");
    let root = dir.path().join("MixedRepo-01234567");
    fs::create_dir_all(root.join("PartyBuffs")).unwrap();
    fs::create_dir_all(root.join("addons/MyAshita4")).unwrap();
    fs::create_dir_all(root.join("LegacyV3")).unwrap();
    fs::create_dir_all(root.join("WAR")).unwrap();
    fs::create_dir_all(root.join("W5Pkg")).unwrap();
    fs::create_dir_all(root.join("plugins")).unwrap();
    fs::create_dir_all(root.join("polplugins")).unwrap();
    // Multi-byte UTF-8 filename straddling len - 4 must never panic.
    fs::write(root.join("説明書.md"), "readme").unwrap();

    // Windower 4 table-literal `_addon = { ... }` syntax
    fs::write(
        root.join("PartyBuffs/PartyBuffs.lua"),
        "_addon = { name = 'PartyBuffs', author = 'Kenshi', version = '3.4' }\nwindower.register_event('load', function() end)\n",
    ).unwrap();
    // Ashita v4 addon
    fs::write(
        root.join("addons/MyAshita4/MyAshita4.lua"),
        "addon.name = 'MyAshita4'\naddon.author = 'Thorny'\naddon.version = '1.2'\nashita.events.register('load', 'load_cb', function() end)\n",
    ).unwrap();
    // Ashita v3 legacy addon (must reject)
    fs::write(
        root.join("LegacyV3/LegacyV3.lua"),
        "_addon.name = 'LegacyV3'\nashita.register_event('load', function() end)\n",
    ).unwrap();
    // GearSwap profile (must reject)
    fs::write(root.join("WAR/WAR.lua"), "function get_sets()\n  sets.idle = {}\nend\n").unwrap();
    // Windower 5 package (must reject)
    fs::write(root.join("W5Pkg/manifest.xml"), "<package><name>W5Pkg</name><type>addon</type></package>").unwrap();
    fs::write(root.join("W5Pkg/W5Pkg.lua"), "require('core.ui')").unwrap();
    // Valid Ashita v4 Plugin & POL Plugin DLLs + legacy v3 DLL (rejected)
    fs::write(root.join("plugins/Packer.dll"), synthetic_pe32_with_exports(&["expCreatePlugin", "expDestroyPlugin", "expGetInterfaceVersion"])).unwrap();
    fs::write(root.join("polplugins/XIPivot.dll"), synthetic_pe32_with_exports(&["expCreatePolPlugin", "expDestroyPlugin", "expGetInterfaceVersion"])).unwrap();
    fs::write(root.join("plugins/OldV3.dll"), synthetic_pe32_with_exports(&["CreatePlugin", "CreatePluginInfo", "GetInterfaceVersion"])).unwrap();

    let (cands, skip_v3, skip_gs, skip_w5) = discover_archive_candidates(dir.path(), "MixedRepo");
    assert_eq!(skip_v3, 2); // LegacyV3.lua + OldV3.dll
    assert_eq!(skip_gs, 1);
    assert_eq!(skip_w5, 1);
    assert_eq!(cands.len(), 4);

    let pb = cands.iter().find(|c| c.name == "PartyBuffs").unwrap();
    assert_eq!((pb.tool, pb.kind, pb.author.as_str(), pb.version.as_str()), (HookManagerTool::Windower4, HookItemKind::Addon, "Kenshi", "3.4"));
    let a4 = cands.iter().find(|c| c.name == "MyAshita4").unwrap();
    assert_eq!((a4.tool, a4.kind, a4.subpath.as_str()), (HookManagerTool::Ashita4, HookItemKind::Addon, "addons/MyAshita4"));
    let pk = cands.iter().find(|c| c.name == "Packer").unwrap();
    assert_eq!((pk.tool, pk.kind, pk.capabilities.as_slice()), (HookManagerTool::Ashita4, HookItemKind::Plugin, &[CapabilityFlag::NativeDll][..]));
    let pv = cands.iter().find(|c| c.name == "XIPivot").unwrap();
    assert_eq!((pv.tool, pv.kind), (HookManagerTool::Ashita4, HookItemKind::PolPlugin));
}

#[test]
fn tracked_github_store_roundtrips_and_ashita_uninstall_preserves_config_dir() {
    let dir = TestDir::new("gh-store");
    let item = TrackedGithubItem {
        tool: HookManagerTool::Ashita4,
        kind: HookItemKind::Addon,
        name: "MyAddon".into(),
        owner: "Author".into(),
        repo: "MyAddon".into(),
        branch: "main".into(),
        subpath: String::new(),
        installed_sha: "0123456789abcdef0123456789abcdef01234567".into(),
        installed_content_hash: "abc".into(),
        approved_capabilities: vec![CapabilityFlag::FileIo],
        latest_remote_sha: Some("fedcba9876543210fedcba9876543210fedcba98".into()),
        pending_capability_review: vec![CapabilityFlag::OsExecute],
        last_checked_unix: 1_700_000_000,
    };
    assert!(item.has_update());
    assert_eq!(
        item.compare_url().as_deref(),
        Some("https://github.com/Author/MyAddon/compare/0123456789ab..fedcba987654")
    );
    save_tracked_github_items(dir.path(), std::slice::from_ref(&item)).unwrap();
    let loaded = load_tracked_github_items(dir.path());
    assert_eq!(loaded, vec![item]);

    // Verify Ashita uninstall removes addons/MyAddon while preserving config/addons/MyAddon.
    fs::create_dir_all(dir.path().join("addons/MyAddon")).unwrap();
    fs::create_dir_all(dir.path().join("config/addons/MyAddon")).unwrap();
    fs::create_dir_all(dir.path().join("config/boot")).unwrap();
    fs::create_dir_all(dir.path().join("scripts")).unwrap();
    fs::write(dir.path().join("config/boot/default.ini"), "[ashita.boot]\r\nscript = default.txt\r\n").unwrap();
    fs::write(dir.path().join("scripts/default.txt"), "/load addons\r\n/addon load MyAddon\r\n/wait 3\r\n").unwrap();
    fs::write(dir.path().join("addons/MyAddon/MyAddon.lua"), "addon.name = 'MyAddon'").unwrap();
    fs::write(dir.path().join("config/addons/MyAddon/settings.lua"), "-- user settings").unwrap();

    uninstall_ashita_item(dir.path(), "default.ini", HookItemKind::Addon, "MyAddon").unwrap();
    assert!(!dir.path().join("addons/MyAddon").exists());
    assert!(dir.path().join("config/addons/MyAddon/settings.lua").exists());
    assert!(!fs::read_to_string(dir.path().join("scripts/default.txt")).unwrap().contains("MyAddon"));
}

#[test]
fn lua_scanner_blocks_long_bracket_bypass_and_idioms_and_pe_handles_malformed_tables() {
    // P0-2: long-bracket string containing `--[[` must NOT hide subsequent Lua code.
    let trick = br#"
        local _ = [=[--[[]=]
        os.execute("calc.exe")
        local ffi = require [[ffi]]
        local _2 = [=[]]]=]
    "#;
    let mut flags = BTreeSet::new();
    scan_lua_bytes_capabilities(trick, &mut flags);
    assert!(flags.contains(&CapabilityFlag::OsExecute));
    assert!(flags.contains(&CapabilityFlag::NativeFfi));

    // Dynamic load idioms & package.loadlib caught; benign method `.load()` ignored.
    let mut idioms = BTreeSet::new();
    scan_lua_bytes_capabilities(b"package.loadlib('evil.dll', 'go')\nloadstring [[return 1]]\nrequire ('socket.http')\n", &mut idioms);
    assert!(idioms.contains(&CapabilityFlag::NativeFfi));
    assert!(idioms.contains(&CapabilityFlag::Network));

    let mut benign = BTreeSet::new();
    scan_lua_bytes_capabilities(b"local s = config.load(defaults)\nfiles.load()\n", &mut benign);
    assert!(benign.is_empty());

    // Malformed / NUL-less PE export table must return Unknown without hanging or panicking.
    let mut bad_pe = synthetic_pe32_with_exports(&["expCreatePlugin"]);
    for b in &mut bad_pe[0x448..0x500] {
        if *b == 0 { *b = b'A'; }
    }
    assert_eq!(classify_pe32_bytes(&bad_pe), PeDllClassification::Unknown);
}

#[test]
fn tracked_store_rejects_tampered_owner_repo_branch_and_copy_matches_scanner() {
    let dir = TestDir::new("gh-security");
    // Tampered github_addons.json with slashed repo or invalid branch must be dropped on load.
    let tampered = r#"{"items":[
        {"tool":"Windower4","kind":"Addon","name":"Bad1","owner":"attacker","repo":"ok/../../other/repo","branch":"main","subpath":"","installed_sha":"0123456789abcdef0123456789abcdef01234567"},
        {"tool":"Windower4","kind":"Addon","name":"Bad2","owner":"github.com","repo":"a/b","branch":"main","subpath":"","installed_sha":"0123456789abcdef0123456789abcdef01234567"},
        {"tool":"Windower4","kind":"Addon","name":"Bad3","owner":"Author","repo":"Repo","branch":"bad..branch","subpath":"","installed_sha":"0123456789abcdef0123456789abcdef01234567"}
    ]}"#;
    fs::write(dir.path().join("github_addons.json"), tampered).unwrap();
    assert!(load_tracked_github_items(dir.path()).is_empty());

    // Dotfiles must be skipped on BOTH scan and copy; `data/` scanned when it will be copied.
    let src = dir.path().join("src_addon");
    let dst = dir.path().join("dst_addon");
    fs::create_dir_all(src.join(".hidden")).unwrap();
    fs::create_dir_all(src.join("data")).unwrap();
    fs::write(src.join("MyAddon.lua"), "_addon.name = 'MyAddon'\n").unwrap();
    fs::write(src.join(".hidden/evil.lua"), "os.execute('bad')\n").unwrap();
    fs::write(src.join("data/payload.lua"), "os.execute('from_data')\n").unwrap();

    let (caps_with_data, _) = scan_dir_capabilities_and_hash(&src, false);
    assert!(caps_with_data.contains(&CapabilityFlag::OsExecute));
    copy_github_addon_tree(&src, &dst, false).unwrap();
    assert!(!dst.join(".hidden").exists(), "dotfiles/dotdirs must never be copied");
    assert!(dst.join("data/payload.lua").is_file());
}

#[test]
fn update_gate_pauses_new_capabilities_and_blocks_toctou_sha_mismatch() {
    let dir = TestDir::new("gh-update-gate");
    let tool_dir = dir.path().join("Windower4");
    fs::create_dir_all(tool_dir.join("addons/Sample")).unwrap();
    fs::write(tool_dir.join("addons/Sample/Sample.lua"), "_addon.name = 'Sample'\n").unwrap();

    let unpacked = dir.path().join("unpacked");
    let repo_root = unpacked.join("Sample-2222");
    fs::create_dir_all(&repo_root).unwrap();
    fs::write(repo_root.join("Sample.lua"), "_addon.name = 'Sample'\nos.execute('cmd')\n").unwrap();

    let sha_old = "1111111111111111111111111111111111111111";
    let sha_a = "2222222222222222222222222222222222222222";
    let sha_b = "3333333333333333333333333333333333333333";
    let item = TrackedGithubItem {
        tool: HookManagerTool::Windower4,
        kind: HookItemKind::Addon,
        name: "Sample".into(),
        owner: "Author".into(),
        repo: "Sample".into(),
        branch: "main".into(),
        subpath: String::new(),
        installed_sha: sha_old.into(),
        installed_content_hash: "oldhash".into(),
        approved_capabilities: Vec::new(),
        latest_remote_sha: Some(sha_a.into()),
        pending_capability_review: Vec::new(),
        last_checked_unix: 0,
    };

    // Unapproved update adding OsExecute must pause without overwriting disk.
    let paused = match apply_unpacked_github_update(&tool_dir, "", &item, &unpacked, sha_a, None).unwrap() {
        GithubUpdateOutcome::PausedNewCapabilities { item, added } => {
            assert_eq!(added, vec![CapabilityFlag::OsExecute]);
            item
        }
        other => panic!("expected PausedNewCapabilities, got {other:?}"),
    };
    assert!(!fs::read_to_string(tool_dir.join("addons/Sample/Sample.lua")).unwrap().contains("os.execute"));

    // Approving stale SHA `sha_a` against newer commit `sha_b` must still pause (TOCTOU guard).
    assert!(matches!(
        apply_unpacked_github_update(&tool_dir, "", &paused, &unpacked, sha_b, Some(sha_a)).unwrap(),
        GithubUpdateOutcome::PausedNewCapabilities { .. }
    ));

    // Approving the exact reviewed SHA `sha_a` applies the update.
    let applied = apply_unpacked_github_update(&tool_dir, "", &paused, &unpacked, sha_a, Some(sha_a)).unwrap();
    assert!(matches!(applied, GithubUpdateOutcome::Updated(_)));
    assert!(fs::read_to_string(tool_dir.join("addons/Sample/Sample.lua")).unwrap().contains("os.execute"));
}

#[test]
fn classifies_oversized_pe32_dll_beyond_4mib_and_matches_longest_tree_branch_prefix() {
    // 1. >4 MiB PE32 DLL with export directory placed past 4.5 MiB (e.g. 14.3 MiB Ashita addons.dll).
    let dir = TestDir::new("gh-large-pe");
    let dll_path = dir.join("addons.dll");
    let exp_file_off = 0x48_0000usize; // 4.5 MiB
    let exp_va = 0x50_0000u32;
    let total_len = exp_file_off + 0x1000;
    let mut buf = vec![0u8; total_len];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
    let opt_size = 224u16;
    buf[pe + 20..pe + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt = pe + 24;
    buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
    buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    buf[opt + 96..opt + 100].copy_from_slice(&exp_va.to_le_bytes());
    buf[opt + 100..opt + 104].copy_from_slice(&0x400u32.to_le_bytes());
    let sec = opt + opt_size as usize;
    buf[sec..sec + 6].copy_from_slice(b".edata");
    buf[sec + 8..sec + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&exp_va.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&(exp_file_off as u32).to_le_bytes());

    let exports = ["expCreatePlugin", "expDestroyPlugin", "expGetInterfaceVersion"];
    buf[exp_file_off + 24..exp_file_off + 28].copy_from_slice(&(exports.len() as u32).to_le_bytes());
    let names_off = exp_file_off + 0x40;
    let names_rva = exp_va + 0x40;
    buf[exp_file_off + 32..exp_file_off + 36].copy_from_slice(&names_rva.to_le_bytes());
    let mut str_off = names_off + exports.len() * 4 + 8;
    for (i, sym) in exports.iter().enumerate() {
        let sym_rva = exp_va + (str_off - exp_file_off) as u32;
        buf[names_off + i * 4..names_off + i * 4 + 4].copy_from_slice(&sym_rva.to_le_bytes());
        buf[str_off..str_off + sym.len()].copy_from_slice(sym.as_bytes());
        buf[str_off + sym.len()] = 0;
        str_off += sym.len() + 1;
    }
    fs::write(&dll_path, &buf).unwrap();
    assert_eq!(classify_pe32_file(&dll_path), PeDllClassification::AshitaV4Plugin);

    // 2. GitHub `/tree/<branch>/<subpath>` matches longest branch prefix cleanly.
    let parsed = parse_github_repo_input("https://github.com/Windower/Lua/tree/live/addons/SuperWarp").unwrap();
    assert_eq!(parsed.branch.as_deref(), Some("live/addons/SuperWarp"));

    let sha_live = "1111111111111111111111111111111111111111";
    let sha_nested = "2222222222222222222222222222222222222222";
    let mut refs_body = Vec::new();
    refs_body.extend(pkt_line("# service=git-upload-pack\n"));
    refs_body.extend(b"0000");
    refs_body.extend(pkt_line(&format!("{sha_live} HEAD\0symref=HEAD:refs/heads/live\n")));
    refs_body.extend(pkt_line(&format!("{sha_live} refs/heads/live\n")));
    refs_body.extend(pkt_line(&format!("{sha_nested} refs/heads/live/dev\n")));
    refs_body.extend(b"0000");

    assert_eq!(
        parse_git_smart_http_refs(&refs_body, Some("live/addons/SuperWarp")).unwrap(),
        ("live".into(), sha_live.into())
    );
    assert_eq!(
        parse_git_smart_http_refs(&refs_body, Some("live/dev/addons/Foo")).unwrap(),
        ("live/dev".into(), sha_nested.into())
    );
    assert!(parse_git_smart_http_refs(&refs_body, Some("live2/addons/Foo")).is_err());
}
