use super::*;
use crate::util::{parse_pe32_header, pe32_imports_dll_symbol};

    use crate::util::TestDir;

    #[test]
    fn discovery_runs_safely_without_elevation() {
        let env = discover_environment_with_hints(&[]);
        let _ = env.installations.len();
        let health = probe_system_health();
        assert!(!health.checked_at.is_empty());
    }

    #[test]
    fn parses_windower_profiles_steam_vdf_and_filters_generated_ashita_inis() {
        let xml = r#"<settings>
            <profile name=""><uiscale>1.2</uiscale></profile>
            <profile name="MainBox"></profile>
            <profile name="SupportBox"></profile>
            <profile name="mainbox"></profile>
        </settings>"#;
        assert_eq!(
            parse_windower_profile_names(xml),
            vec!["MainBox".to_string(), "SupportBox".to_string()]
        );
        assert!(is_generated_launcher_ini("crystal-v2-main.ini"));
        assert!(is_generated_launcher_ini(
            "crystal-084168f587b37a59aa918463def0651ec31ecf22.ini"
        ));
        assert!(!is_generated_launcher_ini("retailmain.ini"));
        assert!(!is_generated_launcher_ini("custom-crystal-test.ini"));

        let vdf = "\"libraryfolders\"\n{\n  \"0\" {\n    \"path\" \"/home/user/.local/share/Steam\"\n  }\n  \"1\" {\n    \"path\" \"/mnt/nvme/SteamLibrary\"\n  }\n}\n";
        let libs = parse_steam_library_vdf(vdf);
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[1], PathBuf::from("/mnt/nvme/SteamLibrary"));
    }

    #[test]
    fn probe_game_compat_detects_ffximain_signatures() {
        let dir = TestDir::new("compat");
        let ffxi_dir = dir.join("FFXI");
        let pol_dir = dir.join("POL");
        std::fs::create_dir_all(&ffxi_dir).unwrap();
        std::fs::create_dir_all(pol_dir.join("viewer/com")).unwrap();
        std::fs::write(pol_dir.join("viewer/com/polcore.dll"), b"MZ").unwrap();

        let mut img = vec![0u8; 4096];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        img[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        img[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        img[0xB4..0xB8].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        img[0xD0..0xD4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[0x120..0x12A].copy_from_slice(b"FFXiClass\0");
        img[0x140..0x147].copy_from_slice(&[0x68, 0xDC, 0x00, 0x00, 0x00, 0xFF, 0x15]);
        let entries: [&[u8; 16]; 8] = [
            b"menu    menuwind",
            b"menu    logwindo",
            b"menu    loby1win",
            b"menu    loby2win",
            b"menu    dbnamese",
            b"menu    ptc6yesn",
            b"menu    ptc8lice",
            b"menu    ok      ",
        ];
        for (i, tag) in entries.iter().enumerate() {
            let off = 0x200 + i * 44;
            img[off..off + 16].copy_from_slice(*tag);
            img[off + 32..off + 36]
                .copy_from_slice(&(0x1000_0800u32 + (i as u32) * 4).to_le_bytes());
        }
        std::fs::write(ffxi_dir.join("FFXiMain.dll"), &img).unwrap();

        let inst = Installation {
            id: "test".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: ffxi_dir.to_string_lossy().into_owned(),
            pol_dir: pol_dir.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::default(),
            wine_prefix: None,
            proton_path: None,
        };
        let rep = probe_game_compat_for_install(&[inst], None).expect("report");
        assert!(rep.all_ok(), "unexpected report: {rep:?}");
        assert_eq!(rep.menus_found, 7);

        let eu_pol = dir.join("POL_EU");
        std::fs::create_dir_all(eu_pol.join("viewer/com")).unwrap();
        std::fs::write(eu_pol.join("viewer/com/polcoreEU.dll"), b"MZ").unwrap();
        assert!(has_polcore_dll(&eu_pol.to_string_lossy()));

        let mut packed = vec![0u8; 4096];
        packed[0..2].copy_from_slice(b"MZ");
        packed[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        packed[0x80..0x84].copy_from_slice(b"PE\0\0");
        packed[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        packed[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        packed[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        let opt = 0x80 + 24;
        packed[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        packed[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        packed[opt + 56..opt + 60].copy_from_slice(&0x0000_2000u32.to_le_bytes());
        packed[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        packed[opt + 104..opt + 108].copy_from_slice(&0x1000u32.to_le_bytes());
        packed[opt + 108..opt + 112].copy_from_slice(&40u32.to_le_bytes());
        let sec = opt + 0xE0;
        packed[sec..sec + 6].copy_from_slice(b".rdata");
        packed[sec + 8..sec + 12].copy_from_slice(&0x0800u32.to_le_bytes());
        packed[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        packed[sec + 16..sec + 20].copy_from_slice(&0x0800u32.to_le_bytes());
        packed[sec + 20..sec + 24].copy_from_slice(&0x0400u32.to_le_bytes());
        packed[0x400..0x404].copy_from_slice(&0x1040u32.to_le_bytes());
        packed[0x40C..0x410].copy_from_slice(&0x1050u32.to_le_bytes());
        packed[0x410..0x414].copy_from_slice(&0x1040u32.to_le_bytes());
        packed[0x440..0x444].copy_from_slice(&0x1060u32.to_le_bytes());
        packed[0x450..0x459].copy_from_slice(b"D3D8.dll\0");
        packed[0x462..0x472].copy_from_slice(b"Direct3DCreate8\0");
        packed.resize(0x2800, 0);
        assert!(parse_pe32_header(&packed).is_some());
        assert!(pe32_imports_dll_symbol(&packed, "d3d8.dll", "Direct3DCreate8"));
        if let Some(retail_ffximain) = std::env::var_os("CRYSTAL_TEST_FFXIMAIN")
            && let Ok(real_bytes) = std::fs::read(&retail_ffximain)
        {
            assert!(
                pe32_imports_dll_symbol(&real_bytes, "d3d8.dll", "Direct3DCreate8"),
                "packed retail FFXiMain.dll must resolve d3d8.dll!Direct3DCreate8 via PE32 Import Directory"
            );
        }

        assert_eq!(
            infer_linux_install_region(
                &eu_pol,
                "Program Files (x86)/PlayOnline/SquareEnix",
                dir.path(),
                "Test"
            ),
            Region::Eu
        );
        assert_eq!(
            infer_linux_install_region(
                &pol_dir,
                "Program Files (x86)/PlayOnline/SQUARE",
                dir.path(),
                "Test"
            ),
            Region::Jp
        );
    }

    #[test]
    fn linux_install_ids_include_region_and_deduplicate_collisions() {
        let mut env = DiscoveredEnvironment::default();
        let us_id = linux_install_base_id("Games (ffxi-shared)", Region::Us);
        let jp_id = linux_install_base_id("Games (ffxi-shared)", Region::Jp);
        let eu_id = linux_install_base_id("Games (ffxi-shared)", Region::Eu);
        assert_eq!(us_id, "linux-games-ffxi-shared-us");
        assert_eq!(jp_id, "linux-games-ffxi-shared-jp");
        assert_eq!(eu_id, "linux-games-ffxi-shared-eu");

        push_linux_install(
            &mut env,
            &us_id,
            "PlayOnline US · Games (ffxi-shared)",
            Region::Us,
            Path::new("/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/FINAL FANTASY XI"),
            Path::new("/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer"),
            Some("/pfx".into()),
        );
        push_linux_install(
            &mut env,
            &jp_id,
            "PlayOnline JP · Games (ffxi-shared)",
            Region::Jp,
            Path::new("/pfx/drive_c/Program Files (x86)/PlayOnline/SQUARE/FINAL FANTASY XI"),
            Path::new("/pfx/drive_c/Program Files (x86)/PlayOnline/SQUARE/PlayOnlineViewer"),
            Some("/pfx".into()),
        );
        // Same base ID (second US install under another folder in the same prefix) gets `-2` / `-3`.
        push_linux_install(
            &mut env,
            &us_id,
            "PlayOnline US · Games (ffxi-shared)",
            Region::Us,
            Path::new("/pfx/drive_c/Games/PlayOnline/SquareEnix/FINAL FANTASY XI"),
            Path::new("/pfx/drive_c/Games/PlayOnline/SquareEnix/PlayOnlineViewer"),
            Some("/pfx".into()),
        );
        push_linux_install(
            &mut env,
            &us_id,
            "PlayOnline US · Games (ffxi-shared)",
            Region::Us,
            Path::new("/pfx/drive_c/PlayOnline/SquareEnix/FINAL FANTASY XI"),
            Path::new("/pfx/drive_c/PlayOnline/SquareEnix/PlayOnlineViewer"),
            Some("/pfx".into()),
        );
        // Exact duplicate ffxi_dir is still skipped.
        push_linux_install(
            &mut env,
            &us_id,
            "Duplicate",
            Region::Us,
            Path::new("/pfx/drive_c/Games/PlayOnline/SquareEnix/FINAL FANTASY XI"),
            Path::new("/pfx/drive_c/Games/PlayOnline/SquareEnix/PlayOnlineViewer"),
            Some("/pfx".into()),
        );

        let ids: Vec<&str> = env.installations.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "linux-games-ffxi-shared-us",
                "linux-games-ffxi-shared-jp",
                "linux-games-ffxi-shared-us-2",
                "linux-games-ffxi-shared-us-3",
            ]
        );
    }

    #[test]
    fn linux_steam_discovery_dedups_symlinks_matches_region_appid_and_falls_back_to_primary() {
        let dir = TestDir::new("steam-disc");
        let primary_steam = dir.join("local-share-steam");
        let secondary_lib = dir.join("nvme-steamlib");
        std::fs::create_dir_all(primary_steam.join("steamapps/compatdata/230330/pfx/drive_c"))
            .unwrap();
        std::fs::create_dir_all(primary_steam.join("steamapps/compatdata/230350/pfx/drive_c"))
            .unwrap();
        let eu_ffxi = secondary_lib.join("steamapps/common/FFXIEU/SquareEnix/FINAL FANTASY XI");
        let eu_pol = secondary_lib.join("steamapps/common/FFXIEU/SquareEnix/PlayOnlineViewer");
        std::fs::create_dir_all(&eu_ffxi).unwrap();
        std::fs::create_dir_all(&eu_pol).unwrap();
        std::fs::write(eu_ffxi.join("FFXi.dll"), b"MZ").unwrap();

        let us_ffxi = primary_steam.join("steamapps/common/FFXINA/SquareEnix/FINAL FANTASY XI");
        let us_pol = primary_steam.join("steamapps/common/FFXINA/SquareEnix/PlayOnlineViewer");
        std::fs::create_dir_all(&us_ffxi).unwrap();
        std::fs::create_dir_all(&us_pol).unwrap();
        std::fs::write(us_ffxi.join("FFXi.dll"), b"MZ").unwrap();

        // libraryfolders.vdf lists BOTH the primary root (which used to cause duplicates) and secondary.
        let vdf = format!(
            "\"libraryfolders\"\n{{\n  \"0\"\n  {{\n    \"path\" \"{}\"\n  }}\n  \"1\"\n  {{\n    \"path\" \"{}\"\n  }}\n}}\n",
            primary_steam.to_string_lossy().replace('\\', "\\\\"),
            secondary_lib.to_string_lossy().replace('\\', "\\\\"),
        );
        std::fs::write(primary_steam.join("steamapps/libraryfolders.vdf"), vdf).unwrap();

        #[cfg(unix)]
        let base_candidates = {
            let steam_symlink = dir.join("dot-steam-symlink");
            std::os::unix::fs::symlink(&primary_steam, &steam_symlink).unwrap();
            vec![primary_steam.clone(), steam_symlink]
        };
        #[cfg(not(unix))]
        let base_candidates = vec![primary_steam.clone()];

        let (steam_roots, primary_roots) = collect_canonical_steam_roots(&base_candidates);
        assert_eq!(steam_roots.len(), 2, "symlink & vdf self-entry must dedup to 2 roots");
        assert_eq!(primary_roots.len(), 1);

        let mut env = DiscoveredEnvironment::default();
        let mut prefixes = Vec::new();
        discover_steam_installs_from_roots(&mut env, &steam_roots, &primary_roots, &mut prefixes);
        assert_eq!(env.installations.len(), 2, "must not produce duplicate installs");

        let eu_inst = env
            .installations
            .iter()
            .find(|i| i.region == Region::Eu)
            .expect("EU install discovered");
        let us_inst = env
            .installations
            .iter()
            .find(|i| i.region == Region::Us)
            .expect("US install discovered");
        assert!(
            eu_inst
                .wine_prefix
                .as_deref()
                .is_some_and(|p| p.contains("230350")),
            "EU install in secondary library must fall back to primary 230350 compatdata, got {:?}",
            eu_inst.wine_prefix
        );
        assert!(
            us_inst
                .wine_prefix
                .as_deref()
                .is_some_and(|p| p.contains("230330")),
            "US install must pick 230330 compatdata, got {:?}",
            us_inst.wine_prefix
        );
    }
