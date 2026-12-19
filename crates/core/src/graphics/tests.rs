use super::*;

    
    use crate::util::TestDir;

    const SAMPLE_STOCK_CONF: &str = "\
; Stock dgVoodoo.conf excerpt\r\n\
[General]\r\n\
OutputAPI                            = bestavailable\r\n\
CaptureMouse                         = true\r\n\
\r\n\
[GeneralExt]\r\n\
FullscreenAttributes                 = \r\n\
\r\n\
[DirectX]\r\n\
Resolution                           = unforced\r\n\
VRAM                                 = 256\r\n\
dgVoodooWatermark                    = true\r\n\
FastVideoMemoryAccess                = false\r\n";

    pub(super) fn fake_pe_bytes_tagged(tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x90];
        buf[0] = b'M';
        buf[1] = b'Z';
        let copy_len = tag.len().min(0x38);
        buf[2..2 + copy_len].copy_from_slice(&tag[..copy_len]);
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf
    }

    #[test]
    fn baseline_applies_v1_2_9_tuned_ffxi_defaults_preserving_formatting() {
        let tuned = baseline(SAMPLE_STOCK_CONF);
        let m = meaning(&tuned);
        assert_eq!(
            m.get(&("general".into(), "outputapi".into())).map(String::as_str),
            Some("d3d11_fl11_0")
        );
        assert_eq!(
            m.get(&("general".into(), "capturemouse".into())).map(String::as_str),
            Some("false")
        );
        assert_eq!(
            m.get(&("generalext".into(), "fullscreenattributes".into()))
                .map(String::as_str),
            Some("fake")
        );
        assert_eq!(
            m.get(&("directx".into(), "vram".into())).map(String::as_str),
            Some("1024")
        );
        assert_eq!(
            m.get(&("directx".into(), "dgvoodoowatermark".into()))
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            m.get(&("directx".into(), "fastvideomemoryaccess".into()))
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            m.get(&("directx".into(), "resolution".into()))
                .map(String::as_str),
            Some("unforced")
        );
        assert!(tuned.starts_with("; Stock dgVoodoo.conf excerpt\r\n"));
        assert!(tuned.contains("FastVideoMemoryAccess                = true\r\n"));
        assert!(tuned.contains("VRAM                                 = 1024\r\n"));
    }

    #[test]
    fn wrapper_staging_tunes_conf_drops_d3dimm_preserves_custom_conf_and_handles_remove() {
        let root = TestDir::new("gfx");
        let data_dir = root.join("data");
        let unpacked = root.join("unpacked");
        let host_v1 = root.join("pol_v1.exe");
        let host_v2 = root.join("pol_v2.exe");

        fs::create_dir_all(unpacked.join("MS/x86")).unwrap();
        fs::write(unpacked.join("MS/x86/D3D8.dll"), b"fake-d3d8").unwrap();
        fs::write(unpacked.join("MS/x86/D3DImm.dll"), b"fake-d3dimm").unwrap();
        fs::write(unpacked.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();
        fs::write(unpacked.join("dgVoodooCpl.exe"), b"fake-cpl").unwrap();
        fs::write(&host_v1, b"host-v1").unwrap();
        fs::write(&host_v2, b"host-v2-updated").unwrap();

        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        stage_dgvoodoo_files(&dir, &host_v1, &unpacked, &root.join("staged")).unwrap();
        assert!(dgvoodoo_installed(&dir));
        assert!(!dir.join("D3DImm.dll").exists());
        let staged_conf = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(staged_conf.contains("FastVideoMemoryAccess                = true"));
        assert!(staged_conf.contains("VRAM                                 = 1024"));

        fs::remove_file(dir.join("dgVoodoo.conf")).unwrap();
        assert!(!dgvoodoo_installed(&dir));
        fs::write(dir.join("dgVoodoo.conf"), b"[DirectX]\nResolution = 2x\n").unwrap();
        assert!(dgvoodoo_installed(&dir));

        fs::write(dir.join("D3DImm.dll"), b"stale-d3dimm").unwrap();
        let missing_host = root.join("missing-host.exe");
        let err = sync_wrapper_host(&dir, &missing_host).unwrap_err();
        assert!(err.to_string().contains(&missing_host.display().to_string()));
        assert!(err.to_string().contains("Crystal's host executable"));

        let synced = sync_wrapper_host(&dir, &host_v2).unwrap();
        assert_eq!(fs::read(&synced).unwrap(), b"host-v2-updated");
        assert!(!dir.join("D3DImm.dll").exists());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 2x\n"
        );
        assert!(!dir.join("dgVoodoo.conf.crystal-backup").exists());

        apply_dgvoodoo_config(&data_dir, None).unwrap();
        let reset = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(reset.contains("Resolution                           = unforced"));
        assert!(reset.contains("FastVideoMemoryAccess                = true"));
        assert!(reset.contains("VRAM                                 = 1024"));

        fs::write(dir.join("dgVoodoo.conf"), b"[DirectX]\nResolution = 4x\n").unwrap();
        fs::write(dir.join("dxgi.dll"), b"reshade-dxgi").unwrap();
        fs::write(dir.join("ReShade.ini"), b"[GENERAL]\n").unwrap();
        fs::create_dir_all(dir.join("reshade-shaders")).unwrap();
        fs::write(dir.join("reshade-shaders/test.fx"), b"// shader").unwrap();

        remove_dgvoodoo(&data_dir).unwrap();
        assert!(!dgvoodoo_installed(&dir));
        assert!(!dir.join("D3D8.dll").exists());
        assert!(!dir.join("dgVoodooCpl.exe").exists());
        assert!(!dir.join("pol.exe").exists());
        assert!(!dir.join("dgVoodoo.default.conf").exists());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 4x\n"
        );
        assert!(dir.join("dxgi.dll").is_file());
        assert!(dir.join("ReShade.ini").is_file());
        assert!(dir.join("reshade-shaders/test.fx").is_file());

        stage_dgvoodoo_files(&dir, &host_v2, &unpacked, &root.join("staged2")).unwrap();
        assert!(dgvoodoo_installed(&dir));
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap(),
            "[DirectX]\nResolution = 4x\n"
        );
        assert!(dir.join("dxgi.dll").is_file());
    }

    #[test]
    fn sync_wrapper_host_auto_upgrades_untouched_stock_conf_with_backup() {
        let root = TestDir::new("gfx-upg");
        let data_dir = root.join("data");
        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(&dir).unwrap();
        let host = root.join("pol.exe");
        fs::write(&host, b"host-bin").unwrap();

        fs::write(dir.join("D3D8.dll"), b"fake-d3d8").unwrap();
        fs::write(dir.join("D3DImm.dll"), b"stale-d3dimm").unwrap();
        fs::write(dir.join("pol.exe"), b"host-bin").unwrap();
        fs::write(dir.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();
        fs::write(dir.join("dgVoodoo.default.conf"), SAMPLE_STOCK_CONF).unwrap();

        sync_wrapper_host(&dir, &host).unwrap();

        assert!(!dir.join("D3DImm.dll").exists());
        assert!(dir.join("dgVoodoo.conf.crystal-backup").is_file());
        assert_eq!(
            fs::read_to_string(dir.join("dgVoodoo.conf.crystal-backup")).unwrap(),
            SAMPLE_STOCK_CONF
        );
        let upgraded = fs::read_to_string(dir.join("dgVoodoo.conf")).unwrap();
        assert!(upgraded.contains("FastVideoMemoryAccess                = true"));
        assert!(upgraded.contains("VRAM                                 = 1024"));
        let upgraded_default = fs::read_to_string(dir.join("dgVoodoo.default.conf")).unwrap();
        assert!(upgraded_default.contains("FastVideoMemoryAccess                = true"));

        sync_wrapper_host(&dir, &host).unwrap();
        assert!(!dir.join("dgVoodoo.conf.crystal-backup-1").exists());
    }

    #[test]
    fn apply_reshade_preset_inserts_preset_path_inside_general_section() {
        let root = TestDir::new("reshade");
        let data_dir = root.join("data");
        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(&dir).unwrap();
        let preset_src = root.join("my_preset.ini");
        fs::write(&preset_src, b"Techniques=SMAA\n").unwrap();

        fs::write(
            dir.join("ReShade.ini"),
            "[GENERAL]\nPerformanceMode=0\n\n[INPUT]\nKeyOverlay=36,0,0,0\n\n[OVERLAY]\nShowFPS=1\n",
        )
        .unwrap();
        let dst = apply_reshade_preset(&data_dir, &preset_src).unwrap();
        assert!(dst.is_file());
        let ini = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        let general_pos = ini.find("[GENERAL]").unwrap();
        let preset_pos = ini.find(r"PresetPath=.\CrystalPreset.ini").unwrap();
        let input_pos = ini.find("[INPUT]").unwrap();
        assert!(general_pos < preset_pos && preset_pos < input_pos);

        fs::write(
            dir.join("ReShade.ini"),
            "[INPUT]\nKeyOverlay=36,0,0,0\n[OVERLAY]\nShowFPS=1\n",
        )
        .unwrap();
        apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let ini2 = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert!(ini2.starts_with("[GENERAL]\nPresetPath=.\\CrystalPreset.ini\n"));
        assert!(ini2.contains("[OVERLAY]\nShowFPS=1"));

        fs::write(
            dir.join("ReShade.ini"),
            "[GENERAL]\nPerformanceMode=1\n[OVERLAY]\nShowFPS=1\nPresetPath=C:\\wrong.ini\n",
        )
        .unwrap();
        apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let ini3 = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert_eq!(ini3.matches("PresetPath=").count(), 1);
        assert!(ini3.find("PresetPath=").unwrap() < ini3.find("[OVERLAY]").unwrap());

        let sanitized = set_reshade_preset_path(
            "[GENERAL]\n",
            ".\\CrystalPreset.ini\r\n[EVIL]\nInjected=1\0",
        );
        assert!(!sanitized.contains("[EVIL]"));
        assert!(!sanitized.contains('\0'));
    }

    #[test]
    fn migrates_v1_dgvoodoo_and_reshade_enforcing_sha256_and_clean_default_baseline() {
        let root = TestDir::new("v1-mig");
        let v1_root = root.join("v1");
        let data_dir = root.join("v2-data");
        let host_exe = root.join("pol.exe");
        fs::create_dir_all(&v1_root).unwrap();
        fs::write(&host_exe, b"v2-host-exe").unwrap();

        let v1_dg = v1_root.join("Runtime/dgvoodoo/2.87.6");
        fs::create_dir_all(&v1_dg).unwrap();
        let d3d8_pe = fake_pe_bytes_tagged(b"dgvoodoo-d3d8");
        let cpl_pe = fake_pe_bytes_tagged(b"dgvoodoo-cpl");
        let d3d8_hash = sha256_hex(&d3d8_pe);
        let cpl_hash = sha256_hex(&cpl_pe);
        fs::write(v1_dg.join("D3D8.dll"), &d3d8_pe).unwrap();
        fs::write(v1_dg.join("dgVoodooCpl.exe"), &cpl_pe).unwrap();
        fs::write(v1_dg.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();

        assert!(!migrate_v1_dgvoodoo_and_reshade(
            &v1_root, &data_dir, &host_exe, false
        ));
        assert!(!dgvoodoo_installed(&dgvoodoo_dir(&data_dir)));

        let v1_rs = v1_root.join("Runtime/reshade");
        fs::create_dir_all(v1_rs.join("reshade-shaders/Shaders")).unwrap();
        fs::write(v1_rs.join("dxgi.dll"), b"reshade-dll").unwrap();
        fs::write(v1_rs.join("ReShade.ini"), "[GENERAL]\nPerformanceMode=1\n").unwrap();
        fs::write(v1_rs.join("reshade-shaders/Shaders/bloom.fx"), b"// bloom").unwrap();

        assert!(migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir,
            &host_exe,
            false,
            &d3d8_hash,
            &cpl_hash,
        ));
        let dst = dgvoodoo_dir(&data_dir);
        assert!(dgvoodoo_installed(&dst));
        assert!(dst.join("dgVoodooCpl.exe").is_file());
        assert!(dst.join("dgVoodoo.default.conf").is_file());
        let conf = fs::read_to_string(dst.join("dgVoodoo.conf")).unwrap();
        assert!(conf.contains("FastVideoMemoryAccess                = true"));
        assert!(conf.contains("VRAM                                 = 1024"));
        assert!(!dst.join("dxgi.dll").exists());
        assert!(dst.join("dxgi.dll.disabled").is_file());
        assert_eq!(detect_reshade_dll_state(&data_dir), Some(false));
        assert!(dst.join("ReShade.ini").is_file());
        assert!(dst.join("reshade-shaders/Shaders/bloom.fx").is_file());

        assert!(!migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir,
            &host_exe,
            false,
            &d3d8_hash,
            &cpl_hash,
        ));

        let data_dir2 = root.join("v2-data-custom");
        let custom_conf =
            "[General]\nOutputAPI = d3d11_fl11_0\n[DirectX]\nResolution = 2x\nVRAM = 2048\n";
        fs::write(v1_dg.join("dgVoodoo.conf"), custom_conf).unwrap();
        fs::write(v1_dg.join("dgVoodooCpl.exe"), b"tampered-cpl").unwrap();
        assert!(migrate_v1_dgvoodoo_and_reshade_inner(
            &v1_root,
            &data_dir2,
            &host_exe,
            true,
            &d3d8_hash,
            &cpl_hash,
        ));
        let dst2 = dgvoodoo_dir(&data_dir2);
        assert_eq!(
            fs::read_to_string(dst2.join("dgVoodoo.conf")).unwrap(),
            custom_conf
        );
        assert!(
            !dst2.join("dgVoodooCpl.exe").exists(),
            "mismatched CPL hash must not migrate"
        );
        assert!(dst2.join("dxgi.dll").is_file());
        assert_eq!(detect_reshade_dll_state(&data_dir2), Some(true));
        apply_dgvoodoo_config(&data_dir2, None).unwrap();
        let reset_conf = fs::read_to_string(dst2.join("dgVoodoo.conf")).unwrap();
        assert!(reset_conf.contains("Resolution                           = unforced"));
        assert!(reset_conf.contains("VRAM                                 = 1024"));
    }

    #[test]
    fn managed_dxvk_conf_stages_defaults_without_batching_and_preserves_user_edits() {
        let root = TestDir::new("dxvk-conf");
        let path = ensure_managed_dxvk_conf(root.path()).expect("stage dxvk.conf");
        assert_eq!(path, dxvk_conf_path(root.path()));
        let initial = fs::read_to_string(&path).unwrap();
        assert!(initial.contains("d3d9.maxFrameLatency = 1"));
        assert!(initial.contains("dxvk.enableGraphicsPipelineLibrary = Auto"));
        let active_lines: Vec<&str> = initial
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert!(
            !active_lines
                .iter()
                .any(|l| l.to_ascii_lowercase().starts_with("d3d8.batching")),
            "d3d8.batching must not be forced yet"
        );

        let custom = format!("{initial}dxvk.hud = fps\n");
        fs::write(&path, &custom).unwrap();
        let path2 = ensure_managed_dxvk_conf(root.path()).expect("preserve user dxvk.conf");
        assert_eq!(path2, path);
        assert_eq!(fs::read_to_string(&path).unwrap(), custom);
    }

    #[test]
    fn apply_reshade_preset_preserves_non_utf8_and_utf16_ini_and_propagates_read_errors() {
        let root = TestDir::new("reshade-enc");
        let data_dir = root.join("data");
        let dir = dgvoodoo_dir(&data_dir);
        fs::create_dir_all(&dir).unwrap();
        let preset_src = root.join("preset.ini");
        // Include CP1252 0x80 ('€'), 0x96 ('–'), and 0xE9 ('é') in preset.ini too.
        let mut preset_cp1252 = b"; Preset Caf".to_vec();
        preset_cp1252.push(0xE9);
        preset_cp1252.push(b' ');
        preset_cp1252.push(0x80);
        preset_cp1252.push(0x96);
        preset_cp1252.extend_from_slice(b"1\nTechniques=CAS\n");
        fs::write(&preset_src, preset_cp1252).unwrap();

        // 1. CP1252 / Latin-1 bytes (0xE9 'é', 0x80 '€', 0x96 '–') in ReShade.ini and preset.ini
        // must be decoded accurately to their exact Unicode scalars with zero U+FFFD replacement.
        let mut cp1252 = b"[GENERAL]\nEffectSearchPaths=C:\\Users\\Ren".to_vec();
        cp1252.push(0xE9);
        cp1252.extend_from_slice(b"\\Caf");
        cp1252.push(0xE9);
        cp1252.push(b'\\');
        cp1252.push(0x80);
        cp1252.push(0x96);
        cp1252.extend_from_slice(b"Shaders\n[INPUT]\nKeyOverlay=36,0,0,0\n");
        fs::write(dir.join("ReShade.ini"), cp1252).unwrap();
        let staged_preset = apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let out_cp = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert!(!out_cp.contains('\u{FFFD}'));
        assert!(out_cp.contains("EffectSearchPaths=C:\\Users\\René\\Café\\€–Shaders"));
        assert!(out_cp.contains("KeyOverlay=36,0,0,0"));
        assert!(out_cp.contains(r"PresetPath=.\CrystalPreset.ini"));
        let out_preset = fs::read_to_string(&staged_preset).unwrap();
        assert!(!out_preset.contains('\u{FFFD}'));
        assert!(out_preset.contains("; Preset Café €–1"));
        assert!(out_preset.contains("Techniques=CAS"));

        // 2. UTF-16LE with BOM ReShade.ini must be decoded and preserved cleanly.
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "[GENERAL]\r\nPerformanceMode=1\r\n[OVERLAY]\r\nShowFPS=1\r\n".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(dir.join("ReShade.ini"), utf16).unwrap();
        apply_reshade_preset(&data_dir, &preset_src).unwrap();
        let out_u16 = fs::read_to_string(dir.join("ReShade.ini")).unwrap();
        assert!(out_u16.contains("PerformanceMode=1"));
        assert!(out_u16.contains("ShowFPS=1"));
        assert!(out_u16.contains(r"PresetPath=.\CrystalPreset.ini"));

        // 3. Non-NotFound I/O error (ReShade.ini is a directory) must return Err rather than wiping.
        fs::remove_file(dir.join("ReShade.ini")).unwrap();
        fs::create_dir(dir.join("ReShade.ini")).unwrap();
        assert!(apply_reshade_preset(&data_dir, &preset_src).is_err());
    }

    #[test]
    fn dgvoodoo_fast_skip_requires_verified_d3d8_cpl_and_default_conf() {
        let root = TestDir::new("dg-fast-skip");
        let dir = dgvoodoo_dir(&root.join("data"));
        fs::create_dir_all(&dir).unwrap();

        let d3d8 = fake_pe_bytes_tagged(b"dg-d3d8");
        let cpl = fake_pe_bytes_tagged(b"dg-cpl");
        let d3d8_hash = sha256_hex(&d3d8);
        let cpl_hash = sha256_hex(&cpl);

        fs::write(dir.join("D3D8.dll"), &d3d8).unwrap();
        fs::write(dir.join("dgVoodooCpl.exe"), &cpl).unwrap();
        fs::write(dir.join("pol.exe"), b"host").unwrap();
        fs::write(dir.join("dgVoodoo.conf"), SAMPLE_STOCK_CONF).unwrap();
        fs::write(dir.join("dgVoodoo.default.conf"), SAMPLE_STOCK_CONF).unwrap();
        assert!(dgvoodoo_complete_and_verified_with_hashes(&dir, &d3d8_hash, &cpl_hash));

        // Missing dgVoodoo.default.conf must fail fast-skip so repair restores it.
        fs::remove_file(dir.join("dgVoodoo.default.conf")).unwrap();
        assert!(!dgvoodoo_complete_and_verified_with_hashes(&dir, &d3d8_hash, &cpl_hash));
        fs::write(dir.join("dgVoodoo.default.conf"), SAMPLE_STOCK_CONF).unwrap();

        // Corrupt dgVoodooCpl.exe must fail fast-skip.
        fs::write(dir.join("dgVoodooCpl.exe"), b"tampered").unwrap();
        assert!(!dgvoodoo_complete_and_verified_with_hashes(&dir, &d3d8_hash, &cpl_hash));
        fs::write(dir.join("dgVoodooCpl.exe"), &cpl).unwrap();

        // Corrupt D3D8.dll must fail fast-skip.
        fs::write(dir.join("D3D8.dll"), b"tampered").unwrap();
        assert!(!dgvoodoo_complete_and_verified_with_hashes(&dir, &d3d8_hash, &cpl_hash));
    }
