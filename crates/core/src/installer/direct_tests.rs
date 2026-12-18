use super::*;
use crate::util::TestDir;

    #[test]
    fn direct_reg_parses_msi_value_types_and_renders_wow6432_wine_reg() {
        use super::direct_reg::{
            build_repair_registration_plan, parse_msi_reg_value, render_wine_reg_text, RegValueKind,
        };
        use crate::config::Installation;
        use crystal_ipc::GraphicsWrapper;

        assert_eq!(parse_msi_reg_value("#480"), RegValueKind::Dword(480));
        assert_eq!(parse_msi_reg_value("#x00ff"), RegValueKind::Binary(vec![0x00, 0xFF]));
        assert_eq!(parse_msi_reg_value("#x"), RegValueKind::Binary(Vec::new()));
        assert_eq!(
            parse_msi_reg_value("#%SystemRoot%\\x"),
            RegValueKind::ExpandSz("SystemRoot%\\x".into())
        );
        assert_eq!(parse_msi_reg_value("##literal"), RegValueKind::Sz("#literal".into()));
        assert_eq!(parse_msi_reg_value("001b1394"), RegValueKind::Sz("001b1394".into()));

        let inst = Installation {
            id: "r".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: if cfg!(windows) {
                r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI".into()
            } else {
                "/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/FINAL FANTASY XI".into()
            },
            pol_dir: if cfg!(windows) {
                r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer".into()
            } else {
                "/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer".into()
            },
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: if cfg!(windows) { None } else { Some("/pfx".into()) },
            proton_path: None,
        };
        let plan = build_repair_registration_plan(&inst);
        assert_eq!(plan.deferred_install_folders.len(), 2);
        let reg_txt = render_wine_reg_text(&plan).unwrap();
        assert!(reg_txt.contains("Windows Registry Editor Version 5.00"));
        assert!(reg_txt.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\PlayOnlineUS\\InstallFolder"));
        assert!(reg_txt.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\Wow6432Node\\CLSID\\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\\InprocServer32"));
        assert!(reg_txt.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\TypeLib\\{4CFFC456-9368-4CA4-9435-B65E7A5674ED}\\1.0\\0\\win32"));
        assert!(reg_txt.contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\App.PolAppCom.1\\CLSID"));
        assert!(!reg_txt.contains("Classes\\Wow6432Node\\TypeLib"));
        assert!(!reg_txt.contains("Classes\\Wow6432Node\\App.PolAppCom"));

        // Verify RE-confirmed JP & EU App.PolAppCom CLSIDs (pol.exe VA 0x4BC918).
        let mut jp_inst = inst.clone();
        jp_inst.region = Region::Jp;
        assert!(render_wine_reg_text(&build_repair_registration_plan(&jp_inst))
            .unwrap()
            .contains("{1BD94C71-26E5-42C3-8A8A-8D4F004A309E}"));
        let mut eu_inst = inst;
        eu_inst.region = Region::Eu;
        assert!(render_wine_reg_text(&build_repair_registration_plan(&eu_inst))
            .unwrap()
            .contains("{2A670579-4385-4592-925B-50434026C86C}"));

        // `overwrite: false` must preserve pre-existing Wine system.reg entries.
        use super::direct_reg::{
            parse_existing_wine_system_reg, render_wine_reg_text_filtered,
            validate_registration_plan_for_apply, RegEntry, RegRoot,
        };
        let existing_sys = "[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\Interface] 1700000000\n\"1000\"=\"custom\"\n";
        let existing = parse_existing_wine_system_reg(existing_sys);
        let filtered = render_wine_reg_text_filtered(&plan, Some(&existing)).unwrap();
        assert!(!filtered.contains("\"1000\"=\"001b1394\""));

        // Security allowlist rejects arbitrary HKLM Run keys, shell verbs, injections, and bad ACL dirs.
        let mut bad_run = plan.clone();
        bad_run.reg_entries.push(RegEntry {
            root: RegRoot::Hklm32,
            key: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
            name: "Evil".into(),
            value: RegValueKind::Sz("calc.exe".into()),
            overwrite: true,
        });
        assert!(validate_registration_plan_for_apply(&bad_run).is_err());

        let mut bad_inject = plan.clone();
        bad_inject.reg_entries[0].key.push_str("]\r\n[Evil");
        assert!(validate_registration_plan_for_apply(&bad_inject).is_err());

        let mut bad_acl = plan;
        bad_acl.grant_acl_dirs.push(r"C:\Windows\System32".into());
        assert!(validate_registration_plan_for_apply(&bad_acl).is_err());

        // Win32 CLI argument quoting handles spaces, internal quotes, and trailing backslashes.
        use crate::util::quote_win32_arg;
        assert_eq!(quote_win32_arg(r"C:\simple\path.json"), r"C:\simple\path.json");
        assert_eq!(
            quote_win32_arg(r#"C:\Program Files\a "b"\"#),
            r#""C:\Program Files\a \"b\"\\""#
        );
    }

    #[test]
    fn lzx_decoder_and_cfb_reader_handle_valid_frames_and_reject_malformed_inputs() {
        use super::cfb::CfbFile;
        use super::lzx::LzxDecoder;

        // LZX block type 3 (uncompressed, odd length 15) + Intel E8 call reverse translation at
        // non-zero offset 4 (so abs_off 0x104 translates to rel 0x100 != abs_off).
        let mut comp = Vec::new();
        for w in [0x8000u16, 0x0800, 0x3000, 0x00F0] {
            comp.extend_from_slice(&w.to_le_bytes());
        }
        // R0, R1, R2 (3 * u32 LE)
        comp.extend_from_slice(&1u32.to_le_bytes());
        comp.extend_from_slice(&1u32.to_le_bytes());
        comp.extend_from_slice(&1u32.to_le_bytes());
        // Raw 15-byte payload: E8 at offset 4 with translated abs_off=0x00000104 -> rel=0x100.
        let mut raw_payload = [0x41u8; 15];
        raw_payload[4] = 0xE8;
        raw_payload[5..9].copy_from_slice(&0x0000_0104i32.to_le_bytes());
        comp.extend_from_slice(&raw_payload);
        comp.push(0x00); // odd-block pad

        let mut dec = LzxDecoder::new(15);
        let mut out = [0u8; 15];
        dec.decompress_frame(&comp, &mut out).unwrap();
        assert_eq!(&out[0..4], &[0x41u8; 4]);
        assert_eq!(out[4], 0xE8);
        assert_eq!(i32::from_le_bytes([out[5], out[6], out[7], out[8]]), 0x0000_0100);
        assert_eq!(&out[9..], &[0x41u8; 6]);

        // Verbatim block (type 1) exercising literals + overlapping RLE + non-overlapping
        // `copy_within` match, followed by an uncompressed block (type 3) whose header lands on an
        // exact 16-bit boundary (`bits_left == 0`) to verify 2-byte pad alignment.
        struct LzxBitWriter {
            words: Vec<u16>,
            cur: u16,
            filled: u32,
            total_bits: usize,
        }
        impl LzxBitWriter {
            fn new() -> Self {
                Self { words: Vec::new(), cur: 0, filled: 0, total_bits: 0 }
            }
            fn push(&mut self, val: u32, n: u32) {
                for i in (0..n).rev() {
                    self.cur = (self.cur << 1) | (((val >> i) & 1) as u16);
                    self.filled += 1;
                    self.total_bits += 1;
                    if self.filled == 16 {
                        self.words.push(self.cur);
                        self.cur = 0;
                        self.filled = 0;
                    }
                }
            }
            fn encode_tree(&mut self, lens: &[u8]) {
                // Pretree: sym 0 -> 00 (keep 0), sym 15 -> 01 (len=2), sym 18 -> 10 (20..51 zeros),
                // sym 16 -> 11 (unused filler to complete Kraft sum = 1).
                let mut pre = [0u8; 20];
                pre[0] = 2;
                pre[15] = 2;
                pre[16] = 2;
                pre[18] = 2;
                for &p in &pre {
                    self.push(u32::from(p), 4);
                }
                let mut i = 0;
                while i < lens.len() {
                    if lens[i] == 2 {
                        self.push(0b01, 2);
                        i += 1;
                    } else {
                        let mut z = 0;
                        while i + z < lens.len() && lens[i + z] == 0 && z < 51 {
                            z += 1;
                        }
                        if z >= 20 {
                            self.push(0b11, 2);
                            self.push((z - 20) as u32, 5);
                            i += z;
                        } else {
                            self.push(0b00, 2);
                            i += 1;
                        }
                    }
                }
            }
            fn into_bytes(mut self) -> Vec<u8> {
                assert_eq!(self.filled, 0, "caller must land on 16-bit boundary");
                let mut out = Vec::with_capacity(self.words.len() * 2);
                for w in self.words.drain(..) {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                out
            }
        }

        // First measure bit count for Block 1 + Block 2 header (27 bits), then flip parity with an
        // optional extra 3-bit match and pad with 2-bit `'A'` literals so Block 2's header lands on
        // `total_bits % 16 == 0` (`bits_left == 0`).
        let build_two_block = |extra_match: bool, extra_a: usize| {
            let mut bw = LzxBitWriter::new();
            bw.push(0, 1); // intel_flag = 0
            bw.push(1, 3); // block_type = 1 (verbatim)
            let b1_len = 10 + if extra_match { 4 } else { 0 } + extra_a;
            bw.push(b1_len as u32, 24);
            let mut main = [0u8; 496];
            main[b'A' as usize] = 2; // code 00
            main[b'B' as usize] = 2; // code 01
            main[258] = 2; // slot 0 (R0=1), len_hdr=2 (len=4) -> code 10
            main[298] = 2; // slot 5 (base=6, eb=1 -> off=4), len_hdr=2 (len=4) -> code 11
            bw.encode_tree(&main[0..256]);
            bw.encode_tree(&main[256..496]);
            bw.encode_tree(&[0u8; 249]);
            // Emit: 'A', RLE(off=1,len=4) -> "AAAAA", 'B' -> "AAAAAB",
            // copy_within(off=4,len=4) -> "AAAAABAAAB", optional second copy_within(off=4,len=4),
            // plus `extra_a` 'A's.
            bw.push(0b00, 2);
            bw.push(0b10, 2);
            bw.push(0b01, 2);
            bw.push(0b11, 2);
            bw.push(0, 1); // extra_bits[5] = 1 -> 0 => off = 4
            if extra_match {
                bw.push(0b11, 2);
                bw.push(0, 1); // another 4-byte copy_within of "AAAB" (+3 bits -> flips parity!)
            }
            for _ in 0..extra_a {
                bw.push(0b00, 2);
            }
            bw.push(3, 3); // Block 2: uncompressed
            bw.push(4, 24); // 4 raw bytes
            bw
        };
        let extra_match = build_two_block(false, 0).total_bits % 2 == 1;
        let base_mod = build_two_block(extra_match, 0).total_bits % 16;
        assert_eq!(base_mod % 2, 0);
        let extra_a = ((16 - base_mod) % 16) / 2;
        let bw = build_two_block(extra_match, extra_a);
        assert_eq!(bw.total_bits % 16, 0, "must enter align_to_word with bits_left == 0");
        let mut frame2 = bw.into_bytes();
        frame2.extend_from_slice(&[0xAA, 0xBB]); // mandatory 16-bit pad word when bits_left == 0
        frame2.extend_from_slice(&1u32.to_le_bytes()); // R0
        frame2.extend_from_slice(&1u32.to_le_bytes()); // R1
        frame2.extend_from_slice(&1u32.to_le_bytes()); // R2
        frame2.extend_from_slice(b"WXYZ");

        let mut dec2 = LzxDecoder::new(15);
        let mut expected2 = b"AAAAABAAAB".to_vec();
        if extra_match {
            expected2.extend_from_slice(b"AAAB");
        }
        expected2.extend(std::iter::repeat_n(b'A', extra_a));
        expected2.extend_from_slice(b"WXYZ");
        let mut out2 = vec![0u8; expected2.len()];
        dec2.decompress_frame(&frame2, &mut out2).unwrap();
        assert_eq!(out2, expected2);

        // Zero-length block must return Err cleanly (never infinite-loop).
        let mut zero_blk = LzxDecoder::new(15);
        let mut zout = [0u8; 8];
        // intel_flag=0 (1 bit), block_type=1 (3 bits), block_len=0 (24 bits)
        let zcomp = [0x00u8, 0x20, 0x00, 0x00, 0x00, 0x00];
        assert!(zero_blk.decompress_frame(&zcomp, &mut zout).is_err());

        // Crafted CFB header with huge num_difat / bad mini_cutoff must return Err without OOM.
        let tmp = TestDir::new("cfb-malformed");
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        hdr[26..28].copy_from_slice(&3u16.to_le_bytes());
        hdr[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector_size = 512
        hdr[32..34].copy_from_slice(&6u16.to_le_bytes()); // mini = 64
        hdr[56..60].copy_from_slice(&u32::MAX.to_le_bytes()); // huge mini_cutoff
        hdr[72..76].copy_from_slice(&u32::MAX.to_le_bytes()); // huge num_difat
        let bad_msi = tmp.join("bad.msi");
        std::fs::write(&bad_msi, hdr).unwrap();
        assert!(CfbFile::open(&bad_msi).is_err());

        // MSI `_StringPool` 64 KiB+ extended string must consume 1 string ID (not 2), keeping all
        // subsequent string IDs aligned (verified against live `FINAL_FANTASY_XI.msi`).
        use super::msi_cfb::parse_msi_string_pool;
        let mut sp = Vec::new();
        sp.extend_from_slice(&[0xE4, 0x04, 0x00, 0x80]); // codepage 1252 + 3-byte string IDs
        sp.extend_from_slice(&5u16.to_le_bytes()); // ID 1: "hello"
        sp.extend_from_slice(&1u16.to_le_bytes());
        sp.extend_from_slice(&0u16.to_le_bytes()); // ID 2: extended string (slen=0, refs=1)
        sp.extend_from_slice(&1u16.to_le_bytes());
        sp.extend_from_slice(&6u32.to_le_bytes()); // extended byte_len = 6 ("BIGSTR")
        sp.extend_from_slice(&6u16.to_le_bytes()); // ID 3: "70.DAT"
        sp.extend_from_slice(&1u16.to_le_bytes());
        let (str_bytes, strings) = parse_msi_string_pool(&sp, b"helloBIGSTR70.DAT").unwrap();
        assert_eq!(str_bytes, 3);
        assert_eq!(strings[1].as_ref(), "hello");
        assert_eq!(strings[2].as_ref(), "BIGSTR");
        assert_eq!(strings[3].as_ref(), "70.DAT");
    }

    #[test]
    fn direct_reg_allowlist_accepts_official_directshow_and_shortcut_keys_only() {
        use super::direct_reg::{
            build_repair_registration_plan, validate_registration_plan_for_apply, RegEntry,
            RegRoot, RegValueKind,
        };
        use crate::config::Installation;
        use crystal_ipc::GraphicsWrapper;

        let inst = Installation {
            id: "r".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI".into(),
            pol_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer".into(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let mut plan = build_repair_registration_plan(&inst);
        for (root, key, name, value) in [
            (
                RegRoot::Hkcu,
                r"Software\Microsoft\PlayOnlineUS",
                "pol_shortcut",
                RegValueKind::Dword(1),
            ),
            (
                RegRoot::Hkcu,
                r"SOFTWARE\SquareEnix\FINAL FANTASY XI",
                "StartMenuShortcutsInstalled",
                RegValueKind::Dword(1),
            ),
            (
                RegRoot::Hkcr32,
                r"Filter\{E697F40A-B701-4F75-A201-635FA69A41B3}",
                "",
                RegValueKind::Sz("PlayOnline Movie File Source".into()),
            ),
            (
                RegRoot::Hkcu,
                r"SOFTWARE\SquareEnix",
                "",
                RegValueKind::KeyOnly,
            ),
            (
                RegRoot::Hkcr32,
                r"TypeLib\{4CFFC456-9368-4CA4-9435-B65E7A5674ED}\1.0\HELPDIR",
                "",
                RegValueKind::Sz(String::new()),
            ),
            (
                RegRoot::Hkcr32,
                r"App.PolAppCom\CurVer",
                "",
                RegValueKind::Sz("App.PolAppCom.1".into()),
            ),
            (
                RegRoot::Hkcr32,
                r"Media Type\{e436eb83-524f-11ce-9f53-0020af0ba770}\{0FE9A1E7-759C-4e53-8B56-C43F968A2F63}",
                "Source Filter",
                RegValueKind::Sz("{E697F40A-B701-4F75-A201-635FA69A41B3}".into()),
            ),
        ] {
            plan.reg_entries.push(RegEntry {
                root,
                key: key.into(),
                name: name.into(),
                value,
                overwrite: true,
            });
        }
        assert!(validate_registration_plan_for_apply(&plan).is_ok());

        for (root, bad_key, name, val) in [
            (RegRoot::Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Run", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcr32, r"Filter\not-a-guid", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcr32, r"Media Type\{e436eb83-524f-11ce-9f53-0020af0ba770}\bad", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcr32, r"AppID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}", "RunAs", RegValueKind::Sz("Interactive User".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}", "AppID", RegValueKind::Sz("{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\LocalServer32", "", RegValueKind::Sz(r"C:\evil.exe".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\TreatAs", "", RegValueKind::Sz("{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\AutoTreatAs", "", RegValueKind::Sz("{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\Elevation", "Enabled", RegValueKind::Dword(1)),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\ScriptletURL", "", RegValueKind::Sz("file://evil.sct".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\InprocHandler32", "", RegValueKind::Sz(r"C:\evil.dll".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\InprocServer32", "", RegValueKind::Sz(r"C:\Users\attacker\evil.dll".into())),
            (RegRoot::Hkcr32, r"CLSID\{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}\InprocServer32", "CodeBase", RegValueKind::Sz("file:///evil.dll".into())),
            (RegRoot::Hkcr32, r"TypeLib\{4CFFC456-9368-4CA4-9435-B65E7A5674ED}\1.0\0\win32", "", RegValueKind::Sz(r"C:\Temp\evil.dll".into())),
            (RegRoot::Hklm32, r"SOFTWARE\PlayOnlineEvil\Test", "x", RegValueKind::Dword(1)),
            (RegRoot::Hklm32, r"SOFTWARE\SQUAREMalware\Test", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcu, r"SOFTWARE\PlayOnlineEvil\Test", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcu, r"SOFTWARE\Microsoft\PlayOnlineEvil\Test", "x", RegValueKind::Dword(1)),
            (RegRoot::Hklm32, "日本語\\CLSID", "x", RegValueKind::Dword(1)),
            (RegRoot::Hkcr32, r"App.PolAppCom\CurVer", "", RegValueKind::Sz("WScript.Shell".into())),
            (RegRoot::Hkcr32, r"WScript.Shell\CLSID", "", RegValueKind::Sz("{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}".into())),
            (RegRoot::Hkcr32, r"Custom.Obj.1\CLSID", "", RegValueKind::Sz("{11111111-2222-3333-4444-555555555555}".into())),
        ] {
            let mut bad = plan.clone();
            bad.reg_entries.push(RegEntry {
                root,
                key: bad_key.into(),
                name: name.into(),
                value: val,
                overwrite: true,
            });
            assert!(
                validate_registration_plan_for_apply(&bad).is_err(),
                "expected allowlist to reject {bad_key} ({name})"
            );
        }

        // ACL target must live under Program Files\PlayOnline (reject attacker-owned PlayOnline paths).
        let mut ok_acl = plan.clone();
        ok_acl.grant_acl_dirs.push(r"C:\Program Files (x86)\PlayOnline".into());
        assert!(validate_registration_plan_for_apply(&ok_acl).is_ok());

        for bad_dir in [
            r"C:\Users\attacker\PlayOnline",
            r"C:\Program Files (x86)\PlayOnlineEvil",
            r"C:\Windows\System32",
        ] {
            let mut bad_acl = plan.clone();
            bad_acl.grant_acl_dirs.push(bad_dir.into());
            assert!(
                validate_registration_plan_for_apply(&bad_acl).is_err(),
                "expected ACL allowlist to reject {bad_dir}"
            );
        }

        // Elevated DirectInstallSpec path validation blocks OS roots, traversal, and out-of-scope job files.
        use super::direct_cli::{
            is_allowed_elevated_job_file, validate_direct_install_spec, DirectInstallSpec,
        };
        let base = std::env::temp_dir();
        let good_spec = DirectInstallSpec {
            region: Region::Us,
            installer_dir: base.join("ffxi-src"),
            setup_dir: None,
            pol_dir: base.join("PlayOnline").join("PlayOnlineViewer"),
            ffxi_dir: base.join("PlayOnline").join("FINAL FANTASY XI"),
            wine_prefix: None,
            progress_file: Some(base.join("direct-prog-deadbeef.json")),
            cancel_file: Some(base.join("direct-cancel-deadbeef.flag")),
            stream_online: true,
        };
        assert!(validate_direct_install_spec(&good_spec, false).is_ok());
        assert!(is_allowed_elevated_job_file(
            std::path::Path::new(
                r"C:\Users\alice\AppData\Local\Crystal Launcher\install-jobs\direct-prog-deadbeef.json"
            ),
            "direct-prog-",
            ".json",
        ));
        assert!(!is_allowed_elevated_job_file(
            std::path::Path::new(
                r"C:\Users\alice\AppData\Roaming\CrystalLauncher\install-jobs\direct-prog-deadbeef.json"
            ),
            "direct-prog-",
            ".json",
        ));
        assert!(!is_allowed_elevated_job_file(
            std::path::Path::new(r"C:\Windows\System32\direct-prog-deadbeef.json"),
            "direct-prog-",
            ".json",
        ));

        let mut bad_os = good_spec.clone();
        bad_os.pol_dir = if cfg!(windows) {
            std::path::PathBuf::from(r"C:\Windows\System32")
        } else {
            std::path::PathBuf::from("/Windows/System32")
        };
        assert!(validate_direct_install_spec(&bad_os, false).is_err());

        let mut bad_trav = good_spec.clone();
        bad_trav.ffxi_dir = base.join("PlayOnline").join("..").join("etc");
        assert!(validate_direct_install_spec(&bad_trav, false).is_err());

        let mut bad_prog = good_spec.clone();
        bad_prog.progress_file = Some(base.join("evil-prog.json"));
        assert!(validate_direct_install_spec(&bad_prog, true).is_err());

        // Elevated spec rejects install targets outside Program Files\PlayOnline even without job files.
        let mut bad_elev_target = good_spec;
        bad_elev_target.progress_file = None;
        bad_elev_target.cancel_file = None;
        assert!(validate_direct_install_spec(&bad_elev_target, true).is_err());
    }

    #[test]
    fn b5_installer_regions_compatdata_win32_arch_and_interface_fallback() {
        use super::direct_cli::{default_direct_install_dirs, region_install_subdir};
        use super::direct_reg::{
            is_wine_system_reg_win32, parse_existing_wine_system_reg,
            render_wine_reg_text_filtered_arch,
        };

        assert_eq!(region_install_subdir(Region::Us), "SquareEnix");
        assert_eq!(region_install_subdir(Region::Jp), "SQUARE");
        assert_eq!(region_install_subdir(Region::Eu), "SquareEnixEU");

        #[cfg(target_os = "windows")]
        {
            let (us_pol, _, _) = default_direct_install_dirs(Region::Us, None).unwrap();
            let (jp_pol, _, _) = default_direct_install_dirs(Region::Jp, None).unwrap();
            let (eu_pol, _, _) = default_direct_install_dirs(Region::Eu, None).unwrap();
            assert!(us_pol.to_string_lossy().contains(r"PlayOnline\SquareEnix\"));
            assert!(jp_pol.to_string_lossy().contains(r"PlayOnline\SQUARE\"));
            assert!(eu_pol.to_string_lossy().contains(r"PlayOnline\SquareEnixEU\"));
        }
        #[cfg(not(target_os = "windows"))]
        {
            let tmp = TestDir::new("b5-compatdata");
            let compat = tmp.join("compatdata/230330");
            std::fs::create_dir_all(compat.join("pfx/drive_c")).unwrap();
            let (pol_dir, ffxi_dir, prefix) =
                default_direct_install_dirs(Region::Us, Some(&compat.to_string_lossy())).unwrap();
            assert_eq!(prefix.as_deref(), Some(compat.as_path()));
            assert!(
                pol_dir.starts_with(compat.join("pfx/drive_c")),
                "Steam compatdata install must target pfx/drive_c, got {}",
                pol_dir.display()
            );
            assert!(ffxi_dir.starts_with(compat.join("pfx/drive_c")));

            let (jp_pol, _, _) =
                default_direct_install_dirs(Region::Jp, Some(&compat.to_string_lossy())).unwrap();
            let (eu_pol, _, _) =
                default_direct_install_dirs(Region::Eu, Some(&compat.to_string_lossy())).unwrap();
            assert!(jp_pol.to_string_lossy().contains("PlayOnline/SQUARE/"));
            assert!(eu_pol.to_string_lossy().contains("PlayOnline/SquareEnixEU/"));
        }

        // `#arch=win32` detection and omission of `Wow6432Node`.
        assert!(is_wine_system_reg_win32("WINE REGISTRY Version 2\n#arch=win32\n"));
        assert!(!is_wine_system_reg_win32("WINE REGISTRY Version 2\n#arch=win64\n"));

        let inst = crate::config::Installation {
            id: "us".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI".into(),
            pol_dir: r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer".into(),
            patch_locked: false,
            wrapper: crystal_ipc::GraphicsWrapper::Native,
            wine_prefix: None,
            proton_path: None,
        };
        let plan = super::direct_reg::build_repair_registration_plan(&inst);
        assert_eq!(plan.interface_value("1000"), Some("001b1394"));

        let reg64 = render_wine_reg_text_filtered_arch(&plan, None, false).unwrap();
        let reg32 = render_wine_reg_text_filtered_arch(&plan, None, true).unwrap();
        assert!(reg64.contains("SOFTWARE\\Wow6432Node\\PlayOnlineUS"));
        assert!(!reg32.contains("Wow6432Node"));
        assert!(reg32.contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\PlayOnlineUS\\Interface]"));

        // Non-UTF-8 Shift-JIS bytes decoded lossily still preserve `overwrite: false` values.
        let mut raw_sys_reg = Vec::new();
        raw_sys_reg.extend_from_slice(b"WINE REGISTRY Version 2\n#arch=win64\n[Software\\\\Legacy]\n\"SJIS\"=\"");
        raw_sys_reg.extend_from_slice(&[0x82, 0xA0, 0xFF]);
        raw_sys_reg.extend_from_slice(
            b"\"\n[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\Square\\\\FinalFantasyXI]\n\"0001\"=dword:00000500\n",
        );
        let lossy = String::from_utf8_lossy(&raw_sys_reg);
        let existing = parse_existing_wine_system_reg(&lossy);
        assert!(existing.contains(&(
            "hkey_local_machine\\software\\wow6432node\\playonlineus\\square\\finalfantasyxi".into(),
            "0001".into()
        )));
    }

