use super::zip::{ZIP_CDFH_SIG, ZIP_EOCD_SIG, ZIP_LFH_SIG};
use super::*;
use std::fs;

    #[test]
    fn sha256_matches_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let mut h = Sha256::new();
        let data = vec![b'a'; 1000];
        for chunk in data.chunks(17) {
            h.update(chunk);
        }
        assert_eq!(h.finalize_hex(), sha256_hex(&data));
    }

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        let mut h = Sha1::new();
        h.update(b"abc");
        assert_eq!(h.finalize_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");

        let mut h2 = Sha1::new();
        h2.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(h2.finalize_hex(), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }

    #[test]
    fn posix_arg_splitter_handles_quotes_escapes_and_errors() {
        assert_eq!(
            split_posix_args(r#"--profile "Main Box" 'no $exp' foo\ bar "" ''"#).unwrap(),
            vec!["--profile", "Main Box", "no $exp", "foo bar", "", ""]
        );
        assert_eq!(
            split_posix_args(r#"--msg "a \"b\" \\c""#).unwrap(),
            vec!["--msg", r#"a "b" \c"#]
        );
        assert!(split_posix_args("--unclosed \"quote").is_err());
        assert!(split_posix_args("--unclosed 'quote").is_err());
        assert!(split_posix_args("trailing\\").is_err());
        assert!(split_posix_args("has\0nul").is_err());
    }

    #[test]
    fn write_private_atomic_creates_0600_file_without_leaving_temp() {
        let dir = TestDir::new("util-atomic");
        let target = dir.join("secret.bin");
        write_private_atomic(&target, b"top-secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"top-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    type TestZipEntry<'a> = (&'a str, &'a [u8], u16, u32, Option<u32>, Option<&'a str>);

    fn build_test_zip(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(cd_name, payload, version_made_by, external_attrs, declared_uncomp, lfh_name_override) in
            entries
        {
            let lfh_offset = out.len() as u32;
            let lfh_name = lfh_name_override.unwrap_or(cd_name).as_bytes();
            let uncomp = declared_uncomp.unwrap_or(payload.len() as u32);
            out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&uncomp.to_le_bytes());
            out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(lfh_name);
            out.extend_from_slice(payload);

            let cd_name_b = cd_name.as_bytes();
            cd.extend_from_slice(&ZIP_CDFH_SIG.to_le_bytes());
            cd.extend_from_slice(&version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&uncomp.to_le_bytes());
            cd.extend_from_slice(&(cd_name_b.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(cd_name_b);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zeroize_bytes_and_string_scrub_contents_and_spare_capacity() {
        let mut bytes = vec![0xAAu8, 0xBB, 0xCC, 0xDD];
        zeroize_bytes(&mut bytes);
        assert_eq!(bytes, vec![0, 0, 0, 0]);

        let mut secret = String::with_capacity(32);
        secret.push_str("Hunter2Secret!");
        let ptr = secret.as_ptr();
        let cap = secret.capacity();
        zeroize_string(&mut secret);
        assert!(secret.is_empty());
        let raw_after = unsafe { std::slice::from_raw_parts(ptr, cap) };
        assert!(raw_after.iter().all(|&b| b == 0));
    }

    #[test]
    fn check_zip_archive_safe_accepts_clean_archives_and_rejects_symlinks_traversal_and_bombs() {
        let dir = TestDir::new("zip-safe");

        let clean = build_test_zip(&[
            ("Ashita-v4beta/Ashita.dll", b"MZ-clean", 0x031E, (0o100755u32) << 16, None, None),
            ("Ashita-v4beta/config/boot/retail.ini", b"[ashita]", 0x0014, 0x20, None, None),
        ]);
        let clean_path = dir.join("clean.zip");
        fs::write(&clean_path, &clean).unwrap();
        check_zip_archive_safe(&clean_path, 1024).unwrap();

        let symlink_zip = build_test_zip(&[(
            "Ashita-v4beta/config_link",
            b"/etc/passwd",
            0x0014,
            (0o120777u32) << 16,
            None,
            None,
        )]);
        let sym_path = dir.join("symlink.zip");
        fs::write(&sym_path, &symlink_zip).unwrap();
        assert!(check_zip_archive_safe(&sym_path, 1024).is_err());

        for bad_name in [
            "../evil.dll",
            "Ashita/../../evil.exe",
            r"Ashita\..\..\Startup\evil.exe",
            "/etc/cron.d/evil",
            r"C:\Windows\evil.dll",
        ] {
            let bad = build_test_zip(&[(bad_name, b"x", 0x031E, (0o100644u32) << 16, None, None)]);
            let p = dir.join("traversal.zip");
            fs::write(&p, &bad).unwrap();
            assert!(
                check_zip_archive_safe(&p, 1024).is_err(),
                "must reject unsafe entry '{bad_name}'"
            );
        }

        let spoof = build_test_zip(&[(
            "safe/file.txt",
            b"x",
            0x031E,
            (0o100644u32) << 16,
            None,
            Some("../spoofed.txt"),
        )]);
        let spoof_path = dir.join("spoof.zip");
        fs::write(&spoof_path, &spoof).unwrap();
        assert!(check_zip_archive_safe(&spoof_path, 1024).is_err());

        let bomb = build_test_zip(&[
            ("a.bin", b"x", 0x031E, (0o100644u32) << 16, Some(800), None),
            ("b.bin", b"y", 0x031E, (0o100644u32) << 16, Some(300), None),
        ]);
        let bomb_path = dir.join("bomb.zip");
        fs::write(&bomb_path, &bomb).unwrap();
        assert!(check_zip_archive_safe(&bomb_path, 1024).is_err());

        // Benign `./`-prefixed ZIP entry should be accepted cleanly.
        let dot_slash = build_test_zip(&[(
            "./Ashita/Ashita.dll",
            b"MZ-ok",
            0x031E,
            (0o100644u32) << 16,
            None,
            None,
        )]);
        let dot_path = dir.join("dotslash.zip");
        fs::write(&dot_path, &dot_slash).unwrap();
        check_zip_archive_safe(&dot_path, 1024).unwrap();
    }

    fn build_extra_0x7075(unicode_name: &str) -> Vec<u8> {
        let nb = unicode_name.as_bytes();
        let mut out = Vec::with_capacity(4 + 5 + nb.len());
        out.extend_from_slice(&0x7075u16.to_le_bytes());
        out.extend_from_slice(&((5 + nb.len()) as u16).to_le_bytes());
        out.push(1u8); // version
        out.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
        out.extend_from_slice(nb);
        out
    }

    struct ZipExtrasSpec<'a> {
        name: &'a str,
        payload: &'a [u8],
        lfh_comp: u32,
        lfh_uncomp: u32,
        lfh_extra: &'a [u8],
        cd_comp: u32,
        cd_uncomp: u32,
        cd_extra: &'a [u8],
        duplicate_cd_same_offset: bool,
    }

    fn build_single_zip_with_extras(spec: &ZipExtrasSpec<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        let nb = spec.name.as_bytes();
        out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&spec.lfh_comp.to_le_bytes());
        out.extend_from_slice(&spec.lfh_uncomp.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&(spec.lfh_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(spec.lfh_extra);
        out.extend_from_slice(spec.payload);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        let count = if spec.duplicate_cd_same_offset { 2u16 } else { 1u16 };
        for _ in 0..count {
            cd.extend_from_slice(&ZIP_CDFH_SIG.to_le_bytes());
            cd.extend_from_slice(&0x031Eu16.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&spec.cd_comp.to_le_bytes());
            cd.extend_from_slice(&spec.cd_uncomp.to_le_bytes());
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(spec.cd_extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&((0o100644u32) << 16).to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(nb);
            cd.extend_from_slice(spec.cd_extra);
        }
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn check_zip_archive_safe_rejects_0x7075_traversal_lfh_zip64_bomb_and_overlap() {
        let dir = TestDir::new("zip-hardening");

        // 1. Info-ZIP Unicode Path (0x7075) traversal in CDFH or LFH must be rejected.
        let evil_upath = build_extra_0x7075("../escaped.dll");
        let zip_cd_upath = build_single_zip_with_extras(&ZipExtrasSpec {
            name: "safe.txt",
            payload: b"ok",
            lfh_comp: 2,
            lfh_uncomp: 2,
            lfh_extra: &[],
            cd_comp: 2,
            cd_uncomp: 2,
            cd_extra: &evil_upath,
            duplicate_cd_same_offset: false,
        });
        let p1 = dir.join("cd-upath.zip");
        fs::write(&p1, &zip_cd_upath).unwrap();
        assert!(check_zip_archive_safe(&p1, 1024).is_err());

        let zip_lfh_upath = build_single_zip_with_extras(&ZipExtrasSpec {
            name: "safe.txt",
            payload: b"ok",
            lfh_comp: 2,
            lfh_uncomp: 2,
            lfh_extra: &evil_upath,
            cd_comp: 2,
            cd_uncomp: 2,
            cd_extra: &[],
            duplicate_cd_same_offset: false,
        });
        let p2 = dir.join("lfh-upath.zip");
        fs::write(&p2, &zip_lfh_upath).unwrap();
        assert!(check_zip_archive_safe(&p2, 1024).is_err());

        // Safe UTF-8 0x7075 path must still be accepted.
        let safe_upath = build_extra_0x7075("folder/café.txt");
        let zip_safe_upath = build_single_zip_with_extras(&ZipExtrasSpec {
            name: "folder/cafe.txt",
            payload: b"ok",
            lfh_comp: 2,
            lfh_uncomp: 2,
            lfh_extra: &safe_upath,
            cd_comp: 2,
            cd_uncomp: 2,
            cd_extra: &safe_upath,
            duplicate_cd_same_offset: false,
        });
        let p_ok = dir.join("safe-upath.zip");
        fs::write(&p_ok, &zip_safe_upath).unwrap();
        check_zip_archive_safe(&p_ok, 1024).unwrap();

        // 2. Small CDFH size masking a huge LFH Zip64 uncompressed size must be rejected.
        let mut lfh_z64 = Vec::new();
        lfh_z64.extend_from_slice(&0x0001u16.to_le_bytes());
        lfh_z64.extend_from_slice(&16u16.to_le_bytes());
        lfh_z64.extend_from_slice(&(50_000u64).to_le_bytes()); // huge uncompressed size
        lfh_z64.extend_from_slice(&(2u64).to_le_bytes()); // compressed size
        let zip_z64 = build_single_zip_with_extras(&ZipExtrasSpec {
            name: "bomb.bin",
            payload: b"ok",
            lfh_comp: 0xFFFF_FFFF,
            lfh_uncomp: 0xFFFF_FFFF,
            lfh_extra: &lfh_z64,
            cd_comp: 2,
            cd_uncomp: 2,
            cd_extra: &[],
            duplicate_cd_same_offset: false,
        });
        let p3 = dir.join("lfh-z64-bomb.zip");
        fs::write(&p3, &zip_z64).unwrap();
        assert!(check_zip_archive_safe(&p3, 1024).is_err());

        // 3. Overlapping entry ranges (two CDFH entries sharing LFH offset 0) must be rejected.
        let zip_overlap = build_single_zip_with_extras(&ZipExtrasSpec {
            name: "dup.bin",
            payload: b"hello",
            lfh_comp: 5,
            lfh_uncomp: 5,
            lfh_extra: &[],
            cd_comp: 5,
            cd_uncomp: 5,
            cd_extra: &[],
            duplicate_cd_same_offset: true,
        });
        let p4 = dir.join("overlap.zip");
        fs::write(&p4, &zip_overlap).unwrap();
        assert!(check_zip_archive_safe(&p4, 1024).is_err());
    }

    #[test]
    fn copy_tree_evaluates_filter_before_rejecting_skipped_destination_symlinks() {
        #[cfg(unix)]
        {
            let dir = TestDir::new("copy-tree-skip-symlink");
            let src = dir.join("src");
            let dst = dir.join("dst");
            let cloud_data = dir.join("cloud_sync_data");
            let cloud_settings = dir.join("cloud_settings.xml");
            fs::create_dir_all(src.join("data")).unwrap();
            fs::create_dir_all(&dst).unwrap();
            fs::create_dir_all(&cloud_data).unwrap();
            fs::write(src.join("GearSwap.lua"), b"new-lua").unwrap();
            fs::write(src.join("settings.xml"), b"stock-settings").unwrap();
            fs::write(src.join("data/example.lua"), b"stock-data").unwrap();
            fs::write(cloud_data.join("PLD.lua"), b"user-cloud-pld").unwrap();
            fs::write(&cloud_settings, b"user-cloud-settings").unwrap();

            std::os::unix::fs::symlink(&cloud_data, dst.join("data")).unwrap();
            std::os::unix::fs::symlink(&cloud_settings, dst.join("settings.xml")).unwrap();

            let opts = TreeCopyOpts {
                case_insensitive_dest: true,
                atomic_files: true,
                reject_src_symlinks: true,
                reject_dst_symlinks: true,
                ..Default::default()
            };
            copy_tree_with(&src, &dst, &opts, |rel, dst_path, is_dir| {
                let leaf = rel.last().map(String::as_str).unwrap_or("");
                if ((is_dir && leaf == "data") || (!is_dir && leaf == "settings.xml"))
                    && fs::symlink_metadata(dst_path).is_ok()
                {
                    TreeCopyAction::Skip
                } else {
                    TreeCopyAction::Copy
                }
            })
            .expect("symlinked skipped entries must not abort copy_tree_with");

            assert_eq!(fs::read(dst.join("GearSwap.lua")).unwrap(), b"new-lua");
            assert_eq!(fs::read(&cloud_settings).unwrap(), b"user-cloud-settings");
            assert_eq!(fs::read(cloud_data.join("PLD.lua")).unwrap(), b"user-cloud-pld");

            // Symlinked entry that is NOT skipped (action == Copy) MUST still be rejected!
            let victim = dir.join("victim.lua");
            fs::write(&victim, b"untouched").unwrap();
            fs::remove_file(dst.join("GearSwap.lua")).unwrap();
            std::os::unix::fs::symlink(&victim, dst.join("GearSwap.lua")).unwrap();
            assert!(
                copy_tree_with(&src, &dst, &opts, |_, _, _| TreeCopyAction::Copy).is_err(),
                "non-skipped destination symlink must still be rejected"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        }
    }

    #[test]
    fn http_redirect_scheme_is_case_insensitive_and_download_headers_are_isolated_from_effective_url()
    {
        use crate::http::{
            extract_effective_url_from_stderr, parse_download_header_stream,
            parse_probe_range_headers, parse_https_host, validate_redirect_location,
        };
        use std::io::BufReader;

        let allow_se = |u: &str| {
            parse_https_host(u).is_some_and(|h| h == "download.playonline.com")
        };
        // Mixed/uppercase schemes must NOT bypass allowlist via allow_relative fallback.
        assert!(!validate_redirect_location("HTTPS://evil.example/x", allow_se, |_| true));
        assert!(!validate_redirect_location("HtTp://download.playonline.com/x", allow_se, |_| true));
        assert!(!validate_redirect_location("ftp://download.playonline.com/x", allow_se, |_| true));
        assert!(!validate_redirect_location("file:///etc/passwd", allow_se, |_| true));
        assert!(validate_redirect_location(
            "HTTPS://download.playonline.com/installer/us/FFXI_US.p01",
            allow_se,
            |_| false
        ));
        assert!(validate_redirect_location("relative/part.bin", allow_se, |_| true));

        // Download header stream ignores spoofed `CRYSTAL_EFFECTIVE_URL:` response headers and
        // survives non-UTF-8 bytes (0xFF) without aborting Location checks.
        let mut hdr_bytes = Vec::new();
        hdr_bytes.extend_from_slice(b"HTTP/1.1 302 Found\r\n");
        hdr_bytes.extend_from_slice(b"CRYSTAL_EFFECTIVE_URL: https://download.playonline.com/ok\r\n");
        hdr_bytes.extend_from_slice(b"Content-Disposition: filename=caf\xFF.bin\r\n");
        hdr_bytes.extend_from_slice(b"Location: HTTPS://evil.example/hijack\r\n\r\n");
        let mut reader = BufReader::new(hdr_bytes.as_slice());
        let last_status = std::cell::Cell::new(0u16);
        let check_redir = |loc: &str| validate_redirect_location(loc, allow_se, |_| true);
        let violated = parse_download_header_stream(
            &mut reader,
            Some(&check_redir),
            &|code| last_status.set(code),
        );
        assert!(violated, "must detect disallowed redirect after non-UTF-8 header");
        assert_eq!(last_status.get(), 302);

        // Effective URL is extracted strictly from curl's stderr write-out.
        let stderr = b"some curl note\nCRYSTAL_EFFECTIVE_URL:https://download.playonline.com/ok\n";
        assert_eq!(
            extract_effective_url_from_stderr(stderr),
            "https://download.playonline.com/ok"
        );

        // Range probe skips HTTPS proxy `200 Connection established` and `1xx` headers.
        let proxy_hdrs = concat!(
            "HTTP/1.1 200 Connection established\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 206 \r\ncontent-range: bytes 0-0/10\r\n\r\n"
        );
        let mut probe_reader = BufReader::new(proxy_hdrs.as_bytes());
        assert!(parse_probe_range_headers(&mut probe_reader, &check_redir));
    }

    #[test]
    fn included_headers_pick_earliest_separator_and_stop_before_http_prefixed_body() {
        use crate::http::{clean_curl_stderr, parse_included_http_headers};

        let lf_raw = b"HTTP/2 200\ncontent-type: text/plain\nx-tag: crystal\n\nline1\r\n\r\nX-Fake: 1\r\n\r\nline2";
        let (st, hdrs, cur) = parse_included_http_headers(lf_raw, false, None).unwrap();
        assert_eq!(st, 200);
        assert_eq!(hdrs.get("content-type").map(String::as_str), Some("text/plain"));
        assert_eq!(hdrs.get("x-tag").map(String::as_str), Some("crystal"));
        assert!(!hdrs.contains_key("x-fake"));
        assert_eq!(&lf_raw[cur..], b"line1\r\n\r\nX-Fake: 1\r\n\r\nline2");

        let chain = concat!(
            "HTTP/1.1 200 Connection established\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: https://www.playonline.com/ok\r\n\r\n",
            "HTTP/2 200\nserver: pol\n\n",
            "HTTP/1.1 503 BodyStartsWithHttp\r\nX-Body-Header: bad\r\n\r\npayload"
        );
        let allow_pol = |loc: &str| loc.starts_with("https://www.playonline.com/");
        let (st2, hdrs2, cur2) =
            parse_included_http_headers(chain.as_bytes(), false, Some(&allow_pol)).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(hdrs2.get("server").map(String::as_str), Some("pol"));
        assert!(!hdrs2.contains_key("x-body-header"));
        assert_eq!(
            &chain.as_bytes()[cur2..],
            b"HTTP/1.1 503 BodyStartsWithHttp\r\nX-Body-Header: bad\r\n\r\npayload"
        );

        let err_bytes = b"curl: (2) option --http2 unsupported\nCRYSTAL_EFFECTIVE_URL:https://example.com/\n";
        assert_eq!(clean_curl_stderr(err_bytes), "curl: (2) option --http2 unsupported");
    }

    #[test]
    fn parse_curl_version_detects_windows_schannel_without_http2_vs_linux_with_http2() {
        let win11_curl = concat!(
            "curl 8.22.0 (Windows) libcurl/8.22.0 Schannel zlib/1.3.2 WinIDN WinLDAP\r\n",
            "Release-Date: 2026-09-03\r\n",
            "Protocols: dict file ftp ftps http https\r\n",
            "Features: alt-svc AsynchDNS HSTS HTTPS-proxy IDN IPv6 Kerberos Largefile libz SPNEGO SSL SSPI threadsafe Unicode UnixSockets\r\n",
        );
        assert!(
            !parse_curl_version_supports_http2(win11_curl),
            "Windows Schannel curl.exe lacks nghttp2 and must not receive --http2"
        );

        let linux_curl = concat!(
            "curl 8.12.1 (x86_64-pc-linux-gnu) libcurl/8.12.1 OpenSSL/3.4.1 nghttp2/1.64.0\n",
            "Features: alt-svc AsynchDNS brotli HSTS HTTP2 HTTP3 HTTPS-proxy IPv6 Largefile SSL zstd\n",
        );
        assert!(parse_curl_version_supports_http2(linux_curl));

        // Do not false-match HTTP200 or substring inside a non-Features line.
        assert!(!parse_curl_version_supports_http2("Protocols: HTTP2\nFeatures: SSL HTTP3\n"));
    }
