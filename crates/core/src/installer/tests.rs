use super::chunk_queue::*;
use super::fxpk_tar::*;
use super::lzms::{decompress_lzms_chunk, decompress_ms_lzms_buffer, LzmsScratch};
use super::tar::{parse_tar_size, sanitize_tar_rel_path};
use super::*;
use crate::util::TestDir;
use crystal_ipc::Sha256;
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

    #[test]
    fn parses_square_enix_official_installer_links_and_enforces_domain_allowlist() {
        let html = r#"
            <a href="http://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part3.rar">Part 3</a>
            <a href="FFXIFullSetup_US.part1.exe">Part 1</a>
            <a href="/ff11us/download/media/FFXIFullSetup_US.part2.rar">Part 2</a>
            <a href="https://evil-playonline.com/FFXIFullSetup_US.part4.rar">Blocked</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part4.rar">Part 4</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part5.rar">Part 5</a>
        "#;
        let parts = parse_official_installer_urls(html, Region::Us);
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].filename, "FFXIFullSetup_US.part1.exe");
        assert_eq!(
            parts[0].url,
            "https://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        );
        assert_eq!(parts[1].filename, "FFXIFullSetup_US.part2.rar");
        assert_eq!(
            parts[3].url,
            "https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part4.rar"
        );
        assert!(!is_allowed_square_enix_url("https://evil-playonline.com/foo.rar"));
        assert!(is_allowed_square_enix_url("https://www.playonline.com/ff11us/a.exe"));
        assert!(is_allowed_square_enix_url("https://gdl.square-enix.com/ffxi/a.rar"));
        assert_eq!(format_bytes(7_700_000_000), "7.17 GB");
        assert_eq!(format_bytes(52_428_800), "50.0 MB");
    }

    #[test]
    fn fallback_parts_cover_all_three_regions_cleanly() {
        for region in [Region::Us, Region::Eu, Region::Jp] {
            let parts = fallback_official_parts(region);
            assert_eq!(parts.len(), 5);
            assert!(parts[0].filename.ends_with(".part1.exe"));
            assert!(parts.iter().all(|p| is_allowed_square_enix_url(&p.url)));
        }
    }

    #[test]
    fn resolves_custom_installer_and_safe_linux_prefix_dirs() {
        assert_eq!(
            resolve_installer_dir(Region::Us, Some(" /custom/ffxi-dl ")),
            PathBuf::from("/custom/ffxi-dl")
        );

        #[cfg(not(target_os = "windows"))]
        {
            let tmp = TestDir::new("pfx");
            let games_dir = tmp.join("Games");
            std::fs::create_dir_all(games_dir.join("other-game")).unwrap();

            assert_eq!(
                resolve_linux_prefix_dir(Region::Us, games_dir.to_str()),
                Some(games_dir.join("ffxi-retail-us"))
            );

            let empty_dir = tmp.join("FFXI");
            std::fs::create_dir_all(&empty_dir).unwrap();
            assert_eq!(
                resolve_linux_prefix_dir(Region::Us, empty_dir.to_str()),
                Some(empty_dir.clone())
            );

            let existing_pfx = tmp.join("Existing");
            std::fs::create_dir_all(existing_pfx.join("drive_c")).unwrap();
            assert_eq!(
                resolve_linux_prefix_dir(Region::Eu, existing_pfx.to_str()),
                Some(existing_pfx)
            );
        }
    }

    #[test]
    fn chunk_state_roundtrips_ranges_completed_bytes_and_eta_cleanly() {
        let tmp = TestDir::new("chunk-state");
        let state_path = tmp.join("FFXIFullSetup_US.part1.exe.crystal-state");
        let total = 50_000_000u64;
        let mut st = ChunkState::new(total, RANGE_CHUNK_BYTES, None);
        assert_eq!(st.done.len(), 3);
        assert_eq!(st.chunk_range(0), (0, RANGE_CHUNK_BYTES - 1));
        assert_eq!(st.chunk_range(2), (RANGE_CHUNK_BYTES * 2, total - 1));

        st.done[0] = true;
        st.done[2] = true;
        st.save(&state_path).unwrap();

        let loaded = ChunkState::load_matching(&state_path, total, RANGE_CHUNK_BYTES, None)
            .expect("saved chunk state should reload cleanly");
        assert_eq!(loaded, st);
        assert!(!loaded.is_complete());
        assert_eq!(
            loaded.completed_bytes(),
            RANGE_CHUNK_BYTES + (total - RANGE_CHUNK_BYTES * 2)
        );

        assert_eq!(format_eta(42), "~42s left");
        assert_eq!(format_eta(135), "~2m 15s left");
        assert_eq!(format_eta(3900), "~1h 05m left");
    }

    #[test]
    fn adaptive_span_coalescing_merges_contiguous_chunks_and_splits_on_gaps_and_tail() {
        let mk_tracker = |name: &str| {
            Arc::new(RangedPartTracker {
                filename: name.into(),
                url: format!("https://gdl.square-enix.com/ffxi/{name}"),
                staging_path: PathBuf::from(name),
                state_path: PathBuf::from(name),
                final_path: PathBuf::from(name),
                expected_sha256: None,
                state: Mutex::new(RangedPartInner {
                    file: None,
                    chunks: ChunkState::new(RANGE_CHUNK_BYTES * 20, RANGE_CHUNK_BYTES, None),
                    active_handles: 0,
                    finalized: false,
                }),
            })
        };
        let t1 = mk_tracker("part1.exe");
        let t2 = mk_tracker("part2.rar");

        let mut q = VecDeque::new();
        for idx in 0..10usize {
            let start = idx as u64 * RANGE_CHUNK_BYTES;
            let end = start + RANGE_CHUNK_BYTES - 1;
            q.push_back(DownloadTask::RangeChunk {
                tracker: Arc::clone(&t1),
                chunk_idx: idx,
                start,
                end,
            });
        }
        q.push_back(DownloadTask::RangeChunk {
            tracker: Arc::clone(&t1),
            chunk_idx: 11,
            start: 11 * RANGE_CHUNK_BYTES,
            end: 12 * RANGE_CHUNK_BYTES - 1,
        });
        for idx in 0..4usize {
            let start = idx as u64 * RANGE_CHUNK_BYTES;
            let end = start + RANGE_CHUNK_BYTES - 1;
            q.push_back(DownloadTask::RangeChunk {
                tracker: Arc::clone(&t2),
                chunk_idx: idx,
                start,
                end,
            });
        }

        let WorkerJob::RangeSpan(s1) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s1.chunks.len(), 8);
        assert_eq!(s1.chunks[0].0, 0);
        assert_eq!(s1.chunks[7].0, 7);

        let WorkerJob::RangeSpan(s2) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s2.chunks.len(), 2);
        assert_eq!(s2.chunks[0].0, 8);
        assert_eq!(s2.chunks[1].0, 9);

        let WorkerJob::RangeSpan(s3) = pop_coalesced_task(&mut q, 2).unwrap() else {
            panic!("expected RangeSpan");
        };
        assert_eq!(s3.chunks.len(), 1);
        assert_eq!(s3.chunks[0].0, 11);

        assert_eq!(adaptive_span_limit(1, 16), 1);
        assert_eq!(adaptive_span_limit(16, 16), 2);
        assert_eq!(adaptive_span_limit(32, 16), 4);
        assert_eq!(adaptive_span_limit(64, 16), 8);
    }

    #[test]
    fn sec_c3_enforces_https_only_drops_akamaized_and_blocks_filename_traversal() {
        assert!(!is_allowed_square_enix_url(
            "http://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_square_enix_url(
            "https://attacker-tenant.akamaized.net/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_square_enix_url(
            "https://www.playonline.com@evil.example/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!is_allowed_windower_url(
            "https://www.windower.net@evil.example/Windower.exe"
        ));
        assert!(!is_allowed_ashita_url(
            "https://github.com@evil.example/AshitaXI/Ashita-v4beta/main.zip"
        ));

        let policy_se = UrlTrustPolicy::from_initial_url(
            "https://gdl.square-enix.com/ffxi/download/us/FFXIFullSetup_US.part1.exe",
        )
        .unwrap();
        assert!(policy_se.allows_effective_url(
            "https://www.playonline.com/ff11us/download/media/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!policy_se.allows_effective_url(
            "https://attacker.akamaized.net/FFXIFullSetup_US.part1.exe"
        ));
        assert!(!policy_se.allows_effective_url(
            "http://gdl.square-enix.com/ffxi/download/us/FFXIFullSetup_US.part1.exe"
        ));

        let policy_gh = UrlTrustPolicy::from_initial_url(
            "https://github.com/KraturLabs/XIris/releases/download/v1.0.3/XIris-1.0.3.zip",
        )
        .unwrap();
        assert!(policy_gh.allows_effective_url(
            "https://objects.githubusercontent.com/github-production-release-asset/XIris-1.0.3.zip"
        ));
        assert!(!policy_gh.allows_effective_url("https://evil.example/XIris-1.0.3.zip"));

        let traversal_html = r#"
            <a href="FFXIFullSetup_US\..\..\..\Startup\FFXIFullSetup_US.part1.exe">WinTraversal</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_evil.exe">BadPattern</a>
            <a href="https://gdl.square-enix.com/ffxi/FFXIFullSetup_US.part1.exe?token=abc#frag">Good</a>
        "#;
        let parts = parse_official_installer_urls(traversal_html, Region::Us);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].filename, "FFXIFullSetup_US.part1.exe");

        let bad_windower = r#"<a href="Windower\..\..\evil.exe">Bad</a>"#;
        assert_eq!(parse_windower_download_url(bad_windower), None);
    }

    #[test]
    fn sec_h9_rejects_oversized_chunk_state_above_8_gib() {
        let tmp = TestDir::new("chunk-cap");
        let state_path = tmp.join("oversized.crystal-state");
        let over = MAX_INSTALLER_PART_BYTES + RANGE_CHUNK_BYTES;
        let count = over.div_ceil(RANGE_CHUNK_BYTES) as usize;
        let bits = "0".repeat(count);
        std::fs::write(&state_path, format!("{over}:{RANGE_CHUNK_BYTES}:{bits}\n")).unwrap();
        assert!(ChunkState::load_any(&state_path).is_none());
    }

    #[test]
    fn pe32_inspector_validates_x86_headers_and_authenticode_directory() {
        let tmp = TestDir::new("pe32-inspect");
        let bare_mz = tmp.join("fake.exe");
        std::fs::write(&bare_mz, b"MZ<html>404 Not Found</html>").unwrap();
        assert!(!has_valid_pe32_header(&bare_mz));

        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0x00e0u16.to_le_bytes());
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());

        let unsigned_pe = tmp.join("unsigned.exe");
        std::fs::write(&unsigned_pe, &pe).unwrap();
        assert!(has_valid_pe32_header(&unsigned_pe));
        assert!(!pe_has_authenticode_cert_table(&unsigned_pe));

        let sec_dir = opt + 96 + 4 * 8;
        pe[sec_dir..sec_dir + 4].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_dir + 4..sec_dir + 8].copy_from_slice(&0x400u32.to_le_bytes());
        let signed_pe = tmp.join("signed.exe");
        std::fs::write(&signed_pe, &pe).unwrap();
        assert!(has_valid_pe32_header(&signed_pe));
        assert!(pe_has_authenticode_cert_table(&signed_pe));
    }

    fn build_ustar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck.as_bytes());

        let mut out = Vec::with_capacity(512 + payload.len().next_multiple_of(512));
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        out
    }

    fn wrap_raw_ms_lzms_block(plain: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x0A, 0x51]);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&24u16.to_le_bytes());
        buf.push(0x1C);
        buf.push(5); // COMPRESS_ALGORITHM_LZMS
        buf.extend_from_slice(&(plain.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(chunk_size as u64).to_le_bytes());
        for chunk in plain.chunks(chunk_size) {
            buf.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            buf.extend_from_slice(chunk);
        }
        buf
    }

    fn build_synthetic_fxpk(blocks: &[&[u8]], block_size: u32) -> Vec<u8> {
        let mut stream = Vec::new();
        stream.extend_from_slice(b"FXPK");
        stream.extend_from_slice(&1u32.to_le_bytes());
        stream.extend_from_slice(&block_size.to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        for blk in blocks {
            let comp = wrap_raw_ms_lzms_block(blk, 4096);
            stream.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            stream.extend_from_slice(&(blk.len() as u32).to_le_bytes());
            stream.extend_from_slice(&comp);
        }
        stream
    }

    #[test]
    fn parses_official_fxpk_manifest_and_enforces_strict_validation() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_all = "c".repeat(64);
        let json = format!(
            r#"{{
              "formatVersion": 1,
              "payloadName": "FFXI_US",
              "payloadVersion": "20261029",
              "archive": "tar",
              "compression": "lzms-block",
              "blockSize": 8388608,
              "splitSize": 1572864000,
              "fileCount": 167,
              "totalUncompressedSize": 6803932672,
              "totalCompressedSize": 3000,
              "archiveSha256": "{sha_all}",
              "createdAt": "2026-10-29T12:49:56+09:00",
              "parts": [
                {{ "index": 2, "name": "FFXI_US.p02", "size": 1000, "sha256": "{sha_b}" }},
                {{ "index": 1, "name": "FFXI_US.p01", "size": 2000, "sha256": "{sha_a}" }}
              ]
            }}"#
        );
        let m = parse_official_manifest(&json, Region::Us).expect("valid US manifest");
        assert_eq!(m.parts.len(), 2);
        assert_eq!(m.parts[0].name, "FFXI_US.p01");
        assert_eq!(m.parts[1].name, "FFXI_US.p02");
        assert!(is_allowed_square_enix_url(official_manifest_url(Region::Us)));
        assert!(is_allowed_square_enix_url(&fxpk_part_url(Region::Eu, "FFXI_EU.p01")));
        assert!(is_valid_fxpk_part_filename("FFXI_JP.p05"));
        assert!(!is_valid_fxpk_part_filename("FFXI_JP.p00"));
        assert!(!is_valid_fxpk_part_filename("../FFXI_US.p01"));

        // Cross-region manifest must be rejected
        assert!(parse_official_manifest(&json, Region::Eu).is_err());

        // Mismatched totalCompressedSize must be rejected
        let bad_total = json.replace("\"totalCompressedSize\": 3000", "\"totalCompressedSize\": 9999");
        assert!(parse_official_manifest(&bad_total, Region::Us).is_err());

        // Unsafe part name must be rejected
        let bad_name = json.replace("FFXI_US.p01", "..\\FFXI_US.p01");
        assert!(parse_official_manifest(&bad_name, Region::Us).is_err());
    }

    #[test]
    fn extracts_multipart_fxpk_tar_with_sha256_and_rejects_tampering_and_tar_attacks() {
        let tmp = TestDir::new("fxpk-extract");
        let mut tar = Vec::new();
        tar.extend_from_slice(&build_ustar_entry("sub/", b'5', &[]));
        tar.extend_from_slice(&build_ustar_entry("sub/hello.txt", b'0', b"crystal-fxpk-ok"));
        tar.extend_from_slice(&build_ustar_entry("FFXISetup.exe", b'0', b"MZ-test-payload"));
        tar.resize(tar.len() + 1024, 0);

        let mid = tar.len() / 2;
        let fxpk = build_synthetic_fxpk(&[&tar[..mid], &tar[mid..]], 65536);
        let mut h = Sha256::new();
        h.update(&fxpk);
        let archive_sha = h.finalize_hex();

        // Split FXPK right through the middle of block 0 across two part files!
        let split_at = 37;
        let p1 = tmp.join("FFXI_US.p01");
        let p2 = tmp.join("FFXI_US.p02");
        std::fs::write(&p1, &fxpk[..split_at]).unwrap();
        std::fs::write(&p2, &fxpk[split_at..]).unwrap();

        let out_dir = tmp.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let cancel = AtomicBool::new(false);
        let count = extract_fxpk_parts_to_dir(
            &[p1.clone(), p2.clone()],
            &out_dir,
            Some(&archive_sha),
            &cancel,
            |_, _| {},
        )
        .expect("synthetic multipart FXPK extraction should succeed");
        assert_eq!(count, 2);
        assert_eq!(
            std::fs::read(out_dir.join("sub/hello.txt")).unwrap(),
            b"crystal-fxpk-ok"
        );
        assert_eq!(
            std::fs::read(out_dir.join("FFXISetup.exe")).unwrap(),
            b"MZ-test-payload"
        );

        // Wrong archiveSha256 must fail AND clean up destination directory
        let bad_out = tmp.join("out_bad_sha");
        std::fs::create_dir_all(&bad_out).unwrap();
        let err = extract_fxpk_parts_to_dir(
            &[p1, p2],
            &bad_out,
            Some(&"0".repeat(64)),
            &cancel,
            |_, _| {},
        );
        assert!(err.is_err());
        assert!(!bad_out.exists());

        // Path traversal, drive prefix, absolute path, and symlink TAR members must be rejected
        assert!(sanitize_tar_rel_path("../escape.exe").is_err());
        assert!(sanitize_tar_rel_path("/etc/passwd").is_err());
        assert!(sanitize_tar_rel_path("C:evil.exe").is_err());
        assert!(sanitize_tar_rel_path("dir\\win.exe").is_err());
        assert_eq!(sanitize_tar_rel_path("./").unwrap(), None);
        assert_eq!(
            sanitize_tar_rel_path("./FINAL_FANTASY_XI/FFXi.msi").unwrap(),
            Some(PathBuf::from("FINAL_FANTASY_XI/FFXi.msi"))
        );

        let mut sym_tar = build_ustar_entry("evil_link", b'2', &[]);
        sym_tar.resize(sym_tar.len() + 1024, 0);
        let sym_fxpk = build_synthetic_fxpk(&[&sym_tar], 65536);
        let sym_part = tmp.join("sym.p01");
        std::fs::write(&sym_part, &sym_fxpk).unwrap();
        let sym_out = tmp.join("sym_out");
        std::fs::create_dir_all(&sym_out).unwrap();
        assert!(
            extract_fxpk_parts_to_dir(&[sym_part], &sym_out, None, &cancel, |_, _| {}).is_err()
        );
    }

    #[test]
    fn lzms_buffer_decoder_rejects_corrupt_headers_and_roundtrips_uncompressed() {
        let mut scratch = LzmsScratch::new();
        let payload = b"Square Enix FFXI uncompressed LZMS chunk verification payload!".to_vec();
        let raw_blk = wrap_raw_ms_lzms_block(&payload, 32);
        let decoded = decompress_ms_lzms_buffer(&raw_blk, payload.len(), &mut scratch).unwrap();
        assert_eq!(decoded, payload);

        // Corrupt magic
        let mut bad_magic = raw_blk.clone();
        bad_magic[0] = 0xFF;
        assert!(decompress_ms_lzms_buffer(&bad_magic, payload.len(), &mut scratch).is_err());

        // Unsupported algorithm
        let mut bad_alg = raw_blk.clone();
        bad_alg[7] = 4;
        assert!(decompress_ms_lzms_buffer(&bad_alg, payload.len(), &mut scratch).is_err());

        // Expected size mismatch
        assert!(decompress_ms_lzms_buffer(&raw_blk, payload.len() + 1, &mut scratch).is_err());
    }

    #[test]
    fn probe_local_installer_detects_both_fxpk_and_legacy_formats() {
        let tmp = TestDir::new("probe-formats");
        let fxpk_dir = tmp.join("fxpk");
        std::fs::create_dir_all(&fxpk_dir).unwrap();
        std::fs::write(fxpk_dir.join("FFXI_US.p01"), b"1234").unwrap();
        std::fs::write(fxpk_dir.join("FFXI_US.p02"), b"5678").unwrap();
        let st = probe_local_installer(Region::Us, fxpk_dir.to_str(), None);
        assert!(st.is_fxpk_format);
        assert!(st.has_part1);
        assert_eq!(st.parts_downloaded, 2);
        assert_eq!(st.parts_expected, 5);
        assert_eq!(st.part_percents, vec![100, 100, 0, 0, 0]);

        let leg_dir = tmp.join("legacy");
        std::fs::create_dir_all(&leg_dir).unwrap();
        std::fs::write(leg_dir.join("FFXIFullSetup_EU.part1.exe"), b"abcd").unwrap();
        let st_leg = probe_local_installer(Region::Eu, leg_dir.to_str(), None);
        assert!(!st_leg.is_fxpk_format);
        assert!(st_leg.has_part1);
        assert_eq!(st_leg.parts_downloaded, 1);
        assert_eq!(st_leg.parts_expected, 5);
        assert_eq!(st_leg.part_percents, vec![100, 0, 0, 0, 0]);
    }

    #[test]
    fn lzms_compressed_chunk_decodes_literals_lz_repeat_delta_and_x86_filter() {
        // Self-contained clean-room LZMS vector covering literals, explicit LZ match,
        // repeat LZ match, delta match (power=0, off=1), and x86 0xE8 target translation.
        const EXPECTED: [u8; 88] = [
            67, 114, 121, 115, 116, 97, 108, 45, 76, 90, 77, 83, 45, 79, 75, 33, 67, 114, 121,
            115, 116, 97, 108, 45, 76, 90, 77, 83, 45, 79, 75, 33, 33, 114, 121, 115, 116, 97, 108,
            45, 76, 90, 77, 83, 45, 79, 75, 33, 10, 12, 14, 16, 18, 20, 22, 24, 232, 176, 3, 0, 0,
            232, 171, 3, 0, 0, 232, 166, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ];
        const COMPRESSED: [u8; 66] = [
            43, 2, 125, 11, 242, 54, 150, 127, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 128, 1, 116, 116, 0, 128, 129, 85, 116, 0, 128, 1, 88, 244, 75, 2, 194, 129, 65,
            65, 12, 25, 223, 33, 75, 79, 45, 83, 77, 90, 76, 45, 108, 97, 116, 115, 121, 114, 67,
        ];
        let mut scratch = LzmsScratch::new();
        let mut out = vec![0u8; EXPECTED.len()];
        decompress_lzms_chunk(&COMPRESSED, &mut out, &mut scratch)
            .expect("clean-room compressed LZMS chunk must decode cleanly");
        assert_eq!(out, EXPECTED);
    }

    #[test]
    fn tar_handles_pax_gnu_longname_base256_bounds_nonzero_dirs_and_midstream_cleanup() {
        let tmp = TestDir::new("tar-edge-cases");
        let cancel = AtomicBool::new(false);

        // 1. GNU base-256 negative and >64-bit overflow must be rejected cleanly
        let neg = [0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(parse_tar_size(&neg).is_err());
        let overflow = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_tar_size(&overflow).is_err());
        let valid_b256 = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x00];
        assert_eq!(parse_tar_size(&valid_b256).unwrap(), 1024);

        // 2. PAX `x` + GNU `L` before the same file must NOT leak GNU longname to the next member
        let long_a = "deep/gnu_name_ignored_by_pax.txt";
        let pax_rec = b"35 path=deep/pax_wins_over_gnu.txt\n";
        let mut tar = Vec::new();
        tar.extend_from_slice(&build_ustar_entry("././@LongLink", b'L', long_a.as_bytes()));
        tar.extend_from_slice(&build_ustar_entry("PaxHeader", b'x', pax_rec));
        tar.extend_from_slice(&build_ustar_entry("fallback.txt", b'0', b"pax-content"));
        tar.extend_from_slice(&build_ustar_entry("second.txt", b'0', b"second-ok"));
        tar.resize(tar.len() + 1024, 0);

        let fxpk = build_synthetic_fxpk(&[&tar], 65536);
        let part = tmp.join("pax.p01");
        std::fs::write(&part, &fxpk).unwrap();
        let out_dir = tmp.join("pax_out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let count = extract_fxpk_parts_to_dir(&[part], &out_dir, None, &cancel, |_, _| {}).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            std::fs::read(out_dir.join("deep/pax_wins_over_gnu.txt")).unwrap(),
            b"pax-content"
        );
        assert_eq!(
            std::fs::read(out_dir.join("second.txt")).unwrap(),
            b"second-ok"
        );
        assert!(!out_dir.join(long_a).exists());

        // 3. Non-zero directory TAR entry must be rejected AND clean up destination directory
        let mut bad_dir_tar = build_ustar_entry("bad_dir/", b'5', b"illegal-dir-body");
        bad_dir_tar.resize(bad_dir_tar.len() + 1024, 0);
        let bad_fxpk = build_synthetic_fxpk(&[&bad_dir_tar], 65536);
        let bad_part = tmp.join("baddir.p01");
        std::fs::write(&bad_part, &bad_fxpk).unwrap();
        let bad_out = tmp.join("baddir_out");
        std::fs::create_dir_all(&bad_out).unwrap();
        assert!(extract_fxpk_parts_to_dir(&[bad_part], &bad_out, None, &cancel, |_, _| {}).is_err());
        assert!(!bad_out.exists());

        // 4. Mid-stream block failure after extracting file #1 must clean up partial destination dir
        let partial_tar = build_ustar_entry("FFXISetup.exe", b'0', b"partial-file-before-corrupt-block");
        let mut corrupt_stream = build_synthetic_fxpk(&[&partial_tar], 65536);
        // Append a corrupt second block header whose LZMS payload fails decoding
        corrupt_stream.extend_from_slice(&24u32.to_le_bytes());
        corrupt_stream.extend_from_slice(&512u32.to_le_bytes());
        corrupt_stream.extend_from_slice(&[0xFF; 24]);
        let corrupt_part = tmp.join("corrupt.p01");
        std::fs::write(&corrupt_part, &corrupt_stream).unwrap();
        let corrupt_out = tmp.join("corrupt_out");
        std::fs::create_dir_all(&corrupt_out).unwrap();
        assert!(
            extract_fxpk_parts_to_dir(&[corrupt_part], &corrupt_out, None, &cancel, |_, _| {})
                .is_err()
        );
        assert!(!corrupt_out.exists());
    }

    #[test]
    fn probe_local_installer_isolates_regions_in_shared_custom_folder() {
        let tmp = TestDir::new("probe-shared-dir");
        std::fs::write(tmp.join("FFXI_US.p01"), b"us-1").unwrap();
        std::fs::write(tmp.join("FFXI_US.p02"), b"us-2").unwrap();
        std::fs::write(tmp.join("FFXI_EU.p01"), b"eu-1").unwrap();

        let us = probe_local_installer(Region::Us, tmp.path().to_str(), None);
        assert_eq!(us.parts_downloaded, 2);
        assert!(us.has_part1);

        let eu = probe_local_installer(Region::Eu, tmp.path().to_str(), None);
        assert_eq!(eu.parts_downloaded, 1);
        assert!(eu.has_part1);

        let jp = probe_local_installer(Region::Jp, tmp.path().to_str(), None);
        assert_eq!(jp.parts_downloaded, 0);
        assert!(!jp.has_part1);
    }

    #[test]
    fn winhttp_redirect_policy_constant_disallows_https_to_http_downgrade() {
        assert_eq!(
            super::transport::WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
            1
        );
    }

    #[test]
    fn linux_range_header_parser_validates_206_redirects_and_preserves_body() {
        use std::io::{BufReader, Read};
        let policy = UrlTrustPolicy::from_initial_url(
            "https://download.playonline.com/installer/us/FFXI_US.p01",
        )
        .unwrap();

        // Reject HTTP 200 (server ignored Range header) before reading body.
        let mut r200 = BufReader::new(
            &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBODY"[..],
        );
        assert!(
            super::transport::parse_curl_range_response_headers(&mut r200, policy, 0, 3).is_err()
        );

        // Reject disallowed redirect (including uppercase scheme).
        let mut r_evil = BufReader::new(
            &b"HTTP/1.1 302 Found\r\nLocation: HTTPS://evil.example/p01\r\n\r\nHTTP/1.1 206 Partial Content\r\n\r\nBODY"[..],
        );
        assert!(
            super::transport::parse_curl_range_response_headers(&mut r_evil, policy, 0, 3).is_err()
        );

        // Skip proxy CONNECT + 100 Continue + allowed redirect, verify 206 + Content-Range, keep body.
        let raw = concat!(
            "HTTP/1.1 200 Connection established\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 302 \r\nlocation: https://gdl.square-enix.com/ffxi/FFXI_US.p01\r\n\r\n",
            "HTTP/2 206 \r\ncontent-range: bytes 0-3/100\r\n\r\n",
            "BODY"
        );
        let mut r_ok = BufReader::new(raw.as_bytes());
        assert_eq!(
            super::transport::parse_curl_range_response_headers(&mut r_ok, policy, 0, 3).unwrap(),
            206
        );
        let mut body = Vec::new();
        r_ok.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"BODY");

        // Reject mismatched Content-Range offset.
        let mut r_bad_cr = BufReader::new(
            &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/100\r\n\r\nBODY"[..],
        );
        assert!(
            super::transport::parse_curl_range_response_headers(&mut r_bad_cr, policy, 0, 3)
                .is_err()
        );
    }

    #[test]
    fn ranged_span_does_not_commit_crystal_state_on_disallowed_redirect_or_http_200() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let tmp = TestDir::new("range-no-commit");
        let staging_path = tmp.join("FFXI_US.p01.crystal-part");
        let state_path = state_path_for_staging(&staging_path);
        let final_path = tmp.join("FFXI_US.p01");
        let chunk_sz = 1024u64;
        let total_sz = chunk_sz * 2;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&staging_path)
            .unwrap();
        file.set_len(total_sz).unwrap();
        let chunks = ChunkState::new(total_sz, chunk_sz, None);
        chunks.save(&state_path).unwrap();

        let tracker = Arc::new(RangedPartTracker {
            filename: "FFXI_US.p01".into(),
            url: "https://download.playonline.com/installer/us/FFXI_US.p01".into(),
            staging_path: staging_path.clone(),
            state_path: state_path.clone(),
            final_path,
            expected_sha256: None,
            state: Mutex::new(RangedPartInner {
                file: Some(Arc::new(file)),
                chunks,
                active_handles: 0,
                finalized: false,
            }),
        });
        let span = CoalescedSpan {
            tracker: Arc::clone(&tracker),
            chunks: vec![(0, 0, chunk_sz - 1)],
        };
        let bytes_done = AtomicU64::new(0);
        let parts_done = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        let abort = AtomicBool::new(false);

        let res = super::download_workers::run_ranged_span_with_fetcher(
            &span,
            &bytes_done,
            &parts_done,
            &cancel,
            &abort,
            |_s, _e, on_chunk| {
                on_chunk(&vec![0xAA; chunk_sz as usize])?;
                Err(InstallerError::Network(
                    "range request redirected to disallowed host".into(),
                ))
            },
        );
        assert!(res.is_err());
        assert_eq!(bytes_done.load(Ordering::Relaxed), 0);
        assert_eq!(parts_done.load(Ordering::Relaxed), 0);
        let saved = ChunkState::load_matching(&state_path, total_sz, chunk_sz, None).unwrap();
        assert!(!saved.done[0], "failed span must never commit chunk to .crystal-state");
    }

    #[test]
    fn chunk_state_sha256_invalidation_content_range_probe_dedup_and_cancellable_wait() {
        let tmp = TestDir::new("batch4-installer");

        // P2 #19: `.crystal-state` persists optional expected_sha256 and invalidates on mismatch
        // or missing SHA header when a manifest SHA-256 is required.
        let sha_v1 = "a".repeat(64);
        let sha_v2 = "b".repeat(64);
        let st_path = tmp.join("FFXI_US.p01.crystal-state");
        let mut st = ChunkState::new(32 * 1024 * 1024, RANGE_CHUNK_BYTES, Some(&sha_v1));
        st.done[0] = true;
        st.save(&st_path).unwrap();
        assert_eq!(
            ChunkState::load_matching(&st_path, 32 * 1024 * 1024, RANGE_CHUNK_BYTES, Some(&sha_v1)),
            Some(st.clone())
        );
        assert_eq!(
            ChunkState::load_matching(&st_path, 32 * 1024 * 1024, RANGE_CHUNK_BYTES, Some(&sha_v2)),
            None,
            "manifest refresh SHA mismatch must invalidate resume bitmap"
        );
        // Legacy 3-field state file (no SHA header) must also invalidate when SHA is now required.
        let legacy_st = ChunkState::new(32 * 1024 * 1024, RANGE_CHUNK_BYTES, None);
        legacy_st.save(&st_path).unwrap();
        assert_eq!(
            ChunkState::load_matching(&st_path, 32 * 1024 * 1024, RANGE_CHUNK_BYTES, Some(&sha_v1)),
            None
        );

        // P2 #22: `probe_local_installer` ignores stale `.crystal-part` when completed part exists.
        let probe_dir = tmp.join("probe-dedup");
        std::fs::create_dir_all(&probe_dir).unwrap();
        std::fs::write(probe_dir.join("FFXI_US.p01"), vec![1u8; 4096]).unwrap();
        std::fs::write(probe_dir.join("FFXI_US.p01.crystal-part"), vec![2u8; 4096]).unwrap();
        let status = probe_local_installer(
            Region::Us,
            Some(&probe_dir.to_string_lossy()),
            None,
        );
        assert_eq!(status.parts_downloaded, 1);
        assert_eq!(status.partial_files, 0);
        assert_eq!(status.downloaded_bytes, 4096);
        assert!(status.has_part1);

        // P2 #17: Content-Range header validator accepts exact ranges and rejects mismatches.
        assert!(super::transport::validate_content_range_header("bytes 0-99/1000", 0, 99).is_ok());
        assert!(super::transport::validate_content_range_header("bytes 100-199/*", 100, 199).is_ok());
        assert!(super::transport::validate_content_range_header("bytes 0-50/1000", 0, 99).is_err());
        assert!(super::transport::validate_content_range_header("bytes 0-99/99", 0, 99).is_err());
        assert!(super::transport::validate_content_range_header("items 0-99/1000", 0, 99).is_err());

        // P2 #18: `wait_child_cancellable` kills child promptly on cancel flag and succeeds normally.
        #[cfg(not(target_os = "windows"))]
        {
            let cancel = AtomicBool::new(false);
            let mut fast = std::process::Command::new("sh")
                .args(["-c", "exit 0"])
                .spawn()
                .unwrap();
            let st_ok = super::extract::wait_child_cancellable(&mut fast, &cancel).unwrap();
            assert!(st_ok.success());

            let cancel_flag = Arc::new(AtomicBool::new(false));
            let c2 = Arc::clone(&cancel_flag);
            let mut slow = std::process::Command::new("sh")
                .args(["-c", "sleep 30"])
                .spawn()
                .unwrap();
            let killer = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(60));
                c2.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            let res = super::extract::wait_child_cancellable(&mut slow, &cancel_flag);
            killer.join().unwrap();
            assert!(matches!(res, Err(InstallerError::Cancelled)));
        }
    }

    #[test]
    fn shared_custom_dir_isolates_extracted_setup_exe_and_part1_by_region() {
        let tmp = TestDir::new("region-isolation");
        let us_sub = tmp.join("extracted").join("FFXIFullSetup_US");
        std::fs::create_dir_all(&us_sub).unwrap();
        std::fs::write(us_sub.join("FFXISetup.exe"), b"us-setup").unwrap();
        std::fs::write(tmp.join("FFXIFullSetup_US.part1.exe"), b"us-p1").unwrap();

        assert_eq!(
            find_setup_exe_for_region(tmp.path(), Region::Us),
            Some(us_sub.join("FFXISetup.exe"))
        );
        assert_eq!(find_setup_exe_for_region(tmp.path(), Region::Eu), None);
        assert_eq!(find_setup_exe_for_region(tmp.path(), Region::Jp), None);
        assert!(super::extract::find_part1_exe(tmp.path(), Region::Us).is_some());
        assert!(super::extract::find_part1_exe(tmp.path(), Region::Eu).is_none());
    }

    #[test]
    fn legacy_setup_pre_elevation_requires_signed_exe_itself_and_rejects_ancestor_symlinks() {
        let make_pe32 = |with_cert_table: bool| -> Vec<u8> {
            let mut pe = vec![0u8; 512];
            pe[0..2].copy_from_slice(b"MZ");
            let pe_off = 0x80usize;
            pe[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
            pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
            pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
            pe[pe_off + 20..pe_off + 22].copy_from_slice(&224u16.to_le_bytes()); // opt_size
            let opt_off = pe_off + 24;
            pe[opt_off..opt_off + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32
            pe[opt_off + 92..opt_off + 96].copy_from_slice(&16u32.to_le_bytes()); // num_data_dirs
            if with_cert_table {
                let sec_dir = opt_off + 96 + 4 * 8;
                pe[sec_dir..sec_dir + 4].copy_from_slice(&0x200u32.to_le_bytes());
                pe[sec_dir + 4..sec_dir + 8].copy_from_slice(&0x100u32.to_le_bytes());
            }
            pe
        };

        let tmp = TestDir::new("setup-pre-elev");
        let unsigned_setup = tmp.join("FFXISetup.exe");
        let signed_part1 = tmp.join("FFXIFullSetup_US.part1.exe");
        std::fs::write(&unsigned_setup, make_pe32(false)).unwrap();
        std::fs::write(&signed_part1, make_pe32(true)).unwrap();

        // Unsigned FFXISetup.exe MUST be refused even when a signed part1.exe sits alongside it.
        assert!(super::extract::verify_setup_exe_pre_elevation(&unsigned_setup).is_err());

        // Signed PE32 in a clean directory passes pre-elevation checks.
        let signed_setup = tmp.join("FFXISetup_signed.exe");
        std::fs::write(&signed_setup, make_pe32(true)).unwrap();
        assert!(super::extract::verify_setup_exe_pre_elevation(&signed_setup).is_ok());

        #[cfg(unix)]
        {
            let real_dir = tmp.join("real");
            std::fs::create_dir_all(&real_dir).unwrap();
            std::fs::write(real_dir.join("FFXISetup.exe"), make_pe32(true)).unwrap();
            let sym_dir = tmp.join("sym");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            assert!(
                super::extract::verify_setup_exe_pre_elevation(&sym_dir.join("FFXISetup.exe"))
                    .is_err()
            );
        }
    }
