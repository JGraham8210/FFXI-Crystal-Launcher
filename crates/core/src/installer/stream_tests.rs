use super::*;
use crate::util::TestDir;
use std::sync::atomic::AtomicBool;

    #[test]
    fn streaming_cab_extractor_handles_arbitrary_chunks_skip_md5_and_bounds() {
        use super::cab_lzx::CabExtractTarget;
        use super::cab_stream::{CabWorkerPool, StreamingCabFeeder};
        use crate::pol_codecs::md5_digest;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = TestDir::new("cab-stream");
        let payload_a = b"Streaming zero-temp CAB file A payload!";
        let payload_b = b"Outdated skipped file B payload!";
        let payload_c = b"Second folder payload C bytes!";

        // Build a valid MSCF v1.3 CAB with 2 NONE folders and 4 files (incl. skipped + 0-byte tail).
        let mut cab = Vec::<u8>::new();
        cab.extend_from_slice(b"MSCF");
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&0u32.to_le_bytes()); // cbCabinet
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&52u32.to_le_bytes()); // coffFiles = 36 + 2 * 8
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&[3u8, 1u8]);
        cab.extend_from_slice(&2u16.to_le_bytes()); // cFolders
        cab.extend_from_slice(&4u16.to_le_bytes()); // cFiles
        cab.extend_from_slice(&0u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());

        let f0_pos = cab.len();
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&1u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());
        let f1_pos = cab.len();
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&1u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());

        let push_file = |buf: &mut Vec<u8>, sz: usize, off: usize, folder: u16, name: &[u8]| {
            buf.extend_from_slice(&(sz as u32).to_le_bytes());
            buf.extend_from_slice(&(off as u32).to_le_bytes());
            buf.extend_from_slice(&folder.to_le_bytes());
            buf.extend_from_slice(&((2026 - 1980) << 9 | (12 << 5) | 15u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(name);
            buf.push(0);
        };
        let f0_data: Vec<u8> = [payload_a.as_slice(), payload_b.as_slice()].concat();
        push_file(&mut cab, payload_a.len(), 0, 0, b"fileA");
        push_file(&mut cab, payload_b.len(), payload_a.len(), 0, b"fileB");
        push_file(&mut cab, payload_c.len(), 0, 1, b"fileC");
        push_file(&mut cab, 0, payload_c.len(), 1, b"fileZero");

        let f0_off = cab.len() as u32;
        cab[f0_pos..f0_pos + 4].copy_from_slice(&f0_off.to_le_bytes());
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&(f0_data.len() as u16).to_le_bytes());
        cab.extend_from_slice(&(f0_data.len() as u16).to_le_bytes());
        cab.extend_from_slice(&f0_data);

        let f1_off = cab.len() as u32;
        cab[f1_pos..f1_pos + 4].copy_from_slice(&f1_off.to_le_bytes());
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&(payload_c.len() as u16).to_le_bytes());
        cab.extend_from_slice(&(payload_c.len() as u16).to_le_bytes());
        cab.extend_from_slice(payload_c);

        let total = cab.len() as u32;
        cab[8..12].copy_from_slice(&total.to_le_bytes());

        let out_a = tmp.join("a.dat");
        let out_b = tmp.join("b.dat");
        let out_c = tmp.join("sub/c.dat");
        let out_z = tmp.join("sub/zero.dat");
        let mut targets = HashMap::new();
        targets.insert(
            "fileA".into(),
            CabExtractTarget {
                dest_path: out_a.clone(),
                cache_key: "a.dat".into(),
                skip: false,
                expected_md5: Some(md5_digest(payload_a)),
            },
        );
        targets.insert(
            "fileB".into(),
            CabExtractTarget {
                dest_path: out_b.clone(),
                cache_key: "b.dat".into(),
                skip: true,
                expected_md5: Some(md5_digest(payload_b)),
            },
        );
        targets.insert(
            "fileC".into(),
            CabExtractTarget {
                dest_path: out_c.clone(),
                cache_key: "sub/c.dat".into(),
                skip: false,
                expected_md5: Some(md5_digest(payload_c)),
            },
        );
        targets.insert(
            "fileZero".into(),
            CabExtractTarget {
                dest_path: out_z.clone(),
                cache_key: "sub/zero.dat".into(),
                skip: false,
                expected_md5: None,
            },
        );

        let targets_arc = Arc::new(targets);
        let cancel = Arc::new(AtomicBool::new(false));
        let abort = Arc::new(AtomicBool::new(false));
        let bytes_done = Arc::new(AtomicU64::new(0));
        let files_done = Arc::new(AtomicUsize::new(0));
        let pool = Arc::new(CabWorkerPool::new(
            Some(2),
            Arc::clone(&cancel),
            Arc::clone(&abort),
            Arc::clone(&bytes_done),
            Arc::clone(&files_done),
        ));
        // Force streaming promotion (`promote=16, flush=8`) so folder 0 & 1 exercise the
        // chunk-streamed `FolderPayload::Streamed` + early-tail-skip path.
        let mut ext = StreamingCabFeeder::new(
            Arc::clone(&pool),
            "stream-test.cab".into(),
            false,
            Arc::clone(&targets_arc),
        )
        .with_stream_thresholds(16, 8);
        // Feed in awkward 7-byte slices to exercise header, block-header, and body split boundaries.
        for chunk in cab.chunks(7) {
            ext.feed(chunk).unwrap();
        }
        ext.finish().unwrap();
        let (pol_stamps, stamps) = pool.finish_with_progress(|_, _| {}).unwrap();
        assert!(pol_stamps.is_empty());
        assert_eq!(stamps.len(), 3);
        assert_eq!(files_done.load(Ordering::Relaxed), 3);
        assert_eq!(std::fs::read(&out_a).unwrap(), payload_a);
        assert!(!out_b.exists(), "skipped file must not be written");
        assert_eq!(std::fs::read(&out_c).unwrap(), payload_c);
        assert!(out_z.is_file() && std::fs::read(&out_z).unwrap().is_empty());

        // Non-monotonic folder offsets must fail cleanly during header initialization.
        let mut bad_cab = cab.clone();
        bad_cab[f0_pos..f0_pos + 4].copy_from_slice(&f1_off.to_le_bytes());
        bad_cab[f1_pos..f1_pos + 4].copy_from_slice(&f0_off.to_le_bytes());
        let bad_pool = Arc::new(CabWorkerPool::new(
            Some(1),
            cancel,
            abort,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut bad_ext =
            StreamingCabFeeder::new(bad_pool, "bad.cab".into(), false, Arc::clone(&targets_arc));
        assert!(bad_ext.feed(&bad_cab).is_err());

        // Crafted CAB header with huge data_offset must return Err without OOM.
        let mut oom_cab = cab[..52].to_vec();
        oom_cab[f0_pos..f0_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        oom_cab[f1_pos..f1_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let oom_pool = Arc::new(CabWorkerPool::new(
            Some(1),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut oom_ext =
            StreamingCabFeeder::new(oom_pool, "oom.cab".into(), false, targets_arc);
        assert!(oom_ext.feed(&oom_cab).is_err());
        let mut cur = std::io::Cursor::new(oom_cab.as_slice());
        assert!(
            super::cab_lzx::parse_cab_header_from_reader(&mut cur, oom_cab.len() as u64, "oom.cab")
                .is_err()
        );
    }

    #[test]
    fn http_fxpk_stream_reorders_out_of_order_chunks_within_bounded_window_and_propagates_errors() {
        use super::fxpk_tar::{FxpkByteSource, ManifestPart, OfficialManifest};
        use super::http_fxpk_stream::{build_fxpk_stream_chunks, HttpFxpkStreamReader};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let manifest = OfficialManifest {
            format_version: 1,
            payload_name: "FFXI_US".into(),
            payload_version: "20261029".into(),
            archive: "tar".into(),
            compression: "lzms-block".into(),
            block_size: 8_388_608,
            split_size: 100,
            file_count: 1,
            total_uncompressed_size: 250,
            total_compressed_size: 250,
            archive_sha256: "a".repeat(64),
            created_at: String::new(),
            parts: vec![
                ManifestPart {
                    index: 1,
                    name: "FFXI_US.p01".into(),
                    size: 100,
                    sha256: "b".repeat(64),
                },
                ManifestPart {
                    index: 2,
                    name: "FFXI_US.p02".into(),
                    size: 150,
                    sha256: "c".repeat(64),
                },
            ],
        };

        let tasks = build_fxpk_stream_chunks(Region::Us, &manifest, 40);
        assert_eq!(tasks.len(), 7); // p01: 40+40+20 (3), p02: 40+40+40+30 (4)
        assert_eq!((tasks[2].start, tasks[2].end), (80, 99));
        assert_eq!((tasks[6].start, tasks[6].end), (120, 149));

        let expected: Vec<u8> = (0u8..250u8).collect();
        let expected_arc = Arc::new(expected.clone());
        let active = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));
        let active_c = Arc::clone(&active);
        let peak_c = Arc::clone(&peak_active);
        let max_window = 3usize;

        let mut reader = HttpFxpkStreamReader::start_with_fetcher(
            tasks.clone(),
            max_window,
            4,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            || (),
            move |_, task, _, _, bytes_dl| {
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                peak_c.fetch_max(cur, Ordering::SeqCst);
                // Reverse latency on even chunks so chunks always arrive out of order.
                if task.seq % 2 == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(8));
                }
                let base = if task.url.ends_with("p01") { 0 } else { 100 };
                let slice =
                    expected_arc[base + task.start as usize..=base + task.end as usize].to_vec();
                bytes_dl.fetch_add(slice.len() as u64, Ordering::Relaxed);
                active_c.fetch_sub(1, Ordering::SeqCst);
                Ok(slice)
            },
        )
        .unwrap();

        let mut out = Vec::new();
        let mut buf = [0u8; 29];
        loop {
            let n = reader.read_bytes(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, expected);
        assert_eq!(reader.bytes_downloaded().load(Ordering::Relaxed), 250);
        assert!(
            peak_active.load(Ordering::SeqCst) <= max_window,
            "active fetches must stay within bounded window"
        );

        // Error in one chunk must fail cleanly without hanging workers or consumer.
        let mut fail_reader = HttpFxpkStreamReader::start_with_fetcher(
            tasks.clone(),
            3,
            3,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            || (),
            |_, task, _, _, _| {
                if task.seq == 2 {
                    return Err(InstallerError::Network("simulated chunk 2 failure".into()));
                }
                Ok(vec![0u8; task.expected_len()])
            },
        )
        .unwrap();
        let mut tmp_buf = [0u8; 64];
        let mut saw_err = false;
        for _ in 0..16 {
            match fail_reader.read_bytes(&mut tmp_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => {
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err, "chunk failure must propagate to consumer");

        // Worker panic must wake consumer with Err instead of hanging forever.
        let mut panic_reader = HttpFxpkStreamReader::start_with_fetcher(
            tasks,
            3,
            2,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            || (),
            |_, task, _, _, _| {
                if task.seq == 1 {
                    panic!("simulated worker panic");
                }
                Ok(vec![0u8; task.expected_len()])
            },
        )
        .unwrap();
        let mut saw_panic_err = false;
        for _ in 0..16 {
            match panic_reader.read_bytes(&mut tmp_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => {
                    saw_panic_err = true;
                    break;
                }
            }
        }
        assert!(saw_panic_err, "worker panic must propagate to consumer");

        // `merge_sibling_results` must never mask a primary error with a sibling's cascaded Cancel.
        use super::direct_pipelines::merge_sibling_results;
        let not_cancelled = AtomicBool::new(false);
        let err1 = merge_sibling_results::<(), ()>(
            &not_cancelled,
            Err(InstallerError::Cancelled),
            Err(InstallerError::Network("real polp error".into())),
        )
        .unwrap_err();
        assert!(matches!(err1, InstallerError::Network(_)));
        let err2 = merge_sibling_results::<(), ()>(
            &not_cancelled,
            Err(InstallerError::Extract("real sha256 error".into())),
            Err(InstallerError::Cancelled),
        )
        .unwrap_err();
        assert!(matches!(err2, InstallerError::Extract(_)));
        let user_cancelled = AtomicBool::new(true);
        let err3 = merge_sibling_results::<(), ()>(
            &user_cancelled,
            Err(InstallerError::Extract("ignored".into())),
            Err(InstallerError::Cancelled),
        )
        .unwrap_err();
        assert!(matches!(err3, InstallerError::Cancelled));
    }

    #[test]
    fn win_accel_sha256_and_lzms_match_software_and_reject_corruption() {
        use super::win_accel::{ArchiveSha256, FxpkLzmsDecoder};
        use crystal_ipc::Sha256;

        // ArchiveSha256 must match crystal_ipc::Sha256 bit-for-bit across empty, split, and large inputs.
        for payload in [
            Vec::new(),
            b"FINAL FANTASY XI PlayOnline FXPK v1".to_vec(),
            (0..200_000usize).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect(),
        ] {
            let mut sw = Sha256::new();
            let mut acc = ArchiveSha256::new();
            #[cfg(target_os = "windows")]
            assert!(acc.is_native(), "Windows must activate native bcrypt.dll SHA-256");
            for chunk in payload.chunks(13_337) {
                sw.update(chunk);
                acc.update(chunk);
            }
            assert_eq!(acc.finalize_hex(), sw.finalize_hex());
        }

        // FxpkLzmsDecoder must decode valid MS Compression API LZMS buffers (verbatim chunk)
        // and reject corrupt / size-mismatched payloads.
        let payload = b"Crystal Launcher FXPK LZMS acceleration test payload!".to_vec();
        let mut ms_buf = Vec::new();
        ms_buf.extend_from_slice(&[0x0A, 0x51, 0x01, 0x00]); // magic + version
        ms_buf.extend_from_slice(&24u16.to_le_bytes()); // hdr_len
        ms_buf.push(0); // reserved
        ms_buf.push(5); // COMPRESS_ALGORITHM_LZMS
        ms_buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        ms_buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        ms_buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        ms_buf.extend_from_slice(&payload);

        let mut dec = FxpkLzmsDecoder::new();
        #[cfg(target_os = "windows")]
        {
            assert!(dec.is_native(), "Windows must activate native cabinet.dll LZMS");
            let repeated: Vec<u8> = b"Crystal Launcher FXPK LZMS acceleration test payload! "
                .repeat(2048);
            let native_comp = FxpkLzmsDecoder::compress_native_for_test(&repeated)
                .expect("cabinet.dll CreateCompressor(LZMS) must succeed on Windows");
            assert_eq!(
                dec.decompress_native_only(&native_comp, repeated.len()).as_deref(),
                Some(repeated.as_slice()),
                "cabinet.dll must natively decode real MS Compression API LZMS without fallback"
            );
            // Pure-Rust LZMS decoder must also decode the exact same Windows-compressed stream.
            let mut scratch = super::lzms::LzmsScratch::new();
            assert_eq!(
                super::lzms::decompress_ms_lzms_buffer(&native_comp, repeated.len(), &mut scratch)
                    .unwrap(),
                repeated
            );
        }
        let out = dec.decompress(&ms_buf, payload.len()).unwrap();
        assert_eq!(out, payload);
        assert!(dec.decompress(&ms_buf, payload.len() + 1).is_err());
        assert!(dec.decompress(&[0xDE, 0xAD, 0xBE, 0xEF], 16).is_err());
    }

    #[test]
    fn async_writer_rejects_md5_mismatch_symlink_and_pool_abort() {
        use super::cab_lzx::{CabExtractTarget, CabFolderInfo};
        use super::cab_pool::{CabWorkerPool, FolderJob, FolderPayload};
        use super::cab_stream::StreamingCabFeeder;
        use crate::pol_codecs::md5_digest;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicU64, AtomicUsize};
        use std::sync::Arc;

        fn build_single_file_cab(name: &str, data: &[u8]) -> Vec<u8> {
            let mut cab = Vec::<u8>::new();
            cab.extend_from_slice(b"MSCF");
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&0u32.to_le_bytes()); // cbCabinet
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&0u32.to_le_bytes()); // coffFiles
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&[3, 1]);
            cab.extend_from_slice(&1u16.to_le_bytes()); // 1 folder
            cab.extend_from_slice(&1u16.to_le_bytes()); // 1 file
            cab.extend_from_slice(&0u16.to_le_bytes());
            cab.extend_from_slice(&0u16.to_le_bytes());
            cab.extend_from_slice(&0u16.to_le_bytes());
            let f_off = cab.len();
            cab.extend_from_slice(&0u32.to_le_bytes()); // coffCabStart
            cab.extend_from_slice(&1u16.to_le_bytes()); // cCFData = 1
            cab.extend_from_slice(&0u16.to_le_bytes()); // NONE
            let coff_files = cab.len() as u32;
            cab[16..20].copy_from_slice(&coff_files.to_le_bytes());
            cab.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&0u16.to_le_bytes());
            cab.extend_from_slice(&((44u16 << 9) | (6u16 << 5) | 15u16).to_le_bytes());
            cab.extend_from_slice(&0u16.to_le_bytes());
            cab.extend_from_slice(&0u16.to_le_bytes());
            cab.extend_from_slice(name.as_bytes());
            cab.push(0);
            let data_off = cab.len() as u32;
            cab[f_off..f_off + 4].copy_from_slice(&data_off.to_le_bytes());
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&(data.len() as u16).to_le_bytes());
            cab.extend_from_slice(&(data.len() as u16).to_le_bytes());
            cab.extend_from_slice(data);
            let total = cab.len() as u32;
            cab[8..12].copy_from_slice(&total.to_le_bytes());
            cab
        }

        let tmp = TestDir::new("async-writer-neg");
        let payload = b"integrity-checked payload bytes";
        let cab = build_single_file_cab("bad.dat", payload);

        // 1. MD5 mismatch through AsyncFileWriter must return Extract (not Cancelled/Ok) and never create file.
        let bad_dest = tmp.join("bad.dat");
        let mut bad_targets = HashMap::new();
        bad_targets.insert(
            "bad.dat".into(),
            CabExtractTarget {
                dest_path: bad_dest.clone(),
                cache_key: "bad.dat".into(),
                skip: false,
                expected_md5: Some([0xFF; 16]),
            },
        );
        let pool = Arc::new(CabWorkerPool::new(
            Some(2),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut feeder = StreamingCabFeeder::new(
            Arc::clone(&pool),
            "bad.cab".into(),
            false,
            Arc::new(bad_targets),
        );
        let feed_res = feeder.feed(&cab).and_then(|_| feeder.finish());
        let fin_res = pool.finish_with_progress(|_, _| {});
        let err = match (feed_res, fin_res) {
            (Err(e @ InstallerError::Extract(_)), _) | (_, Err(e @ InstallerError::Extract(_))) => {
                e
            }
            other => panic!("expected Extract MD5 error, got {other:?}"),
        };
        assert!(err.to_string().contains("MD5"), "unexpected error: {err}");
        assert!(!bad_dest.exists(), "corrupt file must never be created on disk");

        // 2. Symlink destination must be rejected by AsyncFileWriter without touching target.
        #[cfg(unix)]
        {
            let sentinel = tmp.join("sentinel.txt");
            std::fs::write(&sentinel, b"original-sentinel").unwrap();
            let link_dest = tmp.join("link.dat");
            std::os::unix::fs::symlink(&sentinel, &link_dest).unwrap();
            let mut link_targets = HashMap::new();
            link_targets.insert(
                "bad.dat".into(),
                CabExtractTarget {
                    dest_path: link_dest,
                    cache_key: "link.dat".into(),
                    skip: false,
                    expected_md5: Some(md5_digest(payload)),
                },
            );
            let pool = Arc::new(CabWorkerPool::new(
                Some(2),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicUsize::new(0)),
            ));
            let mut feeder = StreamingCabFeeder::new(
                Arc::clone(&pool),
                "link.cab".into(),
                false,
                Arc::new(link_targets),
            );
            let feed_res = feeder.feed(&cab).and_then(|_| feeder.finish());
            let fin_res = pool.finish_with_progress(|_, _| {});
            assert!(
                matches!(feed_res, Err(InstallerError::Extract(_)))
                    || matches!(fin_res, Err(InstallerError::Extract(_))),
                "symlink target must be rejected with Extract error"
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"original-sentinel");
        }
        #[cfg(not(unix))]
        let _ = md5_digest(payload);

        // 3. CabWorkerPool::abort() must cause subsequent submit() and finish_with_progress() to fail.
        let aborted_pool = CabWorkerPool::new(
            Some(1),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        aborted_pool.abort();
        let dummy_job = FolderJob {
            is_pol: false,
            folder: CabFolderInfo {
                data_offset: 0,
                num_blocks: 0,
                comp_type: 0,
            },
            data_reserve: 0,
            files: Vec::new(),
            targets: Arc::new(HashMap::new()),
            payload: FolderPayload::Buffered(Vec::new()),
        };
        assert!(
            matches!(aborted_pool.submit(dummy_job), Err(InstallerError::Cancelled)),
            "submit after abort must return Err(Cancelled)"
        );
        assert!(
            matches!(
                aborted_pool.finish_with_progress(|_, _| {}),
                Err(InstallerError::Cancelled)
            ),
            "finish_with_progress after abort must return Err(Cancelled)"
        );

        // 4. Single 32 KiB CAB frame packing >64 small + duplicate files must extract cleanly.
        let many_tmp = TestDir::new("cab-many-intra-frame");
        let mut payload = Vec::new();
        let mut cffiles = Vec::new();
        let mut many_targets = HashMap::new();
        for i in 0..100usize {
            let name = format!("f{i:03}.dat");
            let data = format!("entry-{i:03}-payload").into_bytes();
            let offset = if i % 10 == 0 && !payload.is_empty() {
                0u32 // WiX smart-cab duplicate sharing offset 0
            } else {
                let off = payload.len() as u32;
                payload.extend_from_slice(&data);
                off
            };
            let expected = if offset == 0 { b"entry-000-payload".as_slice() } else { data.as_slice() };
            cffiles.extend_from_slice(&(expected.len() as u32).to_le_bytes());
            cffiles.extend_from_slice(&offset.to_le_bytes());
            cffiles.extend_from_slice(&0u16.to_le_bytes());
            cffiles.extend_from_slice(&0u16.to_le_bytes());
            cffiles.extend_from_slice(&0u16.to_le_bytes());
            cffiles.extend_from_slice(&0u16.to_le_bytes());
            cffiles.extend_from_slice(name.as_bytes());
            cffiles.push(0);
            many_targets.insert(
                name.clone(),
                CabExtractTarget {
                    dest_path: many_tmp.join(&name),
                    cache_key: name,
                    skip: false,
                    expected_md5: Some(md5_digest(expected)),
                },
            );
        }
        let mut many_cab = Vec::new();
        many_cab.extend_from_slice(b"MSCF");
        many_cab.extend_from_slice(&0u32.to_le_bytes());
        many_cab.extend_from_slice(&0u32.to_le_bytes());
        many_cab.extend_from_slice(&0u32.to_le_bytes());
        let coff = (36 + 8) as u32;
        many_cab.extend_from_slice(&coff.to_le_bytes());
        many_cab.extend_from_slice(&0u32.to_le_bytes());
        many_cab.push(3);
        many_cab.push(1);
        many_cab.extend_from_slice(&1u16.to_le_bytes());
        many_cab.extend_from_slice(&100u16.to_le_bytes());
        many_cab.extend_from_slice(&0u16.to_le_bytes());
        many_cab.extend_from_slice(&0u16.to_le_bytes());
        many_cab.extend_from_slice(&0u16.to_le_bytes());
        let data_off = coff + cffiles.len() as u32;
        many_cab.extend_from_slice(&data_off.to_le_bytes());
        many_cab.extend_from_slice(&1u16.to_le_bytes());
        many_cab.extend_from_slice(&0u16.to_le_bytes());
        many_cab.extend_from_slice(&cffiles);
        many_cab.extend_from_slice(&0u32.to_le_bytes());
        many_cab.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        many_cab.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        many_cab.extend_from_slice(&payload);
        let many_len = many_cab.len() as u32;
        many_cab[8..12].copy_from_slice(&many_len.to_le_bytes());

        let many_pool = Arc::new(CabWorkerPool::new(
            Some(2),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut many_feeder = StreamingCabFeeder::new(
            Arc::clone(&many_pool),
            "many.cab".into(),
            false,
            Arc::new(many_targets),
        );
        many_feeder.feed(&many_cab).unwrap();
        many_feeder.finish().unwrap();
        let (_, stamps) = many_pool.finish_with_progress(|_, _| {}).unwrap();
        assert_eq!(stamps.len(), 100);
        assert_eq!(std::fs::read(many_tmp.join("f010.dat")).unwrap(), b"entry-000-payload");
        assert_eq!(std::fs::read(many_tmp.join("f099.dat")).unwrap(), b"entry-099-payload");

        // 5. Aborting a Streamed CAB worker mid-read_exact must exit cleanly (never spin on Interrupted).
        let abort_flag = Arc::new(AtomicBool::new(false));
        let stream_pool = Arc::new(CabWorkerPool::new(
            Some(1),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&abort_flag),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let (chunk_tx, chunk_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
        let mut one_target = HashMap::new();
        one_target.insert(
            "stall.dat".into(),
            CabExtractTarget {
                dest_path: many_tmp.join("stall.dat"),
                cache_key: "stall.dat".into(),
                skip: false,
                expected_md5: None,
            },
        );
        stream_pool
            .submit(FolderJob {
                is_pol: false,
                folder: CabFolderInfo {
                    data_offset: 0,
                    num_blocks: 2,
                    comp_type: 0,
                },
                data_reserve: 0,
                files: vec![super::cab_lzx::CabFileInfo {
                    name: "stall.dat".into(),
                    uncompressed_size: 16,
                    folder_offset: 0,
                    folder_index: 0,
                    dos_date: 0,
                    dos_time: 0,
                }],
                targets: Arc::new(one_target),
                payload: FolderPayload::Streamed(chunk_rx),
            })
            .unwrap();
        // Send 3 partial header bytes so the worker blocks inside `read_exact` on StreamChunkReader.
        chunk_tx.send(vec![0u8; 3]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        abort_flag.store(true, std::sync::atomic::Ordering::Release);
        let res = stream_pool.finish_with_progress(|_, _| {});
        drop(chunk_tx);
        assert!(matches!(res, Err(InstallerError::Cancelled)));
    }

    #[test]
    fn b5_streamed_large_cab_cleans_temp_on_md5_failure_and_cancel_wakes_waiter() {
        use super::cab_lzx::CabExtractTarget;
        use super::cab_stream::{CabWorkerPool, StreamingCabFeeder};
        use super::direct_pipelines::DoneSignal;
        use super::download_workers::{run_whole_part_task, WholePartSpec};
        use crate::pol_codecs::md5_digest;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use std::sync::Arc;

        // Build an uncompressed >2 MiB (2.25 MiB) CAB so `ActiveWriteFile` uses `WriteTarget::Streamed`.
        let payload = vec![0x5Au8; 2 * 1024 * 1024 + 256 * 1024];
        let good_md5 = md5_digest(&payload);
        let mut bad_md5 = good_md5;
        bad_md5[0] ^= 0xFF;

        let block_cap = 32_768usize;
        let num_blocks = payload.len().div_ceil(block_cap);
        let mut cab = Vec::with_capacity(payload.len() + num_blocks * 8 + 128);
        let mut cffiles = Vec::new();
        cffiles.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cffiles.extend_from_slice(&0u32.to_le_bytes());
        cffiles.extend_from_slice(&0u16.to_le_bytes());
        cffiles.extend_from_slice(&0u16.to_le_bytes());
        cffiles.extend_from_slice(&0u16.to_le_bytes());
        cffiles.extend_from_slice(&0u16.to_le_bytes());
        cffiles.extend_from_slice(b"big.dat\0");

        let coff = 36u32 + 8u32;
        let data_off = coff + cffiles.len() as u32;
        cab.extend_from_slice(b"MSCF");
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&0u32.to_le_bytes()); // patched below
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.extend_from_slice(&coff.to_le_bytes());
        cab.extend_from_slice(&0u32.to_le_bytes());
        cab.push(3);
        cab.push(1);
        cab.extend_from_slice(&1u16.to_le_bytes());
        cab.extend_from_slice(&1u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes());
        cab.extend_from_slice(&data_off.to_le_bytes());
        cab.extend_from_slice(&(num_blocks as u16).to_le_bytes());
        cab.extend_from_slice(&0u16.to_le_bytes()); // NONE
        cab.extend_from_slice(&cffiles);
        for chunk in payload.chunks(block_cap) {
            cab.extend_from_slice(&0u32.to_le_bytes());
            cab.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            cab.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            cab.extend_from_slice(chunk);
        }
        let cab_len = cab.len() as u32;
        cab[8..12].copy_from_slice(&cab_len.to_le_bytes());

        // 1. MD5 mismatch on >2 MiB streamed CAB must leave NEITHER dest_path NOR any .cab.tmp.
        let bad_dir = TestDir::new("b5-cab-bad-md5");
        let bad_dest = bad_dir.join("big.dat");
        let mut bad_targets = HashMap::new();
        bad_targets.insert(
            "big.dat".into(),
            CabExtractTarget {
                dest_path: bad_dest.clone(),
                cache_key: "big.dat".into(),
                skip: false,
                expected_md5: Some(bad_md5),
            },
        );
        let pool1 = Arc::new(CabWorkerPool::new(
            Some(1),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut feeder1 =
            StreamingCabFeeder::new(Arc::clone(&pool1), "big.cab".into(), false, Arc::new(bad_targets));
        let _ = feeder1.feed(&cab);
        let _ = feeder1.finish();
        assert!(pool1.finish_with_progress(|_, _| {}).is_err());
        assert!(!bad_dest.exists(), "corrupt streamed CAB file must never appear at dest_path");
        let leftovers: Vec<_> = std::fs::read_dir(bad_dir.path()).unwrap().flatten().collect();
        assert!(leftovers.is_empty(), "RAII Drop must remove .cab.tmp on MD5 failure");

        // 2. Valid MD5 commits cleanly to dest_path with zero leftover .cab.tmp.
        let good_dir = TestDir::new("b5-cab-good-md5");
        let good_dest = good_dir.join("big.dat");
        let mut good_targets = HashMap::new();
        good_targets.insert(
            "big.dat".into(),
            CabExtractTarget {
                dest_path: good_dest.clone(),
                cache_key: "big.dat".into(),
                skip: false,
                expected_md5: Some(good_md5),
            },
        );
        let pool2 = Arc::new(CabWorkerPool::new(
            Some(1),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let mut feeder2 =
            StreamingCabFeeder::new(Arc::clone(&pool2), "big.cab".into(), false, Arc::new(good_targets));
        feeder2.feed(&cab).unwrap();
        feeder2.finish().unwrap();
        let (_, stamps) = pool2.finish_with_progress(|_, _| {}).unwrap();
        assert_eq!(stamps.len(), 1);
        assert_eq!(std::fs::metadata(&good_dest).unwrap().len(), payload.len() as u64);
        assert_eq!(std::fs::read_dir(good_dir.path()).unwrap().count(), 1);

        // 3. DoneSignal forwards cancel -> abort immediately while waiting on a stalled worker.
        let sig = Arc::new(DoneSignal::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let abort = Arc::new(AtomicBool::new(false));
        let sig_w = Arc::clone(&sig);
        let cancel_w = Arc::clone(&cancel);
        let abort_w = Arc::clone(&abort);
        let h = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            cancel_w.store(true, Ordering::Relaxed);
            let start = std::time::Instant::now();
            while !abort_w.load(Ordering::Relaxed) && start.elapsed() < std::time::Duration::from_secs(2) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            sig_w.notify();
        });
        sig.wait_forwarding_cancel(&cancel, &abort);
        h.join().unwrap();
        assert!(abort.load(Ordering::Relaxed));

        // 4. WholePart worker honors sibling abort_flag before starting or renaming.
        let wp_dir = TestDir::new("b5-whole-abort");
        let staging = wp_dir.join("part.tmp");
        let final_p = wp_dir.join("part.bin");
        std::fs::write(&staging, b"partial").unwrap();
        let sibling_abort = AtomicBool::new(true);
        let res = run_whole_part_task(
            WholePartSpec {
                url: "https://example.invalid/part.bin",
                staging_path: &staging,
                final_path: &final_p,
                expected_size: Some(7),
                expected_sha256: None,
            },
            &AtomicU64::new(0),
            &AtomicUsize::new(0),
            &AtomicBool::new(false),
            &sibling_abort,
        );
        assert!(matches!(res, Err(InstallerError::Cancelled)));
        assert!(!final_p.exists());
    }
