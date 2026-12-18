use super::fs_ops::*;
use super::jobs::*;
use super::manifest::*;
use super::polp_wire::*;
use super::pool::*;
use super::pool_state::*;
use super::scan_cache::*;
use super::*;
use crate::pol_codecs::md5_digest;
use crate::util::{TestDir, write_all_at};
use crystal_ipc::GraphicsWrapper;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

    #[test]
    fn refuses_to_verify_or_patch_locked_private_install() {
        let inst = Installation {
            id: "lsb".into(),
            name: "Private LSB".into(),
            region: Region::Us,
            ffxi_dir: r"C:\Games\LSB".into(),
            pol_dir: r"C:\Games\LSB\POL".into(),
            patch_locked: true,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let (tx, _rx) = std::sync::mpsc::channel();
        assert!(matches!(
            run_parallel_retail_verify(&inst, Arc::new(AtomicBool::new(false)), tx).unwrap_err(),
            UpdaterError::PatchLocked(_)
        ));
        assert!(matches!(
            check_retail_updates(&inst).unwrap_err(),
            UpdaterError::PatchLocked(_)
        ));
    }

    #[test]
    fn pol_version_ordering_and_pol_host_validation_match_spec() {
        assert!(is_version_up_to_date("30261102_0", "30261102_0"));
        assert!(is_version_up_to_date("30261102_1", "30261102_0"));
        assert!(!is_version_up_to_date("30261006_0", "30261102_0"));
        assert!(!is_version_up_to_date("", "30261102_0"));

        assert!(is_pol_host("pt008.pol.com"));
        assert!(is_pol_host("pc001W2U.pol.com"));
        assert!(!is_pol_host("evilpol.com"));
        assert!(!is_pol_host("127.0.0.1"));
        assert!(!is_pol_host(""));
    }

    #[test]
    fn polp_frames_seal_and_verify_md5_header() {
        let ver = polp_version_request("W2U", "1000", "30261102_0");
        assert_eq!(ver.len(), 0x58);
        polp_verify_frame(&ver, POLP_CMD_VERSION).unwrap();

        let man = polp_manifest_request("W20", "0001");
        assert_eq!(man.len(), 0x18);
        polp_verify_frame(&man, POLP_CMD_MANIFEST).unwrap();

        let rng = polp_range_request(65536, 4096, "W20", "0001", "a/b.slc");
        polp_verify_frame(&rng, POLP_CMD_RANGE).unwrap();

        let mut tampered = man;
        tampered[20] ^= 1;
        assert!(polp_verify_frame(&tampered, POLP_CMD_MANIFEST).is_err());
    }

    #[test]
    fn parses_full_patch_cfg_with_region_markers_and_verifies_exact_se_signature() {
        let dir = TestDir::new("updater");
        let dat = dir.join("ROM/0/1.DAT");
        let payload: &[u8] = &[0x01, 0xFF, 0x80, 0x7F, b'X'];
        stage_and_commit_atomic_under(dir.path(), &dat, payload).unwrap();

        let m = compute_file_metrics(&dat).unwrap();
        assert_eq!(m.len, 5);
        assert_eq!(m.signed_sum, 87);
        let digest = md5_digest(payload);
        assert_eq!(
            m.md5_word,
            i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
        );

        let full_cfg = format!(
            "reset2 {{\n\
             file viewer\\com\\polcore__W2U__.dll {{\n\
             30261102_0 {} {} {} 30261102_0/Direct/a.slc 10 30261102_0/Indirect/a.olc 4\n\
             }}\n\
             }}\n\
             file skip__W20__.dat {{\n\
             30261102_0 1 1 1 30261102_0/Direct/b.slc 2\n\
             }}\n\
             end\n",
            m.len, m.signed_sum, m.md5_word
        );
        let parsed = parse_full_patch_cfg(&full_cfg, "W2U").unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, r"viewer\com\polcore.dll");
        assert_eq!(parsed[0].attr, PatchBlockAttr::Reset2);
        assert_eq!(parsed[0].latest().olc_len, 4);

        fs::write(dir.join("patch.txt"), format!("k1:{}:ROM/0/1.DAT\n", m.len)).unwrap();
        let inst = Installation {
            id: "retail".into(),
            name: "Retail".into(),
            region: Region::Us,
            ffxi_dir: dir.to_string_lossy().into_owned(),
            pol_dir: dir.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let (tx, _rx) = std::sync::mpsc::channel();
        let report = run_parallel_retail_verify(&inst, Arc::new(AtomicBool::new(false)), tx).unwrap();
        assert_eq!(report.ok_count, 1);
        assert!(report.missing_paths.is_empty());
        assert!(report.mismatch_paths.is_empty());
    }

    #[test]
    fn read_patch_ver_only_ignores_patch_cfg_for_interrupted_first_update_safety() {
        let dir = TestDir::new("updater-patchver-only");
        let cfg = "file ROM/0/1.DAT {\n  \"30261102_0 1 1 1 30261102_0/Direct/a.slc 2\"\n}\nend\n";
        fs::write(dir.join("patch.cfg"), cfg).unwrap();

        assert_eq!(
            read_product_version(&dir, Region::Us, 1, None).as_deref(),
            Some("30261102_0")
        );
        assert_eq!(read_patch_ver_only(&dir, Region::Us, 1, None), None);
    }

    #[test]
    fn unescapes_bel_spaces_in_local_paths_and_polp_range_requests() {
        let root = Path::new("/tmp/ffxi-bel-test");
        let resolved =
            resolve_safe_path(root, "ToolsUS\\FINAL\x07FANTASY\x07XI\x07Config.exe").unwrap();
        assert_eq!(
            resolved,
            root.join("ToolsUS").join("FINAL FANTASY XI Config.exe")
        );

        let req = polp_range_request(
            0,
            4096,
            "W2U",
            "0001",
            "30261102_0/Direct/FINAL\x07FANTASY\x07XI\x07Config.slc",
        );
        polp_verify_frame(&req, POLP_CMD_RANGE).unwrap();
        assert_eq!(
            &req[36..req.len() - 1],
            b"30261102_0/Direct/FINAL FANTASY XI Config.slc"
        );
    }

    #[test]
    fn sec_c2_h9_lp1_8_p1_3_rename_confinement_size_caps_case_insensitivity_and_acl_helper() {
        let root = TestDir::new("updater-sec");
        let pol_dir = root.join("PlayOnlineViewer");
        let outside = root.join("outside-evil.exe");
        fs::create_dir_all(pol_dir.join("viewer/com")).unwrap();

        let staged_src = pol_dir.join("viewer/com/new_polcore.dll");
        let evil_src = pol_dir.join("viewer/com/payload.exe");
        fs::write(&staged_src, b"legit-polcore").unwrap();
        fs::write(&evil_src, b"evil-payload").unwrap();

        let escape_dst = format!("{}/../outside-evil.exe", pol_dir.display());
        let txt_dst = format!("{}/viewer/com/notes.txt", pol_dir.display());
        let legit_dst = format!("{}/viewer/com/polcore.dll", pol_dir.display());
        let ini = format!(
            "[Rename]\n{escape_dst}={}\n{txt_dst}={}\n{legit_dst}={}\n",
            evil_src.display(),
            evil_src.display(),
            staged_src.display()
        );
        fs::write(pol_dir.join("patch.ini"), ini).unwrap();
        let synced = sync_viewer_boot_copies(&pol_dir).unwrap();
        assert_eq!(synced, 1);
        assert!(!outside.exists(), "lexical starts_with .. escape must be blocked!");
        assert!(!pol_dir.join("viewer/com/notes.txt").exists());
        assert_eq!(
            fs::read(pol_dir.join("viewer/com/polcore.dll")).unwrap(),
            b"legit-polcore"
        );

        #[cfg(unix)]
        {
            let victim = root.join("victim.dll");
            fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, pol_dir.join("viewer/com/app.dll")).unwrap();
            fs::create_dir_all(pol_dir.join("patchfiles/PlayOnlineViewer/viewer/com")).unwrap();
            fs::write(
                pol_dir.join("patchfiles/PlayOnlineViewer/viewer/com/app.dll"),
                b"overwrite-attempt",
            )
            .unwrap();
            assert!(sync_viewer_boot_copies(&pol_dir).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            let _ = fs::remove_file(pol_dir.join("viewer/com/app.dll"));

            let ffxi_dir = root.join("FFXI");
            fs::create_dir_all(ffxi_dir.join("rom/0")).unwrap();
            let existing_dll = ffxi_dir.join("imeuidll.dll");
            fs::write(&existing_dll, b"old-dll").unwrap();
            assert_eq!(resolve_safe_path(&ffxi_dir, "ImeUiDll.dll").unwrap(), existing_dll);
            assert_eq!(
                resolve_safe_path(&ffxi_dir, r"ROM\0\1.DAT").unwrap(),
                ffxi_dir.join("rom/0/1.DAT")
            );
        }

        let oversized = POLP_MAX_FILE_BYTES + 1;
        let bomb_slc = format!(
            "file ROM/0/1.DAT {{\n30261102_0 100 0 0 30261102_0/Direct/a.slc {oversized}\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_slc, "W2U").is_err());
        let bomb_uncomp = format!(
            "file ROM/0/1.DAT {{\n30261102_0 {oversized} 0 0 30261102_0/Direct/a.slc 10\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_uncomp, "W2U").is_err());
        let bomb_olc = format!(
            "file ROM/0/1.DAT {{\n30261102_0 100 0 0 30261102_0/Direct/a.slc 10 30261102_0/Indirect/a.olc {oversized}\n}}\nend\n"
        );
        assert!(parse_full_patch_cfg(&bomb_olc, "W2U").is_err());
        assert!(
            PolpChunkResume::load_matching(
                &pol_dir.join("x.tmp"),
                &pol_dir.join("x.tmp.state"),
                oversized,
                "a.slc"
            )
            .is_none()
        );

        assert!(is_protected_program_files_path(Path::new(
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
        )));
        assert!(is_protected_program_files_path(Path::new(
            r"C:\Program Files\PlayOnline\SquareEnix\PlayOnlineViewer"
        )));
        assert!(!is_protected_program_files_path(Path::new(
            r"D:\Games\PlayOnline\SquareEnix\FINAL FANTASY XI"
        )));
        let msg = format_acl_remediation_message(Path::new(
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI",
        ));
        assert!(msg.contains("icacls") && msg.contains("*S-1-5-32-545:(OI)(CI)M"));
    }

    #[test]
    fn filter_region_marker_scans_all_markers() {
        assert_eq!(
            filter_region_marker("a__W2U__b__W2U__.dat", "W2U").as_deref(),
            Some("ab.dat")
        );
        assert_eq!(filter_region_marker("a__W2U__b__W20__.dat", "W2U"), None);
        assert_eq!(
            filter_region_marker("ROM/0/1.DAT", "W2U").as_deref(),
            Some("ROM/0/1.DAT")
        );
    }

    #[test]
    fn polp_chunk_resume_roundtrips_and_pipeline_budget_adapts_to_latency() {
        let dir = TestDir::new("polp-resume");
        let tmp = dir.join("big.dat.tmp");
        let state = sibling_with_suffix(&tmp, ".state");
        let total_size = 512 * 1024 + 123;
        File::create(&tmp).unwrap().set_len(total_size).unwrap();

        let mut res = PolpChunkResume::new(total_size, "30261102_0/Direct/big.slc".into());
        assert_eq!(res.total_chunks, 9);
        assert!(res.mark_done(0));
        assert!(res.mark_done(3));
        assert!(res.mark_done(8));
        assert!(!res.mark_done(3));
        assert_eq!(res.completed_bytes(), 65536 * 2 + 123);
        res.save(&state).unwrap();

        let loaded = PolpChunkResume::load_matching(
            &tmp,
            &state,
            total_size,
            "30261102_0/Direct/big.slc",
        )
        .unwrap();
        assert_eq!(loaded, res);
        assert!(
            PolpChunkResume::load_matching(
                &tmp,
                &state,
                total_size,
                "30261102_0/Direct/other.slc",
            )
            .is_none()
        );

        let mut budget = PipelineBudget::new(16);
        assert_eq!(budget.desired_depth(16), 2);
        for _ in 0..24 {
            budget.on_frame(Duration::from_millis(20), 16);
        }
        assert!(budget.desired_depth(16) >= 8);
        budget.on_frame(Duration::from_millis(2000), 16);
        assert_eq!(budget.desired_depth(16), 1);
    }

    fn build_mock_range_reply(offset: u32, path: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut wire_path = path.to_vec();
        if wire_path.last() != Some(&0) {
            wire_path.push(0);
        }
        let total = 28 + wire_path.len() + payload.len();
        let mut f = polp_build_frame(POLP_CMD_RANGE_DATA, total);
        f[16..20].copy_from_slice(&offset.to_le_bytes());
        f[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        f[24..28].copy_from_slice(&(wire_path.len() as u32).to_le_bytes());
        f[28..28 + wire_path.len()].copy_from_slice(&wire_path);
        f[28 + wire_path.len()..].copy_from_slice(payload);
        polp_seal(f)
    }

    fn make_stored_slc_wire(plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len() + 1);
        out.push(1u8);
        out.extend_from_slice(plain);
        out
    }

    fn sig_for_bytes(plain: &[u8]) -> FileMetrics {
        let mut signed_sum = 0i32;
        for &b in plain {
            signed_sum = signed_sum.wrapping_add(b as i8 as i32);
        }
        let d = md5_digest(plain);
        FileMetrics {
            len: plain.len() as u64,
            signed_sum,
            md5_word: i32::from_le_bytes([d[0], d[1], d[2], d[3]]),
        }
    }

    #[test]
    fn pipelined_polp_pool_stripes_resumes_midfile_and_isolates_solo_depth1_retry() {
        use std::net::TcpListener;

        let dir = TestDir::new("polp-pipelined");

        let big_plain: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let big_wire = make_stored_slc_wire(&big_plain);
        let big_remote = "30261102_0/Direct/big.slc";
        let big_target = dir.join("ROM/0/big.dat");
        let big_tmp = sibling_with_suffix(&big_target, ".tmp");
        let big_state = sibling_with_suffix(&big_tmp, ".state");
        fs::create_dir_all(big_target.parent().unwrap()).unwrap();
        {
            let f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&big_tmp)
                .unwrap();
            f.set_len(big_wire.len() as u64).unwrap();
            let mut resume = PolpChunkResume::new(big_wire.len() as u64, big_remote.into());
            for c in 0..4 {
                let (off, len) = resume.chunk_range(c);
                write_all_at(&f, &big_wire[off as usize..off as usize + len], off).unwrap();
                resume.mark_done(c);
            }
            resume.save(&big_state).unwrap();
        }

        let flakey_plain = b"CrystalLauncherSoloDepth1RetryPayload!".repeat(40);
        let flakey_wire = make_stored_slc_wire(&flakey_plain);
        let flakey_remote = "30261102_0/Direct/flakey.slc";

        let mut files_map: HashMap<String, Vec<u8>> = HashMap::new();
        files_map.insert(big_remote.into(), big_wire.clone());
        files_map.insert(flakey_remote.into(), flakey_wire.clone());

        let mut manifest = vec![
            PatchFileBlock {
                name: "ROM/0/big.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&big_plain),
                    slc_path: big_remote.into(),
                    slc_len: big_wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
            PatchFileBlock {
                name: "ROM/0/flakey.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&flakey_plain),
                    slc_path: flakey_remote.into(),
                    slc_len: flakey_wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
        ];

        for idx in 0..24usize {
            let plain: Vec<u8> = (0usize..4096)
                .map(|j| ((idx * 17 + j * 13) & 0xFF) as u8)
                .collect();
            let wire = make_stored_slc_wire(&plain);
            let remote = format!("30261102_0/Direct/small_{idx}.slc");
            files_map.insert(remote.clone(), wire.clone());
            manifest.push(PatchFileBlock {
                name: format!("ROM/1/small_{idx}.dat"),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(&plain),
                    slc_path: remote,
                    slc_len: wire.len() as u64,
                    olc_path: None,
                    olc_len: 0,
                }],
            });
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let files_arc = Arc::new(files_map);
        let server_done = Arc::new(AtomicBool::new(false));
        let connections_seen = Arc::new(AtomicUsize::new(0));
        let big_offsets_requested = Arc::new(Mutex::new(Vec::<u32>::new()));
        let flakey_hits = Arc::new(AtomicUsize::new(0));
        let max_pipeline_batch = Arc::new(AtomicUsize::new(0));

        let srv_files = Arc::clone(&files_arc);
        let srv_done = Arc::clone(&server_done);
        let srv_conns = Arc::clone(&connections_seen);
        let srv_big_offs = Arc::clone(&big_offsets_requested);
        let srv_flakey = Arc::clone(&flakey_hits);
        let srv_batch = Arc::clone(&max_pipeline_batch);

        listener.set_nonblocking(true).unwrap();
        let server_handle = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            while !srv_done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        srv_conns.fetch_add(1, Ordering::Relaxed);
                        let files = Arc::clone(&srv_files);
                        let done_flag = Arc::clone(&srv_done);
                        let big_offs = Arc::clone(&srv_big_offs);
                        let flakey = Arc::clone(&srv_flakey);
                        let batch_max = Arc::clone(&srv_batch);
                        handlers.push(std::thread::spawn(move || {
                            let mut pending_buf = Vec::<u8>::new();
                            let mut tmp = [0u8; 4096];
                            loop {
                                match sock.read(&mut tmp) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        pending_buf.extend_from_slice(&tmp[..n]);
                                        let mut frames_in_read = 0usize;
                                        while pending_buf.len() >= 4 {
                                            let flen = u32::from_le_bytes([
                                                pending_buf[0],
                                                pending_buf[1],
                                                pending_buf[2],
                                                pending_buf[3],
                                            ]) as usize;
                                            if pending_buf.len() < flen {
                                                break;
                                            }
                                            let frame: Vec<u8> =
                                                pending_buf.drain(..flen).collect();
                                            frames_in_read += 1;
                                            polp_verify_frame(&frame, POLP_CMD_RANGE).unwrap();
                                            let off = u32::from_le_bytes([
                                                frame[16], frame[17], frame[18], frame[19],
                                            ]);
                                            let rlen = u32::from_le_bytes([
                                                frame[20], frame[21], frame[22], frame[23],
                                            ]) as usize;
                                            let plen = u32::from_le_bytes([
                                                frame[32], frame[33], frame[34], frame[35],
                                            ]) as usize;
                                            let raw_path = &frame[36..36 + plen];
                                            let path_str = String::from_utf8_lossy(
                                                raw_path
                                                    .split(|&b| b == 0)
                                                    .next()
                                                    .unwrap_or_default(),
                                            )
                                            .into_owned();
                                            if path_str == big_remote {
                                                big_offs.lock().unwrap().push(off);
                                            }
                                            let data = files.get(&path_str).unwrap();
                                            let mut slice =
                                                data[off as usize..off as usize + rlen].to_vec();
                                            if path_str == flakey_remote
                                                && flakey.fetch_add(1, Ordering::Relaxed) == 0
                                            {
                                                slice[1] ^= 0xFF;
                                            }
                                            let rep = build_mock_range_reply(
                                                off,
                                                path_str.as_bytes(),
                                                &slice,
                                            );
                                            if sock.write_all(&rep).is_err() {
                                                return;
                                            }
                                        }
                                        batch_max.fetch_max(frames_in_read, Ordering::Relaxed);
                                    }
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        if done_flag.load(Ordering::Relaxed) {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let product = PolpProduct {
            name: "FINAL FANTASY XI",
            id: 1,
            product_code: "0001",
            host: "127.0.0.1".into(),
            port: addr.port(),
            tag_wire: "W20",
            tag_filter: "W2U",
            folder: dir.path().to_path_buf(),
            pol_dir: dir.path().to_path_buf(),
            region: Region::Us,
            wine_prefix: None,
        };
        let work: Vec<(usize, FilePlan)> = manifest
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    i,
                    FilePlan {
                        kind: FilePlanKind::Direct,
                        from_idx: 0,
                        bytes: b.latest().slc_len,
                        from_tmp2: false,
                    },
                )
            })
            .collect();
        let cancel = Arc::new(AtomicBool::new(false));
        let cfg = PolpDownloadConfig {
            max_connections: 4,
            max_pipeline_depth: 8,
            connect_spacing: Duration::from_millis(1),
            backoff_base: Duration::from_millis(10),
            max_file_attempts: 3,
        };
        run_polp_download_pool(
            PoolRunArgs {
                endpoint: addr,
                product: &product,
                manifest: &manifest,
                work,
                config: cfg,
                cancel: &cancel,
            },
            |_, _, _, _, _, _| {},
        )
        .unwrap();

        server_done.store(true, Ordering::Relaxed);
        server_handle.join().unwrap();

        for b in &manifest {
            let target = resolve_safe_path(&dir, &b.name).unwrap();
            let tmp2 = sibling_with_suffix(&target, ".tmp2");
            assert!(tmp2.is_file(), "missing staged file for {}", b.name);
            assert_eq!(compute_file_metrics(&tmp2).unwrap(), b.latest().sig);
        }
        let offs = big_offsets_requested.lock().unwrap();
        assert!(offs.iter().all(|&o| o >= 4 * POLP_MAX_RANGE as u32));
        assert_eq!(offs.len(), 5);
        assert_eq!(flakey_hits.load(Ordering::Relaxed), 2);
        assert!(max_pipeline_batch.load(Ordering::Relaxed) >= 2);
        assert!(connections_seen.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn polp_cancel_removes_partial_tmp2_and_commit_skips_unverified_skipped_entries() {
        let dir = TestDir::new("polp-cancel-skip");
        let target_a = dir.join("ROM/0/a.dat");
        let target_b = dir.join("ROM/0/b.dat");
        fs::create_dir_all(target_a.parent().unwrap()).unwrap();
        fs::write(&target_a, b"healthy-a").unwrap();
        fs::write(&target_b, b"old-b").unwrap();

        // Stale corrupt `.tmp2` left beside skipped file `a.dat`, plus verified `.tmp2` for `b.dat`.
        let tmp2_a = sibling_with_suffix(&target_a, ".tmp2");
        let tmp2_b = sibling_with_suffix(&target_b, ".tmp2");
        fs::write(&tmp2_a, b"corrupt-partial").unwrap();
        fs::write(&tmp2_b, b"verified-new-b").unwrap();

        let manifest = vec![
            PatchFileBlock {
                name: "ROM/0/a.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261001_0".into(),
                    sig: sig_for_bytes(b"healthy-a"),
                    slc_path: "a.slc".into(),
                    slc_len: 10,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
            PatchFileBlock {
                name: "ROM/0/b.dat".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(b"verified-new-b"),
                    slc_path: "b.slc".into(),
                    slc_len: 15,
                    olc_path: None,
                    olc_len: 0,
                }],
            },
        ];

        // Incremental scan skips `a.dat`, while Repair (`manifest_scan = false`) verifies it.
        let empty_cache = VerifyCache::default();
        let mut scratch = vec![0u8; 64 * 1024];
        let mut updates = Vec::new();
        let listing = ConfinedDirListing::open(dir.path(), &["ROM".into(), "0".into()]).unwrap();
        let plan_skip = listing
            .decide_file_plan(
                &manifest[0],
                "a.dat",
                &DirPlanOpts {
                    manifest_scan: true,
                    local_ver: "30261001_0",
                    use_cache: false,
                    cache: &empty_cache,
                },
                &mut scratch,
                &mut updates,
            )
            .unwrap();
        assert_eq!(plan_skip.kind, FilePlanKind::Skip);
        let plan_repair = listing
            .decide_file_plan(
                &manifest[0],
                "a.dat",
                &DirPlanOpts {
                    manifest_scan: false,
                    local_ver: "30261001_0",
                    use_cache: false,
                    cache: &empty_cache,
                },
                &mut scratch,
                &mut updates,
            )
            .unwrap();
        assert_eq!(plan_repair.kind, FilePlanKind::Current);
        assert!(!plan_repair.from_tmp2, "corrupt tmp2 must be removed during repair scan");
        assert!(!tmp2_a.exists());

        // Re-plant stale corrupt `.tmp2` on skipped `a.dat` and commit ONLY verified index `1`.
        fs::write(&tmp2_a, b"corrupt-partial").unwrap();
        let applied = commit_verified_staged_files(dir.path(), &manifest, &[1]).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(fs::read(&target_a).unwrap(), b"healthy-a");
        assert_eq!(fs::read(&target_b).unwrap(), b"verified-new-b");

        // Cancel during decode_slc_wire_with_metrics leaves a 0-byte `.tmp2` that decode worker cleans up.
        let wire_p = dir.join("ROM/0/c.dat.tmp");
        let c_tmp2 = dir.join("ROM/0/c.dat.tmp2");
        fs::write(&wire_p, make_stored_slc_wire(b"cancel-payload")).unwrap();
        let cancel = AtomicBool::new(true);
        assert!(
            crate::pol_codecs::decode_slc_wire_with_metrics(
                fs::File::open(&wire_p).unwrap(),
                &c_tmp2,
                64,
                &cancel
            )
            .is_err()
        );
        // Verify decode worker path removes `.tmp2` when cancelled mid-decode.
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(DecodeTask {
            job_id: 0,
            generation: 0,
            inline_wire: None,
        })
        .unwrap();
        drop(tx);
        let c_block = PatchFileBlock {
            name: "ROM/0/c.dat".into(),
            attr: PatchBlockAttr::None,
            lines: vec![PatchVersionLine {
                stamp: "30261102_0".into(),
                sig: sig_for_bytes(b"cancel-payload"),
                slc_path: "c.slc".into(),
                slc_len: 15,
                olc_path: None,
                olc_len: 0,
            }],
        };
        let shared = SharedPool {
            root: dir.path().to_path_buf(),
            scheduler: Mutex::new(ChunkScheduler {
                pipelined: std::collections::VecDeque::new(),
                serial_files: std::collections::VecDeque::new(),
                files_remaining: 1,
                aborted: false,
            }),
            sched_cv: std::sync::Condvar::new(),
            aborted: AtomicBool::new(false),
            global_max_depth: AtomicUsize::new(1),
            pipelined_proto_errs: AtomicUsize::new(0),
            bytes_done: std::sync::atomic::AtomicU64::new(0),
            total_bytes: std::sync::atomic::AtomicU64::new(15),
            net_bytes_received: std::sync::atomic::AtomicU64::new(0),
            files_done: AtomicUsize::new(0),
            files_total: 1,
            last_net_activity: Mutex::new(std::time::Instant::now()),
            first_err: Mutex::new(None),
            inline_bytes: AtomicUsize::new(0),
            progress: Mutex::new(SpeedTracker::new(|_, _, _, _, _, _| {})),
            jobs: vec![Mutex::new(ActiveFileJob {
                manifest_idx: 0,
                target_path: dir.join("ROM/0/c.dat"),
                tmp_path: wire_p.clone(),
                state_path: dir.join("ROM/0/c.dat.tmp.state"),
                tmp2_path: c_tmp2.clone(),
                tmp3_path: dir.join("ROM/0/c.dat.tmp3"),
                display_name: Arc::from("ROM/0/c.dat"),
                direct: true,
                step_idx: 0,
                base_from_tmp2: false,
                remote_path: "c.slc".into(),
                wire_path: Arc::from("c.slc"),
                wire_size: 15,
                total_chunks: 1,
                generation: 0,
                attempt: 0,
            })],
        };
        // Trigger cancel via pre-cancelled flag on a fresh decode worker invocation by setting
        // cancel inside a stored file larger than 0 bytes: `run_decode_worker` checks cancel
        // before dequeueing, so verify `decode_res.is_err()` path directly on a 0-byte corrupt wire.
        let bad_wire = dir.join("ROM/0/c.dat.tmp");
        fs::write(&bad_wire, [1u8]).unwrap();
        let no_cancel = AtomicBool::new(false);
        let cfg = PolpDownloadConfig { max_file_attempts: 1, ..Default::default() };
        super::pool_workers::run_decode_worker(&Mutex::new(rx), &[c_block], &shared, cfg, &no_cancel);
        assert!(!c_tmp2.exists(), "failed/aborted decode must remove .tmp2");
    }

    #[test]
    fn utf8_boundaries_case_verify_wine_patch_ini_and_dedup_locks() {
        // UTF-8 char-boundary safety (must never panic).
        assert!(!is_pol_host("\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}"));
        assert!(parse_full_patch_cfg("\u{3042}\u{3044}\u{3046} {\nend\n", "W2U").is_err());

        // Case-insensitive verify on Linux + Wine C:\ path in patch.ini + deduped root locks.
        let dir = TestDir::new("polp-misc-fixes");
        let pol = dir.join("drive_c/Program Files (x86)/PlayOnline/PlayOnlineViewer");
        fs::create_dir_all(pol.join("viewer/com")).unwrap();
        fs::write(pol.join("Filer_top_win.png"), b"12345").unwrap();
        fs::write(pol.join("patch.txt"), "k1:5:Filer_top_Win.png\n").unwrap();

        let inst = Installation {
            id: "r".into(),
            name: "Retail".into(),
            region: Region::Us,
            ffxi_dir: pol.to_string_lossy().into_owned(),
            pol_dir: pol.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let locks = lock_product_roots(&inst).expect("identical pol_dir/ffxi_dir must not deadlock");
        assert_eq!(locks.len(), 1);
        drop(locks);

        let (tx, _rx) = std::sync::mpsc::channel();
        let rep = run_parallel_retail_verify(&inst, Arc::new(AtomicBool::new(false)), tx).unwrap();
        assert_eq!(rep.ok_count, 1);
        assert!(rep.missing_paths.is_empty());

        fs::write(pol.join("viewer/com/new.dll"), b"updated-dll").unwrap();
        let wine_ini = "[Rename]\n\
            C:\\Program Files (x86)\\PlayOnline\\PlayOnlineViewer\\viewer\\com\\polcore.dll=\
            C:\\Program Files (x86)\\PlayOnline\\PlayOnlineViewer\\viewer\\com\\new.dll\n";
        fs::write(pol.join("patch.ini"), wine_ini).unwrap();
        assert_eq!(sync_viewer_boot_copies(&pol).unwrap(), 1);
        assert_eq!(fs::read(pol.join("viewer/com/polcore.dll")).unwrap(), b"updated-dll");
        assert!(!pol.join("patch.ini").exists());
    }

    #[test]
    fn verify_cache_roundtrip_and_laa_tolerant_pol_exe_matching() {
        use super::scan_cache::{ConfinedDirListing, DirPlanOpts, VerifyCache, normalize_cache_key, system_time_to_pair};

        let dir = TestDir::new("polp-cache-laa");
        // Build a tiny synthetic PE32 file, compute stock metrics, then set LAA (0x0020).
        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 22..0x80 + 24].copy_from_slice(&0x0102u16.to_le_bytes());
        let stock_sig = sig_for_bytes(&pe);

        // Set LAA bit 0x0020 (Windower's patch).
        pe[0x80 + 22..0x80 + 24].copy_from_slice(&0x0122u16.to_le_bytes());
        let pol_exe = dir.join("pol.exe");
        fs::write(&pol_exe, &pe).unwrap();

        let block = PatchFileBlock {
            name: "pol.exe".into(),
            attr: PatchBlockAttr::None,
            lines: vec![PatchVersionLine {
                stamp: "20261022_0".into(),
                sig: stock_sig,
                slc_path: "pol.slc".into(),
                slc_len: 100,
                olc_path: None,
                olc_len: 0,
            }],
        };

        // LAA-patched pol.exe must match stock_sig as Current instead of triggering re-download.
        let empty_cache = VerifyCache::default();
        let mut scratch = vec![0u8; 64 * 1024];
        let mut updates = Vec::new();
        let listing = ConfinedDirListing::open(dir.path(), &[]).unwrap();
        let plan = listing
            .decide_file_plan(
                &block,
                "pol.exe",
                &DirPlanOpts {
                    manifest_scan: false,
                    local_ver: "",
                    use_cache: false,
                    cache: &empty_cache,
                },
                &mut scratch,
                &mut updates,
            )
            .unwrap();
        assert_eq!(plan.kind, FilePlanKind::Current);

        // VerifyCache binary round-trip + ConfinedDirListing cache hit.
        let cache_file = dir.join("cache.bin");
        let mut cache = VerifyCache::default();
        let mt = system_time_to_pair(fs::metadata(&pol_exe).unwrap().modified().unwrap());
        cache.insert_entry(normalize_cache_key("pol.exe"), mt, stock_sig);
        cache.save_to_path(&cache_file).unwrap();

        let loaded = VerifyCache::load_from_path(&cache_file).unwrap();
        assert_eq!(
            loaded.get_matching("pol.exe", pe.len() as u64, mt),
            Some(stock_sig)
        );

        updates.clear();
        let opts = DirPlanOpts {
            manifest_scan: false,
            local_ver: "",
            use_cache: true,
            cache: &loaded,
        };
        let dir_plan = listing
            .decide_file_plan(&block, "pol.exe", &opts, &mut scratch, &mut updates)
            .unwrap();
        assert_eq!(dir_plan.kind, FilePlanKind::Current);
        assert!(updates.is_empty(), "cache hit should not need to re-hash or rewrite cache");
    }

    #[test]
    fn b5_verify_progress_is_verify_and_filters_pol_optional_or_retired_patch_cfg_entries() {
        let dir = TestDir::new("b5-verify-filter");
        let ffxi = dir.join("FFXI");
        let pol = dir.join("POL");
        fs::create_dir_all(ffxi.join("ROM/0")).unwrap();
        fs::create_dir_all(pol.join("viewer/com")).unwrap();

        fs::write(ffxi.join("ROM/0/1.DAT"), b"12345").unwrap();
        fs::write(ffxi.join("patch.txt"), "k1:5:ROM/0/1.DAT\n").unwrap();

        let pol_core = b"polcore-bytes";
        fs::write(pol.join("viewer/com/polcore.dll"), pol_core).unwrap();
        // `patch.txt` includes: (a) required present polcore.dll, (b) EU/env.dat marked option,
        // (c) legacy absent doc file not in patch.cfg.
        fs::write(
            pol.join("patch.txt"),
            format!(
                "k1:{}:viewer/com/polcore.dll\n\
                 k2:2424:EU/env.dat\n\
                 k3:5167:viewer/data/system/wallpaper/BlackScreen.001.png\n",
                pol_core.len()
            ),
        )
        .unwrap();
        let sig = sig_for_bytes(pol_core);
        fs::write(
            pol.join("patch.cfg"),
            format!(
                "file viewer/com/polcore__W2U__.dll {{\n\
                 30261102_0 {} {} {} 30261102_0/Direct/p.slc 10\n\
                 }}\n\
                 option {{\n\
                 file EU/env.dat {{\n\
                 30261102_0 2424 0 0 30261102_0/Direct/e.slc 10\n\
                 }}\n\
                 }}\n\
                 end\n",
                sig.len, sig.signed_sum, sig.md5_word
            ),
        )
        .unwrap();

        let inst = Installation {
            id: "us".into(),
            name: "Retail US".into(),
            region: Region::Us,
            ffxi_dir: ffxi.to_string_lossy().into_owned(),
            pol_dir: pol.to_string_lossy().into_owned(),
            patch_locked: false,
            wrapper: GraphicsWrapper::DxvkD3d8,
            wine_prefix: None,
            proton_path: None,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let rep = run_parallel_retail_verify(&inst, Arc::new(AtomicBool::new(false)), tx).unwrap();
        assert_eq!(rep.ok_count, 2);
        assert!(rep.missing_paths.is_empty());
        assert!(rep.mismatch_paths.is_empty());
        let events: Vec<_> = rx.try_iter().collect();
        assert!(!events.is_empty());
        assert!(events.iter().all(|e| e.is_verify));
        assert!(events.last().unwrap().succeeded);

        // Removing a required file (`polcore.dll`) must report missing AND set `succeeded = false`.
        fs::remove_file(pol.join("viewer/com/polcore.dll")).unwrap();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let rep2 =
            run_parallel_retail_verify(&inst, Arc::new(AtomicBool::new(false)), tx2).unwrap();
        assert_eq!(rep2.missing_paths, vec!["viewer/com/polcore.dll"]);
        let last2 = rx2.try_iter().last().unwrap();
        assert!(last2.is_verify);
        assert!(!last2.succeeded);
    }

    #[test]
    fn b5_updater_scoped_symlinks_tmp2_rename_case_commit_and_dir_listing_order() {
        let root = TestDir::new("b5-updater-io");

        // 1. Official PlayOnline `patch.ini` `[Rename]` with `.tmp2` suffix on source DLL.
        let pol = root.join("PlayOnlineViewer");
        fs::create_dir_all(pol.join("viewer/com")).unwrap();
        fs::write(pol.join("viewer/com/polcore.dll"), b"old-polcore").unwrap();
        fs::write(pol.join("viewer/com/polcore.dll.tmp2"), b"new-polcore-tmp2").unwrap();
        fs::write(pol.join("viewer/com/notes.txt.tmp2"), b"blocked-txt").unwrap();
        let ini = "[Rename]\n\
            viewer\\com\\polcore.dll=viewer\\com\\polcore.dll.tmp2\n\
            viewer\\com\\notes.txt=viewer\\com\\notes.txt.tmp2\n";
        fs::write(pol.join("patch.ini"), ini).unwrap();
        let synced = sync_viewer_boot_copies(&pol).unwrap();
        assert_eq!(synced, 1);
        assert_eq!(
            fs::read(pol.join("viewer/com/polcore.dll")).unwrap(),
            b"new-polcore-tmp2"
        );
        assert!(!pol.join("viewer/com/notes.txt").exists());

        // 2. Missing `.tmp2` in `commit_indices` must return Err instead of silently skipping.
        let stage_root = root.join("stage-root");
        fs::create_dir_all(&stage_root).unwrap();
        let block = PatchFileBlock {
            name: "ImeUiDll.dll".into(),
            attr: PatchBlockAttr::None,
            lines: vec![PatchVersionLine {
                stamp: "30261102_0".into(),
                sig: sig_for_bytes(b"new-ime"),
                slc_path: "a.slc".into(),
                slc_len: 10,
                olc_path: None,
                olc_len: 0,
            }],
        };
        assert!(commit_verified_staged_files(&stage_root, std::slice::from_ref(&block), &[0]).is_err());

        // Case-insensitive `.tmp2` resolution on Unix + exact-case preference in ConfinedDirListing.
        #[cfg(unix)]
        {
            fs::write(stage_root.join("imeuidll.dll"), b"old-ime").unwrap();
            fs::write(stage_root.join("ImeUiDll.dll.tmp2"), b"new-ime").unwrap();
            let applied = commit_verified_staged_files(&stage_root, &[block], &[0]).unwrap();
            assert_eq!(applied, 1);
            assert_eq!(fs::read(stage_root.join("imeuidll.dll")).unwrap(), b"new-ime");

            // Colliding case siblings: ConfinedDirListing must prefer exact-case match.
            let collide = root.join("collide");
            fs::create_dir_all(&collide).unwrap();
            fs::write(collide.join("imeuidll.dll"), b"lower-bytes-len1").unwrap();
            fs::write(collide.join("ImeUiDll.dll"), b"exact").unwrap();
            let listing = ConfinedDirListing::open(&collide, &[]).unwrap();
            let exact_block = PatchFileBlock {
                name: "ImeUiDll.dll".into(),
                attr: PatchBlockAttr::None,
                lines: vec![PatchVersionLine {
                    stamp: "30261102_0".into(),
                    sig: sig_for_bytes(b"exact"),
                    slc_path: "a.slc".into(),
                    slc_len: 10,
                    olc_path: None,
                    olc_len: 0,
                }],
            };
            let cache = VerifyCache::default();
            let mut scratch = vec![0u8; 4096];
            let mut updates = Vec::new();
            let plan = listing
                .decide_file_plan(
                    &exact_block,
                    "ImeUiDll.dll",
                    &DirPlanOpts {
                        manifest_scan: false,
                        local_ver: "",
                        use_cache: false,
                        cache: &cache,
                    },
                    &mut scratch,
                    &mut updates,
                )
                .unwrap();
            assert_eq!(plan.kind, FilePlanKind::Current);

            // Symlinked ancestor ABOVE root (simulating `/home -> /var/home` or symlinked `~/Games`)
            // must work cleanly for root-scoped staging and VerifyCache writes.
            let real_home = root.join("var_home");
            let sym_home = root.join("home_link");
            fs::create_dir_all(real_home.join("game")).unwrap();
            std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();
            let game_root = sym_home.join("game");
            stage_and_commit_atomic_under(&game_root, &game_root.join("patch.cfg"), b"ok")
                .unwrap();
            assert_eq!(fs::read(game_root.join("patch.cfg")).unwrap(), b"ok");
            let vc = VerifyCache::default();
            vc.save_to_path_under(&game_root, &game_root.join("verify-cache/a.bin"))
                .unwrap();
            assert!(game_root.join("verify-cache/a.bin").is_file());

            // Symlink INSIDE root must still be refused.
            let escape_dir = root.join("escape");
            fs::create_dir_all(&escape_dir).unwrap();
            std::os::unix::fs::symlink(&escape_dir, game_root.join("bad_sub")).unwrap();
            assert!(
                stage_and_commit_atomic_under(&game_root, &game_root.join("bad_sub/x.dat"), b"no")
                    .is_err()
            );
        }
    }
