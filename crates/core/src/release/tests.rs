use super::apply::*;
use super::swap::*;
use super::*;
#[cfg(unix)]
use crate::util::reject_symlinks_in_tree;
    use crate::util::TestDir;

    #[test]
    fn ed25519_matches_rfc8032_vectors_without_openssl() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk1 = decode_hex_array::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let sig1 = decode_hex_array::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        assert!(ed25519::verify(&pk1, b"", &sig1));
        assert!(!ed25519::verify(&pk1, b"x", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let pk2 = decode_hex_array::<32>(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .unwrap();
        let sig2 = decode_hex_array::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(ed25519::verify(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let pk3 = decode_hex_array::<32>(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        )
        .unwrap();
        let sig3 = decode_hex_array::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();
        assert!(ed25519::verify(&pk3, &[0xaf, 0x82], &sig3));

        // Reject signature malleability (flipping bit in S or S == L).
        let mut bad_sig = sig3;
        bad_sig[63] ^= 0x01;
        assert!(!ed25519::verify(&pk3, &[0xaf, 0x82], &bad_sig));
    }

    #[test]
    fn real_published_v1_2_9_signature_verifies_natively_and_rejects_pre_1_3_channel() {
        // Real published Crystal Launcher v1.2.9 signed envelope from Offset437/FFXI-Crystal-Launcher.
        let envelope = br#"{
  "payload": "{\"format\":1,\"platform\":\"windows-x86_64\",\"version\":\"1.2.9\",\"url\":\"https://github.com/Offset437/FFXI-Crystal-Launcher/releases/download/v1.2.9/Crystal-Launcher-1.2.9.zip\",\"size\":25796254,\"sha256\":\"220079bbd7f6ea2fdb480d4cd563ab8f5630e4f9bfb3fbbcb40d99f74f7fa760\"}",
  "signature": "a84c04d59fe8f44e03586228406b17f045e1a82bf55a12b64509592d81f973cd6570af01591d6bcb77beaecdc020e0edbe2abe552511b8a04486b3c04e902106"
}"#;
        let pk = decode_hex_array::<32>(RELEASE_PUBLIC_KEY_HEX).unwrap();
        let payload = authenticate_envelope(envelope, &pk).expect("real Ed25519 sig must verify");
        // Running 1.3.0 against a live published 1.2.9 feed reports Current (up to date), not an error.
        assert_eq!(
            interpret_signed_payload(&payload, "windows-x86_64", "1.3.0").unwrap(),
            ReleaseCheck::Current
        );
        // Offering a pre-1.3.0 release as an upgrade to an older build must still be rejected.
        assert_eq!(
            interpret_signed_payload(&payload, "windows-x86_64", "1.2.8").unwrap_err(),
            manifest_error()
        );
        // Any tamper must fail signature verification.
        let tampered = String::from_utf8(envelope.to_vec())
            .unwrap()
            .replace("1.2.9", "1.2.8");
        assert_eq!(
            authenticate_envelope(tampered.as_bytes(), &pk).unwrap_err(),
            signature_error()
        );
    }

    #[test]
    fn semver_and_manifest_validation_and_staging_integrity() {
        let hash = crate::util::sha256_hex(b"hello-world!");
        let payload = format!(
            "{{\"format\":1,\"platform\":\"linux-x86_64\",\"version\":\"1.3.1\",\
             \"url\":\"{RELEASES_BASE_URL}/v1.3.1/Crystal-Launcher-1.3.1-Linux-x86_64.tar.gz\",\
             \"size\":12,\"sha256\":\"{hash}\"}}"
        );
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.0"),
            Ok(ReleaseCheck::Available(_))
        ));
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.1"),
            Ok(ReleaseCheck::Current)
        ));
        assert!(matches!(
            interpret_signed_payload(&payload, "linux-x86_64", "1.4.0"),
            Ok(ReleaseCheck::Current)
        ));
        assert!(interpret_signed_payload(&payload, "windows-x86_64", "1.3.0").is_err());

        // Windows accepts both `Crystal-Launcher-<ver>.zip` (1.2.9 compat) and `-Windows-x86_64.zip`.
        for win_file in [
            "Crystal-Launcher-1.3.1.zip",
            "Crystal-Launcher-1.3.1-Windows-x86_64.zip",
        ] {
            let win_payload = format!(
                "{{\"format\":1,\"platform\":\"windows-x86_64\",\"version\":\"1.3.1\",\
                 \"url\":\"{RELEASES_BASE_URL}/v1.3.1/{win_file}\",\
                 \"size\":12,\"sha256\":\"{hash}\"}}"
            );
            assert!(matches!(
                interpret_signed_payload(&win_payload, "windows-x86_64", "1.3.0"),
                Ok(ReleaseCheck::Available(_))
            ));
        }

        for bad in [
            payload.replace("/v1.3.1/", "/other/"),
            payload.replace("github.com/", "evil.example/"),
            payload.replace("tar.gz", "tar.gz?x=1"),
            payload.replace("1.3.1", "0.9.0"),
            payload.replace("\"format\":1", "\"format\":2"),
        ] {
            assert_eq!(
                interpret_signed_payload(&bad, "linux-x86_64", "1.3.0").unwrap_err(),
                manifest_error()
            );
        }

        let ReleaseCheck::Available(rel) =
            interpret_signed_payload(&payload, "linux-x86_64", "1.3.0").unwrap()
        else {
            panic!("expected Available");
        };
        let root = TestDir::new("release-stage");
        // Truncated & corrupted payloads must not leave anything behind.
        assert!(rel
            .stage_with(root.path(), |_, _, w| {
                w.write_all(b"short").unwrap();
                Ok(true)
            })
            .is_err());
        assert!(rel
            .stage_with(root.path(), |_, _, w| {
                w.write_all(b"wrong-bytes!").unwrap();
                Ok(true)
            })
            .is_err());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        let staged = rel
            .stage_with(root.path(), |_, _, w| {
                w.write_all(b"hello-world!").unwrap();
                Ok(true)
            })
            .unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"hello-world!");
        // Re-running reuses verified archive without refetching.
        let reused = rel
            .stage_with(root.path(), |_, _, _| panic!("should reuse verified file"))
            .unwrap();
        assert_eq!(reused, staged);
        // Corrupted cached file is evicted and re-fetched cleanly.
        fs::write(&staged, b"corrupted!!!").unwrap();
        let redownloaded = rel
            .stage_with(root.path(), |_, _, w| {
                w.write_all(b"hello-world!").unwrap();
                Ok(true)
            })
            .unwrap();
        assert_eq!(redownloaded, staged);
        assert_eq!(fs::read(&redownloaded).unwrap(), b"hello-world!");

        // Quarantined/missing archive inside an existing release_dir is also cleaned and re-fetched.
        fs::remove_file(&staged).unwrap();
        assert!(staged.parent().unwrap().is_dir());
        let recovered = rel
            .stage_with(root.path(), |_, _, w| {
                w.write_all(b"hello-world!").unwrap();
                Ok(true)
            })
            .unwrap();
        assert_eq!(fs::read(&recovered).unwrap(), b"hello-world!");

        // Corrupting cache and returning bad payload on re-fetch still fails with integrity_error.
        fs::write(&staged, b"corrupted!!!").unwrap();
        assert_eq!(
            rel.stage_with(root.path(), |_, _, w| {
                w.write_all(b"still-bad!!!").unwrap();
                Ok(true)
            })
            .unwrap_err(),
            integrity_error()
        );
    }

    #[test]
    fn v1_2_9_update_startup_acknowledgement_clears_marker_and_preserves_failed_restore() {
        let root = TestDir::new("release-v1-ack");
        let clean_backup = root.join(".crystal-previous-1234-5678");
        fs::create_dir_all(&clean_backup).unwrap();
        fs::write(clean_backup.join("awaiting-start"), b"").unwrap();
        fs::write(clean_backup.join("Crystal-Launcher.exe"), b"old").unwrap();

        let failed_backup = root.join(".crystal-previous-9999-1111");
        fs::create_dir_all(&failed_backup).unwrap();
        fs::write(failed_backup.join("restore-failed.txt"), b"").unwrap();
        fs::write(failed_backup.join("Crystal-Launcher.exe"), b"old").unwrap();

        acknowledge_v1_update_started_in(root.path());
        assert!(
            !clean_backup.exists(),
            "clean 1.2.9 backup should be removed after startup ack"
        );
        assert!(
            failed_backup.exists(),
            "failed-restore backup must never be deleted"
        );
    }

    #[test]
    fn self_update_swap_replaces_binary_pol_and_assets_cleanly() {
        let root = TestDir::new("release-swap");
        let install_dir = root.join("install");
        let pkg_dir = root.join("pkg").join("Crystal-Launcher-2.0.1");
        fs::create_dir_all(install_dir.join("assets")).unwrap();
        fs::create_dir_all(pkg_dir.join("assets")).unwrap();

        let bin_name = if cfg!(windows) { "Crystal-Launcher.exe" } else { "crystal" };
        let target_exe = install_dir.join(bin_name);
        fs::write(&target_exe, b"old-crystal-v2.0.0").unwrap();
        fs::write(install_dir.join("pol.exe"), b"old-pol").unwrap();
        fs::write(install_dir.join("crystal.png"), b"old-icon").unwrap();
        fs::write(install_dir.join("assets/sky.png"), b"old-sky").unwrap();

        fs::write(pkg_dir.join(bin_name), b"new-crystal-v2.0.1").unwrap();
        fs::write(pkg_dir.join("pol.exe"), b"new-pol").unwrap();
        fs::write(pkg_dir.join("crystal.png"), b"new-icon").unwrap();
        fs::write(pkg_dir.join("assets/sky.png"), b"new-sky").unwrap();

        // Nested archive root discovery
        let found = find_extracted_package_root(&root.join("pkg"), &target_exe).unwrap();
        assert_eq!(found, pkg_dir);

        // Atomic swap (syncs `crystal.png` as well)
        swap_package_dir(&found, &target_exe).unwrap();
        assert_eq!(fs::read(&target_exe).unwrap(), b"new-crystal-v2.0.1");
        assert_eq!(fs::read(install_dir.join("pol.exe")).unwrap(), b"new-pol");
        assert_eq!(fs::read(install_dir.join("crystal.png")).unwrap(), b"new-icon");
        assert_eq!(fs::read(install_dir.join("assets/sky.png")).unwrap(), b"new-sky");

        #[cfg(unix)]
        {
            // Symlinks on `target_exe` or inside extracted package must be rejected.
            let victim = root.join("victim.bin");
            fs::write(&victim, b"untouched").unwrap();
            let sym_install = root.join("sym-install");
            fs::create_dir_all(&sym_install).unwrap();
            let sym_target = sym_install.join(bin_name);
            std::os::unix::fs::symlink(&victim, &sym_target).unwrap();
            assert!(swap_package_dir(&found, &sym_target).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");

            let sym_extract = root.join("sym-extract");
            fs::create_dir_all(&sym_extract).unwrap();
            std::os::unix::fs::symlink(&victim, sym_extract.join("evil-link")).unwrap();
            assert!(reject_symlinks_in_tree(&sym_extract).is_err());
        }

        // `clean_stale_apply_helpers` logs `apply-error-*.txt` to `crystal.log` before deleting.
        let data_dir = root.join("data");
        let upd_dir = updates_dir(&data_dir);
        fs::create_dir_all(&upd_dir).unwrap();
        fs::write(
            upd_dir.join("apply-error-123.txt"),
            b"ReplaceFileW failed: sharing violation\n",
        )
        .unwrap();
        fs::write(upd_dir.join("helper-ready-123"), b"123").unwrap();
        let errs = clean_stale_apply_helpers(&upd_dir);
        assert_eq!(
            errs,
            vec!["ReplaceFileW failed: sharing violation".to_string()]
        );
        assert!(!upd_dir.join("apply-error-123.txt").exists());
        assert!(!upd_dir.join("helper-ready-123").exists());
        let log_contents = fs::read_to_string(data_dir.join("crystal.log")).unwrap();
        assert!(log_contents.contains("ReplaceFileW failed: sharing violation"));

        // `apply_helper_main` refuses invocations outside staged `apply-helper-*` and leaves
        // `state.confined == false` so rejected CLI invocations never delete or overwrite markers.
        let mut state = ApplyHelperState::default();
        let fake_ready = upd_dir.join("victim-ready.txt");
        let fake_err = upd_dir.join("victim-err.txt");
        fs::write(&fake_ready, b"keep-ready").unwrap();
        fs::write(&fake_err, b"keep-err").unwrap();
        let fake_archive = upd_dir.join("evil.zip");
        fs::write(&fake_archive, b"evil").unwrap();
        let evil_sha = crate::util::sha256_hex(b"evil");
        let args = ApplyHelperArgs {
            parent_pid: 0,
            target_exe: &target_exe,
            archive_path: &fake_archive,
            sha_hex: &evil_sha,
            ready_path: &fake_ready,
            err_path: &fake_err,
            background: false,
        };
        assert!(apply_helper_main(&args, &mut state).is_err());
        assert!(!state.confined);
        assert!(!state.parent_released);
        assert_eq!(fs::read(&fake_ready).unwrap(), b"keep-ready");
        assert_eq!(fs::read(&fake_err).unwrap(), b"keep-err");

        // Guard against overwriting dev Cargo source trees
        let dev_dir = root.join("repo");
        fs::create_dir_all(dev_dir.join("target/release")).unwrap();
        fs::write(dev_dir.join("Cargo.toml"), b"[workspace]").unwrap();
        assert!(is_dev_cargo_binary(
            &dev_dir.join("target/release").join(bin_name)
        ));
        assert!(!is_dev_cargo_binary(&target_exe));

        // P1-15: `clean_stale_inuse_pol_files` removes both `.crystal-inuse-<stamp>/pol.exe`
        // directories and legacy `.crystal-inuse-pol-<stamp>.exe` files while preserving live files.
        let inuse_dir = install_dir.join(".crystal-inuse-1700000");
        fs::create_dir_all(&inuse_dir).unwrap();
        fs::write(inuse_dir.join("pol.exe"), b"old-pol").unwrap();
        let legacy_inuse = install_dir.join(".crystal-inuse-pol-1699999.exe");
        fs::write(&legacy_inuse, b"legacy-pol").unwrap();
        let live_pol = install_dir.join("pol.exe");
        fs::write(&live_pol, b"live-pol").unwrap();
        clean_stale_inuse_pol_files(&install_dir);
        assert!(!inuse_dir.exists());
        assert!(!legacy_inuse.exists());
        assert!(live_pol.is_file());
    }
