use crystal_ipc::Region;
use super::pol_member::*;

    
    use crate::util::TestDir;

    #[test]
    fn parses_playonline_login_w_bin_active_chain_excludes_deleted_and_recovers_password() {
        fn put_u32(b: &mut [u8], off: usize, v: u32) {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn enc_field(plain: &[u8]) -> Vec<u8> {
            plain
                .iter()
                .rev()
                .enumerate()
                .map(|(i, &b)| (b ^ if i % 2 == 1 { 0xFF } else { 0 }).rotate_left((i % 8) as u32))
                .collect()
        }
        fn make_record(
            id: &[u8; 8],
            label: &[u8],
            se: &[u8],
            pw_plain: Option<&[u8]>,
            pw_key: [u8; 8],
            prev: i32,
            next: i32,
        ) -> Vec<u8> {
            let mut rec = vec![0u8; RECORD];
            put_u32(&mut rec, 0, prev as u32);
            put_u32(&mut rec, 4, next as u32);
            rec[8..16].copy_from_slice(&enc_field(id));
            let enc_label = enc_field(label);
            rec[0x38..0x38 + enc_label.len()].copy_from_slice(&enc_label);
            rec[0x4D] = enc_label.len() as u8;
            let enc_se = enc_field(se);
            rec[0x5358..0x5358 + enc_se.len()].copy_from_slice(&enc_se);
            rec[0x5369] = enc_se.len() as u8;
            rec[0x536A] = u8::from(se.len() > 1);
            if let Some(pw) = pw_plain {
                let mut pw_with_nul = pw.to_vec();
                pw_with_nul.push(0);
                let enc_pw = enc_field(&pw_with_nul);
                let mut field = [0u8; 16];
                field[..enc_pw.len()].copy_from_slice(&enc_pw);
                let pw_sum: u32 = field.iter().map(|&b| u32::from(b)).sum();
                for (i, b) in field.iter_mut().enumerate() {
                    *b = (*b ^ pw_key[i % 8]).wrapping_add(pw_key[i % 8] ^ i as u8);
                }
                rec[0x10..0x20].copy_from_slice(&field);
                rec[0x20] = enc_pw.len() as u8;
                put_u32(&mut rec, 0x24, 1);
                put_u32(&mut rec, PASSWORD_SUM, pw_sum);
            }
            let sum: u32 = rec.iter().map(|&b| u32::from(b)).sum();
            put_u32(&mut rec, CHECKSUM, sum);
            rec
        }

        let pw_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let guest = make_record(b"\0\0\0\0\0\0\0\0", b"Guest\0", b"\0", None, pw_key, -1, 1);
        let active = make_record(
            b"ABCD1234",
            b"VanaHero\0",
            b"hero_sqex\0",
            Some(b"SecretPol1"),
            pw_key,
            0,
            -1,
        );
        let deleted = make_record(
            b"DEAD9999",
            b"DeletedBox\0",
            b"old_sqex\0",
            Some(b"OldPass"),
            pw_key,
            -1,
            -1,
        );

        let mut hdr = vec![0u8; HEADER];
        hdr[..MAGIC.len()].copy_from_slice(MAGIC);
        put_u32(&mut hdr, 0x40, HEADER as u32);
        put_u32(&mut hdr, 0x44, RECORD as u32);
        put_u32(&mut hdr, 0x50, 2);
        put_u32(&mut hdr, 0x54, 0);
        put_u32(&mut hdr, 0x58, 1);
        put_u32(&mut hdr, 0x5C, 2);
        put_u32(&mut hdr, 0x60, 3);
        put_u32(&mut hdr, 0x4C, u32::MAX);

        let mut file_bytes = hdr.clone();
        let mut total_sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        const LEGACY_KEY: [u8; 8] = 0x8324_A3D9_4FF1_377Bu64.to_le_bytes();
        for mut r in [guest, active, deleted] {
            let r_sum: u32 = r.iter().map(|&b| u32::from(b)).sum();
            let pw_enc_sum: u32 = r[0x10..0x20].iter().map(|&b| u32::from(b)).sum();
            let pw_orig_sum = word(&r, PASSWORD_SUM);
            total_sum = total_sum
                .wrapping_add(r_sum)
                .wrapping_sub(pw_enc_sum)
                .wrapping_add(pw_orig_sum);
            for (i, b) in r.iter_mut().enumerate() {
                *b = (*b ^ LEGACY_KEY[i % 8]).wrapping_add(LEGACY_KEY[i % 8] ^ i as u8);
            }
            file_bytes.extend_from_slice(&r);
        }
        put_u32(&mut file_bytes, 0x48, total_sum);
        put_u32(&mut file_bytes, 0x4C, !total_sum);

        let members = parse_login_w(&file_bytes, None, &[pw_key]).unwrap();
        assert_eq!(
            members.len(),
            1,
            "Guest and deleted free-list member must never be imported"
        );
        assert_eq!(members[0].pol_id, "ABCD1234");
        assert_eq!(members[0].label, "VanaHero");
        assert_eq!(members[0].se_id, "hero_sqex");
        assert_eq!(members[0].pol_password, "SecretPol1");

        let mut bad = file_bytes.clone();
        bad[HEADER + 10] ^= 0xFF;
        assert!(parse_login_w(&bad, None, &[pw_key]).is_err());

        let path = r"C:\Users\Hero\AppData\Local\polkey.dat";
        let initial = path.encode_utf16().fold(KEY_SEED, |s, u| {
            s.rotate_left(1).wrapping_add(u32::from(u))
        });
        let mut raw15 = [0u8; 15];
        let ksum = initial.wrapping_add(pw_key.iter().map(|&b| u32::from(b)).sum::<u32>()) as u16;
        raw15[0..2].copy_from_slice(&ksum.to_le_bytes());
        raw15[2..4].copy_from_slice(&8u16.to_le_bytes());
        let mut seed = initial;
        for i in 0..8 {
            raw15[i + 4] = pw_key[i] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        for i in 12..15 {
            raw15[i] = raw15[i - 1] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        let mut enc26 = Vec::with_capacity(26);
        for chunk in raw15.as_chunks::<5>().0 {
            let mut val = 0u64;
            for &b in chunk {
                val = (val << 8) | u64::from(b);
            }
            for shift in (0..8).rev() {
                enc26.push(KEY_ALPHABET[((val >> (shift * 5)) & 31) as usize]);
            }
        }
        enc26.extend_from_slice(b"\r\n");
        assert_eq!(decode_password_key_file(&enc26, path), Some(pw_key));
    }

    #[test]
    fn virtualstore_jp_discovery_and_case_insensitive_sps000_work() {
        let root = TestDir::new("pol-disc");
        let local_appdata = root.join("LocalAppData");
        let pf86 = root.join("PF86");
        let hklm_eu = root.join("CustomEU").join("PlayOnlineViewer");

        let vs_us = local_appdata
            .join("VirtualStore/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        let pf_jp = pf86.join("PlayOnline/SQUARE/PlayOnlineViewer/usr/all");
        let eu_all = hklm_eu.join("usr/all");
        let eu_com = hklm_eu.join("viewer/com");
        for d in [&vs_us, &pf_jp, &eu_all, &eu_com] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(vs_us.join("login_w.bin"), b"us").unwrap();
        std::fs::write(pf_jp.join("login_w.bin"), b"jp").unwrap();
        std::fs::write(eu_all.join("login_w.bin"), b"eu").unwrap();
        std::fs::write(eu_com.join("polcoreEU.dll"), b"MZ").unwrap();

        let found = collect_pol_member_candidates_from_roots(
            &[],
            &[(Region::Us, hklm_eu.clone())],
            Some(&local_appdata),
            std::slice::from_ref(&pf86),
        );
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].0, Region::Eu);
        assert_eq!(found[1].0, Region::Us);
        assert_eq!(found[2].0, Region::Jp);

        #[cfg(not(windows))]
        {
            let pfx = root.join("wine-pfx");
            let lower_key_dir = pfx.join("drive_c/users/alice/appdata/local");
            std::fs::create_dir_all(&lower_key_dir).unwrap();
            let key_file = lower_key_dir.join("PolKey.dat");
            std::fs::write(&key_file, b"key").unwrap();
            let resolved = crate::winreg::resolve_wine_drive_c_path(
                &pfx,
                r"C:\Users\alice\AppData\Local\polkey.dat",
            )
            .unwrap();
            assert_eq!(resolved, key_file);
        }
    }

    #[test]
    fn virtualstore_login_w_mirrors_real_program_files_noramim_bin() {
        fn put_u32(b: &mut [u8], off: usize, v: u32) {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn enc_field(plain: &[u8]) -> Vec<u8> {
            plain
                .iter()
                .rev()
                .enumerate()
                .map(|(i, &b)| (b ^ if i % 2 == 1 { 0xFF } else { 0 }).rotate_left((i % 8) as u32))
                .collect()
        }
        fn make_record(id: &[u8; 8], label: &[u8], se: &[u8], prev: i32, next: i32) -> Vec<u8> {
            let mut rec = vec![0u8; RECORD];
            put_u32(&mut rec, 0, prev as u32);
            put_u32(&mut rec, 4, next as u32);
            rec[8..16].copy_from_slice(&enc_field(id));
            let enc_label = enc_field(label);
            rec[0x38..0x38 + enc_label.len()].copy_from_slice(&enc_label);
            rec[0x4D] = enc_label.len() as u8;
            let enc_se = enc_field(se);
            rec[0x5358..0x5358 + enc_se.len()].copy_from_slice(&enc_se);
            rec[0x5369] = enc_se.len() as u8;
            rec[0x536A] = u8::from(se.len() > 1);
            let sum: u32 = rec.iter().map(|&b| u32::from(b)).sum();
            put_u32(&mut rec, CHECKSUM, sum);
            rec
        }
        fn encode_record(record: &mut [u8], key: &[u8; 512]) {
            let mut block = [0u8; 256];
            for _ in 0..3 {
                for first in [0usize, record.len() % 256, 128] {
                    for start in (first..record.len().saturating_sub(255)).step_by(256) {
                        block.copy_from_slice(&record[start..start + 256]);
                        for i in 0..256 {
                            record[start + key[256 + i] as usize] = block[i];
                        }
                    }
                }
                let mut feedback = [0u8; 256];
                feedback.copy_from_slice(&key[..256]);
                for (i, byte) in record.iter_mut().enumerate() {
                    let enc = *byte ^ feedback[i & 255];
                    *byte = enc;
                    feedback[(i + 1) & 255] ^= enc;
                }
            }
        }

        // Build a valid 512-byte on-disk `noramim.bin` and its prepared key.
        let mut raw_noramim = [0u8; 512];
        for i in 0..256 {
            let plain_fb = (i as u8).wrapping_mul(3).wrapping_add(7);
            let plain_perm = (i as u8).wrapping_mul(5).wrapping_add(17);
            raw_noramim[i] = plain_fb ^ [0xCD, 0xCE, 0xD1, 0xC0][i % 4];
            raw_noramim[i + 256] = plain_perm ^ [0xCC, 0xC8, 0xCC, 0xC8][i % 4];
        }
        let prepared = prepare_key(&raw_noramim).unwrap();

        let guest = make_record(b"\0\0\0\0\0\0\0\0", b"Guest\0", b"\0", -1, 1);
        let active = make_record(b"WXYZ5678", b"MirrorHero\0", b"mirror_se\0", 0, -1);

        let mut hdr = vec![0u8; HEADER];
        hdr[..MAGIC.len()].copy_from_slice(MAGIC);
        put_u32(&mut hdr, 0x40, HEADER as u32);
        put_u32(&mut hdr, 0x44, RECORD as u32);
        put_u32(&mut hdr, 0x50, 2);
        put_u32(&mut hdr, 0x54, 0);
        put_u32(&mut hdr, 0x58, 1);
        put_u32(&mut hdr, 0x5C, (-1i32) as u32);
        put_u32(&mut hdr, 0x60, 2);
        put_u32(&mut hdr, 0x4C, u32::MAX);

        let mut file_bytes = hdr.clone();
        let mut total_sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        for mut r in [guest, active] {
            let r_sum: u32 = r.iter().map(|&b| u32::from(b)).sum();
            total_sum = total_sum.wrapping_add(r_sum);
            encode_record(&mut r, &prepared);
            file_bytes.extend_from_slice(&r);
        }
        put_u32(&mut file_bytes, 0x48, total_sum);
        put_u32(&mut file_bytes, 0x4C, !total_sum);

        // 1. Direct root-resolver test for Windows UAC VirtualStore split (`%ProgramFiles(x86)%` / `%SystemDrive%`).
        let root = TestDir::new("pol-vs-noramim");
        let pf86 = root.join("Program Files (x86)");
        let real_usr_all = pf86.join("PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        let vs_usr_all = root.join(
            "LocalAppData/VirtualStore/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all",
        );
        std::fs::create_dir_all(&real_usr_all).unwrap();
        std::fs::create_dir_all(&vs_usr_all).unwrap();
        let real_noramim = real_usr_all.join("noramim.bin");
        std::fs::write(&real_noramim, raw_noramim).unwrap();

        assert_eq!(
            resolve_noramim_path_with_roots(&vs_usr_all, std::slice::from_ref(&pf86), None),
            Some(real_noramim.clone())
        );
        assert_eq!(
            resolve_noramim_path_with_roots(&vs_usr_all, &[], Some(root.path())),
            Some(real_noramim)
        );

        // 2. End-to-end `import_from_playonline` via `drive_c` VirtualStore split (no sibling `noramim.bin`).
        let wine_real = root.join("pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        let wine_vs = root.join("pfx/drive_c/users/alice/AppData/Local/VirtualStore/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        std::fs::create_dir_all(&wine_real).unwrap();
        std::fs::create_dir_all(&wine_vs).unwrap();
        std::fs::write(wine_real.join("noramim.bin"), raw_noramim).unwrap();
        let vs_login = wine_vs.join("login_w.bin");
        std::fs::write(&vs_login, &file_bytes).unwrap();

        let bundle = import_from_playonline(&vs_login, Region::Us, None).unwrap();
        assert_eq!(bundle.accounts.len(), 1);
        assert_eq!(bundle.accounts[0].profile.pol_id, "WXYZ5678");
        assert_eq!(bundle.accounts[0].profile.name, "MirrorHero");
        assert_eq!(bundle.accounts[0].credentials.se_id, "mirror_se");
    }

    #[test]
    fn login_w_respects_has_se_id_flag_and_handles_missing_or_cleared_se_id() {
        fn put_u32(b: &mut [u8], off: usize, v: u32) {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn enc_field(plain: &[u8]) -> Vec<u8> {
            plain
                .iter()
                .rev()
                .enumerate()
                .map(|(i, &b)| (b ^ if i % 2 == 1 { 0xFF } else { 0 }).rotate_left((i % 8) as u32))
                .collect()
        }
        fn make_rec(
            id: &[u8; 8],
            label: &[u8],
            se_bytes: Option<&[u8]>,
            has_se_id: u8,
            prev: i32,
            next: i32,
        ) -> Vec<u8> {
            let mut rec = vec![0u8; RECORD];
            put_u32(&mut rec, 0, prev as u32);
            put_u32(&mut rec, 4, next as u32);
            rec[8..16].copy_from_slice(&enc_field(id));
            let enc_label = enc_field(label);
            rec[0x38..0x38 + enc_label.len()].copy_from_slice(&enc_label);
            rec[0x4D] = enc_label.len() as u8;
            if let Some(se) = se_bytes {
                let enc_se = enc_field(se);
                rec[0x5358..0x5358 + enc_se.len()].copy_from_slice(&enc_se);
                rec[0x5369] = enc_se.len() as u8;
            }
            rec[0x536A] = has_se_id;
            let sum: u32 = rec.iter().map(|&b| u32::from(b)).sum();
            put_u32(&mut rec, CHECKSUM, sum);
            rec
        }

        let guest = make_rec(b"\0\0\0\0\0\0\0\0", b"Guest\0", None, 0, -1, 1);
        // Slot 1: no SE ID linked (`rec[0x536A] == 0, rec[0x5369] == 0`).
        let no_se = make_rec(b"AAAA1111", b"NoSeBox\0", None, 0, 0, 2);
        // Slot 2: cleared SE ID (`rec[0x536A] == 0`, stale bytes + non-zero len remain).
        let cleared_se = make_rec(b"BBBB2222", b"ClearedSe\0", Some(b"stale_id\0"), 0, 1, 3);
        // Slot 3: active SE ID (`rec[0x536A] == 1, rec[0x5369] > 0`).
        let active_se = make_rec(b"CCCC3333", b"ActiveSe\0", Some(b"real_se\0"), 1, 2, -1);

        let mut hdr = vec![0u8; HEADER];
        hdr[..MAGIC.len()].copy_from_slice(MAGIC);
        put_u32(&mut hdr, 0x40, HEADER as u32);
        put_u32(&mut hdr, 0x44, RECORD as u32);
        put_u32(&mut hdr, 0x50, 4);
        put_u32(&mut hdr, 0x54, 0);
        put_u32(&mut hdr, 0x58, 3);
        put_u32(&mut hdr, 0x5C, (-1i32) as u32);
        put_u32(&mut hdr, 0x60, 4);
        put_u32(&mut hdr, 0x4C, u32::MAX);

        let mut file_bytes = hdr.clone();
        let mut total_sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        const LEGACY_KEY: [u8; 8] = 0x8324_A3D9_4FF1_377Bu64.to_le_bytes();
        for mut r in [guest, no_se, cleared_se, active_se] {
            let r_sum: u32 = r.iter().map(|&b| u32::from(b)).sum();
            total_sum = total_sum.wrapping_add(r_sum);
            for (i, b) in r.iter_mut().enumerate() {
                *b = (*b ^ LEGACY_KEY[i % 8]).wrapping_add(LEGACY_KEY[i % 8] ^ i as u8);
            }
            file_bytes.extend_from_slice(&r);
        }
        put_u32(&mut file_bytes, 0x48, total_sum);
        put_u32(&mut file_bytes, 0x4C, !total_sum);

        let members = parse_login_w(&file_bytes, None, &[]).unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].pol_id, "AAAA1111");
        assert_eq!(members[0].se_id, "");
        assert_eq!(members[1].pol_id, "BBBB2222");
        assert_eq!(
            members[1].se_id, "",
            "stale SE ID bytes must be ignored when has_se_id == 0"
        );
        assert_eq!(members[2].pol_id, "CCCC3333");
        assert_eq!(members[2].se_id, "real_se");
    }

    #[cfg(not(windows))]
    #[test]
    fn resolve_password_keys_handles_non_utf8_bytes_in_wine_system_reg() {
        fn unrotate_path_words(bytes: &mut [u8]) {
            let last = word(bytes, 255 * 4);
            for i in (0..256).rev() {
                let prev = if i == 0 { last } else { word(bytes, (i - 1) * 4) };
                let val = (word(bytes, i * 4) >> 1) | (prev << 31);
                bytes[i * 4..i * 4 + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
        fn encode_sps000(win_path: &str) -> Vec<u8> {
            let mut payload = vec![0u8; 1024];
            for (i, u) in win_path.encode_utf16().enumerate() {
                payload[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            let mut checksum = KEY_SEED;
            let mut fb = [0u32; 64];
            for i in 0..256 {
                let val = word(&payload, i * 4);
                checksum = checksum.wrapping_add(val);
                let swapped =
                    ((val >> 4) & 0x00F0_00F0) | ((val & 0x00F0_00F0) << 4) | (val & 0xF00F_F00F);
                let enc = swapped ^ fb[i % 64];
                fb[(i + 1) % 64] ^= enc;
                payload[i * 4..i * 4 + 4].copy_from_slice(&enc.to_le_bytes());
            }
            unrotate_path_words(&mut payload);
            unrotate_path_words(&mut payload);

            let mut decoded = vec![0u8; KEY_PATH_BYTES];
            decoded[0..4].copy_from_slice(&checksum.to_le_bytes());
            for i in 0..512usize {
                let bit = i * 9;
                let off = 0x104 + bit / 8;
                let shift = 7 - (bit % 8);
                let pair = u16::from_be_bytes([decoded[off], decoded[off + 1]]) | ((i as u16) << shift);
                decoded[off..off + 2].copy_from_slice(&pair.to_be_bytes());
            }
            decoded[0x344..].copy_from_slice(&payload);

            let (mut seed, mut feedback) = (KEY_SEED, KEY_SEED);
            for offset in (0..KEY_PATH_BYTES).step_by(4) {
                let plain = word(&decoded, offset);
                let enc = plain ^ feedback;
                decoded[offset..offset + 4].copy_from_slice(&enc.to_le_bytes());
                feedback ^= enc.wrapping_add(seed);
                seed = seed.rotate_right(1);
            }
            decoded
        }

        let root = TestDir::new("pol-sysreg-nonutf8");
        let pfx = root.join("pfx");
        let drive_c = pfx.join("drive_c");
        let usr_all =
            drive_c.join("Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer/usr/all");
        let key_dir = drive_c.join("users/hero/AppData/Local");
        std::fs::create_dir_all(&usr_all).unwrap();
        std::fs::create_dir_all(&key_dir).unwrap();
        let login_w = usr_all.join("login_w.bin");
        std::fs::write(&login_w, b"stub").unwrap();

        let pw_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let win_path = r"C:\users\hero\AppData\Local\polkey.dat";
        let initial = win_path.encode_utf16().fold(KEY_SEED, |s, u| {
            s.rotate_left(1).wrapping_add(u32::from(u))
        });
        let mut raw15 = [0u8; 15];
        let ksum = initial.wrapping_add(pw_key.iter().map(|&b| u32::from(b)).sum::<u32>()) as u16;
        raw15[0..2].copy_from_slice(&ksum.to_le_bytes());
        raw15[2..4].copy_from_slice(&8u16.to_le_bytes());
        let mut seed = initial;
        for i in 0..8 {
            raw15[i + 4] = pw_key[i] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        for i in 12..15 {
            raw15[i] = raw15[i - 1] ^ seed as u8;
            seed = seed.rotate_left(1).wrapping_add(8);
        }
        let mut enc26 = Vec::with_capacity(26);
        for chunk in raw15.as_chunks::<5>().0 {
            let mut val = 0u64;
            for &b in chunk {
                val = (val << 8) | u64::from(b);
            }
            for shift in (0..8).rev() {
                enc26.push(KEY_ALPHABET[((val >> (shift * 5)) & 31) as usize]);
            }
        }
        enc26.extend_from_slice(b"\r\n");
        std::fs::write(key_dir.join("polkey.dat"), &enc26).unwrap();

        let sps_blob = encode_sps000(win_path);
        assert_eq!(decode_sps000_key_path(&sps_blob).as_deref(), Some(win_path));
        let hex_csv: Vec<String> = sps_blob.iter().map(|b| format!("{b:02x}")).collect();
        let mut reg_bytes = Vec::new();
        reg_bytes.extend_from_slice(b"WINE REGISTRY Version 2\n[Software\\\\Dummy]\n\"NonUtf8\"=\"");
        reg_bytes.extend_from_slice(&[0x83, 0x95, 0xFF, 0xFE]);
        reg_bytes.extend_from_slice(
            b"\"\n\n[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\SquareEnix\\\\PlayOnlineViewer]\n\"SPS000\"=hex:",
        );
        reg_bytes.extend_from_slice(hex_csv.join(",").as_bytes());
        reg_bytes.push(b'\n');
        std::fs::write(pfx.join("system.reg"), &reg_bytes).unwrap();

        let keys = resolve_password_keys(&login_w, Region::Us);
        assert_eq!(keys, vec![pw_key]);
    }
