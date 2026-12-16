use super::*;
use crate::util::TestDir;
use crystal_ipc::Region;
use std::io::Cursor;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn md5_matches_rfc1321_vectors() {
    assert_eq!(hex(&md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex(&md5_digest(b"a")), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(hex(&md5_digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        hex(&md5_digest(b"message digest")),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
    assert_eq!(
        hex(&md5_digest(b"abcdefghijklmnopqrstuvwxyz")),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
    let mut h = Md5Hasher::new();
    for chunk in b"The quick brown fox jumps over the lazy dog".chunks(7) {
        h.update(chunk);
    }
    assert_eq!(hex(&h.finalize()), "9e107d9d372bb6826bd81d3542a419d6");
}

#[test]
fn zlib_inflates_stored_fixed_and_dynamic_and_rejects_bad_adler() {
    let cancel = AtomicBool::new(false);

    let plain = b"Hello, Vana'diel!";
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in plain {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;
    let mut stored = vec![0x78, 0x01, 0x01];
    let len = plain.len() as u16;
    stored.extend_from_slice(&len.to_le_bytes());
    stored.extend_from_slice(&(!len).to_le_bytes());
    stored.extend_from_slice(plain);
    stored.extend_from_slice(&adler.to_be_bytes());

    let mut out = Vec::new();
    let n = inflate_zlib(Cursor::new(&stored), &mut out, 1024, &cancel).unwrap();
    assert_eq!(n, plain.len() as u64);
    assert_eq!(out, plain);

    let mut bad = stored.clone();
    *bad.last_mut().unwrap() ^= 0xFF;
    let mut out_bad = Vec::new();
    assert!(inflate_zlib(Cursor::new(&bad), &mut out_bad, 1024, &cancel).is_err());

    let fixed_zlib: &[u8] = &[
        0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x90, 0x00, 0x3a, 0x2e,
        0x06, 0x7d,
    ];
    let mut out2 = Vec::new();
    inflate_zlib(Cursor::new(fixed_zlib), &mut out2, 1024, &cancel).unwrap();
    assert_eq!(out2, b"hello hello hello");

    let mut dyn_bits = Vec::<u8>::new();
    let push_lsb = |bits: &mut Vec<u8>, val: u32, count: u32| {
        for i in 0..count {
            bits.push(((val >> i) & 1) as u8);
        }
    };
    push_lsb(&mut dyn_bits, 1, 1);
    push_lsb(&mut dyn_bits, 2, 2);
    push_lsb(&mut dyn_bits, 0, 5);
    push_lsb(&mut dyn_bits, 0, 5);
    push_lsb(&mut dyn_bits, 14, 4);
    for idx in 0..18 {
        push_lsb(&mut dyn_bits, if idx == 2 || idx == 17 { 1 } else { 0 }, 3);
    }
    push_lsb(&mut dyn_bits, 1, 1);
    push_lsb(&mut dyn_bits, 54, 7);
    push_lsb(&mut dyn_bits, 0, 1);
    push_lsb(&mut dyn_bits, 1, 1);
    push_lsb(&mut dyn_bits, 127, 7);
    push_lsb(&mut dyn_bits, 1, 1);
    push_lsb(&mut dyn_bits, 41, 7);
    push_lsb(&mut dyn_bits, 0, 1);
    push_lsb(&mut dyn_bits, 0, 1);
    for _ in 0..4 {
        push_lsb(&mut dyn_bits, 0, 1);
    }
    push_lsb(&mut dyn_bits, 1, 1);
    let mut dyn_zlib = vec![0x78, 0x01];
    for chunk in dyn_bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &b) in chunk.iter().enumerate() {
            byte |= b << i;
        }
        dyn_zlib.push(byte);
    }
    dyn_zlib.extend_from_slice(&0x028e_0105u32.to_be_bytes());
    let mut out3 = Vec::new();
    let n3 = inflate_zlib(Cursor::new(&dyn_zlib), &mut out3, 1024, &cancel).unwrap();
    assert_eq!(n3, 4);
    assert_eq!(out3, b"AAAA");
}

#[test]
fn pol_lzss_and_olc_delta_decode_accurately() {
    let cancel = AtomicBool::new(false);
    let mut bits = Vec::<u8>::new();
    let push = |bits: &mut Vec<u8>, val: u32, count: u32| {
        for i in 0..count {
            bits.push(((val >> i) & 1) as u8);
        }
    };
    push(&mut bits, 0, 1);
    push(&mut bits, b'A' as u32, 8);
    push(&mut bits, 0, 1);
    push(&mut bits, b'B' as u32, 8);
    push(&mut bits, 1, 1);
    push(&mut bits, 2, 16);
    push(&mut bits, 4, 8);

    let mut packed = (bits.len() as u32).to_le_bytes().to_vec();
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &b) in chunk.iter().enumerate() {
            byte |= b << i;
        }
        packed.push(byte);
    }

    let mut out = Vec::new();
    let n = decode_lzss(Cursor::new(&packed), &mut out, 64, &cancel).unwrap();
    assert_eq!(n, 6);
    assert_eq!(out, b"ABABAB");

    let dir = TestDir::new("pol-olc");
    let base_p = dir.join("base.bin");
    let delta_p = dir.join("delta.olc");
    let out_p = dir.join("out.bin");
    std::fs::write(&base_p, b"0123456789ABCDEF").unwrap();

    let mut dbits = Vec::<u8>::new();
    push(&mut dbits, 1, 1);
    push(&mut dbits, 1, 1);
    push(&mut dbits, 2u16 as u32, 16);
    push(&mut dbits, 4, 8);
    push(&mut dbits, 0, 1);
    push(&mut dbits, b'-' as u32, 8);
    push(&mut dbits, 1, 1);
    push(&mut dbits, 0, 1);
    push(&mut dbits, 5, 16);
    push(&mut dbits, 4, 8);

    let mut dpacked = (dbits.len() as u32).to_le_bytes().to_vec();
    for chunk in dbits.chunks(8) {
        let mut byte = 0u8;
        for (i, &b) in chunk.iter().enumerate() {
            byte |= b << i;
        }
        dpacked.push(byte);
    }
    std::fs::write(&delta_p, &dpacked).unwrap();

    let (dn, _, _) =
        apply_olc_with_metrics(std::fs::File::open(&delta_p).unwrap(), &base_p, &out_p, 64, &cancel)
            .unwrap();
    assert_eq!(dn, 9);
    assert_eq!(std::fs::read(&out_p).unwrap(), b"2345-2345");

    let wire_stored = dir.join("wire_stored.slc");
    let wire_out = dir.join("wire_out.bin");
    let mut raw = vec![1u8];
    raw.extend_from_slice(b"CrystalWirePayload");
    std::fs::write(&wire_stored, &raw).unwrap();
    let (wn, _, _) = decode_slc_wire_with_metrics(
        std::fs::File::open(&wire_stored).unwrap(),
        &wire_out,
        64,
        &cancel,
    )
    .unwrap();
    assert_eq!(wn, 18);
    assert_eq!(std::fs::read(&wire_out).unwrap(), b"CrystalWirePayload");
}

#[test]
fn pol_file_cipher_and_patch_ver_round_trip() {
    let key = patch_ver_key(1, Some("POL_FFXI_SEED"));
    let blob = encode_patch_ver("30261102_0", key).unwrap();
    assert_eq!(blob.len(), 0x120);
    assert_eq!(decode_patch_ver(&blob, key).as_deref(), Some("30261102_0"));
    let wrong_key = patch_ver_key(1, Some("WRONG"));
    assert_eq!(decode_patch_ver(&blob, wrong_key), None);
}

#[test]
fn parses_wine_system_reg_interface_value() {
    let dir = TestDir::new("pol-reg");
    let reg = dir.join("system.reg");
    std::fs::write(
        &reg,
        "WINE REGISTRY Version 2\n\n\
         [Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\Interface] 1795031686\n\
         \"0001\"=\"1027DC46\"\n\
         \"1000\"=\"ABCD9999\"\n",
    )
    .unwrap();
    assert_eq!(
        parse_wine_system_reg_interface(&reg, Region::Us, "0001").as_deref(),
        Some("1027DC46")
    );
    assert_eq!(
        parse_wine_system_reg_interface(&reg, Region::Us, "1000").as_deref(),
        Some("ABCD9999")
    );
}

#[test]
fn pol_png_decoder_round_trips_and_preserves_plain_png() {
    let plain = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRhello-world!";
    assert_eq!(decode_pol_png(plain), plain);

    let seed: u32 = 0x1234_5678;
    let sb = seed.to_le_bytes();
    let mut enc = plain.to_vec();
    for i in 0..4 {
        enc[i] = enc[i].wrapping_add(sb[i]);
    }
    let mut state = seed;
    let mut i = 4;
    while i + 1 < enc.len() {
        enc[i] ^= ((state >> 16) & 0xFF) as u8;
        enc[i + 1] ^= ((state >> 24) & 0xFF) as u8;
        state = state.wrapping_mul(1_664_525);
        i += 2;
    }
    if i < enc.len() {
        enc[i] ^= ((state >> 16) & 0xFF) as u8;
    }
    assert_ne!(enc, plain);
    assert_eq!(decode_pol_png(&enc), plain);
}

#[test]
fn env_dat_and_sqpolcts_resolve_case_insensitively() {
    let dir = TestDir::new("pol-case-env");
    let env_dir = dir.join("DATA/UTF");
    let doc_dir = dir.join("DATA/DOC");
    std::fs::create_dir_all(&env_dir).unwrap();
    std::fs::create_dir_all(&doc_dir).unwrap();

    const ENV_KEY: [u8; 8] = [0xfd, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97];
    let env_blob = PolFileCipher::new(ENV_KEY).encrypt(b"POL_UCS_AREA_KBN,01\r\n\0", 22);
    std::fs::write(env_dir.join("ENV.DAT"), env_blob).unwrap();
    assert_eq!(read_pol_env_region(dir.path()), Some(Region::Us));

    let mut cts = vec![0u8; 8 + 0x124];
    cts[4..8].copy_from_slice(&1i32.to_le_bytes());
    cts[8..12].copy_from_slice(&1000u32.to_le_bytes());
    cts[8 + 0x120] = 1; // W2U
    let cts_blob = PolFileCipher::new([0u8; 8]).encrypt(&cts, cts.len() as u32);
    std::fs::write(doc_dir.join("SQPOLCTS.BIN"), cts_blob).unwrap();
    assert_eq!(read_pol_contents_wire_tag(dir.path(), 1000), Some("W2U"));
}
