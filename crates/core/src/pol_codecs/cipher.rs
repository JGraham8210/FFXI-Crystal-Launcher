//! PlayOnline `PolFileCipher` (`patch.ver`, `env.dat`, `sqpolcts.bin`), `Interface` registry
//! lookup, obfuscated PNG decoder, and portrait sheet discovery.

use crate::util::join_case_insensitive;
use crystal_ipc::Region;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

fn join_rel_case_insensitive(base: &Path, parts: &[&str]) -> PathBuf {
    let mut cur = base.to_path_buf();
    for part in parts {
        cur = join_case_insensitive(&cur, OsStr::new(part));
    }
    cur
}

/// PlayOnline 8-byte block file cipher with 256-byte expanded schedule and trailer checksum.
pub struct PolFileCipher {
    ctx: [u8; 256],
}

impl PolFileCipher {
    pub fn new(key: [u8; 8]) -> Self {
        let mut ctx = [0u8; 256];
        let k0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let k1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        ctx[0..4].copy_from_slice(&k1.rotate_right(16).to_le_bytes());
        ctx[4..8].copy_from_slice(&k0.rotate_left(8).to_le_bytes());
        ctx[0] = ctx[0].wrapping_add(0x45);
        for i in 1..8 {
            let prev = ctx[i - 1];
            let b = ctx[i].wrapping_add(prev).wrapping_sub(0x2C);
            ctx[i] = b ^ (prev.wrapping_shl(2)) ^ 0x45;
        }
        for i in 0..31 {
            let off = i * 8;
            let prev = u64::from_le_bytes([
                ctx[off],
                ctx[off + 1],
                ctx[off + 2],
                ctx[off + 3],
                ctx[off + 4],
                ctx[off + 5],
                ctx[off + 6],
                ctx[off + 7],
            ]);
            ctx[off + 8..off + 16].copy_from_slice(&prev.wrapping_mul(5).to_le_bytes());
        }
        Self { ctx }
    }

    #[inline]
    fn byte_layer_add(&self, block_off: usize) -> u8 {
        let mut sum: i32 = 0;
        for j in 0..8 {
            sum += 0x78 - self.ctx[block_off + j] as i32;
        }
        sum as u8
    }

    #[inline]
    fn counter_mix(counter: u32) -> u64 {
        let c = counter as u64;
        let mut t = c;
        for _ in 0..3 {
            t = (t << 10) | c;
        }
        t.wrapping_add(0xA165_2347)
    }

    #[inline]
    fn ctx_u64(&self, b: usize) -> u64 {
        u64::from_le_bytes([
            self.ctx[b],
            self.ctx[b + 1],
            self.ctx[b + 2],
            self.ctx[b + 3],
            self.ctx[b + 4],
            self.ctx[b + 5],
            self.ctx[b + 6],
            self.ctx[b + 7],
        ])
    }

    fn decrypt_block(&self, src: &[u8; 8], dst: &mut [u8; 8], counter: u32) {
        let b = (((counter >> 3) & 0x1F) as usize) * 8;
        let add = self.byte_layer_add(b);
        let mut prev = ((counter >> 3) as u8) ^ 0x45;
        let mut tmp = [0u8; 8];
        for i in 0..8 {
            tmp[i] = (src[i] ^ prev).wrapping_add(add);
            prev = src[i];
        }
        let k = self.ctx_u64(b);
        let x = u64::from_le_bytes(tmp).wrapping_sub(k) ^ Self::counter_mix(counter) ^ k;
        dst[0..4].copy_from_slice(&((x >> 32) as u32).to_le_bytes());
        dst[4..8].copy_from_slice(&(x as u32).to_le_bytes());
    }

    fn encrypt_block(&self, src: &[u8; 8], dst: &mut [u8; 8], counter: u32) {
        let b = (((counter >> 3) & 0x1F) as usize) * 8;
        let k = self.ctx_u64(b);
        let hi = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as u64;
        let lo = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as u64;
        let x = (hi << 32) | lo;
        let tmp = (x ^ k ^ Self::counter_mix(counter))
            .wrapping_add(k)
            .to_le_bytes();
        let add = self.byte_layer_add(b);
        let mut prev = ((counter >> 3) as u8) ^ 0x45;
        for i in 0..8 {
            dst[i] = tmp[i].wrapping_sub(add) ^ prev;
            prev = dst[i];
        }
    }

    /// Decrypt an encrypted PlayOnline file blob, verifying the trailing plaintext checksum.
    pub fn decrypt(&self, blob: &[u8]) -> Option<(Vec<u8>, u32)> {
        if blob.len() < 16 || !blob.len().is_multiple_of(8) {
            return None;
        }
        let data_len = blob.len() - 8;
        let mut out = vec![0u8; data_len];
        let mut checksum = 0u32;
        for off in (0..data_len).step_by(8) {
            let src: &[u8; 8] = blob[off..off + 8].try_into().ok()?;
            let dst: &mut [u8; 8] = (&mut out[off..off + 8]).try_into().ok()?;
            self.decrypt_block(src, dst, off as u32);
            checksum = checksum.wrapping_add(dst[0] as u32 + dst[4] as u32);
        }
        let trailer_src: &[u8; 8] = blob[data_len..].try_into().ok()?;
        let mut trailer = [0u8; 8];
        self.decrypt_block(trailer_src, &mut trailer, data_len as u32);
        let expected_sum = u32::from_le_bytes(trailer[4..8].try_into().ok()?);
        if expected_sum != checksum {
            return None;
        }
        let value = u32::from_le_bytes(trailer[0..4].try_into().ok()?);
        Some((out, value))
    }

    /// Encrypt an 8-byte-aligned plaintext buffer with a trailer value and computed checksum.
    pub fn encrypt(&self, plain: &[u8], trailer_value: u32) -> Vec<u8> {
        let aligned = plain.len().div_ceil(8) * 8;
        let mut padded = vec![0u8; aligned];
        padded[..plain.len()].copy_from_slice(plain);
        let mut out = vec![0u8; aligned + 8];
        let mut checksum = 0u32;
        for (idx, (src, dst)) in padded
            .as_chunks::<8>()
            .0
            .iter()
            .zip(out[..aligned].as_chunks_mut::<8>().0.iter_mut())
            .enumerate()
        {
            checksum = checksum.wrapping_add(src[0] as u32 + src[4] as u32);
            self.encrypt_block(src, dst, (idx * 8) as u32);
        }
        let mut trailer = [0u8; 8];
        trailer[0..4].copy_from_slice(&trailer_value.to_le_bytes());
        trailer[4..8].copy_from_slice(&checksum.to_le_bytes());
        let mut enc_trailer = [0u8; 8];
        self.encrypt_block(&trailer, &mut enc_trailer, aligned as u32);
        out[aligned..aligned + 8].copy_from_slice(&enc_trailer);
        out
    }
}

/// Derive the 8-byte `patch.ver` encryption key from a product ID (`1` or `1000`) and its
/// optional `HKLM\SOFTWARE\PlayOnline[US|EU]\Interface\{0001|1000}` string value.
pub fn patch_ver_key(product_id: u32, interface_value: Option<&str>) -> [u8; 8] {
    let mut fold = [0u8; 8];
    if let Some(val) = interface_value {
        for (i, &b) in val.as_bytes().iter().enumerate() {
            fold[i % 8] = fold[i % 8].wrapping_add(b);
        }
    }
    let combined = u64::from_le_bytes(fold).wrapping_add(product_id as u64);
    combined.to_le_bytes()
}

/// Decode an encrypted PlayOnline `patch.ver` blob (`0x118` plaintext + 8-byte trailer = 288 bytes).
pub fn decode_patch_ver(blob: &[u8], key: [u8; 8]) -> Option<String> {
    const TEXT_OFF: usize = 24;
    const TEXT_LEN: usize = 0x100;
    const PLAIN_LEN: usize = TEXT_OFF + TEXT_LEN;
    let (data, _) = PolFileCipher::new(key).decrypt(blob)?;
    if data.len() < PLAIN_LEN {
        return None;
    }
    let slice = &data[TEXT_OFF..PLAIN_LEN];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(slice[..end].iter().map(|&b| b as char).collect())
}

/// Encode a version string (e.g. `30261102_0`) into an encrypted 288-byte PlayOnline `patch.ver`.
pub fn encode_patch_ver(version: &str, key: [u8; 8]) -> io::Result<Vec<u8>> {
    const TEXT_OFF: usize = 24;
    const TEXT_LEN: usize = 0x100;
    const PLAIN_LEN: usize = TEXT_OFF + TEXT_LEN;
    let raw: Vec<u8> = version.chars().map(|c| c as u8).collect();
    if raw.len() >= TEXT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "patch.ver version string exceeds 255 bytes",
        ));
    }
    let mut plain = [0u8; PLAIN_LEN];
    plain[TEXT_OFF..TEXT_OFF + raw.len()].copy_from_slice(&raw);
    Ok(PolFileCipher::new(key).encrypt(&plain, PLAIN_LEN as u32))
}

/// Read an encrypted `env.dat` (`EU/env.dat` preferred, else `data/utf/env.dat`) value by key name.
pub fn read_pol_env_value(pol_dir: &Path, key_name: &str) -> Option<String> {
    let candidates = [
        join_rel_case_insensitive(pol_dir, &["EU", "env.dat"]),
        join_rel_case_insensitive(pol_dir, &["data", "utf", "env.dat"]),
    ];
    let path = candidates.into_iter().find(|p| p.is_file())?;
    read_pol_env_value_from_file(&path, key_name)
}

/// Read a single `NAME,value` entry from an encrypted PlayOnline `env.dat` file on disk.
pub fn read_pol_env_value_from_file(path: &Path, key_name: &str) -> Option<String> {
    const ENV_KEY: [u8; 8] = [0xfd, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97];
    let blob = std::fs::read(path).ok()?;
    let (data, _) = PolFileCipher::new(ENV_KEY).decrypt(&blob)?;
    let text: String = data
        .into_iter()
        .take_while(|&b| b != 0)
        .map(|b| b as char)
        .collect();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(key_name)
            && let Some(val) = rest.strip_prefix(',')
        {
            return Some(val.to_string());
        }
    }
    None
}

/// Read the installed PlayOnline territory region from `env.dat` (`POL_UCS_AREA_KBN`: 00=JP, 01=US, 02=EU).
pub fn read_pol_env_region(pol_dir: &Path) -> Option<Region> {
    match read_pol_env_value(pol_dir, "POL_UCS_AREA_KBN")?.trim() {
        "00" => Some(Region::Jp),
        "01" => Some(Region::Us),
        "02" => Some(Region::Eu),
        _ => None,
    }
}

/// Read the wire stream tag (`"W20"` or `"W2U"`) declared for `product_id` in `data/doc/sqpolcts.bin`.
pub fn read_pol_contents_wire_tag(pol_dir: &Path, product_id: u32) -> Option<&'static str> {
    const REC_SIZE: usize = 0x124;
    let path = join_rel_case_insensitive(pol_dir, &["data", "doc", "sqpolcts.bin"]);
    let blob = std::fs::read(path).ok()?;
    let (data, _) = PolFileCipher::new([0u8; 8]).decrypt(&blob)?;
    if data.len() < 8 {
        return None;
    }
    let count = i32::from_le_bytes(data[4..8].try_into().ok()?);
    if count < 0 || 8usize.saturating_add((count as usize).saturating_mul(REC_SIZE)) > data.len() {
        return None;
    }
    for i in 0..count as usize {
        let rec = &data[8 + i * REC_SIZE..8 + (i + 1) * REC_SIZE];
        let id = u32::from_le_bytes(rec[0..4].try_into().ok()?);
        if id == product_id {
            return match rec[0x120] {
                0 => Some("W20"),
                1 => Some("W2U"),
                _ => None,
            };
        }
    }
    None
}

// Cross-platform `Interface\{0001|1000}` registry lookup

/// Read PlayOnline's `Interface\{product_id:04}` registry seed used to key `patch.ver`.
///
/// - **Windows:** Queries 32-bit `HKLM\SOFTWARE\PlayOnline[US|EU]\Interface` read-only.
/// - **Linux / SteamOS:** Parses `<wine_prefix>/system.reg` (or `<wine_prefix>/pfx/system.reg`)
///   directly without spawning Wine.
pub fn read_interface_value(
    region: Region,
    product_id: u32,
    wine_prefix: Option<&str>,
    install_dir_hint: Option<&Path>,
) -> Option<String> {
    let val_name = format!("{product_id:04}");

    #[cfg(target_os = "windows")]
    {
        let _ = (wine_prefix, install_dir_hint);
        let subkey = format!("{}\\Interface", region.reg_root());
        crate::winreg::read_hklm_string(&subkey, &val_name, true)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let reg_path = crate::winreg::locate_wine_system_reg(wine_prefix, install_dir_hint)?;
        parse_wine_system_reg_interface(&reg_path, region, &val_name)
    }
}

/// Parse a Wine `system.reg` file for `[Software\\Wow6432Node\\PlayOnline[US|EU]\\Interface]`
/// (or non-Wow6432Node fallback) and extract `"0001"` / `"1000"`.
#[cfg(any(not(target_os = "windows"), test))]
pub fn parse_wine_system_reg_interface(
    reg_path: &Path,
    region: Region,
    val_name: &str,
) -> Option<String> {
    let hive = match region {
        Region::Jp => "PlayOnline",
        Region::Us => "PlayOnlineUS",
        Region::Eu => "PlayOnlineEU",
    };
    crate::winreg::read_wine_reg_string(reg_path, &[hive, "Interface"], val_name)
}

/// Decode a PlayOnline obfuscated `.png` file (`app.dll!sub_102FB2A4`: LCG XOR seeded from
/// `buf[0..4] - "\x89PNG"` with multiplier `1664525`). Returns plain PNG bytes untouched.
pub fn decode_pol_png(data: &[u8]) -> Vec<u8> {
    let mut buf = data.to_vec();
    const MAGIC: [u8; 4] = [0x89, b'P', b'N', b'G'];
    if buf.len() < 5 || buf[..4] == MAGIC {
        return buf;
    }
    let seed = [
        buf[0].wrapping_sub(MAGIC[0]),
        buf[1].wrapping_sub(MAGIC[1]),
        buf[2].wrapping_sub(MAGIC[2]),
        buf[3].wrapping_sub(MAGIC[3]),
    ];
    let mut state = u32::from_le_bytes(seed);
    buf[..4].copy_from_slice(&MAGIC);
    let mut i = 4usize;
    while i + 1 < buf.len() {
        buf[i] ^= ((state >> 16) & 0xFF) as u8;
        buf[i + 1] ^= ((state >> 24) & 0xFF) as u8;
        state = state.wrapping_mul(1_664_525);
        i += 2;
    }
    if i < buf.len() {
        buf[i] ^= ((state >> 16) & 0xFF) as u8;
    }
    buf
}

/// Locate PlayOnline Viewer's `data/icon/download` portrait directory across configured installs.
pub fn discover_pol_portrait_dir(pol_dirs: &[&str]) -> Option<PathBuf> {
    for raw in pol_dirs {
        let base = Path::new(raw);
        for rel in ["data/icon/download", "viewer/data/icon/download"] {
            let cand = base.join(rel);
            if cand.is_dir() {
                return Some(cand);
            }
        }
    }
    None
}

/// List sorted PlayOnline portrait sheet stems (`"hnf031"`, `"hnf032"`, ...) in `dir`.
pub fn list_pol_portrait_sheets(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut sheets: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            (lower.starts_with("hnf") && lower.ends_with(".png"))
                .then(|| name[..name.len() - 4].to_string())
        })
        .collect();
    sheets.sort();
    // Place `hnf031`+ (FFXI character faces) before `hnf000` (single default icon).
    if let Some(pos) = sheets.iter().position(|s| s.eq_ignore_ascii_case("hnf000")) {
        let z = sheets.remove(pos);
        sheets.push(z);
    }
    sheets
}
