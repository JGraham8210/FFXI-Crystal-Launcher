use crate::types::zeroize_byte_slice;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::{self, Read, Write};
use thiserror::Error;

/// Environment variable carrying the loopback IPC socket address (`127.0.0.1:<port>`).
pub const ENV_IPC_ADDR: &str = "CRYSTAL_IPC_ADDR";
/// Environment variable carrying the 64-hex-char (256-bit) per-spawn authentication nonce.
pub const ENV_IPC_TOKEN: &str = "CRYSTAL_IPC_TOKEN";

/// Wire magic prefix (`CRYS` + version `2` mutual HMAC-SHA256 challenge-response).
const HANDSHAKE_MAGIC: [u8; 5] = *b"CRYS\x02";
/// Maximum single frame size (4 MiB) to bound memory allocation.
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Initial serialization buffer capacity for `write_frame`: large enough for normal
/// credential-bearing frames (`LaunchSpec`, `SubmitDeferredSqexAuth`, `SubmitOtp`) to serialize
/// in a single allocation without reallocation.
const INITIAL_FRAME_BUF_CAP: usize = 4096;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("invalid handshake magic or version")]
    BadMagic,
    #[error("authentication token rejected")]
    Unauthorized,
    #[error("invalid hex token format")]
    InvalidTokenHex,
}

/// Volatile-zeroize the entire owned heap allocation of `buf` (including spare capacity)
/// before clearing its length so dead-store elimination never leaves credential fragments behind.
fn zeroize_vec_capacity(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    if cap > 0 {
        let ptr = buf.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies within `Vec`'s owned heap allocation.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
    }
    buf.clear();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    std::hint::black_box(buf);
}

/// RAII wrapper ensuring transient IPC JSON payload buffers (which may carry `RetailAuthSpec`
/// or `SubmitOtp`) are volatile-zeroized across their entire capacity on drop and before any growth.
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    /// Grow without letting `Vec::realloc` copy-and-free an unzeroized slab: allocate fresh
    /// backing storage, copy active bytes, volatile-zeroize the entire old slab, then swap.
    fn reserve_zeroizing(&mut self, additional: usize, max_cap: usize) {
        let needed = self.0.len().saturating_add(additional);
        if needed <= self.0.capacity() {
            return;
        }
        let new_cap = self
            .0
            .capacity()
            .saturating_mul(2)
            .max(needed)
            .min(max_cap)
            .max(needed);
        let mut next = Vec::with_capacity(new_cap);
        next.extend_from_slice(&self.0);
        zeroize_vec_capacity(&mut self.0);
        self.0 = next;
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        zeroize_vec_capacity(&mut self.0);
    }
}

/// Bounded `io::Write` sink backed by `ZeroizingBuf` for `serde_json::to_writer`.
struct FrameSerializeBuf {
    buf: ZeroizingBuf,
    max_len: usize,
    total_len: usize,
}

impl FrameSerializeBuf {
    fn new(initial_cap: usize, max_len: usize) -> Self {
        Self {
            buf: ZeroizingBuf::with_capacity(initial_cap.min(max_len)),
            max_len,
            total_len: 0,
        }
    }
}

impl Write for FrameSerializeBuf {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.total_len = self.total_len.saturating_add(src.len());
        if self.total_len <= self.max_len {
            self.buf.reserve_zeroizing(src.len(), self.max_len);
            self.buf.0.extend_from_slice(src);
        }
        Ok(src.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fill `buf` with cryptographically secure random bytes directly from the OS kernel CSPRNG
/// (`BCryptGenRandom` on Windows/Wine, `/dev/urandom` on Unix).
pub fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(io::Error::other(format!(
                    "BCryptGenRandom failed: NTSTATUS 0x{:08X}",
                    status as u32
                )));
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(buf)
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 / RFC 6234 SHA-256 hasher with Drop zeroization.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);

        zeroize_u32_slice(&mut w);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.h, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.h, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.h, &self.buf);

        let mut out = [0u8; 32];
        for (i, &word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_byte_slice(&mut self.buf);
        zeroize_u32_slice(&mut self.h);
    }
}

/// Streaming RFC 3174 SHA-1 hasher with Drop zeroization (shared by TOTP, POL auth, and legacy import).
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub const fn new() -> Self {
        Self {
            h: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        zeroize_u32_slice(&mut w);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.h, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.h, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.h, &self.buf);

        let mut out = [0u8; 20];
        for (i, &word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        zeroize_byte_slice(&mut self.buf);
        zeroize_u32_slice(&mut self.h);
    }
}

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
    0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
    0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
    0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
    0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
    0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
    0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
    0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
    0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

/// Streaming RFC 1321 MD5 hasher with volatile zeroization of internal buffers on drop
/// (used for PlayOnline `POLP` signatures, CAB `MsiFileHash` checks, and FFXI `IXFF`/LSB framing).
#[derive(Clone)]
pub struct Md5Hasher {
    state: [u32; 4],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Md5Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5Hasher {
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            total_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let mut block = self.buf;
                self.compress(&block);
                zeroize_byte_slice(&mut block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            self.compress(block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let zeros = [0u8; 64];
        let mut rem = pad;
        while rem > 0 {
            let n = rem.min(64);
            self.update(&zeros[..n]);
            rem -= n;
        }
        self.update(&bit_len.to_le_bytes());

        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*chunk);
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) & 15),
                32..=47 => (b ^ c ^ d, (3 * i + 5) & 15),
                _ => (c ^ (b | (!d)), (7 * i) & 15),
            };
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(MD5_K[i])
                    .wrapping_add(m[g])
                    .rotate_left(MD5_S[i]),
            );
            (a, d, c, b) = (d, c, b, next_b);
        }
        zeroize_u32_slice(&mut m);
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

impl Drop for Md5Hasher {
    fn drop(&mut self) {
        zeroize_byte_slice(&mut self.buf);
        zeroize_u32_slice(&mut self.state);
    }
}

/// One-shot RFC 1321 MD5 digest.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut h = Md5Hasher::new();
    h.update(data);
    h.finalize()
}

fn zeroize_u32_slice(words: &mut [u32]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid, uniquely borrowed `u32` reference.
        unsafe {
            std::ptr::write_volatile(word, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// RFC 2104 HMAC-SHA256 over `parts` keyed by a 32-byte token, volatile-zeroizing key pads.
pub(crate) fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let mac = outer.finalize();

    zeroize_byte_slice(&mut ipad);
    zeroize_byte_slice(&mut opad);
    zeroize_byte_slice(&mut inner_digest);
    mac
}

/// Encode arbitrary bytes as lowercase hexadecimal characters.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode an even-length ASCII hex string into raw bytes, returning `None` on invalid length/digits.
pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[h, l] in pairs {
        out.push((hex_nibble(h)? << 4) | hex_nibble(l)?);
    }
    Some(out)
}

/// Encode a 32-byte session token as 64 lowercase hex characters.
pub fn encode_token_hex(token: &[u8; 32]) -> String {
    hex_lower(token)
}

/// Decode a 64-char hex string into a 32-byte session token.
pub fn decode_token_hex(hex: &str) -> Result<[u8; 32], WireError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(WireError::InvalidTokenHex);
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(WireError::InvalidTokenHex)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(WireError::InvalidTokenHex)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time byte-slice comparison guarded with `black_box` to prevent short-circuiting.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Client side: mutual 256-bit HMAC-SHA256 challenge-response handshake.
///
/// Never transmits raw `token` or any token-derived bytes before verifying the server's MAC,
/// preventing untrusted loopback listeners (`reattach` impersonators) from harvesting tokens or
/// spoofing an authenticated `pol.exe` host.
pub fn write_client_handshake<S: Read + Write>(
    stream: &mut S,
    token: &[u8; 32],
) -> Result<(), WireError> {
    let mut client_nonce = [0u8; 32];
    fill_os_random(&mut client_nonce)?;

    let mut hello = [0u8; 37];
    hello[..5].copy_from_slice(&HANDSHAKE_MAGIC);
    hello[5..37].copy_from_slice(&client_nonce);
    stream.write_all(&hello)?;
    stream.flush()?;
    zeroize_byte_slice(&mut hello);

    // Server responds with `server_nonce (32B) || HMAC(token, "s2c" || client_nonce || server_nonce) (32B)`,
    // or a 1-byte `0x00` rejection on bad magic.
    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    let mut rest = [0u8; 63];
    if let Err(err) = stream.read_exact(&mut rest) {
        zeroize_byte_slice(&mut client_nonce);
        zeroize_byte_slice(&mut rest);
        if first[0] == 0
            && matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            )
        {
            return Err(WireError::BadMagic);
        }
        return Err(WireError::Io(err));
    }

    let mut server_nonce = [0u8; 32];
    server_nonce[0] = first[0];
    server_nonce[1..32].copy_from_slice(&rest[..31]);
    let mut got_s2c = [0u8; 32];
    got_s2c.copy_from_slice(&rest[31..63]);
    zeroize_byte_slice(&mut rest);

    let mut expected_s2c = hmac_sha256(token, &[b"s2c", &client_nonce, &server_nonce]);
    let server_ok = ct_eq(&got_s2c, &expected_s2c);
    zeroize_byte_slice(&mut got_s2c);
    zeroize_byte_slice(&mut expected_s2c);

    if !server_ok {
        // Send 32 random unauthenticated bytes (leaking zero bits of `token`) so the server
        // deterministically fails its MAC check with `WireError::Unauthorized` without race EOFs.
        let mut decoy = [0u8; 32];
        let _ = fill_os_random(&mut decoy);
        let _ = stream.write_all(&decoy);
        let _ = stream.flush();
        zeroize_byte_slice(&mut decoy);
        zeroize_byte_slice(&mut client_nonce);
        zeroize_byte_slice(&mut server_nonce);
        return Err(WireError::Unauthorized);
    }

    let mut c2s = hmac_sha256(token, &[b"c2s", &client_nonce, &server_nonce]);
    zeroize_byte_slice(&mut client_nonce);
    zeroize_byte_slice(&mut server_nonce);

    let write_res = stream.write_all(&c2s).and_then(|()| stream.flush());
    zeroize_byte_slice(&mut c2s);
    write_res?;

    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack)?;
    if ack[0] != 1 {
        return Err(WireError::Unauthorized);
    }
    Ok(())
}

/// Server side: mutual 256-bit HMAC-SHA256 challenge-response handshake.
pub fn accept_server_handshake<S: Read + Write>(
    stream: &mut S,
    expected_token: &[u8; 32],
) -> Result<(), WireError> {
    let mut hello = [0u8; 37];
    stream.read_exact(&mut hello)?;
    if hello[..5] != HANDSHAKE_MAGIC {
        zeroize_byte_slice(&mut hello);
        let _ = stream.write_all(&[0u8]);
        let _ = stream.flush();
        return Err(WireError::BadMagic);
    }

    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&hello[5..37]);
    zeroize_byte_slice(&mut hello);

    let mut server_nonce = [0u8; 32];
    fill_os_random(&mut server_nonce)?;

    let mut s2c = hmac_sha256(expected_token, &[b"s2c", &client_nonce, &server_nonce]);
    let mut challenge = [0u8; 64];
    challenge[..32].copy_from_slice(&server_nonce);
    challenge[32..64].copy_from_slice(&s2c);
    zeroize_byte_slice(&mut s2c);

    let write_res = stream.write_all(&challenge).and_then(|()| stream.flush());
    zeroize_byte_slice(&mut challenge);
    if let Err(err) = write_res {
        zeroize_byte_slice(&mut client_nonce);
        zeroize_byte_slice(&mut server_nonce);
        return Err(WireError::Io(err));
    }

    let mut got_c2s = [0u8; 32];
    if let Err(err) = stream.read_exact(&mut got_c2s) {
        zeroize_byte_slice(&mut got_c2s);
        zeroize_byte_slice(&mut client_nonce);
        zeroize_byte_slice(&mut server_nonce);
        if matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        ) {
            return Err(WireError::Unauthorized);
        }
        return Err(WireError::Io(err));
    }

    let mut expected_c2s = hmac_sha256(expected_token, &[b"c2s", &client_nonce, &server_nonce]);
    zeroize_byte_slice(&mut client_nonce);
    zeroize_byte_slice(&mut server_nonce);

    let client_ok = ct_eq(&got_c2s, &expected_c2s);
    zeroize_byte_slice(&mut got_c2s);
    zeroize_byte_slice(&mut expected_c2s);

    if !client_ok {
        let _ = stream.write_all(&[0u8]);
        let _ = stream.flush();
        return Err(WireError::Unauthorized);
    }

    stream.write_all(&[1u8])?;
    stream.flush()?;
    Ok(())
}

/// Write a single length-prefixed JSON frame (`u32 LE` length + UTF-8 payload), serializing
/// directly into a pre-sized zeroizing buffer so intermediate reallocations never leak plaintext.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), WireError> {
    let mut frame = FrameSerializeBuf::new(INITIAL_FRAME_BUF_CAP, MAX_FRAME_BYTES);
    serde_json::to_writer(&mut frame, msg)?;
    if frame.total_len > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(frame.total_len));
    }
    let len = (frame.buf.0.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&frame.buf.0)?;
    writer.flush()?;
    Ok(())
}

/// Read a single length-prefixed JSON frame, scrubbing the temporary payload buffer on drop.
/// Returns `Ok(None)` ONLY on clean EOF between frames.
/// A truncated length prefix or body returns `Err(WireError::Io(UnexpectedEof))`.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, WireError> {
    let mut len_buf = [0u8; 4];
    let first = loop {
        match reader.read(&mut len_buf) {
            Ok(0) => return Ok(None),
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(WireError::Io(e)),
        }
    };
    if first < len_buf.len() {
        reader.read_exact(&mut len_buf[first..])?;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(len));
    }
    let mut payload = ZeroizingBuf(vec![0u8; len]);
    reader.read_exact(&mut payload.0)?;
    let msg = serde_json::from_slice(&payload.0)?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_sha1_zero_copy_chunks_match_fips_180_4_vectors() {
        let v112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let sha256_cases: &[(&[u8], &str)] = &[
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (v112, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
        ];
        for &(input, expected) in sha256_cases {
            let mut single = Sha256::new();
            single.update(input);
            assert_eq!(single.finalize_hex(), expected);
            for step in [1, 7, 13, 63, 64, 65] {
                let mut streamed = Sha256::new();
                for chunk in input.chunks(step) {
                    streamed.update(chunk);
                }
                assert_eq!(streamed.finalize_hex(), expected);
            }
        }

        let sha1_cases: &[(&[u8], &str)] = &[
            (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (v112, "a49b2446a02c645bf419f995b67091253a04a259"),
        ];
        for &(input, expected) in sha1_cases {
            let mut single = Sha1::new();
            single.update(input);
            assert_eq!(single.finalize_hex(), expected);
            for step in [1, 7, 13, 63, 64, 65] {
                let mut streamed = Sha1::new();
                for chunk in input.chunks(step) {
                    streamed.update(chunk);
                }
                assert_eq!(streamed.finalize_hex(), expected);
            }
        }
    }

    #[test]
    fn write_frame_uses_zeroizing_growth_scrubs_capacity_and_rejects_oversized() {
        // 1. Verify spare-capacity scrubbing when a buffer shrinks before zeroization.
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(b"SuperSecretPlayOnlinePassword1234567890");
        raw.truncate(4);
        let cap = raw.capacity();
        zeroize_vec_capacity(&mut raw);
        assert!(raw.is_empty());
        let slice = unsafe { std::slice::from_raw_parts(raw.as_ptr(), cap) };
        assert!(slice.iter().all(|&b| b == 0));

        // 2. Roundtrip a large frame (> INITIAL_FRAME_BUF_CAP) exercising reserve_zeroizing.
        let big_payload = "x".repeat(INITIAL_FRAME_BUF_CAP * 3 + 123);
        let mut wire_bytes = Vec::new();
        write_frame(&mut wire_bytes, &big_payload).unwrap();
        let mut cur = io::Cursor::new(wire_bytes);
        let decoded: String = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(decoded, big_payload);

        // 3. Oversized frame (> MAX_FRAME_BYTES) returns FrameTooLarge without writing bytes.
        let huge_payload = "z".repeat(MAX_FRAME_BYTES + 16);
        let mut out = Vec::new();
        assert!(matches!(
            write_frame(&mut out, &huge_payload),
            Err(WireError::FrameTooLarge(n)) if n > MAX_FRAME_BYTES
        ));
        assert!(out.is_empty());
    }
}
