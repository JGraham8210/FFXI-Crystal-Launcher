//! Cryptographic, compression, and PlayOnline binary format codecs.
//!
//! Provides:
//! - Streaming RFC 1321 MD5 (`Md5Hasher`, `md5_digest`)
//! - RFC 1950 zlib + RFC 1951 DEFLATE streaming inflater (`inflate_zlib`) with Adler-32 check
//! - PlayOnline bit-LZSS (`.slc` / `patch.cfg`) & `.olc` binary delta decoder
//! - PlayOnline `PolFileCipher` (`patch.ver`, `env.dat`, `sqpolcts.bin`)
//! - Cross-platform PlayOnline `Interface` registry reader (Win32 HKLM + Linux Wine `system.reg`)

mod cipher;
mod inflate;
#[cfg(test)]
mod tests;

pub use cipher::{
    PolFileCipher, decode_patch_ver, decode_pol_png, discover_pol_portrait_dir, encode_patch_ver,
    list_pol_portrait_sheets, patch_ver_key, read_interface_value, read_pol_contents_wire_tag,
    read_pol_env_region, read_pol_env_value, read_pol_env_value_from_file,
};
#[cfg(any(not(target_os = "windows"), test))]
pub use cipher::parse_wine_system_reg_interface;
pub use inflate::inflate_zlib;

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

// RFC 1321 MD5 (streaming)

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

/// Streaming RFC 1321 MD5 hasher.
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
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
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
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// One-shot RFC 1321 MD5 digest.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut h = Md5Hasher::new();
    h.update(data);
    h.finalize()
}

// PlayOnline bit-LZSS (`.slc` / `patch.cfg`) and `.olc` binary delta codec

struct PolBitReader<R: Read> {
    reader: BufReader<R>,
    total_bits: u64,
    pos_bits: u64,
    cur: u8,
    left: u8,
}

impl<R: Read> PolBitReader<R> {
    fn new(inner: R) -> io::Result<Self> {
        let mut reader = BufReader::with_capacity(64 * 1024, inner);
        let mut hdr = [0u8; 4];
        reader.read_exact(&mut hdr)?;
        Ok(Self {
            reader,
            total_bits: u32::from_le_bytes(hdr) as u64,
            pos_bits: 0,
            cur: 0,
            left: 0,
        })
    }

    #[inline]
    fn has_more(&self) -> bool {
        self.pos_bits < self.total_bits
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> io::Result<u32> {
        let mut val = 0u32;
        for i in 0..n {
            if self.left == 0 {
                let mut b = [0u8; 1];
                let got = self.reader.read(&mut b)?;
                if got == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "PlayOnline bit stream ended early",
                    ));
                }
                self.cur = b[0];
                self.left = 8;
            }
            val |= ((self.cur & 1) as u32) << i;
            self.cur >>= 1;
            self.left -= 1;
        }
        self.pos_bits += n as u64;
        Ok(val)
    }
}

struct RingWriter<W: Write> {
    writer: BufWriter<W>,
    ring: Vec<u8>,
    pos: u64,
    max_len: u64,
}

impl<W: Write> RingWriter<W> {
    fn new(inner: W, max_len: u64) -> Self {
        Self {
            writer: BufWriter::with_capacity(64 * 1024, inner),
            ring: vec![0u8; 0x10000],
            pos: 0,
            max_len,
        }
    }

    #[inline]
    fn put(&mut self, b: u8) -> io::Result<()> {
        if self.pos >= self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unpacked PlayOnline file exceeds expected length",
            ));
        }
        self.ring[(self.pos as usize) & 0xFFFF] = b;
        self.pos += 1;
        self.writer.write_all(&[b])
    }

    fn copy_back(&mut self, dist: usize, len: usize) -> io::Result<()> {
        if dist == 0 || dist as u64 > self.pos || dist > 0x10000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LZSS back-reference out of window",
            ));
        }
        for _ in 0..len {
            let b = self.ring[((self.pos as usize).wrapping_sub(dist)) & 0xFFFF];
            self.put(b)?;
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<u64> {
        self.writer.flush()?;
        Ok(self.pos)
    }
}

/// Decompress PlayOnline's LSB-first bit-LZSS format (`0` + u8 literal; `1` + u16 dist + u8 len).
pub fn decode_lzss<R: Read, W: Write>(
    src: R,
    dst: W,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    let mut bits = PolBitReader::new(src)?;
    let mut out = RingWriter::new(dst, max_len);
    while bits.has_more() {
        if bits.read_bits(1)? == 0 {
            out.put(bits.read_bits(8)? as u8)?;
        } else {
            let dist = bits.read_bits(16)? as usize;
            let len = bits.read_bits(8)? as usize;
            out.copy_back(dist, len)?;
        }
        if (out.pos & 0x3FFFF) == 0 && cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
    }
    out.finish()
}

/// Decode a raw `.slc` wire file whose leading byte (`offset 0`) is the PlayOnline codec tag
/// (`1` = stored, `3` = RFC 1950 zlib, other = PlayOnline bit-LZSS).
///
/// Allows chunk-striped downloads to write raw wire offsets directly to disk with zero shifts or
/// extra copies, then decode in a single streaming pass.
pub fn decode_slc_wire_file(
    src_path: &Path,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    let mut src = File::open(src_path)?;
    let mut header = [0u8; 1];
    src.read_exact(&mut header)?;
    decode_slc_stream(header[0], src, dst_path, max_len, cancel)
}

fn decode_slc_stream(
    type_byte: u8,
    src: File,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    let dst = File::create(dst_path)?;
    match type_byte {
        1 => {
            let mut reader = BufReader::with_capacity(64 * 1024, src);
            let mut writer = BufWriter::with_capacity(64 * 1024, dst);
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stored .slc payload exceeds expected file length",
                    ));
                }
                writer.write_all(&buf[..n])?;
            }
            writer.flush()?;
            Ok(total)
        }
        3 => inflate_zlib(src, dst, max_len, cancel),
        _ => decode_lzss(src, dst, max_len, cancel),
    }
}

/// Apply a PlayOnline `.olc` binary delta against `base_path`, writing the patched result to `dst_path`.
///
/// Bit opcodes:
/// - `0` + u8 literal
/// - `1, 0` + u16 dist + u8 len (copy from output ring)
/// - `1, 1` + i16 signed offset from current output position + u8 len (copy from base file)
pub fn apply_olc_file(
    delta_path: &Path,
    base_path: &Path,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    let mut bits = PolBitReader::new(File::open(delta_path)?)?;
    let mut base = File::open(base_path)?;
    let base_len = base.metadata()?.len();
    let mut out = RingWriter::new(File::create(dst_path)?, max_len);
    let mut chunk = [0u8; 256];

    while bits.has_more() {
        if bits.read_bits(1)? == 0 {
            out.put(bits.read_bits(8)? as u8)?;
        } else if bits.read_bits(1)? == 0 {
            let dist = bits.read_bits(16)? as usize;
            let len = bits.read_bits(8)? as usize;
            out.copy_back(dist, len)?;
        } else {
            let off = bits.read_bits(16)? as u16 as i16 as i64;
            let len = bits.read_bits(8)? as usize;
            let at = (out.pos as i64).checked_add(off).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, ".olc base offset overflow")
            })?;
            if at < 0 || (at as u64).saturating_add(len as u64) > base_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ".olc delta references bytes outside the base file",
                ));
            }
            base.seek(SeekFrom::Start(at as u64))?;
            base.read_exact(&mut chunk[..len])?;
            for &b in &chunk[..len] {
                out.put(b)?;
            }
        }
        if (out.pos & 0x3FFFF) == 0 && cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
    }
    out.finish()
}
