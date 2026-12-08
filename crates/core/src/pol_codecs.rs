//! Cryptographic, compression, and PlayOnline binary format codecs.
//!
//! Provides:
//! - Streaming RFC 1321 MD5 (`Md5Hasher`, `md5_digest`)
//! - RFC 1950 zlib + RFC 1951 DEFLATE streaming inflater (`inflate_zlib`) with Adler-32 check
//! - PlayOnline bit-LZSS (`.slc` / `patch.cfg`) & `.olc` binary delta decoder
//! - PlayOnline `PolFileCipher` (`patch.ver`, `env.dat`, `sqpolcts.bin`)
//! - Cross-platform PlayOnline `Interface` registry reader (Win32 HKLM + Linux Wine `system.reg`)

use crystal_ipc::Region;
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

// RFC 1950 zlib + RFC 1951 DEFLATE inflater

struct LsbBitStream<R: Read> {
    reader: BufReader<R>,
    buf: u64,
    bits: u32,
}

impl<R: Read> LsbBitStream<R> {
    fn new(inner: R) -> Self {
        Self {
            reader: BufReader::with_capacity(64 * 1024, inner),
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) -> io::Result<()> {
        while self.bits < n {
            let mut b = [0u8; 1];
            let got = self.reader.read(&mut b)?;
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "DEFLATE stream ended unexpectedly",
                ));
            }
            self.buf |= (b[0] as u64) << self.bits;
            self.bits += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }

    #[inline]
    fn align_byte(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.read_bits(8)? as u8)
    }

    fn read_exact_aligned(&mut self, dst: &mut [u8]) -> io::Result<()> {
        self.align_byte();
        let mut off = 0usize;
        while off < dst.len() && self.bits >= 8 {
            dst[off] = (self.buf & 0xFF) as u8;
            self.buf >>= 8;
            self.bits -= 8;
            off += 1;
        }
        if off < dst.len() {
            self.reader.read_exact(&mut dst[off..])?;
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Huffman code length",
                ));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total = total.checked_add(counts[bits]).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Huffman symbol overflow")
            })?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    #[inline]
    fn decode<R: Read>(&self, bs: &mut LsbBitStream<R>) -> io::Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= bs.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Huffman code in DEFLATE stream",
        ))
    }
}

fn fixed_huffman_trees() -> (HuffmanTree, HuffmanTree) {
    let mut lit = [0u8; 288];
    lit[0..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..288].fill(8);
    let dist = [5u8; 32];
    (
        HuffmanTree::from_lengths(&lit).unwrap(),
        HuffmanTree::from_lengths(&dist).unwrap(),
    )
}

fn read_dynamic_trees<R: Read>(bs: &mut LsbBitStream<R>) -> io::Result<(HuffmanTree, HuffmanTree)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = bs.read_bits(5)? as usize + 257;
    let hdist = bs.read_bits(5)? as usize + 1;
    let hclen = bs.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dynamic Huffman header out of range",
        ));
    }
    let mut cl_lens = [0u8; 19];
    for &slot in &ORDER[..hclen] {
        cl_lens[slot] = bs.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
    let mut lens = vec![0u8; hlit + hdist];
    let mut idx = 0usize;
    while idx < lens.len() {
        let sym = cl_tree.decode(bs)?;
        match sym {
            0..=15 => {
                lens[idx] = sym as u8;
                idx += 1;
            }
            16 => {
                if idx == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Huffman repeat with no previous length",
                    ));
                }
                let repeat = bs.read_bits(2)? as usize + 3;
                let prev = lens[idx - 1];
                if idx + repeat > lens.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Huffman length table overflow",
                    ));
                }
                lens[idx..idx + repeat].fill(prev);
                idx += repeat;
            }
            17 => {
                let repeat = bs.read_bits(3)? as usize + 3;
                if idx + repeat > lens.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Huffman zero repeat overflow",
                    ));
                }
                idx += repeat;
            }
            18 => {
                let repeat = bs.read_bits(7)? as usize + 11;
                if idx + repeat > lens.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Huffman long zero repeat overflow",
                    ));
                }
                idx += repeat;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid code-length symbol",
                ));
            }
        }
    }
    Ok((
        HuffmanTree::from_lengths(&lens[..hlit])?,
        HuffmanTree::from_lengths(&lens[hlit..])?,
    ))
}

struct InflateOutput<W: Write> {
    writer: BufWriter<W>,
    ring: Vec<u8>,
    written: u64,
    max_len: u64,
    adler_s1: u32,
    adler_s2: u32,
}

impl<W: Write> InflateOutput<W> {
    fn new(inner: W, max_len: u64) -> Self {
        Self {
            writer: BufWriter::with_capacity(64 * 1024, inner),
            ring: vec![0u8; 32 * 1024],
            written: 0,
            max_len,
            adler_s1: 1,
            adler_s2: 0,
        }
    }

    #[inline]
    fn put(&mut self, b: u8) -> io::Result<()> {
        if self.written >= self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed payload exceeds declared file size",
            ));
        }
        self.ring[(self.written as usize) & 0x7FFF] = b;
        self.written += 1;
        self.adler_s1 = (self.adler_s1 + b as u32) % 65521;
        self.adler_s2 = (self.adler_s2 + self.adler_s1) % 65521;
        self.writer.write_all(&[b])
    }

    fn put_slice(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.written.saturating_add(bytes.len() as u64) > self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed payload exceeds declared file size",
            ));
        }
        for &b in bytes {
            self.ring[(self.written as usize) & 0x7FFF] = b;
            self.written += 1;
            self.adler_s1 = (self.adler_s1 + b as u32) % 65521;
            self.adler_s2 = (self.adler_s2 + self.adler_s1) % 65521;
        }
        self.writer.write_all(bytes)
    }

    fn copy_back(&mut self, dist: usize, len: usize) -> io::Result<()> {
        if dist == 0 || dist as u64 > self.written || dist > 32 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DEFLATE back-reference out of range",
            ));
        }
        for _ in 0..len {
            let b = self.ring[((self.written as usize).wrapping_sub(dist)) & 0x7FFF];
            self.put(b)?;
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<(u64, u32)> {
        self.writer.flush()?;
        Ok((self.written, (self.adler_s2 << 16) | self.adler_s1))
    }
}

/// Streaming RFC 1950 zlib decompressor (validates CMF/FLG header and trailing Adler-32).
pub fn inflate_zlib<R: Read, W: Write>(
    src: R,
    dst: W,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut bs = LsbBitStream::new(src);
    let cmf = bs.read_u8()?;
    let flg = bs.read_u8()?;
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 || !((cmf as u16) * 256 + flg as u16).is_multiple_of(31) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid zlib header",
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "preset zlib dictionary not supported",
        ));
    }

    let mut out = InflateOutput::new(dst, max_len);
    let mut fixed_cache: Option<(HuffmanTree, HuffmanTree)> = None;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let bfinal = bs.read_bits(1)?;
        let btype = bs.read_bits(2)?;
        match btype {
            0 => {
                let mut hdr = [0u8; 4];
                bs.read_exact_aligned(&mut hdr)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt stored DEFLATE block length",
                    ));
                }
                let mut chunk = vec![0u8; len as usize];
                bs.read_exact_aligned(&mut chunk)?;
                out.put_slice(&chunk)?;
            }
            1 | 2 => {
                let dynamic;
                let (lit_tree, dist_tree) = if btype == 1 {
                    let pair = fixed_cache.get_or_insert_with(fixed_huffman_trees);
                    (&pair.0, &pair.1)
                } else {
                    dynamic = read_dynamic_trees(&mut bs)?;
                    (&dynamic.0, &dynamic.1)
                };
                loop {
                    let sym = lit_tree.decode(&mut bs)?;
                    if sym < 256 {
                        out.put(sym as u8)?;
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = (sym - 257) as usize;
                        let length =
                            LEN_BASE[li] as usize + bs.read_bits(LEN_EXTRA[li])? as usize;
                        let dsym = dist_tree.decode(&mut bs)? as usize;
                        if dsym >= 30 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid DEFLATE distance symbol",
                            ));
                        }
                        let dist =
                            DIST_BASE[dsym] as usize + bs.read_bits(DIST_EXTRA[dsym])? as usize;
                        out.copy_back(dist, length)?;
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid DEFLATE literal/length symbol",
                        ));
                    }
                    if (out.written & 0x3FFFF) == 0 && cancel.load(Ordering::Relaxed) {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reserved DEFLATE block type 3",
                ));
            }
        }
        if bfinal != 0 {
            break;
        }
    }

    let mut adler_bytes = [0u8; 4];
    bs.read_exact_aligned(&mut adler_bytes)?;
    let expected_adler = u32::from_be_bytes(adler_bytes);
    let (written, actual_adler) = out.finish()?;
    if actual_adler != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "zlib Adler-32 mismatch (expected 0x{expected_adler:08x}, got 0x{actual_adler:08x})"
            ),
        ));
    }
    Ok(written)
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

/// Decode a downloaded `.slc` body (with its leading `type_byte` already peeled off):
/// `1` = raw stored, `3` = RFC 1950 zlib, any other value = PlayOnline bit-LZSS.
pub fn decode_slc_file(
    type_byte: u8,
    src_path: &Path,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<u64> {
    let src = File::open(src_path)?;
    decode_slc_stream(type_byte, src, dst_path, max_len, cancel)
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

// PlayOnline `PolFileCipher` (`patch.ver`, `env.dat`, `sqpolcts.bin`)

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
            let prev = u64::from_le_bytes(ctx[i * 8..(i + 1) * 8].try_into().unwrap());
            ctx[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&prev.wrapping_mul(5).to_le_bytes());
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

    fn decrypt_block(&self, src: &[u8; 8], dst: &mut [u8; 8], counter: u32) {
        let b = (((counter >> 3) & 0x1F) as usize) * 8;
        let add = self.byte_layer_add(b);
        let mut prev = ((counter >> 3) as u8) ^ 0x45;
        let mut tmp = [0u8; 8];
        for i in 0..8 {
            tmp[i] = (src[i] ^ prev).wrapping_add(add);
            prev = src[i];
        }
        let k = u64::from_le_bytes(self.ctx[b..b + 8].try_into().unwrap());
        let x = u64::from_le_bytes(tmp).wrapping_sub(k) ^ Self::counter_mix(counter) ^ k;
        dst[0..4].copy_from_slice(&((x >> 32) as u32).to_le_bytes());
        dst[4..8].copy_from_slice(&(x as u32).to_le_bytes());
    }

    fn encrypt_block(&self, src: &[u8; 8], dst: &mut [u8; 8], counter: u32) {
        let b = (((counter >> 3) & 0x1F) as usize) * 8;
        let k = u64::from_le_bytes(self.ctx[b..b + 8].try_into().unwrap());
        let hi = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as u64;
        let lo = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as u64;
        let x = (hi << 32) | lo;
        let tmp = (x ^ k ^ Self::counter_mix(counter)).wrapping_add(k).to_le_bytes();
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
        for off in (0..aligned).step_by(8) {
            let src: &[u8; 8] = padded[off..off + 8].try_into().unwrap();
            let dst: &mut [u8; 8] = (&mut out[off..off + 8]).try_into().unwrap();
            checksum = checksum.wrapping_add(src[0] as u32 + src[4] as u32);
            self.encrypt_block(src, dst, off as u32);
        }
        let mut trailer = [0u8; 8];
        trailer[0..4].copy_from_slice(&trailer_value.to_le_bytes());
        trailer[4..8].copy_from_slice(&checksum.to_le_bytes());
        let dst: &mut [u8; 8] = (&mut out[aligned..aligned + 8]).try_into().unwrap();
        self.encrypt_block(&trailer, dst, aligned as u32);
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
        pol_dir.join("EU").join("env.dat"),
        pol_dir.join("data").join("utf").join("env.dat"),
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
    let path = pol_dir.join("data").join("doc").join("sqpolcts.bin");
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
        read_interface_value_windows(region, &val_name)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let reg_path = locate_wine_system_reg(wine_prefix, install_dir_hint)?;
        parse_wine_system_reg_interface(&reg_path, region, &val_name)
    }
}

#[cfg(target_os = "windows")]
fn read_interface_value_windows(region: Region, val_name: &str) -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_32KEY, REG_SZ,
    };

    let subkey = format!("{}\\Interface", region.reg_root());
    let w_sub: Vec<u16> = OsStr::new(&subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let w_val: Vec<u16> = OsStr::new(val_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w_sub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_32KEY,
            &mut hkey,
        ) != 0
        {
            return None;
        }
        let mut reg_type = 0u32;
        let mut buf = [0u16; 256];
        let mut byte_len = (buf.len() * 2) as u32;
        let rc = RegQueryValueExW(
            hkey,
            w_val.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        );
        RegCloseKey(hkey);
        if rc != 0 || reg_type != REG_SZ {
            return None;
        }
        let u16_len = (byte_len as usize / 2).min(buf.len());
        let end = buf[..u16_len]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_len);
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

#[cfg(not(target_os = "windows"))]
fn locate_wine_system_reg(
    wine_prefix: Option<&str>,
    install_dir_hint: Option<&Path>,
) -> Option<std::path::PathBuf> {
    if let Some(pfx) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let p = std::path::PathBuf::from(pfx);
        for candidate in [p.join("system.reg"), p.join("pfx").join("system.reg")] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(dir) = install_dir_hint {
        for anc in dir.ancestors() {
            let candidate = anc.join("system.reg");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Parse a Wine `system.reg` file for `[Software\\Wow6432Node\\PlayOnline[US|EU]\\Interface]`
/// (or non-Wow6432Node fallback) and extract `"0001"` / `"1000"`.
#[cfg(any(not(target_os = "windows"), test))]
pub fn parse_wine_system_reg_interface(
    reg_path: &Path,
    region: Region,
    val_name: &str,
) -> Option<String> {
    let file = File::open(reg_path).ok()?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    use std::io::BufRead;

    let hive = match region {
        Region::Jp => "PlayOnline",
        Region::Us => "PlayOnlineUS",
        Region::Eu => "PlayOnlineEU",
    };
    let target_wow = format!("[software\\\\wow6432node\\\\{}\\\\interface]", hive.to_ascii_lowercase());
    let target_plain = format!("[software\\\\{}\\\\interface]", hive.to_ascii_lowercase());
    let quoted_key = format!("\"{val_name}\"=");

    let mut in_section = false;
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            let lower = trimmed.to_ascii_lowercase();
            in_section = lower.starts_with(&target_wow) || lower.starts_with(&target_plain);
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(&quoted_key) {
            let val = rest.trim();
            if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Some(unescape_wine_reg_str(inner));
            }
        }
    }
    None
}

#[cfg(any(not(target_os = "windows"), test))]
fn unescape_wine_reg_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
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
pub fn discover_pol_portrait_dir(pol_dirs: &[&str]) -> Option<std::path::PathBuf> {
    for raw in pol_dirs {
        let base = std::path::Path::new(raw);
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
pub fn list_pol_portrait_sheets(dir: &std::path::Path) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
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
        // Streaming chunked update matches one-shot
        let mut h = Md5Hasher::new();
        for chunk in b"The quick brown fox jumps over the lazy dog".chunks(7) {
            h.update(chunk);
        }
        assert_eq!(hex(&h.finalize()), "9e107d9d372bb6826bd81d3542a419d6");
    }

    #[test]
    fn zlib_inflates_stored_fixed_and_dynamic_and_rejects_bad_adler() {
        let cancel = AtomicBool::new(false);

        // 1. Stored zlib stream for "Hello, Vana'diel!"
        let plain = b"Hello, Vana'diel!";
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in plain {
            s1 = (s1 + b as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        let adler = (s2 << 16) | s1;
        let mut stored = vec![0x78, 0x01, 0x01]; // CMF/FLG + BFINAL=1, BTYPE=00
        let len = plain.len() as u16;
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&(!len).to_le_bytes());
        stored.extend_from_slice(plain);
        stored.extend_from_slice(&adler.to_be_bytes());

        let mut out = Vec::new();
        let n = inflate_zlib(Cursor::new(&stored), &mut out, 1024, &cancel).unwrap();
        assert_eq!(n, plain.len() as u64);
        assert_eq!(out, plain);

        // Corrupt Adler-32 must fail
        let mut bad = stored.clone();
        *bad.last_mut().unwrap() ^= 0xFF;
        let mut out_bad = Vec::new();
        assert!(inflate_zlib(Cursor::new(&bad), &mut out_bad, 1024, &cancel).is_err());

        // 2. Fixed Huffman zlib vector for "hello hello hello" (Adler-32 = 0x3a2e067d)
        let fixed_zlib: &[u8] = &[
            0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x90, 0x00, 0x3a, 0x2e,
            0x06, 0x7d,
        ];
        let mut out2 = Vec::new();
        inflate_zlib(Cursor::new(fixed_zlib), &mut out2, 1024, &cancel).unwrap();
        assert_eq!(out2, b"hello hello hello");

        // 3. Dynamic Huffman (BTYPE=10) zlib vector for "AAAA" (Adler-32 = 0x028e0105)
        let mut dyn_bits = Vec::<u8>::new();
        let push_lsb = |bits: &mut Vec<u8>, val: u32, count: u32| {
            for i in 0..count {
                bits.push(((val >> i) & 1) as u8);
            }
        };
        push_lsb(&mut dyn_bits, 1, 1); // BFINAL = 1
        push_lsb(&mut dyn_bits, 2, 2); // BTYPE = 10 (dynamic Huffman)
        push_lsb(&mut dyn_bits, 0, 5); // HLIT = 257
        push_lsb(&mut dyn_bits, 0, 5); // HDIST = 1
        push_lsb(&mut dyn_bits, 14, 4); // HCLEN = 18 (covers ORDER[0..18], reaching sym 1 at idx 17)
        // Code-length alphabet: ORDER[2]=18 -> len 1, ORDER[17]=1 -> len 1, all others 0
        for idx in 0..18 {
            push_lsb(&mut dyn_bits, if idx == 2 || idx == 17 { 1 } else { 0 }, 3);
        }
        // Canonical cl_tree: sym 1 -> code 0, sym 18 -> code 1
        // Emit 257 lit/len + 1 dist lengths: 65x0, 1 ('A'), 138x0, 52x0, 1 (EOB), 1 (dist 0)
        push_lsb(&mut dyn_bits, 1, 1); // sym 18
        push_lsb(&mut dyn_bits, 54, 7); // 11 + 54 = 65 zeros
        push_lsb(&mut dyn_bits, 0, 1); // sym 1 -> lens[65] = 1 ('A')
        push_lsb(&mut dyn_bits, 1, 1); // sym 18
        push_lsb(&mut dyn_bits, 127, 7); // 11 + 127 = 138 zeros
        push_lsb(&mut dyn_bits, 1, 1); // sym 18
        push_lsb(&mut dyn_bits, 41, 7); // 11 + 41 = 52 zeros
        push_lsb(&mut dyn_bits, 0, 1); // sym 1 -> lens[256] = 1 (EOB)
        push_lsb(&mut dyn_bits, 0, 1); // sym 1 -> dist[0] = 1
        // Canonical lit_tree: sym 65 ('A') -> code 0, sym 256 (EOB) -> code 1
        for _ in 0..4 {
            push_lsb(&mut dyn_bits, 0, 1);
        }
        push_lsb(&mut dyn_bits, 1, 1); // EOB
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

        // Build bit-LZSS stream encoding "ABABAB":
        // lit 'A' (0 + 0x41), lit 'B' (0 + 0x42), match(dist=2, len=4) (1 + 2u16 + 4u8)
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

        // Test .olc delta copying from base file + literal + ring copy
        let dir = std::env::temp_dir().join(format!("crystal-olc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_p = dir.join("base.bin");
        let delta_p = dir.join("delta.olc");
        let out_p = dir.join("out.bin");
        std::fs::write(&base_p, b"0123456789ABCDEF").unwrap();

        let mut dbits = Vec::<u8>::new();
        // base copy: 1, 1, offset=+2 (at pos 0 -> "2345"), len=4
        push(&mut dbits, 1, 1);
        push(&mut dbits, 1, 1);
        push(&mut dbits, 2u16 as u32, 16);
        push(&mut dbits, 4, 8);
        // literal '-'
        push(&mut dbits, 0, 1);
        push(&mut dbits, b'-' as u32, 8);
        // ring copy: 1, 0, dist=5, len=4 -> "2345"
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

        let dn = apply_olc_file(&delta_p, &base_p, &out_p, 64, &cancel).unwrap();
        assert_eq!(dn, 9);
        assert_eq!(std::fs::read(&out_p).unwrap(), b"2345-2345");

        // Verify decode_slc_wire_file peels the leading codec tag without shifting/copying
        let wire_stored = dir.join("wire_stored.slc");
        let wire_out = dir.join("wire_out.bin");
        let mut raw = vec![1u8];
        raw.extend_from_slice(b"CrystalWirePayload");
        std::fs::write(&wire_stored, &raw).unwrap();
        let wn = decode_slc_wire_file(&wire_stored, &wire_out, 64, &cancel).unwrap();
        assert_eq!(wn, 18);
        assert_eq!(std::fs::read(&wire_out).unwrap(), b"CrystalWirePayload");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pol_file_cipher_and_patch_ver_round_trip() {
        let key = patch_ver_key(1, Some("POL_FFXI_SEED"));
        let blob = encode_patch_ver("30261102_0", key).unwrap();
        assert_eq!(blob.len(), 0x120);
        assert_eq!(decode_patch_ver(&blob, key).as_deref(), Some("30261102_0"));
        // Wrong key fails checksum.
        let wrong_key = patch_ver_key(1, Some("WRONG"));
        assert_eq!(decode_patch_ver(&blob, wrong_key), None);
    }

    #[test]
    fn parses_wine_system_reg_interface_value() {
        let dir = std::env::temp_dir().join(format!("crystal-reg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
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
        let _ = std::fs::remove_dir_all(&dir);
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
}
