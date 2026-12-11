//! RFC 1950 zlib + RFC 1951 DEFLATE streaming inflater with Adler-32 validation.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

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
