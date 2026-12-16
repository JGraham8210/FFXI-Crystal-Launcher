//! Pure-Rust Microsoft `LZX:15..21` frame decompressor for official FFXI/POL installer CABs.
//!
//! Implements canonical Huffman fast-lookup tables, verbatim (`1`), aligned-offset (`2`), and
//! uncompressed (`3`) blocks, 32 KiB frames across multi-frame folders, and reverse Intel E8 call
//! translation without external crates.

use super::InstallerError;

pub(crate) const LZX_FRAME_SIZE: usize = 32_768;
const LZX_PRETREE_NUM_ELEMENTS: usize = 20;
const LZX_ALIGNED_NUM_ELEMENTS: usize = 8;
const LZX_NUM_SECONDARY_LENGTHS: usize = 249;
const LZX_MAX_MAIN_ELEMENTS: usize = 256 + 50 * 8; // 656 for LZX:21
const LZX_MIN_MATCH: usize = 2;
const POSITION_SLOTS_BY_BITS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50]; // window_bits 15..=21

struct LzxBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bits_left: u32,
}

impl<'a> LzxBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bits_left: 0,
        }
    }

    #[inline(always)]
    fn ensure(&mut self, n: u32) {
        if self.bits_left >= n {
            return;
        }
        // Fast path: load two 16-bit LE words (32 bits) in one bounds check.
        if self.bits_left <= 32 && self.pos + 4 <= self.data.len() {
            let d = &self.data[self.pos..self.pos + 4];
            let w0 = u64::from(u16::from_le_bytes([d[0], d[1]]));
            let w1 = u64::from(u16::from_le_bytes([d[2], d[3]]));
            self.pos += 4;
            let combined = (w0 << 16) | w1;
            self.bitbuf |= combined << (32 - self.bits_left);
            self.bits_left += 32;
            if self.bits_left >= n {
                return;
            }
        }
        while self.bits_left < n {
            let word = if self.pos + 2 <= self.data.len() {
                let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
                self.pos += 2;
                w
            } else if self.pos < self.data.len() {
                let w = u16::from(self.data[self.pos]);
                self.pos += 1;
                w
            } else {
                0
            };
            self.bitbuf |= u64::from(word) << (48 - self.bits_left);
            self.bits_left += 16;
        }
    }

    #[inline(always)]
    fn peek_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        (self.bitbuf >> (64 - n)) as u32
    }

    #[inline(always)]
    fn consume_bits(&mut self, n: u32) {
        self.bitbuf <<= n;
        self.bits_left = self.bits_left.saturating_sub(n);
    }

    #[inline(always)]
    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.peek_bits(n);
        self.consume_bits(n);
        v
    }

    /// Re-align to the next 16-bit byte stream boundary (used before LZX Uncompressed blocks).
    fn align_to_word_for_uncompressed(&mut self) {
        if self.bits_left == 0 {
            // MS-LZX spec: if already word-aligned, skip 16 pad bits (2 raw bytes) without
            // triggering the 32-bit fast refill path.
            self.pos = self.pos.saturating_add(2);
            self.bitbuf = 0;
        } else {
            // Rewind any whole prefetched 16-bit words beyond the current partial word.
            while self.bits_left > 16 {
                self.pos = self.pos.saturating_sub(2);
                self.bits_left -= 16;
            }
            self.bitbuf = 0;
            self.bits_left = 0;
        }
    }

    fn read_raw_u32_le(&mut self) -> Result<u32, InstallerError> {
        if self.pos + 4 > self.data.len() {
            return Err(InstallerError::Extract("LZX uncompressed header truncated".into()));
        }
        let d = &self.data[self.pos..self.pos + 4];
        let v = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        self.pos += 4;
        Ok(v)
    }

    fn read_raw_bytes(&mut self, dst: &mut [u8]) -> Result<(), InstallerError> {
        if self.pos + dst.len() > self.data.len() {
            return Err(InstallerError::Extract("LZX uncompressed payload truncated".into()));
        }
        dst.copy_from_slice(&self.data[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
        Ok(())
    }
}

/// Canonical Huffman table with direct fast-lookup table + slow fallback for >table_bits codes.
struct HuffTable {
    table_bits: u32,
    fast_sym: Vec<u16>,
    fast_len: Vec<u8>,
    max_code: [u32; 17],
    val_offset: [i32; 17],
    syms: Vec<u16>,
}

impl HuffTable {
    fn empty(table_bits: u32) -> Self {
        let size = 1usize << table_bits;
        Self {
            table_bits,
            fast_sym: vec![0; size],
            fast_len: vec![0; size],
            max_code: [0; 17],
            val_offset: [0; 17],
            syms: Vec::new(),
        }
    }

    fn rebuild(&mut self, lengths: &[u8]) -> Result<(), InstallerError> {
        let mut counts = [0u32; 17];
        for &l in lengths {
            if usize::from(l) > 16 {
                return Err(InstallerError::Extract(format!("invalid LZX code length {l}")));
            }
            if l > 0 {
                counts[usize::from(l)] += 1;
            }
        }
        let mut offsets = [0usize; 17];
        let mut total = 0usize;
        for bits in 1..=16 {
            offsets[bits] = total;
            total += counts[bits] as usize;
        }
        self.syms.clear();
        self.syms.resize(total, 0);
        let mut next_off = offsets;
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = next_off[usize::from(l)];
                self.syms[idx] = sym as u16;
                next_off[usize::from(l)] = idx + 1;
            }
        }

        self.fast_len.fill(0);
        self.max_code.fill(0);
        self.val_offset.fill(0);

        let mut code: u32 = 0;
        let tbits = self.table_bits;
        for bits in 1..=16u32 {
            let cnt = counts[bits as usize];
            if cnt > 0 {
                self.val_offset[bits as usize] = offsets[bits as usize] as i32 - code as i32;
                let end_code = code + cnt;
                if end_code > (1u32 << bits) {
                    return Err(InstallerError::Extract("over-subscribed LZX Huffman tree".into()));
                }
                self.max_code[bits as usize] = end_code;
                if bits <= tbits {
                    let shift = tbits - bits;
                    for i in 0..cnt {
                        let sym = self.syms[offsets[bits as usize] + i as usize];
                        let base = ((code + i) << shift) as usize;
                        let span = 1usize << shift;
                        self.fast_sym[base..base + span].fill(sym);
                        self.fast_len[base..base + span].fill(bits as u8);
                    }
                }
                code = end_code;
            }
            code <<= 1;
        }
        Ok(())
    }

    #[inline(always)]
    fn decode(&self, br: &mut LzxBitReader<'_>) -> Result<usize, InstallerError> {
        let peek = br.peek_bits(self.table_bits) as usize;
        let fl = self.fast_len[peek];
        if fl > 0 {
            br.consume_bits(u32::from(fl));
            return Ok(usize::from(self.fast_sym[peek]));
        }
        let code16 = br.peek_bits(16);
        for bits in (self.table_bits + 1)..=16 {
            let c = code16 >> (16 - bits);
            if c < self.max_code[bits as usize] {
                br.consume_bits(bits);
                let idx = (c as i32 + self.val_offset[bits as usize]) as usize;
                return Ok(usize::from(self.syms[idx]));
            }
        }
        Err(InstallerError::Extract("invalid LZX Huffman symbol".into()))
    }
}

pub(crate) struct LzxDecoder {
    pub(crate) window_bits: usize,
    window_mask: usize,
    num_position_slots: usize,
    main_elements: usize,
    window: Vec<u8>,
    window_pos: usize,
    r0: u32,
    r1: u32,
    r2: u32,
    header_read: bool,
    intel_filesize: i32,
    intel_curpos: i32,
    frame_idx: u32,
    block_type: u8,
    block_remaining: usize,
    block_odd_pad: bool,
    main_lens: [u8; LZX_MAX_MAIN_ELEMENTS],
    len_lens: [u8; LZX_NUM_SECONDARY_LENGTHS],
    pretree: HuffTable,
    main_tree: HuffTable,
    len_tree: HuffTable,
    aligned_tree: HuffTable,
    extra_bits: [u8; 51],
    position_base: [u32; 51],
}

impl LzxDecoder {
    pub(crate) fn new(window_bits: usize) -> Self {
        let clamped_bits = window_bits.clamp(15, 21);
        let window_size = 1usize << clamped_bits;
        let num_position_slots = POSITION_SLOTS_BY_BITS[clamped_bits - 15];
        let main_elements = 256 + num_position_slots * 8;
        let mut extra_bits = [0u8; 51];
        let mut position_base = [0u32; 51];
        let mut base = 0u32;
        for slot in 0..51usize {
            let eb = if slot < 4 {
                0
            } else if slot < 36 {
                ((slot - 2) / 2) as u8
            } else {
                17
            };
            extra_bits[slot] = eb;
            position_base[slot] = base;
            base = base.wrapping_add(1u32 << eb);
        }
        Self {
            window_bits: clamped_bits,
            window_mask: window_size - 1,
            num_position_slots,
            main_elements,
            window: vec![0u8; window_size],
            window_pos: 0,
            r0: 1,
            r1: 1,
            r2: 1,
            header_read: false,
            intel_filesize: 0,
            intel_curpos: 0,
            frame_idx: 0,
            block_type: 0,
            block_remaining: 0,
            block_odd_pad: false,
            main_lens: [0; LZX_MAX_MAIN_ELEMENTS],
            len_lens: [0; LZX_NUM_SECONDARY_LENGTHS],
            pretree: HuffTable::empty(6),
            main_tree: HuffTable::empty(12),
            len_tree: HuffTable::empty(10),
            aligned_tree: HuffTable::empty(7),
            extra_bits,
            position_base,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.window.fill(0);
        self.window_pos = 0;
        self.r0 = 1;
        self.r1 = 1;
        self.r2 = 1;
        self.header_read = false;
        self.intel_filesize = 0;
        self.intel_curpos = 0;
        self.frame_idx = 0;
        self.block_type = 0;
        self.block_remaining = 0;
        self.block_odd_pad = false;
        self.main_lens.fill(0);
        self.len_lens.fill(0);
    }

    fn read_tree_lengths(
        &mut self,
        br: &mut LzxBitReader<'_>,
        lens: &mut [u8],
    ) -> Result<(), InstallerError> {
        let mut pre_lens = [0u8; LZX_PRETREE_NUM_ELEMENTS];
        for p in &mut pre_lens {
            *p = br.read_bits(4) as u8;
        }
        self.pretree.rebuild(&pre_lens)?;

        let mut i = 0usize;
        while i < lens.len() {
            let sym = self.pretree.decode(br)?;
            match sym {
                0..=16 => {
                    let prev = lens[i] as i32;
                    let mut v = prev - sym as i32;
                    if v < 0 {
                        v += 17;
                    }
                    lens[i] = v as u8;
                    i += 1;
                }
                17 => {
                    let run = 4 + br.read_bits(4) as usize;
                    let end = (i + run).min(lens.len());
                    lens[i..end].fill(0);
                    i = end;
                }
                18 => {
                    let run = 20 + br.read_bits(5) as usize;
                    let end = (i + run).min(lens.len());
                    lens[i..end].fill(0);
                    i = end;
                }
                19 => {
                    let run = 4 + br.read_bits(1) as usize;
                    let z = self.pretree.decode(br)?;
                    if z > 16 {
                        return Err(InstallerError::Extract(
                            "invalid LZX pretree repeat symbol".into(),
                        ));
                    }
                    let mut v = lens[i] as i32 - z as i32;
                    if v < 0 {
                        v += 17;
                    }
                    let end = (i + run).min(lens.len());
                    lens[i..end].fill(v as u8);
                    i = end;
                }
                _ => return Err(InstallerError::Extract("invalid LZX pretree symbol".into())),
            }
        }
        Ok(())
    }

    fn read_block_header(&mut self, br: &mut LzxBitReader<'_>) -> Result<(), InstallerError> {
        self.block_type = br.read_bits(3) as u8;
        let hi = br.read_bits(16) as usize;
        let lo = br.read_bits(8) as usize;
        self.block_remaining = (hi << 8) | lo;
        self.block_odd_pad = false;
        if self.block_remaining == 0 {
            return Err(InstallerError::Extract(
                "invalid LZX zero-length block".into(),
            ));
        }

        match self.block_type {
            1 | 2 => {
                if self.block_type == 2 {
                    let mut aligned_lens = [0u8; LZX_ALIGNED_NUM_ELEMENTS];
                    for a in &mut aligned_lens {
                        *a = br.read_bits(3) as u8;
                    }
                    self.aligned_tree.rebuild(&aligned_lens)?;
                }

                let mut main_copy = self.main_lens;
                self.read_tree_lengths(br, &mut main_copy[0..256])?;
                self.read_tree_lengths(br, &mut main_copy[256..self.main_elements])?;
                self.main_lens = main_copy;
                self.main_tree.rebuild(&self.main_lens[..self.main_elements])?;

                let mut len_copy = self.len_lens;
                self.read_tree_lengths(br, &mut len_copy)?;
                self.len_lens = len_copy;
                self.len_tree.rebuild(&self.len_lens)?;
            }
            3 => {
                br.align_to_word_for_uncompressed();
                self.r0 = br.read_raw_u32_le()?;
                self.r1 = br.read_raw_u32_le()?;
                self.r2 = br.read_raw_u32_le()?;
                self.block_odd_pad = (self.block_remaining & 1) != 0;
            }
            other => {
                return Err(InstallerError::Extract(format!(
                    "unsupported LZX block type {other}"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn decompress_frame(
        &mut self,
        comp: &[u8],
        out: &mut [u8],
    ) -> Result<(), InstallerError> {
        let mut br = LzxBitReader::new(comp);
        if !self.header_read {
            self.header_read = true;
            if br.read_bits(1) == 1 {
                let hi = br.read_bits(16);
                let lo = br.read_bits(16);
                self.intel_filesize = ((hi << 16) | lo) as i32;
            }
        }

        let frame_len = out.len();
        let mut out_pos = 0usize;
        let wmask = self.window_mask;

        while out_pos < frame_len {
            if self.block_remaining == 0 {
                if self.block_type == 3 && self.block_odd_pad {
                    // Odd-length uncompressed block has 1 trailing pad byte before next header.
                    br.pos = br.pos.saturating_add(1);
                    self.block_odd_pad = false;
                }
                self.read_block_header(&mut br)?;
            }

            let todo = self.block_remaining.min(frame_len - out_pos);
            let target_out = out_pos + todo;

            match self.block_type {
                1 | 2 => {
                    let is_aligned = self.block_type == 2;
                    while out_pos < target_out {
                        let main_sym = self.main_tree.decode(&mut br)?;
                        if main_sym < 256 {
                            let b = main_sym as u8;
                            self.window[self.window_pos] = b;
                            self.window_pos = (self.window_pos + 1) & wmask;
                            out[out_pos] = b;
                            out_pos += 1;
                            self.block_remaining -= 1;
                            continue;
                        }
                        let elem = main_sym - 256;
                        let mut match_len = elem & 7;
                        if match_len == 7 {
                            match_len += self.len_tree.decode(&mut br)?;
                        }
                        match_len += LZX_MIN_MATCH;
                        let pos_slot = elem >> 3;
                        if pos_slot >= self.num_position_slots {
                            return Err(InstallerError::Extract("LZX pos_slot out of range".into()));
                        }

                        let match_offset = match pos_slot {
                            0 => self.r0,
                            1 => {
                                std::mem::swap(&mut self.r0, &mut self.r1);
                                self.r0
                            }
                            2 => {
                                std::mem::swap(&mut self.r0, &mut self.r2);
                                self.r0
                            }
                            _ => {
                                let extra = u32::from(self.extra_bits[pos_slot]);
                                let formatted = if is_aligned && extra >= 3 {
                                    let verbatim = br.read_bits(extra - 3) << 3;
                                    let aligned = self.aligned_tree.decode(&mut br)? as u32;
                                    self.position_base[pos_slot] + verbatim + aligned
                                } else {
                                    let verbatim = br.read_bits(extra);
                                    self.position_base[pos_slot] + verbatim
                                };
                                let off = formatted.wrapping_sub(2);
                                self.r2 = self.r1;
                                self.r1 = self.r0;
                                self.r0 = off;
                                off
                            }
                        };

                        if match_len > self.block_remaining || out_pos + match_len > frame_len {
                            return Err(InstallerError::Extract(format!(
                                "LZX match overflows frame/block (len={match_len}, rem={}, left={})",
                                self.block_remaining,
                                frame_len - out_pos
                            )));
                        }
                        let off_u = match_offset as usize;
                        if off_u == 0 || off_u > self.window.len() {
                            return Err(InstallerError::Extract(format!(
                                "invalid LZX match offset {off_u}"
                            )));
                        }
                        let wlen = self.window.len();
                        let wp = self.window_pos;
                        let src_pos = wp.wrapping_sub(off_u) & wmask;
                        if off_u >= match_len
                            && src_pos + match_len <= wlen
                            && wp + match_len <= wlen
                        {
                            self.window.copy_within(src_pos..src_pos + match_len, wp);
                            out[out_pos..out_pos + match_len]
                                .copy_from_slice(&self.window[wp..wp + match_len]);
                            self.window_pos = (wp + match_len) & wmask;
                            out_pos += match_len;
                        } else {
                            let mut sp = src_pos;
                            let mut dwp = wp;
                            for dst in &mut out[out_pos..out_pos + match_len] {
                                let b = self.window[sp];
                                sp = (sp + 1) & wmask;
                                self.window[dwp] = b;
                                dwp = (dwp + 1) & wmask;
                                *dst = b;
                            }
                            self.window_pos = dwp;
                            out_pos += match_len;
                        }
                        self.block_remaining -= match_len;
                    }
                }
                3 => {
                    br.read_raw_bytes(&mut out[out_pos..target_out])?;
                    let slice = &out[out_pos..target_out];
                    let wlen = self.window.len();
                    let first = slice.len().min(wlen - self.window_pos);
                    self.window[self.window_pos..self.window_pos + first]
                        .copy_from_slice(&slice[..first]);
                    if first < slice.len() {
                        let rem = slice.len() - first;
                        self.window[..rem].copy_from_slice(&slice[first..]);
                        self.window_pos = rem & wmask;
                    } else {
                        self.window_pos = (self.window_pos + first) & wmask;
                    }
                    out_pos = target_out;
                    self.block_remaining -= todo;
                }
                _ => {
                    return Err(InstallerError::Extract("invalid LZX decoder state".into()));
                }
            }
        }

        if self.block_remaining == 0 && self.block_type == 3 && self.block_odd_pad {
            self.block_odd_pad = false;
        }
        // Reverse Intel E8 call translation on the first 32,768 frames (up to 1 GiB).
        if self.intel_filesize != 0 && self.frame_idx < 32_768 && frame_len > 10 {
            let limit = frame_len - 10;
            let filesize = self.intel_filesize;
            let mut i = 0usize;
            while i < limit {
                let Some(rel) = out[i..limit].iter().position(|&b| b == 0xE8) else {
                    break;
                };
                i += rel;
                let cur_pos = self.intel_curpos.wrapping_add(i as i32);
                let abs_off = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
                if abs_off >= -cur_pos && abs_off < filesize {
                    let rel_off = if abs_off >= 0 {
                        abs_off.wrapping_sub(cur_pos)
                    } else {
                        abs_off.wrapping_add(filesize)
                    };
                    out[i + 1..i + 5].copy_from_slice(&rel_off.to_le_bytes());
                }
                i += 5;
            }
        }
        self.intel_curpos = self.intel_curpos.wrapping_add(frame_len as i32);
        self.frame_idx = self.frame_idx.saturating_add(1);
        Ok(())
    }
}
