//! Clean-room pure-Rust LZMS & Microsoft Compression API (`0x0A 0x51`) block decompressor.
//!
//! Decodes the `lzms-block` payloads shipped inside Square Enix's `FXPK` v1 FFXI installer
//! archives identically on both Linux and Windows with zero external crates and zero `unsafe`.

use super::InstallerError;

const MAX_CODE_BITS: usize = 15;
const HUFF_TABLE_LEN: usize = 1 << MAX_CODE_BITS;
const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const MS_COMP_MAGIC: [u8; 2] = [0x0A, 0x51];
const MS_ALG_LZMS: u8 = 5;

const NUM_LEN_SLOTS: usize = 54;
const NUM_OFF_SLOTS: usize = 799;

const LEN_EXTRA: [u8; NUM_LEN_SLOTS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 26x 0
    1, 1, 1, 1, // 4x 1
    2, 2, 2, 2, 2, 2, // 6x 2
    3, 3, 3, 3, // 4x 3
    4, 4, 4, 4, 4, // 5x 4
    5, 5, // 2x 5
    6, 7, 8, 9, 10, 16, 30,
];

const LEN_BASE: [u32; NUM_LEN_SLOTS] = build_slot_bases(&LEN_EXTRA);
const OFF_EXTRA: [u8; NUM_OFF_SLOTS] = build_off_extra();
const OFF_BASE: [u32; NUM_OFF_SLOTS] = build_slot_bases(&OFF_EXTRA);

const fn build_off_extra() -> [u8; NUM_OFF_SLOTS] {
    const RUNS: [(u8, usize); 21] = [
        (0, 8),
        (2, 9),
        (3, 7),
        (4, 10),
        (5, 15),
        (6, 15),
        (7, 20),
        (8, 20),
        (9, 30),
        (10, 33),
        (11, 40),
        (12, 42),
        (13, 45),
        (14, 60),
        (15, 73),
        (16, 80),
        (17, 85),
        (18, 95),
        (19, 105),
        (20, 6),
        (30, 1),
    ];
    let mut out = [0u8; NUM_OFF_SLOTS];
    let mut pos = 0usize;
    let mut r = 0usize;
    while r < RUNS.len() {
        let (bits, count) = RUNS[r];
        let mut k = 0usize;
        while k < count {
            out[pos] = bits;
            pos += 1;
            k += 1;
        }
        r += 1;
    }
    out
}

const fn build_slot_bases<const N: usize>(extra: &[u8; N]) -> [u32; N] {
    let mut out = [0u32; N];
    let mut base = 1u32;
    let mut i = 0usize;
    while i < N {
        out[i] = base;
        base = base.wrapping_add(1u32 << extra[i]);
        i += 1;
    }
    out
}

fn num_offset_slots(uncomp_size: usize) -> usize {
    let target = u32::try_from(uncomp_size).unwrap_or(u32::MAX);
    OFF_BASE
        .iter()
        .position(|&b| b > target)
        .unwrap_or(NUM_OFF_SLOTS)
        .max(1)
}

/// Reusable per-worker scratch buffers so multi-block extraction avoids repeated heap allocations.
pub(super) struct LzmsScratch {
    last_target: Vec<i32>,
    lit_table: Vec<u32>,
    lz_off_table: Vec<u32>,
    len_table: Vec<u32>,
    d_off_table: Vec<u32>,
    d_pow_table: Vec<u32>,
    pm_levels: Vec<Vec<bool>>,
    pm_prev_w: Vec<u64>,
    pm_next_w: Vec<u64>,
}

impl LzmsScratch {
    pub(super) fn new() -> Self {
        Self {
            last_target: vec![-65536i32; 65536],
            lit_table: vec![0u32; HUFF_TABLE_LEN],
            lz_off_table: vec![0u32; HUFF_TABLE_LEN],
            len_table: vec![0u32; HUFF_TABLE_LEN],
            d_off_table: vec![0u32; HUFF_TABLE_LEN],
            d_pow_table: vec![0u32; HUFF_TABLE_LEN],
            pm_levels: (0..MAX_CODE_BITS).map(|_| Vec::new()).collect(),
            pm_prev_w: Vec::new(),
            pm_next_w: Vec::new(),
        }
    }
}

/// Decompress a Microsoft Compression API (`0x0A 0x51`) buffer-mode LZMS block.
pub(super) fn decompress_ms_lzms_buffer(
    input: &[u8],
    expected_uncomp_size: usize,
    scratch: &mut LzmsScratch,
) -> Result<Vec<u8>, InstallerError> {
    if input.len() < 24 {
        return Err(InstallerError::Extract(
            "truncated LZMS compression header".into(),
        ));
    }
    if input[0..2] != MS_COMP_MAGIC {
        return Err(InstallerError::Extract(format!(
            "unexpected LZMS block magic {:02x}{:02x}",
            input[0], input[1]
        )));
    }
    let hdr_len = u16::from_le_bytes([input[4], input[5]]) as usize;
    let alg = input[7];
    let block_uncomp = u64::from_le_bytes(
        input[8..16]
            .try_into()
            .map_err(|_| InstallerError::Extract("invalid LZMS header size".into()))?,
    );
    let chunk_size_u64 = u64::from_le_bytes(
        input[16..24]
            .try_into()
            .map_err(|_| InstallerError::Extract("invalid LZMS chunk size".into()))?,
    );

    if alg != MS_ALG_LZMS {
        return Err(InstallerError::Extract(format!(
            "unsupported MS compression algorithm {alg} (expected LZMS = 5)"
        )));
    }
    if hdr_len < 24 || hdr_len > input.len() {
        return Err(InstallerError::Extract(format!(
            "invalid LZMS header length {hdr_len}"
        )));
    }
    if block_uncomp != expected_uncomp_size as u64 {
        return Err(InstallerError::Extract(format!(
            "LZMS block size mismatch: header {block_uncomp} vs FXPK {expected_uncomp_size}"
        )));
    }
    let chunk_size = usize::try_from(chunk_size_u64)
        .ok()
        .filter(|&sz| sz > 0 && sz <= MAX_CHUNK_SIZE)
        .ok_or_else(|| {
            InstallerError::Extract(format!("invalid LZMS chunk size {chunk_size_u64}"))
        })?;

    let mut out = vec![0u8; expected_uncomp_size];
    let mut in_off = hdr_len;
    let mut out_off = 0usize;

    while out_off < expected_uncomp_size {
        if in_off + 4 > input.len() {
            return Err(InstallerError::Extract(
                "truncated LZMS sub-chunk length prefix".into(),
            ));
        }
        let comp_len = u32::from_le_bytes([
            input[in_off],
            input[in_off + 1],
            input[in_off + 2],
            input[in_off + 3],
        ]) as usize;
        in_off += 4;
        if in_off.checked_add(comp_len).is_none_or(|end| end > input.len()) {
            return Err(InstallerError::Extract(
                "truncated LZMS sub-chunk payload".into(),
            ));
        }
        let chunk_uncomp = chunk_size.min(expected_uncomp_size - out_off);
        let chunk_in = &input[in_off..in_off + comp_len];
        in_off += comp_len;
        decompress_lzms_chunk(chunk_in, &mut out[out_off..out_off + chunk_uncomp], scratch)?;
        out_off += chunk_uncomp;
    }

    if in_off != input.len() {
        return Err(InstallerError::Extract(format!(
            "unexpected trailing bytes in LZMS block ({} unread)",
            input.len() - in_off
        )));
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct ProbEntry {
    zero_count: i32,
    recent_bits: u64,
}

impl ProbEntry {
    const fn initial() -> Self {
        Self {
            zero_count: 48,
            recent_bits: 0x0000_0000_5555_5555,
        }
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self, InstallerError> {
        if data.len() < 4 || !data.len().is_multiple_of(2) {
            return Err(InstallerError::Extract(format!(
                "invalid LZMS compressed chunk length {}",
                data.len()
            )));
        }
        let w0 = u16::from_le_bytes([data[0], data[1]]) as u32;
        let w1 = u16::from_le_bytes([data[2], data[3]]) as u32;
        Ok(Self {
            data,
            pos: 4,
            range: u32::MAX,
            code: (w0 << 16) | w1,
        })
    }

    #[inline]
    fn decode_bit(&mut self, entry: &mut ProbEntry) -> Result<u32, InstallerError> {
        if self.range <= 0xFFFF {
            if self.pos + 2 > self.data.len() {
                return Err(InstallerError::Extract(
                    "LZMS range decoder overran compressed chunk".into(),
                ));
            }
            let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u32;
            self.pos += 2;
            self.range <<= 16;
            self.code = (self.code << 16) | w;
        }
        let prob = entry.zero_count.clamp(1, 63) as u32;
        let bound = (self.range >> 6).wrapping_mul(prob);
        let bit = if self.code < bound {
            self.range = bound;
            0u32
        } else {
            self.range -= bound;
            self.code -= bound;
            1u32
        };
        let oldest = (entry.recent_bits >> 63) as i32;
        entry.recent_bits = (entry.recent_bits << 1) | (bit as u64);
        entry.zero_count += (1 - bit as i32) - (1 - oldest);
        Ok(bit)
    }
}

struct BackBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BackBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: data.len(),
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) {
        while self.bits < n {
            let w = if self.pos >= 2 {
                self.pos -= 2;
                u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u64
            } else {
                0
            };
            self.buf = (self.buf << 16) | w;
            self.bits += 16;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> u32 {
        let n = u32::from(n);
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        self.bits -= n;
        ((self.buf >> self.bits) & ((1u64 << n) - 1)) as u32
    }
}

struct AdaptiveHuffman<'t> {
    num_syms: usize,
    rebuild_freq: u32,
    until_rebuild: u32,
    freqs: Vec<u32>,
    table: &'t mut [u32],
}

impl<'t> AdaptiveHuffman<'t> {
    fn new(
        num_syms: usize,
        rebuild_freq: u32,
        table: &'t mut [u32],
        pm_levels: &mut [Vec<bool>],
        pm_prev_w: &mut Vec<u64>,
        pm_next_w: &mut Vec<u64>,
    ) -> Self {
        let mut h = Self {
            num_syms,
            rebuild_freq,
            until_rebuild: rebuild_freq,
            freqs: vec![1u32; num_syms],
            table,
        };
        h.rebuild(false, pm_levels, pm_prev_w, pm_next_w);
        h
    }

    fn rebuild(
        &mut self,
        halve: bool,
        pm_levels: &mut [Vec<bool>],
        pm_prev_w: &mut Vec<u64>,
        pm_next_w: &mut Vec<u64>,
    ) {
        let n = self.num_syms;
        if n <= 1 {
            self.table.fill(0);
            if halve && n == 1 {
                self.freqs[0] = (self.freqs[0] >> 1) + 1;
            }
            self.until_rebuild = self.rebuild_freq;
            return;
        }

        let mut items: Vec<(u64, u16)> = self
            .freqs
            .iter()
            .enumerate()
            .map(|(sym, &f)| (u64::from(f), sym as u16))
            .collect();
        items.sort_unstable();

        // Allocation-free Package-Merge tracking leaf/package choices per level.
        pm_prev_w.clear();
        for level_flags in pm_levels.iter_mut() {
            level_flags.clear();
            pm_next_w.clear();
            let pair_count = pm_prev_w.len() / 2;
            let mut i = 0usize;
            let mut j = 0usize;
            while i < n && j < pair_count {
                let lw = items[i].0;
                let pw = pm_prev_w[2 * j] + pm_prev_w[2 * j + 1];
                if lw <= pw {
                    pm_next_w.push(lw);
                    level_flags.push(true);
                    i += 1;
                } else {
                    pm_next_w.push(pw);
                    level_flags.push(false);
                    j += 1;
                }
            }
            while i < n {
                pm_next_w.push(items[i].0);
                level_flags.push(true);
                i += 1;
            }
            while j < pair_count {
                pm_next_w.push(pm_prev_w[2 * j] + pm_prev_w[2 * j + 1]);
                level_flags.push(false);
                j += 1;
            }
            std::mem::swap(pm_prev_w, pm_next_w);
        }

        let mut lengths = vec![0u8; n];
        let mut take = 2 * n - 2;
        for level_flags in pm_levels.iter().rev() {
            let take_clamped = take.min(level_flags.len());
            let mut leaves = 0usize;
            for &is_leaf in &level_flags[..take_clamped] {
                if is_leaf {
                    leaves += 1;
                }
            }
            for &(_, sym) in &items[..leaves] {
                lengths[usize::from(sym)] += 1;
            }
            take = 2 * (take_clamped - leaves);
            if take == 0 {
                break;
            }
        }

        let mut bl_count = [0u32; MAX_CODE_BITS + 1];
        for &l in &lengths {
            bl_count[usize::from(l)] += 1;
        }
        let mut next_code = [0u32; MAX_CODE_BITS + 1];
        let mut code = 0u32;
        for bits in 1..=MAX_CODE_BITS {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }

        for (sym, &l) in lengths.iter().enumerate() {
            let l_usize = usize::from(l);
            if l_usize == 0 || l_usize > MAX_CODE_BITS {
                continue;
            }
            let c = next_code[l_usize] as usize;
            next_code[l_usize] += 1;
            let shift = MAX_CODE_BITS - l_usize;
            let base = c << shift;
            let span = 1usize << shift;
            let packed = ((sym as u32) << 8) | u32::from(l);
            self.table[base..base + span].fill(packed);
        }

        if halve {
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
        }
        self.until_rebuild = self.rebuild_freq;
    }

    #[inline]
    fn decode(
        &mut self,
        br: &mut BackBitReader<'_>,
        pm_levels: &mut [Vec<bool>],
        pm_prev_w: &mut Vec<u64>,
        pm_next_w: &mut Vec<u64>,
    ) -> usize {
        br.ensure(MAX_CODE_BITS as u32);
        let idx = ((br.buf >> (br.bits - MAX_CODE_BITS as u32)) as usize) & (HUFF_TABLE_LEN - 1);
        let entry = self.table[idx];
        let sym = (entry >> 8) as usize;
        let len = entry & 0xFF;
        br.bits -= len;
        self.freqs[sym] += 1;
        self.until_rebuild -= 1;
        if self.until_rebuild == 0 {
            self.rebuild(true, pm_levels, pm_prev_w, pm_next_w);
        }
        sym
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevItem {
    Literal,
    LzMatch,
    DeltaMatch,
}

/// Decompress a single LZMS chunk (or copy verbatim if stored uncompressed).
pub(super) fn decompress_lzms_chunk(
    comp: &[u8],
    out: &mut [u8],
    scratch: &mut LzmsScratch,
) -> Result<(), InstallerError> {
    let uncomp_size = out.len();
    if comp.len() == uncomp_size {
        out.copy_from_slice(comp);
        return Ok(());
    }

    let mut rd = RangeDecoder::new(comp)?;
    let mut br = BackBitReader::new(comp);

    let mut main_probs = [ProbEntry::initial(); 16];
    let mut match_probs = [ProbEntry::initial(); 32];
    let mut lz_probs = [ProbEntry::initial(); 64];
    let mut lz_rep_probs = [[ProbEntry::initial(); 64]; 2];
    let mut delta_probs = [ProbEntry::initial(); 64];
    let mut delta_rep_probs = [[ProbEntry::initial(); 64]; 2];

    let mut main_state = 0usize;
    let mut match_state = 0usize;
    let mut lz_state = 0usize;
    let mut lz_rep_states = [0usize; 2];
    let mut delta_state = 0usize;
    let mut delta_rep_states = [0usize; 2];

    let n_off = num_offset_slots(uncomp_size);
    let pm_levels = &mut scratch.pm_levels;
    let pm_prev_w = &mut scratch.pm_prev_w;
    let pm_next_w = &mut scratch.pm_next_w;

    let mut lit_h = AdaptiveHuffman::new(256, 1024, &mut scratch.lit_table, pm_levels, pm_prev_w, pm_next_w);
    let mut lz_off_h = AdaptiveHuffman::new(n_off, 1024, &mut scratch.lz_off_table, pm_levels, pm_prev_w, pm_next_w);
    let mut len_h = AdaptiveHuffman::new(NUM_LEN_SLOTS, 512, &mut scratch.len_table, pm_levels, pm_prev_w, pm_next_w);
    let mut d_off_h = AdaptiveHuffman::new(n_off, 1024, &mut scratch.d_off_table, pm_levels, pm_prev_w, pm_next_w);
    let mut d_pow_h = AdaptiveHuffman::new(8, 512, &mut scratch.d_pow_table, pm_levels, pm_prev_w, pm_next_w);

    let mut recent_lz = [1usize, 2, 3, 4];
    let mut recent_delta = [(0u32, 1usize), (0, 2), (0, 3), (0, 4)];
    let mut prev_item = PrevItem::Literal;
    let mut pos = 0usize;

    while pos < uncomp_size {
        let b = rd.decode_bit(&mut main_probs[main_state])?;
        main_state = ((main_state << 1) | b as usize) & 15;
        if b == 0 {
            out[pos] = lit_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w) as u8;
            pos += 1;
            prev_item = PrevItem::Literal;
            continue;
        }

        let b = rd.decode_bit(&mut match_probs[match_state])?;
        match_state = ((match_state << 1) | b as usize) & 31;
        if b == 0 {
            let b = rd.decode_bit(&mut lz_probs[lz_state])?;
            lz_state = ((lz_state << 1) | b as usize) & 63;
            let offset = if b == 0 {
                let slot = lz_off_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w);
                let off = OFF_BASE[slot]
                    .checked_add(br.read_bits(OFF_EXTRA[slot]))
                    .ok_or_else(|| InstallerError::Extract("LZMS offset overflow".into()))?
                    as usize;
                recent_lz = [off, recent_lz[0], recent_lz[1], recent_lz[2]];
                off
            } else {
                let b0 = rd.decode_bit(&mut lz_rep_probs[0][lz_rep_states[0]])?;
                lz_rep_states[0] = ((lz_rep_states[0] << 1) | b0 as usize) & 63;
                let rep = if b0 == 0 {
                    0usize
                } else {
                    let b1 = rd.decode_bit(&mut lz_rep_probs[1][lz_rep_states[1]])?;
                    lz_rep_states[1] = ((lz_rep_states[1] << 1) | b1 as usize) & 63;
                    if b1 == 0 { 1 } else { 2 }
                };
                let idx = rep + usize::from(prev_item == PrevItem::LzMatch);
                let off = recent_lz[idx];
                recent_lz.copy_within(0..idx, 1);
                recent_lz[0] = off;
                off
            };

            let lslot = len_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w);
            let length = LEN_BASE[lslot]
                .checked_add(br.read_bits(LEN_EXTRA[lslot]))
                .ok_or_else(|| InstallerError::Extract("LZMS length overflow".into()))?
                as usize;

            if offset == 0
                || offset > pos
                || pos.checked_add(length).is_none_or(|end| end > uncomp_size)
            {
                return Err(InstallerError::Extract(format!(
                    "corrupt LZMS match (pos={pos}, offset={offset}, len={length}, size={uncomp_size})"
                )));
            }
            for _ in 0..length {
                out[pos] = out[pos - offset];
                pos += 1;
            }
            prev_item = PrevItem::LzMatch;
        } else {
            let b = rd.decode_bit(&mut delta_probs[delta_state])?;
            delta_state = ((delta_state << 1) | b as usize) & 63;
            let (power, raw_off) = if b == 0 {
                let power = d_pow_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w) as u32;
                let slot = d_off_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w);
                let ro = OFF_BASE[slot]
                    .checked_add(br.read_bits(OFF_EXTRA[slot]))
                    .ok_or_else(|| InstallerError::Extract("LZMS delta offset overflow".into()))?
                    as usize;
                recent_delta = [(power, ro), recent_delta[0], recent_delta[1], recent_delta[2]];
                (power, ro)
            } else {
                let b0 = rd.decode_bit(&mut delta_rep_probs[0][delta_rep_states[0]])?;
                delta_rep_states[0] = ((delta_rep_states[0] << 1) | b0 as usize) & 63;
                let rep = if b0 == 0 {
                    0usize
                } else {
                    let b1 = rd.decode_bit(&mut delta_rep_probs[1][delta_rep_states[1]])?;
                    delta_rep_states[1] = ((delta_rep_states[1] << 1) | b1 as usize) & 63;
                    if b1 == 0 { 1 } else { 2 }
                };
                let idx = rep + usize::from(prev_item == PrevItem::DeltaMatch);
                let pair = recent_delta[idx];
                recent_delta.copy_within(0..idx, 1);
                recent_delta[0] = pair;
                pair
            };

            let lslot = len_h.decode(&mut br, pm_levels, pm_prev_w, pm_next_w);
            let length = LEN_BASE[lslot]
                .checked_add(br.read_bits(LEN_EXTRA[lslot]))
                .ok_or_else(|| InstallerError::Extract("LZMS delta length overflow".into()))?
                as usize;

            let span = 1usize << power;
            let offset = raw_off
                .checked_mul(span)
                .ok_or_else(|| InstallerError::Extract("LZMS delta offset overflow".into()))?;
            let max_back = offset
                .checked_add(span)
                .ok_or_else(|| InstallerError::Extract("LZMS delta back-ref overflow".into()))?;
            if offset == 0
                || max_back > pos
                || pos.checked_add(length).is_none_or(|end| end > uncomp_size)
            {
                return Err(InstallerError::Extract(format!(
                    "corrupt LZMS delta match (pos={pos}, offset={offset}, span={span}, len={length})"
                )));
            }
            for _ in 0..length {
                out[pos] = out[pos - offset]
                    .wrapping_add(out[pos - span])
                    .wrapping_sub(out[pos - max_back]);
                pos += 1;
            }
            prev_item = PrevItem::DeltaMatch;
        }
    }

    undo_x86(out, &mut scratch.last_target);
    Ok(())
}

/// Inverse LZMS x86/x64 relative-address post-processing filter.
fn undo_x86(buf: &mut [u8], last_target: &mut [i32]) {
    if buf.len() <= 16 {
        return;
    }
    last_target.fill(-65536);
    let mut last_x86_pos: i32 = -1024;
    let limit = buf.len() - 16;
    let mut i = 0usize;

    while i < limit {
        let b0 = buf[i];
        let (op_len, mto, do_trans, update_lt) = if b0 == 0xE8 {
            (1usize, 511i32, true, true)
        } else if b0 == 0xE9 {
            (1usize, 0i32, false, false)
        } else if b0 == 0xFF && buf[i + 1] == 0x15 {
            (2usize, 1023i32, true, true)
        } else if (b0 == 0xF0 && buf[i + 1] == 0x83 && buf[i + 2] == 0x05)
            || ((b0 == 0x48 || b0 == 0x4C)
                && (buf[i + 2] & 0x07) == 0x05
                && (buf[i + 1] == 0x8D
                    || (buf[i + 1] == 0x8B && (b0 & 4) == 0 && (buf[i + 2] & 0xF0) == 0)))
        {
            (3usize, 1023i32, true, true)
        } else {
            (0usize, 0i32, false, false)
        };

        if op_len == 0 {
            i += 1;
            continue;
        }

        let p = i + op_len;
        let i_i32 = i as i32;
        let mut cur = i32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
        if do_trans && i_i32 - last_x86_pos <= mto {
            cur = cur.wrapping_sub(i_i32);
            buf[p..p + 4].copy_from_slice(&cur.to_le_bytes());
        }
        if update_lt {
            let t16 = (i_i32.wrapping_add(cur) as u16) as usize;
            let rec = (p + 3) as i32;
            if rec - last_target[t16] <= 65535 {
                last_x86_pos = rec;
            }
            last_target[t16] = rec;
        }
        i = p + 4;
    }
}
