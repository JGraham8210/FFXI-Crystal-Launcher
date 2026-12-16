//! Pure-Rust OLE2 Compound File Binary (CFB v3/v4) container reader for `.msi` databases.
//!
//! Bounds all DIFAT, FAT, mini-FAT, and in-memory stream allocations against the underlying file
//! length and hard ceilings so crafted/corrupt headers return `InstallerError::Extract` cleanly.

use super::InstallerError;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

const CFB_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FREE_SECT: u32 = 0xFFFF_FFFF;
const MAX_REGULAR_SECT: u32 = 0xFFFF_FFFA;
const MAX_CFB_IN_MEM_STREAM: u64 = 64 * 1024 * 1024;
const MAX_CFB_MINI_CUTOFF: u64 = 65_536;

/// Decoded CFB stream directory entry.
#[derive(Debug, Clone)]
struct CfbStreamEntry {
    start_sector: u32,
    size: u64,
}

enum CfbSource {
    File(File),
    Memory(Cursor<Vec<u8>>),
}

impl CfbSource {
    fn seek_read_exact(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            Self::File(f) => {
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(buf)
            }
            Self::Memory(cur) => {
                cur.seek(SeekFrom::Start(offset))?;
                cur.read_exact(buf)
            }
        }
    }
}

/// Read-only handle to a Compound File Binary (`.msi`) container (file-backed or in-memory).
pub(crate) struct CfbFile {
    source: CfbSource,
    sector_size: usize,
    mini_sector_size: usize,
    mini_cutoff: u64,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
    streams: HashMap<String, CfbStreamEntry>,
}

impl CfbFile {
    pub(crate) fn open(path: &Path) -> Result<Self, InstallerError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        Self::from_source(CfbSource::File(file), file_len)
    }

    /// Open a Compound File Binary directly from an in-memory buffer (zero disk staging).
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Result<Self, InstallerError> {
        let len = bytes.len() as u64;
        Self::from_source(CfbSource::Memory(Cursor::new(bytes)), len)
    }

    fn from_source(mut source: CfbSource, file_len: u64) -> Result<Self, InstallerError> {
        if file_len < 512 {
            return Err(InstallerError::Extract("MSI file too small for CFB header".into()));
        }
        let mut hdr = [0u8; 512];
        source.seek_read_exact(0, &mut hdr)?;
        if &hdr[0..8] != CFB_MAGIC {
            return Err(InstallerError::Extract("invalid CFB/MSI header magic".into()));
        }

        let major_ver = u16::from_le_bytes([hdr[26], hdr[27]]);
        let sec_shift = u16::from_le_bytes([hdr[30], hdr[31]]);
        let mini_shift = u16::from_le_bytes([hdr[32], hdr[33]]);
        if !(9..=12).contains(&sec_shift) || !(6..=sec_shift).contains(&mini_shift) {
            return Err(InstallerError::Extract(format!(
                "unsupported CFB sector shift ({sec_shift}/{mini_shift})"
            )));
        }
        let sector_size = 1usize << sec_shift;
        let mini_sector_size = 1usize << mini_shift;
        let dir_start = u32::from_le_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
        let mini_cutoff = u32::from_le_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) as u64;
        if mini_cutoff > MAX_CFB_MINI_CUTOFF {
            return Err(InstallerError::Extract(format!(
                "invalid CFB mini-stream cutoff ({mini_cutoff})"
            )));
        }
        let mini_fat_start = u32::from_le_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]);
        let difat_start = u32::from_le_bytes([hdr[68], hdr[69], hdr[70], hdr[71]]);
        let num_difat = u32::from_le_bytes([hdr[72], hdr[73], hdr[74], hdr[75]]) as usize;

        let max_sectors = usize::try_from((file_len / sector_size as u64).saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(16 * 1024 * 1024);
        let bounded_difat = num_difat.min(max_sectors);
        let difat_cap = 109usize
            .saturating_add(bounded_difat.saturating_mul(sector_size / 4))
            .min(max_sectors);
        let mut difat_sectors = Vec::with_capacity(difat_cap);
        for chunk in hdr[76..512].as_chunks::<4>().0 {
            let s = u32::from_le_bytes(*chunk);
            if s <= MAX_REGULAR_SECT {
                difat_sectors.push(s);
            }
        }
        let mut difat_cur = difat_start;
        let mut difat_hops = 0usize;
        let max_difat_hops = bounded_difat.saturating_add(16).min(max_sectors);
        let mut sec_buf = vec![0u8; sector_size];
        while difat_cur <= MAX_REGULAR_SECT && difat_hops < max_difat_hops {
            read_sector_into(&mut source, sector_size, difat_cur, &mut sec_buf)?;
            let count = sector_size / 4;
            for i in 0..count - 1 {
                let b = &sec_buf[i * 4..i * 4 + 4];
                let s = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if s <= MAX_REGULAR_SECT {
                    difat_sectors.push(s);
                }
            }
            let last = &sec_buf[(count - 1) * 4..count * 4];
            difat_cur = u32::from_le_bytes([last[0], last[1], last[2], last[3]]);
            difat_hops += 1;
            let max_fat_sectors = max_sectors.div_ceil(sector_size / 4).saturating_add(1);
            if difat_sectors.len() > max_fat_sectors {
                return Err(InstallerError::Extract("CFB DIFAT exceeds file FAT sector bound".into()));
            }
        }

        let max_fat_sectors = max_sectors.div_ceil(sector_size / 4).saturating_add(1);
        if difat_sectors.len() > max_fat_sectors {
            return Err(InstallerError::Extract("CFB DIFAT exceeds file FAT sector bound".into()));
        }
        let max_fat_entries = max_sectors.saturating_add(sector_size / 4);
        let fat_cap = difat_sectors
            .len()
            .saturating_mul(sector_size / 4)
            .min(max_fat_entries);
        let mut fat = Vec::with_capacity(fat_cap);
        for &fat_sec in &difat_sectors {
            read_sector_into(&mut source, sector_size, fat_sec, &mut sec_buf)?;
            for chunk in sec_buf.as_chunks::<4>().0 {
                if fat.len() >= max_fat_entries {
                    return Err(InstallerError::Extract("CFB FAT exceeded file sector ceiling".into()));
                }
                fat.push(u32::from_le_bytes(*chunk));
            }
        }

        let dir_raw = read_fat_chain(&mut source, sector_size, &fat, dir_start, None, max_sectors)?;
        let mini_fat_raw = if mini_fat_start <= MAX_REGULAR_SECT {
            read_fat_chain(&mut source, sector_size, &fat, mini_fat_start, None, max_sectors)?
        } else {
            Vec::new()
        };
        let mut mini_fat = Vec::with_capacity(mini_fat_raw.len() / 4);
        for chunk in mini_fat_raw.as_chunks::<4>().0 {
            mini_fat.push(u32::from_le_bytes(*chunk));
        }

        let mut streams = HashMap::new();
        let mut root_entry: Option<(u32, u64)> = None;
        for (idx, ent) in dir_raw.as_chunks::<128>().0.iter().enumerate() {
            let name_bytes = u16::from_le_bytes([ent[64], ent[65]]) as usize;
            let obj_type = ent[66];
            if obj_type == 0 || !(2..=64).contains(&name_bytes) {
                continue;
            }
            let start_sector = u32::from_le_bytes([ent[116], ent[117], ent[118], ent[119]]);
            let size = if major_ver >= 4 {
                u64::from_le_bytes([
                    ent[120], ent[121], ent[122], ent[123], ent[124], ent[125], ent[126], ent[127],
                ])
            } else {
                u32::from_le_bytes([ent[120], ent[121], ent[122], ent[123]]) as u64
            };
            if idx == 0 || obj_type == 5 {
                root_entry = Some((start_sector, size));
                continue;
            }
            if obj_type == 2 {
                let u16_count = (name_bytes / 2).saturating_sub(1);
                let mut units = Vec::with_capacity(u16_count);
                for c in ent[..u16_count * 2].as_chunks::<2>().0 {
                    units.push(u16::from_le_bytes(*c));
                }
                let decoded = decode_msi_stream_name(&units);
                streams.insert(decoded, CfbStreamEntry { start_sector, size });
            }
        }

        let mini_stream = if let Some((r_start, r_size)) = root_entry
            && r_start <= MAX_REGULAR_SECT
            && r_size > 0
        {
            if r_size > MAX_CFB_IN_MEM_STREAM {
                return Err(InstallerError::Extract(format!(
                    "CFB mini-stream size {r_size} exceeds limit"
                )));
            }
            read_fat_chain(
                &mut source,
                sector_size,
                &fat,
                r_start,
                Some(r_size),
                fat.len().min(max_sectors),
            )?
        } else {
            Vec::new()
        };

        Ok(Self {
            source,
            sector_size,
            mini_sector_size,
            mini_cutoff,
            fat,
            mini_fat,
            mini_stream,
            streams,
        })
    }

    pub(crate) fn has_stream(&self, name: &str) -> bool {
        self.streams.contains_key(name)
    }

    pub(crate) fn read_stream(&mut self, name: &str) -> Result<Vec<u8>, InstallerError> {
        let ent = self.streams.get(name).cloned().ok_or_else(|| {
            InstallerError::Extract(format!("MSI missing expected stream '{name}'"))
        })?;
        if ent.size == 0 {
            return Ok(Vec::new());
        }
        if ent.size > MAX_CFB_IN_MEM_STREAM {
            return Err(InstallerError::Extract(format!(
                "CFB stream '{name}' size {} exceeds in-memory limit",
                ent.size
            )));
        }
        if ent.size < self.mini_cutoff {
            let target_len = ent.size as usize;
            let mut out = Vec::with_capacity(target_len);
            let mut cur = ent.start_sector;
            let max_steps = self
                .mini_fat
                .len()
                .max(1)
                .min((target_len / self.mini_sector_size).saturating_add(4));
            let mut steps = 0usize;
            while cur <= MAX_REGULAR_SECT && out.len() < target_len {
                if steps >= max_steps {
                    return Err(InstallerError::Extract("corrupt CFB mini-FAT cycle".into()));
                }
                let start = (cur as usize).saturating_mul(self.mini_sector_size);
                let end = start.saturating_add(self.mini_sector_size);
                if end > self.mini_stream.len() {
                    return Err(InstallerError::Extract("CFB mini-stream out of bounds".into()));
                }
                let need = (target_len - out.len()).min(self.mini_sector_size);
                out.extend_from_slice(&self.mini_stream[start..start + need]);
                cur = *self.mini_fat.get(cur as usize).unwrap_or(&END_OF_CHAIN);
                steps += 1;
            }
            if out.len() < target_len {
                return Err(InstallerError::Extract(format!(
                    "CFB mini-stream '{name}' truncated ({} < {target_len} bytes)",
                    out.len()
                )));
            }
            return Ok(out);
        }
        let max_steps = self
            .fat
            .len()
            .min((ent.size as usize / self.sector_size).saturating_add(4));
        read_fat_chain(
            &mut self.source,
            self.sector_size,
            &self.fat,
            ent.start_sector,
            Some(ent.size),
            max_steps,
        )
    }

    /// Stream an embedded CFB stream (such as `#cab1.cab` in `PlayOnlineViewer.msi`) sector by
    /// sector directly into `on_chunk` without touching disk or cloning the full payload.
    pub(crate) fn stream_into<F>(&mut self, name: &str, mut on_chunk: F) -> Result<u64, InstallerError>
    where
        F: FnMut(&[u8]) -> Result<(), InstallerError>,
    {
        let ent = self.streams.get(name).cloned().ok_or_else(|| {
            InstallerError::Extract(format!("MSI missing embedded stream '{name}'"))
        })?;
        if ent.size < self.mini_cutoff {
            let bytes = self.read_stream(name)?;
            if !bytes.is_empty() {
                on_chunk(&bytes)?;
            }
            return Ok(bytes.len() as u64);
        }
        let mut buf = vec![0u8; self.sector_size];
        let mut cur = ent.start_sector;
        let mut rem = ent.size;
        let max_steps = self.fat.len().max(1);
        let mut steps = 0usize;
        while cur <= MAX_REGULAR_SECT && rem > 0 {
            if steps >= max_steps {
                return Err(InstallerError::Extract("corrupt CFB FAT chain cycle".into()));
            }
            read_sector_into(&mut self.source, self.sector_size, cur, &mut buf)?;
            let take = rem.min(self.sector_size as u64) as usize;
            on_chunk(&buf[..take])?;
            rem -= take as u64;
            cur = *self.fat.get(cur as usize).unwrap_or(&END_OF_CHAIN);
            steps += 1;
        }
        if rem > 0 {
            return Err(InstallerError::Extract(format!(
                "CFB stream '{name}' truncated ({rem} bytes missing)"
            )));
        }
        Ok(ent.size)
    }
}

fn read_sector_into(
    source: &mut CfbSource,
    sector_size: usize,
    sector: u32,
    buf: &mut [u8],
) -> Result<(), InstallerError> {
    let off = (u64::from(sector) + 1).saturating_mul(sector_size as u64);
    source.seek_read_exact(off, buf)?;
    Ok(())
}

fn read_fat_chain(
    source: &mut CfbSource,
    sector_size: usize,
    fat: &[u32],
    start: u32,
    limit_bytes: Option<u64>,
    max_steps: usize,
) -> Result<Vec<u8>, InstallerError> {
    let max_chain = max_steps.min(fat.len().max(1));
    let cap = limit_bytes.map_or(sector_size * 4, |n| {
        usize::try_from(n)
            .unwrap_or(64 * 1024 * 1024)
            .min(64 * 1024 * 1024)
    });
    let mut out = Vec::with_capacity(cap);
    let mut sec_buf = vec![0u8; sector_size];
    let mut cur = start;
    let mut steps = 0usize;
    while cur <= MAX_REGULAR_SECT {
        if let Some(lim) = limit_bytes
            && out.len() as u64 >= lim
        {
            break;
        }
        if steps >= max_chain {
            return Err(InstallerError::Extract("corrupt CFB FAT chain cycle".into()));
        }
        if out.len() >= MAX_CFB_IN_MEM_STREAM as usize {
            return Err(InstallerError::Extract("CFB FAT chain exceeds in-memory limit".into()));
        }
        read_sector_into(source, sector_size, cur, &mut sec_buf)?;
        let take = match limit_bytes {
            Some(lim) => (lim - out.len() as u64).min(sector_size as u64) as usize,
            None => sector_size,
        };
        out.extend_from_slice(&sec_buf[..take]);
        cur = *fat.get(cur as usize).unwrap_or(&FREE_SECT);
        steps += 1;
    }
    if let Some(lim) = limit_bytes
        && (out.len() as u64) < lim
    {
        return Err(InstallerError::Extract(format!(
            "CFB FAT stream truncated ({} < {lim} bytes)",
            out.len()
        )));
    }
    Ok(out)
}

/// Decode MSI's compressed 6-bit Unicode stream-name encoding (`0x3800..0x4840`).
fn decode_msi_stream_name(units: &[u16]) -> String {
    const B64: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut out = String::with_capacity(units.len() * 2);
    for &u in units {
        if (0x3800..0x4800).contains(&u) {
            let v = (u - 0x3800) as usize;
            out.push(B64[v & 63] as char);
            out.push(B64[v >> 6] as char);
        } else if (0x4800..0x4840).contains(&u) {
            out.push(B64[(u - 0x4800) as usize] as char);
        } else if u == 0x4840 {
            out.push('!');
        } else if let Some(ch) = char::from_u32(u32::from(u)) {
            out.push(ch);
        }
    }
    out
}
