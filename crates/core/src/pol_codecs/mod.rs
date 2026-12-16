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
pub use crystal_ipc::{md5_digest, Md5Hasher};
pub use inflate::inflate_zlib;

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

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
    stage: [u8; 4096],
    stage_len: usize,
    pos: u64,
    max_len: u64,
}

impl<W: Write> RingWriter<W> {
    fn new(inner: W, max_len: u64) -> Self {
        Self {
            writer: BufWriter::with_capacity(64 * 1024, inner),
            ring: vec![0u8; 0x10000],
            stage: [0u8; 4096],
            stage_len: 0,
            pos: 0,
            max_len,
        }
    }

    #[inline]
    fn flush_stage(&mut self) -> io::Result<()> {
        if self.stage_len > 0 {
            self.writer.write_all(&self.stage[..self.stage_len])?;
            self.stage_len = 0;
        }
        Ok(())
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
        self.stage[self.stage_len] = b;
        self.stage_len += 1;
        if self.stage_len == self.stage.len() {
            self.flush_stage()?;
        }
        Ok(())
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
        self.flush_stage()?;
        self.writer.flush()?;
        Ok(self.pos)
    }
}

/// Streaming writer that computes Square Enix's `(len, signed_i8_sum, md5_le_i32)` while writing
/// decoded bytes to disk in a single pass (avoiding a second full read/AV-scan of `.tmp2`).
struct PolMetricsWriter<W: Write> {
    inner: W,
    hasher: Md5Hasher,
    len: u64,
    signed_sum: i32,
}

impl<W: Write> PolMetricsWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Md5Hasher::new(),
            len: 0,
            signed_sum: 0,
        }
    }

    fn finish(mut self) -> io::Result<(u64, i32, i32)> {
        self.inner.flush()?;
        let digest = self.hasher.finalize();
        let md5_word = i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        Ok((self.len, self.signed_sum, md5_word))
    }
}

impl<W: Write> Write for PolMetricsWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        let slice = &buf[..written];
        self.hasher.update(slice);
        let mut s = self.signed_sum;
        for &b in slice {
            s = s.wrapping_add(b as i8 as i32);
        }
        self.signed_sum = s;
        self.len = self.len.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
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

/// Decode a raw `.slc` wire stream (`File` or in-memory slice) whose leading byte is the
/// PlayOnline codec tag (`1` = stored, `3` = RFC 1950 zlib, other = PlayOnline bit-LZSS),
/// returning exact `(len, signed_i8_sum, md5_le_i32)` computed in a single streaming pass.
pub fn decode_slc_wire_with_metrics<R: Read>(
    mut src: R,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<(u64, i32, i32)> {
    let mut header = [0u8; 1];
    src.read_exact(&mut header)?;
    let mut dst = PolMetricsWriter::new(File::create(dst_path)?);
    match header[0] {
        1 => {
            let mut writer = BufWriter::with_capacity(64 * 1024, dst);
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                let n = src.read(&mut buf)?;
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
            writer
                .into_inner()
                .map_err(|e| e.into_error())?
                .finish()
        }
        3 => {
            inflate_zlib(src, &mut dst, max_len, cancel)?;
            dst.finish()
        }
        _ => {
            decode_lzss(src, &mut dst, max_len, cancel)?;
            dst.finish()
        }
    }
}

/// Apply a PlayOnline `.olc` binary delta from any `Read` source against `base_path`, writing the
/// patched result to `dst_path` and returning exact `(len, signed_i8_sum, md5_le_i32)` in one pass.
///
/// Bit opcodes:
/// - `0` + u8 literal
/// - `1, 0` + u16 dist + u8 len (copy from output ring)
/// - `1, 1` + i16 signed offset from current output position + u8 len (copy from base file)
pub fn apply_olc_with_metrics<R: Read>(
    delta_src: R,
    base_path: &Path,
    dst_path: &Path,
    max_len: u64,
    cancel: &AtomicBool,
) -> io::Result<(u64, i32, i32)> {
    let mut bits = PolBitReader::new(delta_src)?;
    let mut base = File::open(base_path)?;
    let base_len = base.metadata()?.len();
    let mut metrics = PolMetricsWriter::new(File::create(dst_path)?);
    {
        let mut out = RingWriter::new(&mut metrics, max_len);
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
        out.finish()?;
    }
    metrics.finish()
}
