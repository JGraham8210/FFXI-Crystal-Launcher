//! Pure-Rust Microsoft Cabinet (`MSCF` v1.3) parser and parallel `LZX:15..21` / `NONE` extractor.
//!
//! Decompresses independent `CFFOLDER` streams across all CPU cores directly into the target
//! directory, skipping outdated files (when streaming updates concurrently over `POLP`), setting
//! MS-DOS file timestamps on the open handle prior to `CloseHandle` (preventing double Windows
//! Defender scans), and computing Square Enix `(len, signed_sum, md5_word)` signatures on the fly.

use super::cab_writer::{
    apply_dos_mtime, dos_datetime_to_system_time, AsyncFileWriter, PendingFileWrite,
    ASYNC_FILE_BUF_LIMIT,
};
use super::lzx::{LzxDecoder, LZX_FRAME_SIZE};
use super::InstallerError;
use crate::pol_codecs::Md5Hasher;
use crate::updater::manifest::FileMetrics;
use crate::updater::scan_cache::system_time_to_pair;
use crate::util::{reject_if_symlink, rename_with_retry};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;

const CAB_MAGIC: &[u8; 4] = b"MSCF";
const MAX_CAB_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ACTIVE_CAB_FILES: usize = 1024;
const MAX_ACTIVE_STREAMED_FDS: usize = 64;

#[derive(Debug, Clone, Copy)]
pub(crate) struct CabFolderInfo {
    pub(crate) data_offset: u64,
    pub(crate) num_blocks: usize,
    pub(crate) comp_type: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct CabFileInfo {
    pub(crate) name: String,
    pub(crate) uncompressed_size: u32,
    pub(crate) folder_offset: u32,
    pub(crate) folder_index: usize,
    pub(crate) dos_date: u16,
    pub(crate) dos_time: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct CabHeader {
    pub(crate) data_reserve_bytes: usize,
    pub(crate) folders: Vec<CabFolderInfo>,
    pub(crate) files: Vec<CabFileInfo>,
}

/// Target instruction for a single CAB entry during parallel extraction.
#[derive(Debug, Clone)]
pub(crate) struct CabExtractTarget {
    /// Destination file path on disk (ignored if `skip == true`).
    pub(crate) dest_path: PathBuf,
    /// Normalized lowercase cache key (e.g. `rom/0/1.dat`) for seeding `VerifyCache`.
    pub(crate) cache_key: String,
    /// If `true`, advance past this file's bytes in the LZX stream without touching disk.
    pub(crate) skip: bool,
    /// Optional 16-byte expected MD5 from `MsiFileHash` for instant integrity validation.
    pub(crate) expected_md5: Option<[u8; 16]>,
}

/// Result produced for every written file so the caller can seed `VerifyCache` immediately.
#[derive(Debug, Clone)]
pub(crate) struct ExtractedFileStamp {
    pub(crate) cache_key: String,
    pub(crate) mtime: (i64, u32),
    pub(crate) metrics: FileMetrics,
}

pub(crate) fn parse_cab_header_from_reader<R: Read + Seek>(
    f: &mut R,
    file_len: u64,
    label: &str,
) -> Result<CabHeader, InstallerError> {
    let mut hdr = [0u8; 36];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != CAB_MAGIC {
        return Err(InstallerError::Extract(format!(
            "invalid CAB magic in {label}"
        )));
    }
    let coff_files = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
    let num_folders = u16::from_le_bytes([hdr[26], hdr[27]]) as usize;
    let num_files = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
    let flags = u16::from_le_bytes([hdr[30], hdr[31]]);

    let (mut folder_reserve, mut data_reserve) = (0usize, 0usize);
    if (flags & 0x0004) != 0 {
        let mut r = [0u8; 4];
        f.read_exact(&mut r)?;
        let hdr_reserve = u16::from_le_bytes([r[0], r[1]]) as i64;
        folder_reserve = r[2] as usize;
        data_reserve = r[3] as usize;
        if hdr_reserve > 0 {
            f.seek(SeekFrom::Current(hdr_reserve))?;
        }
    }
    if (flags & 0x0001) != 0 {
        skip_cstr(f)?;
        skip_cstr(f)?;
    }
    if (flags & 0x0002) != 0 {
        skip_cstr(f)?;
        skip_cstr(f)?;
    }

    let mut folders = Vec::with_capacity(num_folders);
    let mut fbuf = vec![0u8; 8 + folder_reserve];
    for _ in 0..num_folders {
        f.read_exact(&mut fbuf)?;
        folders.push(CabFolderInfo {
            data_offset: u32::from_le_bytes([fbuf[0], fbuf[1], fbuf[2], fbuf[3]]) as u64,
            num_blocks: u16::from_le_bytes([fbuf[4], fbuf[5]]) as usize,
            comp_type: u16::from_le_bytes([fbuf[6], fbuf[7]]),
        });
    }

    f.seek(SeekFrom::Start(coff_files))?;
    // Read the entire CFFILE directory region in one sequential buffered pass.
    let first_data = folders
        .iter()
        .filter(|fl| fl.num_blocks > 0)
        .map(|fl| fl.data_offset)
        .min()
        .unwrap_or(file_len)
        .min(file_len);
    let raw_dir_len = first_data.saturating_sub(coff_files);
    if coff_files > file_len || raw_dir_len > MAX_CAB_DIR_BYTES {
        return Err(InstallerError::Extract(format!(
            "CAB directory out of bounds (coff_files={coff_files}, len={raw_dir_len})"
        )));
    }
    let dir_len = raw_dir_len as usize;
    let mut dir_bytes = vec![0u8; dir_len];
    f.read_exact(&mut dir_bytes)?;

    let mut files = Vec::with_capacity(num_files.min(dir_len / 17));
    let mut cur = 0usize;
    for _ in 0..num_files {
        if cur + 17 > dir_bytes.len() {
            return Err(InstallerError::Extract("truncated CAB CFFILE table".into()));
        }
        let d = &dir_bytes[cur..cur + 16];
        let uncompressed_size = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        let folder_offset = u32::from_le_bytes([d[4], d[5], d[6], d[7]]);
        let folder_index = u16::from_le_bytes([d[8], d[9]]) as usize;
        let dos_date = u16::from_le_bytes([d[10], d[11]]);
        let dos_time = u16::from_le_bytes([d[12], d[13]]);
        cur += 16;
        let nul = dir_bytes[cur..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| InstallerError::Extract("unterminated CAB filename".into()))?;
        let name = String::from_utf8_lossy(&dir_bytes[cur..cur + nul]).into_owned();
        cur += nul + 1;
        files.push(CabFileInfo {
            name,
            uncompressed_size,
            folder_offset,
            folder_index,
            dos_date,
            dos_time,
        });
    }

    Ok(CabHeader {
        data_reserve_bytes: data_reserve,
        folders,
        files,
    })
}

fn skip_cstr<R: Read>(f: &mut R) -> Result<(), InstallerError> {
    let mut b = [0u8; 1];
    for _ in 0..512 {
        f.read_exact(&mut b)?;
        if b[0] == 0 {
            return Ok(());
        }
    }
    Err(InstallerError::Extract("unterminated CAB header string".into()))
}

/// RAII sibling temp file for large (`> 2 MiB`) streamed CAB extractions.
/// Drops the file handle before unlinking on Windows so any mid-file cancel, truncation,
/// or MD5 mismatch leaves zero corrupt/partial files at `dest_path`.
struct StreamedTemp {
    dest_path: PathBuf,
    temp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    hasher: Md5Hasher,
    signed_sum: i32,
    committed: bool,
}

impl Drop for StreamedTemp {
    fn drop(&mut self) {
        self.writer.take();
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

enum WriteTarget {
    Buffered { dest_path: PathBuf, buf: Vec<u8> },
    Streamed(StreamedTemp),
}

struct ActiveWriteFile {
    target: WriteTarget,
    written: u64,
    expected_size: u64,
    expected_md5: Option<[u8; 16]>,
    cache_key: String,
    dos_time: Option<SystemTime>,
}

impl ActiveWriteFile {
    fn open(target: &CabExtractTarget, file_info: &CabFileInfo) -> Result<Self, InstallerError> {
        let exp = file_info.uncompressed_size as usize;
        let wt = if exp <= ASYNC_FILE_BUF_LIMIT {
            WriteTarget::Buffered {
                dest_path: target.dest_path.clone(),
                buf: Vec::with_capacity(exp),
            }
        } else {
            reject_if_symlink(&target.dest_path)
                .map_err(|e| InstallerError::Extract(e.to_string()))?;
            let parent = target
                .dest_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let fname = target
                .dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("cab");
            let temp_path = parent.join(format!(
                ".{fname}.{:016x}.cab.tmp",
                rand::random::<u64>()
            ));
            reject_if_symlink(&temp_path)
                .map_err(|e| InstallerError::Extract(e.to_string()))?;
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            WriteTarget::Streamed(StreamedTemp {
                dest_path: target.dest_path.clone(),
                temp_path,
                writer: Some(BufWriter::with_capacity(256 * 1024, f)),
                hasher: Md5Hasher::new(),
                signed_sum: 0,
                committed: false,
            })
        };
        Ok(Self {
            target: wt,
            written: 0,
            expected_size: u64::from(file_info.uncompressed_size),
            expected_md5: target.expected_md5,
            cache_key: target.cache_key.clone(),
            dos_time: dos_datetime_to_system_time(file_info.dos_date, file_info.dos_time),
        })
    }

    fn write_slice(&mut self, data: &[u8]) -> Result<(), InstallerError> {
        match &mut self.target {
            WriteTarget::Buffered { buf, .. } => buf.extend_from_slice(data),
            WriteTarget::Streamed(st) => {
                if let Some(writer) = st.writer.as_mut() {
                    writer.write_all(data)?;
                }
                st.hasher.update(data);
                let mut s = st.signed_sum;
                for &b in data {
                    s = s.wrapping_add(b as i8 as i32);
                }
                st.signed_sum = s;
            }
        }
        self.written = self.written.saturating_add(data.len() as u64);
        Ok(())
    }

    fn finish(
        self,
        display_name: &str,
        async_writer: (&AsyncFileWriter, bool),
    ) -> Result<Option<ExtractedFileStamp>, InstallerError> {
        if self.written != self.expected_size {
            return Err(InstallerError::Extract(format!(
                "CAB extracted size mismatch for '{display_name}' ({} != {})",
                self.written, self.expected_size
            )));
        }
        match self.target {
            WriteTarget::Buffered { dest_path, buf } => {
                async_writer.0.enqueue(PendingFileWrite {
                    is_pol: async_writer.1,
                    dest_path,
                    buf,
                    expected_md5: self.expected_md5,
                    cache_key: self.cache_key,
                    dos_time: self.dos_time,
                })?;
                Ok(None)
            }
            WriteTarget::Streamed(mut st) => {
                let digest = std::mem::replace(&mut st.hasher, Md5Hasher::new()).finalize();
                if let Some(exp) = self.expected_md5
                    && digest != exp
                {
                    return Err(InstallerError::Extract(format!(
                        "CAB MD5 integrity mismatch for '{display_name}'"
                    )));
                }
                let writer = st.writer.take().ok_or_else(|| {
                    InstallerError::Extract(format!(
                        "CAB streamed writer already closed for '{display_name}'"
                    ))
                })?;
                let f = writer.into_inner().map_err(|e| e.into_error())?;
                let actual_mtime = apply_dos_mtime(&f, self.dos_time);
                drop(f);
                reject_if_symlink(&st.dest_path)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
                super::cab_writer::make_file_writable(&st.dest_path);
                rename_with_retry(&st.temp_path, &st.dest_path)?;
                st.committed = true;
                let md5_word = i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
                Ok(Some(ExtractedFileStamp {
                    cache_key: self.cache_key,
                    mtime: system_time_to_pair(actual_mtime),
                    metrics: FileMetrics {
                        len: self.written,
                        signed_sum: st.signed_sum,
                        md5_word,
                    },
                }))
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared parallel folder worker keeps scratch buffers thread-local across CAB pool workers"
)]
pub(super) fn extract_one_folder<R: Read>(
    reader: &mut R,
    folder: CabFolderInfo,
    data_reserve_bytes: usize,
    folder_files: &[&CabFileInfo],
    targets: &HashMap<String, CabExtractTarget>,
    lzx_scratch: &mut Option<LzxDecoder>,
    comp_buf: &mut Vec<u8>,
    out_frame: &mut [u8],
    cancel: &AtomicBool,
    local_stamps: &mut Vec<ExtractedFileStamp>,
    bytes_done: &AtomicU64,
    files_done: &AtomicUsize,
    async_writer: (&AsyncFileWriter, bool),
) -> Result<(), InstallerError> {
    let method = folder.comp_type & 0x000F;
    let window_bits = ((folder.comp_type >> 8) & 0x1F) as usize;
    match method {
        0 => {}
        3 => {
            if !(15..=21).contains(&window_bits) {
                return Err(InstallerError::Extract(format!(
                    "unsupported CAB LZX window bits {window_bits}"
                )));
            }
            match lzx_scratch {
                Some(dec) if dec.window_bits == window_bits => dec.reset(),
                _ => *lzx_scratch = Some(LzxDecoder::new(window_bits)),
            }
        }
        other => {
            return Err(InstallerError::Extract(format!(
                "unsupported CAB compression method {other} (type={:#06x})",
                folder.comp_type
            )));
        }
    }

    // Stop decompressing early once we pass the last non-skipped file in this folder!
    let max_needed_end: u64 = folder_files
        .iter()
        .filter(|f| targets.get(&f.name).is_some_and(|t| !t.skip))
        .map(|f| u64::from(f.folder_offset) + u64::from(f.uncompressed_size))
        .max()
        .unwrap_or(0);

    let mut file_idx = 0usize;
    let mut active_files: Vec<(u64, u64, ActiveWriteFile)> = Vec::new();
    let mut folder_pos: u64 = 0;
    let mut hdr_buf = [0u8; 8];
    let mut reserve_discard = [0u8; 256];

    // Emit any zero-length files sitting at offset 0 before first frame.
    flush_zero_len_files(folder_files, targets, &mut file_idx, folder_pos, async_writer)?;

    for _ in 0..folder.num_blocks {
        if cancel.load(Ordering::Relaxed) {
            return Err(InstallerError::Cancelled);
        }
        if folder_pos >= max_needed_end && active_files.is_empty() {
            break;
        }
        reader.read_exact(&mut hdr_buf)?;
        let cb_data = u16::from_le_bytes([hdr_buf[4], hdr_buf[5]]) as usize;
        let cb_uncomp = u16::from_le_bytes([hdr_buf[6], hdr_buf[7]]) as usize;
        if cb_uncomp > LZX_FRAME_SIZE {
            return Err(InstallerError::Extract(format!(
                "CAB CFDATA uncompressed size {cb_uncomp} exceeds 32768"
            )));
        }
        if data_reserve_bytes > 0 {
            let mut rem = data_reserve_bytes;
            while rem > 0 {
                let take = rem.min(reserve_discard.len());
                reader.read_exact(&mut reserve_discard[..take])?;
                rem -= take;
            }
        }
        comp_buf.resize(cb_data, 0);
        reader.read_exact(comp_buf)?;

        let plain: &[u8] = if method == 0 {
            if cb_data != cb_uncomp {
                return Err(InstallerError::Extract("corrupt uncompressed CFDATA size".into()));
            }
            comp_buf.as_slice()
        } else {
            let dec = lzx_scratch.as_mut().expect("LZX decoder initialized");
            dec.decompress_frame(comp_buf, &mut out_frame[..cb_uncomp])?;
            &out_frame[..cb_uncomp]
        };

        let frame_start = folder_pos;
        let frame_end = folder_pos + cb_uncomp as u64;

        // Open every non-skipped file starting before `frame_end` (handles WiX smart-cab
        // deduplicated files that share an identical `(iFolder, uoffFolderStart)` range!).
        while file_idx < folder_files.len() {
            let fi = folder_files[file_idx];
            let f_start = u64::from(fi.folder_offset);
            let f_end = f_start + u64::from(fi.uncompressed_size);
            if f_start >= frame_end {
                break;
            }
            let Some(target) = targets.get(&fi.name) else {
                file_idx += 1;
                continue;
            };
            file_idx += 1;
            if target.skip {
                continue;
            }
            // Fast path: files contained completely inside this single <=32 KiB frame (including
            // hundreds of tiny FFXI `.DAT`s or WiX smart-cab duplicates) bypass `active_files`.
            if f_start >= frame_start && f_end <= frame_end {
                let start_u = (f_start - frame_start) as usize;
                let end_u = (f_end - frame_start) as usize;
                async_writer.0.enqueue(PendingFileWrite {
                    is_pol: async_writer.1,
                    dest_path: target.dest_path.clone(),
                    buf: plain[start_u..end_u].to_vec(),
                    expected_md5: target.expected_md5,
                    cache_key: target.cache_key.clone(),
                    dos_time: dos_datetime_to_system_time(fi.dos_date, fi.dos_time),
                })?;
                continue;
            }
            if fi.uncompressed_size == 0 {
                let wr = ActiveWriteFile::open(target, fi)?;
                let _ = wr.finish(&target.cache_key, async_writer)?;
                continue;
            }
            if active_files.len() >= MAX_ACTIVE_CAB_FILES {
                return Err(InstallerError::Extract(format!(
                    "CAB folder exceeded {MAX_ACTIVE_CAB_FILES} concurrently spanning files"
                )));
            }
            if (fi.uncompressed_size as usize) > ASYNC_FILE_BUF_LIMIT {
                let open_fds = active_files
                    .iter()
                    .filter(|(_, _, wr)| matches!(wr.target, WriteTarget::Streamed { .. }))
                    .count();
                if open_fds >= MAX_ACTIVE_STREAMED_FDS {
                    return Err(InstallerError::Extract(format!(
                        "CAB folder exceeded {MAX_ACTIVE_STREAMED_FDS} concurrently open large files"
                    )));
                }
            }
            active_files.push((f_start, f_end, ActiveWriteFile::open(target, fi)?));
        }

        let mut i = 0usize;
        while i < active_files.len() {
            let (f_start, f_end, _) = active_files[i];
            let start_u = (f_start.max(frame_start) - frame_start) as usize;
            let end_u = (f_end.min(frame_end) - frame_start) as usize;
            if end_u > start_u {
                active_files[i].2.write_slice(&plain[start_u..end_u])?;
            }
            if f_end <= frame_end {
                let (_, _, wr) = active_files.swap_remove(i);
                let sz = wr.expected_size;
                let key = wr.cache_key.clone();
                if let Some(stamp) = wr.finish(&key, async_writer)? {
                    local_stamps.push(stamp);
                    bytes_done.fetch_add(sz, Ordering::Relaxed);
                    files_done.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                i += 1;
            }
        }

        folder_pos = frame_end;
        // Emit any zero-length files sitting exactly on `frame_end` (including end-of-folder).
        flush_zero_len_files(folder_files, targets, &mut file_idx, folder_pos, async_writer)?;
    }

    flush_zero_len_files(folder_files, targets, &mut file_idx, folder_pos, async_writer)?;

    if let Some((_, _, wr)) = active_files.pop() {
        return Err(InstallerError::Extract(format!(
            "CAB folder ended before completing '{}'",
            wr.cache_key
        )));
    }
    if let Some(missed) = folder_files[file_idx..]
        .iter()
        .find(|fi| targets.get(&fi.name).is_some_and(|t| !t.skip))
    {
        return Err(InstallerError::Extract(format!(
            "CAB folder truncated before '{}' (offset {}, folder ended at {folder_pos})",
            missed.name, missed.folder_offset
        )));
    }
    Ok(())
}

fn flush_zero_len_files(
    folder_files: &[&CabFileInfo],
    targets: &HashMap<String, CabExtractTarget>,
    file_idx: &mut usize,
    cur_pos: u64,
    async_writer: (&AsyncFileWriter, bool),
) -> Result<(), InstallerError> {
    while *file_idx < folder_files.len() {
        let fi = folder_files[*file_idx];
        if u64::from(fi.folder_offset) > cur_pos {
            break;
        }
        let Some(target) = targets.get(&fi.name) else {
            *file_idx += 1;
            continue;
        };
        if target.skip {
            *file_idx += 1;
            continue;
        }
        if fi.uncompressed_size != 0 {
            break;
        }
        let wr = ActiveWriteFile::open(target, fi)?;
        let _ = wr.finish(&target.cache_key, async_writer)?;
        *file_idx += 1;
    }
    Ok(())
}
