//! Zero-disk streaming Microsoft Cabinet (`MSCF` v1.3) `CFFOLDER` splitter feeding `CabWorkerPool`.
//!
//! - Small `CFFOLDER`s (< 4 MiB) are buffered and dispatched as `FolderPayload::Buffered`.
//! - Giant `CFFOLDER`s (such as `data2.cab`'s 362 MiB or `data7.cab`'s 1.29 GiB folder) are
//!   promoted immediately at 4 MiB to `FolderPayload::Streamed` and decoded live in 2 MiB chunks
//!   on a worker thread while HTTP continues streaming — keeping peak RAM bounded (~40 MiB total)
//!   and eliminating single-core tail stalls.

use super::cab_lzx::{parse_cab_header_from_reader, CabExtractTarget, CabFileInfo, CabFolderInfo};
use super::cab_pool::{FolderJob, FolderPayload};
use super::InstallerError;
use crate::util::reject_if_symlink;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;

pub(crate) use super::cab_pool::CabWorkerPool;

const MAX_STREAM_HEADER_BYTES: u64 = 65 * 1024 * 1024;
const DEFAULT_STREAM_PROMOTE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_STREAM_FLUSH_BYTES: usize = 2 * 1024 * 1024;
const STREAM_CHUNK_QUEUE_DEPTH: usize = 16;

struct FeederState {
    folders: Vec<CabFolderInfo>,
    by_folder: Vec<Vec<CabFileInfo>>,
    needed_folders: Vec<bool>,
    data_reserve: usize,
    stream_pos: u64,
    cur_folder: usize,
    block_idx: usize,
    block_hdr: Vec<u8>,
    block_hdr_len: usize,
    block_body_rem: usize,
    cur_buf: Vec<u8>,
    active_stream: Option<SyncSender<Vec<u8>>>,
    cur_folder_done_early: bool,
}

/// Incremental CAB parser that feeds `CFFOLDER`s into a shared `CabWorkerPool` with zero temp
/// files and constant RAM even on multi-gigabyte `CFFOLDER`s.
pub(crate) struct StreamingCabFeeder {
    pool: Arc<CabWorkerPool>,
    label: String,
    is_pol: bool,
    targets: Arc<HashMap<String, CabExtractTarget>>,
    hdr_buf: Vec<u8>,
    expected_cab_len: Option<u64>,
    header_end: Option<usize>,
    state: Option<FeederState>,
    promote_bytes: usize,
    flush_bytes: usize,
}

impl StreamingCabFeeder {
    pub(crate) fn new(
        pool: Arc<CabWorkerPool>,
        label: String,
        is_pol: bool,
        targets: Arc<HashMap<String, CabExtractTarget>>,
    ) -> Self {
        Self {
            pool,
            label,
            is_pol,
            targets,
            hdr_buf: Vec::with_capacity(512 * 1024),
            expected_cab_len: None,
            header_end: None,
            state: None,
            promote_bytes: DEFAULT_STREAM_PROMOTE_BYTES,
            flush_bytes: DEFAULT_STREAM_FLUSH_BYTES,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_stream_thresholds(mut self, promote_bytes: usize, flush_bytes: usize) -> Self {
        self.promote_bytes = promote_bytes.max(1);
        self.flush_bytes = flush_bytes.max(1);
        self
    }

    pub(crate) fn feed(&mut self, data: &[u8]) -> Result<(), InstallerError> {
        self.pool.check_error()?;
        if self.state.is_some() {
            return self.feed_folders(data);
        }
        if self.hdr_buf.len().saturating_add(data.len()) as u64 > MAX_STREAM_HEADER_BYTES {
            return Err(InstallerError::Extract(format!(
                "streaming CAB '{}' header exceeds limit",
                self.label
            )));
        }
        self.hdr_buf.extend_from_slice(data);

        if self.header_end.is_none()
            && let Some((cab_len, first_data)) = probe_cab_header_end(&self.hdr_buf)?
        {
            if first_data > MAX_STREAM_HEADER_BYTES {
                return Err(InstallerError::Extract(format!(
                    "streaming CAB '{}' directory offset {} out of bounds",
                    self.label, first_data
                )));
            }
            self.expected_cab_len = Some(cab_len);
            self.header_end = Some(first_data as usize);
        }

        if let Some(hdr_end) = self.header_end
            && self.hdr_buf.len() >= hdr_end
        {
            let cab_len = self.expected_cab_len.unwrap_or(hdr_end as u64);
            let leftover = self.hdr_buf[hdr_end..].to_vec();
            let header_bytes = std::mem::take(&mut self.hdr_buf);
            let st = self.init_state(&header_bytes[..hdr_end], cab_len, hdr_end as u64)?;
            self.state = Some(st);
            self.flush_zero_block_folders()?;
            if !leftover.is_empty() {
                self.feed_folders(&leftover)?;
            }
        }
        Ok(())
    }

    fn init_state(
        &self,
        header_slice: &[u8],
        cab_len: u64,
        first_data: u64,
    ) -> Result<FeederState, InstallerError> {
        let mut cursor = Cursor::new(header_slice);
        let hdr = parse_cab_header_from_reader(&mut cursor, cab_len, &self.label)?;

        let mut prev_off: Option<u64> = None;
        for fl in hdr.folders.iter().filter(|f| f.num_blocks > 0) {
            if let Some(prev) = prev_off
                && fl.data_offset < prev
            {
                return Err(InstallerError::Extract(format!(
                    "streaming CAB '{}' has non-monotonic folder offsets",
                    self.label
                )));
            }
            prev_off = Some(fl.data_offset);
        }

        let mut by_folder: Vec<Vec<CabFileInfo>> = vec![Vec::new(); hdr.folders.len()];
        let mut parent_dirs: HashSet<PathBuf> = HashSet::new();
        for file in hdr.files {
            if file.folder_index >= hdr.folders.len() {
                return Err(InstallerError::Extract(format!(
                    "CAB file '{}' references out-of-range folder {}",
                    file.name, file.folder_index
                )));
            }
            if let Some(t) = self.targets.get(&file.name) {
                if !t.skip
                    && let Some(parent) = t.dest_path.parent()
                {
                    parent_dirs.insert(parent.to_path_buf());
                }
                by_folder[file.folder_index].push(file);
            }
        }
        for dir in parent_dirs {
            if crate::util::is_real_dir(&dir) {
                continue;
            }
            reject_if_symlink(&dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
            let mut base = dir.as_path();
            while fs::symlink_metadata(base).is_err() {
                let Some(parent) = base.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                base = parent;
            }
            if fs::symlink_metadata(base).is_ok() {
                crate::util::create_dirs_confined(base, &dir)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
            } else {
                fs::create_dir_all(&dir)?;
                reject_if_symlink(&dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
            }
        }

        let mut needed_folders = vec![false; hdr.folders.len()];
        for (idx, list) in by_folder.iter_mut().enumerate() {
            list.sort_by_key(|f| (f.folder_offset, f.uncompressed_size));
            needed_folders[idx] = list
                .iter()
                .any(|f| self.targets.get(&f.name).is_some_and(|t| !t.skip));
        }

        Ok(FeederState {
            folders: hdr.folders,
            by_folder,
            needed_folders,
            data_reserve: hdr.data_reserve_bytes,
            stream_pos: first_data,
            cur_folder: 0,
            block_idx: 0,
            block_hdr: vec![0u8; 8 + hdr.data_reserve_bytes],
            block_hdr_len: 0,
            block_body_rem: 0,
            cur_buf: Vec::with_capacity(self.flush_bytes.min(2 * 1024 * 1024)),
            active_stream: None,
            cur_folder_done_early: false,
        })
    }

    fn flush_zero_block_folders(&mut self) -> Result<(), InstallerError> {
        let Some(st) = self.state.as_mut() else {
            return Ok(());
        };
        while st.cur_folder < st.folders.len() && st.folders[st.cur_folder].num_blocks == 0 {
            let idx = st.cur_folder;
            st.cur_folder += 1;
            st.block_idx = 0;
            if st.needed_folders[idx] {
                let job = FolderJob {
                    is_pol: self.is_pol,
                    folder: st.folders[idx],
                    data_reserve: st.data_reserve,
                    files: std::mem::take(&mut st.by_folder[idx]),
                    targets: Arc::clone(&self.targets),
                    payload: FolderPayload::Buffered(Vec::new()),
                };
                self.pool.submit(job)?;
            }
        }
        Ok(())
    }

    fn push_folder_bytes(&mut self, slice: &[u8]) -> Result<(), InstallerError> {
        let Some(st) = self.state.as_mut() else {
            return Ok(());
        };
        if st.cur_folder_done_early {
            return Ok(());
        }
        st.cur_buf.extend_from_slice(slice);

        if st.active_stream.is_none() && st.cur_buf.len() >= self.promote_bytes {
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(STREAM_CHUNK_QUEUE_DEPTH);
            let first_chunk = std::mem::take(&mut st.cur_buf);
            let idx = st.cur_folder;
            let job = FolderJob {
                is_pol: self.is_pol,
                folder: st.folders[idx],
                data_reserve: st.data_reserve,
                files: std::mem::take(&mut st.by_folder[idx]),
                targets: Arc::clone(&self.targets),
                payload: FolderPayload::Streamed(rx),
            };
            let _ = tx.send(first_chunk);
            self.pool.submit(job)?;
            st.active_stream = Some(tx);
            return Ok(());
        }

        if st.active_stream.is_some() && st.cur_buf.len() >= self.flush_bytes {
            let chunk = std::mem::take(&mut st.cur_buf);
            if let Some(ref tx) = st.active_stream
                && tx.send(chunk).is_err()
            {
                self.pool.check_error()?;
                st.active_stream = None;
                st.cur_folder_done_early = true;
            }
        }
        Ok(())
    }

    fn complete_current_folder(&mut self, needed: bool) -> Result<(), InstallerError> {
        let Some(st) = self.state.as_mut() else {
            return Ok(());
        };
        let idx = st.cur_folder;
        let tail = std::mem::take(&mut st.cur_buf);
        let stream_tx = st.active_stream.take();
        let done_early = st.cur_folder_done_early;
        st.cur_folder += 1;
        st.block_idx = 0;
        st.cur_folder_done_early = false;

        if needed && !done_early {
            if let Some(tx) = stream_tx {
                if !tail.is_empty() && tx.send(tail).is_err() {
                    self.pool.check_error()?;
                }
                drop(tx);
            } else {
                let job = FolderJob {
                    is_pol: self.is_pol,
                    folder: st.folders[idx],
                    data_reserve: st.data_reserve,
                    files: std::mem::take(&mut st.by_folder[idx]),
                    targets: Arc::clone(&self.targets),
                    payload: FolderPayload::Buffered(tail),
                };
                self.pool.submit(job)?;
            }
        }
        self.flush_zero_block_folders()
    }

    fn feed_folders(&mut self, mut data: &[u8]) -> Result<(), InstallerError> {
        while !data.is_empty() {
            let (hdr_len, folder, needed, stream_pos, block_hdr_len, block_body_rem, block_idx) = {
                let Some(st) = self.state.as_ref() else {
                    return Ok(());
                };
                if st.cur_folder >= st.folders.len() {
                    return Ok(());
                }
                (
                    8 + st.data_reserve,
                    st.folders[st.cur_folder],
                    st.needed_folders[st.cur_folder],
                    st.stream_pos,
                    st.block_hdr_len,
                    st.block_body_rem,
                    st.block_idx,
                )
            };

            if block_idx == 0 && block_hdr_len == 0 && block_body_rem == 0 {
                if stream_pos > folder.data_offset {
                    return Err(InstallerError::Extract(format!(
                        "streaming CAB '{}' overlapping folder (pos={} > offset={})",
                        self.label, stream_pos, folder.data_offset
                    )));
                }
                if stream_pos < folder.data_offset {
                    let gap = (folder.data_offset - stream_pos) as usize;
                    let skip = gap.min(data.len());
                    data = &data[skip..];
                    if let Some(st) = self.state.as_mut() {
                        st.stream_pos += skip as u64;
                    }
                    continue;
                }
            }

            if block_body_rem > 0 {
                let take = block_body_rem.min(data.len());
                let slice = &data[..take];
                data = &data[take..];
                if needed {
                    self.push_folder_bytes(slice)?;
                }
                let folder_finished = {
                    let st = self.state.as_mut().expect("state initialized");
                    st.stream_pos += take as u64;
                    st.block_body_rem -= take;
                    if st.block_body_rem == 0 {
                        st.block_idx += 1;
                        st.block_idx == folder.num_blocks
                    } else {
                        false
                    }
                };
                if folder_finished {
                    self.complete_current_folder(needed)?;
                }
                continue;
            }

            let need_hdr = hdr_len - block_hdr_len;
            let take = need_hdr.min(data.len());
            let (hdr_complete, hdr_copy, cb_data) = {
                let st = self.state.as_mut().expect("state initialized");
                st.block_hdr[st.block_hdr_len..st.block_hdr_len + take]
                    .copy_from_slice(&data[..take]);
                st.block_hdr_len += take;
                st.stream_pos += take as u64;
                if st.block_hdr_len == hdr_len {
                    let cb = u16::from_le_bytes([st.block_hdr[4], st.block_hdr[5]]) as usize;
                    let copy = st.block_hdr[..hdr_len].to_vec();
                    st.block_hdr_len = 0;
                    st.block_body_rem = cb;
                    (true, copy, cb)
                } else {
                    (false, Vec::new(), 0)
                }
            };
            data = &data[take..];

            if hdr_complete {
                if needed {
                    self.push_folder_bytes(&hdr_copy)?;
                }
                if cb_data == 0 {
                    let folder_finished = {
                        let st = self.state.as_mut().expect("state initialized");
                        st.block_idx += 1;
                        st.block_idx == folder.num_blocks
                    };
                    if folder_finished {
                        self.complete_current_folder(needed)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate that all folders in this CAB finished arriving and close any active folder stream,
    /// returning immediately without waiting for `CabWorkerPool` to drain (zero inter-CAB barrier).
    pub(crate) fn finish(mut self) -> Result<(), InstallerError> {
        if self.state.is_none() {
            return Err(InstallerError::Extract(format!(
                "streaming CAB '{}' ended before header completed",
                self.label
            )));
        }
        self.flush_zero_block_folders()?;
        let st = self.state.take().expect("state present");
        drop(st.active_stream);
        self.pool.check_error()?;
        if st.cur_folder < st.folders.len() {
            return Err(InstallerError::Extract(format!(
                "streaming CAB '{}' truncated at folder {}/{}",
                self.label,
                st.cur_folder,
                st.folders.len()
            )));
        }
        Ok(())
    }
}

/// Stream a CAB file on disk sequentially into a shared `CabWorkerPool`.
pub(crate) fn feed_cab_file_to_pool<F>(
    path: &Path,
    pool: &Arc<CabWorkerPool>,
    targets: Arc<HashMap<String, CabExtractTarget>>,
    is_pol: bool,
    mut on_chunk: F,
) -> Result<(), InstallerError>
where
    F: FnMut() -> Result<(), InstallerError>,
{
    let label = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.cab")
        .to_string();
    let mut file = crate::util::open_sequential_read(path)?;
    let mut feeder = StreamingCabFeeder::new(Arc::clone(pool), label, is_pol, targets);
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        feeder.feed(&buf[..n])?;
        on_chunk()?;
    }
    feeder.finish()
}

/// Inspect buffered leading CAB bytes to determine `(cb_cabinet, first_folder_data_offset)` once
/// the `CFFOLDER` table has arrived. Returns `Ok(None)` if more header bytes are needed.
fn probe_cab_header_end(buf: &[u8]) -> Result<Option<(u64, u64)>, InstallerError> {
    if buf.len() < 36 {
        return Ok(None);
    }
    if &buf[0..4] != b"MSCF" {
        return Err(InstallerError::Extract("invalid streaming CAB magic".into()));
    }
    let cb_cabinet = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as u64;
    let coff_files = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as u64;
    let num_folders = u16::from_le_bytes([buf[26], buf[27]]) as usize;
    let flags = u16::from_le_bytes([buf[30], buf[31]]);

    let mut pos = 36usize;
    let mut folder_reserve = 0usize;
    if (flags & 0x0004) != 0 {
        if pos + 4 > buf.len() {
            return Ok(None);
        }
        let hdr_reserve = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
        folder_reserve = buf[pos + 2] as usize;
        pos += 4 + hdr_reserve;
        if pos > buf.len() {
            return Ok(None);
        }
    }
    for flag in [0x0001u16, 0x0002u16] {
        if (flags & flag) != 0 {
            for _ in 0..2 {
                let Some(nul) = buf[pos..].iter().position(|&b| b == 0) else {
                    if buf.len() - pos > 512 {
                        return Err(InstallerError::Extract(
                            "unterminated streaming CAB header string".into(),
                        ));
                    }
                    return Ok(None);
                };
                pos += nul + 1;
            }
        }
    }
    let folder_entry_sz = 8 + folder_reserve;
    let folders_end = pos.saturating_add(num_folders.saturating_mul(folder_entry_sz));
    if folders_end > buf.len() {
        return Ok(None);
    }
    let mut first_data = cb_cabinet;
    for i in 0..num_folders {
        let off_pos = pos + i * folder_entry_sz;
        let d_off = u32::from_le_bytes([
            buf[off_pos],
            buf[off_pos + 1],
            buf[off_pos + 2],
            buf[off_pos + 3],
        ]) as u64;
        let num_blocks = u16::from_le_bytes([buf[off_pos + 4], buf[off_pos + 5]]);
        if num_blocks > 0 {
            if d_off > cb_cabinet {
                return Err(InstallerError::Extract(format!(
                    "streaming CAB folder offset {d_off} exceeds cabinet size {cb_cabinet}"
                )));
            }
            first_data = first_data.min(d_off);
        }
    }
    if first_data < folders_end as u64 || first_data < coff_files || first_data > cb_cabinet {
        return Err(InstallerError::Extract(format!(
            "invalid streaming CAB header layout (first_data={first_data}, coff_files={coff_files}, folders_end={folders_end}, cb_cabinet={cb_cabinet})"
        )));
    }
    Ok(Some((cb_cabinet, first_data)))
}
