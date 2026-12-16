//! Zero-temp parallel HTTPS range reader feeding `FXPK` v1 directly from Square Enix's official
//! `download.playonline.com` CDN with a strict bounded in-memory reorder window.
//!
//! Eliminates writing ~6.32 GiB of `.p01..p0N` files to disk before extraction while keeping peak
//! network-buffer RAM bounded to ~192 MiB (Windows) / ~256 MiB (Linux).

use super::fxpk_tar::{
    fxpk_part_url, official_manifest_url, parse_official_manifest, FxpkByteSource,
    OfficialManifest, FFXI_DOWNLOADER_USER_AGENT,
};
use super::transport::{download_range_chunk, fetch_manifest_json, RangeTransport};
use super::InstallerError;
use crystal_ipc::Region;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

#[cfg(windows)]
const STREAM_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(not(windows))]
const STREAM_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(windows)]
const STREAM_WORKERS: usize = 16;
#[cfg(not(windows))]
const STREAM_WORKERS: usize = 12;

#[cfg(windows)]
const STREAM_MAX_WINDOW: usize = 24;
#[cfg(not(windows))]
const STREAM_MAX_WINDOW: usize = 16;

const MAX_CHUNK_RETRIES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StreamChunkTask {
    pub(super) seq: u64,
    pub(super) url: String,
    pub(super) start: u64,
    pub(super) end: u64,
}

impl StreamChunkTask {
    pub(super) fn expected_len(&self) -> usize {
        self.end.saturating_sub(self.start).saturating_add(1) as usize
    }
}

/// Split an official `FXPK` manifest's ordered parts into contiguous byte-range tasks.
pub(super) fn build_fxpk_stream_chunks(
    region: Region,
    manifest: &OfficialManifest,
    chunk_size: u64,
) -> Vec<StreamChunkTask> {
    let step = chunk_size.max(1);
    let mut tasks = Vec::new();
    let mut seq = 0u64;
    for part in &manifest.parts {
        let url = fxpk_part_url(region, &part.name);
        let mut offset = 0u64;
        while offset < part.size {
            let end = offset.saturating_add(step).min(part.size).saturating_sub(1);
            tasks.push(StreamChunkTask {
                seq,
                url: url.clone(),
                start: offset,
                end,
            });
            seq += 1;
            offset = end.saturating_add(1);
        }
    }
    tasks
}

/// Fetch and strictly validate Square Enix's official `manifest_{us,eu,jp}.json`.
pub(super) fn fetch_online_fxpk_manifest(region: Region) -> Result<OfficialManifest, InstallerError> {
    let raw = fetch_manifest_json(official_manifest_url(region))?;
    parse_official_manifest(&raw, region)
}

struct ReorderState {
    next_dispatch: usize,
    next_consume: u64,
    active_workers: usize,
    ready: BTreeMap<u64, Vec<u8>>,
    error: Option<InstallerError>,
    closed: bool,
}

struct WorkerExitGuard {
    shared: Arc<(Mutex<ReorderState>, Condvar)>,
    local_abort: Arc<AtomicBool>,
    total_chunks: u64,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let panicked = std::thread::panicking();
        if panicked {
            self.local_abort.store(true, Ordering::Release);
        }
        if let Ok(mut st) = self.shared.0.lock() {
            st.active_workers = st.active_workers.saturating_sub(1);
            if panicked {
                if st.error.is_none() {
                    st.error = Some(InstallerError::Network(
                        "HTTP FXPK stream worker panicked".into(),
                    ));
                }
                st.closed = true;
            } else if st.active_workers == 0 && st.next_consume < self.total_chunks && st.ready.is_empty()
            {
                st.closed = true;
            }
        }
        self.shared.1.notify_all();
    }
}

/// Parallel HTTPS range-transfer `FxpkByteSource` with bounded in-order chunk delivery.
pub(super) struct HttpFxpkStreamReader {
    shared: Arc<(Mutex<ReorderState>, Condvar)>,
    cancel: Arc<AtomicBool>,
    ext_abort: Arc<AtomicBool>,
    local_abort: Arc<AtomicBool>,
    bytes_downloaded: Arc<AtomicU64>,
    workers: Vec<JoinHandle<()>>,
    total_chunks: u64,
    next_seq: u64,
    cur_chunk: Vec<u8>,
    cur_pos: usize,
}

impl HttpFxpkStreamReader {
    pub(super) fn start(
        region: Region,
        manifest: &OfficialManifest,
        cancel: Arc<AtomicBool>,
        ext_abort: Arc<AtomicBool>,
    ) -> Result<Self, InstallerError> {
        let tasks = build_fxpk_stream_chunks(region, manifest, STREAM_CHUNK_BYTES);
        if tasks.is_empty() {
            return Err(InstallerError::Network(
                "official FXPK manifest contains no downloadable chunks".into(),
            ));
        }
        Self::start_with_fetcher(
            tasks,
            STREAM_MAX_WINDOW,
            STREAM_WORKERS,
            cancel,
            ext_abort,
            || RangeTransport::new(Some(FFXI_DOWNLOADER_USER_AGENT)),
            |transport, task, cancel_flag, abort_flag, bytes_dl| {
                fetch_chunk_with_retries(transport, task, cancel_flag, abort_flag, bytes_dl)
            },
        )
    }

    pub(super) fn start_with_fetcher<T, Init, Fetch>(
        tasks: Vec<StreamChunkTask>,
        max_window: usize,
        worker_cap: usize,
        cancel: Arc<AtomicBool>,
        ext_abort: Arc<AtomicBool>,
        init_worker: Init,
        fetch_chunk: Fetch,
    ) -> Result<Self, InstallerError>
    where
        Init: Fn() -> T + Send + Sync + 'static,
        Fetch: Fn(
                &mut T,
                &StreamChunkTask,
                &AtomicBool,
                &AtomicBool,
                &AtomicU64,
            ) -> Result<Vec<u8>, InstallerError>
            + Send
            + Sync
            + 'static,
    {
        let total_chunks = tasks.len() as u64;
        let window = max_window.max(1);
        let worker_count = worker_cap.clamp(1, tasks.len().max(1));
        let tasks_arc = Arc::new(tasks);
        let shared = Arc::new((
            Mutex::new(ReorderState {
                next_dispatch: 0,
                next_consume: 0,
                active_workers: worker_count,
                ready: BTreeMap::new(),
                error: None,
                closed: false,
            }),
            Condvar::new(),
        ));
        let local_abort = Arc::new(AtomicBool::new(false));
        let bytes_downloaded = Arc::new(AtomicU64::new(0));
        let init_arc = Arc::new(init_worker);
        let fetch_arc = Arc::new(fetch_chunk);

        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let tasks_w = Arc::clone(&tasks_arc);
            let shared_w = Arc::clone(&shared);
            let cancel_w = Arc::clone(&cancel);
            let ext_abort_w = Arc::clone(&ext_abort);
            let abort_w = Arc::clone(&local_abort);
            let bytes_w = Arc::clone(&bytes_downloaded);
            let init_w = Arc::clone(&init_arc);
            let fetch_w = Arc::clone(&fetch_arc);
            workers.push(std::thread::spawn(move || {
                let _exit_guard = WorkerExitGuard {
                    shared: Arc::clone(&shared_w),
                    local_abort: Arc::clone(&abort_w),
                    total_chunks,
                };
                let mut transport = init_w();
                loop {
                    if ext_abort_w.load(Ordering::Acquire) {
                        abort_w.store(true, Ordering::Release);
                    }
                    let task_idx = {
                        let Ok(mut st) = shared_w.0.lock() else {
                            return;
                        };
                        while !st.closed
                            && st.error.is_none()
                            && !cancel_w.load(Ordering::Acquire)
                            && !ext_abort_w.load(Ordering::Acquire)
                            && !abort_w.load(Ordering::Acquire)
                            && st.next_dispatch < tasks_w.len()
                            && (st.next_dispatch as u64).saturating_sub(st.next_consume)
                                >= window as u64
                        {
                            let Ok((g, _)) =
                                shared_w.1.wait_timeout(st, Duration::from_millis(200))
                            else {
                                return;
                            };
                            st = g;
                        }
                        if st.closed
                            || st.error.is_some()
                            || cancel_w.load(Ordering::Acquire)
                            || ext_abort_w.load(Ordering::Acquire)
                            || abort_w.load(Ordering::Acquire)
                            || st.next_dispatch >= tasks_w.len()
                        {
                            return;
                        }
                        let idx = st.next_dispatch;
                        st.next_dispatch += 1;
                        idx
                    };

                    let task = &tasks_w[task_idx];
                    let res = fetch_w(&mut transport, task, &cancel_w, &abort_w, &bytes_w);
                    if (abort_w.load(Ordering::Acquire) || ext_abort_w.load(Ordering::Acquire))
                        && res.is_ok()
                    {
                        return;
                    }
                    let Ok(mut st) = shared_w.0.lock() else {
                        return;
                    };
                    match res {
                        Ok(buf) => {
                            if !st.closed && st.error.is_none() {
                                st.ready.insert(task.seq, buf);
                            }
                        }
                        Err(err) => {
                            abort_w.store(true, Ordering::Release);
                            if st.error.is_none() {
                                st.error = Some(err);
                            }
                        }
                    }
                    shared_w.1.notify_all();
                }
            }));
        }

        Ok(Self {
            shared,
            cancel,
            ext_abort,
            local_abort,
            bytes_downloaded,
            workers,
            total_chunks,
            next_seq: 0,
            cur_chunk: Vec::new(),
            cur_pos: 0,
        })
    }

    pub(super) fn bytes_downloaded(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_downloaded)
    }

    fn shutdown(&mut self) {
        self.local_abort.store(true, Ordering::Release);
        if let Ok(mut st) = self.shared.0.lock() {
            st.closed = true;
            st.ready.clear();
        }
        self.shared.1.notify_all();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for HttpFxpkStreamReader {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl FxpkByteSource for HttpFxpkStreamReader {
    fn read_bytes(&mut self, out: &mut [u8]) -> Result<usize, InstallerError> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.cur_pos < self.cur_chunk.len() {
            let n = out.len().min(self.cur_chunk.len() - self.cur_pos);
            out[..n].copy_from_slice(&self.cur_chunk[self.cur_pos..self.cur_pos + n]);
            self.cur_pos += n;
            return Ok(n);
        }

        loop {
            if self.cancel.load(Ordering::Acquire) || self.ext_abort.load(Ordering::Acquire) {
                self.shutdown();
                return Err(InstallerError::Cancelled);
            }
            let next_buf = {
                let mut st = self
                    .shared
                    .0
                    .lock()
                    .map_err(|_| InstallerError::Network("HTTP stream lock poisoned".into()))?;
                if let Some(err) = st.error.take() {
                    st.closed = true;
                    return Err(err);
                }
                if self.next_seq >= self.total_chunks {
                    return Ok(0);
                }
                if let Some(buf) = st.ready.remove(&self.next_seq) {
                    self.next_seq += 1;
                    st.next_consume = self.next_seq;
                    self.shared.1.notify_all();
                    Some(buf)
                } else if st.closed {
                    return Err(InstallerError::Network(
                        "HTTP FXPK stream terminated unexpectedly".into(),
                    ));
                } else {
                    let _ = self.shared.1.wait_timeout(st, Duration::from_millis(200));
                    None
                }
            };
            if let Some(buf) = next_buf {
                self.cur_chunk = buf;
                self.cur_pos = 0;
                if !self.cur_chunk.is_empty() {
                    let n = out.len().min(self.cur_chunk.len());
                    out[..n].copy_from_slice(&self.cur_chunk[..n]);
                    self.cur_pos = n;
                    return Ok(n);
                }
            }
        }
    }
}

fn fetch_chunk_with_retries(
    transport: &mut RangeTransport,
    task: &StreamChunkTask,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    bytes_downloaded: &AtomicU64,
) -> Result<Vec<u8>, InstallerError> {
    let expected_len = task.expected_len();
    let mut last_err: Option<InstallerError> = None;

    for attempt in 0..MAX_CHUNK_RETRIES {
        if cancel.load(Ordering::Acquire) {
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }

        let mut buf = Vec::with_capacity(expected_len);
        let mut attempt_bytes = 0u64;
        let res = download_range_chunk(
            transport,
            &task.url,
            task.start,
            task.end,
            cancel,
            abort_flag,
            |slice| {
                buf.extend_from_slice(slice);
                let n = slice.len() as u64;
                attempt_bytes += n;
                bytes_downloaded.fetch_add(n, Ordering::Relaxed);
                Ok(())
            },
        );
        if abort_flag.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        match res {
            Ok(()) if buf.len() == expected_len => return Ok(buf),
            Ok(()) => {
                bytes_downloaded.fetch_sub(attempt_bytes, Ordering::Relaxed);
                last_err = Some(InstallerError::Network(format!(
                    "range {}-{} truncated ({} / {} bytes)",
                    task.start,
                    task.end,
                    buf.len(),
                    expected_len
                )));
            }
            Err(InstallerError::Cancelled) => return Err(InstallerError::Cancelled),
            Err(err) => {
                bytes_downloaded.fetch_sub(attempt_bytes, Ordering::Relaxed);
                last_err = Some(err);
            }
        }

        if attempt + 1 < MAX_CHUNK_RETRIES {
            let delay_ms = 250u64 * (attempt as u64 + 1);
            let mut waited = 0u64;
            while waited < delay_ms {
                if cancel.load(Ordering::Acquire) {
                    return Err(InstallerError::Cancelled);
                }
                if abort_flag.load(Ordering::Acquire) {
                    return Ok(Vec::new());
                }
                std::thread::sleep(Duration::from_millis(50));
                waited += 50;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        InstallerError::Network(format!(
            "failed to download range {}-{} from {}",
            task.start, task.end, task.url
        ))
    }))
}
