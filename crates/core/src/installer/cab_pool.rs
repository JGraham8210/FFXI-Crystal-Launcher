//! Shared parallel `LZX:21` CAB worker pool supporting both buffered small `CFFOLDER`s and
//! live chunk-streamed multi-gigabyte `CFFOLDER`s with constant RAM and zero inter-CAB barriers.

use super::cab_lzx::{extract_one_folder, CabExtractTarget, CabFileInfo, CabFolderInfo, ExtractedFileStamp};
use super::cab_writer::AsyncFileWriter;
use super::lzx::{LzxDecoder, LZX_FRAME_SIZE};
use super::InstallerError;
use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub(super) enum FolderPayload {
    Buffered(Vec<u8>),
    Streamed(Receiver<Vec<u8>>),
}

pub(super) struct FolderJob {
    pub(super) is_pol: bool,
    pub(super) folder: CabFolderInfo,
    pub(super) data_reserve: usize,
    pub(super) files: Vec<CabFileInfo>,
    pub(super) targets: Arc<HashMap<String, CabExtractTarget>>,
    pub(super) payload: FolderPayload,
}

struct StreamChunkReader {
    rx: Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
    cancel: Arc<AtomicBool>,
    abort: Arc<AtomicBool>,
    local_abort: Arc<AtomicBool>,
}

impl Read for StreamChunkReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.cur.len() {
                let n = out.len().min(self.cur.len() - self.pos);
                out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.cancel.load(Ordering::Relaxed)
                || self.abort.load(Ordering::Relaxed)
                || self.local_abort.load(Ordering::Relaxed)
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "streaming CAB folder cancelled",
                ));
            }
            match self.rx.recv_timeout(Duration::from_millis(200)) {
                Ok(chunk) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
    }
}

struct PoolRuntime {
    work_tx: Option<SyncSender<FolderJob>>,
    workers: Vec<JoinHandle<()>>,
}

/// Shared parallel `LZX:21` CAB worker pool reusable across all CABs in a streaming install.
pub(crate) struct CabWorkerPool {
    runtime: Mutex<PoolRuntime>,
    file_writer: Arc<AsyncFileWriter>,
    cancel: Arc<AtomicBool>,
    ext_abort: Arc<AtomicBool>,
    first_err: Arc<Mutex<Option<InstallerError>>>,
    pol_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>>,
    ffxi_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>>,
    bytes_done: Arc<AtomicU64>,
    files_done: Arc<AtomicUsize>,
    done_state: Arc<(Mutex<usize>, Condvar)>,
}

impl CabWorkerPool {
    pub(crate) fn new(
        worker_cap: Option<usize>,
        cancel: Arc<AtomicBool>,
        ext_abort: Arc<AtomicBool>,
        bytes_done: Arc<AtomicU64>,
        files_done: Arc<AtomicUsize>,
    ) -> Self {
        let default_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 16))
            .unwrap_or(4);
        let worker_count = worker_cap
            .map(|cap| cap.clamp(1, default_workers))
            .unwrap_or(default_workers);

        let (work_tx, work_rx) = mpsc::sync_channel::<FolderJob>(worker_count.min(8));
        let shared_rx = Arc::new(Mutex::new(work_rx));
        let local_abort = Arc::new(AtomicBool::new(false));
        let first_err: Arc<Mutex<Option<InstallerError>>> = Arc::new(Mutex::new(None));
        let pol_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>> = Arc::new(Mutex::new(Vec::new()));
        let ffxi_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>> = Arc::new(Mutex::new(Vec::new()));
        let done_state = Arc::new((Mutex::new(worker_count), Condvar::new()));
        let writer_count = ((default_workers * 2) / 3).clamp(2, 6);
        let file_writer = Arc::new(AsyncFileWriter::new(
            writer_count,
            Arc::clone(&cancel),
            Arc::clone(&ext_abort),
            Arc::clone(&local_abort),
            Arc::clone(&first_err),
            Arc::clone(&pol_stamps),
            Arc::clone(&ffxi_stamps),
            Arc::clone(&bytes_done),
            Arc::clone(&files_done),
        ));

        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let rx = Arc::clone(&shared_rx);
            let fw_w = Arc::clone(&file_writer);
            let cancel_w = Arc::clone(&cancel);
            let ext_abort_w = Arc::clone(&ext_abort);
            let abort_w = Arc::clone(&local_abort);
            let err_w = Arc::clone(&first_err);
            let pol_w = Arc::clone(&pol_stamps);
            let ffxi_w = Arc::clone(&ffxi_stamps);
            let bytes_w = Arc::clone(&bytes_done);
            let files_w = Arc::clone(&files_done);
            let done_w = Arc::clone(&done_state);
            workers.push(std::thread::spawn(move || {
                struct WorkerDoneGuard {
                    done: Arc<(Mutex<usize>, Condvar)>,
                    abort: Arc<AtomicBool>,
                    err: Arc<Mutex<Option<InstallerError>>>,
                    file_writer: Arc<AsyncFileWriter>,
                }
                impl Drop for WorkerDoneGuard {
                    fn drop(&mut self) {
                        if std::thread::panicking() {
                            if let Ok(mut g) = self.err.lock()
                                && g.is_none()
                            {
                                *g = Some(InstallerError::Extract(
                                    "streaming CAB worker panicked".into(),
                                ));
                            }
                            self.abort.store(true, Ordering::Release);
                            self.file_writer.abort_queue();
                        }
                        if let Ok(mut rem) = self.done.0.lock() {
                            *rem = rem.saturating_sub(1);
                        }
                        self.done.1.notify_all();
                    }
                }
                let _done_guard = WorkerDoneGuard {
                    done: done_w,
                    abort: Arc::clone(&abort_w),
                    err: Arc::clone(&err_w),
                    file_writer: Arc::clone(&fw_w),
                };

                let mut local_pol = Vec::new();
                let mut local_ffxi = Vec::new();
                let mut lzx_scratch: Option<LzxDecoder> = None;
                let mut comp_buf = Vec::with_capacity(40 * 1024);
                let mut out_frame = vec![0u8; LZX_FRAME_SIZE];

                loop {
                    if cancel_w.load(Ordering::Relaxed)
                        || ext_abort_w.load(Ordering::Relaxed)
                        || abort_w.load(Ordering::Acquire)
                    {
                        break;
                    }
                    let work = {
                        let Ok(guard) = rx.lock() else { break };
                        guard.recv().ok()
                    };
                    let Some(job) = work else {
                        break;
                    };
                    let file_refs: Vec<&CabFileInfo> = job.files.iter().collect();
                    let dest_stamps = if job.is_pol {
                        &mut local_pol
                    } else {
                        &mut local_ffxi
                    };
                    // Hold streamed `Receiver` alive until AFTER any error is stored in `err_w` so
                    // `StreamingCabFeeder::push_folder_bytes` never sees channel disconnect before
                    // `first_err` is published.
                    let mut streamed_hold: Option<StreamChunkReader> = None;
                    let mut buffered_cur: Option<Cursor<Vec<u8>>> = None;
                    let reader: &mut dyn Read = match job.payload {
                        FolderPayload::Buffered(bytes) => buffered_cur.insert(Cursor::new(bytes)),
                        FolderPayload::Streamed(chunk_rx) => {
                            streamed_hold.insert(StreamChunkReader {
                                rx: chunk_rx,
                                cur: Vec::new(),
                                pos: 0,
                                cancel: Arc::clone(&cancel_w),
                                abort: Arc::clone(&ext_abort_w),
                                local_abort: Arc::clone(&abort_w),
                            })
                        }
                    };
                    let res = extract_one_folder(
                        &mut { reader },
                        job.folder,
                        job.data_reserve,
                        &file_refs,
                        &job.targets,
                        &mut lzx_scratch,
                        &mut comp_buf,
                        &mut out_frame,
                        &cancel_w,
                        dest_stamps,
                        &bytes_w,
                        &files_w,
                        (&fw_w, job.is_pol),
                    );
                    if let Err(err) = res {
                        let cancelled = matches!(err, InstallerError::Cancelled)
                            || cancel_w.load(Ordering::Relaxed)
                            || ext_abort_w.load(Ordering::Relaxed)
                            || abort_w.load(Ordering::Acquire);
                        if let Ok(mut g) = err_w.lock()
                            && g.is_none()
                        {
                            *g = Some(if cancelled {
                                InstallerError::Cancelled
                            } else {
                                err
                            });
                        }
                        abort_w.store(true, Ordering::Release);
                        fw_w.abort_queue();
                        drop(streamed_hold);
                        break;
                    }
                    drop(streamed_hold);
                }
                if !local_pol.is_empty()
                    && let Ok(mut g) = pol_w.lock()
                {
                    g.extend(local_pol);
                }
                if !local_ffxi.is_empty()
                    && let Ok(mut g) = ffxi_w.lock()
                {
                    g.extend(local_ffxi);
                }
            }));
        }

        Self {
            runtime: Mutex::new(PoolRuntime {
                work_tx: Some(work_tx),
                workers,
            }),
            file_writer,
            cancel,
            ext_abort,
            first_err,
            pol_stamps,
            ffxi_stamps,
            bytes_done,
            files_done,
            done_state,
        }
    }

    pub(super) fn check_error(&self) -> Result<(), InstallerError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(InstallerError::Cancelled);
        }
        if let Ok(mut g) = self.first_err.lock()
            && let Some(err) = g.take()
        {
            return Err(err);
        }
        if self.ext_abort.load(Ordering::Relaxed) || self.file_writer.is_aborted() {
            return Err(InstallerError::Cancelled);
        }
        Ok(())
    }

    pub(super) fn submit(&self, job: FolderJob) -> Result<(), InstallerError> {
        self.check_error()?;
        let tx = {
            let guard = self
                .runtime
                .lock()
                .map_err(|_| InstallerError::Extract("CAB worker pool lock poisoned".into()))?;
            guard.work_tx.clone()
        };
        let Some(tx) = tx else {
            self.check_error()?;
            return Err(InstallerError::Extract("CAB worker pool closed".into()));
        };
        tx.send(job).map_err(|_| {
            if self.cancel.load(Ordering::Relaxed) {
                return InstallerError::Cancelled;
            }
            self.first_err
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .unwrap_or_else(|| {
                    if self.ext_abort.load(Ordering::Relaxed) || self.file_writer.is_aborted() {
                        InstallerError::Cancelled
                    } else {
                        InstallerError::Extract("streaming CAB worker stopped early".into())
                    }
                })
        })?;
        Ok(())
    }

    pub(crate) fn abort(&self) {
        self.file_writer.abort_queue();
        if let Ok(mut rt) = self.runtime.lock() {
            rt.work_tx.take();
        }
    }

    /// Close submission, wait for all queued folders to finish while invoking `on_tick` periodically,
    /// drain all parallel disk writers, join every worker, and return `(pol_stamps, ffxi_stamps)`.
    pub(crate) fn finish_with_progress<F>(
        &self,
        mut on_tick: F,
    ) -> Result<(Vec<ExtractedFileStamp>, Vec<ExtractedFileStamp>), InstallerError>
    where
        F: FnMut(u64, usize),
    {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.work_tx.take();
        }
        loop {
            if self.cancel.load(Ordering::Relaxed) || self.ext_abort.load(Ordering::Relaxed) {
                self.file_writer.abort_queue();
                break;
            }
            let rem = {
                let Ok(g) = self.done_state.0.lock() else {
                    break;
                };
                if *g == 0 {
                    0
                } else {
                    let Ok((next, _)) = self
                        .done_state
                        .1
                        .wait_timeout(g, Duration::from_millis(250))
                    else {
                        break;
                    };
                    *next
                }
            };
            on_tick(
                self.bytes_done.load(Ordering::Relaxed),
                self.files_done.load(Ordering::Relaxed),
            );
            if rem == 0 {
                break;
            }
        }
        self.join_lzx_workers(false);
        self.file_writer.finish_with_progress(&mut on_tick);
        self.check_error()?;
        let pol = self
            .pol_stamps
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let ffxi = self
            .ffxi_stamps
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        Ok((pol, ffxi))
    }

    fn join_lzx_workers(&self, abort: bool) {
        if abort {
            self.file_writer.abort_queue();
        }
        let handles = {
            let Ok(mut rt) = self.runtime.lock() else {
                return;
            };
            rt.work_tx.take();
            std::mem::take(&mut rt.workers)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for CabWorkerPool {
    fn drop(&mut self) {
        self.join_lzx_workers(true);
        self.file_writer.join_writers();
    }
}
