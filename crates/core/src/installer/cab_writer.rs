//! Bounded-RAM parallel NTFS/disk writer pool for extracted CAB files.
//!
//! Decouples MD5 verification, `signed_sum` calculation, symlink checks, file creation, timestamp
//! stamping, and Windows Defender RTP scan latency from single-folder `LZX:21` decompression
//! threads — allowing giant single-`CFFOLDER` CABs (`data2.cab`, `data7.cab`) to saturate NTFS
//! across multiple writer threads without stalling the `FXPK` + HTTP stream.

use super::cab_lzx::ExtractedFileStamp;
use super::InstallerError;
use crate::pol_codecs::Md5Hasher;
use crate::updater::manifest::FileMetrics;
use crate::updater::scan_cache::system_time_to_pair;
use crate::util::reject_if_symlink;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Files up to 2 MiB (~99.5% of FFXI's 66k files) are handed off to the parallel writer pool.
pub(super) const ASYNC_FILE_BUF_LIMIT: usize = 2 * 1024 * 1024;
const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;
const MAX_QUEUED_FILES: usize = 2048;

pub(super) fn apply_dos_mtime(f: &File, dos_time: Option<SystemTime>) -> SystemTime {
    if let Some(dos_ts) = dos_time {
        if f.set_modified(dos_ts).is_ok() {
            dos_ts
        } else {
            f.metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(dos_ts)
        }
    } else {
        f.metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or_else(SystemTime::now)
    }
}

/// Clear any read-only attribute on an existing non-symlink file so CAB overwrite/rename succeeds.
pub(super) fn make_file_writable(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(perms.mode() | 0o200);
    }
    #[cfg(not(unix))]
    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "Windows read-only FFXI files must be made writable before CAB overwrite/rename"
    )]
    {
        perms.set_readonly(false);
    }
    let _ = std::fs::set_permissions(path, perms);
}

fn create_file_with_retry(dest_path: &Path) -> std::io::Result<File> {
    make_file_writable(dest_path);
    let mut attempt = 0u32;
    loop {
        match File::create(dest_path) {
            Ok(f) => return Ok(f),
            Err(err) => {
                let transient = err.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5 | 32));
                if transient && attempt < 5 {
                    make_file_writable(dest_path);
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(30 * u64::from(attempt)));
                    continue;
                }
                return Err(err);
            }
        }
    }
}

/// Hash, verify MD5, write, and timestamp an in-memory CAB file payload on disk.
pub(super) fn write_buffered_file_and_stamp(
    dest_path: &Path,
    buf: &[u8],
    expected_md5: Option<[u8; 16]>,
    cache_key: String,
    dos_time: Option<SystemTime>,
) -> Result<ExtractedFileStamp, InstallerError> {
    let mut hasher = Md5Hasher::new();
    hasher.update(buf);
    let digest = hasher.finalize();
    if let Some(exp) = expected_md5
        && digest != exp
    {
        return Err(InstallerError::Extract(format!(
            "CAB MD5 integrity mismatch for '{cache_key}'"
        )));
    }
    let mut signed_sum = 0i32;
    for &b in buf {
        signed_sum = signed_sum.wrapping_add(b as i8 as i32);
    }
    reject_if_symlink(dest_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let mut f = create_file_with_retry(dest_path)?;
    if !buf.is_empty() {
        f.write_all(buf)?;
    }
    let actual_mtime = apply_dos_mtime(&f, dos_time);
    drop(f);
    let md5_word = i32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(ExtractedFileStamp {
        cache_key,
        mtime: system_time_to_pair(actual_mtime),
        metrics: FileMetrics {
            len: buf.len() as u64,
            signed_sum,
            md5_word,
        },
    })
}

/// Convert MS-DOS packed date/time to `SystemTime` (UTC approximation; exact relative ordering).
pub(super) fn dos_datetime_to_system_time(date: u16, time: u16) -> Option<SystemTime> {
    let year = 1980i64 + i64::from((date >> 9) & 0x7F);
    let month = i64::from((date >> 5) & 0x0F);
    let day = i64::from(date & 0x1F);
    let hour = i64::from((time >> 11) & 0x1F);
    let minute = i64::from((time >> 5) & 0x3F);
    let second = i64::from((time & 0x1F) * 2);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Howard Hinnant civil-from-days formula (UTC epoch seconds).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    (secs >= 0).then(|| UNIX_EPOCH + Duration::from_secs(secs as u64))
}

pub(super) struct PendingFileWrite {
    pub(super) is_pol: bool,
    pub(super) dest_path: PathBuf,
    pub(super) buf: Vec<u8>,
    pub(super) expected_md5: Option<[u8; 16]>,
    pub(super) cache_key: String,
    pub(super) dos_time: Option<SystemTime>,
}

struct WriteQueue {
    items: VecDeque<PendingFileWrite>,
    queued_bytes: usize,
    closed: bool,
    active_writers: usize,
}

struct QueueSync {
    state: Mutex<WriteQueue>,
    not_empty: Condvar,
    not_full: Condvar,
}

/// Byte-budgeted parallel file-writer pool shared by all workers in a `CabWorkerPool`.
pub(super) struct AsyncFileWriter {
    sync: Arc<QueueSync>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    cancel: Arc<AtomicBool>,
    ext_abort: Arc<AtomicBool>,
    local_abort: Arc<AtomicBool>,
    bytes_done: Arc<AtomicU64>,
    files_done: Arc<AtomicUsize>,
}

impl AsyncFileWriter {
    #[expect(
        clippy::too_many_arguments,
        reason = "shares atomic cancellation, error, progress, and stamp collectors directly with CabWorkerPool"
    )]
    pub(super) fn new(
        writer_count: usize,
        cancel: Arc<AtomicBool>,
        ext_abort: Arc<AtomicBool>,
        local_abort: Arc<AtomicBool>,
        first_err: Arc<Mutex<Option<InstallerError>>>,
        pol_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>>,
        ffxi_stamps: Arc<Mutex<Vec<ExtractedFileStamp>>>,
        bytes_done: Arc<AtomicU64>,
        files_done: Arc<AtomicUsize>,
    ) -> Self {
        let count = writer_count.max(1);
        let sync = Arc::new(QueueSync {
            state: Mutex::new(WriteQueue {
                items: VecDeque::with_capacity(256),
                queued_bytes: 0,
                closed: false,
                active_writers: count,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        });

        let mut workers = Vec::with_capacity(count);
        for _ in 0..count {
            let sync_w = Arc::clone(&sync);
            let cancel_w = Arc::clone(&cancel);
            let ext_w = Arc::clone(&ext_abort);
            let abort_w = Arc::clone(&local_abort);
            let err_w = Arc::clone(&first_err);
            let pol_w = Arc::clone(&pol_stamps);
            let ffxi_w = Arc::clone(&ffxi_stamps);
            let bytes_w = Arc::clone(&bytes_done);
            let files_w = Arc::clone(&files_done);
            workers.push(std::thread::spawn(move || {
                struct WriterExitGuard {
                    sync: Arc<QueueSync>,
                    abort: Arc<AtomicBool>,
                    err: Arc<Mutex<Option<InstallerError>>>,
                }
                impl Drop for WriterExitGuard {
                    fn drop(&mut self) {
                        let panicked = std::thread::panicking();
                        if panicked {
                            if let Ok(mut g) = self.err.lock()
                                && g.is_none()
                            {
                                *g = Some(InstallerError::Extract(
                                    "async CAB file writer panicked".into(),
                                ));
                            }
                            self.abort.store(true, Ordering::Release);
                        }
                        if let Ok(mut q) = self.sync.state.lock() {
                            q.active_writers = q.active_writers.saturating_sub(1);
                            if panicked {
                                q.closed = true;
                                q.items.clear();
                                q.queued_bytes = 0;
                            }
                        }
                        self.sync.not_empty.notify_all();
                        self.sync.not_full.notify_all();
                    }
                }
                let _guard = WriterExitGuard {
                    sync: Arc::clone(&sync_w),
                    abort: Arc::clone(&abort_w),
                    err: Arc::clone(&err_w),
                };

                let mut local_pol = Vec::new();
                let mut local_ffxi = Vec::new();

                loop {
                    let job = {
                        let Ok(mut q) = sync_w.state.lock() else { break };
                        loop {
                            if cancel_w.load(Ordering::Relaxed)
                                || ext_w.load(Ordering::Relaxed)
                                || abort_w.load(Ordering::Acquire)
                            {
                                q.closed = true;
                                q.items.clear();
                                q.queued_bytes = 0;
                                sync_w.not_full.notify_all();
                                sync_w.not_empty.notify_all();
                                break None;
                            }
                            if let Some(item) = q.items.pop_front() {
                                q.queued_bytes = q.queued_bytes.saturating_sub(item.buf.len());
                                sync_w.not_full.notify_one();
                                break Some(item);
                            }
                            if q.closed {
                                break None;
                            }
                            let Ok((next_q, _)) =
                                sync_w.not_empty.wait_timeout(q, Duration::from_millis(200))
                            else {
                                break None;
                            };
                            q = next_q;
                        }
                    };

                    let Some(item) = job else { break };
                    let sz = item.buf.len() as u64;
                    match write_buffered_file_and_stamp(
                        &item.dest_path,
                        &item.buf,
                        item.expected_md5,
                        item.cache_key,
                        item.dos_time,
                    ) {
                        Ok(stamp) => {
                            if item.is_pol {
                                local_pol.push(stamp);
                            } else {
                                local_ffxi.push(stamp);
                            }
                            bytes_w.fetch_add(sz, Ordering::Relaxed);
                            files_w.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            if let Ok(mut g) = err_w.lock()
                                && g.is_none()
                            {
                                *g = Some(err);
                            }
                            abort_w.store(true, Ordering::Release);
                            if let Ok(mut q) = sync_w.state.lock() {
                                q.closed = true;
                                q.items.clear();
                                q.queued_bytes = 0;
                            }
                            sync_w.not_full.notify_all();
                            sync_w.not_empty.notify_all();
                            break;
                        }
                    }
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
            sync,
            workers: Mutex::new(workers),
            cancel,
            ext_abort,
            local_abort,
            bytes_done,
            files_done,
        }
    }

    pub(super) fn is_aborted(&self) -> bool {
        self.local_abort.load(Ordering::Acquire)
    }

    pub(super) fn enqueue(&self, job: PendingFileWrite) -> Result<(), InstallerError> {
        let job_bytes = job.buf.len();
        let mut q = self
            .sync
            .state
            .lock()
            .map_err(|_| InstallerError::Extract("async CAB file writer lock poisoned".into()))?;
        loop {
            if self.cancel.load(Ordering::Relaxed)
                || self.ext_abort.load(Ordering::Relaxed)
                || self.local_abort.load(Ordering::Acquire)
                || q.closed
            {
                return Err(InstallerError::Cancelled);
            }
            let under_cap = (q.items.is_empty() || q.queued_bytes + job_bytes <= MAX_QUEUED_BYTES)
                && q.items.len() < MAX_QUEUED_FILES;
            if under_cap {
                q.queued_bytes = q.queued_bytes.saturating_add(job_bytes);
                q.items.push_back(job);
                self.sync.not_empty.notify_one();
                return Ok(());
            }
            let Ok((next_q, _)) = self
                .sync
                .not_full
                .wait_timeout(q, Duration::from_millis(200))
            else {
                return Err(InstallerError::Extract(
                    "async CAB file writer lock poisoned".into(),
                ));
            };
            q = next_q;
        }
    }

    /// Close submission, drain all pending writes while reporting progress, and join all writers.
    pub(super) fn finish_with_progress<F>(&self, mut on_tick: F)
    where
        F: FnMut(u64, usize),
    {
        if let Ok(mut q) = self.sync.state.lock() {
            q.closed = true;
        }
        self.sync.not_empty.notify_all();
        self.sync.not_full.notify_all();

        loop {
            if self.cancel.load(Ordering::Relaxed) || self.ext_abort.load(Ordering::Relaxed) {
                self.abort_queue();
                break;
            }
            let active = {
                let Ok(q) = self.sync.state.lock() else { break };
                if q.active_writers == 0 {
                    0
                } else {
                    let Ok((next, _)) = self
                        .sync
                        .not_empty
                        .wait_timeout(q, Duration::from_millis(250))
                    else {
                        break;
                    };
                    next.active_writers
                }
            };
            on_tick(
                self.bytes_done.load(Ordering::Relaxed),
                self.files_done.load(Ordering::Relaxed),
            );
            if active == 0 {
                break;
            }
        }
        self.join_writers();
    }

    /// Wake all blocked producers/writers immediately and drop queued payloads (safe before joining LZX).
    pub(super) fn abort_queue(&self) {
        self.local_abort.store(true, Ordering::Release);
        if let Ok(mut q) = self.sync.state.lock() {
            q.closed = true;
            q.items.clear();
            q.queued_bytes = 0;
        }
        self.sync.not_empty.notify_all();
        self.sync.not_full.notify_all();
    }

    pub(super) fn join_writers(&self) {
        let handles = {
            let Ok(mut g) = self.workers.lock() else {
                return;
            };
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for AsyncFileWriter {
    fn drop(&mut self) {
        self.abort_queue();
        self.join_writers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{rename_with_retry, TestDir};

    #[test]
    fn cab_write_and_rename_clear_readonly_target() {
        let dir = TestDir::new("cab-readonly");
        let target = dir.join("readonly.dat");
        std::fs::write(&target, b"old-data").unwrap();
        let mut perms = std::fs::metadata(&target).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&target, perms).unwrap();
        assert!(std::fs::metadata(&target).unwrap().permissions().readonly());

        // Buffered CAB write overwrites an existing read-only file cleanly.
        let stamp =
            write_buffered_file_and_stamp(&target, b"new-payload", None, "readonly.dat".into(), None)
                .unwrap();
        assert_eq!(stamp.metrics.len, 11);
        assert_eq!(std::fs::read(&target).unwrap(), b"new-payload");

        // Re-mark read-only and verify rename_with_retry also replaces it cleanly.
        let mut perms2 = std::fs::metadata(&target).unwrap().permissions();
        perms2.set_readonly(true);
        std::fs::set_permissions(&target, perms2).unwrap();
        let staged = dir.join("staged.tmp");
        std::fs::write(&staged, b"renamed-payload").unwrap();
        rename_with_retry(&staged, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"renamed-payload");
    }
}
