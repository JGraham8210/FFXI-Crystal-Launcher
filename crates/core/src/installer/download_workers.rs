//! Per-worker ranged-span and whole-part installer transfer runners with SHA-256 finalization.

use super::chunk_queue::{CoalescedSpan, RangedFileLease};
use super::transport::{download_file_resumable, download_range_chunk, RangeTransport};
use super::{InstallerError, MAX_CHUNK_ATTEMPTS};
use crate::util::{reject_if_symlink, rename_with_retry, sha256_file_hex, write_all_at};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

pub(super) struct WholePartSpec<'a> {
    pub(super) url: &'a str,
    pub(super) staging_path: &'a Path,
    pub(super) final_path: &'a Path,
    pub(super) expected_size: Option<u64>,
    pub(super) expected_sha256: Option<&'a str>,
}

pub(super) fn run_ranged_span_task(
    span: &CoalescedSpan,
    transport: &mut RangeTransport,
    bytes_done: &AtomicU64,
    parts_done: &AtomicUsize,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
) -> Result<(), InstallerError> {
    let url = span.tracker.url.clone();
    run_ranged_span_with_fetcher(
        span,
        bytes_done,
        parts_done,
        cancel,
        abort_flag,
        |sub_start, sub_end, on_chunk| {
            download_range_chunk(
                transport,
                &url,
                sub_start,
                sub_end,
                cancel,
                abort_flag,
                |buf| on_chunk(buf),
            )
        },
    )
}

pub(super) fn run_ranged_span_with_fetcher<Fetch>(
    span: &CoalescedSpan,
    bytes_done: &AtomicU64,
    parts_done: &AtomicUsize,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut fetch_range: Fetch,
) -> Result<(), InstallerError>
where
    Fetch: FnMut(
        u64,
        u64,
        &mut dyn FnMut(&[u8]) -> Result<(), InstallerError>,
    ) -> Result<(), InstallerError>,
{
    let tracker = &span.tracker;
    let lease = RangedFileLease::acquire(tracker)?;

    let mut next_uncommitted = 0usize;
    let mut stalled_attempts = 0usize;
    let mut last_err = None;

    while next_uncommitted < span.chunks.len() {
        if cancel.load(Ordering::Acquire) {
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            return Ok(());
        }

        let sub_start = span.chunks[next_uncommitted].1;
        let sub_end = span.chunks.last().map(|c| c.2).unwrap_or(sub_start);
        let expected_len = sub_end.saturating_sub(sub_start).saturating_add(1);
        let mut written_this_try = 0u64;
        let mut probe_next = next_uncommitted;
        let mut pending_chunks: Vec<(usize, u64)> = Vec::new();

        let res = fetch_range(sub_start, sub_end, &mut |buf| {
            let remaining = expected_len.saturating_sub(written_this_try);
            if buf.len() as u64 > remaining {
                return Err(InstallerError::Network(format!(
                    "server returned more bytes than requested range {sub_start}-{sub_end}"
                )));
            }
            let write_offset = sub_start.saturating_add(written_this_try);
            write_all_at(lease.file(), buf, write_offset)?;
            let n = buf.len() as u64;
            written_this_try = written_this_try.saturating_add(n);
            bytes_done.fetch_add(n, Ordering::Relaxed);

            // Stage completed chunk boundaries in memory and only persist to `.crystal-state`
            // after `fetch_range` returns `Ok(())` (validating HTTP 206 + effective URL).
            let abs_end = sub_start.saturating_add(written_this_try);
            while probe_next < span.chunks.len() {
                let (c_idx, c_start, c_end) = span.chunks[probe_next];
                if abs_end >= c_end.saturating_add(1) {
                    pending_chunks.push((c_idx, c_end.saturating_sub(c_start).saturating_add(1)));
                    probe_next += 1;
                } else {
                    break;
                }
            }
            Ok(())
        });

        let mut committed_this_try = 0u64;
        if res.is_ok() && !abort_flag.load(Ordering::Acquire) && !pending_chunks.is_empty()
            && let Ok(mut guard) = tracker.state.lock()
        {
            for &(c_idx, c_len) in &pending_chunks {
                guard.chunks.done[c_idx] = true;
                committed_this_try = committed_this_try.saturating_add(c_len);
            }
            next_uncommitted += pending_chunks.len();
            let _ = guard.chunks.save(&tracker.state_path);
        }

        let rollback = written_this_try.saturating_sub(committed_this_try);
        match res {
            Ok(()) if abort_flag.load(Ordering::Acquire) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                return Ok(());
            }
            Ok(()) if written_this_try == expected_len => {
                last_err = None;
                break;
            }
            Ok(()) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                last_err = Some(InstallerError::Network(format!(
                    "short range read ({written_this_try}/{expected_len} bytes) for {}",
                    tracker.filename
                )));
            }
            Err(InstallerError::Cancelled) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                return Err(InstallerError::Cancelled);
            }
            Err(err) => {
                if rollback > 0 {
                    bytes_done.fetch_sub(rollback, Ordering::Relaxed);
                }
                last_err = Some(err);
            }
        }

        if committed_this_try > 0 {
            stalled_attempts = 0;
        } else {
            stalled_attempts += 1;
            if stalled_attempts >= MAX_CHUNK_ATTEMPTS {
                break;
            }
        }

        if !cancel.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(300 * (stalled_attempts.max(1) as u64)));
        }
    }

    // Release our Arc<File> and active handle count before checking whether we are the last
    // worker touching this staging file (prevents Windows ERROR_SHARING_VIOLATION on rename).
    drop(lease);

    if next_uncommitted < span.chunks.len()
        && let Some(err) = last_err
    {
        return Err(err);
    }

    let should_finalize = {
        let mut guard = tracker
            .state
            .lock()
            .map_err(|_| InstallerError::Network("part tracker poisoned".into()))?;
        if !guard.finalized && guard.chunks.is_complete() && guard.active_handles == 0 {
            guard.finalized = true;
            guard.file = None;
            true
        } else {
            false
        }
    };

    if should_finalize {
        if let Some(expected) = tracker.expected_sha256.as_deref() {
            let actual = sha256_file_hex(&tracker.staging_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                let _ = std::fs::remove_file(&tracker.staging_path);
                let _ = std::fs::remove_file(&tracker.state_path);
                return Err(InstallerError::Network(format!(
                    "SHA-256 verification failed for {} (expected {expected}, got {actual}) — retry Step 1",
                    tracker.filename
                )));
            }
        }
        reject_if_symlink(&tracker.final_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
        rename_with_retry(&tracker.staging_path, &tracker.final_path)?;
        let _ = std::fs::remove_file(&tracker.state_path);
        parts_done.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

pub(super) fn run_whole_part_task(
    spec: WholePartSpec<'_>,
    bytes_done: &AtomicU64,
    parts_done: &AtomicUsize,
    cancel: &AtomicBool,
    abort: &AtomicBool,
) -> Result<(), InstallerError> {
    if cancel.load(Ordering::Acquire) || abort.load(Ordering::Acquire) {
        return Err(InstallerError::Cancelled);
    }
    let mut reported = std::fs::metadata(spec.staging_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let final_len = download_file_resumable(
        spec.url,
        spec.staging_path,
        spec.expected_size,
        abort,
        |cur, _| {
            if cancel.load(Ordering::Acquire) {
                abort.store(true, Ordering::Release);
            }
            if cur != reported {
                if cur > reported {
                    bytes_done.fetch_add(cur - reported, Ordering::Relaxed);
                } else {
                    bytes_done.fetch_sub(reported - cur, Ordering::Relaxed);
                }
                reported = cur;
            }
        },
    )?;
    if cancel.load(Ordering::Acquire) || abort.load(Ordering::Acquire) {
        return Err(InstallerError::Cancelled);
    }
    if final_len > reported {
        bytes_done.fetch_add(final_len - reported, Ordering::Relaxed);
    }
    if let Some(expected) = spec.expected_sha256 {
        let actual = sha256_file_hex(spec.staging_path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            let _ = std::fs::remove_file(spec.staging_path);
            return Err(InstallerError::Network(format!(
                "SHA-256 verification failed for {} (expected {expected}, got {actual}) — retry Step 1",
                spec.final_path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            )));
        }
    }
    if cancel.load(Ordering::Acquire) || abort.load(Ordering::Acquire) {
        return Err(InstallerError::Cancelled);
    }
    reject_if_symlink(spec.final_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    rename_with_retry(spec.staging_path, spec.final_path)?;
    parts_done.fetch_add(1, Ordering::Relaxed);
    Ok(())
}
