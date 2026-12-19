//! Crash-safe `.crystal-state` chunk completion bitmaps and adaptive 128 MiB span coalescing.

use super::MAX_INSTALLER_PART_BYTES;
use crate::util::{reject_if_symlink, write_atomic};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub(super) fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("~{}h {:02}m left", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("~{}m {:02}s left", secs / 60, secs % 60)
    } else {
        format!("~{}s left", secs.max(1))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct RemotePartMeta {
    pub(super) size_bytes: Option<u64>,
    pub(super) accepts_ranges: bool,
}

/// Compact crash-safe chunk completion bitmap stored in `<filename>.crystal-state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChunkState {
    pub(super) total_size: u64,
    pub(super) chunk_size: u64,
    pub(super) expected_sha256: Option<String>,
    pub(super) done: Vec<bool>,
}

impl ChunkState {
    pub(super) fn new(total_size: u64, chunk_size: u64, expected_sha256: Option<&str>) -> Self {
        let count = total_size.div_ceil(chunk_size.max(1)) as usize;
        let expected_sha256 = expected_sha256
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase);
        Self {
            total_size,
            chunk_size: chunk_size.max(1),
            expected_sha256,
            done: vec![false; count],
        }
    }

    pub(super) fn load_any(path: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(path).ok()?;
        let parts: Vec<&str> = raw.trim().split(':').collect();
        let (total_size_s, chunk_size_s, expected_sha256, bits) = match parts.as_slice() {
            [t, c, b] => (*t, *c, None, *b),
            [t, c, sha, b] => {
                let s = sha.trim();
                let opt = if s.is_empty() {
                    None
                } else if s.len() == 64 && s.bytes().all(|ch| ch.is_ascii_hexdigit()) {
                    Some(s.to_ascii_lowercase())
                } else {
                    return None;
                };
                (*t, *c, opt, *b)
            }
            _ => return None,
        };
        let total_size = total_size_s.parse::<u64>().ok()?;
        let chunk_size = chunk_size_s.parse::<u64>().ok()?;
        if total_size == 0 || total_size > MAX_INSTALLER_PART_BYTES || chunk_size == 0 {
            return None;
        }
        let expected_chunks = total_size.div_ceil(chunk_size) as usize;
        if bits.len() != expected_chunks {
            return None;
        }
        let mut done = Vec::with_capacity(expected_chunks);
        for b in bits.bytes() {
            match b {
                b'1' => done.push(true),
                b'0' => done.push(false),
                _ => return None,
            }
        }
        Some(Self {
            total_size,
            chunk_size,
            expected_sha256,
            done,
        })
    }

    pub(super) fn load_matching(
        path: &Path,
        total_size: u64,
        chunk_size: u64,
        expected_sha256: Option<&str>,
    ) -> Option<Self> {
        Self::load_any(path).filter(|s| {
            if s.total_size != total_size || s.chunk_size != chunk_size {
                return false;
            }
            match (expected_sha256.map(str::trim).filter(|h| !h.is_empty()), s.expected_sha256.as_deref()) {
                (Some(want), Some(saved)) => saved.eq_ignore_ascii_case(want),
                (Some(_), None) => false,
                (None, _) => true,
            }
        })
    }

    pub(super) fn save(&self, path: &Path) -> std::io::Result<()> {
        reject_if_symlink(path)?;
        let mut bits = String::with_capacity(self.done.len());
        for &d in &self.done {
            bits.push(if d { '1' } else { '0' });
        }
        let payload = if let Some(ref sha) = self.expected_sha256 {
            format!("{}:{}:{sha}:{bits}\n", self.total_size, self.chunk_size)
        } else {
            format!("{}:{}:{bits}\n", self.total_size, self.chunk_size)
        };
        write_atomic(path, payload.as_bytes())
    }

    pub(super) fn chunk_range(&self, idx: usize) -> (u64, u64) {
        let start = (idx as u64).saturating_mul(self.chunk_size);
        let end = start
            .saturating_add(self.chunk_size)
            .min(self.total_size)
            .saturating_sub(1);
        (start, end)
    }

    pub(super) fn chunk_len(&self, idx: usize) -> u64 {
        let (start, end) = self.chunk_range(idx);
        end.saturating_sub(start).saturating_add(1)
    }

    pub(super) fn completed_bytes(&self) -> u64 {
        self.done
            .iter()
            .enumerate()
            .filter(|&(_, &d)| d)
            .map(|(idx, _)| self.chunk_len(idx))
            .sum()
    }

    pub(super) fn is_complete(&self) -> bool {
        self.done.iter().all(|&d| d)
    }
}

pub(super) fn state_path_for_staging(staging_path: &Path) -> PathBuf {
    let name = staging_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let stem = name.strip_suffix(".crystal-part").unwrap_or(&name);
    staging_path.with_file_name(format!("{stem}.crystal-state"))
}

pub(super) struct RangedPartTracker {
    pub(super) filename: String,
    pub(super) url: String,
    pub(super) staging_path: PathBuf,
    pub(super) state_path: PathBuf,
    pub(super) final_path: PathBuf,
    pub(super) expected_sha256: Option<String>,
    pub(super) state: Mutex<RangedPartInner>,
}

pub(super) struct RangedPartInner {
    pub(super) file: Option<Arc<std::fs::File>>,
    pub(super) chunks: ChunkState,
    pub(super) active_handles: usize,
    pub(super) finalized: bool,
}

/// RAII lease ensuring every worker drops its `Arc<File>` handle AND decrements `active_handles`
/// before any sibling worker can finalize/rename the staging file (prevents Windows error 32).
pub(super) struct RangedFileLease<'a> {
    tracker: &'a RangedPartTracker,
    file: Option<Arc<std::fs::File>>,
}

impl<'a> RangedFileLease<'a> {
    pub(super) fn acquire(tracker: &'a RangedPartTracker) -> Result<Self, super::InstallerError> {
        let mut guard = tracker
            .state
            .lock()
            .map_err(|_| super::InstallerError::Network("part tracker poisoned".into()))?;
        let file = guard
            .file
            .clone()
            .ok_or_else(|| super::InstallerError::Network("staging file already closed".into()))?;
        guard.active_handles += 1;
        Ok(Self {
            tracker,
            file: Some(file),
        })
    }

    pub(super) fn file(&self) -> &std::fs::File {
        self.file.as_deref().expect("RangedFileLease file present")
    }
}

impl Drop for RangedFileLease<'_> {
    fn drop(&mut self) {
        self.file.take();
        if let Ok(mut guard) = self.tracker.state.lock() {
            guard.active_handles = guard.active_handles.saturating_sub(1);
        }
    }
}

pub(super) enum DownloadTask {
    RangeChunk {
        tracker: Arc<RangedPartTracker>,
        chunk_idx: usize,
        start: u64,
        end: u64,
    },
    WholePart {
        url: String,
        staging_path: PathBuf,
        final_path: PathBuf,
        expected_size: Option<u64>,
        expected_sha256: Option<String>,
    },
}

pub(super) struct CoalescedSpan {
    pub(super) tracker: Arc<RangedPartTracker>,
    pub(super) chunks: Vec<(usize, u64, u64)>,
}

pub(super) enum WorkerJob {
    RangeSpan(CoalescedSpan),
    WholePart {
        url: String,
        staging_path: PathBuf,
        final_path: PathBuf,
        expected_size: Option<u64>,
        expected_sha256: Option<String>,
    },
}

/// Choose how many contiguous 16 MiB chunks a worker coalesces into one HTTP/2 range stream:
/// up to 128 MiB when deep in the queue, shrinking to 16 MiB near the end to avoid tail drag.
pub(super) fn adaptive_span_limit(remaining_after_pop: usize, worker_count: usize) -> usize {
    let w = worker_count.max(1);
    if remaining_after_pop >= w * 4 {
        8
    } else if remaining_after_pop >= w * 2 {
        4
    } else if remaining_after_pop >= w {
        2
    } else {
        1
    }
}

pub(super) fn pop_coalesced_task(queue: &mut VecDeque<DownloadTask>, worker_count: usize) -> Option<WorkerJob> {
    let first = queue.pop_front()?;
    match first {
        DownloadTask::WholePart {
            url,
            staging_path,
            final_path,
            expected_size,
            expected_sha256,
        } => Some(WorkerJob::WholePart {
            url,
            staging_path,
            final_path,
            expected_size,
            expected_sha256,
        }),
        DownloadTask::RangeChunk {
            tracker,
            chunk_idx,
            start,
            end,
        } => {
            let limit = adaptive_span_limit(queue.len(), worker_count);
            let mut chunks = Vec::with_capacity(limit);
            chunks.push((chunk_idx, start, end));
            let mut cur_end = end;
            while chunks.len() < limit {
                let can_merge = matches!(
                    queue.front(),
                    Some(DownloadTask::RangeChunk {
                        tracker: next_tracker,
                        start: next_start,
                        ..
                    }) if Arc::ptr_eq(next_tracker, &tracker)
                        && *next_start == cur_end.saturating_add(1)
                );
                if !can_merge {
                    break;
                }
                if let Some(DownloadTask::RangeChunk {
                    chunk_idx: next_idx,
                    start: next_start,
                    end: next_end,
                    ..
                }) = queue.pop_front()
                {
                    chunks.push((next_idx, next_start, next_end));
                    cur_end = next_end;
                }
            }
            Some(WorkerJob::RangeSpan(CoalescedSpan { tracker, chunks }))
        }
    }
}

