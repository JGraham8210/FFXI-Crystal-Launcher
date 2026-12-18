//! Shared `POLP` chunk-pool state: mid-file `.tmp.state` resume, adaptive pipeline budget,
//! sliding-window speed telemetry, and work queues.

use super::fs_ops::{clear_readonly_and_replace, sibling_with_suffix};
use super::polp_wire::{
    PolpDownloadConfig, PolpProduct, POLP_MAX_CHUNK_NET_RETRIES,
    POLP_MAX_RANGE,
};
use super::POLP_MAX_FILE_BYTES;
use crate::util::{decode_hex, hex_lower};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PolpChunkResume {
    pub(super) total_size: u64,
    pub(super) total_chunks: usize,
    pub(super) remote_path: String,
    pub(super) bits: Vec<u8>,
    pub(super) done_count: usize,
}

impl PolpChunkResume {
    pub(super) fn new(total_size: u64, remote_path: String) -> Self {
        let total_chunks = total_size.div_ceil(POLP_MAX_RANGE as u64) as usize;
        let byte_len = total_chunks.div_ceil(8);
        Self {
            total_size,
            total_chunks,
            remote_path,
            bits: vec![0u8; byte_len],
            done_count: 0,
        }
    }

    pub(super) fn load_matching(
        tmp_path: &Path,
        state_path: &Path,
        total_size: u64,
        remote_path: &str,
    ) -> Option<Self> {
        if total_size == 0 || total_size > POLP_MAX_FILE_BYTES {
            return None;
        }
        let meta = fs::metadata(tmp_path).ok()?;
        if !meta.is_file() || meta.len() != total_size {
            return None;
        }
        let raw = fs::read_to_string(state_path).ok()?;
        let line = raw.trim_end_matches(['\r', '\n']);
        let mut parts = line.splitn(4, '|');
        if parts.next()? != "v1" {
            return None;
        }
        let saved_size = parts.next()?.parse::<u64>().ok()?;
        let hex_bits = parts.next()?;
        let saved_path = parts.next()?;
        if saved_size != total_size || saved_path != remote_path {
            return None;
        }
        let total_chunks = total_size.div_ceil(POLP_MAX_RANGE as u64) as usize;
        let byte_len = total_chunks.div_ceil(8);
        let bits = decode_hex(hex_bits).filter(|b| b.len() == byte_len)?;
        let rem = total_chunks & 7;
        if rem != 0 && (bits[byte_len - 1] & !((1u8 << rem) - 1)) != 0 {
            return None;
        }
        let done_count = bits.iter().map(|b| b.count_ones() as usize).sum();
        Some(Self {
            total_size,
            total_chunks,
            remote_path: saved_path.to_string(),
            bits,
            done_count,
        })
    }

    pub(super) fn save(&self, state_path: &Path) -> std::io::Result<()> {
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = format!(
            "v1|{}|{}|{}\n",
            self.total_size,
            hex_lower(&self.bits),
            self.remote_path
        );
        let tmp = sibling_with_suffix(state_path, ".new");
        fs::write(&tmp, payload)?;
        clear_readonly_and_replace(&tmp, state_path)
    }

    #[inline]
    pub(super) fn is_done(&self, chunk_idx: usize) -> bool {
        chunk_idx < self.total_chunks
            && (self.bits[chunk_idx >> 3] & (1u8 << (chunk_idx & 7))) != 0
    }

    #[inline]
    pub(super) fn mark_done(&mut self, chunk_idx: usize) -> bool {
        if chunk_idx >= self.total_chunks {
            return false;
        }
        let slot = &mut self.bits[chunk_idx >> 3];
        let mask = 1u8 << (chunk_idx & 7);
        if (*slot & mask) == 0 {
            *slot |= mask;
            self.done_count += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn is_complete(&self) -> bool {
        self.done_count >= self.total_chunks
    }

    #[inline]
    pub(super) fn chunk_range(&self, chunk_idx: usize) -> (u64, usize) {
        let offset = (chunk_idx as u64).saturating_mul(POLP_MAX_RANGE as u64);
        let len = self
            .total_size
            .saturating_sub(offset)
            .min(POLP_MAX_RANGE as u64) as usize;
        (offset, len)
    }

    pub(super) fn completed_bytes(&self) -> u64 {
        (0..self.total_chunks)
            .filter(|&idx| self.is_done(idx))
            .map(|idx| self.chunk_range(idx).1 as u64)
            .sum()
    }
}

/// Self-sizing per-connection TCP pipeline controller targeting ~1 second of measured frame delivery.
pub(super) struct PipelineBudget {
    pub(super) max_depth: usize,
    pub(super) current_depth: usize,
    pub(super) ewma_fps: f64,
    pub(super) window_start: Instant,
    pub(super) window_frames: usize,
}

impl PipelineBudget {
    pub(super) fn new(max_depth: usize) -> Self {
        let cap = max_depth.max(1);
        Self {
            max_depth: cap,
            current_depth: 2.min(cap),
            ewma_fps: 0.0,
            window_start: Instant::now(),
            window_frames: 0,
        }
    }

    #[inline]
    pub(super) fn desired_depth(&self, global_cap: usize) -> usize {
        self.current_depth.min(global_cap.max(1)).max(1)
    }

    pub(super) fn on_frame(&mut self, inter_frame_gap: Duration, global_cap: usize) {
        let cap = self.max_depth.min(global_cap.max(1));
        if cap <= 1 {
            self.current_depth = 1;
            return;
        }
        if inter_frame_gap >= Duration::from_millis(1500) {
            self.ewma_fps = 1.0 / inter_frame_gap.as_secs_f64().max(0.001);
            self.current_depth = 1;
            self.window_start = Instant::now();
            self.window_frames = 0;
            return;
        }
        self.window_frames += 1;
        let elapsed = self.window_start.elapsed().as_secs_f64();
        if elapsed >= 0.15 || self.window_frames >= self.current_depth {
            // Derive effective rate from the observed window and inter-frame gap, keeping ~1.5s
            // of frames in flight so high-RTT WAN links (e.g. Tokyo ~150 ms) never drain dry.
            let gap_fps = 1.0 / inter_frame_gap.as_secs_f64().max(0.005);
            let win_fps = (self.window_frames as f64) / elapsed.max(0.005);
            let sample_fps = win_fps.min(gap_fps * 1.5);
            self.ewma_fps = if self.ewma_fps <= 0.0 {
                sample_fps
            } else {
                self.ewma_fps * 0.65 + sample_fps * 0.35
            };
            let target = ((self.ewma_fps * 1.5).round() as usize).clamp(2.min(cap), cap);
            if target > self.current_depth {
                self.current_depth = (self.current_depth + 2).min(target);
            } else {
                self.current_depth = target;
            }
            self.window_start = Instant::now();
            self.window_frames = 0;
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ActiveFileJob {
    pub(super) manifest_idx: usize,
    pub(super) target_path: PathBuf,
    pub(super) tmp_path: PathBuf,
    pub(super) state_path: PathBuf,
    pub(super) tmp2_path: PathBuf,
    pub(super) tmp3_path: PathBuf,
    pub(super) display_name: Arc<str>,
    pub(super) direct: bool,
    pub(super) step_idx: usize,
    pub(super) base_from_tmp2: bool,
    pub(super) remote_path: String,
    pub(super) wire_path: Arc<str>,
    pub(super) wire_size: u64,
    pub(super) total_chunks: usize,
    pub(super) generation: u32,
    pub(super) attempt: u8,
}

#[derive(Debug, Clone)]
pub(super) struct ChunkTicket {
    pub(super) job_id: usize,
    pub(super) generation: u32,
    pub(super) chunk_idx: usize,
    pub(super) offset: u64,
    pub(super) len: usize,
    pub(super) wire_path: Arc<str>,
    pub(super) display_name: Arc<str>,
    pub(super) net_retries: u8,
}

#[derive(Debug, Clone)]
pub(super) struct SerialFileJob {
    pub(super) job_id: usize,
    pub(super) generation: u32,
    pub(super) wire_path: Arc<str>,
    pub(super) display_name: Arc<str>,
    pub(super) wire_size: u64,
    pub(super) total_chunks: usize,
}

pub(super) struct InFlightChunk {
    pub(super) ticket: ChunkTicket,
}

pub(super) struct StoreMsg {
    pub(super) job_id: usize,
    pub(super) generation: u32,
    pub(super) chunk_idx: usize,
    pub(super) offset: u64,
    pub(super) data: Vec<u8>,
}

pub(super) struct DecodeTask {
    pub(super) job_id: usize,
    pub(super) generation: u32,
    /// When `Some`, small-file wire payload was assembled purely in RAM (bypassing `.tmp` on disk).
    pub(super) inline_wire: Option<Vec<u8>>,
}

pub(super) struct ChunkScheduler {
    pub(super) pipelined: VecDeque<ChunkTicket>,
    pub(super) serial_files: VecDeque<SerialFileJob>,
    pub(super) files_remaining: usize,
    pub(super) aborted: bool,
}

pub(super) struct SpeedSample<'a> {
    pub(super) force: bool,
    pub(super) files_done: usize,
    pub(super) files_total: usize,
    pub(super) bytes_done: u64,
    pub(super) total_bytes: u64,
    pub(super) net_bytes: u64,
    pub(super) label: &'a str,
}

pub(super) struct SpeedTracker<F> {
    pub(super) samples: VecDeque<(Instant, u64)>,
    pub(super) last_emit: Instant,
    pub(super) on_progress: F,
}

impl<F: FnMut(usize, usize, u64, u64, u64, &str)> SpeedTracker<F> {
    pub(super) fn new(on_progress: F) -> Self {
        let now = Instant::now();
        let mut samples = VecDeque::with_capacity(16);
        samples.push_back((now, 0));
        Self {
            samples,
            last_emit: now - Duration::from_secs(1),
            on_progress,
        }
    }

    pub(super) fn maybe_emit(&mut self, sample: SpeedSample<'_>) {
        let now = Instant::now();
        if !sample.force && now.duration_since(self.last_emit) < Duration::from_millis(180) {
            return;
        }
        self.last_emit = now;
        self.samples.push_back((now, sample.net_bytes));
        while self.samples.len() > 2
            && self
                .samples
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(2))
        {
            self.samples.pop_front();
        }
        let bps = if let Some(&(t0, b0)) = self.samples.front() {
            let dt = now.duration_since(t0).as_secs_f64();
            if dt >= 0.08 {
                ((sample.net_bytes.saturating_sub(b0) as f64) / dt).round() as u64
            } else {
                0
            }
        } else {
            0
        };
        (self.on_progress)(
            sample.files_done,
            sample.files_total,
            sample.bytes_done.min(sample.total_bytes),
            sample.total_bytes,
            bps,
            sample.label,
        );
    }
}

pub(super) struct SharedPool<F> {
    pub(super) root: PathBuf,
    pub(super) scheduler: Mutex<ChunkScheduler>,
    pub(super) sched_cv: Condvar,
    pub(super) aborted: AtomicBool,
    pub(super) global_max_depth: AtomicUsize,
    pub(super) pipelined_proto_errs: AtomicUsize,
    pub(super) bytes_done: AtomicU64,
    pub(super) total_bytes: AtomicU64,
    pub(super) net_bytes_received: AtomicU64,
    pub(super) files_done: AtomicUsize,
    pub(super) files_total: usize,
    pub(super) last_net_activity: Mutex<Instant>,
    pub(super) first_err: Mutex<Option<String>>,
    pub(super) inline_bytes: AtomicUsize,
    pub(super) progress: Mutex<SpeedTracker<F>>,
    pub(super) jobs: Vec<Mutex<ActiveFileJob>>,
}

impl<F: FnMut(usize, usize, u64, u64, u64, &str)> SharedPool<F> {
    #[inline]
    pub(super) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    pub(super) fn fail_fatal(&self, msg: String) {
        if let Ok(mut slot) = self.first_err.lock()
            && slot.is_none()
        {
            *slot = Some(msg);
        }
        self.abort_cancelled();
    }

    pub(super) fn abort_cancelled(&self) {
        self.aborted.store(true, Ordering::Release);
        if let Ok(mut s) = self.scheduler.lock() {
            s.aborted = true;
            self.sched_cv.notify_all();
        }
    }

    pub(super) fn mark_net_activity(&self) {
        if let Ok(mut t) = self.last_net_activity.try_lock() {
            *t = Instant::now();
        }
    }

    pub(super) fn net_stalled(&self, window: Duration) -> bool {
        self.last_net_activity
            .lock()
            .map(|t| t.elapsed() >= window)
            .unwrap_or(true)
    }

    pub(super) fn record_net_bytes(&self, n: u64, label: &str) {
        let done_now = self.bytes_done.fetch_add(n, Ordering::Relaxed) + n;
        let net_now = self.net_bytes_received.fetch_add(n, Ordering::Relaxed) + n;
        self.mark_net_activity();
        if let Ok(mut p) = self.progress.try_lock() {
            let total_now = self.total_bytes.load(Ordering::Relaxed);
            let files_done = self.files_done.load(Ordering::Relaxed);
            p.maybe_emit(SpeedSample {
                force: done_now >= total_now,
                files_done,
                files_total: self.files_total,
                bytes_done: done_now,
                total_bytes: total_now,
                net_bytes: net_now,
                label,
            });
        }
    }

    pub(super) fn emit_file_done(&self, label: &str) {
        if let Ok(mut p) = self.progress.try_lock() {
            let done_now = self.bytes_done.load(Ordering::Relaxed);
            let total_now = self.total_bytes.load(Ordering::Relaxed);
            let net_now = self.net_bytes_received.load(Ordering::Relaxed);
            let files_done = self.files_done.load(Ordering::Relaxed);
            p.maybe_emit(SpeedSample {
                force: files_done >= self.files_total,
                files_done,
                files_total: self.files_total,
                bytes_done: done_now,
                total_bytes: total_now,
                net_bytes: net_now,
                label,
            });
        }
    }

    /// Sleep for `delay` on `sched_cv`, waking immediately on cancel, abort, or completion.
    pub(super) fn wait_backoff(&self, delay: Duration, cancel: &AtomicBool) -> bool {
        let deadline = Instant::now() + delay;
        let Ok(mut guard) = self.scheduler.lock() else {
            return false;
        };
        while !guard.aborted && guard.files_remaining > 0 && !cancel.load(Ordering::Relaxed) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return true;
            };
            let slice = rem.min(Duration::from_millis(50));
            let Ok((next, _)) = self.sched_cv.wait_timeout(guard, slice) else {
                return false;
            };
            guard = next;
        }
        !guard.aborted && guard.files_remaining > 0 && !cancel.load(Ordering::Relaxed)
    }

    pub(super) fn requeue_in_flight(
        &self,
        in_flight: &mut VecDeque<InFlightChunk>,
        extra: Vec<ChunkTicket>,
        bump_front_retry: Option<&str>,
    ) -> bool {
        let mut items: Vec<ChunkTicket> = Vec::with_capacity(in_flight.len() + extra.len());
        while let Some(f) = in_flight.pop_front() {
            items.push(f.ticket);
        }
        items.extend(extra);
        if let Some(err_reason) = bump_front_retry
            && let Some(first) = items.first_mut()
        {
            first.net_retries = first.net_retries.saturating_add(1);
            if first.net_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                self.fail_fatal(format!("{}: {err_reason}", first.display_name));
                return false;
            }
        }
        if let Ok(mut s) = self.scheduler.lock() {
            for ticket in items.into_iter().rev() {
                s.pipelined.push_front(ticket);
            }
            self.sched_cv.notify_all();
        }
        true
    }
}

pub(super) struct NetWorkerCtx<'a, F> {
    pub(super) endpoint: SocketAddr,
    pub(super) product: &'a PolpProduct,
    pub(super) shared: &'a SharedPool<F>,
    pub(super) config: PolpDownloadConfig,
    pub(super) cancel: &'a AtomicBool,
}

pub(super) struct OpenPartFile {
    pub(super) generation: u32,
    pub(super) file: File,
    pub(super) state_path: PathBuf,
    pub(super) resume: PolpChunkResume,
    pub(super) dirty_since_save: usize,
}

