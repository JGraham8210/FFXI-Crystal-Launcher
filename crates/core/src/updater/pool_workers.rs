//! `POLP` disk store thread, parallel SLC/OLC decode workers, and solo depth-1 serial fallback.

use super::fs_ops::clear_readonly_and_replace;
use super::manifest::{unescape_pol_path, FileMetrics, PatchFileBlock};
use crate::util::open_sequential_read;
use super::polp_wire::{
    atomic_sub_saturating, backoff_delay, parse_polp_range_reply, polp_range_request,
    PolpDownloadConfig, PolpLink, POLP_MAX_CHUNK_NET_RETRIES, POLP_MAX_RANGE,
    POLP_MIN_RESUME_CHUNKS, POLP_RESUME_SAVE_STRIDE,
};
use super::pool_state::{
    ChunkTicket, DecodeTask, NetWorkerCtx, OpenPartFile, PolpChunkResume, SerialFileJob,
    SharedPool, StoreMsg,
};
use super::UpdaterError;
use crate::pol_codecs::{apply_olc_with_metrics, decode_slc_wire_with_metrics};
use crate::util::write_all_at;
use std::collections::HashMap;
use std::fs::{self};
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};

const INLINE_MAX_WIRE_BYTES: u64 = 256 * 1024;
const INLINE_MAX_CHUNKS: usize = 4;
const INLINE_POOL_CAP_BYTES: usize = 32 * 1024 * 1024;

struct InMemPart {
    generation: u32,
    buf: Vec<u8>,
    done_mask: u8,
    total_chunks: usize,
}

fn try_reserve_inline_bytes(counter: &std::sync::atomic::AtomicUsize, bytes: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(bytes) else {
            return false;
        };
        if next > INLINE_POOL_CAP_BYTES {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn release_inline_bytes(counter: &std::sync::atomic::AtomicUsize, bytes: usize) {
    if bytes == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(bytes);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

pub(super) fn run_store_thread<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    store_rx: Receiver<StoreMsg>,
    decode_tx: Sender<DecodeTask>,
    shared: &SharedPool<F>,
    mut initial_resumes: HashMap<usize, PolpChunkResume>,
    cancel: &AtomicBool,
) {
    let mut open_parts: HashMap<usize, OpenPartFile> = HashMap::new();
    let mut in_mem_parts: HashMap<usize, InMemPart> = HashMap::new();

    while let Ok(msg) = store_rx.recv() {
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            continue;
        }
        let job_id = msg.job_id;

        // Fast path: continue an already-buffered small in-memory file.
        if let Some(mem) = in_mem_parts.get_mut(&job_id) {
            if mem.generation != msg.generation {
                release_inline_bytes(&shared.inline_bytes, mem.buf.len());
                in_mem_parts.remove(&job_id);
            } else {
                let start = msg.offset as usize;
                let end = start.saturating_add(msg.data.len());
                if end > mem.buf.len() || msg.chunk_idx >= mem.total_chunks {
                    shared.fail_fatal(format!("chunk offset out of bounds for job {job_id}"));
                    continue;
                }
                mem.buf[start..end].copy_from_slice(&msg.data);
                mem.done_mask |= 1u8 << msg.chunk_idx;
                let full_mask = (1u8 << mem.total_chunks) - 1;
                if mem.done_mask == full_mask
                    && let Some(finished) = in_mem_parts.remove(&job_id)
                {
                    let len = finished.buf.len();
                    if decode_tx
                        .send(DecodeTask {
                            job_id,
                            generation: finished.generation,
                            inline_wire: Some(finished.buf),
                        })
                        .is_err()
                    {
                        release_inline_bytes(&shared.inline_bytes, len);
                    }
                }
                continue;
            }
        }

        if let std::collections::hash_map::Entry::Vacant(vacant) = open_parts.entry(job_id) {
            let meta = {
                let Ok(guard) = shared.jobs[job_id].lock() else {
                    continue;
                };
                if guard.generation != msg.generation {
                    continue;
                }
                (
                    guard.tmp_path.clone(),
                    guard.state_path.clone(),
                    guard.remote_path.clone(),
                    guard.wire_size,
                    guard.total_chunks,
                    guard.display_name.clone(),
                )
            };
            let (tmp_path, state_path, remote_path, wire_size, total_chunks, display_name) = meta;

            // Bypass `.tmp` on disk entirely for small files (<= 256 KiB / <= 4 chunks) that have
            // no prior on-disk resume state — avoids thousands of NTFS create/close/Defender scans.
            let has_resume = msg.generation == 0 && initial_resumes.contains_key(&job_id);
            if !has_resume
                && wire_size <= INLINE_MAX_WIRE_BYTES
                && (1..=INLINE_MAX_CHUNKS).contains(&total_chunks)
                && try_reserve_inline_bytes(&shared.inline_bytes, wire_size as usize)
            {
                let reserved = wire_size as usize;
                if total_chunks == 1 {
                    if msg.offset == 0 && msg.data.len() == reserved {
                        if decode_tx
                            .send(DecodeTask {
                                job_id,
                                generation: msg.generation,
                                inline_wire: Some(msg.data),
                            })
                            .is_err()
                        {
                            release_inline_bytes(&shared.inline_bytes, reserved);
                        }
                    } else {
                        release_inline_bytes(&shared.inline_bytes, reserved);
                        shared.fail_fatal(format!(
                            "single-chunk wire size mismatch for job {job_id} (offset={}, got {}, expected {reserved})",
                            msg.offset,
                            msg.data.len()
                        ));
                    }
                    continue;
                }
                let start = msg.offset as usize;
                let end = start.saturating_add(msg.data.len());
                if end > reserved || msg.chunk_idx >= total_chunks {
                    release_inline_bytes(&shared.inline_bytes, reserved);
                    shared.fail_fatal(format!("chunk offset out of bounds for job {job_id}"));
                    continue;
                }
                let mut buf = vec![0u8; reserved];
                buf[start..end].copy_from_slice(&msg.data);
                in_mem_parts.insert(
                    job_id,
                    InMemPart {
                        generation: msg.generation,
                        buf,
                        done_mask: 1u8 << msg.chunk_idx,
                        total_chunks,
                    },
                );
                continue;
            }

            let open_res = (|| -> std::io::Result<OpenPartFile> {
                crate::util::reject_ancestor_symlinks(&tmp_path)?;
                crate::util::reject_if_symlink(&state_path)?;
                if let Some(parent) = tmp_path.parent() {
                    fs::create_dir_all(parent)?;
                    crate::util::reject_if_symlink(parent)?;
                }
                let resumed = if msg.generation == 0 {
                    initial_resumes
                        .remove(&job_id)
                        .filter(|r| r.total_size == wire_size && r.remote_path == remote_path)
                } else {
                    None
                };
                crate::util::reject_if_symlink(&tmp_path)?;
                let file = fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&tmp_path)?;
                let resume = match resumed {
                    Some(r) if file.metadata()?.len() == wire_size => r,
                    _ => {
                        if file.metadata()?.len() != wire_size {
                            file.set_len(wire_size)?;
                        }
                        PolpChunkResume::new(wire_size, remote_path)
                    }
                };
                Ok(OpenPartFile {
                    generation: msg.generation,
                    file,
                    state_path,
                    resume,
                    dirty_since_save: 0,
                })
            })();
            match open_res {
                Ok(part) => {
                    vacant.insert(part);
                }
                Err(err) => {
                    shared.fail_fatal(format!("{display_name}: failed to open staging file: {err}"));
                    continue;
                }
            }
        }

        let complete = if let Some(part) = open_parts.get_mut(&job_id) {
            if part.generation != msg.generation {
                false
            } else if part.resume.is_done(msg.chunk_idx) {
                part.resume.is_complete()
            } else if msg.offset.saturating_add(msg.data.len() as u64) > part.resume.total_size {
                shared.fail_fatal(format!("chunk offset out of bounds for job {job_id}"));
                false
            } else if let Err(err) = write_all_at(&part.file, &msg.data, msg.offset) {
                shared.fail_fatal(format!("disk write failed: {err}"));
                false
            } else {
                part.resume.mark_done(msg.chunk_idx);
                part.dirty_since_save += 1;
                if part.resume.is_complete() {
                    true
                } else {
                    if part.resume.total_chunks >= POLP_MIN_RESUME_CHUNKS
                        && part.dirty_since_save >= POLP_RESUME_SAVE_STRIDE
                    {
                        let _ = part.resume.save(&part.state_path);
                        part.dirty_since_save = 0;
                    }
                    false
                }
            }
        } else {
            false
        };

        if complete && let Some(part) = open_parts.remove(&job_id) {
            let state_path = part.state_path;
            let generation = part.generation;
            let had_state = part.resume.total_chunks >= POLP_MIN_RESUME_CHUNKS;
            drop(part.file);
            if had_state {
                let _ = fs::remove_file(&state_path);
            }
            let _ = decode_tx.send(DecodeTask {
                job_id,
                generation,
                inline_wire: None,
            });
        }
    }

    for (_, part) in open_parts.drain() {
        let should_save =
            part.resume.total_chunks >= POLP_MIN_RESUME_CHUNKS && part.dirty_since_save > 0;
        let state_path = part.state_path;
        let resume = part.resume;
        drop(part.file);
        if should_save {
            let _ = resume.save(&state_path);
        }
    }
    drop(decode_tx);
}

pub(super) fn run_decode_worker<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    decode_rx: &Mutex<Receiver<DecodeTask>>,
    manifest: &[PatchFileBlock],
    shared: &SharedPool<F>,
    config: PolpDownloadConfig,
    cancel: &AtomicBool,
) {
    loop {
        let task = {
            let Ok(rx) = decode_rx.lock() else {
                break;
            };
            rx.recv().ok()
        };
        let Some(task) = task else {
            break;
        };
        let inline_wire = task.inline_wire;
        let inline_len = inline_wire.as_ref().map_or(0, Vec::len);
        struct InlineRelease<'a> {
            counter: &'a std::sync::atomic::AtomicUsize,
            bytes: usize,
        }
        impl Drop for InlineRelease<'_> {
            fn drop(&mut self) {
                release_inline_bytes(self.counter, self.bytes);
            }
        }
        let _inline_release = InlineRelease {
            counter: &shared.inline_bytes,
            bytes: inline_len,
        };
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            continue;
        }

        let snapshot = {
            let Ok(guard) = shared.jobs[task.job_id].lock() else {
                continue;
            };
            if guard.generation != task.generation {
                continue;
            }
            guard.clone()
        };

        let block = &manifest[snapshot.manifest_idx];
        let decode_res: Result<(), UpdaterError> = (|| {
            crate::util::reject_ancestor_symlinks(&snapshot.tmp2_path)?;
            crate::util::reject_if_symlink(&snapshot.tmp3_path)?;
            if let Some(parent) = snapshot.tmp2_path.parent() {
                fs::create_dir_all(parent)?;
                crate::util::reject_if_symlink(parent)?;
            }
            if snapshot.direct {
                let latest = block.latest();
                let (len, signed_sum, md5_word) = match inline_wire.as_deref() {
                    Some(bytes) => decode_slc_wire_with_metrics(
                        Cursor::new(bytes),
                        &snapshot.tmp2_path,
                        latest.sig.len,
                        cancel,
                    )?,
                    None => {
                        let res = decode_slc_wire_with_metrics(
                            open_sequential_read(&snapshot.tmp_path)?,
                            &snapshot.tmp2_path,
                            latest.sig.len,
                            cancel,
                        );
                        let _ = fs::remove_file(&snapshot.tmp_path);
                        res?
                    }
                };
                let actual = FileMetrics {
                    len,
                    signed_sum,
                    md5_word,
                };
                if actual != latest.sig {
                    let _ = fs::remove_file(&snapshot.tmp2_path);
                    return Err(UpdaterError::Protocol(format!(
                        "'{}' failed integrity check after download",
                        snapshot.display_name
                    )));
                }
                Ok(())
            } else {
                let step = &block.lines[snapshot.step_idx];
                let base = if snapshot.base_from_tmp2 {
                    &snapshot.tmp2_path
                } else {
                    &snapshot.target_path
                };
                let (len, signed_sum, md5_word) = match inline_wire.as_deref() {
                    Some(bytes) => apply_olc_with_metrics(
                        Cursor::new(bytes),
                        base,
                        &snapshot.tmp3_path,
                        step.sig.len,
                        cancel,
                    )?,
                    None => {
                        let res = apply_olc_with_metrics(
                            open_sequential_read(&snapshot.tmp_path)?,
                            base,
                            &snapshot.tmp3_path,
                            step.sig.len,
                            cancel,
                        );
                        let _ = fs::remove_file(&snapshot.tmp_path);
                        res?
                    }
                };
                let actual = FileMetrics {
                    len,
                    signed_sum,
                    md5_word,
                };
                if actual != step.sig {
                    let _ = fs::remove_file(&snapshot.tmp3_path);
                    let _ = fs::remove_file(&snapshot.tmp2_path);
                    return Err(UpdaterError::Protocol(format!(
                        "'{}' failed integrity check after delta step",
                        snapshot.display_name
                    )));
                }
                clear_readonly_and_replace(&snapshot.tmp3_path, &snapshot.tmp2_path)?;
                Ok(())
            }
        })();

        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&snapshot.tmp_path);
            let _ = fs::remove_file(&snapshot.tmp3_path);
            if decode_res.is_err()
                || (!snapshot.direct && snapshot.step_idx + 1 < block.lines.len())
            {
                let _ = fs::remove_file(&snapshot.tmp2_path);
            }
            shared.abort_cancelled();
            continue;
        }

        match decode_res {
            Ok(()) => {
                if !snapshot.direct && snapshot.step_idx + 1 < block.lines.len() {
                    let next_idx = snapshot.step_idx + 1;
                    let next_step = &block.lines[next_idx];
                    let Some(olc_path) = next_step.olc_path.as_deref() else {
                        shared.fail_fatal(format!(
                            "{}: missing .olc path for delta step",
                            snapshot.display_name
                        ));
                        continue;
                    };
                    if next_step.olc_len == 0 {
                        shared.fail_fatal(format!(
                            "{}: zero-length .olc delta step",
                            snapshot.display_name
                        ));
                        continue;
                    }
                    let wire_path: Arc<str> = Arc::from(unescape_pol_path(olc_path).as_ref());
                    let total_chunks = next_step.olc_len.div_ceil(POLP_MAX_RANGE as u64) as usize;
                    let next_gen = {
                        let Ok(mut guard) = shared.jobs[task.job_id].lock() else {
                            continue;
                        };
                        guard.step_idx = next_idx;
                        guard.base_from_tmp2 = true;
                        guard.remote_path = olc_path.to_string();
                        guard.wire_path = Arc::clone(&wire_path);
                        guard.wire_size = next_step.olc_len;
                        guard.total_chunks = total_chunks;
                        guard.generation = guard.generation.wrapping_add(1);
                        guard.generation
                    };
                    let mut tickets = Vec::with_capacity(total_chunks);
                    for c in 0..total_chunks {
                        let offset = (c as u64).saturating_mul(POLP_MAX_RANGE as u64);
                        let len = next_step
                            .olc_len
                            .saturating_sub(offset)
                            .min(POLP_MAX_RANGE as u64) as usize;
                        tickets.push(ChunkTicket {
                            job_id: task.job_id,
                            generation: next_gen,
                            chunk_idx: c,
                            offset,
                            len,
                            wire_path: Arc::clone(&wire_path),
                            display_name: Arc::clone(&snapshot.display_name),
                            net_retries: 0,
                        });
                    }
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.pipelined.extend(tickets);
                        shared.sched_cv.notify_all();
                    }
                } else {
                    shared.files_done.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.files_remaining = s.files_remaining.saturating_sub(1);
                        shared.sched_cv.notify_all();
                    }
                    shared.emit_file_done(&snapshot.display_name);
                }
            }
            Err(err) => {
                let _ = fs::remove_file(&snapshot.tmp_path);
                let _ = fs::remove_file(&snapshot.state_path);
                let _ = fs::remove_file(&snapshot.tmp2_path);
                let _ = fs::remove_file(&snapshot.tmp3_path);

                let retry_job = {
                    let Ok(mut guard) = shared.jobs[task.job_id].lock() else {
                        continue;
                    };
                    if guard.attempt + 1 < config.max_file_attempts {
                        guard.attempt += 1;
                        guard.generation = guard.generation.wrapping_add(1);
                        atomic_sub_saturating(&shared.bytes_done, snapshot.wire_size);
                        if !guard.direct {
                            let latest = block.latest();
                            if latest.slc_len == 0 {
                                None
                            } else {
                                shared.total_bytes.fetch_add(latest.slc_len, Ordering::Relaxed);
                                guard.direct = true;
                                guard.step_idx = block.lines.len().saturating_sub(1);
                                guard.base_from_tmp2 = false;
                                guard.remote_path = latest.slc_path.clone();
                                guard.wire_path =
                                    Arc::from(unescape_pol_path(&latest.slc_path).as_ref());
                                guard.wire_size = latest.slc_len;
                                guard.total_chunks =
                                    latest.slc_len.div_ceil(POLP_MAX_RANGE as u64) as usize;
                                Some(SerialFileJob {
                                    job_id: task.job_id,
                                    generation: guard.generation,
                                    wire_path: Arc::clone(&guard.wire_path),
                                    display_name: Arc::clone(&guard.display_name),
                                    wire_size: guard.wire_size,
                                    total_chunks: guard.total_chunks,
                                })
                            }
                        } else {
                            Some(SerialFileJob {
                                job_id: task.job_id,
                                generation: guard.generation,
                                wire_path: Arc::clone(&guard.wire_path),
                                display_name: Arc::clone(&guard.display_name),
                                wire_size: guard.wire_size,
                                total_chunks: guard.total_chunks,
                            })
                        }
                    } else {
                        None
                    }
                };

                if let Some(serial) = retry_job {
                    if let Ok(mut s) = shared.scheduler.lock() {
                        s.serial_files.push_back(serial);
                        shared.sched_cv.notify_all();
                    }
                } else {
                    shared.fail_fatal(format!("{}: {err}", snapshot.display_name));
                }
            }
        }
    }
}

pub(super) fn run_serial_file_job<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    ctx: &NetWorkerCtx<'_, F>,
    link: &mut Option<PolpLink>,
    job: SerialFileJob,
    store_tx: &SyncSender<StoreMsg>,
) {
    let mut chunk_idx = 0usize;
    let mut chunk_retries = 0u8;

    while chunk_idx < job.total_chunks {
        if ctx.cancel.load(Ordering::Relaxed) || ctx.shared.is_aborted() {
            return;
        }
        if link.is_none() {
            match PolpLink::connect_addr(ctx.endpoint) {
                Ok(conn) => *link = Some(conn),
                Err(err) => {
                    chunk_retries = chunk_retries.saturating_add(1);
                    if chunk_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                        ctx.shared.fail_fatal(format!("{}: {err}", job.display_name));
                        return;
                    }
                    let delay = backoff_delay(ctx.config.backoff_base, u32::from(chunk_retries));
                    if !ctx.shared.wait_backoff(delay, ctx.cancel) {
                        return;
                    }
                    continue;
                }
            }
        }

        let offset = (chunk_idx as u64).saturating_mul(POLP_MAX_RANGE as u64);
        let len = job
            .wire_size
            .saturating_sub(offset)
            .min(POLP_MAX_RANGE as u64) as usize;
        let req = polp_range_request(
            offset,
            len,
            ctx.product.tag_wire,
            ctx.product.product_code,
            &job.wire_path,
        );

        let Some(conn) = link.as_mut() else {
            continue;
        };
        let res = conn
            .keepalive_if_idle(ctx.product, ctx.cancel, Some(&ctx.shared.aborted))
            .and_then(|_| conn.send_all(&req))
            .and_then(|_| conn.read_frame_cancellable(ctx.cancel, Some(&ctx.shared.aborted)))
            .and_then(|frame| {
                parse_polp_range_reply(&frame, len, &job.wire_path).map(|slice| slice.to_vec())
            });

        match res {
            Ok(data) => {
                chunk_retries = 0;
                ctx.shared.record_net_bytes(data.len() as u64, &job.display_name);
                if store_tx
                    .send(StoreMsg {
                        job_id: job.job_id,
                        generation: job.generation,
                        chunk_idx,
                        offset,
                        data,
                    })
                    .is_err()
                {
                    return;
                }
                chunk_idx += 1;
            }
            Err(UpdaterError::Cancelled) => return,
            Err(err) => {
                *link = None;
                chunk_retries = chunk_retries.saturating_add(1);
                if chunk_retries >= POLP_MAX_CHUNK_NET_RETRIES {
                    ctx.shared.fail_fatal(format!("{}: {err}", job.display_name));
                    return;
                }
                let delay = backoff_delay(ctx.config.backoff_base, u32::from(chunk_retries));
                if !ctx.shared.wait_backoff(delay, ctx.cancel) {
                    return;
                }
            }
        }
    }
}

