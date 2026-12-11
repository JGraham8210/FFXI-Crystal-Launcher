//! `POLP` disk store thread, parallel SLC/OLC decode workers, and solo depth-1 serial fallback.

use super::fs_ops::clear_readonly_and_replace;
use super::manifest::{compute_file_metrics, unescape_pol_path, PatchFileBlock};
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
use crate::pol_codecs::{apply_olc_file, decode_slc_wire_file};
use crate::util::write_all_at;
use std::collections::HashMap;
use std::fs::{self};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};

pub(super) fn run_store_thread<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    store_rx: Receiver<StoreMsg>,
    decode_tx: Sender<DecodeTask>,
    shared: &SharedPool<F>,
    mut initial_resumes: HashMap<usize, PolpChunkResume>,
    cancel: &AtomicBool,
) {
    let mut open_parts: HashMap<usize, OpenPartFile> = HashMap::new();

    while let Ok(msg) = store_rx.recv() {
        if cancel.load(Ordering::Relaxed) || shared.is_aborted() {
            continue;
        }
        let job_id = msg.job_id;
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
                    guard.display_name.clone(),
                )
            };
            let (tmp_path, state_path, remote_path, wire_size, display_name) = meta;
            let open_res = (|| -> std::io::Result<OpenPartFile> {
                if let Some(parent) = tmp_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let resumed = if msg.generation == 0 {
                    initial_resumes
                        .remove(&job_id)
                        .filter(|r| r.total_size == wire_size && r.remote_path == remote_path)
                } else {
                    None
                };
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
            drop(part.file);
            let _ = fs::remove_file(&state_path);
            let _ = decode_tx.send(DecodeTask { job_id, generation });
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
        let decode_res: Result<(), UpdaterError> = if snapshot.direct {
            let latest = block.latest();
            decode_slc_wire_file(&snapshot.tmp_path, &snapshot.tmp2_path, latest.sig.len, cancel)
                .map_err(UpdaterError::from)
                .and_then(|_| {
                    let _ = fs::remove_file(&snapshot.tmp_path);
                    let actual = compute_file_metrics(&snapshot.tmp2_path)?;
                    if actual != latest.sig {
                        let _ = fs::remove_file(&snapshot.tmp2_path);
                        return Err(UpdaterError::Protocol(format!(
                            "'{}' failed integrity check after download",
                            snapshot.display_name
                        )));
                    }
                    Ok(())
                })
        } else {
            let step = &block.lines[snapshot.step_idx];
            let base = if snapshot.base_from_tmp2 {
                &snapshot.tmp2_path
            } else {
                &snapshot.target_path
            };
            apply_olc_file(&snapshot.tmp_path, base, &snapshot.tmp3_path, step.sig.len, cancel)
                .map_err(UpdaterError::from)
                .and_then(|_| {
                    let _ = fs::remove_file(&snapshot.tmp_path);
                    clear_readonly_and_replace(&snapshot.tmp3_path, &snapshot.tmp2_path)?;
                    let actual = compute_file_metrics(&snapshot.tmp2_path)?;
                    if actual != step.sig {
                        let _ = fs::remove_file(&snapshot.tmp2_path);
                        return Err(UpdaterError::Protocol(format!(
                            "'{}' failed integrity check after delta step",
                            snapshot.display_name
                        )));
                    }
                    Ok(())
                })
        };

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

