//! 16-stream adaptive-pipelined `POLP` chunk network workers and pool coordinator.

use super::fs_ops::{resolve_tmp2_path, sibling_with_suffix};
use super::manifest::{resolve_safe_path, unescape_pol_path, FilePlan, FilePlanKind, PatchFileBlock};
pub(super) use super::polp_wire::{
    check_product_version, polp_manifest_request, polp_range_request, polp_verify_frame, PolpDownloadConfig, PolpLink, PolpProduct, POLP_CMD_MANIFEST_DATA,
};
use super::polp_wire::{
    backoff_delay, parse_polp_range_reply, POLP_MAX_CONNECTIONS,
    POLP_MAX_RANGE, POLP_MIN_RESUME_CHUNKS, POLP_STORE_CHANNEL_CAP,
};
use super::pool_state::{
    ActiveFileJob, ChunkScheduler, ChunkTicket, DecodeTask, InFlightChunk, NetWorkerCtx,
    PipelineBudget, PolpChunkResume, SharedPool, SpeedTracker, StoreMsg,
};
use super::pool_workers::{run_decode_worker, run_serial_file_job, run_store_thread};
use super::{POLP_MAX_FILE_BYTES, UpdaterError};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn run_net_worker<F: FnMut(usize, usize, u64, u64, u64, &str)>(
    ctx: &NetWorkerCtx<'_, F>,
    worker_id: usize,
    store_tx: SyncSender<StoreMsg>,
) {
    if worker_id > 0 && !ctx.config.connect_spacing.is_zero() {
        let delay = ctx.config.connect_spacing.saturating_mul(worker_id as u32);
        if !ctx.shared.wait_backoff(delay, ctx.cancel) {
            return;
        }
    }

    let mut link: Option<PolpLink> = None;
    let mut budget = PipelineBudget::new(ctx.config.max_pipeline_depth);
    let mut in_flight: VecDeque<InFlightChunk> = VecDeque::with_capacity(ctx.config.max_pipeline_depth);
    let mut send_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut last_rx_at = Instant::now();
    let mut consec_errs: u32 = 0;

    loop {
        if ctx.cancel.load(Ordering::Relaxed) || ctx.shared.is_aborted() {
            break;
        }

        // 1. Solo depth-1 retries claim priority whenever this worker's pipeline is drained.
        if in_flight.is_empty() {
            let serial = ctx
                .shared
                .scheduler
                .lock()
                .ok()
                .and_then(|mut s| s.serial_files.pop_front());
            if let Some(job) = serial {
                run_serial_file_job(ctx, &mut link, job, &store_tx);
                consec_errs = 0;
                continue;
            }
        }

        // 2. Refill adaptive pipeline up to `budget.desired_depth(global_cap)`.
        let global_cap = ctx.shared.global_max_depth.load(Ordering::Acquire);
        let want = budget
            .desired_depth(global_cap)
            .saturating_sub(in_flight.len());
        let batch = if want > 0 {
            ctx.shared.scheduler.lock().ok().map(|mut s| {
                let take = want.min(s.pipelined.len());
                let mut v = Vec::with_capacity(take);
                for _ in 0..take {
                    if let Some(t) = s.pipelined.pop_front() {
                        v.push(t);
                    }
                }
                v
            })
        } else {
            None
        };

        if let Some(batch) = batch
            && !batch.is_empty()
        {
            if link.is_none() {
                match PolpLink::connect_addr(ctx.endpoint) {
                    Ok(conn) => {
                        link = Some(conn);
                        consec_errs = 0;
                    }
                    Err(err) => {
                        consec_errs = consec_errs.saturating_add(1);
                        let err_s = err.to_string();
                        if !ctx.shared.requeue_in_flight(&mut in_flight, batch, None) {
                            break;
                        }
                        let stall_window = ctx.config.backoff_base.saturating_mul(6);
                        if consec_errs >= 5 && ctx.shared.net_stalled(stall_window) {
                            ctx.shared.fail_fatal(format!(
                                "failed to connect to PlayOnline patch server: {err_s}"
                            ));
                            break;
                        }
                        if !ctx
                            .shared
                            .wait_backoff(backoff_delay(ctx.config.backoff_base, consec_errs), ctx.cancel)
                        {
                            break;
                        }
                        continue;
                    }
                }
            }

            let Some(conn) = link.as_mut() else {
                continue;
            };
            if in_flight.is_empty()
                && let Err(err) = conn.keepalive_if_idle(ctx.product, ctx.cancel, Some(&ctx.shared.aborted))
            {
                if matches!(err, UpdaterError::Cancelled) {
                    break;
                }
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !ctx
                    .shared
                    .requeue_in_flight(&mut in_flight, batch, Some(&err.to_string()))
                {
                    break;
                }
                if !ctx
                    .shared
                    .wait_backoff(backoff_delay(ctx.config.backoff_base, consec_errs), ctx.cancel)
                {
                    break;
                }
                continue;
            }

            send_buf.clear();
            for t in &batch {
                let frame = polp_range_request(
                    t.offset,
                    t.len,
                    ctx.product.tag_wire,
                    ctx.product.product_code,
                    &t.wire_path,
                );
                send_buf.extend_from_slice(&frame);
            }

            let was_empty = in_flight.is_empty();
            let sent_at = Instant::now();
            if let Err(err) = conn.send_all(&send_buf) {
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !ctx
                    .shared
                    .requeue_in_flight(&mut in_flight, batch, Some(&err.to_string()))
                {
                    break;
                }
                if !ctx
                    .shared
                    .wait_backoff(backoff_delay(ctx.config.backoff_base, consec_errs), ctx.cancel)
                {
                    break;
                }
                continue;
            }
            if was_empty {
                last_rx_at = sent_at;
            }

            for ticket in batch {
                in_flight.push_back(InFlightChunk { ticket });
            }
        }

        // 3. If nothing is in flight, wait on `sched_cv` until more chunks arrive or done.
        if in_flight.is_empty() {
            if let Some(ref conn) = link
                && conn.last_io.elapsed() >= Duration::from_secs(5)
            {
                link = None;
            }
            let Ok(mut guard) = ctx.shared.scheduler.lock() else {
                break;
            };
            if guard.aborted || guard.files_remaining == 0 {
                break;
            }
            if guard.pipelined.is_empty() && guard.serial_files.is_empty() {
                let Ok((next, _)) = ctx
                    .shared
                    .sched_cv
                    .wait_timeout(guard, Duration::from_millis(120))
                else {
                    break;
                };
                guard = next;
                if guard.aborted || guard.files_remaining == 0 {
                    break;
                }
            }
            continue;
        }

        // 4. Read the oldest in-flight CMD 4 reply (strict FIFO order).
        let Some((expected_len, expected_wire_path)) = in_flight
            .front()
            .map(|front| (front.ticket.len, Arc::clone(&front.ticket.wire_path)))
        else {
            continue;
        };
        let was_pipelined = in_flight.len() > 1;
        let Some(conn) = link.as_mut() else {
            consec_errs = consec_errs.saturating_add(1);
            if !ctx
                .shared
                .requeue_in_flight(&mut in_flight, Vec::new(), Some("connection dropped"))
            {
                break;
            }
            continue;
        };
        let reply = conn.read_frame_cancellable(ctx.cancel, Some(&ctx.shared.aborted));

        match reply {
            Ok(frame) => match parse_polp_range_reply(&frame, expected_len, &expected_wire_path) {
                Ok(payload_slice) => {
                    let Some(completed) = in_flight.pop_front() else {
                        break;
                    };
                    consec_errs = 0;
                    let inter_frame_gap = last_rx_at.elapsed();
                    last_rx_at = Instant::now();
                    budget.on_frame(
                        inter_frame_gap,
                        ctx.shared.global_max_depth.load(Ordering::Acquire),
                    );
                    let data = payload_slice.to_vec();
                    ctx.shared
                        .record_net_bytes(data.len() as u64, &completed.ticket.display_name);
                    if store_tx
                        .send(StoreMsg {
                            job_id: completed.ticket.job_id,
                            generation: completed.ticket.generation,
                            chunk_idx: completed.ticket.chunk_idx,
                            offset: completed.ticket.offset,
                            data,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Err(proto_err) => {
                    if was_pipelined || ctx.shared.global_max_depth.load(Ordering::Acquire) > 1 {
                        let errs = ctx
                            .shared
                            .pipelined_proto_errs
                            .fetch_add(1, Ordering::AcqRel)
                            + 1;
                        let cur = ctx.shared.global_max_depth.load(Ordering::Acquire);
                        let next = if errs >= 2 { 1 } else { (cur / 2).max(1) };
                        ctx.shared.global_max_depth.store(next, Ordering::Release);
                        budget.current_depth = budget.current_depth.min(next);
                    }
                    link = None;
                    consec_errs = consec_errs.saturating_add(1);
                    if !ctx.shared.requeue_in_flight(
                        &mut in_flight,
                        Vec::new(),
                        Some(&proto_err.to_string()),
                    ) {
                        break;
                    }
                    if !ctx
                        .shared
                        .wait_backoff(backoff_delay(ctx.config.backoff_base, consec_errs), ctx.cancel)
                    {
                        break;
                    }
                }
            },
            Err(UpdaterError::Cancelled) => break,
            Err(io_err) => {
                link = None;
                consec_errs = consec_errs.saturating_add(1);
                if !ctx.shared.requeue_in_flight(
                    &mut in_flight,
                    Vec::new(),
                    Some(&io_err.to_string()),
                ) {
                    break;
                }
                if !ctx
                    .shared
                    .wait_backoff(backoff_delay(ctx.config.backoff_base, consec_errs), ctx.cancel)
                {
                    break;
                }
            }
        }
    }
    drop(store_tx);
}

pub(super) struct PoolRunArgs<'a> {
    pub(super) endpoint: SocketAddr,
    pub(super) product: &'a PolpProduct,
    pub(super) manifest: &'a [PatchFileBlock],
    pub(super) work: Vec<(usize, FilePlan)>,
    pub(super) config: PolpDownloadConfig,
    pub(super) cancel: &'a Arc<AtomicBool>,
}

pub(super) fn run_polp_download_pool<F>(
    args: PoolRunArgs<'_>,
    on_progress: F,
) -> Result<(), UpdaterError>
where
    F: FnMut(usize, usize, u64, u64, u64, &str) + Send,
{
    let PoolRunArgs {
        endpoint,
        product,
        manifest,
        work,
        config,
        cancel,
    } = args;
    if work.is_empty() {
        return Ok(());
    }

    let mut jobs: Vec<Mutex<ActiveFileJob>> = Vec::with_capacity(work.len());
    let mut initial_tickets: VecDeque<ChunkTicket> = VecDeque::new();
    let mut initial_resumes: HashMap<usize, PolpChunkResume> = HashMap::new();
    let mut precompleted_decodes: Vec<DecodeTask> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut initial_done_bytes: u64 = 0;

    for (manifest_idx, plan) in work {
        let block = &manifest[manifest_idx];
        let target_path = resolve_safe_path(&product.folder, &block.name)?;
        let tmp_path = sibling_with_suffix(&target_path, ".tmp");
        let state_path = sibling_with_suffix(&tmp_path, ".state");
        let tmp2_path = resolve_tmp2_path(&target_path);
        let tmp3_path = sibling_with_suffix(&target_path, ".tmp3");
        let display_name: Arc<str> = Arc::from(unescape_pol_path(&block.name).as_ref());

        let (direct, step_idx, base_from_tmp2, remote_path, wire_size) = match plan.kind {
            FilePlanKind::Direct => {
                let latest = block.latest();
                (
                    true,
                    block.lines.len().saturating_sub(1),
                    false,
                    latest.slc_path.clone(),
                    latest.slc_len,
                )
            }
            FilePlanKind::Indirect => {
                let step = &block.lines[plan.from_idx];
                let olc = step
                    .olc_path
                    .clone()
                    .ok_or_else(|| UpdaterError::Protocol("missing .olc path".into()))?;
                (false, plan.from_idx, plan.from_tmp2, olc, step.olc_len)
            }
            FilePlanKind::Skip | FilePlanKind::Current => continue,
        };
        let job_id = jobs.len();

        if wire_size == 0 || wire_size > POLP_MAX_FILE_BYTES {
            return Err(UpdaterError::Protocol(format!(
                "invalid or oversized patch payload ({wire_size} B) for '{display_name}'"
            )));
        }

        total_bytes = total_bytes.saturating_add(plan.bytes.max(wire_size));
        let wire_path: Arc<str> = Arc::from(unescape_pol_path(&remote_path).as_ref());
        let total_chunks = wire_size.div_ceil(POLP_MAX_RANGE as u64) as usize;

        let existing_resume = if total_chunks >= POLP_MIN_RESUME_CHUNKS {
            PolpChunkResume::load_matching(&tmp_path, &state_path, wire_size, &remote_path)
        } else {
            None
        };

        if let Some(resume) = existing_resume {
            initial_done_bytes = initial_done_bytes.saturating_add(resume.completed_bytes());
            if resume.is_complete() {
                let _ = fs::remove_file(&state_path);
                precompleted_decodes.push(DecodeTask {
                    job_id,
                    generation: 0,
                    inline_wire: None,
                });
            } else {
                for c in 0..total_chunks {
                    if !resume.is_done(c) {
                        let (offset, len) = resume.chunk_range(c);
                        initial_tickets.push_back(ChunkTicket {
                            job_id,
                            generation: 0,
                            chunk_idx: c,
                            offset,
                            len,
                            wire_path: Arc::clone(&wire_path),
                            display_name: Arc::clone(&display_name),
                            net_retries: 0,
                        });
                    }
                }
                initial_resumes.insert(job_id, resume);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&state_path);
            for c in 0..total_chunks {
                let offset = (c as u64).saturating_mul(POLP_MAX_RANGE as u64);
                let len = wire_size
                    .saturating_sub(offset)
                    .min(POLP_MAX_RANGE as u64) as usize;
                initial_tickets.push_back(ChunkTicket {
                    job_id,
                    generation: 0,
                    chunk_idx: c,
                    offset,
                    len,
                    wire_path: Arc::clone(&wire_path),
                    display_name: Arc::clone(&display_name),
                    net_retries: 0,
                });
            }
        }

        jobs.push(Mutex::new(ActiveFileJob {
            manifest_idx,
            target_path,
            tmp_path,
            state_path,
            tmp2_path,
            tmp3_path,
            display_name,
            direct,
            step_idx,
            base_from_tmp2,
            remote_path,
            wire_path,
            wire_size,
            total_chunks,
            generation: 0,
            attempt: 0,
        }));
    }

    let files_total = jobs.len();
    if files_total == 0 {
        return Ok(());
    }

    let initial_chunk_count = initial_tickets.len();
    let worker_count = config
        .max_connections
        .clamp(1, POLP_MAX_CONNECTIONS)
        .min(initial_chunk_count.max(1));
    let decode_worker_count = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4)
        .min(files_total.max(1));

    let shared = SharedPool {
        root: product.folder.clone(),
        scheduler: Mutex::new(ChunkScheduler {
            pipelined: initial_tickets,
            serial_files: VecDeque::new(),
            files_remaining: files_total,
            aborted: false,
        }),
        sched_cv: Condvar::new(),
        aborted: AtomicBool::new(false),
        global_max_depth: AtomicUsize::new(config.max_pipeline_depth.max(1)),
        pipelined_proto_errs: AtomicUsize::new(0),
        bytes_done: AtomicU64::new(initial_done_bytes),
        total_bytes: AtomicU64::new(total_bytes),
        net_bytes_received: AtomicU64::new(0),
        files_done: AtomicUsize::new(0),
        files_total,
        last_net_activity: Mutex::new(Instant::now()),
        first_err: Mutex::new(None),
        inline_bytes: AtomicUsize::new(0),
        progress: Mutex::new(SpeedTracker::new(on_progress)),
        jobs,
    };

    let (store_tx, store_rx) = mpsc::sync_channel::<StoreMsg>(POLP_STORE_CHANNEL_CAP);
    let (decode_tx, decode_rx) = mpsc::channel::<DecodeTask>();
    for pre in precompleted_decodes {
        let _ = decode_tx.send(pre);
    }
    let decode_rx = Mutex::new(decode_rx);
    let net_ctx = NetWorkerCtx {
        endpoint,
        product,
        shared: &shared,
        config,
        cancel,
    };

    std::thread::scope(|scope| {
        let shared_ref = &shared;
        let decode_rx_ref = &decode_rx;
        let ctx_ref = &net_ctx;

        for _ in 0..decode_worker_count {
            scope.spawn(move || {
                run_decode_worker(decode_rx_ref, manifest, shared_ref, config, cancel);
            });
        }

        scope.spawn(move || {
            run_store_thread(store_rx, decode_tx, shared_ref, initial_resumes, cancel);
        });

        for worker_id in 0..worker_count {
            let tx_w = store_tx.clone();
            scope.spawn(move || {
                run_net_worker(ctx_ref, worker_id, tx_w);
            });
        }
        drop(store_tx);
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(UpdaterError::Cancelled);
    }
    if let Some(err_msg) = shared.first_err.into_inner().ok().flatten() {
        return Err(UpdaterError::Protocol(err_msg));
    }
    let still_left = shared
        .scheduler
        .into_inner()
        .map(|s| s.files_remaining)
        .unwrap_or(0);
    if still_left > 0 {
        return Err(UpdaterError::Protocol(format!(
            "{still_left} {} file(s) could not be downloaded from PlayOnline",
            product.name
        )));
    }
    Ok(())
}
