//! High-throughput multi-stream official FFXI installer downloader (16 streams, adaptive 128 MiB spans).

use super::chunk_queue::{
    format_eta, pop_coalesced_task, state_path_for_staging, ChunkState, DownloadTask,
    RangedPartInner, RangedPartTracker, RemotePartMeta, WorkerJob,
};
use super::download_workers::{run_ranged_span_task, run_whole_part_task, WholePartSpec};
use super::extract::emit_cancelled;
use super::fxpk_tar::{
    fxpk_part_url, load_local_manifest, official_manifest_url, parse_official_manifest,
    save_local_manifest, FFXI_DOWNLOADER_USER_AGENT,
};
use super::transport::{
    fetch_manifest_json, fetch_page_html, probe_remote_meta, RangeTransport,
};
use super::{
    fallback_official_parts, is_allowed_square_enix_url, is_valid_official_part_filename,
    official_download_page_url, parse_official_installer_urls, resolve_installer_dir,
    InstallJobProgress, InstallStage, InstallerError, InstallerPart, ESTIMATED_TOTAL_BYTES,
    MAX_INSTALLER_PART_BYTES, MAX_PARALLEL_STREAMS, MIN_RANGED_FILE_BYTES, RANGE_CHUNK_BYTES,
};
use crate::util::{format_bytes, reject_if_symlink, rename_with_retry, sha256_file_hex};
use crystal_ipc::Region;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn run_download_official_installer(
    region: Region,
    custom_installer_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<PathBuf, InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    std::fs::create_dir_all(&dir)?;

    let manifest_url = official_manifest_url(region);
    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Resolving,
            active: true,
            percent: 0,
            step: format!("Checking official Square Enix {} installer manifest…", region.label()),
            detail: manifest_url.into(),
            parts_done: 0,
            parts_total: 5,
            bytes_done: 0,
            bytes_total: ESTIMATED_TOTAL_BYTES,
            part_percents: Vec::new(),
            rescan_installs: false,
        },
    );

    let (mut parts, is_fxpk) = resolve_installer_parts(region, &dir)?;

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(region, &tx, 0, parts.len());
        return Err(InstallerError::Cancelled);
    }

    // Parallel HEAD probes across all parts simultaneously (~150 ms instead of sequential round-trips)
    let metas: Vec<RemotePartMeta> = std::thread::scope(|s| {
        let handles: Vec<_> = parts
            .iter()
            .map(|p| {
                let url = p.url.as_str();
                s.spawn(move || probe_remote_meta(url))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(region, &tx, 0, parts.len());
        return Err(InstallerError::Cancelled);
    }

    let mut probed_total = 0u64;
    let mut all_known = true;
    for (part, meta) in parts.iter_mut().zip(&metas) {
        let resolved_sz = part.size_bytes.or(meta.size_bytes);
        match resolved_sz {
            Some(sz) if sz > 0 && sz <= MAX_INSTALLER_PART_BYTES => {
                part.size_bytes = Some(sz);
                probed_total = probed_total.saturating_add(sz);
            }
            _ => all_known = false,
        }
    }
    let total_bytes = if all_known && probed_total > 0 {
        probed_total
    } else {
        probed_total.max(ESTIMATED_TOTAL_BYTES)
    };
    let parts_total = parts.len();

    enum PartProgressSource {
        Done,
        Ranged(Arc<RangedPartTracker>),
        Whole { staging: PathBuf, final_path: PathBuf, expected: u64 },
    }
    let mut part_sources: Vec<PartProgressSource> = Vec::with_capacity(parts_total);

    let mut initial_done_bytes = 0u64;
    let mut initial_parts_done = 0usize;
    let mut queue = VecDeque::<DownloadTask>::new();

    for (part, meta) in parts.iter().zip(&metas) {
        if cancel.load(Ordering::Acquire) {
            emit_cancelled(region, &tx, initial_parts_done, parts_total);
            return Err(InstallerError::Cancelled);
        }
        if !is_valid_official_part_filename(&part.filename)
            || !is_allowed_square_enix_url(&part.url)
        {
            return Err(InstallerError::Network(format!(
                "refused unsafe installer part entry: {} ({})",
                part.filename, part.url
            )));
        }
        let final_path = dir.join(&part.filename);
        let staging_path = dir.join(format!("{}.crystal-part", part.filename));
        let state_path = state_path_for_staging(&staging_path);
        reject_if_symlink(&final_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
        reject_if_symlink(&staging_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
        reject_if_symlink(&state_path).map_err(|e| InstallerError::Extract(e.to_string()))?;

        if let Ok(m) = std::fs::symlink_metadata(&final_path)
            && !m.file_type().is_symlink()
            && m.is_file()
            && m.len() > 0
            && part.size_bytes.is_none_or(|exp| m.len() == exp)
        {
            let sha_ok = match part.sha256.as_deref() {
                Some(expected) => {
                    InstallJobProgress::emit(
                        &tx,
                        InstallJobProgress {
                            region,
                            stage: InstallStage::Resolving,
                            active: true,
                            percent: 0,
                            step: format!("Verifying existing {}…", part.filename),
                            detail: "Checking SHA-256 against official manifest…".into(),
                            parts_done: initial_parts_done,
                            parts_total,
                            bytes_done: initial_done_bytes,
                            bytes_total: total_bytes,
                            rescan_installs: false,
                            part_percents: Vec::new(),
                        },
                    );
                    sha256_file_hex(&final_path)
                        .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected))
                }
                None => true,
            };
            if sha_ok {
                initial_done_bytes = initial_done_bytes.saturating_add(m.len());
                initial_parts_done += 1;
                let _ = std::fs::remove_file(&staging_path);
                let _ = std::fs::remove_file(&state_path);
                part_sources.push(PartProgressSource::Done);
                continue;
            }
            let _ = std::fs::remove_file(&final_path);
        }

        if let Some(size) = part.size_bytes
            && size <= MAX_INSTALLER_PART_BYTES
            && meta.accepts_ranges
            && size >= MIN_RANGED_FILE_BYTES
        {
            let existing_staging_len = std::fs::metadata(&staging_path)
                .map(|m| m.len())
                .unwrap_or(0);
            let (chunks, truncate_staging) = if existing_staging_len == size
                && let Some(saved) = ChunkState::load_matching(
                    &state_path,
                    size,
                    RANGE_CHUNK_BYTES,
                    part.sha256.as_deref(),
                )
            {
                (saved, false)
            } else {
                let mut fresh = ChunkState::new(size, RANGE_CHUNK_BYTES, part.sha256.as_deref());
                // Only adopt an untracked prefix if strictly smaller than `size` (a `== size`
                // preallocated file without a `.crystal-state` bitmap may be zero-filled)
                // and only when no manifest SHA-256 is required.
                let adopted_prefix = !state_path.exists()
                    && part.sha256.is_none()
                    && existing_staging_len > 0
                    && existing_staging_len < size;
                if adopted_prefix {
                    let full_prefix = (existing_staging_len / RANGE_CHUNK_BYTES) as usize;
                    for slot in fresh.done.iter_mut().take(full_prefix) {
                        *slot = true;
                    }
                }
                (fresh, !adopted_prefix)
            };

            let file =
                init_ranged_staging_file(&staging_path, &state_path, &chunks, truncate_staging)?;

            let (file, chunks) = if chunks.is_complete() {
                drop(file);
                let sha_ok = match part.sha256.as_deref() {
                    Some(expected) => sha256_file_hex(&staging_path)
                        .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected)),
                    None => true,
                };
                if sha_ok {
                    reject_if_symlink(&final_path)
                        .map_err(|e| InstallerError::Extract(e.to_string()))?;
                    rename_with_retry(&staging_path, &final_path)?;
                    let _ = std::fs::remove_file(&state_path);
                    initial_done_bytes = initial_done_bytes.saturating_add(size);
                    initial_parts_done += 1;
                    part_sources.push(PartProgressSource::Done);
                    continue;
                }
                let _ = std::fs::remove_file(&staging_path);
                let _ = std::fs::remove_file(&state_path);
                let fresh = ChunkState::new(size, RANGE_CHUNK_BYTES, part.sha256.as_deref());
                let fresh_file =
                    init_ranged_staging_file(&staging_path, &state_path, &fresh, true)?;
                (fresh_file, fresh)
            } else {
                (file, chunks)
            };

            initial_done_bytes = initial_done_bytes.saturating_add(chunks.completed_bytes());
            let pending_indices: Vec<(usize, u64, u64)> = chunks
                .done
                .iter()
                .enumerate()
                .filter(|&(_, &d)| !d)
                .map(|(idx, _)| {
                    let (start, end) = chunks.chunk_range(idx);
                    (idx, start, end)
                })
                .collect();

            let tracker = Arc::new(RangedPartTracker {
                filename: part.filename.clone(),
                url: part.url.clone(),
                staging_path,
                state_path,
                final_path,
                expected_sha256: part.sha256.clone(),
                state: Mutex::new(RangedPartInner {
                    file: Some(Arc::new(file)),
                    chunks,
                    active_handles: 0,
                    finalized: false,
                }),
            });
            part_sources.push(PartProgressSource::Ranged(Arc::clone(&tracker)));

            for (chunk_idx, start, end) in pending_indices {
                queue.push_back(DownloadTask::RangeChunk {
                    tracker: Arc::clone(&tracker),
                    chunk_idx,
                    start,
                    end,
                });
            }
        } else {
            // If a prior ranged attempt preallocated `.crystal-part` alongside `.crystal-state`,
            // discard both before falling back to `WholePart` so `download_file_resumable` does
            // not mistake a zero-filled preallocation for a completed file.
            if std::fs::symlink_metadata(&state_path).is_ok() {
                if let Err(e) = std::fs::remove_file(&staging_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(InstallerError::Io(e));
                }
                if let Err(e) = std::fs::remove_file(&state_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(InstallerError::Io(e));
                }
            }
            let existing_len = std::fs::metadata(&staging_path)
                .map(|m| m.len())
                .unwrap_or(0);
            initial_done_bytes = initial_done_bytes.saturating_add(existing_len);
            part_sources.push(PartProgressSource::Whole {
                staging: staging_path.clone(),
                final_path: final_path.clone(),
                expected: part
                    .size_bytes
                    .unwrap_or(ESTIMATED_TOTAL_BYTES / parts_total.max(1) as u64),
            });
            queue.push_back(DownloadTask::WholePart {
                url: part.url.clone(),
                staging_path,
                final_path,
                expected_size: part.size_bytes,
                expected_sha256: part.sha256.clone(),
            });
        }
    }

    if queue.is_empty() {
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Completed,
                active: false,
                percent: 100,
                step: format!("All {parts_total} official installer files verified"),
                detail: format!(
                    "{} ready in {} — proceed to Step 2 (Extract)",
                    format_bytes(initial_done_bytes),
                    dir.display()
                ),
                parts_done: initial_parts_done,
                parts_total,
                bytes_done: initial_done_bytes,
                bytes_total: initial_done_bytes,
                rescan_installs: false,
                part_percents: vec![100; parts_total],
            },
        );
        return Ok(dir);
    }

    let worker_count = queue.len().clamp(1, MAX_PARALLEL_STREAMS);
    let queue = Mutex::new(queue);
    let bytes_done = AtomicU64::new(initial_done_bytes);
    let parts_done = AtomicUsize::new(initial_parts_done);
    let active_streams = AtomicUsize::new(0);
    let workers_alive = AtomicUsize::new(worker_count);
    let abort_flag = AtomicBool::new(cancel.load(Ordering::Acquire));
    let first_err: Mutex<Option<InstallerError>> = Mutex::new(None);
    let active_label: Mutex<String> = Mutex::new(
        parts
            .first()
            .map(|p| p.filename.clone())
            .unwrap_or_default(),
    );

    let transport_ua = is_fxpk.then_some(FFXI_DOWNLOADER_USER_AGENT);
    std::thread::scope(|s| {
        for _ in 0..worker_count {
            let queue_ref = &queue;
            let bytes_ref = &bytes_done;
            let parts_ref = &parts_done;
            let streams_ref = &active_streams;
            let alive_ref = &workers_alive;
            let abort_ref = &abort_flag;
            let cancel_ref = &cancel;
            let err_ref = &first_err;
            let label_ref = &active_label;

            s.spawn(move || {
                let mut transport = RangeTransport::new(transport_ua);
                loop {
                    if cancel_ref.load(Ordering::Acquire) || abort_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let job = queue_ref
                        .lock()
                        .ok()
                        .and_then(|mut q| pop_coalesced_task(&mut q, worker_count));
                    let Some(job) = job else {
                        break;
                    };

                    streams_ref.fetch_add(1, Ordering::Relaxed);
                    let res = match job {
                        WorkerJob::RangeSpan(span) => {
                            if let Ok(mut lbl) = label_ref.lock() {
                                *lbl = span.tracker.filename.clone();
                            }
                            run_ranged_span_task(
                                &span,
                                &mut transport,
                                bytes_ref,
                                parts_ref,
                                cancel_ref,
                                abort_ref,
                            )
                        }
                        WorkerJob::WholePart {
                            url,
                            staging_path,
                            final_path,
                            expected_size,
                            expected_sha256,
                        } => {
                            if let Some(name) = final_path.file_name().and_then(|n| n.to_str())
                                && let Ok(mut lbl) = label_ref.lock()
                            {
                                *lbl = name.to_string();
                            }
                            run_whole_part_task(
                                WholePartSpec {
                                    url: &url,
                                    staging_path: &staging_path,
                                    final_path: &final_path,
                                    expected_size,
                                    expected_sha256: expected_sha256.as_deref(),
                                },
                                bytes_ref,
                                parts_ref,
                                cancel_ref,
                                abort_ref,
                            )
                        }
                    };
                    streams_ref.fetch_sub(1, Ordering::Relaxed);

                    if let Err(err) = res {
                        if let Ok(mut slot) = err_ref.lock()
                            && (slot.is_none()
                                || (matches!(*slot, Some(InstallerError::Cancelled))
                                    && !matches!(err, InstallerError::Cancelled)))
                        {
                            *slot = Some(err);
                        }
                        abort_ref.store(true, Ordering::Release);
                        break;
                    }
                }
                alive_ref.fetch_sub(1, Ordering::Release);
            });
        }

        // Smooth rolling 2-second throughput & ETA telemetry loop on caller thread
        let mut samples: VecDeque<(Instant, u64)> = VecDeque::with_capacity(16);
        samples.push_back((Instant::now(), initial_done_bytes));

        while workers_alive.load(Ordering::Acquire) > 0 {
            if cancel.load(Ordering::Acquire) {
                abort_flag.store(true, Ordering::Release);
            }
            let now = Instant::now();
            let cur_bytes = bytes_done.load(Ordering::Relaxed);
            samples.push_back((now, cur_bytes));
            while samples.len() > 2
                && samples
                    .front()
                    .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(2))
            {
                samples.pop_front();
            }
            let bps = if let Some(&(t0, b0)) = samples.front() {
                let dt = now.duration_since(t0).as_secs_f64();
                if dt >= 0.25 {
                    ((cur_bytes.saturating_sub(b0) as f64) / dt).round() as u64
                } else {
                    0
                }
            } else {
                0
            };

            let p_done = parts_done.load(Ordering::Relaxed);
            let streams = active_streams.load(Ordering::Relaxed);
            let pct = ((cur_bytes.saturating_mul(100)) / total_bytes.max(1)).min(99) as u8;
            let speed_part = if bps > 0 {
                let rem = total_bytes.saturating_sub(cur_bytes);
                format!(
                    " · {}/s · {}",
                    format_bytes(bps),
                    format_eta(rem / bps.max(1))
                )
            } else {
                String::new()
            };
            let stream_part = if streams > 1 {
                format!(" · {streams} streams")
            } else {
                String::new()
            };
            let cur_name = active_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let part_percents: Vec<u8> = part_sources
                .iter()
                .map(|src| match src {
                    PartProgressSource::Done => 100,
                    PartProgressSource::Ranged(t) => t
                        .state
                        .lock()
                        .map(|g| {
                            if g.finalized {
                                100
                            } else {
                                ((g.chunks.completed_bytes().saturating_mul(100))
                                    / g.chunks.total_size.max(1))
                                .min(99) as u8
                            }
                        })
                        .unwrap_or(0),
                    PartProgressSource::Whole {
                        staging,
                        final_path,
                        expected,
                    } => {
                        if final_path.is_file() {
                            100
                        } else {
                            let len = std::fs::metadata(staging).map(|m| m.len()).unwrap_or(0);
                            ((len.saturating_mul(100)) / (*expected).max(1)).min(99) as u8
                        }
                    }
                })
                .collect();

            InstallJobProgress::emit(
                &tx,
                InstallJobProgress {
                    region,
                    stage: InstallStage::Downloading,
                    active: true,
                    percent: pct,
                    step: format!("Downloading ({p_done}/{parts_total} complete) — {cur_name}"),
                    detail: format!(
                        "{} / {}{speed_part}{stream_part}",
                        format_bytes(cur_bytes),
                        format_bytes(total_bytes)
                    ),
                    parts_done: p_done,
                    parts_total,
                    bytes_done: cur_bytes,
                    bytes_total: total_bytes,
                    rescan_installs: false,
                    part_percents,
                },
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    });

    if cancel.load(Ordering::Acquire) {
        emit_cancelled(
            region,
            &tx,
            parts_done.load(Ordering::Relaxed),
            parts_total,
        );
        return Err(InstallerError::Cancelled);
    }

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }

    let final_bytes = bytes_done.load(Ordering::Relaxed);
    let final_parts = parts_done.load(Ordering::Relaxed);
    if final_parts < parts_total {
        return Err(InstallerError::Network(format!(
            "download finished with only {final_parts}/{parts_total} verified parts — resume Step 1"
        )));
    }
    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Completed,
            active: false,
            percent: 100,
            step: format!("Downloaded all {parts_total} official installer files"),
            detail: format!(
                "{} saved to {} — ready for Step 2 (Extract)",
                format_bytes(final_bytes),
                dir.display()
            ),
            parts_done: final_parts,
            parts_total,
            bytes_done: final_bytes,
            bytes_total: final_bytes,
            rescan_installs: false,
            part_percents: vec![100; parts_total],
        },
    );

    Ok(dir)
}

fn resolve_installer_parts(
    region: Region,
    dir: &Path,
) -> Result<(Vec<InstallerPart>, bool), InstallerError> {
    let manifest_url = official_manifest_url(region);
    if let Ok((raw_json, manifest)) = fetch_manifest_json(manifest_url)
        .and_then(|raw| parse_official_manifest(&raw, region).map(|m| (raw, m)))
    {
        save_local_manifest(dir, region, &raw_json)?;
        return Ok((manifest_to_parts(region, manifest), true));
    }
    if let Some(local_manifest) = load_local_manifest(dir, region) {
        return Ok((manifest_to_parts(region, local_manifest), true));
    }
    let legacy = match fetch_page_html(official_download_page_url(region)) {
        Ok(html) => {
            let parsed = parse_official_installer_urls(&html, region);
            if parsed.is_empty() {
                fallback_official_parts(region)
            } else {
                parsed
            }
        }
        Err(_) => fallback_official_parts(region),
    };
    Ok((legacy, false))
}

/// Persist `.crystal-state` BEFORE opening/preallocating `.crystal-part` to `chunks.total_size`
/// so an interrupted preallocation can never leave an untracked `size`-byte zero-filled part file.
fn init_ranged_staging_file(
    staging_path: &Path,
    state_path: &Path,
    chunks: &ChunkState,
    truncate: bool,
) -> std::io::Result<std::fs::File> {
    chunks.save(state_path)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(truncate)
        .read(true)
        .write(true)
        .open(staging_path)?;
    if truncate || file.metadata()?.len() != chunks.total_size {
        file.set_len(chunks.total_size)?;
    }
    Ok(file)
}

fn manifest_to_parts(
    region: Region,
    manifest: super::fxpk_tar::OfficialManifest,
) -> Vec<InstallerPart> {
    manifest
        .parts
        .into_iter()
        .map(|p| {
            let url = fxpk_part_url(region, &p.name);
            InstallerPart {
                filename: p.name,
                url,
                size_bytes: Some(p.size),
                sha256: Some(p.sha256),
            }
        })
        .collect()
}

#[cfg(test)]
mod download_tests {
    use super::*;
    use crate::util::TestDir;

    #[test]
    fn ranged_staging_persists_state_before_preallocating_staging_file() {
        let tmp = TestDir::new("ranged-state-order");
        let state_path = tmp.join("FFXIFullSetup_US.part2.rar.crystal-state");
        let chunks = ChunkState::new(RANGE_CHUNK_BYTES * 2, RANGE_CHUNK_BYTES, None);

        // Force `OpenOptions::open` on `staging_path` to fail by making `staging_path` a directory:
        // `.crystal-state` must already be persisted before `.crystal-part` is opened/preallocated.
        let bad_staging = tmp.join("staging-is-a-dir.crystal-part");
        std::fs::create_dir(&bad_staging).unwrap();
        assert!(init_ranged_staging_file(&bad_staging, &state_path, &chunks, false).is_err());
        assert!(
            ChunkState::load_matching(&state_path, RANGE_CHUNK_BYTES * 2, RANGE_CHUNK_BYTES, None)
                .is_some(),
            ".crystal-state must be saved before preallocating .crystal-part"
        );

        let good_staging = tmp.join("FFXIFullSetup_US.part2.rar.crystal-part");
        let f = init_ranged_staging_file(&good_staging, &state_path, &chunks, true).unwrap();
        assert_eq!(f.metadata().unwrap().len(), RANGE_CHUNK_BYTES * 2);
    }
}

