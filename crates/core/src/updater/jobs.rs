//! Retail `POLP` update/repair orchestration and parallel offline/online file verifier.

use super::fs_ops::{
    clear_readonly_and_replace_under, resolve_tmp2_path, stage_and_commit_atomic_under,
    sync_viewer_boot_copies,
};
use super::manifest::{
    parse_full_patch_cfg, parse_patch_list, resolve_safe_path, serialize_patch_cfg,
    unescape_pol_path, FileMetrics, FilePlan, FilePlanKind, PatchBlockAttr, PatchFileBlock,
    PatchManifestEntry,
};
use super::pool::{
    check_product_version, polp_manifest_request, polp_verify_frame, run_polp_download_pool,
    PolpDownloadConfig, PolpLink, PolpProduct, PoolRunArgs, POLP_CMD_MANIFEST_DATA,
};
use super::scan_cache::{
    normalize_cache_key, split_safe_manifest_path, system_time_to_pair, ConfinedDirListing,
    DirPlanOpts, VerifyCache,
};
use super::{
    check_staged_viewer_env, lock_product_roots, ActiveProgress, InstallUpdateStatus,
    ProgressEmitter, UpdateJobProgress, UpdaterError, VerifyReport, POLP_MAX_MANIFEST_LEN,
};
use crate::config::Installation;
use crate::pol_codecs::decode_lzss;
use crate::util::join_case_insensitive;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

fn fetch_polp_manifest_payload(
    product: &PolpProduct,
    endpoint: std::net::SocketAddr,
    cancel: &Arc<AtomicBool>,
) -> Result<(Vec<u8>, Vec<PatchFileBlock>), UpdaterError> {
    let mut link = PolpLink::connect_addr(endpoint)?;
    let m_req = polp_manifest_request(product.tag_wire, product.product_code);
    let m_rep = link.exchange(&m_req)?;
    polp_verify_frame(&m_rep, POLP_CMD_MANIFEST_DATA)?;
    if m_rep.len() < 21 || m_rep[16] != 0x02 {
        return Err(UpdaterError::Protocol(
            "unknown PlayOnline manifest format".into(),
        ));
    }
    drop(link);

    let mut cfg_bytes = Vec::with_capacity(256 * 1024);
    decode_lzss(
        Cursor::new(&m_rep[17..]),
        &mut cfg_bytes,
        POLP_MAX_MANIFEST_LEN,
        cancel,
    )?;
    let cfg_text: String = cfg_bytes.iter().map(|&b| b as char).collect();
    let manifest = parse_full_patch_cfg(&cfg_text, product.tag_filter)?;
    Ok((cfg_bytes, manifest))
}

fn update_one_product(
    emitter: &ProgressEmitter<'_>,
    product: &PolpProduct,
    force_verify: bool,
    cancel: &Arc<AtomicBool>,
) -> Result<(String, usize), UpdaterError> {
    emitter.send_phase(format!("Checking {} version…", product.name), 0.02);
    let check = check_product_version(product)?;
    let has_ver = product.folder.join("patch.ver").is_file();
    if !force_verify && check.up_to_date() && has_ver {
        return Ok((check.server, 0));
    }

    emitter.send_phase(format!("Fetching {} manifest…", product.name), 0.05);
    let (cfg_bytes, manifest) = fetch_polp_manifest_payload(product, check.endpoint, cancel)?;
    stage_and_commit_atomic_under(&product.folder, &product.folder.join("patch.cfg"), &cfg_bytes)?;
    let _ = fs::remove_file(product.folder.join("patch2.cfg"));
    let total_files = manifest.len();

    // Group manifest entries by normalized parent directory so workers walk directories in sorted
    // order (49,313 -> ~744 directory transitions) with ONE symlink check and ONE `read_dir` per
    // directory and a single reusable 128 KiB scratch buffer per thread.
    type DirGroup = (Vec<String>, Vec<(usize, String)>);
    let mut dir_groups_map: BTreeMap<String, DirGroup> = BTreeMap::new();
    for (i, block) in manifest.iter().enumerate() {
        let (dir_segs, file_name) = split_safe_manifest_path(&block.name)?;
        let key = dir_segs
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("/");
        dir_groups_map
            .entry(key)
            .or_insert_with(|| (dir_segs, Vec::new()))
            .1
            .push((i, file_name));
    }
    let dir_groups: Vec<DirGroup> = dir_groups_map.into_values().collect();
    let verify_cache = VerifyCache::load_for_root(&product.folder);
    let use_cache = !force_verify;

    let scan_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 16))
        .unwrap_or(4)
        .min(dir_groups.len().max(1));
    let group_cursor = AtomicUsize::new(0);
    let scan_done = AtomicUsize::new(0);
    let stride = (total_files / 60).max(32);

    type WorkerScanOut = (
        Vec<(usize, Result<FilePlan, UpdaterError>)>,
        Vec<(String, (i64, u32), FileMetrics)>,
    );
    let worker_outputs: Vec<WorkerScanOut> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(scan_workers);
        for _ in 0..scan_workers {
            let m_ref = &manifest;
            let g_ref = &dir_groups;
            let cur_ref = &group_cursor;
            let done_ref = &scan_done;
            let local_ref = check.local.as_str();
            let cache_ref = &verify_cache;
            let root = product.folder.as_path();
            let tx_w = emitter.tx.clone();
            let inst_ref = emitter.install;
            let pct_base = emitter.pct_base;
            let pct_span = emitter.pct_span;
            handles.push(scope.spawn(move || {
                let w_emit = ProgressEmitter {
                    tx: &tx_w,
                    install: inst_ref,
                    pct_base,
                    pct_span,
                };
                let opts = DirPlanOpts {
                    manifest_scan: !force_verify,
                    local_ver: local_ref,
                    use_cache,
                    cache: cache_ref,
                };
                let mut scratch_buf = vec![0u8; 128 * 1024];
                let mut local_plans = Vec::new();
                let mut fresh_updates = Vec::new();
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let g_idx = cur_ref.fetch_add(1, Ordering::Relaxed);
                    let Some((dir_segs, items)) = g_ref.get(g_idx) else {
                        break;
                    };
                    let listing = match ConfinedDirListing::open(root, dir_segs) {
                        Ok(l) => l,
                        Err(err) => {
                            if let Some(&(first_i, _)) = items.first() {
                                local_plans.push((first_i, Err(err)));
                            }
                            break;
                        }
                    };
                    for (i, fname) in items {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let block = &m_ref[*i];
                        let res = listing.decide_file_plan(
                            block,
                            fname,
                            &opts,
                            &mut scratch_buf,
                            &mut fresh_updates,
                        );
                        local_plans.push((*i, res));
                        let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        if d.is_multiple_of(stride) || d == total_files {
                            let frac = 0.05 + 0.15 * (d as f64 / total_files.max(1) as f64);
                            w_emit.send(ActiveProgress {
                                step: format!("Scanning {} files ({d} / {total_files})", product.name),
                                current_file: unescape_pol_path(&block.name).into_owned(),
                                checked: d,
                                total: total_files,
                                bytes_done: 0,
                                bytes_total: 0,
                                speed_bps: 0,
                                frac,
                            });
                        }
                    }
                }
                (local_plans, fresh_updates)
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(UpdaterError::Cancelled);
    }

    let mut plans: Vec<Option<Result<FilePlan, UpdaterError>>> =
        (0..total_files).map(|_| None).collect();
    let mut updated_cache = verify_cache;
    let mut cache_dirty = false;
    for (local_plans, fresh_updates) in worker_outputs {
        for (i, res) in local_plans {
            plans[i] = Some(res);
        }
        for (k, mtime, sig) in fresh_updates {
            updated_cache.insert_entry(k, mtime, sig);
            cache_dirty = true;
        }
    }

    let mut work: Vec<(usize, FilePlan)> = Vec::new();
    let mut commit_indices: Vec<usize> = Vec::new();
    let mut any_staged = false;
    let mut seen_targets = HashSet::new();

    // Surface any real worker scan error (symlink/IO) before mapping missing slots to Cancelled.
    for slot in &mut plans {
        if matches!(slot, Some(Err(_)))
            && let Some(Err(err)) = slot.take()
        {
            return Err(err);
        }
    }

    for (i, slot) in plans.into_iter().enumerate() {
        let plan = slot.ok_or(UpdaterError::Cancelled)??;
        match plan.kind {
            FilePlanKind::Direct | FilePlanKind::Indirect => {
                let target = resolve_safe_path(&product.folder, &manifest[i].name)?;
                let target_key = target.to_string_lossy().to_ascii_lowercase();
                if !seen_targets.insert(target_key) {
                    return Err(UpdaterError::Protocol(format!(
                        "duplicate target '{}' in manifest",
                        manifest[i].name
                    )));
                }
                work.push((i, plan));
                commit_indices.push(i);
            }
            FilePlanKind::Current if plan.from_tmp2 => {
                any_staged = true;
                commit_indices.push(i);
            }
            _ => {}
        }
    }

    let work_refs: Vec<&PatchFileBlock> = work.iter().map(|&(i, _)| &manifest[i]).collect();
    let _ = stage_and_commit_atomic_under(
        &product.folder,
        &product.folder.join("patch2.cfg"),
        serialize_patch_cfg(&work_refs).as_bytes(),
    );

    if work.is_empty() && !any_staged {
        if cache_dirty {
            updated_cache.save_for_root(&product.folder);
        }
        product.write_patch_ver(&check.server)?;
        return Ok((check.server, 0));
    }

    work.sort_by_key(|a| std::cmp::Reverse(a.1.bytes));
    let total_bytes: u64 = work.iter().map(|&(_, p)| p.bytes).sum();
    let work_count = work.len();

    if !work.is_empty() {
        let tx_prog = emitter.tx.clone();
        let inst_prog = emitter.install.clone();
        let pct_base = emitter.pct_base;
        let pct_span = emitter.pct_span;
        let prod_name = product.name;
        run_polp_download_pool(
            PoolRunArgs {
                endpoint: check.endpoint,
                product,
                manifest: &manifest,
                work,
                config: PolpDownloadConfig::default(),
                cancel,
            },
            move |fdone, ftotal, done_now, total_now, bps, cur_name| {
                let frac =
                    0.20 + 0.72 * (done_now as f64 / total_now.max(1) as f64).clamp(0.0, 1.0);
                let prog_emit = ProgressEmitter {
                    tx: &tx_prog,
                    install: &inst_prog,
                    pct_base,
                    pct_span,
                };
                prog_emit.send(ActiveProgress {
                    step: format!("Updating {prod_name} ({fdone} / {ftotal} files)"),
                    current_file: cur_name.to_string(),
                    checked: fdone,
                    total: ftotal,
                    bytes_done: done_now,
                    bytes_total: total_now,
                    speed_bps: bps,
                    frac,
                });
            },
        )?;
    }

    emitter.send(ActiveProgress {
        step: format!("Applying {} updates…", product.name),
        current_file: String::new(),
        checked: work_count,
        total: work_count,
        bytes_done: total_bytes,
        bytes_total: total_bytes,
        speed_bps: 0,
        frac: 0.94,
    });
    check_staged_viewer_env(product, &manifest, &commit_indices)?;

    let applied = commit_verified_staged_files(&product.folder, &manifest, &commit_indices)?;

    for &idx in &commit_indices {
        let block = &manifest[idx];
        if let Ok(target) = resolve_safe_path(&product.folder, &block.name)
            && let Ok(meta) = fs::metadata(&target)
            && let Ok(mt) = meta.modified()
            && meta.len() == block.latest().sig.len
        {
            updated_cache.insert_entry(
                normalize_cache_key(&block.name),
                system_time_to_pair(mt),
                block.latest().sig,
            );
            cache_dirty = true;
        }
    }
    if cache_dirty {
        updated_cache.save_for_root(&product.folder);
    }

    if product.id == 1000 {
        sync_viewer_boot_copies(&product.pol_dir)?;
    }
    product.write_patch_ver(&check.server)?;
    let _ = fs::remove_file(product.folder.join("patch2.cfg"));

    Ok((check.server, applied))
}

/// Live `POLP` manifest snapshot fetched before direct CAB extraction so outdated base files
/// can be skipped and streamed concurrently from Square Enix's official patch servers.
pub(crate) struct DirectManifestSnapshot {
    pub(crate) product: PolpProduct,
    pub(crate) server_version: String,
    pub(crate) endpoint: std::net::SocketAddr,
    pub(crate) cfg_bytes: Vec<u8>,
    pub(crate) manifest: Vec<PatchFileBlock>,
}

/// Fetch live `POLP` version + `patch.cfg` manifest for PlayOnline Viewer (`is_viewer = true`)
/// or FINAL FANTASY XI (`is_viewer = false`) without reading any existing local files.
pub(crate) fn fetch_polp_manifest_for_install(
    install: &Installation,
    is_viewer: bool,
    cancel: &Arc<AtomicBool>,
) -> Result<DirectManifestSnapshot, UpdaterError> {
    let product = if is_viewer {
        PolpProduct::viewer(install)
    } else {
        PolpProduct::ffxi(install)
    };
    let check = check_product_version(&product)?;
    let (cfg_bytes, manifest) = fetch_polp_manifest_payload(&product, check.endpoint, cancel)?;
    Ok(DirectManifestSnapshot {
        product,
        server_version: check.server,
        endpoint: check.endpoint,
        cfg_bytes,
        manifest,
    })
}

/// Download a pre-planned set of direct manifest indices via Crystal's 16-stream `POLP` pool
/// (used concurrently with CAB extraction during direct installs) and commit verified `.tmp2` files.
pub(crate) fn run_polp_direct_work<F>(
    snap: &DirectManifestSnapshot,
    manifest_indices: &[usize],
    cancel: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<usize, UpdaterError>
where
    F: FnMut(usize, usize, u64, u64, u64, &str) + Send,
{
    fs::create_dir_all(&snap.product.folder)?;
    stage_and_commit_atomic_under(
        &snap.product.folder,
        &snap.product.folder.join("patch.cfg"),
        &snap.cfg_bytes,
    )?;
    let _ = fs::remove_file(snap.product.folder.join("patch2.cfg"));

    let mut work: Vec<(usize, FilePlan)> = manifest_indices
        .iter()
        .map(|&idx| {
            let latest = snap.manifest[idx].latest();
            (
                idx,
                FilePlan {
                    kind: FilePlanKind::Direct,
                    from_idx: 0,
                    bytes: latest.slc_len,
                    from_tmp2: false,
                },
            )
        })
        .collect();
    if work.is_empty() {
        return Ok(0);
    }
    work.sort_by_key(|a| std::cmp::Reverse(a.1.bytes));
    run_polp_download_pool(
        PoolRunArgs {
            endpoint: snap.endpoint,
            product: &snap.product,
            manifest: &snap.manifest,
            work,
            config: PolpDownloadConfig::default(),
            cancel,
        },
        on_progress,
    )?;
    check_staged_viewer_env(&snap.product, &snap.manifest, manifest_indices)?;
    let applied =
        commit_verified_staged_files(&snap.product.folder, &snap.manifest, manifest_indices)?;
    Ok(applied)
}

/// Commit only manifest indices that were verified staged in the current run (`Direct`/`Indirect`
/// jobs completed by the download pool, or `Current` entries verified from `.tmp2`), so stale or
/// corrupt `.tmp2` files for `Skip`ped entries can never overwrite healthy live files.
pub(crate) fn commit_verified_staged_files(
    root: &Path,
    manifest: &[PatchFileBlock],
    commit_indices: &[usize],
) -> Result<usize, UpdaterError> {
    if commit_indices.len() <= 16 {
        let mut applied = 0usize;
        for &idx in commit_indices {
            let block = &manifest[idx];
            let target = resolve_safe_path(root, &block.name)?;
            let tmp2 = resolve_tmp2_path(&target);
            if !tmp2.is_file() {
                return Err(UpdaterError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("staged update file missing before commit: '{}'", block.name),
                )));
            }
            clear_readonly_and_replace_under(root, &tmp2, &target)?;
            applied += 1;
        }
        return Ok(applied);
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4)
        .min(commit_indices.len());
    let cursor = AtomicUsize::new(0);
    let applied = AtomicUsize::new(0);
    let first_err: Mutex<Option<UpdaterError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let cur_ref = &cursor;
            let app_ref = &applied;
            let err_ref = &first_err;
            scope.spawn(move || loop {
                if err_ref.lock().ok().is_some_and(|g| g.is_some()) {
                    break;
                }
                let pos = cur_ref.fetch_add(1, Ordering::Relaxed);
                let Some(&idx) = commit_indices.get(pos) else {
                    break;
                };
                let block = &manifest[idx];
                let res = resolve_safe_path(root, &block.name).and_then(|target| {
                    let tmp2 = resolve_tmp2_path(&target);
                    if !tmp2.is_file() {
                        return Err(UpdaterError::Io(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            format!("staged update file missing before commit: '{}'", block.name),
                        )));
                    }
                    clear_readonly_and_replace_under(root, &tmp2, &target)?;
                    app_ref.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                });
                if let Err(err) = res
                    && let Ok(mut g) = err_ref.lock()
                    && g.is_none()
                {
                    *g = Some(err);
                    break;
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    Ok(applied.load(Ordering::Relaxed))
}

/// Update BOTH PlayOnline Viewer (`1000`) and FINAL FANTASY XI (`0001`) directly against
/// Square Enix's official `POLP` servers, streaming live progress to `progress_tx`.
pub fn run_retail_polp_update(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    run_retail_polp_job(install, false, cancel, progress_tx)
}

/// Force-verify and repair every mismatched or missing PlayOnline + FFXI file directly against
/// Square Enix's official `POLP` manifest even when `patch.ver` already matches.
pub fn run_retail_polp_repair(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    run_retail_polp_job(install, true, cancel, progress_tx)
}

fn run_retail_polp_job(
    install: &Installation,
    force_verify: bool,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<InstallUpdateStatus, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    if !Path::new(&install.ffxi_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }
    if !Path::new(&install.pol_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.pol_dir.clone()));
    }

    let _locks = lock_product_roots(install)?;
    let _ = sync_viewer_boot_copies(Path::new(&install.pol_dir));
    let pol_prod = PolpProduct::viewer(install);
    let ffxi_prod = PolpProduct::ffxi(install);

    let result = (|| -> Result<(String, usize, String, usize), UpdaterError> {
        let pol_emit = ProgressEmitter {
            tx: &progress_tx,
            install,
            pct_base: 0,
            pct_span: 20,
        };
        let (pol_ver, pol_files) = update_one_product(&pol_emit, &pol_prod, force_verify, &cancel)?;
        let ffxi_emit = ProgressEmitter {
            tx: &progress_tx,
            install,
            pct_base: 20,
            pct_span: 80,
        };
        let (ffxi_ver, ffxi_files) =
            update_one_product(&ffxi_emit, &ffxi_prod, force_verify, &cancel)?;
        if force_verify {
            // Repair mode also verifies/restores 32-bit HKLM/COM/TypeLib/DirectPlay/DX9 entries
            // without overwriting existing user display settings.
            let _ = crate::installer::repair_installation_registration(install);
        }
        Ok((pol_ver, pol_files, ffxi_ver, ffxi_files))
    })();

    match result {
        Ok((pol_ver, pol_files, ffxi_ver, ffxi_files)) => {
            let total_patched = pol_files + ffxi_files;
            let summary = if total_patched == 0 {
                format!("Up to date (POL {pol_ver} · FFXI {ffxi_ver})")
            } else {
                format!("Updated {total_patched} file(s) · POL {pol_ver} · FFXI {ffxi_ver}")
            };
            let mut done = UpdateJobProgress::terminal(
                install.id.clone(),
                install.name.clone(),
                "Update complete",
                true,
                100,
                Some(summary),
            );
            done.checked = total_patched;
            done.total = total_patched;
            done.ok_count = total_patched;
            let _ = progress_tx.send(done);
            Ok(InstallUpdateStatus::UpToDate { pol_ver, ffxi_ver })
        }
        Err(err) => {
            let step = if matches!(err, UpdaterError::Cancelled) {
                "Update cancelled"
            } else {
                "Update failed"
            };
            let _ = progress_tx.send(UpdateJobProgress::terminal(
                install.id.clone(),
                install.name.clone(),
                step,
                false,
                0,
                Some(err.to_string()),
            ));
            Err(err)
        }
    }
}

fn load_local_patch_cfg_attrs(
    root: &Path,
    region: crystal_ipc::Region,
) -> Option<std::collections::HashMap<String, PatchBlockAttr>> {
    let cfg_path = join_case_insensitive(root, std::ffi::OsStr::new("patch.cfg"));
    let raw = fs::read(&cfg_path).ok()?;
    let cfg_text: String = raw.iter().map(|&b| b as char).collect();
    let tag_filter = match region {
        crystal_ipc::Region::Jp => "W20",
        crystal_ipc::Region::Us | crystal_ipc::Region::Eu => "W2U",
    };
    let blocks = parse_full_patch_cfg(&cfg_text, tag_filter).ok()?;
    let mut map = std::collections::HashMap::with_capacity(blocks.len());
    for b in blocks {
        map.insert(normalize_cache_key(&b.name), b.attr);
    }
    Some(map)
}

/// Stream a parallel, cancellable Retail manifest verification over `patch.txt` / `file.txt`.
pub fn run_parallel_retail_verify(
    install: &Installation,
    cancel: Arc<AtomicBool>,
    progress_tx: Sender<UpdateJobProgress>,
) -> Result<VerifyReport, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    let ffxi_root = PathBuf::from(&install.ffxi_dir);
    if !ffxi_root.exists() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }

    let ffxi_cfg_attrs = load_local_patch_cfg_attrs(&ffxi_root, install.region);
    let mut work: Vec<(PathBuf, PatchManifestEntry)> = Vec::new();
    for manifest_name in ["patch.txt", "file.txt"] {
        let manifest_path = join_case_insensitive(&ffxi_root, std::ffi::OsStr::new(manifest_name));
        if let Ok(txt) = fs::read_to_string(&manifest_path) {
            for entry in parse_patch_list(&txt) {
                if let Some(ref attrs) = ffxi_cfg_attrs
                    && attrs.get(&normalize_cache_key(&entry.rel_path))
                        == Some(&PatchBlockAttr::Option)
                    && !resolve_safe_path(&ffxi_root, &entry.rel_path)
                        .ok()
                        .is_some_and(|p| p.is_file())
                {
                    continue;
                }
                work.push((ffxi_root.clone(), entry));
            }
            if !work.is_empty() {
                break;
            }
        }
    }

    let pol_root = PathBuf::from(&install.pol_dir);
    if pol_root.exists() && pol_root != ffxi_root {
        let pol_cfg_attrs = load_local_patch_cfg_attrs(&pol_root, install.region);
        for manifest_name in ["patch.txt", "file.txt"] {
            let manifest_path = join_case_insensitive(&pol_root, std::ffi::OsStr::new(manifest_name));
            if let Ok(txt) = fs::read_to_string(&manifest_path) {
                let before = work.len();
                for entry in parse_patch_list(&txt) {
                    if entry
                        .rel_path
                        .to_ascii_lowercase()
                        .starts_with("patchfiles/")
                    {
                        continue;
                    }
                    // Official `PlayOnlineViewer/patch.txt` still lists legacy/optional files
                    // (e.g. EU-only `option {}` blocks and retired help/doc assets). When the
                    // region's `patch.cfg` is present, skip entries absent from `patch.cfg` or
                    // marked `PatchBlockAttr::Option` whenever they are absent on disk.
                    if let Some(ref attrs) = pol_cfg_attrs {
                        let is_optional_or_retired = match attrs.get(&normalize_cache_key(&entry.rel_path)) {
                            None | Some(PatchBlockAttr::Option) => true,
                            Some(_) => false,
                        };
                        if is_optional_or_retired
                            && !resolve_safe_path(&pol_root, &entry.rel_path)
                                .ok()
                                .is_some_and(|p| p.is_file())
                        {
                            continue;
                        }
                    }
                    work.push((pol_root.clone(), entry));
                }
                if work.len() > before {
                    break;
                }
            }
        }
    }

    let total = work.len();
    let _ = progress_tx.send(UpdateJobProgress {
        install_id: install.id.clone(),
        install_name: install.name.clone(),
        active: true,
        is_verify: true,
        step: if total == 0 {
            "No patch.txt manifest found — run Update to sync from PlayOnline".into()
        } else {
            format!("Verifying {total} Retail FFXI & PlayOnline files in parallel")
        },
        current_file: String::new(),
        checked: 0,
        total,
        ok_count: 0,
        missing_count: 0,
        mismatch_count: 0,
        bytes_done: 0,
        bytes_total: 0,
        speed_bps: 0,
        percent: 0,
        succeeded: false,
        failed: false,
        summary: None,
    });

    if total == 0 {
        let mut done = UpdateJobProgress::terminal(
            install.id.clone(),
            install.name.clone(),
            "Verification finished",
            true,
            100,
            Some("No local patch.txt found yet — use Update now to fetch official files.".into()),
        );
        done.is_verify = true;
        let _ = progress_tx.send(done);
        return Ok(VerifyReport {
            total_checked: 0,
            ok_count: 0,
            missing_paths: Vec::new(),
            mismatch_paths: Vec::new(),
        });
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 12))
        .unwrap_or(8);
    let cursor = AtomicUsize::new(0);
    let checked_ctr = AtomicUsize::new(0);
    let ok_ctr = AtomicUsize::new(0);
    let miss_ctr = AtomicUsize::new(0);
    let bad_ctr = AtomicUsize::new(0);
    let stride = (total / 120).max(25);

    type VerifyChunk = (Vec<String>, Vec<String>);
    let results: Result<Vec<VerifyChunk>, UpdaterError> =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let work_ref = &work;
                let cursor_ref = &cursor;
                let checked_ref = &checked_ctr;
                let ok_ref = &ok_ctr;
                let miss_ref = &miss_ctr;
                let bad_ref = &bad_ctr;
                let cancel_ref = &cancel;
                let tx = progress_tx.clone();
                let inst_id = install.id.clone();
                let inst_name = install.name.clone();
                handles.push(scope.spawn(move || {
                    let mut missing = Vec::new();
                    let mut mismatch = Vec::new();
                    loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let i = cursor_ref.fetch_add(1, Ordering::Relaxed);
                        let Some((root, entry)) = work_ref.get(i) else {
                            break;
                        };
                        match resolve_safe_path(root, &entry.rel_path)
                            .ok()
                            .and_then(|full| fs::metadata(&full).ok())
                        {
                            Some(meta) if meta.is_file() => {
                                if meta.len() == entry.size {
                                    ok_ref.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    bad_ref.fetch_add(1, Ordering::Relaxed);
                                    mismatch.push(entry.rel_path.clone());
                                }
                            }
                            _ => {
                                miss_ref.fetch_add(1, Ordering::Relaxed);
                                missing.push(entry.rel_path.clone());
                            }
                        }
                        let done = checked_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        if done.is_multiple_of(stride) || done == total {
                            let pct = ((done * 100) / total).min(100) as u8;
                            let _ = tx.send(UpdateJobProgress {
                                install_id: inst_id.clone(),
                                install_name: inst_name.clone(),
                                active: true,
                                is_verify: true,
                                step: format!("Verifying Retail files ({done} / {total})"),
                                current_file: entry.rel_path.clone(),
                                checked: done,
                                total,
                                ok_count: ok_ref.load(Ordering::Relaxed),
                                missing_count: miss_ref.load(Ordering::Relaxed),
                                mismatch_count: bad_ref.load(Ordering::Relaxed),
                                bytes_done: 0,
                                bytes_total: 0,
                                speed_bps: 0,
                                percent: pct,
                                succeeded: false,
                                failed: false,
                                summary: None,
                            });
                        }
                    }
                    (missing, mismatch)
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| UpdaterError::Protocol("verify worker panicked".into()))
                })
                .collect()
        });

    let mut missing_paths = Vec::new();
    let mut mismatch_paths = Vec::new();
    for (mut miss, mut bad) in results? {
        missing_paths.append(&mut miss);
        mismatch_paths.append(&mut bad);
    }
    let cancelled = cancel.load(Ordering::Relaxed);
    let ok_count = ok_ctr.load(Ordering::Relaxed);
    let checked = checked_ctr.load(Ordering::Relaxed);
    let summary = if cancelled {
        format!("Cancelled after checking {checked} / {total} files")
    } else if missing_paths.is_empty() && mismatch_paths.is_empty() {
        format!("All {ok_count} files verified clean — 0 missing, 0 mismatched")
    } else {
        format!(
            "{ok_count} ok · {} missing · {} size mismatched",
            missing_paths.len(),
            mismatch_paths.len()
        )
    };

    let clean = !cancelled && missing_paths.is_empty() && mismatch_paths.is_empty();
    let mut done = UpdateJobProgress::terminal(
        install.id.clone(),
        install.name.clone(),
        if cancelled {
            "Verification cancelled"
        } else {
            "Verification complete"
        },
        clean,
        if cancelled {
            ((checked * 100) / total).min(99) as u8
        } else {
            100
        },
        Some(summary),
    );
    done.is_verify = true;
    done.checked = checked;
    done.total = total;
    done.ok_count = ok_count;
    done.missing_count = missing_paths.len();
    done.mismatch_count = mismatch_paths.len();
    let _ = progress_tx.send(done);

    Ok(VerifyReport {
        total_checked: checked,
        ok_count,
        missing_paths,
        mismatch_paths,
    })
}

