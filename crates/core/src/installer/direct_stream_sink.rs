//! Zero-temp streaming TAR sink and `FXPK`-to-`CAB` pipelines for `direct_install`.
//!
//! Streams `FXPK` v1 -> LZMS -> TAR (from either local `.p01..p0N` files or Square Enix's official
//! HTTPS CDN) directly into in-memory MSI parsing and parallel `StreamingCabExtractor` (`LZX:21`),
//! overlapping HTTP + LZMS + CAB + live 16-stream `POLP` concurrently with zero temp `.p01..p05` /
//! `.msi` / `.cab` disk writes.

use super::cab_lzx::CabExtractTarget;
use super::cab_stream::{feed_cab_file_to_pool, CabWorkerPool, StreamingCabFeeder};
use super::direct_cli::{write_progress_step, DirectInstallSpec};
use super::direct_install::{
    plan_msi_vs_polp, precreate_confined_target_dirs, DirectExtractOutput,
};
use super::direct_pipelines::{
    is_safe_single_filename, map_polp_err, merge_sibling_results, DoneGuard, DoneSignal,
};
use super::fxpk_tar::{stream_fxpk_to_sink, FxpkByteSource, MultiPartReader, OfficialManifest};
use super::http_fxpk_stream::HttpFxpkStreamReader;
use super::msi_cfb::{MsiDatabase, ParsedMsiPackage};
use super::tar::TarSink;
use super::{InstallerError, IO_BUF_BYTES};
use crate::updater::{run_polp_direct_work, DirectManifestSnapshot};
use crate::util::{format_bytes, reject_if_symlink};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_INMEM_MSI_BYTES: u64 = 512 * 1024 * 1024;

enum ActiveTarEntry {
    Ignore,
    MsiBuffer { is_pol: bool, buf: Vec<u8> },
    StreamCab { name: String, feeder: Box<StreamingCabFeeder> },
    SpillCab { name: String, path: PathBuf, writer: BufWriter<File> },
    DirectXFile { writer: BufWriter<File> },
}

struct DirectInstallTarSink<'a> {
    pol_dir: PathBuf,
    ffxi_dir: PathBuf,
    stage_dir: PathBuf,
    stage_created: bool,
    need_dx_redist: bool,
    cab_pool: Arc<CabWorkerPool>,
    pol_snap: Option<&'a DirectManifestSnapshot>,
    ffxi_snap: Option<&'a DirectManifestSnapshot>,
    polp_tx: Option<Sender<(bool, Vec<usize>)>>,
    cancel: Arc<AtomicBool>,
    abort: Arc<AtomicBool>,
    active: ActiveTarEntry,
    ffxi_targets: Option<Arc<HashMap<String, CabExtractTarget>>>,
    expected_ffxi_cabs: HashSet<String>,
    seen_ffxi_cabs: HashSet<String>,
    deferred_ffxi_cabs: Vec<(String, PathBuf)>,
    pol_pkg: Option<ParsedMsiPackage>,
    ffxi_pkg: Option<ParsedMsiPackage>,
    pol_indices_out: Vec<usize>,
    ffxi_indices_out: Vec<usize>,
    dx_dir_out: Option<PathBuf>,
}

/// Extract normalized lowercase filenames of all external (non-`#`-embedded) cabinets declared
/// in an MSI package's `Media` table.
pub(super) fn external_media_cab_names(pkg: &ParsedMsiPackage) -> HashSet<String> {
    pkg.media
        .iter()
        .filter_map(|m| {
            let cab = m.cabinet.trim();
            if cab.is_empty() || cab.starts_with('#') {
                return None;
            }
            let base = cab.rsplit(['\\', '/']).next().unwrap_or(cab).trim();
            (!base.is_empty()).then(|| base.to_ascii_lowercase())
        })
        .collect()
}

/// Verify that every external cabinet declared in `ffxi_pkg.media` actually arrived during
/// streaming before `patch.ver` is stamped.
pub(super) fn verify_all_declared_cabs_arrived(
    ffxi_pkg: &ParsedMsiPackage,
    seen_cabs: &HashSet<String>,
) -> Result<(), InstallerError> {
    let mut missing: Vec<String> = external_media_cab_names(ffxi_pkg)
        .into_iter()
        .filter(|cab| !seen_cabs.contains(cab))
        .collect();
    if !missing.is_empty() {
        missing.sort();
        return Err(InstallerError::Extract(format!(
            "official archive missing declared FFXI cabinet(s): {}",
            missing.join(", ")
        )));
    }
    Ok(())
}

impl DirectInstallTarSink<'_> {
    fn check_cancel(&self) -> Result<(), InstallerError> {
        if self.cancel.load(Ordering::Relaxed) {
            self.abort.store(true, Ordering::Relaxed);
            return Err(InstallerError::Cancelled);
        }
        if self.abort.load(Ordering::Relaxed) {
            return Err(InstallerError::Cancelled);
        }
        Ok(())
    }

    fn ensure_stage_dir(&mut self) -> Result<&Path, InstallerError> {
        if !self.stage_created {
            #[cfg(target_os = "windows")]
            {
                crate::util::reject_ancestor_symlinks(&self.stage_dir)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
                fs::create_dir(&self.stage_dir)?;
                reject_if_symlink(&self.stage_dir)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let icacls = crate::util::system_exe("icacls.exe");
                let ok = std::process::Command::new(icacls)
                    .creation_flags(CREATE_NO_WINDOW)
                    .arg(&self.stage_dir)
                    .args([
                        "/inheritance:r",
                        "/grant:r",
                        "*S-1-5-32-544:(OI)(CI)F",
                        "*S-1-5-18:(OI)(CI)F",
                        "/Q",
                    ])
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok {
                    let _ = fs::remove_dir_all(&self.stage_dir);
                    return Err(InstallerError::Extract(
                        "failed to lock elevated staging directory ACL".into(),
                    ));
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                if let Some(parent) = self.stage_dir.parent() {
                    fs::create_dir_all(parent)?;
                    reject_if_symlink(parent)
                        .map_err(|e| InstallerError::Extract(e.to_string()))?;
                }
                reject_if_symlink(&self.stage_dir)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
                let _ = fs::remove_dir_all(&self.stage_dir);
                fs::create_dir_all(&self.stage_dir)?;
                reject_if_symlink(&self.stage_dir)
                    .map_err(|e| InstallerError::Extract(e.to_string()))?;
            }
            self.stage_created = true;
        }
        Ok(&self.stage_dir)
    }
}

impl TarSink for DirectInstallTarSink<'_> {
    fn on_dir(&mut self, _rel_path: &Path) -> Result<(), InstallerError> {
        self.check_cancel()
    }

    fn on_file_start(&mut self, rel_path: &Path, size: u64) -> Result<(), InstallerError> {
        self.check_cancel()?;
        self.active = ActiveTarEntry::Ignore;

        let low = rel_path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let fname = rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if low.starts_with("redist/directx_jun2010/") || low.contains("/redist/directx_jun2010/") {
            if self.need_dx_redist && is_safe_single_filename(&fname) {
                let dx_dir = self.ensure_stage_dir()?.join("Directx_Jun2010");
                fs::create_dir_all(&dx_dir)?;
                reject_if_symlink(&dx_dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
                let target = dx_dir.join(&fname);
                reject_if_symlink(&target).map_err(|e| InstallerError::Extract(e.to_string()))?;
                let file = File::create(&target)?;
                self.dx_dir_out = Some(dx_dir);
                self.active = ActiveTarEntry::DirectXFile {
                    writer: BufWriter::with_capacity(IO_BUF_BYTES, file),
                };
            }
            return Ok(());
        }

        if fname.starts_with("playonlineviewer") && fname.ends_with(".msi") {
            if size > MAX_INMEM_MSI_BYTES {
                return Err(InstallerError::Extract(format!(
                    "PlayOnlineViewer.msi exceeds 512 MiB limit ({size} bytes)"
                )));
            }
            self.active = ActiveTarEntry::MsiBuffer {
                is_pol: true,
                buf: Vec::with_capacity(size.min(4 * 1024 * 1024) as usize),
            };
            return Ok(());
        }

        if (fname.contains("final_fantasy_xi") || fname.contains("finalfantasyxi"))
            && fname.ends_with(".msi")
        {
            if size > MAX_INMEM_MSI_BYTES {
                return Err(InstallerError::Extract(format!(
                    "FINAL_FANTASY_XI.msi exceeds 512 MiB limit ({size} bytes)"
                )));
            }
            self.active = ActiveTarEntry::MsiBuffer {
                is_pol: false,
                buf: Vec::with_capacity(size.min(4 * 1024 * 1024) as usize),
            };
            return Ok(());
        }

        if fname.ends_with(".cab") && is_safe_single_filename(&fname) {
            if let Some(ref targets) = self.ffxi_targets {
                if self.expected_ffxi_cabs.contains(&fname) {
                    let feeder = StreamingCabFeeder::new(
                        Arc::clone(&self.cab_pool),
                        fname.clone(),
                        false,
                        Arc::clone(targets),
                    );
                    self.active = ActiveTarEntry::StreamCab {
                        name: fname,
                        feeder: Box::new(feeder),
                    };
                }
            } else {
                let path = self.ensure_stage_dir()?.join(&fname);
                reject_if_symlink(&path).map_err(|e| InstallerError::Extract(e.to_string()))?;
                let file = File::create(&path)?;
                self.active = ActiveTarEntry::SpillCab {
                    name: fname,
                    path,
                    writer: BufWriter::with_capacity(IO_BUF_BYTES, file),
                };
            }
        }

        Ok(())
    }

    fn on_file_data(&mut self, data: &[u8]) -> Result<(), InstallerError> {
        self.check_cancel()?;
        match &mut self.active {
            ActiveTarEntry::Ignore => Ok(()),
            ActiveTarEntry::MsiBuffer { buf, .. } => {
                if (buf.len() as u64).saturating_add(data.len() as u64) > MAX_INMEM_MSI_BYTES {
                    return Err(InstallerError::Extract(
                        "in-memory MSI payload exceeded 512 MiB limit".into(),
                    ));
                }
                buf.extend_from_slice(data);
                Ok(())
            }
            ActiveTarEntry::StreamCab { feeder, .. } => feeder.feed(data),
            ActiveTarEntry::SpillCab { writer, .. } | ActiveTarEntry::DirectXFile { writer } => {
                writer.write_all(data)?;
                Ok(())
            }
        }
    }

    fn on_file_end(&mut self) -> Result<(), InstallerError> {
        let entry = std::mem::replace(&mut self.active, ActiveTarEntry::Ignore);
        match entry {
            ActiveTarEntry::Ignore => Ok(()),
            ActiveTarEntry::DirectXFile { mut writer } => {
                writer.flush()?;
                Ok(())
            }
            ActiveTarEntry::SpillCab {
                name,
                path,
                mut writer,
            } => {
                writer.flush()?;
                drop(writer);
                self.deferred_ffxi_cabs.retain(|(n, _)| n != &name);
                self.deferred_ffxi_cabs.push((name, path));
                Ok(())
            }
            ActiveTarEntry::StreamCab { name, feeder } => {
                feeder.finish()?;
                self.seen_ffxi_cabs.insert(name);
                Ok(())
            }
            ActiveTarEntry::MsiBuffer { is_pol: true, buf } => {
                let mut db = MsiDatabase::from_bytes(buf)?;
                let pkg = db.parse_package()?;
                let (targets, indices) = plan_msi_vs_polp(&pkg, &self.pol_dir, self.pol_snap)?;
                precreate_confined_target_dirs(&self.pol_dir, &targets)?;
                if let Some(ref tx) = self.polp_tx {
                    let _ = tx.send((true, indices.clone()));
                }
                self.pol_indices_out = indices;
                let embedded = pkg
                    .media
                    .iter()
                    .find_map(|m| m.cabinet.strip_prefix('#'))
                    .unwrap_or("cab1.cab")
                    .to_string();
                let mut cab = StreamingCabFeeder::new(
                    Arc::clone(&self.cab_pool),
                    embedded.clone(),
                    true,
                    Arc::new(targets),
                );
                db.stream_embedded(&embedded, |chunk| {
                    self.check_cancel()?;
                    cab.feed(chunk)
                })?;
                drop(db);
                cab.finish()?;
                self.pol_pkg = Some(pkg);
                Ok(())
            }
            ActiveTarEntry::MsiBuffer { is_pol: false, buf } => {
                let mut db = MsiDatabase::from_bytes(buf)?;
                let pkg = db.parse_package()?;
                let (targets, indices) = plan_msi_vs_polp(&pkg, &self.ffxi_dir, self.ffxi_snap)?;
                precreate_confined_target_dirs(&self.ffxi_dir, &targets)?;
                if let Some(ref tx) = self.polp_tx {
                    let _ = tx.send((false, indices.clone()));
                }
                self.ffxi_indices_out = indices;
                drop(db);
                let expected_cabs = external_media_cab_names(&pkg);
                let targets_arc = Arc::new(targets);
                for (cab_name, cab) in std::mem::take(&mut self.deferred_ffxi_cabs) {
                    if !expected_cabs.contains(&cab_name) {
                        let _ = fs::remove_file(&cab);
                        continue;
                    }
                    let res = feed_cab_file_to_pool(
                        &cab,
                        &self.cab_pool,
                        Arc::clone(&targets_arc),
                        false,
                        || self.check_cancel(),
                    );
                    let _ = fs::remove_file(&cab);
                    res?;
                    self.seen_ffxi_cabs.insert(cab_name);
                }
                self.expected_ffxi_cabs = expected_cabs;
                self.ffxi_targets = Some(targets_arc);
                self.ffxi_pkg = Some(pkg);
                Ok(())
            }
        }
    }
}

/// Stream local `FXPK` parts (`.p01..p0N`) directly into RAM -> `StreamingCabExtractor` -> disk
/// with zero temporary `.msi` or `.cab` disk writes.
pub(super) fn install_streaming_from_fxpk<F>(
    spec: &DirectInstallSpec,
    manifest: Option<&OfficialManifest>,
    fxpk_parts: &[PathBuf],
    pol_snap: Option<&DirectManifestSnapshot>,
    ffxi_snap: Option<&DirectManifestSnapshot>,
    cancel: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<DirectExtractOutput, InstallerError>
where
    F: FnMut(u8, &str, &str, u64, u64) + Send,
{
    let reader = MultiPartReader::open(fxpk_parts)?;
    let total_uncomp = manifest
        .map(|m| m.total_uncompressed_size)
        .unwrap_or(6_800_000_000);
    let expected_sha256 = manifest.map(|m| m.archive_sha256.as_str());
    let shared_abort = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
    install_streaming_from_reader(
        spec,
        reader,
        expected_sha256,
        total_uncomp,
        None,
        None,
        pol_snap,
        ffxi_snap,
        cancel,
        shared_abort,
        on_progress,
    )
}

/// Stream `FXPK` directly from Square Enix's official HTTPS CDN into RAM -> `StreamingCabExtractor`
/// -> disk while overlapping live `POLP` updates (zero `.p01..p05` / `.msi` / `.cab` temp files).
pub(super) fn install_streaming_online<F>(
    spec: &DirectInstallSpec,
    manifest: &OfficialManifest,
    pol_snap: Option<&DirectManifestSnapshot>,
    ffxi_snap: Option<&DirectManifestSnapshot>,
    cancel: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<DirectExtractOutput, InstallerError>
where
    F: FnMut(u8, &str, &str, u64, u64) + Send,
{
    let shared_abort = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
    let reader = HttpFxpkStreamReader::start(
        spec.region,
        manifest,
        Arc::clone(cancel),
        Arc::clone(&shared_abort),
    )?;
    let bytes_dl = reader.bytes_downloaded();
    install_streaming_from_reader(
        spec,
        reader,
        Some(manifest.archive_sha256.as_str()),
        manifest.total_uncompressed_size,
        Some(bytes_dl),
        Some(manifest.total_compressed_size),
        pol_snap,
        ffxi_snap,
        cancel,
        shared_abort,
        on_progress,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared zero-temp FXPK-to-CAB streaming pipeline for both local parts and live HTTPS"
)]
fn install_streaming_from_reader<R, F>(
    spec: &DirectInstallSpec,
    reader: R,
    expected_archive_sha256: Option<&str>,
    total_uncomp: u64,
    online_downloaded: Option<Arc<AtomicU64>>,
    online_total: Option<u64>,
    pol_snap: Option<&DirectManifestSnapshot>,
    ffxi_snap: Option<&DirectManifestSnapshot>,
    cancel: &Arc<AtomicBool>,
    shared_abort: Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<DirectExtractOutput, InstallerError>
where
    R: FxpkByteSource,
    F: FnMut(u8, &str, &str, u64, u64) + Send,
{
    #[cfg(target_os = "windows")]
    let stage_dir = crate::util::windows_temp_dir().join(format!(
        "CrystalDirectStage-{}-{:032x}",
        std::process::id(),
        rand::random::<u128>()
    ));
    #[cfg(not(target_os = "windows"))]
    let stage_dir = spec.installer_dir.join(".crystal-direct-stage");

    #[cfg(target_os = "windows")]
    let need_dx_redist = !super::direct_reg_apply::has_directx_jun2010_dlls();
    #[cfg(not(target_os = "windows"))]
    let need_dx_redist = false;

    let (polp_tx, polp_rx) = std::sync::mpsc::channel::<(bool, Vec<usize>)>();
    let pf_ref = spec.progress_file.as_deref();
    let total_est = total_uncomp.max(1);
    let cab_bytes_done = Arc::new(AtomicU64::new(0));
    let cab_files_done = Arc::new(AtomicUsize::new(0));
    let poll_cancel = |flag: &AtomicBool| {
        if cancel.load(Ordering::Relaxed) {
            flag.store(true, Ordering::Relaxed);
        }
    };

    let total_cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);
    #[cfg(target_os = "windows")]
    let fxpk_workers = (total_cpus / 2).clamp(2, 4);
    #[cfg(not(target_os = "windows"))]
    let fxpk_workers = (total_cpus * 2 / 3).clamp(2, 6);
    let cab_workers = total_cpus.clamp(2, 12);
    let started_at = Instant::now();
    let mut last_prog_emit = Instant::now() - Duration::from_secs(1);

    let cab_pool = Arc::new(CabWorkerPool::new(
        Some(cab_workers),
        Arc::clone(cancel),
        Arc::clone(&shared_abort),
        Arc::clone(&cab_bytes_done),
        Arc::clone(&cab_files_done),
    ));

    let mut sink = DirectInstallTarSink {
        pol_dir: spec.pol_dir.clone(),
        ffxi_dir: spec.ffxi_dir.clone(),
        stage_dir: stage_dir.clone(),
        stage_created: false,
        need_dx_redist,
        cab_pool: Arc::clone(&cab_pool),
        pol_snap,
        ffxi_snap,
        polp_tx: Some(polp_tx),
        cancel: Arc::clone(cancel),
        abort: Arc::clone(&shared_abort),
        active: ActiveTarEntry::Ignore,
        ffxi_targets: None,
        expected_ffxi_cabs: HashSet::new(),
        seen_ffxi_cabs: HashSet::new(),
        deferred_ffxi_cabs: Vec::new(),
        pol_pkg: None,
        ffxi_pkg: None,
        pol_indices_out: Vec::new(),
        ffxi_indices_out: Vec::new(),
        dx_dir_out: None,
    };

    let polp_done = DoneSignal::new();
    let (stream_res, pool_res, polp_res) = std::thread::scope(|scope| {
        let abort_p = Arc::clone(&shared_abort);
        let polp_done_ref = &polp_done;
        let h_polp = scope.spawn(move || -> Result<(bool, bool, usize), InstallerError> {
            let _done_guard = DoneGuard(polp_done_ref);
            let mut applied = 0usize;
            let mut pol_ok = false;
            let mut ffxi_ok = false;
            while let Ok((is_viewer, indices)) = polp_rx.recv() {
                if cancel.load(Ordering::Relaxed) || abort_p.load(Ordering::Relaxed) {
                    abort_p.store(true, Ordering::Relaxed);
                    return Err(InstallerError::Cancelled);
                }
                let snap = if is_viewer { pol_snap } else { ffxi_snap };
                let Some(s) = snap else { continue };
                match run_polp_direct_work(s, &indices, &abort_p, |_, _, _, _, _, _| {
                    poll_cancel(&abort_p);
                }) {
                    Ok(n) => {
                        applied += n;
                        if is_viewer {
                            pol_ok = true;
                        } else {
                            ffxi_ok = true;
                        }
                    }
                    Err(e) => {
                        abort_p.store(true, Ordering::Relaxed);
                        return Err(map_polp_err(e));
                    }
                }
            }
            Ok((pol_ok, ffxi_ok, applied))
        });

        struct SinkScopeGuard<'b, 'a> {
            sink: &'b mut DirectInstallTarSink<'a>,
            abort: Arc<AtomicBool>,
        }
        impl Drop for SinkScopeGuard<'_, '_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.abort.store(true, Ordering::Relaxed);
                    self.sink.cab_pool.abort();
                }
                self.sink.polp_tx.take();
                self.sink.active = ActiveTarEntry::Ignore;
            }
        }

        let abort_s = Arc::clone(&shared_abort);
        let cab_files_ref = Arc::clone(&cab_files_done);
        let stream_res = {
            let guard = SinkScopeGuard {
                sink: &mut sink,
                abort: Arc::clone(&abort_s),
            };
            let res = stream_fxpk_to_sink(
                reader,
                expected_archive_sha256,
                Some(fxpk_workers),
                &abort_s,
                |uncomp_done, _| {
                    poll_cancel(&abort_s);
                    if last_prog_emit.elapsed() < Duration::from_millis(200) {
                        return;
                    }
                    last_prog_emit = Instant::now();
                    let pct = (6 + ((uncomp_done.saturating_mul(78)) / total_est).min(78)) as u8;
                    let files_now = cab_files_ref.load(Ordering::Relaxed);
                    let (step, detail, done_b, total_b) =
                        if let (Some(dl_atom), Some(dl_tot)) = (&online_downloaded, online_total) {
                            let dl_now = dl_atom.load(Ordering::Relaxed).min(dl_tot);
                            let dt = started_at.elapsed().as_secs_f64();
                            let speed = if dt >= 0.4 {
                                let bps = (dl_now as f64 / dt).round() as u64;
                                format!(" · {}/s", format_bytes(bps))
                            } else {
                                String::new()
                            };
                            (
                                "Streaming & installing PlayOnline & FINAL FANTASY XI…",
                                format!(
                                    "{} / {}{speed} · {files_now} files installed",
                                    format_bytes(dl_now),
                                    format_bytes(dl_tot)
                                ),
                                dl_now,
                                dl_tot,
                            )
                        } else {
                            (
                                "Installing PlayOnline & FINAL FANTASY XI…",
                                format!(
                                    "{} / {} · {files_now} files installed",
                                    format_bytes(uncomp_done),
                                    format_bytes(total_est)
                                ),
                                uncomp_done,
                                total_est,
                            )
                        };
                    on_progress(pct, step, &detail, done_b, total_b);
                    write_progress_step(pf_ref, pct, step, &detail, done_b, total_b);
                },
                guard.sink,
            );
            if res.is_err() {
                abort_s.store(true, Ordering::Relaxed);
                guard.sink.cab_pool.abort();
            }
            res
        };
        let pool_res = cab_pool.finish_with_progress(|bytes_now, files_now| {
            poll_cancel(&abort_s);
            let pct = (84 + ((files_now.min(66_000) * 8) / 66_000)) as u8;
            let detail = format!(
                "Unpacking game files… {files_now} files installed ({})",
                format_bytes(bytes_now)
            );
            on_progress(pct, "Finishing game file extraction…", &detail, bytes_now, total_est);
            write_progress_step(pf_ref, pct, "Finishing game file extraction…", &detail, bytes_now, total_est);
        });
        if pool_res.is_err() {
            abort_s.store(true, Ordering::Relaxed);
        }
        polp_done.wait_forwarding_cancel(cancel, &abort_s);
        let polp_res = h_polp
            .join()
            .unwrap_or_else(|_| Err(InstallerError::Network("POLP worker panicked".into())));
        (stream_res, pool_res, polp_res)
    });

    let stage_created = sink.stage_created;
    if (stream_res.is_err() || pool_res.is_err() || polp_res.is_err()) && stage_created {
        let _ = fs::remove_dir_all(&stage_dir);
    }

    let (stream_and_pool, (pol_polp_ok, ffxi_polp_ok, polp_files_applied)) =
        merge_sibling_results(cancel, merge_sibling_results(cancel, stream_res, pool_res), polp_res)?;
    let (_, (pol_stamps, ffxi_stamps)) = stream_and_pool;
    let pol_pkg = sink.pol_pkg.ok_or_else(|| {
        if stage_created {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        InstallerError::Extract("PlayOnlineViewer.msi missing from official archive".into())
    })?;
    let ffxi_pkg = sink.ffxi_pkg.ok_or_else(|| {
        if stage_created {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        InstallerError::Extract("FINAL_FANTASY_XI.msi missing from official archive".into())
    })?;
    if let Err(err) = verify_all_declared_cabs_arrived(&ffxi_pkg, &sink.seen_ffxi_cabs) {
        if stage_created {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        return Err(err);
    }
    let stage_dir_cleanup = if sink.dx_dir_out.is_some() {
        Some(stage_dir)
    } else {
        if stage_created {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        None
    };

    Ok(DirectExtractOutput {
        pol_pkg,
        ffxi_pkg,
        dx_redist_dir: sink.dx_dir_out,
        stage_dir_cleanup,
        pol_stamps,
        ffxi_stamps,
        pol_polp_applied_indices: sink.pol_indices_out,
        ffxi_polp_applied_indices: sink.ffxi_indices_out,
        pol_polp_ok,
        ffxi_polp_ok,
        polp_files_applied,
    })
}
