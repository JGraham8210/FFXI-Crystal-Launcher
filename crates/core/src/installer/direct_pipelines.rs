//! Pre-extracted MSI/CAB extraction pipeline and shared concurrency helpers for `direct_install`.

use super::cab_lzx::ExtractedFileStamp;
use super::cab_stream::{feed_cab_file_to_pool, CabWorkerPool, StreamingCabFeeder};
use super::direct_cli::{write_progress_step, DirectInstallSpec};
use super::direct_install::{
    plan_msi_vs_polp, plan_win_dirs_for_spec, precreate_confined_target_dirs, DirectExtractOutput,
};
use super::direct_reg::{build_registration_plan_from_msis, validate_registration_plan_for_apply};
use super::msi_cfb::{MsiDatabase, ParsedMsiPackage};
use super::InstallerError;
use crate::updater::{run_polp_direct_work, DirectManifestSnapshot, UpdaterError};
use crate::util::{format_bytes, reject_ancestor_symlinks};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub(super) struct DoneSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl DoneSignal {
    pub(super) fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub(super) fn notify(&self) {
        if let Ok(mut d) = self.done.lock() {
            *d = true;
            self.cv.notify_all();
        }
    }

    /// Block until `notify()` fires while periodically forwarding `cancel -> abort` so user
    /// cancellation wakes stalled network/decode loops instead of hanging `.join()`.
    pub(super) fn wait_forwarding_cancel(&self, cancel: &AtomicBool, abort: &AtomicBool) {
        let Ok(mut d) = self.done.lock() else {
            return;
        };
        while !*d {
            if cancel.load(Ordering::Relaxed) {
                abort.store(true, Ordering::Relaxed);
            }
            let Ok((next, _)) = self.cv.wait_timeout(d, Duration::from_millis(50)) else {
                break;
            };
            d = next;
        }
        if cancel.load(Ordering::Relaxed) {
            abort.store(true, Ordering::Relaxed);
        }
    }
}

pub(super) struct DoneGuard<'a>(pub(super) &'a DoneSignal);

impl Drop for DoneGuard<'_> {
    fn drop(&mut self) {
        self.0.notify();
    }
}

pub(super) fn map_polp_err(err: UpdaterError) -> InstallerError {
    match err {
        UpdaterError::Cancelled => InstallerError::Cancelled,
        other => InstallerError::Network(other.to_string()),
    }
}

/// Prefer returning a real underlying error over a sibling's cascaded `Cancelled`, while honoring
/// explicit user cancellation first.
pub(super) fn merge_sibling_results<A, B>(
    cancel: &AtomicBool,
    first: Result<A, InstallerError>,
    second: Result<B, InstallerError>,
) -> Result<(A, B), InstallerError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(InstallerError::Cancelled);
    }
    match (first, second) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        (Err(InstallerError::Cancelled), Err(err)) => Err(err),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

pub(super) fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains(':')
        && !name.contains('\0')
        && name != "."
}

/// Pre-flight validate parsed local MSI packages against the strict PlayOnline/FFXI registry
/// & ProgID allowlist BEFORE creating target directories or extracting any CAB files.
pub(super) fn validate_extracted_msis_registration(
    spec: &DirectInstallSpec,
    pol_pkg: &ParsedMsiPackage,
    ffxi_pkg: &ParsedMsiPackage,
) -> Result<(), InstallerError> {
    let (pol_win_dir, ffxi_win_dir) = plan_win_dirs_for_spec(spec);
    let candidate_plan = build_registration_plan_from_msis(
        spec.region,
        pol_pkg,
        ffxi_pkg,
        &pol_win_dir,
        &ffxi_win_dir,
        Vec::new(),
        None,
    );
    validate_registration_plan_for_apply(&candidate_plan)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper coordinating pre-extracted MSIs with concurrent POLP updates"
)]
pub(super) fn install_from_extracted_msis<F>(
    spec: &DirectInstallSpec,
    pol_msi_path: &Path,
    ffxi_msi_path: &Path,
    dx_dir: Option<PathBuf>,
    pol_snap: Option<&DirectManifestSnapshot>,
    ffxi_snap: Option<&DirectManifestSnapshot>,
    cancel: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<DirectExtractOutput, InstallerError>
where
    F: FnMut(u8, &str, &str, u64, u64) + Send,
{
    reject_ancestor_symlinks(pol_msi_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    reject_ancestor_symlinks(ffxi_msi_path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let mut pol_db = MsiDatabase::open(pol_msi_path)?;
    let pol_pkg = pol_db.parse_package()?;
    let mut ffxi_db = MsiDatabase::open(ffxi_msi_path)?;
    let ffxi_pkg = ffxi_db.parse_package()?;
    validate_extracted_msis_registration(spec, &pol_pkg, &ffxi_pkg)?;

    let (pol_targets, pol_indices) = plan_msi_vs_polp(&pol_pkg, &spec.pol_dir, pol_snap)?;
    let (ffxi_targets, ffxi_indices) = plan_msi_vs_polp(&ffxi_pkg, &spec.ffxi_dir, ffxi_snap)?;
    precreate_confined_target_dirs(&spec.pol_dir, &pol_targets)?;
    precreate_confined_target_dirs(&spec.ffxi_dir, &ffxi_targets)?;

    let total_cab_bytes: u64 = pol_pkg
        .files
        .iter()
        .chain(ffxi_pkg.files.iter())
        .map(|f| f.file_size)
        .sum();
    let total_files = pol_pkg.files.len() + ffxi_pkg.files.len();

    let embedded_cab = pol_pkg
        .media
        .iter()
        .find_map(|m| m.cabinet.strip_prefix('#'))
        .unwrap_or("cab1.cab")
        .to_string();

    let ffxi_msi_dir = ffxi_msi_path.parent().unwrap_or(Path::new("."));
    let mut ffxi_cabs = Vec::new();
    for m in &ffxi_pkg.media {
        if !m.cabinet.starts_with('#') {
            if !is_safe_single_filename(&m.cabinet) {
                return Err(InstallerError::Extract(format!(
                    "unsafe MSI cabinet filename '{}'",
                    m.cabinet
                )));
            }
            let p = crate::util::join_case_insensitive(
                ffxi_msi_dir,
                std::ffi::OsStr::new(&m.cabinet),
            );
            reject_ancestor_symlinks(&p).map_err(|e| InstallerError::Extract(e.to_string()))?;
            if !p.is_file() {
                return Err(InstallerError::Extract(format!(
                    "missing required installer cabinet '{}'",
                    m.cabinet
                )));
            }
            ffxi_cabs.push(p);
        }
    }

    let cb_lock = Mutex::new(on_progress);
    let pf_ref = spec.progress_file.as_deref();
    let shared_abort = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
    let abort_ref = &shared_abort;
    let poll_cancel = |flag: &AtomicBool| {
        if cancel.load(Ordering::Relaxed) {
            flag.store(true, Ordering::Relaxed);
        }
    };

    let report_cab = |b: u64, f: usize, label: &str| {
        poll_cancel(abort_ref);
        let pct = (10 + ((b.saturating_mul(78)) / total_cab_bytes.max(1)).min(78)) as u8;
        let detail = format!(
            "{label} · {} / {} ({f} / {total_files} files)",
            format_bytes(b),
            format_bytes(total_cab_bytes)
        );
        if let Ok(mut cb) = cb_lock.try_lock() {
            (*cb)(pct, "Installing official game files…", &detail, b, total_cab_bytes);
            write_progress_step(
                pf_ref,
                pct,
                "Installing official game files…",
                &detail,
                b,
                total_cab_bytes,
            );
        }
    };

    let polp_done = DoneSignal::new();
    let pol_indices_ref = &pol_indices;
    let ffxi_indices_ref = &ffxi_indices;
    let (cab_res, polp_res) = std::thread::scope(|scope| {
        let polp_done_ref = &polp_done;
        let h_polp = scope.spawn(move || -> Result<(bool, bool, usize), InstallerError> {
            let _done_guard = DoneGuard(polp_done_ref);
            let mut applied = 0usize;
            let mut pol_ok = false;
            let mut ffxi_ok = false;
            if cancel.load(Ordering::Relaxed) || abort_ref.load(Ordering::Relaxed) {
                abort_ref.store(true, Ordering::Relaxed);
                return Err(InstallerError::Cancelled);
            }
            if let Some(ps) = pol_snap {
                match run_polp_direct_work(ps, pol_indices_ref, abort_ref, |_, _, _, _, _, _| {
                    poll_cancel(abort_ref);
                }) {
                    Ok(n) => {
                        applied += n;
                        pol_ok = true;
                    }
                    Err(e) => {
                        abort_ref.store(true, Ordering::Relaxed);
                        return Err(map_polp_err(e));
                    }
                }
            }
            if cancel.load(Ordering::Relaxed) || abort_ref.load(Ordering::Relaxed) {
                abort_ref.store(true, Ordering::Relaxed);
                return Err(InstallerError::Cancelled);
            }
            if let Some(fs_snap) = ffxi_snap {
                match run_polp_direct_work(fs_snap, ffxi_indices_ref, abort_ref, |_, _, _, _, _, _| {
                    poll_cancel(abort_ref);
                }) {
                    Ok(n) => {
                        applied += n;
                        ffxi_ok = true;
                    }
                    Err(e) => {
                        abort_ref.store(true, Ordering::Relaxed);
                        return Err(map_polp_err(e));
                    }
                }
            }
            Ok((pol_ok, ffxi_ok, applied))
        });

        let h_cabs = scope.spawn(
            || -> Result<(Vec<ExtractedFileStamp>, Vec<ExtractedFileStamp>), InstallerError> {
                let cab_bytes = Arc::new(AtomicU64::new(0));
                let cab_files = Arc::new(AtomicUsize::new(0));
                let pool = Arc::new(CabWorkerPool::new(
                    None,
                    Arc::clone(cancel),
                    Arc::clone(&shared_abort),
                    Arc::clone(&cab_bytes),
                    Arc::clone(&cab_files),
                ));
                let mut last_b = 0u64;
                let mut last_f = 0usize;
                let mut emit_if_changed = |label: &str| {
                    let b = cab_bytes.load(Ordering::Relaxed);
                    let f = cab_files.load(Ordering::Relaxed);
                    if b > last_b || f > last_f {
                        report_cab(b, f, label);
                        last_b = b;
                        last_f = f;
                    }
                };
                let mut pol_cab = StreamingCabFeeder::new(
                    Arc::clone(&pool),
                    embedded_cab.clone(),
                    true,
                    Arc::new(pol_targets),
                );
                pol_db
                    .stream_embedded(&embedded_cab, |chunk| {
                        pol_cab.feed(chunk)?;
                        emit_if_changed("PlayOnline Viewer");
                        Ok(())
                    })
                    .inspect_err(|_| {
                        abort_ref.store(true, Ordering::Relaxed);
                        pool.abort();
                    })?;
                pol_cab.finish().inspect_err(|_| {
                    abort_ref.store(true, Ordering::Relaxed);
                    pool.abort();
                })?;

                let ffxi_targets = Arc::new(ffxi_targets);
                for (ci, cab) in ffxi_cabs.iter().enumerate() {
                    let label = format!("FINAL FANTASY XI ({}/{})", ci + 1, ffxi_cabs.len());
                    feed_cab_file_to_pool(cab, &pool, Arc::clone(&ffxi_targets), false, || {
                        emit_if_changed(&label);
                        Ok(())
                    })
                    .inspect_err(|_| {
                        abort_ref.store(true, Ordering::Relaxed);
                        pool.abort();
                    })?;
                }
                pool.finish_with_progress(|b, f| {
                    if b > last_b || f > last_f {
                        report_cab(b, f, "FINAL FANTASY XI");
                        last_b = b;
                        last_f = f;
                    }
                })
                .inspect_err(|_| abort_ref.store(true, Ordering::Relaxed))
            },
        );

        let cabs = h_cabs
            .join()
            .unwrap_or_else(|_| Err(InstallerError::Extract("CAB extractor panicked".into())));
        if cabs.is_err() {
            abort_ref.store(true, Ordering::Relaxed);
        }
        polp_done.wait_forwarding_cancel(cancel, abort_ref);
        let polp = h_polp
            .join()
            .unwrap_or_else(|_| Err(InstallerError::Network("POLP worker panicked".into())));
        (cabs, polp)
    });

    let ((pol_stamps, ffxi_stamps), (pol_polp_ok, ffxi_polp_ok, polp_files_applied)) =
        merge_sibling_results(cancel, cab_res, polp_res)?;

    Ok(DirectExtractOutput {
        pol_pkg,
        ffxi_pkg,
        dx_redist_dir: dx_dir,
        stage_dir_cleanup: None,
        pol_stamps,
        ffxi_stamps,
        pol_polp_applied_indices: pol_indices,
        ffxi_polp_applied_indices: ffxi_indices,
        pol_polp_ok,
        ffxi_polp_ok,
        polp_files_applied,
    })
}
