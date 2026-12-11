//! PlayOnline (`POLP`) Auto-Updater and Parallel File Verifier.
//!
//! Talks directly to Square Enix's binary TCP `POLP` patch servers
//! (`pt008/pt004.pol.com:54000` for PlayOnline Viewer `1000`, `pc001W2U/W20.pol.com:53001`
//! for FINAL FANTASY XI `0001`):
//! - **Hard `patch_locked` guard:** Never touches private-server installations.
//! - **Exact Square Enix signatures:** Single-pass `(len, signed_i8_sum, md5_le_i32)`.
//! - **16-stream adaptive-pipelined `POLP` engine:** Shared 64 KiB chunk queue (largest file
//!   first) stripes large `.DAT`s across up to 16 paced TCP connections (`100 ms` ramp-up),
//!   adaptive in-flight TCP pipelining (up to 16 CMD 3 requests per socket), `TCP_NODELAY` +
//!   Windows `SIO_TCP_SET_ACK_FREQUENCY = 1`, `.olc` delta vs `.slc` direct cost selection,
//!   overlapped disk store + decode/verify, mid-file `.tmp.state` resume, and solo depth-1 retry.
//! - **Atomic staging & cross-region safety:** Stages to `.tmp`/`.tmp2`, verifies `env.dat`
//!   before committing, syncs Viewer `patchfiles/` DLLs, and writes encrypted `patch.ver`.

mod fs_ops;
mod jobs;
pub mod manifest;
mod polp_wire;
pub mod pool;
mod pool_state;
mod pool_workers;
#[cfg(test)]
mod tests;

use crate::config::Installation;
use crate::pol_codecs::read_pol_env_value_from_file;
use crate::util::reject_if_symlink;
use crystal_ipc::Region;
use fs_ops::sibling_with_suffix;
use manifest::resolve_safe_path;
use pool::{
    PolpProduct,
    check_product_version,
};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use thiserror::Error;

pub use fs_ops::{stage_and_commit_atomic, sync_viewer_boot_copies};
pub use jobs::{run_parallel_retail_verify, run_retail_polp_repair, run_retail_polp_update};
pub use manifest::{
    FileMetrics, PatchBlockAttr, PatchFileBlock, PatchManifestEntry, PatchVersionLine,
    compute_file_metrics, has_patch_ver_files, is_version_up_to_date, parse_full_patch_cfg,
    parse_patch_list, pol_version_value, read_install_versions, read_installed_version,
    read_patch_ver_only, read_product_version,
};
pub use polp_wire::{is_pol_host, polp_manifest_request, polp_range_request, polp_version_request};

pub(super) const POLP_MAX_MANIFEST_LEN: u64 = 256 * 1024 * 1024;
/// Maximum permitted per-file uncompressed / `.slc` / `.olc` byte size (`1 GiB`).
pub const POLP_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("installation '{0}' is patch-locked (private server safety guard)")]
    PatchLocked(String),
    #[error("installation directory does not exist: {0}")]
    MissingDir(String),
    #[error("update cancelled by user")]
    Cancelled,
    #[error("PlayOnline patch protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Live patch status for one Retail FFXI + PlayOnline installation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InstallUpdateStatus {
    #[default]
    Unknown,
    Checking,
    UpToDate {
        pol_ver: String,
        ffxi_ver: String,
    },
    UpdateAvailable {
        pol_local: Option<String>,
        pol_server: String,
        pol_needs_update: bool,
        ffxi_local: Option<String>,
        ffxi_server: String,
        ffxi_needs_update: bool,
    },
    Error(String),
}

impl InstallUpdateStatus {
    pub fn needs_update(&self) -> bool {
        matches!(self, Self::UpdateAvailable { .. })
    }

    pub fn is_up_to_date(&self) -> bool {
        matches!(self, Self::UpToDate { .. })
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Unknown => "Not checked".into(),
            Self::Checking => "Checking…".into(),
            Self::UpToDate { .. } => "Up to date".into(),
            Self::UpdateAvailable {
                pol_needs_update,
                ffxi_needs_update,
                ..
            } => match (*pol_needs_update, *ffxi_needs_update) {
                (true, true) => "Update available (POL + FFXI)".into(),
                (true, false) => "PlayOnline update available".into(),
                (false, true) => "FFXI update available".into(),
                (false, false) => "Update available".into(),
            },
            Self::Error(_) => "Check failed".into(),
        }
    }
}

/// Summary report returned after parallel verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub total_checked: usize,
    pub ok_count: usize,
    pub missing_paths: Vec<String>,
    pub mismatch_paths: Vec<String>,
}

/// Live progress snapshot streamed from the background updater/verifier to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateJobProgress {
    pub install_id: String,
    pub install_name: String,
    pub active: bool,
    pub step: String,
    pub current_file: String,
    pub checked: usize,
    pub total: usize,
    pub ok_count: usize,
    pub missing_count: usize,
    pub mismatch_count: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub percent: u8,
    pub succeeded: bool,
    pub failed: bool,
    pub summary: Option<String>,
}

impl UpdateJobProgress {
    pub(crate) fn terminal(
        install_id: String,
        install_name: String,
        step: impl Into<String>,
        succeeded: bool,
        percent: u8,
        summary: Option<String>,
    ) -> Self {
        let step = step.into();
        let failed = !succeeded
            && (step.to_ascii_lowercase().contains("failed")
                || summary
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains("failed")));
        Self {
            install_id,
            install_name,
            active: false,
            step,
            current_file: String::new(),
            checked: 0,
            total: 0,
            ok_count: 0,
            missing_count: 0,
            mismatch_count: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0,
            percent,
            succeeded,
            failed,
            summary,
        }
    }
}

pub(super) struct ProgressEmitter<'a> {
    pub(super) tx: &'a Sender<UpdateJobProgress>,
    pub(super) install: &'a Installation,
    pub(super) pct_base: u8,
    pub(super) pct_span: u8,
}

pub(super) struct ActiveProgress {
    pub(super) step: String,
    pub(super) current_file: String,
    pub(super) checked: usize,
    pub(super) total: usize,
    pub(super) bytes_done: u64,
    pub(super) bytes_total: u64,
    pub(super) speed_bps: u64,
    pub(super) frac: f64,
}

impl ProgressEmitter<'_> {
    fn send(&self, p: ActiveProgress) {
        let pct = (self.pct_base as f64 + p.frac.clamp(0.0, 1.0) * self.pct_span as f64).round() as u8;
        let _ = self.tx.send(UpdateJobProgress {
            install_id: self.install.id.clone(),
            install_name: self.install.name.clone(),
            active: true,
            step: p.step,
            current_file: p.current_file,
            checked: p.checked,
            total: p.total,
            ok_count: p.checked,
            missing_count: 0,
            mismatch_count: 0,
            bytes_done: p.bytes_done,
            bytes_total: p.bytes_total,
            speed_bps: p.speed_bps,
            percent: pct.min(99),
            succeeded: false,
            failed: false,
            summary: None,
        });
    }

    fn send_phase(&self, step: String, frac: f64) {
        self.send(ActiveProgress {
            step,
            current_file: String::new(),
            checked: 0,
            total: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0,
            frac,
        });
    }
}

/// Query Square Enix's official `POLP` servers for BOTH PlayOnline Viewer (`1000`) and
/// FINAL FANTASY XI (`0001`) versions without modifying any files on disk.
pub fn check_retail_updates(install: &Installation) -> Result<InstallUpdateStatus, UpdaterError> {
    if install.patch_locked {
        return Err(UpdaterError::PatchLocked(install.name.clone()));
    }
    if !Path::new(&install.ffxi_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.ffxi_dir.clone()));
    }
    if !Path::new(&install.pol_dir).is_dir() {
        return Err(UpdaterError::MissingDir(install.pol_dir.clone()));
    }

    let pol_prod = PolpProduct::viewer(install);
    let ffxi_prod = PolpProduct::ffxi(install);

    let (pol_res, ffxi_res) = std::thread::scope(|s| {
        let h_pol = s.spawn(|| check_product_version(&pol_prod));
        let h_ffxi = s.spawn(|| check_product_version(&ffxi_prod));
        (
            h_pol
                .join()
                .unwrap_or_else(|_| Err(UpdaterError::Protocol("POL check panicked".into()))),
            h_ffxi
                .join()
                .unwrap_or_else(|_| Err(UpdaterError::Protocol("FFXI check panicked".into()))),
        )
    });

    let pol = pol_res?;
    let ffxi = ffxi_res?;
    let pol_has_ver = Path::new(&install.pol_dir).join("patch.ver").is_file();
    let ffxi_has_ver = Path::new(&install.ffxi_dir).join("patch.ver").is_file();
    let pol_needs = !pol.up_to_date() || !pol_has_ver;
    let ffxi_needs = !ffxi.up_to_date() || !ffxi_has_ver;

    if !pol_needs && !ffxi_needs {
        Ok(InstallUpdateStatus::UpToDate {
            pol_ver: pol.server,
            ffxi_ver: ffxi.server,
        })
    } else {
        Ok(InstallUpdateStatus::UpdateAvailable {
            pol_local: (!pol.local.is_empty()).then_some(pol.local),
            pol_server: pol.server,
            pol_needs_update: pol_needs,
            ffxi_local: (!ffxi.local.is_empty()).then_some(ffxi.local),
            ffxi_server: ffxi.server,
            ffxi_needs_update: ffxi_needs,
        })
    }
}

fn check_staged_viewer_env(
    product: &PolpProduct,
    manifest: &[PatchFileBlock],
    commit_indices: &[usize],
) -> Result<(), UpdaterError> {
    if product.id != 1000 {
        return Ok(());
    }
    let want_jp = product.region == Region::Jp;
    for &idx in commit_indices {
        let block = &manifest[idx];
        let norm_low = block.name.replace('\\', "/").to_ascii_lowercase();
        if norm_low != "eu/env.dat" && norm_low != "data/utf/env.dat" {
            continue;
        }
        let Ok(target) = resolve_safe_path(&product.folder, &block.name) else {
            continue;
        };
        let staged = sibling_with_suffix(&target, ".tmp2");
        let staged = if staged.is_file() {
            staged
        } else if let (Some(parent), Some(fname)) = (staged.parent(), staged.file_name()) {
            crate::util::join_case_insensitive(parent, fname)
        } else {
            staged
        };
        if !staged.is_file() {
            continue;
        }
        if let Some(area) = read_pol_env_value_from_file(&staged, "POL_UCS_AREA_KBN") {
            let valid =
                matches!(area.trim(), "00" | "01" | "02") && ((area.trim() == "00") == want_jp);
            if !valid {
                for &cidx in commit_indices {
                    if let Ok(t) = resolve_safe_path(&product.folder, &manifest[cidx].name) {
                        let _ = fs::remove_file(sibling_with_suffix(&t, ".tmp2"));
                    }
                }
                return Err(UpdaterError::Protocol(
                    "PlayOnline server sent env.dat for a different region — update aborted safely"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Returns `true` if `dir` is an existing, non-symlink directory writable by the current user.
pub fn is_dir_writable(dir: &Path) -> bool {
    crate::util::is_dir_writable(dir)
}

/// Returns `true` if `path` resides under a Windows `Program Files` or `Program Files (x86)` root.
pub fn is_protected_program_files_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if norm.contains(r"\program files (x86)\")
        || norm.ends_with(r"\program files (x86)")
        || norm.contains(r"\program files\")
        || norm.ends_with(r"\program files")
    {
        return true;
    }
    for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(val) = std::env::var(env_var) {
            let root = val
                .trim()
                .trim_end_matches(['\\', '/'])
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !root.is_empty() && (norm == root || norm.starts_with(&format!(r"{root}\"))) {
                return true;
            }
        }
    }
    false
}

pub(super) fn format_acl_remediation_message(dir: &Path) -> String {
    if is_protected_program_files_path(dir) {
        format!(
            "Game folder '{}' inside Program Files is write-protected by Windows UAC. Approve the administrator permission prompt (or run `icacls \"{}\" /grant *S-1-5-32-545:(OI)(CI)M` in an Administrator terminal) so Crystal Launcher can patch FINAL FANTASY XI without running as Administrator.",
            dir.display(),
            dir.display()
        )
    } else {
        format!(
            "Game folder '{}' is not writable by the current user. Check folder permissions and try again.",
            dir.display()
        )
    }
}

/// Ensure PlayOnline and FINAL FANTASY XI folders are writable before patching.
/// On Windows, when an installation under `C:\Program Files (x86)\...` is read-only to standard
/// `asInvoker` users, offers a one-time UAC folder-ACL grant (`icacls <dir> /grant *S-1-5-32-545:(OI)(CI)M`).
pub fn ensure_install_dirs_writable(pol_dir: &Path, ffxi_dir: &Path) -> Result<(), UpdaterError> {
    let mut unwritable: Vec<&Path> = Vec::new();
    for dir in [pol_dir, ffxi_dir] {
        reject_if_symlink(dir)?;
        if !is_dir_writable(dir) && !unwritable.contains(&dir) {
            unwritable.push(dir);
        }
    }
    if unwritable.is_empty() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        if unwritable.iter().all(|d| is_protected_program_files_path(d)) {
            let _ = try_grant_users_modify_acl_windows(&unwritable);
            unwritable.retain(|d| !is_dir_writable(d));
            if unwritable.is_empty() {
                return Ok(());
            }
        }
    }

    Err(UpdaterError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format_acl_remediation_message(unwritable[0]),
    )))
}

#[cfg(windows)]
fn try_grant_users_modify_acl_windows(dirs: &[&Path]) -> Result<(), String> {
    let icacls = crate::util::system_exe("icacls.exe");
    if !icacls.is_file() {
        return Err("System32\\icacls.exe not found.".into());
    }

    let mut targets: Vec<PathBuf> = Vec::new();
    for &d in dirs {
        if !crate::util::is_real_dir(d) {
            return Err("Refusing ACL grant on symlink or missing folder.".into());
        }
        let target = d
            .ancestors()
            .find(|anc| {
                anc.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("PlayOnline"))
                    && is_protected_program_files_path(anc)
            })
            .unwrap_or(d)
            .to_path_buf();
        if target.components().count() < 3 {
            return Err("Refusing ACL grant on shallow root directory.".into());
        }
        if !targets.contains(&target) {
            targets.push(target);
        }
    }

    for target in targets {
        let target_str = target.to_string_lossy().trim_end_matches('\\').to_string();
        let args = format!("\"{target_str}\" /grant *S-1-5-32-545:(OI)(CI)M /Q");
        let code = crate::util::run_elevated_windows(&icacls, Some(&args), None, false, false)
            .map_err(|_| "UAC permission grant declined.".to_string())?;
        if code != 0 {
            return Err(format!("icacls exited with code {code}."));
        }
    }
    Ok(())
}

pub(super) fn lock_product_roots(install: &Installation) -> Result<Vec<File>, UpdaterError> {
    ensure_install_dirs_writable(Path::new(&install.pol_dir), Path::new(&install.ffxi_dir))?;
    let mut locks = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for dir in [&install.pol_dir, &install.ffxi_dir] {
        let dir_path = Path::new(dir);
        let canonical = fs::canonicalize(dir_path).unwrap_or_else(|_| dir_path.to_path_buf());
        if seen.iter().any(|p| p == &canonical) {
            continue;
        }
        seen.push(canonical);
        let lock_path = dir_path.join(".crystal-patch.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        file.try_lock().map_err(|_| {
            UpdaterError::Protocol(format!(
                "another Crystal patch process is currently updating {dir}"
            ))
        })?;
        locks.push(file);
    }
    Ok(locks)
}

