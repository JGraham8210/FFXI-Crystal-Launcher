//! Elevated Windows UAC helper CLI (`--direct-install`, `--apply-install-reg`), progress wire
//! protocol, cancellation signaling, private job staging, and system registration Repair runner.

use super::direct_install::execute_direct_install_in_process;
use super::direct_reg::build_repair_registration_plan;
use super::fxpk_tar::detect_fxpk_archive;
use super::{InstallJobProgress, InstallStage, InstallerError};
use crate::config::Installation;
#[cfg(target_os = "windows")]
use crate::config::LauncherConfig;
#[cfg(target_os = "windows")]
use crate::util::quote_win32_arg;
use crate::util::write_atomic;
use crystal_ipc::Region;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

/// Serializable job description passed to the elevated Windows helper (`--direct-install`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectInstallSpec {
    pub region: Region,
    pub installer_dir: PathBuf,
    pub setup_dir: Option<PathBuf>,
    pub pol_dir: PathBuf,
    pub ffxi_dir: PathBuf,
    pub wine_prefix: Option<PathBuf>,
    pub progress_file: Option<PathBuf>,
    #[serde(default)]
    pub cancel_file: Option<PathBuf>,
    /// When `true` (and no complete local archive/MSIs exist), stream `FXPK` directly from
    /// Square Enix's official HTTPS CDN into RAM -> `LZX:21` -> disk with zero temp files.
    #[serde(default)]
    pub stream_online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct DirectProgressWire {
    pub(super) percent: u8,
    pub(super) step: String,
    pub(super) detail: String,
    pub(super) bytes_done: u64,
    pub(super) bytes_total: u64,
    pub(super) error: Option<String>,
    pub(super) done: bool,
}

impl DirectProgressWire {
    pub(super) fn write_to(&self, progress_file: Option<&Path>) {
        if let Some(pf) = progress_file
            && crate::util::reject_ancestor_symlinks(pf).is_ok()
            && let Ok(json) = serde_json::to_vec(self)
        {
            let _ = write_atomic(pf, &json);
        }
    }
}

fn is_disallowed_os_target_dir(path: &Path) -> bool {
    let mut normals = path.components().filter_map(|c| match c {
        std::path::Component::Normal(s) => s.to_str(),
        _ => None,
    });
    let Some(first) = normals.next() else {
        return true;
    };
    let has_second = normals.next().is_some();
    let low = first.to_ascii_lowercase();
    let is_os_root = matches!(
        low.as_str(),
        "windows" | "winnt" | "system volume information" | "$recycle.bin" | "boot" | "recovery"
    );
    is_os_root || !has_second
}

fn validate_clean_path(
    path: &Path,
    label: &str,
    require_abs: bool,
    strict_ancestors: bool,
) -> Result<(), InstallerError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(InstallerError::Setup(format!(
            "rejected invalid {label} path"
        )));
    }
    if require_abs && !path.is_absolute() {
        return Err(InstallerError::Setup(format!(
            "rejected non-absolute {label} path '{}'",
            path.display()
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(InstallerError::Setup(format!(
            "rejected path traversal in {label} '{}'",
            path.display()
        )));
    }
    if strict_ancestors {
        crate::util::reject_ancestor_symlinks(path)
            .map_err(|e| InstallerError::Setup(e.to_string()))
    } else {
        crate::util::reject_if_symlink(path).map_err(|e| InstallerError::Setup(e.to_string()))
    }
}

pub(super) fn is_allowed_elevated_job_file(path: &Path, expected_prefix: &str, expected_ext: &str) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\");
    let raw_trimmed = raw.trim_end_matches('\\');
    let Some((parent_raw, fname)) = raw_trimmed.rsplit_once('\\') else {
        return false;
    };
    let fname_low = fname.to_ascii_lowercase();
    if !fname_low.starts_with(expected_prefix)
        || !fname_low.ends_with(expected_ext)
        || fname_low.len() <= expected_prefix.len() + expected_ext.len()
    {
        return false;
    }
    #[cfg(target_os = "windows")]
    if let Some(parent) = path.parent() {
        let expected_dir = LauncherConfig::default_data_dir().join("install-jobs");
        if let (Ok(p_canon), Ok(e_canon)) = (
            crate::util::canonicalize_with_tail_no_symlink(parent),
            crate::util::canonicalize_with_tail_no_symlink(&expected_dir),
        ) && p_canon
            .to_string_lossy()
            .eq_ignore_ascii_case(&e_canon.to_string_lossy())
        {
            return true;
        }
    }
    // Also permit Over-The-Shoulder UAC elevation where the caller's AppData belongs to a
    // different user profile than the elevated admin account (`<Drive>:\Users\<user>\AppData\Local\Crystal Launcher\install-jobs`).
    let norm = parent_raw.to_ascii_lowercase();
    let tail = norm.strip_prefix("\\\\?\\").unwrap_or(&norm);
    let after_drive = if tail.len() >= 3
        && tail.as_bytes()[0].is_ascii_alphabetic()
        && tail.as_bytes()[1] == b':'
        && tail.as_bytes()[2] == b'\\'
    {
        &tail[3..]
    } else {
        return false;
    };
    let segs: Vec<&str> = after_drive.split('\\').collect();
    matches!(
        segs.as_slice(),
        [
            "users",
            user,
            "appdata",
            "local",
            "crystal launcher",
            "install-jobs"
        ] if !user.is_empty() && !user.contains("..")
    )
}

/// Strictly validate `DirectInstallSpec` paths before an elevated or in-process run touches disk.
pub(super) fn validate_direct_install_spec(
    spec: &DirectInstallSpec,
    enforce_job_dir: bool,
) -> Result<(), InstallerError> {
    validate_clean_path(&spec.pol_dir, "PlayOnline target", true, enforce_job_dir)?;
    validate_clean_path(&spec.ffxi_dir, "FFXI target", true, enforce_job_dir)?;
    if is_disallowed_os_target_dir(&spec.pol_dir) || is_disallowed_os_target_dir(&spec.ffxi_dir) {
        return Err(InstallerError::Setup(
            "rejected protected OS or root target directory".into(),
        ));
    }
    if enforce_job_dir
        && (!super::direct_reg::is_allowed_acl_dir(&spec.pol_dir.to_string_lossy())
            || !super::direct_reg::is_allowed_acl_dir(&spec.ffxi_dir.to_string_lossy()))
    {
        return Err(InstallerError::Setup(
            "rejected elevated install target outside Program Files\\PlayOnline".into(),
        ));
    }
    if !spec.installer_dir.as_os_str().is_empty() {
        validate_clean_path(&spec.installer_dir, "installer source", false, enforce_job_dir)?;
    }
    if let Some(ref setup) = spec.setup_dir {
        validate_clean_path(setup, "setup source", true, enforce_job_dir)?;
    }
    if let Some(ref pfx) = spec.wine_prefix {
        validate_clean_path(pfx, "Wine prefix", true, enforce_job_dir)?;
    }
    if let Some(ref pf) = spec.progress_file {
        validate_clean_path(pf, "progress file", true, enforce_job_dir)?;
        if enforce_job_dir && !is_allowed_elevated_job_file(pf, "direct-prog-", ".json") {
            return Err(InstallerError::Setup(format!(
                "rejected elevated progress file outside Crystal Launcher\\install-jobs: {}",
                pf.display()
            )));
        }
    }
    if let Some(ref cf) = spec.cancel_file {
        validate_clean_path(cf, "cancel file", true, enforce_job_dir)?;
        if enforce_job_dir && !is_allowed_elevated_job_file(cf, "direct-cancel-", ".flag") {
            return Err(InstallerError::Setup(format!(
                "rejected elevated cancel file outside Crystal Launcher\\install-jobs: {}",
                cf.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn write_progress_step(
    progress_file: Option<&Path>,
    percent: u8,
    step: &str,
    detail: &str,
    bytes_done: u64,
    bytes_total: u64,
) {
    DirectProgressWire {
        percent,
        step: step.to_string(),
        detail: detail.to_string(),
        bytes_done,
        bytes_total,
        error: None,
        done: false,
    }
    .write_to(progress_file);
}

#[cfg(target_os = "windows")]
fn private_job_path(prefix: &str, suffix: &str) -> Result<PathBuf, InstallerError> {
    use rand::RngCore;
    let dir = LauncherConfig::default_data_dir().join("install-jobs");
    fs::create_dir_all(&dir)?;
    let mut nonce = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce);
    let hex = crate::util::hex_lower(&nonce);
    Ok(dir.join(format!("{prefix}-{hex}{suffix}")))
}

pub(super) fn region_install_subdir(region: Region) -> &'static str {
    match region {
        Region::Us => "SquareEnix",
        Region::Jp => "SQUARE",
        Region::Eu => "SquareEnixEU",
    }
}

/// Default PlayOnline + FFXI destination folders for a region.
pub(crate) fn default_direct_install_dirs(
    region: Region,
    custom_prefix_dir: Option<&str>,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>), InstallerError> {
    let subdir = region_install_subdir(region);
    #[cfg(target_os = "windows")]
    {
        let _ = custom_prefix_dir;
        let pf86 = std::env::var("ProgramFiles(x86)")
            .or_else(|_| std::env::var("ProgramFiles"))
            .unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        let base = PathBuf::from(pf86).join("PlayOnline").join(subdir);
        Ok((
            base.join("PlayOnlineViewer"),
            base.join("FINAL FANTASY XI"),
            None,
        ))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let prefix = super::resolve_linux_prefix_dir(region, custom_prefix_dir)
            .ok_or_else(|| InstallerError::Setup("could not determine Linux prefix path".into()))?;
        let drive_c =
            crate::winreg::prefix_drive_c(&prefix).unwrap_or_else(|| prefix.join("drive_c"));
        let base = drive_c
            .join("Program Files (x86)")
            .join("PlayOnline")
            .join(subdir);
        Ok((
            base.join("PlayOnlineViewer"),
            base.join("FINAL FANTASY XI"),
            Some(prefix),
        ))
    }
}

/// Locate `(PlayOnlineViewer.msi, FINAL_FANTASY_XI.msi, optional redist/Directx_Jun2010)` inside an
/// extracted official setup directory.
pub(crate) fn find_official_msis(
    setup_dir: &Path,
) -> Option<(PathBuf, PathBuf, Option<PathBuf>)> {
    let pol_msi = find_file_case_insensitive_in(
        setup_dir,
        &[
            "PlayOnline/PlayOnlineViewer.msi",
            "PlayOnline/PlayOnlineViewer_us.msi",
            "PlayOnline/PlayOnlineViewer_eu.msi",
            "PlayOnline/PlayOnlineViewer_jp.msi",
        ],
    )?;
    let ffxi_msi = find_file_case_insensitive_in(
        setup_dir,
        &[
            "FINAL_FANTASY_XI/FINAL_FANTASY_XI.msi",
            "FINAL_FANTASY_XI/us/FinalFantasyXI_us_full.msi",
            "FINAL_FANTASY_XI/eu/FinalFantasyXI_eu_full.msi",
            "FINAL_FANTASY_XI/jp/FinalFantasyXI_full.msi",
        ],
    )?;
    let dx_dir = find_dir_case_insensitive(setup_dir, &["redist", "Directx_Jun2010"]);
    Some((pol_msi, ffxi_msi, dx_dir))
}

fn find_file_case_insensitive_in(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    for rel in candidates {
        let mut cur = root.to_path_buf();
        let mut ok = true;
        for seg in rel.split('/') {
            cur = crate::util::join_case_insensitive(&cur, std::ffi::OsStr::new(seg));
            if !cur.exists() {
                ok = false;
                break;
            }
        }
        if ok && cur.is_file() {
            return Some(cur);
        }
    }
    None
}

fn find_dir_case_insensitive(root: &Path, segs: &[&str]) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for seg in segs {
        cur = crate::util::join_case_insensitive(&cur, std::ffi::OsStr::new(seg));
        if !cur.is_dir() {
            return None;
        }
    }
    Some(cur)
}

/// Entry point used by `run_official_setup` (Step 3) on both Windows and Linux.
/// Returns `Ok(Some(summary))` when direct install ran, or `Ok(None)` to fall back to legacy
/// `FFXISetup.exe` (e.g., if only an old pre-WiX installer archive without `.msi` is present).
pub(super) fn try_run_direct_official_setup(
    region: Region,
    installer_dir: &Path,
    setup_dir: Option<&Path>,
    custom_prefix_dir: Option<&str>,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<InstallJobProgress>,
) -> Result<Option<String>, InstallerError> {
    let has_extracted_msis = setup_dir.and_then(find_official_msis).is_some();
    let has_complete_fxpk = detect_fxpk_archive(installer_dir, region)
        .is_some_and(|(m, parts)| super::direct_install::fxpk_parts_complete(m.as_ref(), &parts));
    let has_legacy_rar = super::extract::find_part1_exe(installer_dir, region).is_some();
    if !has_extracted_msis && !has_complete_fxpk && has_legacy_rar {
        return Ok(None);
    }
    let stream_online = !has_extracted_msis && !has_complete_fxpk;

    let (pol_dir, ffxi_dir, wine_prefix) = default_direct_install_dirs(region, custom_prefix_dir)?;
    let resolved_setup_dir = setup_dir.filter(|_| has_extracted_msis).map(Path::to_path_buf);

    #[cfg(target_os = "windows")]
    {
        let spec_file = private_job_path("direct-spec", ".json")?;
        let prog_file = private_job_path("direct-prog", ".json")?;
        let cancel_file = private_job_path("direct-cancel", ".flag")?;
        let _ = fs::remove_file(&prog_file);
        let _ = fs::remove_file(&cancel_file);
        let spec = DirectInstallSpec {
            region,
            installer_dir: installer_dir.to_path_buf(),
            setup_dir: resolved_setup_dir,
            pol_dir,
            ffxi_dir,
            wine_prefix,
            progress_file: Some(prog_file.clone()),
            cancel_file: Some(cancel_file.clone()),
            stream_online,
        };
        let json = serde_json::to_vec_pretty(&spec)
            .map_err(|e| InstallerError::Setup(format!("failed to serialize install spec: {e}")))?;
        write_atomic(&spec_file, &json)?;

        InstallJobProgress::emit(
            tx,
            InstallJobProgress {
                region,
                stage: InstallStage::RunningSetup,
                active: true,
                percent: 2,
                step: if stream_online {
                    "Starting 1-click streaming PlayOnline & FFXI install…".into()
                } else {
                    "Starting fast direct PlayOnline & FFXI install…".into()
                },
                detail: "Approve the UAC prompt once — streams official files and patches straight to latest version.".into(),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );

        let exe = std::env::current_exe()?;
        let args = format!(
            "--direct-install {}",
            quote_win32_arg(&spec_file.to_string_lossy())
        );
        let done_flag = Arc::new(AtomicBool::new(false));
        let poll_done = Arc::clone(&done_flag);
        let poll_cancel = Arc::clone(cancel);
        let poll_cancel_file = cancel_file.clone();
        let poll_prog = prog_file.clone();
        let poll_tx = tx.clone();
        let poller = std::thread::spawn(move || {
            let mut last_seq = String::new();
            let mut wrote_cancel = false;
            while !poll_done.load(Ordering::Relaxed) {
                if !wrote_cancel && poll_cancel.load(Ordering::Relaxed) {
                    let _ = fs::write(&poll_cancel_file, b"1");
                    wrote_cancel = true;
                }
                if let Ok(raw) = fs::read_to_string(&poll_prog)
                    && raw != last_seq
                {
                    last_seq = raw.clone();
                    if let Ok(w) = serde_json::from_str::<DirectProgressWire>(&raw) {
                        InstallJobProgress::emit(
                            &poll_tx,
                            InstallJobProgress {
                                region,
                                stage: InstallStage::RunningSetup,
                                active: true,
                                percent: w.percent.min(99),
                                step: w.step,
                                detail: w.detail,
                                parts_done: 0,
                                parts_total: 1,
                                bytes_done: w.bytes_done,
                                bytes_total: w.bytes_total,
                                rescan_installs: false,
                                part_percents: Vec::new(),
                            },
                        );
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(180));
            }
        });

        let rc = crate::util::run_elevated_windows(&exe, Some(&args), None, false, true);
        done_flag.store(true, Ordering::Relaxed);
        let _ = poller.join();

        let final_wire = fs::read_to_string(&prog_file)
            .ok()
            .and_then(|s| serde_json::from_str::<DirectProgressWire>(&s).ok());
        let _ = fs::remove_file(&spec_file);
        let _ = fs::remove_file(&prog_file);
        let _ = fs::remove_file(&cancel_file);

        let code = rc.map_err(|err| {
            use windows_sys::Win32::Foundation::ERROR_CANCELLED;
            if err == ERROR_CANCELLED {
                InstallerError::Setup("Direct install cancelled at Windows UAC prompt.".into())
            } else {
                InstallerError::Setup(format!(
                    "Failed to start elevated installer (win32 error {err})"
                ))
            }
        })?;
        if cancel.load(Ordering::Relaxed) {
            return Err(InstallerError::Cancelled);
        }
        if code != 0 {
            let detail = final_wire
                .and_then(|w| w.error)
                .unwrap_or_else(|| format!("Direct installer exited with code {code}"));
            return Err(InstallerError::Setup(detail));
        }
        let summary = final_wire
            .map(|w| w.detail)
            .unwrap_or_else(|| "PlayOnline & FINAL FANTASY XI installed and patched.".into());
        Ok(Some(summary))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let spec = DirectInstallSpec {
            region,
            installer_dir: installer_dir.to_path_buf(),
            setup_dir: resolved_setup_dir,
            pol_dir,
            ffxi_dir,
            wine_prefix,
            progress_file: None,
            cancel_file: None,
            stream_online,
        };
        let summary =
            execute_direct_install_in_process(&spec, cancel, |pct, step, detail, done, total| {
                InstallJobProgress::emit(
                    tx,
                    InstallJobProgress {
                        region,
                        stage: InstallStage::RunningSetup,
                        active: true,
                        percent: pct.min(99),
                        step: step.to_string(),
                        detail: detail.to_string(),
                        parts_done: 0,
                        parts_total: 1,
                        bytes_done: done,
                        bytes_total: total,
                        rescan_installs: false,
                        part_percents: Vec::new(),
                    },
                );
            })?;
        Ok(Some(summary))
    }
}

const MAX_JOB_JSON_BYTES: u64 = 64 * 1024;

fn read_bounded_job_json(path: &Path, expected_prefix: &str) -> Result<String, String> {
    use std::io::Read;
    crate::util::reject_ancestor_symlinks(path).map_err(|e| format!("unsafe job path: {e}"))?;
    if cfg!(target_os = "windows") && !is_allowed_elevated_job_file(path, expected_prefix, ".json")
    {
        return Err(format!(
            "rejected elevated job file outside Crystal Launcher\\install-jobs: {}",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat job file: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("rejected non-regular job file: {}", path.display()));
    }
    if meta.len() > MAX_JOB_JSON_BYTES {
        return Err(format!(
            "rejected oversized job file ({} bytes > {MAX_JOB_JSON_BYTES})",
            meta.len()
        ));
    }
    let mut raw = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_JOB_JSON_BYTES + 1).read_to_end(&mut raw))
        .map_err(|e| format!("read job file: {e}"))?;
    if raw.len() as u64 > MAX_JOB_JSON_BYTES {
        return Err(format!(
            "rejected oversized job file ({} bytes > {MAX_JOB_JSON_BYTES})",
            raw.len()
        ));
    }
    String::from_utf8(raw).map_err(|e| format!("job file is not valid UTF-8: {e}"))
}

#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RepairRegSpec {
    region: Region,
    pol_dir: String,
    ffxi_dir: String,
}

/// CLI entrypoint helper invoked by `Crystal-Launcher.exe --direct-install <spec.json>`.
pub fn run_direct_install_cli_from_file(spec_path: &Path) -> Result<(), String> {
    let raw = read_bounded_job_json(spec_path, "direct-spec-")?;
    let spec: DirectInstallSpec = serde_json::from_str(raw.trim_start_matches('\u{FEFF}'))
        .map_err(|e| format!("parse spec: {e}"))?;
    validate_direct_install_spec(&spec, cfg!(target_os = "windows"))
        .map_err(|e| e.to_string())?;
    let cancel = Arc::new(AtomicBool::new(false));
    let watch_stop = Arc::new(AtomicBool::new(false));
    let watcher = spec.cancel_file.clone().map(|cf| {
        let c = Arc::clone(&cancel);
        let stop = Arc::clone(&watch_stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if cf.exists() {
                    c.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        })
    });

    let res = execute_direct_install_in_process(&spec, &cancel, |_, _, _, _, _| {});
    watch_stop.store(true, Ordering::Relaxed);
    if let Some(h) = watcher {
        let _ = h.join();
    }
    match res {
        Ok(_) => Ok(()),
        Err(err) => {
            DirectProgressWire {
                percent: 0,
                step: "Install failed".into(),
                detail: err.to_string(),
                bytes_done: 0,
                bytes_total: 0,
                error: Some(err.to_string()),
                done: true,
            }
            .write_to(spec.progress_file.as_deref());
            Err(err.to_string())
        }
    }
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn is_elevation_needed_reg_error(err: &InstallerError) -> bool {
    match err {
        InstallerError::Io(io_err) => {
            io_err.kind() == std::io::ErrorKind::PermissionDenied
                || io_err.raw_os_error() == Some(5)
        }
        InstallerError::Setup(msg) => {
            msg.contains("(win32 error 5)") || msg.contains("ERROR_ACCESS_DENIED")
        }
        _ => false,
    }
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn repair_error_sidecar_path(spec_path: &Path) -> PathBuf {
    spec_path.with_extension("err.txt")
}

#[cfg(target_os = "windows")]
pub(super) fn write_repair_error_sidecar(spec_path: &Path, msg: &str) {
    write_repair_error_sidecar_checked(spec_path, msg, true);
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn write_repair_error_sidecar_checked(
    spec_path: &Path,
    msg: &str,
    enforce_job_dir: bool,
) {
    let err_path = repair_error_sidecar_path(spec_path);
    if crate::util::reject_ancestor_symlinks(&err_path).is_err() {
        return;
    }
    if enforce_job_dir && !is_allowed_elevated_job_file(&err_path, "repair-reg-", ".err.txt") {
        return;
    }
    let _ = write_atomic(&err_path, msg.as_bytes());
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn read_repair_error_sidecar(err_path: &Path) -> Option<String> {
    use std::io::Read;
    crate::util::reject_ancestor_symlinks(err_path).ok()?;
    let meta = fs::symlink_metadata(err_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_JOB_JSON_BYTES {
        return None;
    }
    let mut raw = Vec::new();
    fs::File::open(err_path)
        .ok()?
        .take(MAX_JOB_JSON_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_JOB_JSON_BYTES {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// CLI entrypoint helper invoked by `Crystal-Launcher.exe --apply-install-reg <repair-spec.json>` on Windows.
/// Rebuilds the deterministic PlayOnline/FFXI repair plan in-process rather than trusting arbitrary
/// serialized registry entries across the UAC boundary.
#[cfg(target_os = "windows")]
pub fn run_apply_install_reg_cli_from_file(plan_path: &Path) -> Result<(), String> {
    let raw = read_bounded_job_json(plan_path, "repair-reg-")?;
    let res = (|| -> Result<(), String> {
        let spec: RepairRegSpec = serde_json::from_str(raw.trim_start_matches('\u{FEFF}'))
            .map_err(|e| format!("parse repair spec: {e}"))?;
        let pol_path = Path::new(&spec.pol_dir);
        let ffxi_path = Path::new(&spec.ffxi_dir);
        validate_clean_path(pol_path, "PlayOnline target", true, true)
            .map_err(|e| e.to_string())?;
        validate_clean_path(ffxi_path, "FFXI target", true, true).map_err(|e| e.to_string())?;
        if is_disallowed_os_target_dir(pol_path) || is_disallowed_os_target_dir(ffxi_path) {
            return Err("rejected protected OS or root target directory".into());
        }
        let install = Installation {
            id: "repair".into(),
            name: format!("Retail {}", spec.region.label()),
            region: spec.region,
            pol_dir: spec.pol_dir,
            ffxi_dir: spec.ffxi_dir,
            patch_locked: false,
            wrapper: crystal_ipc::GraphicsWrapper::Native,
            wine_prefix: None,
            proton_path: None,
        };
        let plan = build_repair_registration_plan(&install);
        super::direct_reg::apply_registration_plan_windows(&plan).map_err(|e| e.to_string())
    })();
    if let Err(ref msg) = res {
        write_repair_error_sidecar(plan_path, msg);
    }
    res
}

/// Repair PlayOnline & FFXI system registration (32-bit HKLM, COM CLSIDs, ProgIDs, TypeLibs,
/// DirectPlay, and DirectX check) for an existing installation without touching user settings.
pub fn repair_installation_registration(install: &Installation) -> Result<(), InstallerError> {
    let plan = build_repair_registration_plan(install);
    #[cfg(target_os = "windows")]
    {
        match super::direct_reg::apply_registration_plan_windows(&plan) {
            Ok(()) => return Ok(()),
            Err(err) if !is_elevation_needed_reg_error(&err) => return Err(err),
            Err(_) => {}
        }
        let spec_file = private_job_path("repair-reg", ".json")?;
        let err_file = repair_error_sidecar_path(&spec_file);
        let _ = fs::remove_file(&err_file);
        let spec = RepairRegSpec {
            region: install.region,
            pol_dir: install.pol_dir.clone(),
            ffxi_dir: install.ffxi_dir.clone(),
        };
        let json = serde_json::to_vec_pretty(&spec)
            .map_err(|e| InstallerError::Setup(format!("serialize repair spec: {e}")))?;
        write_atomic(&spec_file, &json)?;
        let exe = std::env::current_exe()?;
        let args = format!(
            "--apply-install-reg {}",
            quote_win32_arg(&spec_file.to_string_lossy())
        );
        let rc = crate::util::run_elevated_windows(&exe, Some(&args), None, false, true);
        let sidecar_err = read_repair_error_sidecar(&err_file);
        let _ = fs::remove_file(&spec_file);
        let _ = fs::remove_file(&err_file);
        match rc {
            Ok(0) => Ok(()),
            Ok(code) => Err(InstallerError::Setup(sidecar_err.unwrap_or_else(|| {
                format!("System registration repair exited with code {code}")
            }))),
            Err(err) => {
                use windows_sys::Win32::Foundation::ERROR_CANCELLED;
                if err == ERROR_CANCELLED {
                    Err(InstallerError::Setup(
                        "System registration repair cancelled at Windows UAC prompt.".into(),
                    ))
                } else {
                    Err(InstallerError::Setup(format!(
                        "System registration repair elevation failed (win32 error {err})"
                    )))
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let prefix = crate::runner::resolve_install_wine_prefix(install).ok_or_else(|| {
            InstallerError::Setup(
                "could not resolve a Wine/Proton prefix for this installation".into(),
            )
        })?;
        super::direct_reg::apply_registration_plan_linux(
            &plan,
            &prefix,
            install.proton_path.as_deref(),
        )
    }
}
