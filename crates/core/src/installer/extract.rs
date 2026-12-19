//! Official FFXI multi-volume SFX archive extraction and native/Wine/Proton `FFXISetup.exe` runner.

use super::fxpk_tar::{detect_fxpk_archive, extract_fxpk_official_installer};
#[cfg(not(windows))]
use super::resolve_linux_prefix_dir;
use super::{
    find_setup_exe, find_setup_exe_for_region, has_valid_pe32_header,
    pe_has_authenticode_cert_table, resolve_installer_dir, spawn_pipe_drainer, InstallJobProgress,
    InstallStage, InstallerError,
};
use crate::util::{find_on_path, format_bytes, reject_if_symlink, reject_symlinks_in_tree};
use crystal_ipc::Region;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub fn run_extract_official_installer(
    region: Region,
    custom_installer_dir: Option<&str>,
    custom_prefix_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<PathBuf, InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    let extract_dir = dir.join("extracted");
    reject_if_symlink(&extract_dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
    std::fs::create_dir_all(&extract_dir)?;

    if let Some((manifest, fxpk_parts)) = detect_fxpk_archive(&dir, region) {
        let setup_exe = extract_fxpk_official_installer(
            region,
            &dir,
            &extract_dir,
            manifest.as_ref(),
            &fxpk_parts,
            &cancel,
            &tx,
        )?;
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Completed,
                active: false,
                percent: 100,
                step: "Extraction complete".into(),
                detail: format!(
                    "Ready: {} — proceed to Step 3 (Run setup)",
                    setup_exe.display()
                ),
                parts_done: fxpk_parts.len(),
                parts_total: fxpk_parts.len(),
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        return Ok(setup_exe);
    }

    let part1 = find_part1_exe(&dir, region)
        .ok_or_else(|| InstallerError::MissingArchive(dir.display().to_string()))?;
    reject_if_symlink(&part1).map_err(|e| InstallerError::Extract(e.to_string()))?;
    if !pe_has_authenticode_cert_table(&part1) {
        return Err(InstallerError::Extract(format!(
            "{} is not a valid signed Square Enix installer archive — re-download Step 1",
            part1.display()
        )));
    }
    #[cfg(target_os = "windows")]
    let _part1_lock = {
        let lock = crate::util::open_locked_share_read(&part1)?;
        crate::util::verify_authenticode(&part1, false).map_err(InstallerError::Extract)?;
        lock
    };

    let region_extract_dir = extract_dir.join(format!("FFXIFullSetup_{}", region.label()));
    reject_if_symlink(&region_extract_dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
    std::fs::create_dir_all(&region_extract_dir)?;

    let candidates =
        build_extractor_candidates(region, &part1, &dir, &region_extract_dir, custom_prefix_dir);
    if candidates.is_empty() {
        return Err(InstallerError::Extract(
            "no archive extractor (unrar, unar, 7z) or Wine/Proton runner found on PATH".into(),
        ));
    }

    let legacy_prefix = format!(
        "ffxifullsetup_{}",
        super::fxpk_tar::region_path_seg(region)
    );
    let archive_bytes: u64 = std::fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            (name.starts_with(&legacy_prefix)
                && (name.ends_with(".exe") || name.ends_with(".rar")))
            .then(|| e.metadata().ok().map(|m| m.len()))
            .flatten()
        })
        .sum::<u64>()
        .max(1);

    let mut failures: Vec<String> = Vec::new();
    let mut tick_pct = 5u8;

    for candidate in candidates {
        if cancel.load(Ordering::Acquire) {
            emit_cancelled(region, &tx, 0, 1);
            return Err(InstallerError::Cancelled);
        }

        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Extracting,
                active: true,
                percent: tick_pct,
                step: format!(
                    "Extracting {} via {}…",
                    part1.file_name().unwrap_or_default().to_string_lossy(),
                    candidate.label
                ),
                detail: format!("Target folder: {}", region_extract_dir.display()),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: archive_bytes,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );

        match run_extractor_candidate(
            candidate,
            region,
            &region_extract_dir,
            archive_bytes,
            &cancel,
            &tx,
            &mut tick_pct,
        ) {
            Ok(()) => {
                if let Err(sym_err) = reject_symlinks_in_tree(&region_extract_dir) {
                    let _ = std::fs::remove_dir_all(&region_extract_dir);
                    return Err(InstallerError::Extract(sym_err.to_string()));
                }
                if let Some(setup_exe) = find_setup_exe(&region_extract_dir) {
                    InstallJobProgress::emit(
                        &tx,
                        InstallJobProgress {
                            region,
                            stage: InstallStage::Completed,
                            active: false,
                            percent: 100,
                            step: "Extraction complete".into(),
                            detail: format!(
                                "Ready: {} — proceed to Step 3 (Run setup)",
                                setup_exe.display()
                            ),
                            parts_done: 1,
                            parts_total: 1,
                            bytes_done: 0,
                            bytes_total: 0,
                            rescan_installs: false,
                            part_percents: Vec::new(),
                        },
                    );
                    return Ok(setup_exe);
                }
                failures.push(
                    "extractor finished without producing FFXISetup.exe (likely unpacked PE stub only)"
                        .into(),
                );
            }
            Err(InstallerError::Cancelled) => {
                emit_cancelled(region, &tx, 0, 1);
                return Err(InstallerError::Cancelled);
            }
            Err(err) => failures.push(err.to_string()),
        }
    }

    let summary = failures.join(" | ");
    #[cfg(not(target_os = "windows"))]
    let hint = if find_on_path("unrar").is_none() {
        " — install `unrar` (e.g. `sudo pacman -S unrar`) for fastest native extraction"
    } else {
        ""
    };
    #[cfg(target_os = "windows")]
    let hint = "";

    Err(InstallerError::Extract(format!("{summary}{hint}")))
}

struct ExtractorCandidate {
    label: &'static str,
    cmd: std::process::Command,
}

fn dir_size_bytes(root: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        } else if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        }
    }
    total
}

fn run_extractor_candidate(
    mut candidate: ExtractorCandidate,
    region: Region,
    extract_dir: &Path,
    archive_bytes: u64,
    cancel: &AtomicBool,
    tx: &Sender<InstallJobProgress>,
    tick_pct: &mut u8,
) -> Result<(), InstallerError> {
    use std::process::Stdio;

    candidate
        .cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = candidate
        .cmd
        .spawn()
        .map_err(|e| InstallerError::Extract(format!("{}: {e}", candidate.label)))?;

    let tail_out: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));
    let tail_err: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));
    let push_tail = |sink: &Arc<Mutex<VecDeque<String>>>, line: &str| {
        if let Ok(mut q) = sink.lock() {
            if q.len() >= 8 {
                q.pop_front();
            }
            q.push_back(line.chars().take(180).collect());
        }
    };
    let out_sink = Arc::clone(&tail_out);
    spawn_pipe_drainer(child.stdout.take(), move |line| push_tail(&out_sink, line));
    let err_sink = Arc::clone(&tail_err);
    spawn_pipe_drainer(child.stderr.take(), move |line| push_tail(&err_sink, line));

    let status = loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let unpacked = dir_size_bytes(extract_dir);
        let pct = if unpacked > 0 {
            ((unpacked.saturating_mul(100)) / archive_bytes).clamp(5, 98) as u8
        } else {
            *tick_pct = (*tick_pct + 2).min(92);
            *tick_pct
        };
        *tick_pct = (*tick_pct).max(pct);
        let detail = if unpacked > 0 {
            format!(
                "{} / {} unpacked to {}",
                format_bytes(unpacked),
                format_bytes(archive_bytes),
                extract_dir.display()
            )
        } else {
            extract_dir.display().to_string()
        };
        InstallJobProgress::emit(
            tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Extracting,
                active: true,
                percent: pct,
                step: format!("Unpacking archive via {}…", candidate.label),
                detail,
                parts_done: 0,
                parts_total: 1,
                bytes_done: unpacked,
                bytes_total: archive_bytes,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        std::thread::sleep(Duration::from_millis(350));
    };

    std::thread::sleep(Duration::from_millis(80));
    if status.success() {
        return Ok(());
    }

    let detail = tail_err
        .lock()
        .ok()
        .and_then(|q| q.back().cloned())
        .or_else(|| tail_out.lock().ok().and_then(|q| q.back().cloned()))
        .unwrap_or_else(|| format!("exited with {status}"));
    Err(InstallerError::Extract(format!(
        "{} ({status}): {detail}",
        candidate.label
    )))
}

/// Step 3: Launch official `FFXISetup.exe` (natively on Windows with UAC elevation via
/// `ShellExecuteExW`, or inside a DXVK-ready Proton/Wine prefix on Linux) and trigger automatic
/// installation discovery upon completion.
///
/// If all archive parts are already downloaded (`part1.exe` present) but not yet extracted,
/// automatically runs Step 2 (`run_extract_official_installer`) first so Step 3 never dead-ends.
pub fn run_official_setup(
    region: Region,
    custom_installer_dir: Option<&str>,
    custom_prefix_dir: Option<&str>,
    cancel: Arc<AtomicBool>,
    tx: Sender<InstallJobProgress>,
) -> Result<(), InstallerError> {
    let dir = resolve_installer_dir(region, custom_installer_dir);
    let existing_setup_dir = find_setup_exe_for_region(&dir, region)
        .and_then(|p| p.parent().map(Path::to_path_buf));

    // Fast clean-room direct MSI + parallel LZX:21 CAB + concurrent POLP installer.
    // Bypasses `FFXISetup.exe` / `msiexec.exe` on both Windows and Linux/Proton while using
    // 100% official Square Enix endpoints.
    if let Some(summary) = super::direct_install::try_run_direct_official_setup(
        region,
        &dir,
        existing_setup_dir.as_deref(),
        custom_prefix_dir,
        &cancel,
        &tx,
    )? {
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Completed,
                active: false,
                percent: 100,
                step: "Official setup & patch completed".into(),
                detail: summary,
                parts_done: 1,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: true,
                part_percents: Vec::new(),
            },
        );
        return Ok(());
    }

    let setup_exe = if let Some(found) = find_setup_exe_for_region(&dir, region) {
        found
    } else if find_part1_exe(&dir, region).is_some() || detect_fxpk_archive(&dir, region).is_some()
    {
        run_extract_official_installer(
            region,
            custom_installer_dir,
            custom_prefix_dir,
            Arc::clone(&cancel),
            tx.clone(),
        )?
    } else {
        return Err(InstallerError::MissingSetupExe(dir.display().to_string()));
    };
    reject_if_symlink(&setup_exe).map_err(|e| InstallerError::Setup(e.to_string()))?;
    if !has_valid_pe32_header(&setup_exe) {
        return Err(InstallerError::Setup(format!(
            "Refused invalid 32-bit PE setup executable at {}",
            setup_exe.display()
        )));
    }
    let setup_dir = setup_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.clone());

    #[cfg(target_os = "windows")]
    let summary = {
        let _ = custom_prefix_dir;
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::RunningSetup,
                active: true,
                percent: 60,
                step: "Official PlayOnline & FFXI setup running…".into(),
                detail: "Approve the UAC prompt, then select PlayOnline Viewer and FINAL FANTASY XI."
                    .into(),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        let code = run_elevated_windows_setup(&setup_exe, &setup_dir)?;
        if code == 0 {
            "Setup finished — scanning installed PlayOnline & FFXI paths…".to_string()
        } else {
            format!("Setup exited (code {code}) — scanning for detected files…")
        }
    };

    #[cfg(not(target_os = "windows"))]
    let summary = {
        let prefix = resolve_linux_prefix_dir(region, custom_prefix_dir)
            .ok_or_else(|| InstallerError::Setup("could not determine Linux prefix path".into()))?;
        std::fs::create_dir_all(&prefix)?;
        let mut cmd = crate::runner::build_linux_compat_command(
            &setup_exe,
            Some(&prefix),
            None,
            crystal_ipc::GraphicsWrapper::DxvkD3d8,
            false,
        )
        .map_err(|e| InstallerError::Setup(e.to_string()))?;
        cmd.current_dir(&setup_dir);
        let mut child = cmd
            .spawn()
            .map_err(|e| InstallerError::Setup(e.to_string()))?;
        InstallJobProgress::emit(
            &tx,
            InstallJobProgress {
                region,
                stage: InstallStage::RunningSetup,
                active: true,
                percent: 60,
                step: "Official PlayOnline & FFXI setup running…".into(),
                detail: format!(
                    "Running FFXISetup.exe inside DXVK prefix {}…",
                    prefix.display()
                ),
                parts_done: 0,
                parts_total: 1,
                bytes_done: 0,
                bytes_total: 0,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
        let status = wait_child_cancellable(&mut child, &cancel)?;
        if status.success() {
            "Setup finished — scanning installed PlayOnline & FFXI paths…".to_string()
        } else {
            format!("Setup exited ({status}) — scanning for detected files…")
        }
    };

    InstallJobProgress::emit(
        &tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Completed,
            active: false,
            percent: 100,
            step: "Official setup completed".into(),
            detail: summary,
            parts_done: 1,
            parts_total: 1,
            bytes_done: 0,
            bytes_total: 0,
            rescan_installs: true,
            part_percents: Vec::new(),
        },
    );

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub(super) fn wait_child_cancellable(
    child: &mut std::process::Child,
    cancel: &AtomicBool,
) -> Result<std::process::ExitStatus, InstallerError> {
    loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// Validate `exe` before UAC elevation: reject any ancestor symlink/reparse point and require a
/// signed PE32 Authenticode certificate table on `exe` itself (never substituting a sibling archive).
#[cfg(any(target_os = "windows", test))]
pub(super) fn verify_setup_exe_pre_elevation(exe: &Path) -> Result<(), InstallerError> {
    crate::util::reject_ancestor_symlinks(exe).map_err(|e| InstallerError::Setup(e.to_string()))?;
    if !pe_has_authenticode_cert_table(exe) {
        return Err(InstallerError::Setup(format!(
            "Refused unsigned or invalid setup executable '{}'; a verified Authenticode signature on FFXISetup.exe itself is required.",
            exe.display()
        )));
    }
    Ok(())
}

/// Launch a UAC-requiring Windows installer (`FFXISetup.exe` has `level="requireAdministrator"`)
/// via `ShellExecuteExW("runas")` and wait for the elevated setup process to exit.
#[cfg(target_os = "windows")]
fn run_elevated_windows_setup(exe: &Path, work_dir: &Path) -> Result<u32, InstallerError> {
    use windows_sys::Win32::Foundation::ERROR_CANCELLED;

    // Reject ancestor symlinks/junctions and hold a share-read-only lock across Authenticode
    // verification and elevation handoff so `exe` cannot be swapped or retargeted.
    verify_setup_exe_pre_elevation(exe)?;
    let _setup_lock = crate::util::open_locked_share_read(exe)?;
    crate::util::reject_ancestor_symlinks(exe).map_err(|e| InstallerError::Setup(e.to_string()))?;
    crate::util::verify_authenticode(exe, false).map_err(InstallerError::Setup)?;

    crate::util::run_elevated_windows(exe, None, Some(work_dir), true, true).map_err(|err| {
        if err == ERROR_CANCELLED {
            InstallerError::Setup("Setup cancelled at Windows UAC prompt.".into())
        } else {
            InstallerError::Setup(format!("ShellExecuteExW failed (win32 error {err})"))
        }
    })
}

pub(super) fn find_part1_exe(dir: &Path, region: Region) -> Option<PathBuf> {
    let expected_prefix = format!(
        "ffxifullsetup_{}",
        super::fxpk_tar::region_path_seg(region)
    );
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with(&expected_prefix)
                && lower.contains("part1")
                && lower.ends_with(".exe")
            {
                return Some(p);
            }
        }
    }
    None
}

fn build_extractor_candidates(
    region: Region,
    part1: &Path,
    archive_dir: &Path,
    extract_dir: &Path,
    custom_prefix_dir: Option<&str>,
) -> Vec<ExtractorCandidate> {
    use std::process::Command;

    let mut out = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(unrar) = find_on_path("unrar") {
            let mut dest = extract_dir.to_string_lossy().into_owned();
            if !dest.ends_with('/') {
                dest.push('/');
            }
            let mut cmd = Command::new(unrar);
            cmd.args(["x", "-o+", "-y"])
                .arg(part1)
                .arg(dest)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "unrar",
                cmd,
            });
        }
        if let Some(unar) = find_on_path("unar") {
            let mut cmd = Command::new(unar);
            cmd.args(["-f", "-o"])
                .arg(extract_dir)
                .arg(part1)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate { label: "unar", cmd });
        }
        for sevenz in ["7z", "7zz"] {
            if let Some(bin) = find_on_path(sevenz) {
                let mut cmd_rar = Command::new(&bin);
                cmd_rar
                    .args(["x", "-y", "-trar", &format!("-o{}", extract_dir.display())])
                    .arg(part1)
                    .current_dir(archive_dir);
                out.push(ExtractorCandidate {
                    label: "7z (rar)",
                    cmd: cmd_rar,
                });

                let mut cmd_auto = Command::new(bin);
                cmd_auto
                    .args(["x", "-y", &format!("-o{}", extract_dir.display())])
                    .arg(part1)
                    .current_dir(archive_dir);
                out.push(ExtractorCandidate {
                    label: "7z",
                    cmd: cmd_auto,
                });
                break;
            }
        }
        let prefix = resolve_linux_prefix_dir(region, custom_prefix_dir);
        if let Some(ref pfx) = prefix {
            let _ = std::fs::create_dir_all(pfx);
        }
        if let Ok(mut cmd) = crate::runner::build_linux_compat_command(
            part1,
            prefix.as_deref(),
            None,
            crystal_ipc::GraphicsWrapper::Native,
            false,
        ) {
            let pfx_str = prefix.as_deref().map(|p| p.to_string_lossy());
            let wine_dest = crate::runner::linux_path_to_wine(
                &extract_dir.to_string_lossy(),
                pfx_str.as_deref(),
            );
            cmd.args(["-s", "-y", &format!("-d{wine_dest}")])
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "Proton/Wine SFX",
                cmd,
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let _ = (region, custom_prefix_dir);
        let unrar_bin = find_on_path("UnRAR.exe").or_else(|| {
            [
                r"C:\Program Files\WinRAR\UnRAR.exe",
                r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        });
        if let Some(unrar) = unrar_bin {
            let mut dest = extract_dir.to_string_lossy().into_owned();
            if !dest.ends_with('\\') {
                dest.push('\\');
            }
            let mut cmd = Command::new(unrar);
            cmd.creation_flags(CREATE_NO_WINDOW)
                .args(["x", "-o+", "-y"])
                .arg(part1)
                .arg(dest)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "UnRAR",
                cmd,
            });
        }
        let sevenz_bin = ["7z.exe", "7zz.exe"]
            .into_iter()
            .find_map(find_on_path)
            .or_else(|| {
                [
                    r"C:\Program Files\7-Zip\7z.exe",
                    r"C:\Program Files (x86)\7-Zip\7z.exe",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
            });
        if let Some(bin) = sevenz_bin {
            let mut cmd_rar = Command::new(&bin);
            cmd_rar
                .creation_flags(CREATE_NO_WINDOW)
                .args(["x", "-y", "-trar", &format!("-o{}", extract_dir.display())])
                .arg(part1)
                .current_dir(archive_dir);
            out.push(ExtractorCandidate {
                label: "7z (rar)",
                cmd: cmd_rar,
            });
        }
        let mut sfx = Command::new(part1);
        sfx.creation_flags(CREATE_NO_WINDOW)
            .args(["-s", "-y", &format!("-d{}", extract_dir.display())])
            .current_dir(archive_dir);
        out.push(ExtractorCandidate {
            label: "WinRAR SFX",
            cmd: sfx,
        });
    }

    out
}

pub(super) fn emit_cancelled(region: Region, tx: &Sender<InstallJobProgress>, done: usize, total: usize) {
    InstallJobProgress::emit(
        tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Cancelled,
            active: false,
            percent: 0,
            step: "Cancelled".into(),
            detail: "Partial files kept so you can resume anytime.".into(),
            parts_done: done,
            parts_total: total,
            bytes_done: 0,
            bytes_total: 0,
            rescan_installs: false,
            part_percents: Vec::new(),
        },
    );
}

