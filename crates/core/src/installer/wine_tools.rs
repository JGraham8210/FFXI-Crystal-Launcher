//! Linux Wine/Proton `.NET 4.8` & `winetricks` prerequisites and Windower 4 bootstrapper.

use super::{
    find_named_file_depth, has_valid_pe32_header, spawn_pipe_drainer, InstallerError,
    ToolInstallProgress,
};
use crate::util::reject_if_symlink;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn prefix_has_dotnet48(wine_prefix: Option<&str>) -> bool {
    #[cfg(target_os = "windows")]
    {
        let _ = wine_prefix;
        true
    }
    #[cfg(not(target_os = "windows"))]
    {
        let Some(raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let Some(drive_c) = crate::winreg::prefix_drive_c(Path::new(raw)) else {
            return false;
        };
        drive_c
            .join("windows/Microsoft.NET/Framework/v4.0.30319/System.Net.Http.dll")
            .is_file()
    }
}

/// Return the subset of Windower 4 Linux runtime verbs (`dotnet48`, `gdiplus`, `corefonts`) that
/// are not yet installed in `wine_prefix`. Filtering out already-installed verbs is also required
/// by `umu-run winetricks`, which exits non-zero if a verb already appears in `winetricks.log`.
pub fn prefix_missing_windower_linux_verbs(wine_prefix: &Path) -> Vec<&'static str> {
    let mut installed: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut log_candidates = vec![
        wine_prefix.join("winetricks.log"),
        wine_prefix.join("pfx").join("winetricks.log"),
    ];
    if wine_prefix.file_name().is_some_and(|n| n == "pfx")
        && let Some(parent) = wine_prefix.parent()
    {
        log_candidates.push(parent.join("winetricks.log"));
    }
    for log_path in log_candidates {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            for line in text.lines() {
                let clean = line.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    installed.insert(clean);
                }
            }
        }
    }
    if prefix_has_dotnet48(wine_prefix.to_str()) {
        installed.insert("dotnet48".into());
    }

    ["dotnet48", "gdiplus", "corefonts"]
        .into_iter()
        .filter(|v| !installed.contains(*v))
        .collect()
}

/// Ensure FFXI's `Documents/My Games/FINAL FANTASY XI/ffxiuser/{allowed,prohibited}.txt` and
/// `screenshots/` directories exist inside a Linux Wine/Proton prefix.
#[cfg(not(target_os = "windows"))]
fn ensure_linux_ffxi_my_games_files(wine_prefix: &Path) {
    let Some(drive_c) = crate::winreg::prefix_drive_c(wine_prefix) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(drive_c.join("users")) else {
        return;
    };
    for entry in entries.flatten() {
        let user_dir = entry.path();
        if !user_dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if matches!(name.as_str(), "public" | "default" | "default user") {
            continue;
        }
        let base = user_dir.join("Documents/My Games/FINAL FANTASY XI");
        let ffxiuser = base.join("ffxiuser");
        let _ = std::fs::create_dir_all(&ffxiuser);
        let _ = std::fs::create_dir_all(base.join("screenshots"));
        for file in ["allowed.txt", "prohibited.txt"] {
            let p = ffxiuser.join(file);
            if !p.exists() {
                let _ = std::fs::write(&p, b"");
            }
        }
    }
}

/// Install the Linux Windower 4 runtime prerequisites (`dotnet48`, `gdiplus`, `corefonts`) into
/// `wine_prefix` using `umu-run winetricks` (for GE-Proton/UMU-Proton) or system `winetricks`.
pub fn run_install_windower_linux_deps(
    wine_prefix: &Path,
    proton_path: Option<&str>,
    existing_prefix_active: bool,
    cancel: Arc<AtomicBool>,
    logs: crate::logging::LogRing,
    tx: Sender<ToolInstallProgress>,
) -> Result<(), InstallerError> {
    #[cfg(target_os = "windows")]
    {
        let _ = (wine_prefix, proton_path, existing_prefix_active, cancel, logs, tx);
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        use crate::runner::LinuxCompatRunner;
        use std::process::{Command, Stdio};

        ensure_linux_ffxi_my_games_files(wine_prefix);
        let missing = prefix_missing_windower_linux_verbs(wine_prefix);
        if missing.is_empty() {
            let _ = tx.send(ToolInstallProgress {
                tool_name: "Windower 4",
                active: false,
                succeeded: true,
                percent: 100,
                step: "Linux Windower deps already installed".into(),
                detail: ".NET 4.8, gdiplus, and corefonts are already present — click 'Run Windower updater'.".into(),
                installed_dll: None,
                rescan_tools: true,
            });
            return Ok(());
        }

        let runner = crate::runner::detect_linux_runner(proton_path)
            .ok_or_else(|| InstallerError::Setup("No Wine/Proton/umu-run runner found on PATH".into()))?;
        let sys_winetricks = crate::util::find_on_path("winetricks");
        let require_winetricks = || -> Result<&Path, InstallerError> {
            sys_winetricks.as_deref().ok_or_else(|| {
                InstallerError::Setup(
                    "winetricks not found on PATH (install `winetricks`, e.g. `sudo pacman -S winetricks`)"
                        .into(),
                )
            })
        };

        let direct_pfx = resolve_winetricks_prefix_dir(
            wine_prefix,
            matches!(runner, LinuxCompatRunner::Proton { .. }),
        );

        let total = missing.len();
        let mut non_fatal_warnings: Vec<String> = Vec::new();

        for (idx, verb) in missing.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                return Err(InstallerError::Cancelled);
            }
            let base_pct = ((idx * 85) / total).clamp(5, 85) as u8;
            let step_label = format!("Installing {verb} ({}/{total})…", idx + 1);
            logs.info(
                "tools::winetricks",
                format!("Running winetricks verb '{verb}' in {}", wine_prefix.display()),
            );
            let _ = tx.send(ToolInstallProgress {
                tool_name: "Windower 4",
                active: true,
                succeeded: false,
                percent: base_pct,
                step: step_label.clone(),
                detail: if *verb == "dotnet48" {
                    "Installing Microsoft .NET Framework 4.8 (this can take 2–4 minutes)…".into()
                } else {
                    format!("Installing {verb} into Wine prefix…")
                },
                installed_dll: None,
                rescan_tools: false,
            });

            let mut cmd = match &runner {
                LinuxCompatRunner::UmuRun {
                    umu_bin,
                    proton_path: detected_proton,
                } if detected_proton
                    .as_ref()
                    .is_some_and(|p| p.join("protonfixes").is_dir()) =>
                {
                    build_umu_winetricks_cmd(
                        umu_bin,
                        wine_prefix,
                        detected_proton.as_deref(),
                        existing_prefix_active,
                        verb,
                    )
                }
                LinuxCompatRunner::UmuRun {
                    proton_path: Some(proton_dir),
                    ..
                } => build_direct_proton_winetricks_cmd(
                    require_winetricks()?,
                    &direct_pfx,
                    proton_dir,
                    verb,
                ),
                LinuxCompatRunner::Proton { proton_script } => build_direct_proton_winetricks_cmd(
                    require_winetricks()?,
                    &direct_pfx,
                    proton_script.parent().unwrap_or_else(|| Path::new(".")),
                    verb,
                ),
                LinuxCompatRunner::Wine { wine_bin } => {
                    let mut c = Command::new(require_winetricks()?);
                    c.env("WINEPREFIX", &direct_pfx)
                        .env("WINE", wine_bin)
                        .args(["-q", *verb]);
                    c
                }
                LinuxCompatRunner::UmuRun { proton_path: None, .. } => {
                    let mut c = Command::new(require_winetricks()?);
                    c.env("WINEPREFIX", &direct_pfx).args(["-q", *verb]);
                    c
                }
            };

            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd
                .spawn()
                .map_err(|e| InstallerError::Setup(format!("winetricks {verb}: {e}")))?;

            let last_line: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
            let handle_line = |sink: &Arc<Mutex<String>>,
                               log_ring: &crate::logging::LogRing,
                               verb_name: &'static str,
                               clean: &str| {
                let lower = clean.to_ascii_lowercase();
                if lower.contains("fixme:") {
                    return;
                }
                let short: String = clean.chars().take(180).collect();
                if let Ok(mut s) = sink.lock() {
                    *s = short.clone();
                }
                if [
                    "executing",
                    "downloading",
                    "using winetricks",
                    "error",
                    "failed",
                    "warning",
                    "installing",
                    "sha256",
                ]
                .iter()
                .any(|kw| lower.contains(kw))
                {
                    log_ring.info(format!("tools::{verb_name}"), short);
                }
            };
            let (s1, l1, v1) = (Arc::clone(&last_line), logs.clone(), *verb);
            spawn_pipe_drainer(child.stdout.take(), move |line| handle_line(&s1, &l1, v1, line));
            let (s2, l2, v2) = (Arc::clone(&last_line), logs.clone(), *verb);
            spawn_pipe_drainer(child.stderr.take(), move |line| handle_line(&s2, &l2, v2, line));

            let mut tick_pct = base_pct;
            let mut last_ui_emit = Instant::now();
            let status = loop {
                if cancel.load(Ordering::Acquire) {
                    let _ = child.kill();
                    let _ = child.wait();
                    logs.warn("tools::winetricks", format!("Cancelled winetricks {verb}"));
                    return Err(InstallerError::Cancelled);
                }
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if last_ui_emit.elapsed() >= Duration::from_secs(1) {
                    let max_for_step = (((idx + 1) * 85) / total).min(92) as u8;
                    if tick_pct < max_for_step {
                        tick_pct = tick_pct.saturating_add(1);
                    }
                    let detail = last_line
                        .lock()
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.clone())
                        .unwrap_or_else(|| format!("Installing {verb} into Wine prefix…"));
                    let _ = tx.send(ToolInstallProgress {
                        tool_name: "Windower 4",
                        active: true,
                        succeeded: false,
                        percent: tick_pct,
                        step: step_label.clone(),
                        detail,
                        installed_dll: None,
                        rescan_tools: false,
                    });
                    last_ui_emit = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(200));
            };

            std::thread::sleep(Duration::from_millis(120));
            if !status.success() {
                let tail = last_line
                    .lock()
                    .ok()
                    .map(|s| s.clone())
                    .unwrap_or_default();
                let msg = if tail.is_empty() {
                    format!("winetricks {verb} exited with {status}")
                } else {
                    format!("winetricks {verb} ({status}): {tail}")
                };
                if *verb == "dotnet48" && prefix_has_dotnet48(wine_prefix.to_str()) {
                    logs.warn(
                        "tools::winetricks",
                        format!("{msg} (but .NET 4.8 DLLs are present — continuing)"),
                    );
                } else if *verb == "corefonts" {
                    logs.warn("tools::winetricks", format!("{msg} (non-fatal font warning)"));
                    non_fatal_warnings.push(format!("{verb} skipped"));
                } else {
                    return Err(InstallerError::Setup(msg));
                }
            }
        }

        let dotnet_ok = prefix_has_dotnet48(wine_prefix.to_str());
        let (succeeded, step, detail) = if dotnet_ok {
            let warn_suffix = if non_fatal_warnings.is_empty() {
                String::new()
            } else {
                format!(" ({})", non_fatal_warnings.join(", "))
            };
            (
                true,
                "Linux Windower deps ready".into(),
                format!(
                    ".NET 4.8 installed in prefix{warn_suffix} — click 'Run Windower updater' now."
                ),
            )
        } else {
            (
                false,
                ".NET 4.8 was not detected after winetricks".into(),
                format!(
                    "Check Logs tab for details, or run `WINEPREFIX={} winetricks -q dotnet48 gdiplus corefonts`.",
                    direct_pfx.display()
                ),
            )
        };

        let _ = tx.send(ToolInstallProgress {
            tool_name: "Windower 4",
            active: false,
            succeeded,
            percent: if succeeded { 100 } else { 0 },
            step,
            detail,
            installed_dll: None,
            rescan_tools: true,
        });
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn build_umu_winetricks_cmd(
    umu_bin: &Path,
    wine_prefix: &Path,
    detected_proton: Option<&Path>,
    existing_prefix_active: bool,
    verb: &str,
) -> std::process::Command {
    let (compat_data, _) = crate::runner::resolve_linux_prefix_dirs(wine_prefix);
    let _ = std::fs::create_dir_all(&compat_data);
    #[cfg(unix)]
    if compat_data.join("drive_c").is_dir() {
        let pfx_link = compat_data.join("pfx");
        if std::fs::symlink_metadata(&pfx_link).is_err() {
            let _ = std::os::unix::fs::symlink(".", &pfx_link);
        }
    }
    let pfx_initialized = compat_data.join("pfx").join("drive_c").is_dir();
    let prefix_active = existing_prefix_active
        || crate::runner::is_linux_wineserver_running_for_prefix(Some(wine_prefix));

    let mut c = std::process::Command::new(umu_bin);
    if let Some(p) = detected_proton {
        c.env("PROTONPATH", p);
    }
    c.env("GAMEID", "umu-default")
        .env("WINEPREFIX", &compat_data)
        .env("UMU_LOG", "1");
    crate::runner::configure_umu_session_env(&mut c, prefix_active && pfx_initialized);
    c.args(["winetricks", verb]);
    c
}

#[cfg(not(target_os = "windows"))]
pub(super) fn resolve_winetricks_prefix_dir(wine_prefix: &Path, is_direct_proton: bool) -> PathBuf {
    if wine_prefix.join("drive_c").is_dir() {
        wine_prefix.to_path_buf()
    } else if wine_prefix.join("pfx").is_dir()
        || (is_direct_proton && wine_prefix.file_name().is_none_or(|n| n != "pfx"))
    {
        wine_prefix.join("pfx")
    } else {
        wine_prefix.to_path_buf()
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn build_direct_proton_winetricks_cmd(
    winetricks_bin: &Path,
    direct_pfx: &Path,
    proton_dir: &Path,
    verb: &str,
) -> std::process::Command {
    let mut c = std::process::Command::new(winetricks_bin);
    c.env("WINEPREFIX", direct_pfx);
    for sub in ["files/bin", "dist/bin"] {
        let bin_dir = proton_dir.join(sub);
        let wine = bin_dir.join("wine");
        let wine64 = bin_dir.join("wine64");
        let wineserver = bin_dir.join("wineserver");
        if wine.is_file() {
            c.env("WINE", &wine);
            if wine64.is_file() {
                c.env("WINE64", &wine64);
            }
            if wineserver.is_file() {
                c.env("WINESERVER", &wineserver);
            }
            let existing = std::env::var_os("PATH").unwrap_or_default();
            let paths = std::iter::once(bin_dir).chain(std::env::split_paths(&existing));
            if let Ok(joined) = std::env::join_paths(paths) {
                c.env("PATH", joined);
            }
            break;
        }
    }
    c.args(["-q", verb]);
    c
}

/// Launch `Windower.exe` (natively on Windows, or inside the FFXI Wine/Proton prefix on Linux)
/// so Windower's own updater downloads `Hook.dll`, `res/`, `addons/`, and `plugins/`.
pub fn run_windower4_bootstrapper(
    windower_exe: &Path,
    wine_prefix: Option<&str>,
    proton_path: Option<&str>,
    existing_prefix_active: bool,
    cancel: Arc<AtomicBool>,
    logs: crate::logging::LogRing,
    tx: Sender<ToolInstallProgress>,
) -> Result<Option<PathBuf>, InstallerError> {
    use std::process::Stdio;

    reject_if_symlink(windower_exe).map_err(|e| InstallerError::Setup(e.to_string()))?;
    if !windower_exe.is_file() {
        return Err(InstallerError::Setup(format!(
            "Windower.exe not found at {}",
            windower_exe.display()
        )));
    }
    if !has_valid_pe32_header(windower_exe) {
        return Err(InstallerError::Setup(format!(
            "Refused invalid 32-bit PE executable at {}",
            windower_exe.display()
        )));
    }
    let windower_dir = windower_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let has_dotnet = prefix_has_dotnet48(wine_prefix);

    #[cfg(target_os = "windows")]
    let windower_lock = {
        let lock = crate::util::open_locked_share_read(windower_exe)?;
        if super::pe_has_authenticode_cert_table(windower_exe) {
            crate::util::verify_authenticode(windower_exe, false)
                .map_err(InstallerError::Setup)?;
        }
        lock
    };

    #[cfg(target_os = "windows")]
    let (mut cmd, detail) = {
        let _ = (wine_prefix, proton_path, existing_prefix_active);
        let mut cmd = std::process::Command::new(windower_exe);
        cmd.current_dir(&windower_dir);
        (
            cmd,
            "Let Windower finish downloading Hook.dll and updates, then close Windower.".to_string(),
        )
    };

    #[cfg(not(target_os = "windows"))]
    let (mut cmd, detail) = {
        let prefix = wine_prefix.map(Path::new);
        if let Some(pfx) = prefix {
            ensure_linux_ffxi_my_games_files(pfx);
        }
        if !has_dotnet {
            logs.warn(
                "tools",
                "Wine prefix is missing .NET Framework 4.8 — Windower.exe may exit or hang until 'Install Linux deps (.NET 4.8)' is run.",
            );
        }
        let mut cmd = crate::runner::build_linux_compat_command(
            windower_exe,
            prefix,
            proton_path,
            crystal_ipc::GraphicsWrapper::Native,
            existing_prefix_active,
        )
        .map_err(|e| InstallerError::Setup(e.to_string()))?;
        cmd.current_dir(&windower_dir);
        let msg = if has_dotnet {
            "Running Windower.exe in Wine/Proton prefix — let it download Hook.dll and updates, then close Windower."
                .to_string()
        } else {
            "Running Windower.exe (note: .NET 4.8 not detected in prefix — if it closes or hangs, click 'Install Linux deps (.NET 4.8)')."
                .to_string()
        };
        (cmd, msg)
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| InstallerError::Setup(e.to_string()))?;
    // Release the share-read lock right after CreateProcess maps the image so Windower's own
    // self-updater can rename Windower.exe while it is running.
    #[cfg(target_os = "windows")]
    drop(windower_lock);

    let tail_err: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(8)));
    let handle_line = |sink: &Arc<Mutex<VecDeque<String>>>,
                       log_ring: &crate::logging::LogRing,
                       clean: &str| {
        let lower = clean.to_ascii_lowercase();
        if lower.contains("fixme:") {
            return;
        }
        let short: String = clean.chars().take(180).collect();
        if let Ok(mut q) = sink.lock() {
            if q.len() >= 8 {
                q.pop_front();
            }
            q.push_back(short.clone());
        }
        if ["err:", "error", "exception", "mscoree", "dotnet", "mono", "umu"]
            .iter()
            .any(|kw| lower.contains(kw))
        {
            log_ring.warn("tools::windower", short);
        }
    };
    let (s1, l1) = (Arc::clone(&tail_err), logs.clone());
    spawn_pipe_drainer(child.stdout.take(), move |line| handle_line(&s1, &l1, line));
    let (s2, l2) = (Arc::clone(&tail_err), logs.clone());
    spawn_pipe_drainer(child.stderr.take(), move |line| handle_line(&s2, &l2, line));

    let initial_hook = find_named_file_depth(&windower_dir, "hook.dll", 1);
    let _ = tx.send(ToolInstallProgress {
        tool_name: "Windower 4",
        active: true,
        succeeded: false,
        percent: 55,
        step: "Windower 4 updater running…".into(),
        detail: detail.clone(),
        installed_dll: initial_hook.clone(),
        rescan_tools: initial_hook.is_some(),
    });

    let mut notified_hook_appeared = initial_hook.is_some();
    let mut last_hook_check = Instant::now();
    let exit_status = loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            logs.info("tools", "Cancelled Windower 4 updater process");
            return Err(InstallerError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if !notified_hook_appeared && last_hook_check.elapsed() >= Duration::from_secs(1) {
            last_hook_check = Instant::now();
            if let Some(dll) = find_named_file_depth(&windower_dir, "hook.dll", 1) {
                notified_hook_appeared = true;
                logs.info("tools", "Windower 4 downloaded Hook.dll!");
                let _ = tx.send(ToolInstallProgress {
                    tool_name: "Windower 4",
                    active: true,
                    succeeded: false,
                    percent: 85,
                    step: "Hook.dll downloaded — close Windower when finished".into(),
                    detail: "Windower 4 core files are ready and registered; close Windower.exe when finished.".into(),
                    installed_dll: Some(dll),
                    rescan_tools: true,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    };

    std::thread::sleep(Duration::from_millis(100));
    let hook_dll = find_named_file_depth(&windower_dir, "hook.dll", 1);
    let (succeeded, step, done_detail) = if let Some(ref dll) = hook_dll {
        (
            true,
            "Windower 4 ready".into(),
            format!("Detected {}", dll.display()),
        )
    } else {
        let diag = tail_err
            .lock()
            .ok()
            .and_then(|q| q.back().cloned())
            .filter(|s| !s.is_empty());
        let hint = if !has_dotnet {
            "Missing .NET 4.8 in Wine prefix — click 'Install Linux deps (.NET 4.8)' first, then run Windower updater again."
        } else {
            "Hook.dll was not found after Windower closed — check the Logs tab for details."
        };
        let detail = match diag {
            Some(line) => format!("{hint} (exit {exit_status}: {line})"),
            None => format!("{hint} (exit {exit_status})"),
        };
        (
            false,
            "Windower exited before Hook.dll appeared".into(),
            detail,
        )
    };

    let _ = tx.send(ToolInstallProgress {
        tool_name: "Windower 4",
        active: false,
        succeeded,
        percent: if succeeded { 100 } else { 0 },
        step,
        detail: done_detail,
        installed_dll: hook_dll.clone(),
        rescan_tools: true,
    });
    Ok(hook_dll)
}

