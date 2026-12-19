#[cfg(not(target_os = "windows"))]
use super::is_linux_wayland_session;
#[cfg(not(target_os = "windows"))]
use super::proton::{
    detect_linux_runner, detect_steam_client_root, maybe_seed_wine_dxvk_d3d8,
    normalize_and_validate_proton_dir, pick_xiris_proton_override,
};
#[cfg(not(target_os = "windows"))]
use super::{LinuxCompatRunner, RunnerError};
#[cfg(any(not(target_os = "windows"), test))]
use crate::config::Installation;
#[cfg(any(not(target_os = "windows"), test))]
use crystal_ipc::{GraphicsWrapper, LaunchSpec, ParkSpec};
#[cfg(not(target_os = "windows"))]
use crystal_ipc::{ENV_IPC_ADDR, ENV_IPC_TOKEN};
use std::path::{Component, Path};
#[cfg(any(not(target_os = "windows"), test))]
use std::path::PathBuf;
#[cfg(any(not(target_os = "windows"), test))]
use std::process::Command;
#[cfg(not(target_os = "windows"))]
use std::process::{Child, Stdio};

fn format_wine_drive_c_subpath(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        r"C:\".into()
    } else {
        format!("C:\\{}", parts.join("\\"))
    }
}

/// Translate a Linux host path into a Wine/Proton Win32 path (`C:\...` or `Z:\...`).
///
/// Paths already using a Windows drive letter (`C:\...`, `C:/...`) or UNC (`\\...`) are normalized.
/// Linux paths inside `<prefix>/drive_c/` (or `<compatdata>/pfx/drive_c/`) map to `C:\...`;
/// all other absolute Linux paths map to `Z:\...` (never hijacking `C:\` across unrelated prefixes).
pub fn linux_path_to_wine(raw: &str, wine_prefix: Option<&str>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    if (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || trimmed.starts_with(r"\\")
    {
        return trimmed.replace('/', "\\");
    }
    if !trimmed.starts_with('/') {
        return trimmed.to_string();
    }

    if let Some(pfx_raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let pfx = pfx_raw.trim_end_matches('/');
        for drive_c in [format!("{pfx}/drive_c"), format!("{pfx}/pfx/drive_c")] {
            if let Some(rest) = trimmed.strip_prefix(&drive_c)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                let sub = rest.trim_start_matches('/').replace('/', "\\");
                return if sub.is_empty() {
                    r"C:\".into()
                } else {
                    format!("C:\\{sub}")
                };
            }
        }

        let norm_target = crate::util::canonicalize_with_tail(Path::new(trimmed));
        let pfx_path = Path::new(pfx);
        for cand in [pfx_path.join("drive_c"), pfx_path.join("pfx").join("drive_c")] {
            let norm_drive_c = crate::util::canonicalize_with_tail(&cand);
            if let Ok(rel) = norm_target.strip_prefix(&norm_drive_c) {
                return format_wine_drive_c_subpath(rel);
            }
        }

        return format!("Z:{}", trimmed.replace('/', "\\"));
    }

    if let Some(idx) = trimmed.find("/drive_c/") {
        let sub = trimmed[idx + "/drive_c/".len()..].replace('/', "\\");
        return format!("C:\\{sub}");
    }
    if trimmed.ends_with("/drive_c") {
        return r"C:\".into();
    }

    format!("Z:{}", trimmed.replace('/', "\\"))
}

/// Convert Linux host paths (and Wayland logical window geometry) inside a `LaunchSpec` into
/// Win32 paths and physical pixel sizes for 32-bit `pol.exe` under Wine/Proton.
#[cfg(any(not(target_os = "windows"), test))]
pub fn prepare_spec_for_wine(spec: &mut LaunchSpec, install: &Installation) {
    prepare_spec_for_wine_with_monitors(spec, install, None);
}

#[cfg(not(target_os = "windows"))]
fn cached_monitors_for_wine() -> Vec<crate::discovery::MonitorInfo> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    type MonitorCache = Mutex<Option<(Instant, Vec<crate::discovery::MonitorInfo>)>>;
    static CACHE: OnceLock<MonitorCache> = OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock()
        && let Some((at, ref list)) = *guard
        && at.elapsed() < Duration::from_secs(2)
    {
        return list.clone();
    }
    let fresh = crate::discovery::discover_monitors();
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

/// Same as [`prepare_spec_for_wine`], optionally reusing already-discovered monitors so burst
/// multi-account launches do not spawn redundant Wayland/X11 monitor-query subprocesses.
#[cfg(any(not(target_os = "windows"), test))]
pub fn prepare_spec_for_wine_with_monitors(
    spec: &mut LaunchSpec,
    install: &Installation,
    monitors: Option<&[crate::discovery::MonitorInfo]>,
) {
    let resolved_pfx = resolve_install_wine_prefix(install)
        .map(|p| p.to_string_lossy().into_owned());
    let pfx = resolved_pfx.as_deref();
    if !spec.virtual_config.ffxi_dir.is_empty() {
        spec.virtual_config.ffxi_dir = linux_path_to_wine(&spec.virtual_config.ffxi_dir, pfx);
    }
    if !spec.virtual_config.pol_dir.is_empty() {
        spec.virtual_config.pol_dir = linux_path_to_wine(&spec.virtual_config.pol_dir, pfx);
    }
    if let Some(ref dll) = spec.hook_dll_path {
        spec.hook_dll_path = Some(linux_path_to_wine(dll, pfx));
    }
    if let Some(ref shot_dir) = spec.virtual_config.screenshot_dir {
        spec.virtual_config.screenshot_dir = Some(linux_path_to_wine(shot_dir, pfx));
    }
    if let Some(ref crash_dir) = spec.crash_dir {
        spec.crash_dir = Some(linux_path_to_wine(crash_dir, pfx));
    }

    #[cfg(target_os = "windows")]
    let _ = monitors;
    #[cfg(not(target_os = "windows"))]
    if is_linux_wayland_session() {
        if let Some((w, h)) = spec.virtual_config.window_size {
            let owned;
            let mon_slice = match monitors {
                Some(m) if !m.is_empty() => m,
                _ => {
                    owned = cached_monitors_for_wine();
                    &owned
                }
            };
            let (ox, oy) = spec.virtual_config.window_pos.unwrap_or((0, 0));
            let target_mon = crate::discovery::monitor_for_point(
                mon_slice,
                ox.saturating_add((w as i32) / 2),
                oy.saturating_add((h as i32) / 2),
            );
            if let Some(mon) = target_mon
                && mon.scale_percent != 100
            {
                spec.virtual_config.window_size = Some(mon.scale_to_physical(w as i32, h as i32));
            }
        }
        spec.virtual_config.window_pos = None;
    }
}

/// Convert Linux host paths inside a `ParkSpec` into Win32 paths for 32-bit `pol.exe` under Wine/Proton.
#[cfg(any(not(target_os = "windows"), test))]
pub fn prepare_park_for_wine(spec: &mut ParkSpec, install: &Installation) {
    let resolved_pfx = resolve_install_wine_prefix(install)
        .map(|p| p.to_string_lossy().into_owned());
    let pfx = resolved_pfx.as_deref();
    if !spec.ffxi_dir.is_empty() {
        spec.ffxi_dir = linux_path_to_wine(&spec.ffxi_dir, pfx);
    }
    if !spec.pol_dir.is_empty() {
        spec.pol_dir = linux_path_to_wine(&spec.pol_dir, pfx);
    }
}

/// Resolve `(STEAM_COMPAT_DATA_PATH, WINEPREFIX)` whether `prefix` points at
/// `.../compatdata/230330` or `.../compatdata/230330/pfx`.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn resolve_linux_prefix_dirs(prefix: &Path) -> (PathBuf, PathBuf) {
    if prefix.file_name().is_some_and(|n| n == "pfx") {
        let compat = prefix
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| prefix.to_path_buf());
        (compat, prefix.to_path_buf())
    } else {
        (prefix.to_path_buf(), prefix.join("pfx"))
    }
}

#[cfg(any(not(target_os = "windows"), test))]
fn merge_winedlloverrides(existing: Option<&str>, required: &[(&str, &str)]) -> String {
    let norm_dll_key = |raw: &str| -> String {
        let lower = raw.trim().to_ascii_lowercase();
        lower.strip_suffix(".dll").unwrap_or(&lower).to_string()
    };

    let mut out: Vec<String> = Vec::new();
    if let Some(raw) = existing {
        for item in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let key = item.split_once('=').map_or(item, |(k, _)| k).trim();
            let key_norm = norm_dll_key(key);
            let overridden = required.iter().any(|(req_k, _)| norm_dll_key(req_k) == key_norm);
            if !overridden {
                out.push(item.to_string());
            }
        }
    }
    for &(dll, mode) in required {
        out.push(format!("{dll}={mode}"));
    }
    out.join(";")
}

/// Compute Wine/Proton environment overrides required by the active graphics wrapper on Linux,
/// preserving unrelated user `WINEDLLOVERRIDES` and `VKD3D_CONFIG` tokens.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn linux_wrapper_env(
    wrapper: GraphicsWrapper,
    existing_winedlloverrides: Option<&str>,
    existing_vkd3d_config: Option<&str>,
) -> Vec<(&'static str, String)> {
    match wrapper {
        GraphicsWrapper::Native => vec![
            ("PROTON_DXVK_D3D8", "0".into()),
            (
                "WINEDLLOVERRIDES",
                merge_winedlloverrides(existing_winedlloverrides, &[("d3d8", "b")]),
            ),
        ],
        GraphicsWrapper::DxvkD3d8 => vec![
            ("PROTON_DXVK_D3D8", "1".into()),
            (
                "WINEDLLOVERRIDES",
                merge_winedlloverrides(
                    existing_winedlloverrides,
                    &[("d3d8", "n,b"), ("d3d9", "n,b")],
                ),
            ),
        ],
        GraphicsWrapper::DgVoodoo2 => vec![(
            "WINEDLLOVERRIDES",
            merge_winedlloverrides(
                existing_winedlloverrides,
                &[("d3d8", "n,b"), ("dxgi", "n,b")],
            ),
        )],
        GraphicsWrapper::XIris => {
            let mut tokens: Vec<String> = existing_vkd3d_config
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            for req in ["dxr", "dxr11"] {
                if !tokens.iter().any(|t| t.eq_ignore_ascii_case(req)) {
                    tokens.push(req.to_string());
                }
            }
            vec![
                (
                    "WINEDLLOVERRIDES",
                    merge_winedlloverrides(
                        existing_winedlloverrides,
                        &[
                            ("d3d8", "n,b"),
                            ("d3d12", "n,b"),
                            ("d3d12core", "n,b"),
                            ("dxgi", "n,b"),
                            ("d3dcompiler_47", "n,b"),
                        ],
                    ),
                ),
                ("VKD3D_CONFIG", tokens.join(",")),
            ]
        }
    }
}

/// Compute Linux Wine/Proton performance and DXVK environment defaults without clobbering
/// user-defined overrides.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn linux_perf_env(
    wrapper: GraphicsWrapper,
    has_ntsync: bool,
    data_dir: Option<&Path>,
    dxvk_conf_path: Option<&Path>,
    env_is_set: impl Fn(&str) -> bool,
) -> Vec<(&'static str, String)> {
    let mut out = Vec::with_capacity(5);
    if has_ntsync {
        if !env_is_set("PROTON_USE_NTSYNC") {
            out.push(("PROTON_USE_NTSYNC", "1".into()));
        }
        if !env_is_set("WINE_NTSYNC") {
            out.push(("WINE_NTSYNC", "1".into()));
        }
    }
    if !env_is_set("WINE_LARGE_ADDRESS_AWARE") {
        out.push(("WINE_LARGE_ADDRESS_AWARE", "1".into()));
    }
    if !env_is_set("DXVK_STATE_CACHE_PATH")
        && let Some(dir) = data_dir
    {
        out.push((
            "DXVK_STATE_CACHE_PATH",
            dir.join("cache").join("dxvk").to_string_lossy().into_owned(),
        ));
    }
    if wrapper == GraphicsWrapper::DxvkD3d8
        && !env_is_set("DXVK_CONFIG_FILE")
        && let Some(conf) = dxvk_conf_path
    {
        out.push(("DXVK_CONFIG_FILE", conf.to_string_lossy().into_owned()));
    }
    out
}

/// Ensure a flat Wine prefix (`<compat_data>/drive_c`) exposes a `pfx -> "."` symlink when
/// launched under Proton or `umu-run`, which look for `$STEAM_COMPAT_DATA_PATH/pfx/drive_c`.
#[cfg(not(target_os = "windows"))]
fn prepare_proton_compat_data_dir(prefix: &Path) -> PathBuf {
    let (compat_data, _) = resolve_linux_prefix_dirs(prefix);
    let _ = std::fs::create_dir_all(&compat_data);
    #[cfg(unix)]
    if compat_data.join("drive_c").is_dir() {
        let pfx_link = compat_data.join("pfx");
        if std::fs::symlink_metadata(&pfx_link).is_err() {
            let _ = std::os::unix::fs::symlink(".", &pfx_link);
        }
    }
    compat_data
}

/// Resolve the direct `WINEPREFIX` directory containing `drive_c` for standalone `wine`.
#[cfg(not(target_os = "windows"))]
pub(super) fn prepare_direct_wine_prefix_dir(prefix: &Path) -> PathBuf {
    let (compat_data, wine_pfx) = resolve_linux_prefix_dirs(prefix);
    let chosen = if compat_data.join("drive_c").is_dir() {
        compat_data
    } else if wine_pfx.join("drive_c").is_dir()
        || prefix.file_name().is_some_and(|n| n == "pfx")
    {
        wine_pfx
    } else {
        prefix.to_path_buf()
    };
    let _ = std::fs::create_dir_all(&chosen);
    chosen
}

/// Build a ready-to-spawn Linux Wine / Proton / `umu-run` `Command` for any Windows `.exe`.
#[cfg(not(target_os = "windows"))]
pub fn build_linux_compat_command(
    exe: &Path,
    wine_prefix: Option<&Path>,
    preferred_proton: Option<&str>,
    wrapper: GraphicsWrapper,
    existing_prefix_active: bool,
) -> Result<Command, RunnerError> {
    build_linux_compat_command_with_data_dir(
        exe,
        wine_prefix,
        preferred_proton,
        wrapper,
        existing_prefix_active,
        None,
    )
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn proc_locks_holds_write_lock(proc_locks: &str, lock_dev: u64, lock_ino: u64) -> bool {
    let major = ((lock_dev >> 8) & 0x0fff) | ((lock_dev >> 32) & !0x0fff);
    let minor = (lock_dev & 0xff) | ((lock_dev >> 12) & !0xff);
    let target = format!("{major:02x}:{minor:02x}:{lock_ino}");
    proc_locks.lines().any(|line| {
        let mut parts = line.split_whitespace();
        let _id = parts.next();
        let _kind = parts.next();
        let _mode = parts.next();
        let access = parts.next();
        let _pid = parts.next();
        let dev_ino = parts.next();
        access == Some("WRITE") && dev_ino == Some(target.as_str())
    })
}

/// Detect whether a live `wineserver` already owns `prefix` by checking Wine's
/// `/tmp/.wine-<uid>/server-<dev>-<ino>/lock` advisory write lock in `/proc/locks`.
/// Used on Linux so `umu-run`/`proton` selects `runinprefix` instead of blocking forever
/// in `waitforexitandrun` (`wineserver -w`) when an external or leftover session is active.
#[cfg(target_os = "linux")]
pub(crate) fn is_linux_wineserver_running_for_prefix(prefix: Option<&Path>) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(uid) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return false;
    };
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(2);
    if let Some(p) = prefix {
        let (compat_data, wine_pfx) = resolve_linux_prefix_dirs(p);
        candidates.push(wine_pfx);
        if compat_data != candidates[0] {
            candidates.push(compat_data);
        }
    } else if let Some(env_pfx) = std::env::var_os("WINEPREFIX").map(PathBuf::from) {
        candidates.push(env_pfx);
    } else if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".wine"));
    }

    let mut lock_targets: Vec<(u64, u64)> = Vec::new();
    let mut seen_prefix_keys: Vec<(u64, u64)> = Vec::new();
    for dir in candidates {
        let Ok(meta) = std::fs::metadata(&dir) else {
            continue;
        };
        let key = (meta.dev(), meta.ino());
        if seen_prefix_keys.contains(&key) {
            continue;
        }
        seen_prefix_keys.push(key);
        let server_dir = PathBuf::from(format!("/tmp/.wine-{uid}/server-{:x}-{:x}", key.0, key.1));
        if !server_dir.join("socket").exists() {
            continue;
        }
        if let Ok(lock_meta) = std::fs::metadata(server_dir.join("lock")) {
            lock_targets.push((lock_meta.dev(), lock_meta.ino()));
        }
    }
    if lock_targets.is_empty() {
        return false;
    }
    let Ok(proc_locks) = std::fs::read_to_string("/proc/locks") else {
        return false;
    };
    lock_targets
        .into_iter()
        .any(|(dev, ino)| proc_locks_holds_write_lock(&proc_locks, dev, ino))
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
pub(crate) fn is_linux_wineserver_running_for_prefix(_prefix: Option<&Path>) -> bool {
    false
}

#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn configure_umu_session_env(cmd: &mut Command, existing_prefix_active: bool) {
    cmd.env_remove("UMU_CONTAINER_NSENTER");
    cmd.env(
        "PROTON_VERB",
        if existing_prefix_active {
            "runinprefix"
        } else {
            "waitforexitandrun"
        },
    );
}

#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn resolve_install_wine_prefix(install: &Installation) -> Option<PathBuf> {
    install
        .wine_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::winreg::find_wine_prefix_root(Path::new(install.ffxi_dir.trim())))
        .or_else(|| crate::winreg::find_wine_prefix_root(Path::new(install.pol_dir.trim())))
        .or_else(|| {
            std::env::var_os("WINEPREFIX")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wine")))
}

#[cfg(any(not(target_os = "windows"), test))]
pub(super) fn resolve_direct_proton_compat_env(
    wine_prefix: Option<&Path>,
    steam_root: Option<PathBuf>,
    fallback_compat_data: PathBuf,
) -> (PathBuf, PathBuf) {
    let raw_prefix = wine_prefix
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or(fallback_compat_data);
    let (compat_data, _) = resolve_linux_prefix_dirs(&raw_prefix);
    let client_install = steam_root.unwrap_or_else(|| compat_data.clone());
    (compat_data, client_install)
}

#[cfg(not(target_os = "windows"))]
fn default_proton_compat_data_fallback() -> PathBuf {
    std::env::var_os("STEAM_COMPAT_DATA_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("WINEPREFIX")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".wine")))
        .unwrap_or_else(|| PathBuf::from("/tmp/crystal-proton-compatdata"))
}

#[cfg(not(target_os = "windows"))]
pub fn build_linux_compat_command_with_data_dir(
    exe: &Path,
    wine_prefix: Option<&Path>,
    preferred_proton: Option<&str>,
    wrapper: GraphicsWrapper,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<Command, RunnerError> {
    #[cfg(target_os = "linux")]
    let existing_prefix_active =
        existing_prefix_active || is_linux_wineserver_running_for_prefix(wine_prefix);
    let effective_proton = if wrapper == GraphicsWrapper::XIris {
        pick_xiris_proton_override(preferred_proton)
    } else {
        preferred_proton
            .and_then(normalize_and_validate_proton_dir)
            .map(|p| p.to_string_lossy().into_owned())
    };
    let runner =
        detect_linux_runner(effective_proton.as_deref()).ok_or(RunnerError::LinuxRunnerNotFound)?;

    let mut cmd = match runner {
        LinuxCompatRunner::UmuRun {
            umu_bin,
            proton_path,
        } => {
            let mut c = Command::new(umu_bin);
            if let Some(p) = proton_path {
                c.env("PROTONPATH", p);
            }
            c.env("GAMEID", "umu-default");
            let mut pfx_initialized = true;
            if let Some(prefix) = wine_prefix {
                let compat_data = prepare_proton_compat_data_dir(prefix);
                pfx_initialized = compat_data.join("pfx").join("drive_c").is_dir();
                c.env("WINEPREFIX", compat_data);
            }
            configure_umu_session_env(&mut c, existing_prefix_active && pfx_initialized);
            c.arg(exe);
            c
        }
        LinuxCompatRunner::Proton { proton_script } => {
            let mut c = Command::new(proton_script);
            let (raw_compat, steam_root) = resolve_direct_proton_compat_env(
                wine_prefix,
                detect_steam_client_root(),
                default_proton_compat_data_fallback(),
            );
            let compat_data = prepare_proton_compat_data_dir(&raw_compat);
            let pfx_initialized = compat_data.join("pfx").join("drive_c").is_dir();
            c.env("STEAM_COMPAT_DATA_PATH", &compat_data);
            c.env("STEAM_COMPAT_CLIENT_INSTALL_PATH", steam_root);
            c.arg(if existing_prefix_active && pfx_initialized {
                "runinprefix"
            } else {
                "run"
            });
            c.arg(exe);
            c
        }
        LinuxCompatRunner::Wine { wine_bin } => {
            let mut c = Command::new(wine_bin);
            if let Some(prefix) = wine_prefix {
                let direct_pfx = prepare_direct_wine_prefix_dir(prefix);
                if wrapper == GraphicsWrapper::DxvkD3d8 {
                    maybe_seed_wine_dxvk_d3d8(&direct_pfx);
                }
                c.env("WINEPREFIX", direct_pfx);
            }
            c.arg(exe);
            c
        }
    };

    let existing_overrides = std::env::var("WINEDLLOVERRIDES").ok();
    let existing_vkd3d = std::env::var("VKD3D_CONFIG").ok();
    for (k, v) in linux_wrapper_env(
        wrapper,
        existing_overrides.as_deref(),
        existing_vkd3d.as_deref(),
    ) {
        cmd.env(k, v);
    }

    let fallback_data_dir = if cfg!(test) {
        None
    } else {
        Some(crate::config::LauncherConfig::default_data_dir())
    };
    let effective_data_dir = data_dir.or(fallback_data_dir.as_deref());
    if let Some(dir) = effective_data_dir
        && std::env::var_os("DXVK_STATE_CACHE_PATH").is_none()
    {
        let _ = std::fs::create_dir_all(dir.join("cache").join("dxvk"));
    }
    let managed_dxvk_conf = if wrapper == GraphicsWrapper::DxvkD3d8
        && std::env::var_os("DXVK_CONFIG_FILE").is_none()
    {
        effective_data_dir.and_then(|dir| crate::graphics::ensure_managed_dxvk_conf(dir).ok())
    } else {
        None
    };
    let has_ntsync = Path::new("/dev/ntsync").exists();
    for (k, v) in linux_perf_env(
        wrapper,
        has_ntsync,
        effective_data_dir,
        managed_dxvk_conf.as_deref(),
        |key| std::env::var_os(key).is_some(),
    ) {
        cmd.env(k, v);
    }
    Ok(cmd)
}

#[cfg(not(target_os = "windows"))]
pub(super) fn spawn_linux_compat(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<Child, RunnerError> {
    let resolved_prefix = resolve_install_wine_prefix(install);
    let prefix = resolved_prefix.as_deref();
    let mut cmd = build_linux_compat_command_with_data_dir(
        host_exe,
        prefix,
        install.proton_path.as_deref(),
        install.wrapper,
        existing_prefix_active,
        data_dir,
    )?;
    if let Some(dir) = host_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(dir);
    }
    cmd.env(ENV_IPC_ADDR, ipc_addr)
        .env(ENV_IPC_TOKEN, ipc_token_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    Ok(cmd.spawn()?)
}
