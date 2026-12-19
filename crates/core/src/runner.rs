mod ashita;
mod linux;
mod proton;
#[cfg(test)]
mod tests;

use crate::config::Installation;
use crystal_ipc::{HookLayer, LaunchSpec, ENV_IPC_ADDR, ENV_IPC_TOKEN};
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(target_os = "windows")]
use std::process::{Command, Stdio};
use thiserror::Error;

pub use ashita::resolve_ashita_cli_exe;
#[cfg(not(target_os = "windows"))]
pub use linux::{build_linux_compat_command, build_linux_compat_command_with_data_dir};
#[cfg(not(target_os = "windows"))]
pub(crate) use linux::{configure_umu_session_env, is_linux_wineserver_running_for_prefix};
pub use linux::linux_path_to_wine;
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) use linux::{resolve_install_wine_prefix, resolve_linux_prefix_dirs};
#[cfg(test)]
pub(crate) use linux::{linux_perf_env, linux_wrapper_env};
#[cfg(any(not(target_os = "windows"), test))]
pub use linux::{prepare_park_for_wine, prepare_spec_for_wine, prepare_spec_for_wine_with_monitors};
pub use proton::detect_linux_runner;
#[cfg(not(target_os = "windows"))]
pub(crate) use proton::find_linux_dxvk_d3d8_dll;
#[cfg(test)]
pub(crate) use proton::proton_has_broken_xiris_fences;

/// Environment flag set when Ashita v4 `Ashita-cli.exe` already injected `Ashita.dll` into `pol.exe`.
pub const ENV_ASHITA_INJECTED: &str = "CRYSTAL_ASHITA_INJECTED";

/// Result of spawning a 32-bit `pol.exe` host (directly or through `Ashita-cli.exe`).
pub struct SpawnedHost {
    pub child: Child,
    pub used_ashita_cli: bool,
}

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("host binary not found at {0}")]
    HostBinaryMissing(PathBuf),
    #[error("no Linux Wine/Proton/umu-run runner found on system")]
    LinuxRunnerNotFound,
    #[error("failed to spawn host process: {0}")]
    Spawn(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxCompatRunner {
    UmuRun {
        umu_bin: PathBuf,
        proton_path: Option<PathBuf>,
    },
    Proton {
        proton_script: PathBuf,
    },
    Wine {
        wine_bin: PathBuf,
    },
}

pub(super) fn is_linux_wayland_session() -> bool {
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
}

/// Spawn our 32-bit `pol.exe` host on Windows or Linux/SteamOS (directly or via
/// `Ashita-cli.exe` when Ashita v4 is selected), using an explicit Crystal `data_dir` for Linux
/// DXVK caches and managed `dxvk.conf` staging.
pub fn spawn_host_in_data_dir(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<SpawnedHost, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }

    if spec.hook == HookLayer::Ashita4
        && let Some(child) = ashita::try_spawn_via_ashita_cli(
            host_exe,
            spec,
            install,
            ipc_addr,
            ipc_token_hex,
            existing_prefix_active,
            data_dir,
        )?
    {
        return Ok(SpawnedHost {
            child,
            used_ashita_cli: true,
        });
    }

    Ok(SpawnedHost {
        child: spawn_direct_host(
            host_exe,
            install,
            ipc_addr,
            ipc_token_hex,
            existing_prefix_active,
            data_dir,
        )?,
        used_ashita_cli: false,
    })
}

/// Spawn a warm-standby 32-bit `pol.exe` host directly (zero credentials, zero Ashita bootstrapper)
/// so the OS / Wine / Proton process and `polcore.dll` are already preloaded before the user clicks Play.
pub fn spawn_parked_host_in_data_dir(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<Child, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }
    spawn_direct_host(
        host_exe,
        install,
        ipc_addr,
        ipc_token_hex,
        existing_prefix_active,
        data_dir,
    )
}

fn spawn_direct_host(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<Child, RunnerError> {
    #[cfg(target_os = "windows")]
    {
        let _ = (install, existing_prefix_active, data_dir);
        let mut cmd = Command::new(host_exe);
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

    #[cfg(not(target_os = "windows"))]
    {
        linux::spawn_linux_compat(
            host_exe,
            install,
            ipc_addr,
            ipc_token_hex,
            existing_prefix_active,
            data_dir,
        )
    }
}

/// Win32 process launch parameters sent to an already-connected anchor `pol.exe` host inside a
/// Linux Wine/Proton prefix via `HostCommand::SpawnSibling`.
#[cfg(any(not(target_os = "windows"), test))]
#[derive(Clone, PartialEq, Eq)]
pub struct SiblingLaunchPlan {
    pub exe: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub used_ashita_cli: bool,
}

#[cfg(any(not(target_os = "windows"), test))]
impl SiblingLaunchPlan {
    /// Volatile-zeroize all environment values (such as `CRYSTAL_IPC_TOKEN`) in place.
    pub fn zeroize_env(&mut self) {
        for (_, val) in &mut self.env {
            crystal_ipc::zeroize_string_in_place(val);
        }
        self.env.clear();
    }
}

#[cfg(any(not(target_os = "windows"), test))]
impl Drop for SiblingLaunchPlan {
    fn drop(&mut self) {
        self.zeroize_env();
    }
}

#[cfg(any(not(target_os = "windows"), test))]
impl std::fmt::Debug for SiblingLaunchPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiblingLaunchPlan")
            .field("exe", &self.exe)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field(
                "env_keys",
                &self.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            )
            .field("used_ashita_cli", &self.used_ashita_cli)
            .finish()
    }
}

/// Build an in-prefix `CreateProcessW` sibling launch plan for either direct `pol.exe` or
/// `Ashita-cli.exe` (eliminating both `umu-run` Python startup and the double `pol.exe`
/// trampoline on Linux Ashita).
#[cfg(any(not(target_os = "windows"), test))]
pub fn plan_linux_sibling_launch(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
) -> Result<SiblingLaunchPlan, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }
    let resolved_pfx = resolve_install_wine_prefix(install)
        .map(|p| p.to_string_lossy().into_owned());
    let pfx = resolved_pfx.as_deref();
    if spec.hook == HookLayer::Ashita4
        && let Some(prepared) = ashita::prepare_ashita_cli_boot_ini(host_exe, spec, install)?
    {
        return Ok(SiblingLaunchPlan {
            exe: linux_path_to_wine(&prepared.cli_path.to_string_lossy(), pfx),
            args: vec![prepared.ini_filename],
            cwd: linux_path_to_wine(&prepared.ashita_dir.to_string_lossy(), pfx),
            env: vec![
                (ENV_IPC_ADDR.into(), ipc_addr.to_string()),
                (ENV_IPC_TOKEN.into(), ipc_token_hex.to_string()),
                (ENV_ASHITA_INJECTED.into(), "1".into()),
            ],
            used_ashita_cli: true,
        });
    }
    plan_linux_sibling_park(host_exe, install, ipc_addr, ipc_token_hex)
}

/// Build an in-prefix `CreateProcessW` sibling launch plan for a warm-standby `pol.exe` host.
#[cfg(any(not(target_os = "windows"), test))]
pub fn plan_linux_sibling_park(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
) -> Result<SiblingLaunchPlan, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }
    let resolved_pfx = resolve_install_wine_prefix(install)
        .map(|p| p.to_string_lossy().into_owned());
    let pfx = resolved_pfx.as_deref();
    let cwd_src = host_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| install.pol_dir.clone());
    Ok(SiblingLaunchPlan {
        exe: linux_path_to_wine(&host_exe.to_string_lossy(), pfx),
        args: Vec::new(),
        cwd: linux_path_to_wine(&cwd_src, pfx),
        env: vec![
            (ENV_IPC_ADDR.into(), ipc_addr.to_string()),
            (ENV_IPC_TOKEN.into(), ipc_token_hex.to_string()),
        ],
        used_ashita_cli: false,
    })
}
