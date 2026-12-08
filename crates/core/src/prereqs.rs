//! Guided Windows component installer for FINAL FANTASY XI prerequisites:
//! - **DirectPlay** (`dism.exe /online /enable-feature /featurename:DirectPlay /all /norestart`,
//!   plus manual `OptionalFeatures.exe` fallback)
//! - **DirectX 9.0c End-User Runtime (June 2010)** (`download.microsoft.com`)
//! - **Visual C++ 2015–2022 Redistributable (x86)** (`aka.ms/vs/17/release/vc_redist.x86.exe`)
//!
//! Uses system `curl.exe` with HTTPS and Microsoft host checks plus
//! Win32 `ShellExecuteExW("runas")` elevation only after user confirmation.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

#[cfg(windows)]
const DIRECTX9_URL: &str =
    "https://download.microsoft.com/download/8/4/A/84A35BF1-DAFE-4AE8-82AF-AD2AE20B6B14/directx_Jun2010_redist.exe";
/// Pinned SHA-256 of Microsoft's official `directx_Jun2010_redist.exe` archive.
pub const DIRECTX9_REDIST_SHA256: &str =
    "8746ee1a84a083a90e37899d71d50d5c7c015e69688a466aa80447f011780c0d";
#[cfg(windows)]
const VCREDIST_X86_URL: &str = "https://aka.ms/vs/17/release/vc_redist.x86.exe";
#[cfg(windows)]
const MAX_INSTALLER_BYTES: u64 = 300 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrereqComponent {
    DirectPlay,
    DirectX9,
    VcRedistX86,
}

impl PrereqComponent {
    pub fn title(self) -> &'static str {
        match self {
            Self::DirectPlay => "DirectPlay",
            Self::DirectX9 => "DirectX 9.0c runtime",
            Self::VcRedistX86 => "Visual C++ runtime (x86)",
        }
    }

    pub fn action_label(self) -> &'static str {
        match self {
            Self::DirectPlay => "Enable DirectPlay",
            Self::DirectX9 => "Install DirectX 9.0c",
            Self::VcRedistX86 => "Install Visual C++ (x86)",
        }
    }
}

/// Transparent pre-flight summary shown before running any elevated Windows installer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrereqPlan {
    pub component: PrereqComponent,
    pub title: &'static str,
    pub steps: &'static [&'static str],
    pub command_preview: &'static str,
    pub download_note: Option<&'static str>,
    pub needs_elevation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrereqOutcome {
    Done,
    RestartRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrereqJobProgress {
    pub component: PrereqComponent,
    pub active: bool,
    pub stage: String,
    pub detail: String,
    pub percent: u8,
    pub restart_required: bool,
    pub error: Option<String>,
}

/// Build the transparent pre-flight installation plan for a Windows prerequisite.
pub fn plan(component: PrereqComponent) -> PrereqPlan {
    match component {
        PrereqComponent::DirectPlay => PrereqPlan {
            component,
            title: component.title(),
            steps: &[
                "Enables Windows' built-in Legacy Components → DirectPlay feature using DISM.",
                "Nothing is downloaded by Crystal Launcher; Windows may fetch files via Windows Update.",
                "Windows will show an administrator (UAC) permission prompt before applying.",
            ],
            command_preview: "dism.exe /online /enable-feature /featurename:DirectPlay /all /norestart",
            download_note: None,
            needs_elevation: true,
        },
        PrereqComponent::DirectX9 => PrereqPlan {
            component,
            title: component.title(),
            steps: &[
                "Downloads Microsoft's DirectX End-User Runtimes (June 2010) over HTTPS and verifies its SHA-256 & Microsoft Authenticode signature.",
                "Unpacks to an administrator-only temporary folder and runs DXSETUP.exe silently.",
                "Windows will show a single administrator (UAC) permission prompt before installing.",
            ],
            command_preview: "directx_Jun2010_redist.exe /Q /T:\"<temp>\"  →  DXSETUP.exe /silent",
            download_note: Some("directx_Jun2010_redist.exe (~96 MB from download.microsoft.com)"),
            needs_elevation: true,
        },
        PrereqComponent::VcRedistX86 => PrereqPlan {
            component,
            title: component.title(),
            steps: &[
                "Downloads Microsoft's Visual C++ 2015–2022 Redistributable (x86) over HTTPS from Microsoft.",
                "Verifies the final microsoft.com host and Microsoft Authenticode signature, then runs setup silently.",
                "Windows will show an administrator (UAC) permission prompt before installing.",
            ],
            command_preview: "vc_redist.x86.exe /install /quiet /norestart",
            download_note: Some("vc_redist.x86.exe (~14 MB from aka.ms / download.visualstudio.microsoft.com)"),
            needs_elevation: true,
        },
    }
}

/// Strict HTTPS host allowlist for initial Microsoft redistributable URLs (`aka.ms` allowed only before redirect).
pub fn is_trusted_microsoft_url(url: &str) -> bool {
    let Some(host) = parse_https_host(url) else {
        return false;
    };
    host == "aka.ms" || host == "microsoft.com" || host.ends_with(".microsoft.com")
}

/// Strict HTTPS host allowlist for post-redirect final download URLs (`aka.ms` shortener disallowed).
pub fn is_trusted_final_microsoft_url(url: &str) -> bool {
    let Some(host) = parse_https_host(url) else {
        return false;
    };
    host == "microsoft.com" || host.ends_with(".microsoft.com")
}

fn parse_https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Format the `wextract.exe` `/T:"<path>"` argument so paths containing spaces (such as
/// `C:\Users\First Last\...`) are accepted by `directx_Jun2010_redist.exe`.
pub fn format_dx9_extract_arg(extract_dir: &Path) -> String {
    format!(
        "/T:\"{}\"",
        extract_dir.display().to_string().trim_matches('"')
    )
}

/// Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand` so arbitrary Windows paths
/// containing spaces or shell metacharacters never break `cmd.exe` quoting.
#[cfg(any(windows, test))]
pub(crate) fn encode_powershell_encoded_command(script: &str) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Build the single-elevation PowerShell script that unpacks the verified `directx_Jun2010_redist.exe`
/// into an Administrators/SYSTEM-only staging directory, verifies `DXSETUP.exe`'s Authenticode
/// signature, runs `DXSETUP.exe /silent`, cleans up, and forwards `DXSETUP.exe`'s exit code.
#[cfg(any(windows, test))]
pub(crate) fn build_elevated_dx9_ps_script(redist_exe: &Path) -> String {
    let escaped_redist = redist_exe.display().to_string().replace('\'', "''");
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $redist = '{escaped_redist}'\n\
         $unpack = Join-Path $env:SystemRoot ('Temp\\CrystalDX9-' + [guid]::NewGuid().ToString('N'))\n\
         New-Item -ItemType Directory -Path $unpack -Force | Out-Null\n\
         try {{\n\
             & \"$env:SystemRoot\\System32\\icacls.exe\" $unpack /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null\n\
             $tArg = '/T:\"' + $unpack + '\"'\n\
             $p1 = Start-Process -FilePath $redist -ArgumentList @('/Q', $tArg) -Wait -PassThru -WindowStyle Hidden\n\
             if ($p1.ExitCode -ne 0) {{ exit $p1.ExitCode }}\n\
             $dxsetup = Join-Path $unpack 'DXSETUP.exe'\n\
             if (-not (Test-Path -LiteralPath $dxsetup)) {{ exit 2 }}\n\
             $sig = Get-AuthenticodeSignature -LiteralPath $dxsetup\n\
             if ($sig.Status -ne 'Valid') {{ exit 2148204800 }}\n\
             $p2 = Start-Process -FilePath $dxsetup -ArgumentList '/silent' -WorkingDirectory $unpack -Wait -PassThru -WindowStyle Hidden\n\
             exit $p2.ExitCode\n\
         }} finally {{\n\
             Remove-Item -LiteralPath $unpack -Recurse -Force -ErrorAction SilentlyContinue\n\
         }}"
    )
}

const ERROR_CANCELLED: u32 = 1223;
const ERROR_ELEVATION_REQUIRED: u32 = 740;
const ERROR_SUCCESS_REBOOT_INITIATED: u32 = 1641;
const ERROR_SUCCESS_REBOOT_REQUIRED: u32 = 3010;

pub fn map_dism_exit(code: u32) -> Result<PrereqOutcome, String> {
    match code {
        0 => Ok(PrereqOutcome::Done),
        ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED => {
            Ok(PrereqOutcome::RestartRequired)
        }
        ERROR_CANCELLED => Err("Windows permission prompt was declined. Nothing was changed.".into()),
        ERROR_ELEVATION_REQUIRED => Err("Enabling DirectPlay requires administrator permission.".into()),
        0x800F_081F | 0x800F_0950 | 0x800F_0906 | 0x800F_0907 => Err(format!(
            "Windows could not fetch DirectPlay files (0x{code:08X}). Check internet / Windows Update or open Windows Features manually."
        )),
        other => Err(format!(
            "DISM could not enable DirectPlay (exit code 0x{other:08X})."
        )),
    }
}

pub fn map_dxsetup_exit(code: u32) -> Result<PrereqOutcome, String> {
    match code {
        0 => Ok(PrereqOutcome::Done),
        ERROR_SUCCESS_REBOOT_REQUIRED => Ok(PrereqOutcome::RestartRequired),
        ERROR_CANCELLED => Err("Windows permission prompt was declined. Nothing was changed.".into()),
        other => Err(format!("DirectX 9.0c setup failed (exit code {other}).")),
    }
}

pub fn map_vc_exit(code: u32) -> Result<PrereqOutcome, String> {
    match code {
        0 | 1638 => Ok(PrereqOutcome::Done),
        ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED => {
            Ok(PrereqOutcome::RestartRequired)
        }
        ERROR_CANCELLED | 1602 => {
            Err("Windows permission prompt was declined. Nothing was changed.".into())
        }
        1618 => Err("Another Windows installation is already running. Wait for it to finish and retry.".into()),
        other => Err(format!(
            "Visual C++ (x86) installer failed (exit code {other})."
        )),
    }
}

/// Launch Windows' built-in `OptionalFeatures.exe` dialog so users can toggle DirectPlay manually.
pub fn open_windows_optional_features() -> Result<(), String> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = std::path::PathBuf::from(root)
            .join("System32")
            .join("OptionalFeatures.exe");
        std::process::Command::new(&exe)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open Windows Features ({}): {e}", exe.display()))
    }
    #[cfg(not(windows))]
    {
        Err("Windows Optional Features is only available on Windows.".into())
    }
}

/// Spawn a guided background prerequisite install job and stream progress updates over `tx`.
pub fn spawn_install_prereq(
    component: PrereqComponent,
    cancel: Arc<AtomicBool>,
    tx: Sender<PrereqJobProgress>,
) {
    let _ = std::thread::Builder::new()
        .name(format!("crystal-prereq-{component:?}"))
        .spawn(move || {
            let emit = |active: bool,
                        stage: &str,
                        detail: String,
                        percent: u8,
                        restart_required: bool,
                        error: Option<String>| {
                let _ = tx.send(PrereqJobProgress {
                    component,
                    active,
                    stage: stage.to_string(),
                    detail,
                    percent,
                    restart_required,
                    error,
                });
            };

            #[cfg(not(windows))]
            {
                let _ = cancel.load(Ordering::Relaxed);
                emit(
                    false,
                    "Managed by Proton / Wine",
                    format!(
                        "{} is handled automatically by your Proton / Wine prefix on Linux.",
                        component.title()
                    ),
                    100,
                    false,
                    None,
                );
            }

            #[cfg(windows)]
            {
                let res = win32_install::run(component, &cancel, &|stage, detail, pct| {
                    emit(true, stage, detail, pct, false, None);
                });
                match res {
                    Ok(PrereqOutcome::Done) => emit(
                        false,
                        "Installed",
                        format!("{} is ready.", component.title()),
                        100,
                        false,
                        None,
                    ),
                    Ok(PrereqOutcome::RestartRequired) => emit(
                        false,
                        "Restart required",
                        format!("{} installed. Restart Windows to finish enabling it.", component.title()),
                        100,
                        true,
                        None,
                    ),
                    Err(err) => emit(
                        false,
                        if cancel.load(Ordering::Relaxed) {
                            "Cancelled"
                        } else {
                            "Failed"
                        },
                        err.clone(),
                        0,
                        false,
                        Some(err),
                    ),
                }
            }
        });
}

#[cfg(windows)]
mod win32_install {
    use super::*;
    use std::ffi::c_void;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HWND};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HWND,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut c_void,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: HANDLE,
        h_process: HANDLE,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn run_elevated(exe: &Path, args: &str, work_dir: Option<&Path>) -> Result<u32, String> {
        let verb = wide_nul("runas");
        let file = wide_nul(&exe.to_string_lossy());
        let params = wide_nul(args);
        let dir_w = work_dir.map(|d| wide_nul(&d.to_string_lossy()));

        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: std::ptr::null_mut(),
            lp_verb: verb.as_ptr(),
            lp_file: file.as_ptr(),
            lp_parameters: params.as_ptr(),
            lp_directory: dir_w
                .as_ref()
                .map(|w| w.as_ptr())
                .unwrap_or(std::ptr::null()),
            n_show: SW_HIDE,
            h_inst_app: std::ptr::null_mut(),
            lp_id_list: std::ptr::null_mut(),
            lp_class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: std::ptr::null_mut(),
            h_process: std::ptr::null_mut(),
        };

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Ok(err);
        }
        if info.h_process.is_null() {
            return Err("Elevated installer process handle unavailable.".into());
        }
        let mut exit_code: u32 = 1;
        unsafe {
            let _ = WaitForSingleObject(info.h_process, INFINITE);
            let _ = GetExitCodeProcess(info.h_process, &mut exit_code);
            CloseHandle(info.h_process);
        }
        Ok(exit_code)
    }

    fn system_exe(name: &str) -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join(name)
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Result<Self, String> {
            let nonce: u128 = rand::random();
            let dir = std::env::temp_dir().join(format!(
                "CrystalLauncher-{tag}-{}-{nonce:032x}",
                std::process::id(),
            ));
            fs::create_dir(&dir).map_err(|e| format!("Could not create exclusive temp dir: {e}"))?;
            Ok(Self(dir))
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn download_microsoft_installer(
        url: &str,
        dest: &Path,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        if !is_trusted_microsoft_url(url) {
            return Err("Refused untrusted download URL.".into());
        }
        let curl = system_exe("curl.exe");
        if !curl.is_file() {
            return Err("Windows System32\\curl.exe is required to download runtimes.".into());
        }
        let mut child = Command::new(curl)
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .args([
                "--silent",
                "--fail",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "6",
                "--connect-timeout",
                "15",
                "--max-time",
                "300",
                "--max-filesize",
                &MAX_INSTALLER_BYTES.to_string(),
                "--write-out",
                "%{url_effective}",
                "--output",
                &dest.to_string_lossy(),
                "--",
                url,
            ])
            .spawn()
            .map_err(|e| format!("Could not launch curl.exe: {e}"))?;

        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(dest);
                return Err("Download cancelled.".into());
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                let out = child.wait_with_output().map_err(|e| e.to_string())?;
                if !status.success() {
                    let _ = fs::remove_file(dest);
                    return Err("Could not download installer from Microsoft.".into());
                }
                let final_url = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !is_trusted_final_microsoft_url(&final_url) {
                    let _ = fs::remove_file(dest);
                    return Err(format!(
                        "Refused redirected host outside microsoft.com ({final_url})."
                    ));
                }
                // Verify non-empty PE executable header (`MZ`) without buffering 96 MB in RAM.
                let mut f = fs::File::open(dest)
                    .map_err(|e| format!("Could not verify download: {e}"))?;
                let len = f
                    .metadata()
                    .map_err(|e| format!("Could not inspect download: {e}"))?
                    .len();
                let mut mz = [0u8; 2];
                use std::io::Read;
                if len < 64 || f.read_exact(&mut mz).is_err() || &mz != b"MZ" {
                    drop(f);
                    let _ = fs::remove_file(dest);
                    return Err("Downloaded file was not a valid Microsoft executable.".into());
                }
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
    }

    pub fn run(
        component: PrereqComponent,
        cancel: &AtomicBool,
        progress: &dyn Fn(&str, String, u8),
    ) -> Result<PrereqOutcome, String> {
        match component {
            PrereqComponent::DirectPlay => {
                progress(
                    "Enabling DirectPlay…",
                    "Waiting for Windows DISM (check for a UAC prompt)…".into(),
                    45,
                );
                let code = run_elevated(
                    &system_exe("dism.exe"),
                    "/online /enable-feature /featurename:DirectPlay /all /norestart",
                    None,
                )?;
                map_dism_exit(code)
            }
            PrereqComponent::DirectX9 => {
                let scratch = TempDir::new("dx9")?;
                let redist = scratch.0.join("directx_Jun2010_redist.exe");
                progress(
                    "Downloading…",
                    "Downloading DirectX 9.0c End-User Runtime (~96 MB) from download.microsoft.com…"
                        .into(),
                    25,
                );
                download_microsoft_installer(DIRECTX9_URL, &redist, cancel)?;
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled.".into());
                }
                progress(
                    "Verifying…",
                    "Verifying SHA-256 checksum and Microsoft Authenticode signature…".into(),
                    60,
                );
                // Hold a strict `FILE_SHARE_READ`-only lock across SHA-256 + Authenticode + UAC
                // elevation so no Medium-IL process can modify or swap `directx_Jun2010_redist.exe`.
                let mut locked_redist = crate::util::open_locked_share_read(&redist)
                    .map_err(|e| format!("Could not lock DirectX archive: {e}"))?;
                let actual_sha = crate::util::sha256_open_file_hex(&mut locked_redist)
                    .map_err(|e| format!("Could not hash DirectX archive: {e}"))?;
                if !actual_sha.eq_ignore_ascii_case(DIRECTX9_REDIST_SHA256) {
                    drop(locked_redist);
                    return Err(
                        "DirectX 9.0c archive failed its pinned Microsoft SHA-256 integrity check."
                            .into(),
                    );
                }
                crate::util::verify_authenticode(&redist, true)?;

                progress(
                    "Installing…",
                    "Unpacking and running Microsoft DXSETUP.exe silently (approve the single UAC prompt)…"
                        .into(),
                    80,
                );
                let ps_exe = system_exe(r"WindowsPowerShell\v1.0\powershell.exe");
                let code = if ps_exe.is_file() {
                    let script = build_elevated_dx9_ps_script(&redist);
                    let encoded = encode_powershell_encoded_command(&script);
                    let args = format!(
                        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"
                    );
                    run_elevated(&ps_exe, &args, Some(&scratch.0))?
                } else {
                    let admin_unpack = PathBuf::from(
                        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
                    )
                    .join("Temp")
                    .join(format!("CrystalDX9-{:032x}", rand::random::<u128>()));
                    let t_arg = format_dx9_extract_arg(&admin_unpack);
                    let dxsetup = admin_unpack.join("DXSETUP.exe");
                    let cmd_line = format!(
                        "/d /s /c \"\"{}\" /Q {t_arg} && \"{}\" /silent & set \"EC=!ERRORLEVEL!\" & rmdir /s /q \"{}\" >nul 2>&1\"",
                        redist.display(),
                        dxsetup.display(),
                        admin_unpack.display()
                    );
                    run_elevated(&system_exe("cmd.exe"), &cmd_line, Some(&scratch.0))?
                };
                drop(locked_redist);
                map_dxsetup_exit(code)
            }
            PrereqComponent::VcRedistX86 => {
                let scratch = TempDir::new("vcredist")?;
                let installer = scratch.0.join("vc_redist.x86.exe");
                progress(
                    "Downloading…",
                    "Downloading Visual C++ 2015–2022 (x86) from Microsoft…".into(),
                    35,
                );
                download_microsoft_installer(VCREDIST_X86_URL, &installer, cancel)?;
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled.".into());
                }
                progress(
                    "Verifying…",
                    "Verifying Microsoft Authenticode certificate chain…".into(),
                    65,
                );
                let _locked_installer = crate::util::open_locked_share_read(&installer)
                    .map_err(|e| format!("Could not lock Visual C++ installer: {e}"))?;
                crate::util::verify_authenticode(&installer, true)?;

                progress(
                    "Installing…",
                    "Running Visual C++ (x86) setup silently (check for a UAC prompt)…".into(),
                    80,
                );
                let code = run_elevated(&installer, "/install /quiet /norestart", Some(&scratch.0))?;
                drop(_locked_installer);
                map_vc_exit(code)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prereq_plans_and_exit_codes_map_cleanly() {
        for comp in [
            PrereqComponent::DirectPlay,
            PrereqComponent::DirectX9,
            PrereqComponent::VcRedistX86,
        ] {
            let p = plan(comp);
            assert!(!p.steps.is_empty());
            assert!(!p.command_preview.is_empty());
            assert!(p.needs_elevation);
        }

        assert_eq!(map_dism_exit(0), Ok(PrereqOutcome::Done));
        assert_eq!(map_dism_exit(3010), Ok(PrereqOutcome::RestartRequired));
        assert!(map_dism_exit(1223).unwrap_err().contains("declined"));
        assert!(map_dism_exit(0x800F_081F).unwrap_err().contains("Windows Update"));

        assert_eq!(map_vc_exit(0), Ok(PrereqOutcome::Done));
        assert_eq!(map_vc_exit(1638), Ok(PrereqOutcome::Done));
        assert_eq!(map_vc_exit(3010), Ok(PrereqOutcome::RestartRequired));
        assert!(map_vc_exit(1618).unwrap_err().contains("already running"));

        assert_eq!(map_dxsetup_exit(0), Ok(PrereqOutcome::Done));
        assert_eq!(map_dxsetup_exit(3010), Ok(PrereqOutcome::RestartRequired));
    }

    #[test]
    fn microsoft_url_allowlist_rejects_untrusted_hosts() {
        assert!(is_trusted_microsoft_url(
            "https://download.microsoft.com/download/8/4/A/directx_Jun2010_redist.exe"
        ));
        assert!(is_trusted_microsoft_url(
            "https://aka.ms/vs/17/release/vc_redist.x86.exe"
        ));
        assert!(is_trusted_microsoft_url(
            "https://download.visualstudio.microsoft.com/foo.exe"
        ));
        assert!(!is_trusted_microsoft_url("http://download.microsoft.com/foo.exe"));
        assert!(!is_trusted_microsoft_url("https://microsoft.com.evil.example/foo.exe"));
        assert!(!is_trusted_microsoft_url("https://user@download.microsoft.com/foo.exe"));

        // Post-redirect final URL allowlist must reject `aka.ms` link shorteners.
        assert!(!is_trusted_final_microsoft_url(
            "https://aka.ms/vs/17/release/vc_redist.x86.exe"
        ));
        assert!(is_trusted_final_microsoft_url(
            "https://download.visualstudio.microsoft.com/download/pr/vc_redist.x86.exe"
        ));
        assert!(is_trusted_final_microsoft_url(
            "https://download.microsoft.com/download/8/4/A/directx_Jun2010_redist.exe"
        ));
    }

    #[test]
    fn dx9_quoting_sha256_pin_and_encoded_command_handle_spaces_and_metacharacters() {
        assert_eq!(DIRECTX9_REDIST_SHA256.len(), 64);
        assert!(DIRECTX9_REDIST_SHA256.bytes().all(|b| b.is_ascii_hexdigit()));

        let spaced = Path::new(r"C:\Users\First Last & Co\AppData\Local\Temp\unpacked");
        assert_eq!(
            format_dx9_extract_arg(spaced),
            r#"/T:"C:\Users\First Last & Co\AppData\Local\Temp\unpacked""#
        );

        let script = build_elevated_dx9_ps_script(Path::new(
            r"C:\Users\Alice's PC\Temp\directx_Jun2010_redist.exe",
        ));
        assert!(script.contains(r"C:\Users\Alice''s PC\Temp\directx_Jun2010_redist.exe"));
        assert!(script.contains("Get-AuthenticodeSignature"));
        assert!(script.contains("DXSETUP.exe"));

        let b64 = encode_powershell_encoded_command("Write-Output 'ok'");
        let raw = crate::import::decode_base64(&b64).unwrap();
        let utf16: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        assert_eq!(String::from_utf16(&utf16).unwrap(), "Write-Output 'ok'");
    }
}
