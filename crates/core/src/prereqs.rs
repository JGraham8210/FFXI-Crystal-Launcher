//! Guided Windows component installer for FINAL FANTASY XI prerequisites:
//! - **DirectPlay** (`dism.exe /online /enable-feature /featurename:DirectPlay /all /norestart`,
//!   plus manual `OptionalFeatures.exe` fallback)
//! - **DirectX 9.0c End-User Runtime (June 2010)** (`download.microsoft.com`)
//! - **Visual C++ 2015–2022 Redistributable (x86)** (`aka.ms/vs/17/release/vc_redist.x86.exe`)
//!
//! Uses hardened system `curl.exe` (`http.rs`) with HTTPS and Microsoft host checks plus
//! Win32 `ShellExecuteExW("runas")` elevation only after user confirmation.

use crate::http::{host_matches_domain, parse_https_host};
#[cfg(any(windows, test))]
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
    parse_https_host(url)
        .is_some_and(|host| host == "aka.ms" || host_matches_domain(&host, "microsoft.com"))
}

/// Strict HTTPS host allowlist for post-redirect final download URLs (`aka.ms` shortener disallowed).
pub fn is_trusted_final_microsoft_url(url: &str) -> bool {
    parse_https_host(url).is_some_and(|host| host_matches_domain(&host, "microsoft.com"))
}

/// Standard RFC 4648 Base64 encoder used to safely pass arbitrary paths/scripts into PowerShell.
#[cfg(any(windows, test))]
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Build a PowerShell expression that decodes a Base64-encoded UTF-8 string literal, completely
/// eliminating ASCII quote and Unicode smart-quote (`U+2018..U+201B`) syntax injection.
#[cfg(any(windows, test))]
pub(crate) fn ps_b64_utf8_literal(raw: &str) -> String {
    let b64 = encode_base64(raw.as_bytes());
    format!("[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}'))")
}

/// Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand` so arbitrary Windows paths
/// containing spaces or shell metacharacters never break `cmd.exe` quoting.
#[cfg(any(windows, test))]
pub(crate) fn encode_powershell_encoded_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    encode_base64(&bytes)
}

/// Build the single-elevation PowerShell script that unpacks the verified `directx_Jun2010_redist.exe`
/// into an Administrators/SYSTEM-only staging directory, verifies `DXSETUP.exe`'s Microsoft-chained
/// Authenticode signature via `verifier_exe --verify-ms-authenticode`, runs `DXSETUP.exe /silent`,
/// cleans up, and forwards `DXSETUP.exe`'s exit code.
#[cfg(any(windows, test))]
pub(crate) fn build_elevated_dx9_ps_script(redist_exe: &Path, verifier_exe: &Path) -> String {
    let redist_expr = ps_b64_utf8_literal(&redist_exe.to_string_lossy());
    let verifier_expr = ps_b64_utf8_literal(&verifier_exe.to_string_lossy());
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $redist = {redist_expr}\n\
         $verifier = {verifier_expr}\n\
         $unpack = Join-Path $env:SystemRoot ('Temp\\CrystalDX9-' + [guid]::NewGuid().ToString('N'))\n\
         New-Item -ItemType Directory -Path $unpack -Force | Out-Null\n\
         try {{\n\
             & \"$env:SystemRoot\\System32\\icacls.exe\" $unpack /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null\n\
             if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n\
             $tArg = '/T:\"' + $unpack + '\"'\n\
             $p1 = Start-Process -FilePath $redist -ArgumentList @('/Q', $tArg) -Wait -PassThru -WindowStyle Hidden\n\
             if ($p1.ExitCode -ne 0) {{ exit $p1.ExitCode }}\n\
             $dxsetup = Join-Path $unpack 'DXSETUP.exe'\n\
             if (-not (Test-Path -LiteralPath $dxsetup)) {{ exit 2 }}\n\
             $dxArg = '\"' + $dxsetup + '\"'\n\
             $pv = Start-Process -FilePath $verifier -ArgumentList @('--verify-ms-authenticode', $dxArg) -Wait -PassThru -WindowStyle Hidden\n\
             if ($pv.ExitCode -ne 0) {{ exit $pv.ExitCode }}\n\
             $p2 = Start-Process -FilePath $dxsetup -ArgumentList '/silent' -WorkingDirectory $unpack -Wait -PassThru -WindowStyle Hidden\n\
             exit $p2.ExitCode\n\
         }} finally {{\n\
             Remove-Item -LiteralPath $unpack -Recurse -Force -ErrorAction SilentlyContinue\n\
         }}"
    )
}

/// Normalize a `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` path (`\\?\C:\...` or
/// `\\?\UNC\server\share\...`) into a standard Win32 path for `WinVerifyTrust` and `ShellExecuteExW`.
#[cfg(any(windows, test))]
pub(crate) fn normalize_win32_final_path(raw: &str) -> Option<std::path::PathBuf> {
    let trimmed = raw.trim_end_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(unc_rest) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        if unc_rest.is_empty() {
            return None;
        }
        return Some(std::path::PathBuf::from(format!(r"\\{unc_rest}")));
    }
    if let Some(dos_rest) = trimmed.strip_prefix(r"\\?\") {
        let bytes = dos_rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return Some(std::path::PathBuf::from(dos_rest));
        }
    }
    Some(std::path::PathBuf::from(trimmed))
}

/// Escape `!` inside double-quoted `cmd.exe /v:on` arguments so delayed expansion preserves
/// literal exclamation marks in paths while expanding `!ERRORLEVEL!` / `!EC!`.
/// Rejects `"`, `%` (blocking `%VAR%` expansion inside quotes), and control characters.
#[cfg(any(windows, test))]
fn escape_cmd_delayed_path(path: &Path) -> Result<String, String> {
    let raw = path.display().to_string();
    if raw.is_empty() || raw.contains(['"', '%']) || raw.chars().any(char::is_control) {
        return Err("Installer path contains invalid or unsafe Windows shell characters.".into());
    }
    Ok(raw.replace('!', "^!"))
}

/// Build the single-elevation `cmd.exe /v:on /d /s /c` fallback when PowerShell is unavailable:
/// locks `admin_unpack` to Administrators/SYSTEM via `icacls.exe`, extracts the verified redist,
/// runs the same Microsoft Authenticode verification on `DXSETUP.exe` via `verifier_exe`,
/// runs `DXSETUP.exe /silent`, preserves its exit code across `rmdir`, and returns it via `exit`.
#[cfg(any(windows, test))]
pub(crate) fn build_elevated_dx9_cmd_args(
    redist_exe: &Path,
    admin_unpack: &Path,
    icacls_exe: &Path,
    verifier_exe: &Path,
) -> Result<String, String> {
    let redist = escape_cmd_delayed_path(redist_exe)?;
    let unpack = escape_cmd_delayed_path(admin_unpack)?;
    let icacls = escape_cmd_delayed_path(icacls_exe)?;
    let verifier = escape_cmd_delayed_path(verifier_exe)?;
    let dxsetup = escape_cmd_delayed_path(&admin_unpack.join("DXSETUP.exe"))?;
    Ok(format!(
        "/v:on /d /s /c \"mkdir \"{unpack}\" \
         && \"{icacls}\" \"{unpack}\" /inheritance:r /grant:r \"*S-1-5-32-544:(OI)(CI)F\" \"*S-1-5-18:(OI)(CI)F\" >nul \
         && \"{redist}\" /Q /T:\"{unpack}\" \
         && \"{verifier}\" --verify-ms-authenticode \"{dxsetup}\" \
         && \"{dxsetup}\" /silent \
         & set \"EC=!ERRORLEVEL!\" \
         & rmdir /s /q \"{unpack}\" >nul 2>&1 \
         & exit !EC!\""
    ))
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
        let exe = crate::util::system_exe("OptionalFeatures.exe");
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
            let emit = |active: bool, stage: &str, detail: String, percent: u8, restart_required: bool, error: Option<String>| {
                let _ = tx.send(PrereqJobProgress {
                    component, active, stage: stage.to_string(), detail, percent, restart_required, error,
                });
            };

            #[cfg(not(windows))]
            {
                let _ = cancel.load(Ordering::Relaxed);
                let msg = format!("{} is handled automatically by your Proton / Wine prefix on Linux.", component.title());
                emit(false, "Managed by Proton / Wine", msg, 100, false, None);
            }

            #[cfg(windows)]
            {
                let res = win32_install::run(component, &cancel, &|stage, detail, pct| {
                    emit(true, stage, detail, pct, false, None);
                });
                match res {
                    Ok(PrereqOutcome::Done) => {
                        emit(false, "Installed", format!("{} is ready.", component.title()), 100, false, None);
                    }
                    Ok(PrereqOutcome::RestartRequired) => {
                        let msg = format!("{} installed. Restart Windows to finish enabling it.", component.title());
                        emit(false, "Restart required", msg, 100, true, None);
                    }
                    Err(err) => {
                        let stage = if cancel.load(Ordering::Relaxed) { "Cancelled" } else { "Failed" };
                        emit(false, stage, err.clone(), 0, false, Some(err));
                    }
                }
            }
        });
}

#[cfg(any(windows, test))]
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
#[cfg(any(windows, test))]
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;

/// Fail closed on every NTFS reparse point tag except Windows Cloud Files / OneDrive
/// (`IO_REPARSE_TAG_CLOUD`..`IO_REPARSE_TAG_CLOUD_F`, `0x9000_001A`..`0x9000_F01A`).
#[cfg(any(windows, test))]
fn is_disallowed_reparse_tag(tag: u32) -> bool {
    (tag & !IO_REPARSE_TAG_CLOUD_MASK) != IO_REPARSE_TAG_CLOUD_BASE
}

#[cfg(windows)]
mod win32_install {
    use super::*;
    use crate::http::{download_file_to_path, FileDownloadSpec, HttpError};
    use crate::util::{
        open_locked_share_read, run_elevated_windows, sha256_open_file_hex, system_exe,
        system_powershell, verify_authenticode, wide_nul, ScratchDir,
    };
    use std::ffi::c_void;
    use std::fs;
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Component, Path, PathBuf};
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetFileAttributesExW, GetFileExInfoStandard,
        GetFinalPathNameByHandleW, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    fn ensure_no_reparse_ancestors(path: &Path) -> Result<(), String> {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            let wide = wide_nul(cur.as_os_str());
            let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { core::mem::zeroed() };
            let ok = unsafe {
                GetFileAttributesExW(
                    wide.as_ptr(),
                    GetFileExInfoStandard,
                    (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "Could not inspect path attributes for '{}'.",
                    cur.display()
                ));
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                let mut find_data: WIN32_FIND_DATAW = unsafe { core::mem::zeroed() };
                let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut find_data) };
                if handle == INVALID_HANDLE_VALUE {
                    return Err(format!(
                        "Could not inspect reparse tag for '{}'.",
                        cur.display()
                    ));
                }
                unsafe {
                    FindClose(handle);
                }
                if is_disallowed_reparse_tag(find_data.dwReserved0) {
                    return Err(format!(
                        "Refusing installer path traversing reparse point or junction '{}'.",
                        cur.display()
                    ));
                }
            }
        }
        Ok(())
    }

    fn final_path_for_open_file(file: &fs::File) -> Result<PathBuf, String> {
        let handle = file.as_raw_handle() as HANDLE;
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0)
        } as usize;
        if len == 0 {
            return Err("GetFinalPathNameByHandleW failed on locked installer handle.".into());
        }
        let actual_len = if len >= buf.len() {
            if len > 32_768 {
                return Err("Resolved installer path exceeded Win32 path limit.".into());
            }
            buf.resize(len + 1, 0);
            let retry = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0)
            } as usize;
            if retry == 0 || retry >= buf.len() {
                return Err(
                    "GetFinalPathNameByHandleW retry failed on locked installer handle.".into(),
                );
            }
            retry
        } else {
            len
        };
        let raw = String::from_utf16_lossy(&buf[..actual_len]);
        normalize_win32_final_path(&raw)
            .ok_or_else(|| "Resolved installer path was empty.".into())
    }

    /// Lock `path` with `FILE_SHARE_READ` only, resolve its canonical kernel handle path via
    /// `GetFinalPathNameByHandleW`, and verify neither `path` nor `final_path` traverses any
    /// NTFS junction/symlink (`FILE_ATTRIBUTE_REPARSE_POINT`) while the lock handle is open.
    fn open_locked_verified_no_reparse(path: &Path) -> Result<(fs::File, PathBuf), String> {
        ensure_no_reparse_ancestors(path)?;
        let file = open_locked_share_read(path)
            .map_err(|e| format!("Could not lock '{}': {e}", path.display()))?;
        ensure_no_reparse_ancestors(path)?;
        let final_path = final_path_for_open_file(&file)?;
        ensure_no_reparse_ancestors(&final_path)?;
        Ok((file, final_path))
    }

    fn run_elevated(exe: &Path, args: &str, work_dir: Option<&Path>) -> Result<u32, String> {
        match run_elevated_windows(exe, Some(args), work_dir, false, false) {
            Ok(exit_code) => Ok(exit_code),
            Err(0) => Err("Elevated installer process handle unavailable.".into()),
            Err(win32_err) => Ok(win32_err),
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
        let spec = FileDownloadSpec {
            url,
            dest,
            headers: &[],
            expected_size: None,
            max_bytes: MAX_INSTALLER_BYTES,
            max_redirs: 6,
            connect_timeout_secs: 15,
            max_time_secs: Some(300),
            retries: 0,
            http2: false,
            allow_resume: false,
        };
        download_file_to_path(
            &spec,
            cancel,
            None,
            &is_trusted_final_microsoft_url,
            |_, _| {},
        )
        .map_err(|e| match e {
            HttpError::MissingCurl => {
                "Windows System32\\curl.exe is required to download runtimes.".into()
            }
            HttpError::Cancelled => "Download cancelled.".into(),
            HttpError::DisallowedUrl(msg) => msg,
            _ => "Could not download installer from Microsoft.".into(),
        })?;

        let mut f = fs::File::open(dest).map_err(|e| format!("Could not verify download: {e}"))?;
        let len = f
            .metadata()
            .map_err(|e| format!("Could not inspect download: {e}"))?
            .len();
        let mut header = [0u8; 512];
        let n = f.read(&mut header).unwrap_or(0);
        if len < 64 || !crate::util::is_valid_pe(&header[..n]) {
            drop(f);
            let _ = fs::remove_file(dest);
            return Err("Downloaded file was not a valid Microsoft executable.".into());
        }
        Ok(())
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
                let scratch = ScratchDir::new_in(&std::env::temp_dir(), "CrystalLauncher-dx9")
                    .map_err(|e| format!("Could not create exclusive temp dir: {e}"))?;
                let redist = scratch.path().join("directx_Jun2010_redist.exe");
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
                // elevation and verify zero reparse-point ancestors so no Medium-IL process can
                // modify, swap, or junction-retarget `directx_Jun2010_redist.exe`.
                let (mut locked_redist, final_redist) =
                    open_locked_verified_no_reparse(&redist)?;
                let actual_sha = sha256_open_file_hex(&mut locked_redist)
                    .map_err(|e| format!("Could not hash DirectX archive: {e}"))?;
                if !actual_sha.eq_ignore_ascii_case(DIRECTX9_REDIST_SHA256) {
                    drop(locked_redist);
                    return Err(
                        "DirectX 9.0c archive failed its pinned Microsoft SHA-256 integrity check."
                            .into(),
                    );
                }
                verify_authenticode(&final_redist, true)?;

                progress(
                    "Installing…",
                    "Unpacking and running Microsoft DXSETUP.exe silently (approve the single UAC prompt)…"
                        .into(),
                    80,
                );
                let self_exe = std::env::current_exe().map_err(|e| {
                    format!("Could not locate launcher binary to verify DXSETUP.exe: {e}")
                })?;
                let (locked_self, final_self) = open_locked_verified_no_reparse(&self_exe)?;
                let work_dir = final_redist.parent().unwrap_or_else(|| scratch.path());
                let ps_exe = system_powershell();
                let code = if ps_exe.is_file() {
                    let script = build_elevated_dx9_ps_script(&final_redist, &final_self);
                    let encoded = encode_powershell_encoded_command(&script);
                    let args = format!(
                        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"
                    );
                    run_elevated(&ps_exe, &args, Some(work_dir))?
                } else {
                    let admin_unpack = crate::util::windows_temp_dir()
                        .join(format!("CrystalDX9-{:032x}", rand::random::<u128>()));
                    let cmd_line = build_elevated_dx9_cmd_args(
                        &final_redist,
                        &admin_unpack,
                        &system_exe("icacls.exe"),
                        &final_self,
                    )?;
                    run_elevated(&system_exe("cmd.exe"), &cmd_line, Some(work_dir))?
                };
                drop(locked_self);
                drop(locked_redist);
                map_dxsetup_exit(code)
            }
            PrereqComponent::VcRedistX86 => {
                let scratch = ScratchDir::new_in(&std::env::temp_dir(), "CrystalLauncher-vcredist")
                    .map_err(|e| format!("Could not create exclusive temp dir: {e}"))?;
                let installer = scratch.path().join("vc_redist.x86.exe");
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
                let (locked_installer, final_installer) =
                    open_locked_verified_no_reparse(&installer)?;
                verify_authenticode(&final_installer, true)?;

                progress(
                    "Installing…",
                    "Running Visual C++ (x86) setup silently (check for a UAC prompt)…".into(),
                    80,
                );
                let work_dir = final_installer.parent().unwrap_or_else(|| scratch.path());
                let code = run_elevated(
                    &final_installer,
                    "/install /quiet /norestart",
                    Some(work_dir),
                )?;
                drop(locked_installer);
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

        let redist_path = r"C:\Users\Alice’s PC; calc.exe\Temp\directx_Jun2010_redist.exe";
        let verifier_path = r"C:\Program Files\Alice's ‘Crystal’\crystal.exe";
        let script = build_elevated_dx9_ps_script(
            Path::new(redist_path),
            Path::new(verifier_path),
        );
        assert!(
            !script.contains('\u{2019}') && !script.contains('\u{2018}') && !script.contains("calc.exe"),
            "PowerShell script must not embed raw path characters or Unicode smart quotes"
        );
        let expected_redist_b64 = encode_base64(redist_path.as_bytes());
        let expected_verifier_b64 = encode_base64(verifier_path.as_bytes());
        assert!(script.contains(&format!(
            "[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{expected_redist_b64}'))"
        )));
        assert!(script.contains(&format!(
            "[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{expected_verifier_b64}'))"
        )));
        assert_eq!(
            String::from_utf8(crate::import::decode_base64(&expected_redist_b64).unwrap()).unwrap(),
            redist_path
        );
        assert!(script.contains("--verify-ms-authenticode"));
        assert!(script.contains("DXSETUP.exe"));

        // `escape_cmd_delayed_path` / `build_elevated_dx9_cmd_args` must reject `%VAR%` and control chars.
        assert!(
            build_elevated_dx9_cmd_args(
                Path::new(r"C:\Users\%TEMP%\directx_Jun2010_redist.exe"),
                Path::new(r"C:\Windows\Temp\CrystalDX9-1234"),
                Path::new(r"C:\Windows\System32\icacls.exe"),
                Path::new(r"C:\Crystal\crystal.exe"),
            )
            .is_err()
        );
        assert!(
            escape_cmd_delayed_path(Path::new("C:\\Users\\Alice\x07\\directx.exe")).is_err()
        );
        assert!(
            escape_cmd_delayed_path(Path::new("C:\\Users\\Alice\t\\directx.exe")).is_err()
        );

        assert_eq!(
            normalize_win32_final_path("\\\\?\\C:\\Users\\Alice\\Temp\\vc_redist.x86.exe\0"),
            Some(std::path::PathBuf::from(r"C:\Users\Alice\Temp\vc_redist.x86.exe"))
        );
        assert_eq!(
            normalize_win32_final_path(r"\\?\UNC\fileserver\share\Crystal\crystal.exe"),
            Some(std::path::PathBuf::from(r"\\fileserver\share\Crystal\crystal.exe"))
        );
        assert_eq!(normalize_win32_final_path("   \0"), None);

        let cmd_args = build_elevated_dx9_cmd_args(
            Path::new(r"C:\Users\Alex!\Temp\directx_Jun2010_redist.exe"),
            Path::new(r"C:\Windows\Temp\CrystalDX9-1234"),
            Path::new(r"C:\Windows\System32\icacls.exe"),
            Path::new(r"C:\Crystal\crystal.exe"),
        )
        .unwrap();
        assert!(cmd_args.starts_with("/v:on /d /s /c "));
        assert!(cmd_args.contains(r"C:\Users\Alex^!\Temp\directx_Jun2010_redist.exe"));
        assert!(cmd_args.contains("icacls.exe"));
        assert!(cmd_args.contains("--verify-ms-authenticode"));
        assert!(cmd_args.contains("DXSETUP.exe"));
        assert!(cmd_args.contains(r#"set "EC=!ERRORLEVEL!""#));
        assert!(cmd_args.contains("exit !EC!"));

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

    #[test]
    fn reparse_tag_policy_is_fail_closed_except_onedrive_cloud() {
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
        const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

        assert!(is_disallowed_reparse_tag(0));
        assert!(is_disallowed_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(is_disallowed_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(is_disallowed_reparse_tag(IO_REPARSE_TAG_LX_SYMLINK));
        assert!(is_disallowed_reparse_tag(IO_REPARSE_TAG_APPEXECLINK));
        assert!(is_disallowed_reparse_tag(0x8000_0013));
        assert!(is_disallowed_reparse_tag(0xDEAD_BEEF));

        // OneDrive Cloud Files API reparse tags (`IO_REPARSE_TAG_CLOUD`..`IO_REPARSE_TAG_CLOUD_F`)
        for nibble in 0u32..=0xF {
            let cloud_tag = IO_REPARSE_TAG_CLOUD_BASE | (nibble << 12);
            assert!(
                !is_disallowed_reparse_tag(cloud_tag),
                "OneDrive cloud reparse tag {cloud_tag:#x} must be permitted"
            );
        }
    }
}
