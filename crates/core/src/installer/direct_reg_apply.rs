//! Platform backends for `direct_reg::RegistrationPlan`:
//! - Windows: native Win32 32-bit registry (`KEY_WOW64_32KEY`), `System32\icacls.exe`,
//!   `System32\dism.exe`, and `WinVerifyTrust`-verified `DXSETUP.exe /silent`.
//! - Linux/Wine: UTF-16LE Registry Editor v5.00 `.reg` generator (correct `Wow6432Node` routing,
//!   `.reg` injection prevention, and `overwrite: false` preservation against `system.reg`) +
//!   `regedit.exe /s` import.

#[cfg(any(test, not(target_os = "windows")))]
use super::direct_reg::strip_prefix_ascii_ci;
use super::direct_reg::{
    validate_registration_plan_for_apply, RegEntry, RegRoot, RegValueKind, RegistrationPlan,
};
use super::InstallerError;
#[cfg(any(test, not(target_os = "windows")))]
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

// ─── Windows Native Elevated Registration Implementation ──────────────────────

/// Returns `true` when all 6 June 2010 DirectX 9/10/11 runtime DLLs exist in `SysWOW64`.
#[cfg(target_os = "windows")]
pub fn has_directx_jun2010_dlls() -> bool {
    let wow64 = crate::util::system_wow64_dir();
    [
        "d3dx9_43.dll",
        "xinput1_3.dll",
        "D3DCompiler_43.dll",
        "d3dx11_43.dll",
        "XAudio2_7.dll",
        "X3DAudio1_7.dll",
    ]
    .iter()
    .all(|dll| wow64.join(dll).is_file())
}

/// Returns `true` when Windows DirectPlay 32-bit DLLs exist in `SysWOW64`.
#[cfg(target_os = "windows")]
pub fn has_directplay_dlls() -> bool {
    let wow64 = crate::util::system_wow64_dir();
    ["dpnhpast.dll", "dpnet.dll", "dplayx.dll"]
        .iter()
        .all(|dll| wow64.join(dll).is_file())
}

/// Copy only allowlisted DirectX June 2010 redistributable files into an Admin-only locked
/// `%SystemRoot%\Temp` scratch directory, lock and verify Microsoft Authenticode signatures on
/// `DXSETUP.exe`, `DSETUP.dll`, and `dsetup32.dll`, and run `DXSETUP.exe /silent`.
#[cfg(target_os = "windows")]
fn run_verified_dxsetup_elevated(dx_dir: &Path) -> Result<(), InstallerError> {
    use crate::util::{
        is_real_dir, is_real_file, open_locked_share_read, reject_ancestor_symlinks, system_exe,
        verify_authenticode, windows_temp_dir, ScratchDir,
    };
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    reject_ancestor_symlinks(dx_dir).map_err(|e| InstallerError::Setup(e.to_string()))?;
    if !is_real_dir(dx_dir) || !is_real_file(&dx_dir.join("DXSETUP.exe")) {
        return Ok(());
    }

    let stage = ScratchDir::new_in(&windows_temp_dir(), "CrystalDX9")
        .map_err(|e| InstallerError::Setup(format!("create DirectX staging dir: {e}")))?;
    let icacls = system_exe("icacls.exe");
    let acl_ok = Command::new(&icacls)
        .creation_flags(CREATE_NO_WINDOW)
        .arg(stage.path())
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
            "/Q",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !acl_ok {
        return Err(InstallerError::Setup(
            "failed to lock DirectX staging directory ACL".into(),
        ));
    }

    for entry in std::fs::read_dir(dx_dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let low = name_str.to_ascii_lowercase();
        let allowed = matches!(low.as_str(), "dxsetup.exe" | "dsetup.dll" | "dsetup32.dll")
            || low.ends_with(".cab");
        if !allowed || name_str.contains(['\\', '/', ':']) {
            continue;
        }
        std::fs::copy(entry.path(), stage.path().join(&fname))?;
    }

    let mut locks = Vec::with_capacity(3);
    for pe in ["DXSETUP.exe", "DSETUP.dll", "dsetup32.dll"] {
        let p = stage.path().join(pe);
        let lock = open_locked_share_read(&p)
            .map_err(|e| InstallerError::Setup(format!("lock {pe} for verification: {e}")))?;
        verify_authenticode(&p, true)
            .map_err(|e| InstallerError::Setup(format!("Authenticode check failed for {pe}: {e}")))?;
        locks.push(lock);
    }

    let staged_dxsetup = stage.path().join("DXSETUP.exe");
    let _ = Command::new(&staged_dxsetup)
        .creation_flags(CREATE_NO_WINDOW)
        .arg("/silent")
        .current_dir(stage.path())
        .status();
    drop(locks);
    Ok(())
}

/// Apply a validated `RegistrationPlan` directly to the live Windows registry (must run elevated).
#[cfg(target_os = "windows")]
pub fn apply_registration_plan_windows(plan: &RegistrationPlan) -> Result<(), InstallerError> {
    use crate::util::{reject_ancestor_symlinks, reject_symlinks_in_tree, system_exe};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    validate_registration_plan_for_apply(plan)?;

    for entry in &plan.reg_entries {
        write_win32_reg_entry(entry, &plan.pol_dir, &plan.ffxi_dir)?;
    }

    for arp in &plan.arp_entries {
        let base = format!(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
            arp.product_code
        );
        for (name, val) in [
            ("DisplayName", RegValueKind::Sz(arp.display_name.clone())),
            ("DisplayVersion", RegValueKind::Sz(arp.display_version.clone())),
            ("Publisher", RegValueKind::Sz(arp.publisher.clone())),
            (
                "InstallLocation",
                RegValueKind::Sz(arp.install_location.clone()),
            ),
            ("NoModify", RegValueKind::Dword(1)),
            ("NoRepair", RegValueKind::Dword(1)),
        ] {
            write_win32_reg_entry(
                &RegEntry {
                    root: RegRoot::Hklm32,
                    key: base.clone(),
                    name: name.into(),
                    value: val,
                    overwrite: true,
                },
                &plan.pol_dir,
                &plan.ffxi_dir,
            )?;
        }
    }

    let icacls = system_exe("icacls.exe");
    for dir in &plan.grant_acl_dirs {
        let p = Path::new(dir);
        reject_ancestor_symlinks(p).map_err(|e| InstallerError::Setup(e.to_string()))?;
        let _ = std::fs::create_dir_all(p);
        reject_symlinks_in_tree(p).map_err(|e| InstallerError::Setup(e.to_string()))?;
        let _ = Command::new(&icacls)
            .creation_flags(CREATE_NO_WINDOW)
            .arg(p)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)M", "/Q", "/L"])
            .status();
    }

    if plan.check_prereqs {
        if !has_directplay_dlls() {
            let dism = system_exe("dism.exe");
            let _ = Command::new(dism)
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "/online",
                    "/enable-feature",
                    "/featurename:DirectPlay",
                    "/all",
                    "/norestart",
                ])
                .status();
        }
        if !has_directx_jun2010_dlls()
            && let Some(ref dx_dir) = plan.dx_redist_dir
        {
            run_verified_dxsetup_elevated(Path::new(dx_dir))?;
        }
    }

    // Write `InstallFolder` (1000 & 0001) LAST so discovery only sees a complete install.
    for entry in &plan.deferred_install_folders {
        write_win32_reg_entry(entry, &plan.pol_dir, &plan.ffxi_dir)?;
    }

    Ok(())
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn is_playonline_com_path(existing: &str, pol_dir: &str, ffxi_dir: &str) -> bool {
    let low = existing.replace('/', "\\").to_ascii_lowercase();
    let pol_low = pol_dir
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let ffxi_low = ffxi_dir
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let in_dir = |root: &str| {
        !root.is_empty()
            && (low == root
                || (low.starts_with(root) && low.as_bytes().get(root.len()) == Some(&b'\\')))
    };
    in_dir(&pol_low)
        || in_dir(&ffxi_low)
        || low.contains("\\playonline\\")
        || low.contains("\\playonlineviewer\\")
        || low.contains("\\final fantasy xi\\")
}

#[cfg(target_os = "windows")]
fn read_win32_reg_sz(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name_ptr: *const u16,
) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ, RegQueryValueExW};

    let mut ty = 0u32;
    let mut sz = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut sz,
        )
    };
    if rc != ERROR_SUCCESS || sz < 2 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }
    let words = (sz as usize).div_ceil(2).min(4096);
    let mut buf = vec![0u16; words];
    let mut out_sz = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut out_sz,
        )
    };
    if rc2 != ERROR_SUCCESS {
        return None;
    }
    let len = (out_sz as usize / 2).min(buf.len());
    let trimmed = buf[..len]
        .iter()
        .position(|&c| c == 0)
        .map_or(&buf[..len], |z| &buf[..z]);
    let existing = String::from_utf16_lossy(trimmed).trim().to_string();
    (!existing.is_empty()).then_some(existing)
}

#[cfg(target_os = "windows")]
fn read_hkcr_subkey_default_sz(subkey: &str, wow_flag: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    };

    let full = format!("SOFTWARE\\Classes\\{subkey}");
    let full_w: Vec<u16> = full.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            full_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | wow_flag,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let val = read_win32_reg_sz(hkey, std::ptr::null());
    unsafe {
        RegCloseKey(hkey);
    }
    val
}

#[cfg(target_os = "windows")]
fn verify_not_hijacking_existing_com_path(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name_ptr: *const u16,
    entry_key: &str,
    pol_dir: &str,
    ffxi_dir: &str,
) -> Result<(), InstallerError> {
    let Some(existing) = read_win32_reg_sz(hkey, name_ptr) else {
        return Ok(());
    };
    if !is_playonline_com_path(&existing, pol_dir, ffxi_dir) {
        return Err(InstallerError::Setup(format!(
            "refused to overwrite existing non-PlayOnline COM target '{existing}' at '{entry_key}'"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn verify_not_hijacking_existing_clsid_guid(
    clsid: &str,
    entry_key: &str,
    pol_dir: &str,
    ffxi_dir: &str,
) -> Result<(), InstallerError> {
    use windows_sys::Win32::System::Registry::{KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    if !super::direct_reg::is_valid_braced_guid(clsid) {
        return Err(InstallerError::Setup(format!(
            "refused to overwrite unexpected existing ProgID CLSID '{clsid}' at '{entry_key}'"
        )));
    }
    for wow in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        for server_sub in ["InprocServer32", "LocalServer32"] {
            let subkey = format!("CLSID\\{clsid}\\{server_sub}");
            if let Some(existing_server) = read_hkcr_subkey_default_sz(&subkey, wow)
                && !is_playonline_com_path(&existing_server, pol_dir, ffxi_dir)
            {
                return Err(InstallerError::Setup(format!(
                    "refused to overwrite existing non-PlayOnline ProgID CLSID '{clsid}' -> '{existing_server}' at '{entry_key}'"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn verify_not_hijacking_existing_progid_clsid(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name_ptr: *const u16,
    entry_key: &str,
    pol_dir: &str,
    ffxi_dir: &str,
) -> Result<(), InstallerError> {
    let Some(existing_clsid) = read_win32_reg_sz(hkey, name_ptr) else {
        return Ok(());
    };
    verify_not_hijacking_existing_clsid_guid(&existing_clsid, entry_key, pol_dir, ffxi_dir)
}

#[cfg(target_os = "windows")]
fn verify_not_hijacking_existing_progid_curver(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name_ptr: *const u16,
    entry_key: &str,
    pol_dir: &str,
    ffxi_dir: &str,
) -> Result<(), InstallerError> {
    use windows_sys::Win32::System::Registry::{KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    let Some(existing_curver) = read_win32_reg_sz(hkey, name_ptr) else {
        return Ok(());
    };
    if !super::direct_reg::is_valid_prog_id(&existing_curver) {
        return Err(InstallerError::Setup(format!(
            "refused to overwrite existing non-PlayOnline ProgID CurVer '{existing_curver}' at '{entry_key}'"
        )));
    }
    let clsid_subkey = format!("{existing_curver}\\CLSID");
    for wow in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        if let Some(clsid) = read_hkcr_subkey_default_sz(&clsid_subkey, wow) {
            verify_not_hijacking_existing_clsid_guid(&clsid, entry_key, pol_dir, ffxi_dir)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn write_win32_reg_entry(
    entry: &RegEntry,
    pol_dir: &str,
    ffxi_dir: &str,
) -> Result<(), InstallerError> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
        KEY_WOW64_32KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    let (root_hkey, full_subkey, sam) = match entry.root {
        RegRoot::Hkcr32 => (
            HKEY_LOCAL_MACHINE,
            format!("SOFTWARE\\Classes\\{}", entry.key),
            KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_32KEY,
        ),
        RegRoot::Hklm32 => (
            HKEY_LOCAL_MACHINE,
            entry.key.clone(),
            KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_32KEY,
        ),
        RegRoot::Hkcu => (
            HKEY_CURRENT_USER,
            entry.key.clone(),
            KEY_SET_VALUE | KEY_QUERY_VALUE,
        ),
    };

    let subkey_w: Vec<u16> = full_subkey.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            root_hkey,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            sam,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(InstallerError::Setup(format!(
            "RegCreateKeyExW('{full_subkey}') failed (win32 error {rc})"
        )));
    }

    let name_w: Vec<u16> = entry.name.encode_utf16().chain(Some(0)).collect();
    let name_ptr = if entry.name.is_empty() {
        std::ptr::null()
    } else {
        name_w.as_ptr()
    };

    let write_res = (|| -> Result<(), InstallerError> {
        if matches!(entry.value, RegValueKind::KeyOnly) {
            return Ok(());
        }
        if !entry.overwrite {
            let mut ty = 0u32;
            let mut sz = 0u32;
            let exists = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_ptr,
                    std::ptr::null_mut(),
                    &mut ty,
                    std::ptr::null_mut(),
                    &mut sz,
                )
            };
            if exists == ERROR_SUCCESS {
                return Ok(());
            }
        }
        if entry.root == RegRoot::Hkcr32 && entry.name.is_empty() {
            let low_key = entry.key.to_ascii_lowercase();
            if low_key.ends_with("\\inprocserver32")
                || low_key.ends_with("\\win32")
                || low_key.ends_with("\\win64")
            {
                verify_not_hijacking_existing_com_path(
                    hkey,
                    name_ptr,
                    &entry.key,
                    pol_dir,
                    ffxi_dir,
                )?;
            } else if low_key.ends_with("\\clsid") {
                verify_not_hijacking_existing_progid_clsid(
                    hkey,
                    name_ptr,
                    &entry.key,
                    pol_dir,
                    ffxi_dir,
                )?;
            } else if low_key.ends_with("\\curver") {
                verify_not_hijacking_existing_progid_curver(
                    hkey,
                    name_ptr,
                    &entry.key,
                    pol_dir,
                    ffxi_dir,
                )?;
            } else if !low_key.contains('\\') {
                use windows_sys::Win32::System::Registry::{KEY_WOW64_32KEY, KEY_WOW64_64KEY};
                let clsid_subkey = format!("{}\\CLSID", entry.key);
                for wow in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
                    if let Some(existing_clsid) = read_hkcr_subkey_default_sz(&clsid_subkey, wow) {
                        verify_not_hijacking_existing_clsid_guid(
                            &existing_clsid,
                            &entry.key,
                            pol_dir,
                            ffxi_dir,
                        )?;
                    }
                }
            }
        }
        let set_rc = match &entry.value {
            RegValueKind::Sz(s) => {
                let w: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
                unsafe {
                    RegSetValueExW(
                        hkey,
                        name_ptr,
                        0,
                        REG_SZ,
                        w.as_ptr().cast(),
                        (w.len() * 2) as u32,
                    )
                }
            }
            RegValueKind::ExpandSz(s) => {
                let w: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
                unsafe {
                    RegSetValueExW(
                        hkey,
                        name_ptr,
                        0,
                        REG_EXPAND_SZ,
                        w.as_ptr().cast(),
                        (w.len() * 2) as u32,
                    )
                }
            }
            RegValueKind::Dword(v) => {
                let bytes = v.to_le_bytes();
                unsafe { RegSetValueExW(hkey, name_ptr, 0, REG_DWORD, bytes.as_ptr(), 4) }
            }
            RegValueKind::Binary(b) => unsafe {
                RegSetValueExW(
                    hkey,
                    name_ptr,
                    0,
                    REG_BINARY,
                    if b.is_empty() {
                        std::ptr::null()
                    } else {
                        b.as_ptr()
                    },
                    b.len() as u32,
                )
            },
            RegValueKind::KeyOnly => ERROR_SUCCESS,
        };
        if set_rc != ERROR_SUCCESS {
            return Err(InstallerError::Setup(format!(
                "RegSetValueExW('{full_subkey}\\{}') failed (win32 error {set_rc})",
                entry.name
            )));
        }
        Ok(())
    })();

    unsafe {
        RegCloseKey(hkey);
    }
    write_res
}

// ─── Cross-Platform Wine `.reg` Generator (Linux & Unit Tests) ────────────────

/// Detect whether an existing Wine `system.reg` belongs to a 32-bit (`#arch=win32`) prefix.
#[cfg(any(test, not(target_os = "windows")))]
pub(crate) fn is_wine_system_reg_win32(text: &str) -> bool {
    for line in text.lines().take(24) {
        if let Some(arch) = line.trim().strip_prefix("#arch=") {
            return arch.trim().eq_ignore_ascii_case("win32");
        }
    }
    false
}

/// Map a `RegEntry` onto its exact Wine registry section path (`win32_arch == false` routes
/// 32-bit `SOFTWARE\` / `CLSID\` / `Interface\` under `Wow6432Node`; `win32_arch == true` omits
/// `Wow6432Node` for pure `#arch=win32` Wine prefixes).
#[cfg(any(test, not(target_os = "windows")))]
fn wine_section_path(e: &RegEntry, win32_arch: bool) -> String {
    match e.root {
        RegRoot::Hkcr32 => {
            if !win32_arch
                && (strip_prefix_ascii_ci(&e.key, "CLSID\\").is_some()
                    || e.key.eq_ignore_ascii_case("CLSID")
                    || strip_prefix_ascii_ci(&e.key, "Interface\\").is_some()
                    || e.key.eq_ignore_ascii_case("Interface"))
            {
                format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\Wow6432Node\\{}", e.key)
            } else {
                format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\{}", e.key)
            }
        }
        RegRoot::Hklm32 => {
            if !win32_arch
                && let Some(rest) = strip_prefix_ascii_ci(&e.key, "SOFTWARE\\")
            {
                format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\{rest}")
            } else {
                format!("HKEY_LOCAL_MACHINE\\{}", e.key)
            }
        }
        RegRoot::Hkcu => format!("HKEY_CURRENT_USER\\{}", e.key),
    }
}

/// Parse existing `(section_lower, value_name_lower)` pairs from a Wine `system.reg` file so
/// `overwrite: false` entries are never clobbered during Linux/Wine Repair.
#[cfg(any(test, not(target_os = "windows")))]
pub(crate) fn parse_existing_wine_system_reg(text: &str) -> HashSet<(String, String)> {
    let mut existing = HashSet::new();
    let mut cur_section: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                let inner = line[1..end].replace("\\\\", "\\");
                cur_section = Some(format!("hkey_local_machine\\{}", inner.to_ascii_lowercase()));
            }
            continue;
        }
        let Some(ref sec) = cur_section else {
            continue;
        };
        if line.starts_with("@=") {
            existing.insert((sec.clone(), String::new()));
        } else if let Some(rest) = line.strip_prefix('"')
            && let Some(eq) = rest.find("\"=")
        {
            let name = rest[..eq].replace("\\\"", "\"").replace("\\\\", "\\");
            existing.insert((sec.clone(), name.to_ascii_lowercase()));
        }
    }
    existing
}

/// Render a `RegistrationPlan` as a standard Windows Registry Editor v5.00 UTF-16LE `.reg` file.
#[cfg(test)]
pub(crate) fn render_wine_reg_text(plan: &RegistrationPlan) -> Result<String, InstallerError> {
    render_wine_reg_text_filtered_arch(plan, None, false)
}

#[cfg(test)]
pub(crate) fn render_wine_reg_text_filtered(
    plan: &RegistrationPlan,
    existing_hklm: Option<&HashSet<(String, String)>>,
) -> Result<String, InstallerError> {
    render_wine_reg_text_filtered_arch(plan, existing_hklm, false)
}

#[cfg(any(test, not(target_os = "windows")))]
pub(crate) fn render_wine_reg_text_filtered_arch(
    plan: &RegistrationPlan,
    existing_hklm: Option<&HashSet<(String, String)>>,
    win32_arch: bool,
) -> Result<String, InstallerError> {
    validate_registration_plan_for_apply(plan)?;

    let mut grouped: BTreeMap<String, Vec<&RegEntry>> = BTreeMap::new();
    for e in plan
        .reg_entries
        .iter()
        .chain(plan.deferred_install_folders.iter())
    {
        let sec = wine_section_path(e, win32_arch);
        if !e.overwrite
            && let Some(existing) = existing_hklm
            && existing.contains(&(sec.to_ascii_lowercase(), e.name.to_ascii_lowercase()))
        {
            continue;
        }
        grouped.entry(sec).or_default().push(e);
    }

    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for (section, entries) in grouped {
        out.push('[');
        out.push_str(&section);
        out.push_str("]\r\n");
        for e in entries {
            let lhs = if e.name.is_empty() {
                "@".to_string()
            } else {
                format!("\"{}\"", escape_reg_str(&e.name))
            };
            match &e.value {
                RegValueKind::KeyOnly => {}
                RegValueKind::Sz(s) => {
                    out.push_str(&format!("{lhs}=\"{}\"\r\n", escape_reg_str(s)));
                }
                RegValueKind::ExpandSz(s) => {
                    let bytes: Vec<u8> = s
                        .encode_utf16()
                        .chain(Some(0))
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    out.push_str(&format!("{lhs}=hex(2):{}\r\n", format_reg_hex(&bytes)));
                }
                RegValueKind::Dword(v) => {
                    out.push_str(&format!("{lhs}=dword:{v:08x}\r\n"));
                }
                RegValueKind::Binary(b) => {
                    out.push_str(&format!("{lhs}=hex:{}\r\n", format_reg_hex(b)));
                }
            }
        }
        out.push_str("\r\n");
    }
    Ok(out)
}

#[cfg(any(test, not(target_os = "windows")))]
fn escape_reg_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

#[cfg(any(test, not(target_os = "windows")))]
fn format_reg_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(not(target_os = "windows"))]
fn find_matching_wineserver(proton_path: Option<&str>) -> Option<std::path::PathBuf> {
    use crate::runner::LinuxCompatRunner;
    match crate::runner::detect_linux_runner(proton_path)? {
        LinuxCompatRunner::UmuRun {
            proton_path: Some(proton_dir),
            ..
        } => {
            for sub in ["files/bin/wineserver", "dist/bin/wineserver"] {
                let cand = proton_dir.join(sub);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            crate::util::find_on_path("wineserver")
        }
        LinuxCompatRunner::Proton { proton_script } => {
            let proton_dir = proton_script.parent().unwrap_or_else(|| Path::new("."));
            for sub in ["files/bin/wineserver", "dist/bin/wineserver"] {
                let cand = proton_dir.join(sub);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            crate::util::find_on_path("wineserver")
        }
        LinuxCompatRunner::Wine { wine_bin } => {
            if let Some(dir) = wine_bin.parent() {
                let sib = dir.join("wineserver");
                if sib.is_file() {
                    return Some(sib);
                }
            }
            crate::util::find_on_path("wineserver")
        }
        LinuxCompatRunner::UmuRun { proton_path: None, .. } => {
            crate::util::find_on_path("wineserver")
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn wait_for_cold_wineserver_flush(prefix: &Path, proton_path: Option<&str>) {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if !crate::runner::is_linux_wineserver_running_for_prefix(Some(prefix)) {
        return;
    }
    let Some(wineserver) = find_matching_wineserver(proton_path) else {
        return;
    };
    let wine_pfx = if prefix.join("drive_c").is_dir() {
        prefix.to_path_buf()
    } else if prefix.join("pfx").is_dir() {
        prefix.join("pfx")
    } else {
        prefix.to_path_buf()
    };
    let Ok(mut child) = Command::new(wineserver)
        .arg("-w")
        .env("WINEPREFIX", &wine_pfx)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Apply `RegistrationPlan` into a Linux Wine/Proton prefix in ~1s via `regedit.exe /s`.
#[cfg(not(target_os = "windows"))]
pub(crate) fn apply_registration_plan_linux(
    plan: &RegistrationPlan,
    prefix: &Path,
    proton_path: Option<&str>,
) -> Result<(), InstallerError> {
    std::fs::create_dir_all(prefix)?;
    let was_warm = crate::runner::is_linux_wineserver_running_for_prefix(Some(prefix));
    let existing_text = crate::winreg::locate_wine_system_reg(prefix.to_str(), None)
        .and_then(|p| std::fs::read(p).ok())
        .map(|raw| String::from_utf8_lossy(&raw).into_owned());
    let win32_arch = existing_text
        .as_deref()
        .is_some_and(is_wine_system_reg_win32);
    let existing = existing_text
        .as_deref()
        .map(parse_existing_wine_system_reg);
    let reg_text = render_wine_reg_text_filtered_arch(plan, existing.as_ref(), win32_arch)?;
    let mut utf16 = Vec::with_capacity(2 + reg_text.len() * 2);
    utf16.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
    for unit in reg_text.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let reg_path = prefix.join(".crystal-install-reg.reg");
    std::fs::write(&reg_path, &utf16)?;

    let wine_reg = crate::runner::linux_path_to_wine(
        &reg_path.to_string_lossy(),
        Some(&prefix.to_string_lossy()),
    );
    let mut cmd = crate::runner::build_linux_compat_command(
        Path::new("regedit.exe"),
        Some(prefix),
        proton_path,
        crystal_ipc::GraphicsWrapper::Native,
        was_warm,
    )
    .map_err(|e| InstallerError::Setup(e.to_string()))?;
    cmd.args(["/s", &wine_reg]);
    let status = cmd
        .status()
        .map_err(|e| InstallerError::Setup(format!("regedit /s failed: {e}")))?;
    let _ = std::fs::remove_file(&reg_path);
    if !status.success() {
        return Err(InstallerError::Setup(format!(
            "Wine regedit /s exited with {status}"
        )));
    }
    if !was_warm {
        wait_for_cold_wineserver_flush(prefix, proton_path);
    }
    Ok(())
}
