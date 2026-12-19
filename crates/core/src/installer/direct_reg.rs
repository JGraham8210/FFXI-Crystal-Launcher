//! Cross-platform 32-bit HKLM/COM/ProgID/TypeLib/ARP registration and system repair for
//! PlayOnline Viewer and FINAL FANTASY XI (Windows native Win32 Registry + Linux Wine `.reg`).

use super::msi_cfb::ParsedMsiPackage;
use super::InstallerError;
use crate::config::Installation;
use crystal_ipc::Region;
use serde::{Deserialize, Serialize};

#[cfg(not(target_os = "windows"))]
pub(crate) use super::direct_reg_apply::apply_registration_plan_linux;
#[cfg(target_os = "windows")]
pub use super::direct_reg_apply::apply_registration_plan_windows;
#[cfg(test)]
pub(crate) use super::direct_reg_apply::{
    is_wine_system_reg_win32, parse_existing_wine_system_reg, render_wine_reg_text,
    render_wine_reg_text_filtered, render_wine_reg_text_filtered_arch,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegRoot {
    /// 32-bit `HKLM\SOFTWARE\Classes` (`KEY_WOW64_32KEY`).
    Hkcr32,
    /// `HKCU`.
    Hkcu,
    /// 32-bit `HKLM` (`KEY_WOW64_32KEY`).
    Hklm32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegValueKind {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Binary(Vec<u8>),
    KeyOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegEntry {
    pub root: RegRoot,
    pub key: String,
    pub name: String,
    pub value: RegValueKind,
    /// If `false`, preserve existing values on disk (used for user settings during Repair).
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpEntry {
    pub product_code: String,
    pub display_name: String,
    pub display_version: String,
    pub publisher: String,
    pub install_location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationPlan {
    pub region: Region,
    pub pol_dir: String,
    pub ffxi_dir: String,
    pub reg_entries: Vec<RegEntry>,
    /// Written LAST so an interrupted install never appears complete to discovery.
    pub deferred_install_folders: Vec<RegEntry>,
    pub arp_entries: Vec<ArpEntry>,
    pub grant_acl_dirs: Vec<String>,
    pub dx_redist_dir: Option<String>,
    pub check_prereqs: bool,
}

impl RegistrationPlan {
    /// Return the planned `Interface\<product_code>` (`"1000"` or `"0001"`) string value, used
    /// as a fallback when writing `patch.ver` before Wine flushes `system.reg` to disk.
    pub(crate) fn interface_value(&self, product_code: &str) -> Option<&str> {
        self.reg_entries.iter().rev().find_map(|e| {
            if e.root == RegRoot::Hklm32
                && e.key.to_ascii_lowercase().ends_with("\\interface")
                && e.name == product_code
                && let RegValueKind::Sz(ref v) = e.value
                && !v.trim().is_empty()
            {
                Some(v.as_str())
            } else {
                None
            }
        })
    }
}

fn push_hkcr_sz(out: &mut Vec<RegEntry>, key: String, name: &str, val: String) {
    out.push(RegEntry {
        root: RegRoot::Hkcr32,
        key,
        name: name.into(),
        value: RegValueKind::Sz(val),
        overwrite: true,
    });
}

fn push_typelib_entries(
    out: &mut Vec<RegEntry>,
    lib_id: &str,
    ver_str: &str,
    description: &str,
    dll_path: String,
    help_dir: String,
) {
    let base = format!("TypeLib\\{lib_id}\\{ver_str}");
    if !description.is_empty() {
        push_hkcr_sz(out, base.clone(), "", description.into());
    }
    push_hkcr_sz(out, format!("{base}\\0\\win32"), "", dll_path);
    push_hkcr_sz(out, format!("{base}\\FLAGS"), "", "0".into());
    push_hkcr_sz(out, format!("{base}\\HELPDIR"), "", help_dir);
}

/// Compile a full `RegistrationPlan` directly from parsed Square Enix `PlayOnlineViewer.msi`
/// and `FINAL_FANTASY_XI.msi` packages.
pub(crate) fn build_registration_plan_from_msis(
    region: Region,
    pol_pkg: &ParsedMsiPackage,
    ffxi_pkg: &ParsedMsiPackage,
    pol_win_dir: &str,
    ffxi_win_dir: &str,
    grant_acl_dirs: Vec<String>,
    dx_redist_dir: Option<String>,
) -> RegistrationPlan {
    let mut reg_entries = Vec::new();
    let mut deferred_install_folders = Vec::new();
    let mut arp_entries = Vec::new();

    for (pkg, win_dir) in [(pol_pkg, pol_win_dir), (ffxi_pkg, ffxi_win_dir)] {
        let dir_noslash = win_dir.trim_end_matches(['\\', '/']);
        let dir_slash = format!("{dir_noslash}\\");

        for row in &pkg.registry {
            let root = match row.root {
                0 => RegRoot::Hkcr32,
                1 => RegRoot::Hkcu,
                _ => RegRoot::Hklm32,
            };
            let key = expand_msi_placeholders(&row.key, &dir_slash, dir_noslash);
            let name_raw = row.name.trim();
            let (name, value) = if matches!(name_raw, "+" | "-" | "*") {
                (String::new(), RegValueKind::KeyOnly)
            } else {
                let expanded_val = expand_msi_placeholders(&row.value, &dir_slash, dir_noslash);
                (name_raw.to_string(), parse_msi_reg_value(&expanded_val))
            };
            let entry = RegEntry {
                root,
                key,
                name,
                value,
                overwrite: true,
            };
            if entry
                .key
                .to_ascii_lowercase()
                .ends_with("\\installfolder")
                && (entry.name == "1000" || entry.name == "0001")
            {
                deferred_install_folders.push(entry);
            } else {
                reg_entries.push(entry);
            }
        }

        // Class table -> 32-bit HKLM\SOFTWARE\Classes\CLSID\{clsid}
        for cls in &pkg.classes {
            let dll_path = format!("{dir_slash}{}", cls.dll_rel_path.replace('/', "\\"));
            let clsid_key = format!("CLSID\\{}", cls.clsid);
            if !cls.description.is_empty() {
                push_hkcr_sz(&mut reg_entries, clsid_key.clone(), "", cls.description.clone());
            }
            let ctx = if cls.context.is_empty() { "InprocServer32" } else { cls.context.as_str() };
            let ctx_key = format!("{clsid_key}\\{ctx}");
            push_hkcr_sz(&mut reg_entries, ctx_key.clone(), "", dll_path);
            push_hkcr_sz(&mut reg_entries, ctx_key, "ThreadingModel", "Apartment".into());
            if !cls.prog_id_default.is_empty() {
                push_hkcr_sz(
                    &mut reg_entries,
                    format!("{clsid_key}\\ProgID"),
                    "",
                    cls.prog_id_default.clone(),
                );
            }
        }

        // ProgId table -> 32-bit HKLM\SOFTWARE\Classes\<ProgId>
        for pid in &pkg.prog_ids {
            if !pid.description.is_empty() {
                push_hkcr_sz(&mut reg_entries, pid.prog_id.clone(), "", pid.description.clone());
            }
            if !pid.clsid.is_empty() {
                push_hkcr_sz(&mut reg_entries, format!("{}\\CLSID", pid.prog_id), "", pid.clsid.clone());
            }
            if !pid.prog_id_parent.is_empty() {
                push_hkcr_sz(
                    &mut reg_entries,
                    format!("{}\\CurVer", pid.prog_id),
                    "",
                    pid.prog_id_parent.clone(),
                );
            }
        }

        // TypeLib table -> 32-bit HKLM\SOFTWARE\Classes\TypeLib\{LibID}\{maj}.{min}
        for tl in &pkg.typelibs {
            let maj = (tl.version >> 8) & 0xFF;
            let min = tl.version & 0xFF;
            let ver_str = if (maj == 0 && min == 0) || tl.version == 0x1_0000 {
                "1.0".to_string()
            } else {
                format!("{maj}.{min}")
            };
            let dll_path = format!("{dir_slash}{}", tl.dll_rel_path.replace('/', "\\"));
            push_typelib_entries(
                &mut reg_entries,
                &tl.lib_id,
                &ver_str,
                &tl.description,
                dll_path,
                dir_slash.clone(),
            );
        }

        if !pkg.product_code.is_empty() && !pkg.product_name.is_empty() {
            arp_entries.push(ArpEntry {
                product_code: pkg.product_code.clone(),
                display_name: pkg.product_name.clone(),
                display_version: pkg.product_version.clone(),
                publisher: pkg.manufacturer.clone(),
                install_location: dir_slash.clone(),
            });
        }
    }

    RegistrationPlan {
        region,
        pol_dir: pol_win_dir.to_string(),
        ffxi_dir: ffxi_win_dir.to_string(),
        reg_entries,
        deferred_install_folders,
        arp_entries,
        grant_acl_dirs,
        dx_redist_dir,
        check_prereqs: true,
    }
}

/// Build an offline System Registration Repair plan for an existing `Installation` (works even
/// when original `.msi` installers were deleted). Never overwrites existing user display settings.
pub fn build_repair_registration_plan(install: &Installation) -> RegistrationPlan {
    let reg_root = install.region.reg_root();
    #[cfg(target_os = "windows")]
    let (pol_win, ffxi_win) = (
        install.pol_dir.replace('/', "\\"),
        install.ffxi_dir.replace('/', "\\"),
    );
    #[cfg(not(target_os = "windows"))]
    let (pol_win, ffxi_win) = {
        let resolved_pfx = crate::runner::resolve_install_wine_prefix(install)
            .map(|p| p.to_string_lossy().into_owned());
        let pfx = resolved_pfx.as_deref();
        (
            crate::runner::linux_path_to_wine(&install.pol_dir, pfx),
            crate::runner::linux_path_to_wine(&install.ffxi_dir, pfx),
        )
    };
    let pol_noslash = pol_win.trim_end_matches('\\').to_string();
    let pol_slash = format!("{pol_noslash}\\");
    let ffxi_slash = format!("{}\\", ffxi_win.trim_end_matches('\\'));

    // Authoritative `App.PolAppCom` & `PolContents.PolContentsCom` CLSIDs verified against
    // retail `pol.exe` VA `0x4BC918` and `PolContents.dll` RGS resources 101/102/103.
    let (polcore_clsid, app_clsid, pol_contents_clsid, pol_contents_dll, pol_dll_suffix, ffxi_vendor) =
        match install.region {
            Region::Jp => (
                "{07974581-0DF6-4EF0-BD05-604B3ADA9BE9}",
                "{1BD94C71-26E5-42C3-8A8A-8D4F004A309E}",
                "{B61D1955-FDFF-44B0-BB43-E096F752FDD6}",
                "PolContents.dll",
                "",
                "SQUARE",
            ),
            Region::Us => (
                "{3501F5DD-7894-42DF-866A-A2B6527D8049}",
                "{40555AAE-53AD-4ABC-AE65-8441755E7D69}",
                "{3FC1EF9A-F346-413C-BB47-ED6F9A4BD52F}",
                "polcontentsINT.dll",
                "",
                "SquareEnix",
            ),
            Region::Eu => (
                "{E5966FB3-C97B-42EB-84BF-37F95EE54A9F}",
                "{2A670579-4385-4592-925B-50434026C86C}",
                "{62021866-976B-49A3-A18B-7A44869008A2}",
                "PolContents.dll",
                "EU",
                "SquareEnix",
            ),
        };

    let ffxi_cfg_key = format!("{reg_root}\\{ffxi_vendor}\\FinalFantasyXI");
    let mut reg_entries: Vec<RegEntry> = [
        (format!("{reg_root}\\Interface"), "1000", RegValueKind::Sz("001b1394".into())),
        (ffxi_cfg_key.clone(), "bFirst", RegValueKind::Binary(vec![0])),
        (ffxi_cfg_key.clone(), "0022", RegValueKind::Dword(1)),
        (ffxi_cfg_key, "0034", RegValueKind::Dword(1)),
    ]
    .into_iter()
    .map(|(key, name, value)| RegEntry {
        root: RegRoot::Hklm32,
        key,
        name: name.into(),
        value,
        overwrite: false,
    })
    .collect();

    // Core COM classes required by FFXi.dll / FFXiMain.dll / stock pol.exe / Windower / Ashita.
    let com_classes: [(&str, &str, &str, &str, String); 7] = [
        (
            polcore_clsid,
            "POLCore.POLCoreCom.1",
            "POLCore.POLCoreCom",
            "POLCoreCom Class",
            format!("{pol_slash}viewer\\com\\polcore{pol_dll_suffix}.dll"),
        ),
        (
            app_clsid,
            "App.PolAppCom.1",
            "App.PolAppCom",
            "PolAppCom Class",
            format!("{pol_slash}viewer\\com\\app{pol_dll_suffix}.dll"),
        ),
        (
            pol_contents_clsid,
            "PolContents.PolContentsCom.1",
            "PolContents.PolContentsCom",
            "PolContentsCom Class",
            format!("{pol_slash}viewer\\contents\\{pol_contents_dll}"),
        ),
        (
            "{989D790D-6236-11D4-80E9-00105A81E890}",
            "FFXi.FFXiEntry.1",
            "FFXi.FFXiEntry",
            "FFXiEntry Class",
            format!("{ffxi_slash}FFXi.dll"),
        ),
        (
            "{0DF0E951-D03C-4A94-90EF-40AE60668F5F}",
            "FFXi.FxFileManager.1",
            "FFXi.FxFileManager",
            "FxFileManager Class",
            format!("{ffxi_slash}FFXi.dll"),
        ),
        (
            "{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}",
            "FFXiMain.GameMain.1",
            "FFXiMain.GameMain",
            "GameMain Class",
            format!("{ffxi_slash}FFXiMain.dll"),
        ),
        (
            "{E636B693-A5A7-4161-9F02-D769178DE989}",
            "FFXiVersions.FFXiVersion.1",
            "FFXiVersions.FFXiVersion",
            "FFXiVersion Class",
            format!("{ffxi_slash}FFXiVersions.dll"),
        ),
    ];
    for (clsid, prog_id, vi_prog_id, desc, dll_path) in com_classes {
        let base = format!("CLSID\\{clsid}");
        push_hkcr_sz(&mut reg_entries, base.clone(), "", desc.into());
        push_hkcr_sz(&mut reg_entries, format!("{base}\\InprocServer32"), "", dll_path);
        push_hkcr_sz(
            &mut reg_entries,
            format!("{base}\\InprocServer32"),
            "ThreadingModel",
            "Apartment".into(),
        );
        push_hkcr_sz(&mut reg_entries, format!("{base}\\ProgID"), "", prog_id.into());
        push_hkcr_sz(
            &mut reg_entries,
            format!("{base}\\VersionIndependentProgID"),
            "",
            vi_prog_id.into(),
        );
        push_hkcr_sz(&mut reg_entries, prog_id.into(), "", desc.into());
        push_hkcr_sz(&mut reg_entries, format!("{prog_id}\\CLSID"), "", clsid.into());
        push_hkcr_sz(&mut reg_entries, vi_prog_id.into(), "", desc.into());
        push_hkcr_sz(&mut reg_entries, format!("{vi_prog_id}\\CLSID"), "", clsid.into());
        push_hkcr_sz(&mut reg_entries, format!("{vi_prog_id}\\CurVer"), "", prog_id.into());
    }

    // Core FFXI TypeLibs.
    for (lib_id, desc, dll) in [
        (
            "{989D7900-6236-11D4-80E9-00105A81E890}",
            "FFXi 1.0 Type Library",
            format!("{ffxi_slash}FFXi.dll"),
        ),
        (
            "{4CFFC456-9368-4CA4-9435-B65E7A5674ED}",
            "FFXiMain 1.0 Type Library",
            format!("{ffxi_slash}FFXiMain.dll"),
        ),
        (
            "{75AA93EE-48B1-4A54-B570-6E717178C49F}",
            "FFXiVersions 1.0 Type Library",
            format!("{ffxi_slash}FFXiVersions.dll"),
        ),
    ] {
        push_typelib_entries(&mut reg_entries, lib_id, "1.0", desc, dll, ffxi_slash.clone());
    }

    let deferred_install_folders = vec![
        RegEntry {
            root: RegRoot::Hklm32,
            key: format!("{reg_root}\\InstallFolder"),
            name: "1000".into(),
            value: RegValueKind::Sz(pol_noslash),
            overwrite: true,
        },
        RegEntry {
            root: RegRoot::Hklm32,
            key: format!("{reg_root}\\InstallFolder"),
            name: "0001".into(),
            value: RegValueKind::Sz(ffxi_slash),
            overwrite: true,
        },
    ];

    RegistrationPlan {
        region: install.region,
        pol_dir: pol_win,
        ffxi_dir: ffxi_win,
        reg_entries,
        deferred_install_folders,
        arp_entries: Vec::new(),
        grant_acl_dirs: Vec::new(),
        dx_redist_dir: None,
        check_prereqs: true,
    }
}

fn expand_msi_placeholders(raw: &str, dir_slash: &str, dir_noslash: &str) -> String {
    raw.replace("[INSTALLFOLDER_NOSLASH]", dir_noslash)
        .replace("[INSTALLFOLDER]", dir_slash)
}

pub(crate) fn parse_msi_reg_value(raw: &str) -> RegValueKind {
    if let Some(rest) = raw.strip_prefix("#x").or_else(|| raw.strip_prefix("#X")) {
        let mut bytes = Vec::with_capacity(rest.len() / 2);
        let chars: Vec<u8> = rest.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        for pair in chars.as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(pair)
                && let Ok(v) = u8::from_str_radix(s, 16)
            {
                bytes.push(v);
            }
        }
        return RegValueKind::Binary(bytes);
    }
    if let Some(rest) = raw.strip_prefix("#%") {
        return RegValueKind::ExpandSz(rest.to_string());
    }
    if let Some(rest) = raw.strip_prefix("##") {
        return RegValueKind::Sz(format!("#{rest}"));
    }
    if let Some(rest) = raw.strip_prefix('#')
        && let Ok(v) = rest.trim().parse::<i32>()
    {
        return RegValueKind::Dword(v as u32);
    }
    RegValueKind::Sz(raw.to_string())
}

// ─── Elevated Registration Allowlist Validator ────────────────────────────────

pub(super) fn is_valid_braced_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (i, &c) in b[1..37].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub(super) fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    debug_assert!(prefix.is_ascii());
    s.as_bytes()
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        .map(|_| &s[prefix.len()..])
}

fn matches_reg_prefix(key: &str, prefix: &str) -> bool {
    strip_prefix_ascii_ci(key, prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

fn is_safe_reg_text(s: &str) -> bool {
    !s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

fn normalize_win_root_dir(raw: &str) -> Option<String> {
    if raw.trim().is_empty() || !is_safe_reg_text(raw) {
        return None;
    }
    let normalized = raw.replace('/', "\\");
    if normalized.split('\\').any(|seg| seg == "..") {
        return None;
    }
    let trimmed = normalized.trim_end_matches('\\');
    let has_drive = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && trimmed.as_bytes()[2] == b'\\';
    if !has_drive {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn is_path_under_roots(raw: &str, roots: &[&str], required_exts: Option<&[&str]>) -> bool {
    let Some(norm) = normalize_win_root_dir(raw) else {
        return false;
    };
    let in_root = roots.iter().any(|r| {
        if required_exts.is_some() {
            norm.len() > r.len()
                && norm.starts_with(r)
                && norm.as_bytes().get(r.len()) == Some(&b'\\')
        } else {
            norm == *r
                || (norm.starts_with(r) && norm.as_bytes().get(r.len()) == Some(&b'\\'))
        }
    });
    if !in_root {
        return false;
    }
    if let Some(exts) = required_exts {
        return exts.iter().any(|ext| norm.ends_with(ext));
    }
    true
}

fn is_allowed_playonline_prog_id(prog: &str) -> bool {
    let mut segs = prog.split('.');
    let Some(head) = segs.next() else {
        return false;
    };
    let Some(second) = segs.next() else {
        return false;
    };
    if head.is_empty() || second.is_empty() {
        return false;
    }
    let head_low = head.to_ascii_lowercase();
    let second_low = second.to_ascii_lowercase();
    if matches!(head_low.as_str(), "app" | "appeu") {
        return second_low.starts_with("pol");
    }
    head_low == "pol"
        || head_low.starts_with("polcore")
        || head_low.starts_with("polviewer")
        || head_low.starts_with("polcontents")
        || head_low.starts_with("polapp")
        || head_low.starts_with("polmovie")
        || head_low.starts_with("ffxi")
        || head_low.starts_with("playonline")
        || head_low.starts_with("squareenix")
        || head_low.starts_with("tetramaster")
}

fn has_forbidden_com_subkey(subkeys: &[&str], extra_forbidden: &[&str]) -> bool {
    const FORBIDDEN: &[&str] = &[
        "localserver32", "localserver", "inprocserver", "inprochandler32", "inprochandler",
        "treatas", "autotreatas", "elevation", "scriptleturl", "shell", "appid", "moniker",
    ];
    subkeys.iter().any(|seg| {
        FORBIDDEN.iter().any(|f| seg.eq_ignore_ascii_case(f))
            || extra_forbidden.iter().any(|f| seg.eq_ignore_ascii_case(f))
    })
}

pub(super) fn is_valid_prog_id(prog: &str) -> bool {
    prog.contains('.')
        && !prog.starts_with('.')
        && !prog.ends_with('.')
        && !prog.contains("..")
        && prog
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && is_allowed_playonline_prog_id(prog)
}

fn is_allowed_hkcr_key(key: &str) -> bool {
    if key.is_empty() || key.contains("..") || key.contains(']') || !is_safe_reg_text(key) {
        return false;
    }
    let parts: Vec<&str> = key.split('\\').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    if parts[0].eq_ignore_ascii_case("CLSID") {
        if parts.len() < 2 || !is_valid_braced_guid(parts[1]) {
            return false;
        }
        if has_forbidden_com_subkey(&parts[2..], &[]) {
            return false;
        }
        if parts.len() > 3 && parts[2].eq_ignore_ascii_case("InprocServer32") {
            return false;
        }
        return true;
    }
    if parts[0].eq_ignore_ascii_case("Interface") || parts[0].eq_ignore_ascii_case("TypeLib") {
        return parts.len() >= 2
            && is_valid_braced_guid(parts[1])
            && !has_forbidden_com_subkey(&parts[2..], &["inprocserver32"]);
    }
    if parts[0].eq_ignore_ascii_case("Filter") {
        return parts.len() == 2 && is_valid_braced_guid(parts[1]);
    }
    // DirectShow movie stream source filter: `Media Type\{MajorGUID}\{SubGUID}`.
    if parts[0].eq_ignore_ascii_case("Media Type") {
        return parts.len() == 3
            && is_valid_braced_guid(parts[1])
            && is_valid_braced_guid(parts[2]);
    }
    // COM ProgID: `<Component>.<Class>[.<Ver>]` with optional `\CLSID` or `\CurVer` leaf only.
    if !is_valid_prog_id(parts[0]) {
        return false;
    }
    match parts.as_slice() {
        [_] => true,
        [_, leaf] => leaf.eq_ignore_ascii_case("CLSID") || leaf.eq_ignore_ascii_case("CurVer"),
        _ => false,
    }
}

fn is_allowed_hklm_key(key: &str) -> bool {
    if key.is_empty() || key.contains("..") || key.contains(']') || !is_safe_reg_text(key) {
        return false;
    }
    const ALLOWED_PREFIXES: &[&str] = &[
        "SOFTWARE\\PlayOnline",
        "SOFTWARE\\PlayOnlineUS",
        "SOFTWARE\\PlayOnlineEU",
        "SOFTWARE\\SquareEnix",
        "SOFTWARE\\SQUARE",
    ];
    if ALLOWED_PREFIXES.iter().any(|p| matches_reg_prefix(key, p)) {
        return true;
    }
    strip_prefix_ascii_ci(key, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\")
        .is_some_and(is_valid_braced_guid)
}

pub(crate) fn is_allowed_acl_dir(raw: &str) -> bool {
    let Some(norm) = normalize_win_root_dir(raw) else {
        return false;
    };
    let after_drive = &norm[2..];
    ["\\program files (x86)\\playonline", "\\program files\\playonline"]
        .iter()
        .any(|pfx| {
            after_drive == *pfx
                || (after_drive.starts_with(pfx)
                    && after_drive.as_bytes().get(pfx.len()) == Some(&b'\\'))
        })
}

/// Strictly validate a `RegistrationPlan` before applying it elevated on Windows or via Wine
/// `regedit.exe /s` so a tampered plan JSON can never write arbitrary registry keys, hijack COM
/// classes/ProgIDs outside the PlayOnline/FFXI tree, or widen ACLs on unrelated directories.
pub(crate) fn validate_registration_plan_for_apply(
    plan: &RegistrationPlan,
) -> Result<(), InstallerError> {
    let pol_root = normalize_win_root_dir(&plan.pol_dir).ok_or_else(|| {
        InstallerError::Setup(format!("rejected invalid PlayOnline root '{}'", plan.pol_dir))
    })?;
    let ffxi_root = normalize_win_root_dir(&plan.ffxi_dir).ok_or_else(|| {
        InstallerError::Setup(format!("rejected invalid FFXI root '{}'", plan.ffxi_dir))
    })?;
    if let Some(ref dx) = plan.dx_redist_dir
        && normalize_win_root_dir(dx).is_none()
    {
        return Err(InstallerError::Setup(format!(
            "rejected invalid DirectX redist path '{dx}'"
        )));
    }
    let allowed_roots = [pol_root.as_str(), ffxi_root.as_str()];
    let mut validated_clsids = std::collections::HashSet::<String>::new();
    let mut prog_clsid_refs: Vec<(&str, &str)> = Vec::new();

    for entry in plan
        .reg_entries
        .iter()
        .chain(plan.deferred_install_folders.iter())
    {
        if !is_safe_reg_text(&entry.name) {
            return Err(InstallerError::Setup(format!(
                "rejected unsafe registry value name in '{}'",
                entry.key
            )));
        }
        match &entry.value {
            RegValueKind::Sz(s) | RegValueKind::ExpandSz(s) if !is_safe_reg_text(s) => {
                return Err(InstallerError::Setup(format!(
                    "rejected unsafe registry string value in '{}'",
                    entry.key
                )));
            }
            _ => {}
        }
        let ok = match entry.root {
            RegRoot::Hkcr32 => is_allowed_hkcr_key(&entry.key),
            RegRoot::Hklm32 => is_allowed_hklm_key(&entry.key),
            RegRoot::Hkcu => {
                const ALLOWED_HKCU: &[&str] = &[
                    "SOFTWARE\\PlayOnline", "SOFTWARE\\PlayOnlineUS", "SOFTWARE\\PlayOnlineEU",
                    "SOFTWARE\\Microsoft\\PlayOnline", "SOFTWARE\\Microsoft\\PlayOnlineUS",
                    "SOFTWARE\\Microsoft\\PlayOnlineEU", "SOFTWARE\\SquareEnix", "SOFTWARE\\SQUARE",
                ];
                !entry.key.contains("..")
                    && !entry.key.contains(']')
                    && is_safe_reg_text(&entry.key)
                    && ALLOWED_HKCU.iter().any(|p| matches_reg_prefix(&entry.key, p))
            }
        };
        if !ok {
            return Err(InstallerError::Setup(format!(
                "rejected disallowed registry target {:?}\\{}",
                entry.root, entry.key
            )));
        }

        if entry.root == RegRoot::Hkcr32 {
            let parts: Vec<&str> = entry.key.split('\\').collect();
            if parts[0].eq_ignore_ascii_case("CLSID") {
                if parts.len() == 2 && entry.name.eq_ignore_ascii_case("AppID") {
                    return Err(InstallerError::Setup(format!("rejected AppID under '{}'", entry.key)));
                }
                if parts.len() == 3 && parts[2].eq_ignore_ascii_case("InprocServer32") {
                    if entry.name.is_empty() {
                        match &entry.value {
                            RegValueKind::KeyOnly => {}
                            RegValueKind::Sz(dll)
                                if is_path_under_roots(dll, &allowed_roots, Some(&[".dll", ".ocx", ".ax"])) =>
                            {
                                validated_clsids.insert(parts[1].to_ascii_uppercase());
                            }
                            _ => return Err(InstallerError::Setup(format!(
                                "rejected InprocServer32 target outside PlayOnline/FFXI in '{}'",
                                entry.key
                            ))),
                        }
                    } else if !(entry.name.eq_ignore_ascii_case("ThreadingModel")
                        && matches!(
                            &entry.value,
                            RegValueKind::Sz(m) if ["Apartment", "Both", "Free", "Neutral"]
                                .iter()
                                .any(|ok| m.eq_ignore_ascii_case(ok))
                        ))
                    {
                        return Err(InstallerError::Setup(format!(
                            "rejected disallowed InprocServer32 value '{}' in '{}'",
                            entry.name, entry.key
                        )));
                    }
                } else if parts.len() == 3
                    && (parts[2].eq_ignore_ascii_case("ProgID")
                        || parts[2].eq_ignore_ascii_case("VersionIndependentProgID"))
                    && entry.name.is_empty()
                {
                    match &entry.value {
                        RegValueKind::KeyOnly => {}
                        RegValueKind::Sz(target) if is_valid_prog_id(target) => {}
                        _ => {
                            return Err(InstallerError::Setup(format!(
                                "rejected non-PlayOnline CLSID ProgID value in '{}'",
                                entry.key
                            )));
                        }
                    }
                }
            } else if parts[0].eq_ignore_ascii_case("TypeLib") && entry.name.is_empty() {
                let last = parts.last().copied().unwrap_or("");
                let exts: Option<Option<&[&str]>> =
                    if last.eq_ignore_ascii_case("win32") || last.eq_ignore_ascii_case("win64") {
                        Some(Some(&[".dll", ".tlb", ".ocx", ".ax", ".exe"]))
                    } else if last.eq_ignore_ascii_case("HELPDIR") {
                        Some(None)
                    } else {
                        None
                    };
                if let Some(req_exts) = exts {
                    match &entry.value {
                        RegValueKind::KeyOnly => {}
                        RegValueKind::Sz(p)
                            if (req_exts.is_none() && p.is_empty())
                                || is_path_under_roots(p, &allowed_roots, req_exts) => {}
                        _ => return Err(InstallerError::Setup(format!(
                            "rejected TypeLib path outside PlayOnline/FFXI in '{}'",
                            entry.key
                        ))),
                    }
                }
            } else if parts.len() == 2
                && !parts[0].eq_ignore_ascii_case("Filter")
                && parts[1].eq_ignore_ascii_case("CLSID")
                && entry.name.is_empty()
            {
                match &entry.value {
                    RegValueKind::KeyOnly => {}
                    RegValueKind::Sz(clsid) if is_valid_braced_guid(clsid) => {
                        prog_clsid_refs.push((&entry.key, clsid));
                    }
                    _ => return Err(InstallerError::Setup(format!(
                        "rejected invalid ProgID CLSID value in '{}'",
                        entry.key
                    ))),
                }
            } else if parts.len() == 2
                && !parts[0].eq_ignore_ascii_case("Filter")
                && parts[1].eq_ignore_ascii_case("CurVer")
                && entry.name.is_empty()
            {
                match &entry.value {
                    RegValueKind::KeyOnly => {}
                    RegValueKind::Sz(target) if is_valid_prog_id(target) => {}
                    _ => return Err(InstallerError::Setup(format!(
                        "rejected invalid ProgID CurVer value in '{}'",
                        entry.key
                    ))),
                }
            }
        }
    }

    for (key, clsid) in prog_clsid_refs {
        if !validated_clsids.contains(&clsid.to_ascii_uppercase()) {
            return Err(InstallerError::Setup(format!(
                "rejected ProgID '{key}' referencing undeclared CLSID '{clsid}'"
            )));
        }
    }
    for arp in &plan.arp_entries {
        if !is_valid_braced_guid(&arp.product_code)
            || [&arp.display_name, &arp.display_version, &arp.publisher, &arp.install_location]
                .iter()
                .any(|s| !is_safe_reg_text(s))
        {
            return Err(InstallerError::Setup(format!(
                "rejected invalid ARP uninstall entry '{}'",
                arp.product_code
            )));
        }
    }
    for dir in &plan.grant_acl_dirs {
        if !is_allowed_acl_dir(dir) {
            return Err(InstallerError::Setup(format!("rejected disallowed ACL dir '{dir}'")));
        }
    }
    Ok(())
}
