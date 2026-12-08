//! Windower 4 `WindowerMMFSettingsHandler` shared-memory builder and `settings.xml` parser.
//!
//! Layout (`0xA4C4` = 42,180 bytes, UTF-16LE `ByValTStr` fields) matches Windower 4's
//! public `Launcher.Injector+Settings` binary contract read by `Hook.dll` on attachment.

use crystal_ipc::{LaunchSpec, Region, ServerTarget};
use std::path::Path;

/// Exact binary contract for Windower 4's `"WindowerMMFSettingsHandler"` shared memory block.
#[repr(C, packed(4))]
pub struct WindowerSettingsMmf {
    pub profile_name: [u16; 256],       // +0x0000
    pub branch: [u16; 32],              // +0x0200
    pub launcher_version: [u16; 16],    // +0x0240
    pub hook_version: [u16; 16],        // +0x0260
    pub playonline_path: [u16; 4096],   // +0x0280
    pub ffxi_path: [u16; 4096],         // +0x2280
    pub windower_path: [u16; 4096],     // +0x4280
    pub console_key: [u16; 16],         // +0x6280
    pub region: u32,                    // +0x62A0 (0=JP, 1=US, 2=EU)
    pub width: i32,                     // +0x62A4
    pub height: i32,                    // +0x62A8
    pub ui_width: i32,                  // +0x62AC
    pub ui_height: i32,                 // +0x62B0
    pub x_position: i32,                // +0x62B4
    pub y_position: i32,                // +0x62B8
    pub fullscreen: u8,                 // +0x62BC
    pub borderless: u8,                 // +0x62BD
    pub always_enable_gamepad: u8,      // +0x62BE
    pub allow_win_key: u8,              // +0x62BF
    pub increase_account_limit: u8,     // +0x62C0
    pub enable_fast_login: u8,          // +0x62C1
    pub enable_background_activity: u8, // +0x62C2
    pub _pad: u8,                       // +0x62C3
    pub init_command: [u16; 4096],      // +0x62C4
    pub init_plugins: [u16; 256],       // +0x82C4
    pub init_addons: [u16; 4096],       // +0x84C4
}

#[cfg(test)]
pub const WINDOWER_MMF_SIZE: usize = 0xA4C4;

/// Explicit window mode parsed from Windower 4's `settings.xml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowerWindowMode {
    Fullscreen,
    Borderless,
    Windowed,
}

/// Parsed subset of Windower 4's `settings.xml`.
#[derive(Debug, Clone, Default)]
pub struct ParsedWindowerSettings {
    pub branch: String,
    pub profile_name: String,
    pub console_key: String,
    pub init_command: String,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub ui_width: Option<i32>,
    pub ui_height: Option<i32>,
    pub ui_scale: Option<f32>,
    pub x_position: Option<i32>,
    pub y_position: Option<i32>,
    pub window_mode: Option<WindowerWindowMode>,
    pub always_enable_gamepad: bool,
    pub allow_win_key: bool,
    pub increase_account_limit: bool,
    pub enable_fast_login: bool,
    pub enable_background_activity: bool,
    pub plugins: Vec<String>,
    pub addons: Vec<String>,
}

fn write_utf16_field(dst: &mut [u16], value: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_chars = dst.len() - 1;
    for (slot, code_unit) in dst.iter_mut().take(max_chars).zip(value.encode_utf16()) {
        *slot = code_unit;
    }
}

fn ensure_trailing_backslash(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with('\\') || trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}\\")
    }
}

/// Strip all `<!-- ... -->` XML comment blocks so commented-out profiles, plugins, or settings
/// never activate.
pub fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        if let Some(end) = after_open.find("-->") {
            rest = &after_open[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Extract text inside `<tag>...</tag>` (case-insensitive tag match).
fn extract_tag_value(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)? + open.len();
    let end = lower[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

/// Extract all `<tag>...</tag>` occurrences inside an XML slice.
fn extract_all_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let mut results = Vec::new();
    let mut cursor = 0;
    while let Some(rel_open) = lower[cursor..].find(&open) {
        let start = cursor + rel_open + open.len();
        let Some(rel_close) = lower[start..].find(&close) else {
            break;
        };
        let val = xml[start..start + rel_close].trim();
        if !val.is_empty() {
            results.push(val.to_string());
        }
        cursor = start + rel_close + close.len();
    }
    results
}

fn extract_attr_value<'a>(header: &'a str, attr: &str) -> Option<&'a str> {
    let lower = header.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(attr) {
        let pos = cursor + rel;
        let before_ok = pos == 0 || header.as_bytes()[pos - 1].is_ascii_whitespace();
        let after = &header[pos + attr.len()..];
        let trimmed = after.trim_start();
        if before_ok && let Some(after_eq) = trimmed.strip_prefix('=') {
            let val_start = after_eq.trim_start();
            if let Some(q) = val_start.chars().next()
                && (q == '"' || q == '\'')
            {
                let rest = &val_start[1..];
                if let Some(end) = rest.find(q) {
                    return Some(&rest[..end]);
                }
            }
        }
        cursor = pos + attr.len();
    }
    None
}

/// Locate both the default `<profile name="">` block and (when requested and non-empty) the
/// exact case-insensitive named `<profile name="X">` block, handling `<profiles>` tag boundaries
/// and self-closing `<profile ... />` tags cleanly.
fn extract_profile_blocks<'a>(
    xml: &'a str,
    wanted_name: Option<&str>,
) -> (Option<&'a str>, Option<(String, &'a str)>) {
    let lower = xml.to_ascii_lowercase();
    let mut cursor = 0;
    let mut default_block: Option<&'a str> = None;
    let mut named_block: Option<(String, &'a str)> = None;
    let wanted_norm = wanted_name.map(|s| s.trim()).unwrap_or("");

    while let Some(rel) = lower[cursor..].find("<profile") {
        let tag_start = cursor + rel;
        let boundary = lower.as_bytes().get(tag_start + "<profile".len()).copied();
        if !matches!(boundary, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
            // Skip `<profiles>` container tags without matching them as `<profile>`.
            cursor = tag_start + "<profile".len();
            continue;
        }
        let Some(gt_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let header = &xml[tag_start..tag_start + gt_rel + 1];
        let after_header = tag_start + gt_rel + 1;
        let is_self_closing = header[..header.len() - 1].trim_end().ends_with('/');

        let (body, next_cursor) = if is_self_closing {
            ("", after_header)
        } else {
            let Some(close_rel) = lower[after_header..].find("</profile>") else {
                break;
            };
            (
                &xml[after_header..after_header + close_rel],
                after_header + close_rel + "</profile>".len(),
            )
        };

        let name = extract_attr_value(header, "name").unwrap_or("");
        if name.is_empty() && default_block.is_none() {
            default_block = Some(body);
        } else if !wanted_norm.is_empty()
            && named_block.is_none()
            && name.eq_ignore_ascii_case(wanted_norm)
        {
            named_block = Some((name.to_string(), body));
        }

        cursor = next_cursor;
    }

    (default_block, named_block)
}

/// Overlay all tags present inside one `<profile>` XML body onto `out`, preserving inherited
/// fields from `<profile name="">` whenever a tag is omitted.
fn apply_profile_block(out: &mut ParsedWindowerSettings, body: &str) {
    if let Some(v) = extract_tag_value(body, "consolekey")
        && !v.is_empty()
    {
        out.console_key = v;
    }
    if let Some(v) = extract_tag_value(body, "initcommand")
        && !v.is_empty()
    {
        out.init_command = v;
    }
    if let Some(v) = extract_tag_value(body, "width").and_then(|s| s.parse().ok()) {
        out.width = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "height").and_then(|s| s.parse().ok()) {
        out.height = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "uiwidth").and_then(|s| s.parse().ok()) {
        out.ui_width = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "uiheight").and_then(|s| s.parse().ok()) {
        out.ui_height = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "uiscale").and_then(|s| s.parse().ok()) {
        out.ui_scale = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "x").and_then(|s| s.parse().ok()) {
        out.x_position = Some(v);
    }
    if let Some(v) = extract_tag_value(body, "y").and_then(|s| s.parse().ok()) {
        out.y_position = Some(v);
    }

    if let Some(mode) = extract_tag_value(body, "windowmode") {
        out.window_mode = Some(match mode.to_ascii_lowercase().as_str() {
            "fullscreen" => WindowerWindowMode::Fullscreen,
            "borderless" | "borderlesswindowed" => WindowerWindowMode::Borderless,
            _ => WindowerWindowMode::Windowed,
        });
    }
    if let Some(v) = extract_tag_value(body, "alwaysenablegamepad") {
        out.always_enable_gamepad = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = extract_tag_value(body, "allowwinkey") {
        out.allow_win_key = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = extract_tag_value(body, "increaseaccountlimit") {
        out.increase_account_limit = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = extract_tag_value(body, "enablefastlogin") {
        out.enable_fast_login = v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = extract_tag_value(body, "preventbackgroundthrottling") {
        out.enable_background_activity = v.eq_ignore_ascii_case("true");
    }
}

/// Parse Windower 4's `settings.xml` into structured values with sensible defaults,
/// stripping XML comments first, applying `<profile name="">`, and layering any named profile on top.
pub fn parse_windower_settings_xml(
    raw_xml: &str,
    requested_profile: Option<&str>,
) -> ParsedWindowerSettings {
    let xml = strip_xml_comments(raw_xml);
    let mut out = ParsedWindowerSettings {
        branch: extract_tag_value(&xml, "branch").unwrap_or_else(|| "stable".into()),
        profile_name: requested_profile.unwrap_or("").to_string(),
        console_key: "Insert".into(),
        increase_account_limit: true,
        enable_fast_login: true,
        enable_background_activity: true,
        ..Default::default()
    };

    if let Some(autoload) = extract_tag_value(&xml, "autoload") {
        out.plugins = extract_all_tag_values(&autoload, "plugin");
        out.addons = extract_all_tag_values(&autoload, "addon");
    }

    let (default_body, named_block) = extract_profile_blocks(&xml, requested_profile);
    if let Some(def_body) = default_body {
        out.profile_name.clear();
        apply_profile_block(&mut out, def_body);
    }
    if let Some((matched_name, named_body)) = named_block {
        out.profile_name = matched_name;
        apply_profile_block(&mut out, named_body);
    }

    out
}

/// Read a DWORD value from real HKLM `FinalFantasyXI` read-only (best-effort fallback).
#[cfg(windows)]
fn read_hklm_ffxi_dword(region: Region, value_name: &str) -> Option<u32> {
    use std::ffi::CString;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExA, RegQueryValueExA, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    };

    let subkey_str = match region {
        Region::Jp => "SOFTWARE\\PlayOnline\\SQUARE\\FinalFantasyXI",
        Region::Us => "SOFTWARE\\PlayOnlineUS\\SquareEnix\\FinalFantasyXI",
        Region::Eu => "SOFTWARE\\PlayOnlineEU\\SquareEnix\\FinalFantasyXI",
    };
    let c_sub = CString::new(subkey_str).ok()?;
    let c_val = CString::new(value_name).ok()?;
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            c_sub.as_ptr() as *const u8,
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut ty = 0u32;
        let mut val = 0u32;
        let mut sz = 4u32;
        let rc = RegQueryValueExA(
            hkey,
            c_val.as_ptr() as *const u8,
            std::ptr::null_mut(),
            &mut ty,
            &mut val as *mut u32 as *mut u8,
            &mut sz,
        );
        let _ = RegCloseKey(hkey);
        if rc == ERROR_SUCCESS && ty == REG_DWORD && sz == 4 {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn read_hklm_ffxi_dword(_region: Region, _value_name: &str) -> Option<u32> {
    None
}

/// Default `scripts/init.txt` matching what `Windower.exe` generates on its first launch.
const DEFAULT_WINDOWER_INIT_TXT: &str = concat!(
    "keyboard_allowmmf 1\r\n",
    "console_position 15 50\r\n",
    "console_color 255 255 0 0\r\n",
    "console_displayactivity 1\r\n",
    "console_fadedelay 3500\r\n",
    "console_screendir screenshots\r\n",
    "bind f12 showfps\r\n",
    "bind sysrq screenshot jpg hide\r\n",
    "bind ^v paste\r\n",
);

/// Ensure standard Windower 4 runtime folders (`scripts/`, `screenshots/`, `videos/`) and default
/// `scripts/init.txt` exist so fresh Windower installs that have never launched through
/// `Windower.exe` don't fail with `Could not execute init.txt`. Never overwrites an existing file.
pub fn ensure_windower_default_files(windower_dir: &Path) {
    if !windower_dir.is_dir() {
        return;
    }
    let scripts_dir = windower_dir.join("scripts");
    let _ = std::fs::create_dir_all(&scripts_dir);
    let _ = std::fs::create_dir_all(windower_dir.join("screenshots"));
    let _ = std::fs::create_dir_all(windower_dir.join("videos"));
    let init_txt = scripts_dir.join("init.txt");
    if !init_txt.exists() {
        let _ = std::fs::write(&init_txt, DEFAULT_WINDOWER_INIT_TXT);
    }
}

/// Build a fully populated `WindowerSettingsMmf` from a `LaunchSpec` + Windower's `settings.xml`.
pub fn build_windower_mmf(spec: &LaunchSpec, windower_dir: &Path) -> Box<WindowerSettingsMmf> {
    ensure_windower_default_files(windower_dir);
    let xml_path = windower_dir.join("settings.xml");
    let parsed = std::fs::metadata(&xml_path)
        .ok()
        .filter(|m| m.len() <= 4 * 1024 * 1024)
        .and_then(|_| std::fs::read_to_string(&xml_path).ok())
        .map(|xml| parse_windower_settings_xml(&xml, spec.windower_profile.as_deref()))
        .unwrap_or_else(|| ParsedWindowerSettings {
            branch: "stable".into(),
            profile_name: spec.windower_profile.clone().unwrap_or_default(),
            console_key: "Insert".into(),
            increase_account_limit: true,
            enable_fast_login: true,
            enable_background_activity: true,
            ..Default::default()
        });

    let region = match &spec.target {
        ServerTarget::Retail { region } => *region,
        _ => Region::Us,
    };

    let cfg_w = spec
        .virtual_config
        .dwords
        .get("0001")
        .copied()
        .or_else(|| read_hklm_ffxi_dword(region, "0001"))
        .unwrap_or(1280) as i32;
    let cfg_h = spec
        .virtual_config
        .dwords
        .get("0002")
        .copied()
        .or_else(|| read_hklm_ffxi_dword(region, "0002"))
        .unwrap_or(720) as i32;
    let cfg_win_mode = spec
        .virtual_config
        .dwords
        .get("0034")
        .copied()
        .or_else(|| read_hklm_ffxi_dword(region, "0034"))
        .unwrap_or(1);

    let width = spec
        .virtual_config
        .window_size
        .map(|(w, _)| w as i32)
        .or(parsed.width)
        .unwrap_or(cfg_w)
        .max(640);
    let height = spec
        .virtual_config
        .window_size
        .map(|(_, h)| h as i32)
        .or(parsed.height)
        .unwrap_or(cfg_h)
        .max(480);

    let (ui_width, ui_height) = match (parsed.ui_width, parsed.ui_height) {
        (Some(uw), Some(uh)) => (uw, uh),
        _ => {
            let scale = parsed.ui_scale.unwrap_or(1.0).clamp(0.5, 4.0);
            (
                ((width as f32) / scale).round() as i32,
                ((height as f32) / scale).round() as i32,
            )
        }
    };

    let mut plugins = parsed.plugins;
    if !parsed.addons.is_empty() && !plugins.iter().any(|p| p.eq_ignore_ascii_case("LuaCore")) {
        plugins.insert(0, "LuaCore".into());
    }

    // Zero-allocate on heap (struct is 42 KiB — avoids blowing 32-bit stack frames).
    let mut mmf: Box<WindowerSettingsMmf> = unsafe {
        let layout = std::alloc::Layout::new::<WindowerSettingsMmf>();
        let ptr = std::alloc::alloc_zeroed(layout) as *mut WindowerSettingsMmf;
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Box::from_raw(ptr)
    };

    write_utf16_field(&mut mmf.profile_name, &parsed.profile_name);
    write_utf16_field(&mut mmf.branch, &parsed.branch);
    write_utf16_field(&mut mmf.launcher_version, "4.7.9.3");
    write_utf16_field(&mut mmf.hook_version, "4.7.9.8");
    write_utf16_field(
        &mut mmf.playonline_path,
        &ensure_trailing_backslash(&spec.virtual_config.pol_dir),
    );
    write_utf16_field(
        &mut mmf.ffxi_path,
        &ensure_trailing_backslash(&spec.virtual_config.ffxi_dir),
    );
    write_utf16_field(
        &mut mmf.windower_path,
        &ensure_trailing_backslash(&windower_dir.to_string_lossy()),
    );
    write_utf16_field(&mut mmf.console_key, &parsed.console_key);

    mmf.region = region.area_code();
    mmf.width = width;
    mmf.height = height;
    mmf.ui_width = ui_width;
    mmf.ui_height = ui_height;
    mmf.x_position = spec
        .virtual_config
        .window_pos
        .map(|(x, _)| x)
        .or(parsed.x_position)
        .unwrap_or(0);
    mmf.y_position = spec
        .virtual_config
        .window_pos
        .map(|(_, y)| y)
        .or(parsed.y_position)
        .unwrap_or(0);
    let effective_mode = parsed.window_mode.unwrap_or(match cfg_win_mode {
        0 => WindowerWindowMode::Fullscreen,
        3 => WindowerWindowMode::Borderless,
        _ => WindowerWindowMode::Windowed,
    });
    mmf.fullscreen = u8::from(effective_mode == WindowerWindowMode::Fullscreen);
    mmf.borderless = u8::from(effective_mode == WindowerWindowMode::Borderless);
    mmf.always_enable_gamepad = u8::from(parsed.always_enable_gamepad);
    mmf.allow_win_key = u8::from(parsed.allow_win_key);
    mmf.increase_account_limit = u8::from(parsed.increase_account_limit);
    mmf.enable_fast_login = u8::from(parsed.enable_fast_login);
    mmf.enable_background_activity = u8::from(parsed.enable_background_activity);

    if !parsed.init_command.is_empty() {
        write_utf16_field(&mut mmf.init_command, &parsed.init_command);
    }
    let init_plugins_str = plugins.join(";");
    let init_addons_str = parsed.addons.join(";");
    write_utf16_field(&mut mmf.init_plugins, &init_plugins_str);
    write_utf16_field(&mut mmf.init_addons, &init_addons_str);

    mmf
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32 {
    use super::*;
    use crystal_ipc::zeroize_byte_slice;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, GENERIC_ALL, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidSid, SetSecurityDescriptorDacl, TokenUser, ACL,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingA, MapViewOfFile, UnmapViewOfFile, VirtualQuery, FILE_MAP_ALL_ACCESS,
        MEMORY_BASIC_INFORMATION, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexA, GetCurrentProcess, OpenProcessToken, ReleaseMutex, WaitForSingleObject,
    };

    const ACL_REVISION: u32 = 2;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    const MMF_NAME: &[u8] = b"WindowerMMFSettingsHandler\0";
    const LOCK_NAME: &[u8] = b"Local\\CrystalWindowerMmfLock\0";
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;

    /// Self-contained current-user-SID-only `SECURITY_ATTRIBUTES` builder for Win32 named objects
    /// (`CreateMutex*`, `CreateFileMapping*`), preventing cross-user or untrusted SID squatting.
    pub struct OwnerOnlySecurity {
        _token_buf: Vec<u8>,
        _acl_buf: Vec<u8>,
        _sd: Box<SECURITY_DESCRIPTOR>,
        pub attrs: SECURITY_ATTRIBUTES,
    }

    impl OwnerOnlySecurity {
        pub unsafe fn current_user() -> Option<Self> {
            unsafe {
                let mut token: HANDLE = std::ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                    || token.is_null()
                {
                    return None;
                }
                let mut needed = 0u32;
                let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
                if needed == 0 || needed > 4096 {
                    CloseHandle(token);
                    return None;
                }
                let mut token_buf = vec![0u8; needed as usize];
                let ok = GetTokenInformation(
                    token,
                    TokenUser,
                    token_buf.as_mut_ptr() as *mut c_void,
                    needed,
                    &mut needed,
                );
                CloseHandle(token);
                if ok == 0 {
                    return None;
                }
                let tu = &*(token_buf.as_ptr() as *const TOKEN_USER);
                let sid = tu.User.Sid;
                if sid.is_null() || IsValidSid(sid) == 0 {
                    return None;
                }
                let sid_len = GetLengthSid(sid) as usize;
                let acl_len = (std::mem::size_of::<ACL>() + 16 + sid_len + 7) & !7;
                let mut acl_buf = vec![0u8; acl_len];
                let acl_ptr = acl_buf.as_mut_ptr() as *mut ACL;
                if InitializeAcl(acl_ptr, acl_len as u32, ACL_REVISION) == 0 {
                    return None;
                }
                if AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, sid) == 0 {
                    return None;
                }
                let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(std::mem::zeroed());
                if InitializeSecurityDescriptor(
                    (&mut *sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    SECURITY_DESCRIPTOR_REVISION,
                ) == 0
                {
                    return None;
                }
                if SetSecurityDescriptorDacl(
                    (&mut *sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    1,
                    acl_ptr,
                    0,
                ) == 0
                {
                    return None;
                }
                let attrs = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: (&mut *sd as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    bInheritHandle: 0,
                };
                Some(Self {
                    _token_buf: token_buf,
                    _acl_buf: acl_buf,
                    _sd: sd,
                    attrs,
                })
            }
        }

        pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
            &self.attrs as *const SECURITY_ATTRIBUTES
        }
    }

    /// Marker guard retained by `com.rs` after Windower `Hook.dll` attaches.
    /// (`Hook.dll` copies all `0xA4C4` bytes synchronously inside `DllMain` and closes its handle,
    /// so we scrub and close `"WindowerMMFSettingsHandler"` immediately inside the mutex critical
    /// section to eliminate session-long shared-memory exposure.)
    pub struct WindowerMmfGuard {
        _attached: (),
    }

    impl WindowerMmfGuard {
        /// Publish `WindowerSettingsMmf` into `"WindowerMMFSettingsHandler"`, load `Hook.dll`,
        /// and immediately scrub + close the shared mapping while holding `Local\CrystalWindowerMmfLock`.
        pub unsafe fn publish_and_load_hook(
            hook_dll: &Path,
            mmf: &WindowerSettingsMmf,
        ) -> Result<(Self, *mut c_void), String> {
            let mmf_size = std::mem::size_of::<WindowerSettingsMmf>();
            unsafe {
                let owner_sec = OwnerOnlySecurity::current_user();
                let sec_ptr = owner_sec
                    .as_ref()
                    .map_or(std::ptr::null(), |s| s.as_ptr() as *const _);

                let lock = CreateMutexA(sec_ptr, 0, LOCK_NAME.as_ptr());
                if lock.is_null() {
                    return Err("CreateMutexA(Local\\CrystalWindowerMmfLock) failed".into());
                }
                let wait_rc = WaitForSingleObject(lock, 5_000);
                if wait_rc != WAIT_OBJECT_0 && wait_rc != WAIT_ABANDONED {
                    CloseHandle(lock);
                    return Err(format!(
                        "Timed out acquiring Local\\CrystalWindowerMmfLock (rc=0x{wait_rc:08X})"
                    ));
                }

                let release_lock = |l: HANDLE| {
                    ReleaseMutex(l);
                    CloseHandle(l);
                };

                let mapping = CreateFileMappingA(
                    INVALID_HANDLE_VALUE,
                    sec_ptr,
                    PAGE_READWRITE,
                    0,
                    mmf_size as u32,
                    MMF_NAME.as_ptr(),
                );
                let mapping_err = GetLastError();
                if mapping.is_null() {
                    release_lock(lock);
                    return Err("CreateFileMappingA(WindowerMMFSettingsHandler) failed".into());
                }
                if mapping_err == ERROR_ALREADY_EXISTS {
                    CloseHandle(mapping);
                    release_lock(lock);
                    return Err(
                        "WindowerMMFSettingsHandler already exists (refusing untrusted/concurrent shared-memory collision)"
                            .into(),
                    );
                }

                let view = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, mmf_size);
                if view.Value.is_null() {
                    CloseHandle(mapping);
                    release_lock(lock);
                    return Err("MapViewOfFile(WindowerMMFSettingsHandler) failed".into());
                }

                let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let queried = VirtualQuery(
                    view.Value,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );
                if queried == 0 || mbi.RegionSize < mmf_size {
                    UnmapViewOfFile(view);
                    CloseHandle(mapping);
                    release_lock(lock);
                    return Err("WindowerMMFSettingsHandler region smaller than expected 0xA4C4 bytes".into());
                }

                std::ptr::copy_nonoverlapping(
                    mmf as *const WindowerSettingsMmf as *const u8,
                    view.Value as *mut u8,
                    mmf_size,
                );

                // Keep `view` live across `LoadLibraryExW` (`Hook.dll` copies all `0xA4C4` bytes in `DllMain`),
                // then volatile-zeroize and close `mapping` BEFORE releasing `Local\CrystalWindowerMmfLock`.
                let wide_hook: Vec<u16> = OsStr::new(hook_dll)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let h_hook = LoadLibraryExW(
                    wide_hook.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                );

                let mapped_slice = std::slice::from_raw_parts_mut(view.Value as *mut u8, mmf_size);
                zeroize_byte_slice(mapped_slice);
                UnmapViewOfFile(view);
                CloseHandle(mapping);
                release_lock(lock);

                if h_hook.is_null() {
                    return Err(format!("LoadLibraryExW('{}') failed", hook_dll.display()));
                }

                Ok((Self { _attached: () }, h_hook))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn windower_mmf_layout_matches_hook_dll_contract() {
        assert_eq!(size_of::<WindowerSettingsMmf>(), WINDOWER_MMF_SIZE);
        assert_eq!(offset_of!(WindowerSettingsMmf, profile_name), 0x0000);
        assert_eq!(offset_of!(WindowerSettingsMmf, branch), 0x0200);
        assert_eq!(offset_of!(WindowerSettingsMmf, launcher_version), 0x0240);
        assert_eq!(offset_of!(WindowerSettingsMmf, hook_version), 0x0260);
        assert_eq!(offset_of!(WindowerSettingsMmf, playonline_path), 0x0280);
        assert_eq!(offset_of!(WindowerSettingsMmf, ffxi_path), 0x2280);
        assert_eq!(offset_of!(WindowerSettingsMmf, windower_path), 0x4280);
        assert_eq!(offset_of!(WindowerSettingsMmf, console_key), 0x6280);
        assert_eq!(offset_of!(WindowerSettingsMmf, region), 0x62A0);
        assert_eq!(offset_of!(WindowerSettingsMmf, width), 0x62A4);
        assert_eq!(offset_of!(WindowerSettingsMmf, height), 0x62A8);
        assert_eq!(offset_of!(WindowerSettingsMmf, ui_width), 0x62AC);
        assert_eq!(offset_of!(WindowerSettingsMmf, ui_height), 0x62B0);
        assert_eq!(offset_of!(WindowerSettingsMmf, x_position), 0x62B4);
        assert_eq!(offset_of!(WindowerSettingsMmf, y_position), 0x62B8);
        assert_eq!(offset_of!(WindowerSettingsMmf, fullscreen), 0x62BC);
        assert_eq!(offset_of!(WindowerSettingsMmf, borderless), 0x62BD);
        assert_eq!(offset_of!(WindowerSettingsMmf, always_enable_gamepad), 0x62BE);
        assert_eq!(offset_of!(WindowerSettingsMmf, allow_win_key), 0x62BF);
        assert_eq!(offset_of!(WindowerSettingsMmf, increase_account_limit), 0x62C0);
        assert_eq!(offset_of!(WindowerSettingsMmf, enable_fast_login), 0x62C1);
        assert_eq!(offset_of!(WindowerSettingsMmf, enable_background_activity), 0x62C2);
        assert_eq!(offset_of!(WindowerSettingsMmf, init_command), 0x62C4);
        assert_eq!(offset_of!(WindowerSettingsMmf, init_plugins), 0x82C4);
        assert_eq!(offset_of!(WindowerSettingsMmf, init_addons), 0x84C4);
    }

    #[test]
    fn parses_real_windower_settings_xml_with_comments_profiles_container_and_self_closing_profile() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <launcher><branch>stable</branch></launcher>
  <!-- <autoload><plugin>CommentedOut</plugin></autoload> -->
  <autoload>
    <addon>GearSwap</addon>
    <addon>shortcuts</addon>
    <!-- <addon>DisabledAddon</addon> -->
    <plugin>FFXIDB</plugin>
  </autoload>
  <profiles>
    <profile name="EmptySelfClosing" />
    <!-- <profile name="MainBox"><width>640</width><height>480</height></profile> -->
    <profile name="">
      <consolekey>Insert</consolekey>
      <uiscale>1.2</uiscale>
      <allowwinkey>true</allowwinkey>
    </profile>
    <profile name="MainBox">
      <consolekey>F11</consolekey>
      <width>1920</width>
      <height>1080</height>
      <windowmode>Borderless</windowmode>
    </profile>
  </profiles>
</settings>"#;

        let p = parse_windower_settings_xml(xml, Some("MainBox"));
        assert_eq!(p.branch, "stable");
        assert_eq!(p.profile_name, "MainBox");
        assert_eq!(p.console_key, "F11");
        assert_eq!(p.width, Some(1920));
        assert_eq!(p.height, Some(1080));
        assert_eq!(p.window_mode, Some(WindowerWindowMode::Borderless));
        assert_eq!(p.ui_scale, Some(1.2));
        assert!(p.allow_win_key);
        assert_eq!(p.plugins, vec!["FFXIDB"]);
        assert_eq!(p.addons, vec!["GearSwap", "shortcuts"]);

        // Self-closing `<profile name="EmptySelfClosing" />` must inherit default profile without swallowing it
        let empty_prof = parse_windower_settings_xml(xml, Some("EmptySelfClosing"));
        assert_eq!(empty_prof.profile_name, "EmptySelfClosing");
        assert_eq!(empty_prof.console_key, "Insert");
        assert_eq!(empty_prof.ui_scale, Some(1.2));

        let def = parse_windower_settings_xml(xml, Some("DoesNotExist"));
        assert_eq!(def.profile_name, "");
        assert_eq!(def.console_key, "Insert");
        assert!(def.allow_win_key);
    }

    #[test]
    fn bootstraps_default_windower_init_txt_without_overwriting_user_file() {
        let dir = std::env::temp_dir().join(format!("crystal-windower-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        ensure_windower_default_files(&dir);
        let init_path = dir.join("scripts").join("init.txt");
        assert!(init_path.is_file());
        assert!(dir.join("screenshots").is_dir());
        assert!(dir.join("videos").is_dir());
        let seeded = std::fs::read_to_string(&init_path).unwrap();
        assert!(seeded.contains("console_position 15 50"));
        assert!(seeded.contains("keyboard_allowmmf 1"));

        std::fs::write(&init_path, "exec custom.txt\r\n").unwrap();
        ensure_windower_default_files(&dir);
        assert_eq!(std::fs::read_to_string(&init_path).unwrap(), "exec custom.txt\r\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn named_profile_inherits_default_profile_settings_even_when_default_comes_later() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<settings>
  <profile name="AltBox">
    <width>1280</width>
    <height>720</height>
    <x>100</x>
  </profile>
  <profile name="">
    <consolekey>F12</consolekey>
    <initcommand>exec default.txt</initcommand>
    <width>1920</width>
    <height>1080</height>
    <uiscale>1.5</uiscale>
    <x>0</x>
    <y>40</y>
    <windowmode>Borderless</windowmode>
    <alwaysenablegamepad>true</alwaysenablegamepad>
    <allowwinkey>true</allowwinkey>
  </profile>
</settings>"#;

        let p = parse_windower_settings_xml(xml, Some("AltBox"));
        assert_eq!(p.profile_name, "AltBox");
        assert_eq!(p.width, Some(1280));
        assert_eq!(p.height, Some(720));
        assert_eq!(p.x_position, Some(100));
        assert_eq!(p.console_key, "F12");
        assert_eq!(p.init_command, "exec default.txt");
        assert_eq!(p.ui_scale, Some(1.5));
        assert_eq!(p.y_position, Some(40));
        assert_eq!(p.window_mode, Some(WindowerWindowMode::Borderless));
        assert!(p.always_enable_gamepad);
        assert!(p.allow_win_key);
    }

    #[test]
    fn windower_mmf_window_mode_flags_are_mutually_exclusive() {
        let dir = std::env::temp_dir().join(format!("crystal-windower-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make_spec = |reg_0034: u32, profile: Option<&str>| {
            let mut spec = LaunchSpec {
                account_id: "acct".into(),
                display_name: "Test".into(),
                target: ServerTarget::Retail { region: Region::Us },
                hook: crystal_ipc::HookLayer::Windower4,
                hook_dll_path: None,
                windower_profile: profile.map(str::to_string),
                ashita_ini: None,
                wrapper: crystal_ipc::GraphicsWrapper::Native,
                eco: crystal_ipc::EcoMode::Full,
                virtual_config: crystal_ipc::VirtualGameConfig::default(),
                retail_auth: None,
                auto_login_slot: None,
                block_unfocused_pad: false,
                mute_in_background: false,
                prevent_idle_priority: true,
                start_game_immediately: true,
                keep_signed_in: false,
            };
            spec.virtual_config.dwords.insert("0034".into(), reg_0034);
            spec
        };

        std::fs::write(
            dir.join("settings.xml"),
            r#"<settings><profile name=""><windowmode>Fullscreen</windowmode></profile></settings>"#,
        )
        .unwrap();
        let mmf = build_windower_mmf(&make_spec(3, None), &dir);
        assert_eq!(mmf.fullscreen, 1);
        assert_eq!(mmf.borderless, 0);

        std::fs::write(
            dir.join("settings.xml"),
            r#"<settings><profile name=""><windowmode>Windowed</windowmode></profile></settings>"#,
        )
        .unwrap();
        let mmf = build_windower_mmf(&make_spec(3, None), &dir);
        assert_eq!(mmf.fullscreen, 0);
        assert_eq!(mmf.borderless, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
