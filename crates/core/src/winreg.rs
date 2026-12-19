//! Unified Windows HKLM registry readers, Wine `system.reg` parsers, and Wine `drive_c` resolvers.

#[cfg(any(not(windows), test))]
use std::path::{Path, PathBuf};

#[cfg(windows)]
use crate::util::wide_nul;

/// RAII handle to an open read-only `HKEY_LOCAL_MACHINE` subkey.
#[cfg(windows)]
pub(crate) struct HklmKey(windows_sys::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl HklmKey {
    pub(crate) fn open(subkey: &str, wow64_32: bool) -> Option<Self> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
        };

        let w_sub = wide_nul(subkey);
        let sam = if wow64_32 {
            KEY_READ | KEY_WOW64_32KEY
        } else {
            KEY_READ
        };
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, w_sub.as_ptr(), 0, sam, &mut hkey) };
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            Some(Self(hkey))
        } else {
            None
        }
    }

    /// Query a `REG_SZ` or `REG_EXPAND_SZ` string value without trimming internal whitespace.
    pub(crate) fn query_string(&self, value_name: &str) -> Option<String> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_EXPAND_SZ, REG_SZ};

        let w_val = wide_nul(value_name);
        let mut ty = 0u32;
        let mut byte_len = 0u32;
        let q1 = unsafe {
            RegQueryValueExW(
                self.0,
                w_val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if q1 != ERROR_SUCCESS
            || (ty != REG_SZ && ty != REG_EXPAND_SZ)
            || !(2..=8192).contains(&byte_len)
        {
            return None;
        }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let mut read_bytes = (buf.len() * 2) as u32;
        let q2 = unsafe {
            RegQueryValueExW(
                self.0,
                w_val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr().cast::<u8>(),
                &mut read_bytes,
            )
        };
        if q2 != ERROR_SUCCESS || read_bytes < 2 {
            return None;
        }
        let units = (read_bytes as usize / 2).min(buf.len());
        let end = buf[..units]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(units);
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    /// Query a non-empty trimmed `REG_SZ` / `REG_EXPAND_SZ` value.
    pub(crate) fn query_string_trimmed(&self, value_name: &str) -> Option<String> {
        let s = self.query_string(value_name)?;
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    /// Query a `REG_DWORD` value.
    pub(crate) fn query_dword(&self, value_name: &str) -> Option<u32> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_DWORD};

        let w_val = wide_nul(value_name);
        let mut ty = 0u32;
        let mut val = 0u32;
        let mut len = 4u32;
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                w_val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                (&mut val as *mut u32).cast::<u8>(),
                &mut len,
            )
        };
        (rc == ERROR_SUCCESS && ty == REG_DWORD && len == 4).then_some(val)
    }

    /// Query a `REG_BINARY` value of up to `max_len` bytes.
    pub(crate) fn query_binary(&self, value_name: &str, max_len: usize) -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_BINARY};

        let w_val = wide_nul(value_name);
        let mut ty = 0u32;
        let mut buf = vec![0u8; max_len];
        let mut len = max_len as u32;
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                w_val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS || ty != REG_BINARY || (len as usize) > max_len {
            crate::util::zeroize_bytes(&mut buf);
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }
}

#[cfg(windows)]
impl Drop for HklmKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::System::Registry::RegCloseKey(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Convenience one-shot HKLM string read.
#[cfg(windows)]
pub(crate) fn read_hklm_string(subkey: &str, value_name: &str, wow64_32: bool) -> Option<String> {
    HklmKey::open(subkey, wow64_32)?.query_string(value_name)
}

/// Convenience one-shot HKLM trimmed non-empty string read.
#[cfg(windows)]
pub(crate) fn read_hklm_string_trimmed(
    subkey: &str,
    value_name: &str,
    wow64_32: bool,
) -> Option<String> {
    HklmKey::open(subkey, wow64_32)?.query_string_trimmed(value_name)
}

/// Convenience one-shot HKLM binary read.
#[cfg(windows)]
pub(crate) fn read_hklm_binary(
    subkey: &str,
    value_name: &str,
    wow64_32: bool,
    max_len: usize,
) -> Option<Vec<u8>> {
    HklmKey::open(subkey, wow64_32)?.query_binary(value_name, max_len)
}

// ─── Wine prefix, `drive_c`, and `system.reg` helpers ─────────────────────────

/// Return `<prefix>/drive_c` or Proton's `<prefix>/pfx/drive_c` when present as a directory.
#[cfg(not(windows))]
pub(crate) fn prefix_drive_c(prefix: &Path) -> Option<PathBuf> {
    let direct = prefix.join("drive_c");
    if direct.is_dir() {
        return Some(direct);
    }
    let nested = prefix.join("pfx").join("drive_c");
    nested.is_dir().then_some(nested)
}

/// Walk ancestors of `path` looking for a `drive_c` directory (case-insensitively) and return
/// its owning Wine prefix root.
#[cfg(any(not(windows), test))]
pub(crate) fn find_wine_prefix_root(path: &Path) -> Option<PathBuf> {
    for dir in path.ancestors() {
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("drive_c"))
        {
            return dir.parent().map(Path::to_path_buf);
        }
    }
    None
}

/// Resolve a Windows `C:\...` path case-insensitively into `<prefix>/drive_c/...`.
#[cfg(any(not(windows), test))]
pub(crate) fn resolve_wine_drive_c_path(prefix: &Path, win_path: &str) -> Option<PathBuf> {
    let b = win_path.as_bytes();
    if b.len() < 3 || !matches!(b[0], b'c' | b'C') || b[1] != b':' || !matches!(b[2], b'\\' | b'/')
    {
        return None;
    }
    let mut cur = crate::util::join_case_insensitive(prefix, std::ffi::OsStr::new("drive_c"));
    for seg in win_path[3..].split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return None;
        }
        cur = crate::util::join_case_insensitive(&cur, std::ffi::OsStr::new(seg));
    }
    Some(cur)
}

/// Locate `<prefix>/system.reg` (or `<prefix>/pfx/system.reg`), falling back to walking
/// ancestors of `install_dir_hint`.
#[cfg(not(windows))]
pub(crate) fn locate_wine_system_reg(
    wine_prefix: Option<&str>,
    install_dir_hint: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(pfx) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(pfx);
        for candidate in [
            crate::util::join_case_insensitive(&p, std::ffi::OsStr::new("system.reg")),
            p.join("pfx").join("system.reg"),
        ] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(dir) = install_dir_hint {
        for anc in dir.ancestors() {
            let candidate = anc.join("system.reg");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(any(not(windows), test))]
fn wine_section_targets(subkey_parts: &[&str]) -> (String, String) {
    let joined = subkey_parts
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\\\\");
    (
        format!("[software\\\\wow6432node\\\\{joined}]"),
        format!("[software\\\\{joined}]"),
    )
}

#[cfg(any(not(windows), test))]
fn unescape_wine_reg_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(any(not(windows), test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum WineSectionMatch {
    None,
    Wow6432,
    Plain,
}

#[cfg(any(not(windows), test))]
fn decode_wine_reg_hex(hex_acc: &str) -> Option<Vec<u8>> {
    if hex_acc.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in hex_acc.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(u8::from_str_radix(p, 16).ok()?);
    }
    Some(out)
}

/// Stream a Wine `system.reg` file looking for `"<value_name>"="<val>"` under
/// `[Software\\Wow6432Node\\<subkey_parts>]`, falling back to `[Software\\<subkey_parts>]`
/// only when no `Wow6432Node` key exists.
#[cfg(any(not(windows), test))]
pub(crate) fn read_wine_reg_string(
    reg_path: &Path,
    subkey_parts: &[&str],
    value_name: &str,
) -> Option<String> {
    use std::io::{BufRead, BufReader};

    let file = std::fs::File::open(reg_path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (target_wow, target_plain) = wine_section_targets(subkey_parts);
    let quoted_key_low = format!("\"{}\"=", value_name.to_ascii_lowercase());

    let mut section = WineSectionMatch::None;
    let mut saw_wow_section = false;
    let mut plain_fallback: Option<String> = None;
    let mut raw_line = Vec::with_capacity(256);
    while reader.read_until(b'\n', &mut raw_line).unwrap_or(0) > 0 {
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            let lower = trimmed.to_ascii_lowercase();
            section = if lower.starts_with(&target_wow) {
                saw_wow_section = true;
                WineSectionMatch::Wow6432
            } else if lower.starts_with(&target_plain) {
                WineSectionMatch::Plain
            } else {
                WineSectionMatch::None
            };
            raw_line.clear();
            continue;
        }
        if section == WineSectionMatch::None {
            raw_line.clear();
            continue;
        }
        if trimmed.len() > quoted_key_low.len()
            && trimmed.is_char_boundary(quoted_key_low.len())
            && trimmed[..quoted_key_low.len()].eq_ignore_ascii_case(&quoted_key_low)
        {
            let val = trimmed[quoted_key_low.len()..].trim();
            if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                let decoded = unescape_wine_reg_str(inner);
                match section {
                    WineSectionMatch::Wow6432 => return Some(decoded),
                    WineSectionMatch::Plain if plain_fallback.is_none() => {
                        plain_fallback = Some(decoded);
                    }
                    WineSectionMatch::Plain | WineSectionMatch::None => {}
                }
            }
        }
        raw_line.clear();
    }
    if saw_wow_section {
        None
    } else {
        plain_fallback
    }
}

/// Parse a `REG_BINARY` (`"<value_name>"=hex:...` with `\` line continuations) from Wine
/// `system.reg` text under `[Software\\Wow6432Node\\<subkey_parts>]`, falling back to
/// `[Software\\<subkey_parts>]` only when no `Wow6432Node` key exists.
#[cfg(any(not(windows), test))]
pub(crate) fn parse_wine_reg_hex_from_text(
    reg_text: &str,
    subkey_parts: &[&str],
    value_name: &str,
) -> Option<Vec<u8>> {
    let (target_wow, target_plain) = wine_section_targets(subkey_parts);
    let key_prefix = format!("\"{}\"=hex:", value_name.to_ascii_lowercase());

    let mut section = WineSectionMatch::None;
    let mut saw_wow_section = false;
    let mut collecting = false;
    let mut hex_acc = String::new();
    let mut plain_fallback: Option<Vec<u8>> = None;

    for line in reg_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if collecting {
                match section {
                    WineSectionMatch::Wow6432 => return decode_wine_reg_hex(&hex_acc),
                    WineSectionMatch::Plain if plain_fallback.is_none() => {
                        plain_fallback = decode_wine_reg_hex(&hex_acc);
                    }
                    WineSectionMatch::Plain | WineSectionMatch::None => {}
                }
                collecting = false;
                hex_acc.clear();
            }
            let lower = trimmed.to_ascii_lowercase();
            section = if lower.starts_with(&target_wow) {
                saw_wow_section = true;
                WineSectionMatch::Wow6432
            } else if lower.starts_with(&target_plain) {
                WineSectionMatch::Plain
            } else {
                WineSectionMatch::None
            };
            continue;
        }
        if section == WineSectionMatch::None {
            continue;
        }
        if !collecting {
            if trimmed.len() >= key_prefix.len()
                && trimmed.is_char_boundary(key_prefix.len())
                && trimmed[..key_prefix.len()].eq_ignore_ascii_case(&key_prefix)
            {
                collecting = true;
                let rest = &trimmed[key_prefix.len()..];
                hex_acc.push_str(rest.trim_end_matches('\\'));
                if !trimmed.ends_with('\\') {
                    match section {
                        WineSectionMatch::Wow6432 => return decode_wine_reg_hex(&hex_acc),
                        WineSectionMatch::Plain if plain_fallback.is_none() => {
                            plain_fallback = decode_wine_reg_hex(&hex_acc);
                        }
                        WineSectionMatch::Plain | WineSectionMatch::None => {}
                    }
                    collecting = false;
                    hex_acc.clear();
                }
            }
        } else {
            hex_acc.push_str(trimmed.trim_end_matches('\\'));
            if !trimmed.ends_with('\\') {
                match section {
                    WineSectionMatch::Wow6432 => return decode_wine_reg_hex(&hex_acc),
                    WineSectionMatch::Plain if plain_fallback.is_none() => {
                        plain_fallback = decode_wine_reg_hex(&hex_acc);
                    }
                    WineSectionMatch::Plain | WineSectionMatch::None => {}
                }
                collecting = false;
                hex_acc.clear();
            }
        }
    }
    if collecting {
        match section {
            WineSectionMatch::Wow6432 => return decode_wine_reg_hex(&hex_acc),
            WineSectionMatch::Plain if plain_fallback.is_none() => {
                plain_fallback = decode_wine_reg_hex(&hex_acc);
            }
            WineSectionMatch::Plain | WineSectionMatch::None => {}
        }
    }
    if saw_wow_section {
        None
    } else {
        plain_fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TestDir;

    #[test]
    fn wine_reg_parsers_handle_non_utf8_lines_multibyte_boundaries_and_drive_c_only() {
        let tmp = TestDir::new("winreg-utf8");
        let reg_path = tmp.join("system.reg");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"WINE REGISTRY Version 2\n[Software\\\\Legacy]\n\"ShiftJis\"=\"");
        raw.extend_from_slice(&[0x82, 0xA0, 0xFF, 0xFE]);
        raw.extend_from_slice(b"\"\n\n[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\Interface] 123\n");
        // Multi-byte UTF-8 value name straddling byte 7 (`"0001"=`)
        raw.extend_from_slice("\"日本語キー\"=\"ignored\"\n".as_bytes());
        raw.extend_from_slice(b"\"0001\"=\"1027DC46\"\n");
        std::fs::write(&reg_path, raw).unwrap();

        assert_eq!(
            read_wine_reg_string(&reg_path, &["PlayOnlineUS", "Interface"], "0001").as_deref(),
            Some("1027DC46")
        );

        // Multi-byte UTF-8 value name straddling byte 13 (`"SPS000"=hex:`)
        let hex_text = concat!(
            "[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\SquareEnix] 1\n",
            "\"あいうえおか\"=hex:01,02\n",
            "\"SPS000\"=hex:de,ad,be,ef\n"
        );
        assert_eq!(
            parse_wine_reg_hex_from_text(hex_text, &["PlayOnlineUS", "SquareEnix"], "SPS000"),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );

        assert!(resolve_wine_drive_c_path(tmp.path(), r"C:\Program Files\FFXI").is_some());
        assert!(resolve_wine_drive_c_path(tmp.path(), "c:/Program Files/FFXI").is_some());
        assert!(resolve_wine_drive_c_path(tmp.path(), r"D:\Games\FFXI").is_none());
        assert!(resolve_wine_drive_c_path(tmp.path(), r"Z:\home\user").is_none());
    }

    #[test]
    fn wine_reg_prefers_wow6432node_over_earlier_64bit_section() {
        let tmp = TestDir::new("winreg-wow-pref");
        let reg_path = tmp.join("system.reg");
        let both = concat!(
            "WINE REGISTRY Version 2\n",
            "[Software\\\\PlayOnlineUS\\\\InstallFolder] 100\n",
            "\"0001\"=\"C:\\\\Stale64\\\\FFXI\"\n",
            "\"ONLY64\"=\"C:\\\\Stale64\\\\Only\"\n",
            "\n",
            "[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\InstallFolder] 200\n",
            "\"0001\"=\"C:\\\\Real32\\\\FFXI\"\n",
        );
        std::fs::write(&reg_path, both).unwrap();
        assert_eq!(
            read_wine_reg_string(&reg_path, &["PlayOnlineUS", "InstallFolder"], "0001").as_deref(),
            Some(r"C:\Real32\FFXI")
        );
        assert_eq!(
            read_wine_reg_string(&reg_path, &["PlayOnlineUS", "InstallFolder"], "ONLY64"),
            None,
            "must not fall back to 64-bit key when Wow6432Node key exists"
        );

        let plain_only_path = tmp.join("system_win32.reg");
        std::fs::write(
            &plain_only_path,
            "[Software\\\\PlayOnlineUS\\\\InstallFolder] 100\n\"0001\"=\"C:\\\\Win32\\\\FFXI\"\n",
        )
        .unwrap();
        assert_eq!(
            read_wine_reg_string(&plain_only_path, &["PlayOnlineUS", "InstallFolder"], "0001")
                .as_deref(),
            Some(r"C:\Win32\FFXI")
        );

        let hex_both = concat!(
            "[Software\\\\PlayOnlineUS\\\\SquareEnix] 1\n",
            "\"SPS000\"=hex:aa,bb,\\\n  cc,dd\n",
            "\"ONLY64\"=hex:11,22\n",
            "[Software\\\\Wow6432Node\\\\PlayOnlineUS\\\\SquareEnix] 2\n",
            "\"SPS000\"=hex:de,ad,\\\n  be,ef\n",
        );
        assert_eq!(
            parse_wine_reg_hex_from_text(hex_both, &["PlayOnlineUS", "SquareEnix"], "SPS000"),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
        assert_eq!(
            parse_wine_reg_hex_from_text(hex_both, &["PlayOnlineUS", "SquareEnix"], "ONLY64"),
            None
        );

        let hex_plain_only =
            "[Software\\\\PlayOnlineUS\\\\SquareEnix] 1\n\"SPS000\"=hex:01,02,\\\n  03\n";
        assert_eq!(
            parse_wine_reg_hex_from_text(hex_plain_only, &["PlayOnlineUS", "SquareEnix"], "SPS000"),
            Some(vec![0x01, 0x02, 0x03])
        );
    }
}
