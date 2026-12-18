//! Hardened system tool discovery (`curl`, `tar`, `powershell`, `PATH`) and PE32 inspection.

use super::fs::is_real_file;
#[cfg(not(windows))]
use std::fs;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[cfg(windows)]
fn query_win32_dir(f: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let mut buf = vec![0u16; 260];
    let len = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 {
        return None;
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        return Some(PathBuf::from(OsString::from_wide(&buf[..len2])));
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..len])))
}

#[cfg(windows)]
fn windows_dir() -> PathBuf {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    query_win32_dir(GetSystemWindowsDirectoryW).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

#[cfg(windows)]
pub(crate) fn windows_system32_dir() -> PathBuf {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    query_win32_dir(GetSystemDirectoryW).unwrap_or_else(|| windows_dir().join("System32"))
}

#[cfg(windows)]
pub(crate) fn system_wow64_dir() -> PathBuf {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemWow64DirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    query_win32_dir(GetSystemWow64DirectoryW).unwrap_or_else(|| windows_dir().join("SysWOW64"))
}

#[cfg(windows)]
pub(crate) fn windows_temp_dir() -> PathBuf {
    windows_dir().join("Temp")
}

#[cfg(windows)]
pub(crate) fn system_exe(name: &str) -> PathBuf {
    windows_system32_dir().join(name)
}

#[cfg(windows)]
pub(crate) fn system_powershell() -> PathBuf {
    system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
}

#[cfg(not(windows))]
fn resolve_unix_system_tool(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for dir in [
        "/usr/bin",
        "/bin",
        "/run/current-system/sw/bin",
        "/nix/var/nix/profiles/default/bin",
        "/usr/local/bin",
    ] {
        let p = Path::new(dir).join(name);
        if is_real_file(&p) {
            return Some(p);
        }
    }
    let path_os = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_os) {
        if !dir.is_absolute() {
            continue;
        }
        let p = dir.join(name);
        if let Ok(meta) = fs::metadata(&p)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(p);
        }
    }
    None
}

pub(crate) fn system_curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let p = system_exe("curl.exe");
        p.is_file().then_some(p)
    }
    #[cfg(not(windows))]
    {
        resolve_unix_system_tool("curl")
    }
}

/// Inspect `curl --version` output to determine whether the installed `libcurl` supports `--http2`.
/// Windows `System32\curl.exe` (Schannel) is built without `nghttp2` and exits with code 2 if
/// `--http2` is passed.
pub(crate) fn parse_curl_version_supports_http2(version_stdout: &str) -> bool {
    version_stdout.lines().any(|line| {
        line.trim_start()
            .strip_prefix("Features:")
            .is_some_and(|rest| {
                rest.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("HTTP2"))
            })
    })
}

/// Cached probe for whether `system_curl()` supports `--http2` (once per process).
pub(crate) fn system_curl_supports_http2() -> bool {
    static SUPPORTS_HTTP2: OnceLock<bool> = OnceLock::new();
    *SUPPORTS_HTTP2.get_or_init(|| {
        let Some(curl) = system_curl() else {
            return false;
        };
        let mut cmd = Command::new(curl);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.args(["-q", "--version"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .is_some_and(|out| {
                parse_curl_version_supports_http2(&String::from_utf8_lossy(&out.stdout))
            })
    })
}

pub(crate) fn system_tar() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let p = system_exe("tar.exe");
        p.is_file().then_some(p)
    }
    #[cfg(not(windows))]
    {
        resolve_unix_system_tool("tar")
    }
}

/// Quote a single Windows command-line argument according to `CommandLineToArgvW` rules
/// (properly escaping internal quotes and trailing backslashes).
#[cfg(any(windows, test))]
pub(crate) fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            backslashes = 0;
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Locate an executable binary on `PATH` (or common Unix system directories).
pub(crate) fn find_on_path(bin: &str) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    #[cfg(not(windows))]
    {
        for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
            let candidate = Path::new(dir).join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

// ─── PE32 / PE header inspection (zero-panic) ─────────────────────────────────

#[inline]
pub(super) fn read_le_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub(super) fn read_le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub(super) fn read_le_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Parsed 32-bit x86 PE32 header summary (`IMAGE_FILE_MACHINE_I386`, `0x010B` optional header).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pe32Header {
    pub opt_off: usize,
    pub opt_size: usize,
    pub num_sections: usize,
    pub image_base: usize,
    pub size_of_image: usize,
    pub num_data_dirs: usize,
    pub has_cert_table: bool,
}

/// Returns `true` if `bytes` has a valid DOS `MZ` header pointing to a `PE\0\0` NT signature.
pub(crate) fn is_valid_pe(bytes: &[u8]) -> bool {
    if bytes.get(0..2) != Some(b"MZ") {
        return false;
    }
    let Some(pe_off) = read_le_u32(bytes, 0x3C).map(|v| v as usize) else {
        return false;
    };
    pe_off >= 0x40 && bytes.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0")
}

/// Parse a 32-bit x86 PE32 header from `bytes` without panicking on malformed inputs.
pub(crate) fn parse_pe32_header(bytes: &[u8]) -> Option<Pe32Header> {
    if bytes.get(0..2) != Some(b"MZ") {
        return None;
    }
    let pe_off = read_le_u32(bytes, 0x3C)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    if pe_off < 0x40 || opt_off.checked_add(96)? > bytes.len() {
        return None;
    }
    if bytes.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let machine = read_le_u16(bytes, pe_off + 4)?;
    if machine != 0x014C {
        return None;
    }
    let num_sections = read_le_u16(bytes, pe_off + 6)? as usize;
    let opt_size = read_le_u16(bytes, pe_off + 20)? as usize;
    if opt_size < 96 {
        return None;
    }
    let magic = read_le_u16(bytes, opt_off)?;
    if magic != 0x010B {
        return None;
    }
    let image_base = read_le_u32(bytes, opt_off + 28)? as usize;
    let size_of_image = read_le_u32(bytes, opt_off + 56)? as usize;
    let num_data_dirs = read_le_u32(bytes, opt_off + 92)? as usize;
    let has_cert_table = if num_data_dirs > 4
        && opt_size >= 96 + 5 * 8
        && opt_off.checked_add(96 + 5 * 8).is_some_and(|e| e <= bytes.len())
    {
        let sec_off = opt_off + 96 + 4 * 8;
        let cert_off = read_le_u32(bytes, sec_off).unwrap_or(0);
        let cert_len = read_le_u32(bytes, sec_off + 4).unwrap_or(0);
        cert_off > 0 && cert_len > 0
    } else {
        false
    };
    Some(Pe32Header {
        opt_off,
        opt_size,
        num_sections,
        image_base,
        size_of_image,
        num_data_dirs,
        has_cert_table,
    })
}

/// Inspect a non-symlink file on disk as a 32-bit x86 PE32 binary, reading only the first 4 KiB.
pub(crate) fn inspect_pe32_file(path: &Path) -> Option<Pe32Header> {
    if !is_real_file(path) {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 4096];
    let mut n = 0usize;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    parse_pe32_header(&buf[..n])
}

/// Convert an RVA to a file offset within `bytes` using `hdr`'s PE32 section table.
pub(crate) fn pe32_rva_to_offset(bytes: &[u8], hdr: &Pe32Header, rva: usize) -> Option<usize> {
    let sec_table = hdr.opt_off.checked_add(hdr.opt_size)?;
    let sec_end = sec_table.checked_add(hdr.num_sections.checked_mul(40)?)?;
    if sec_end > bytes.len() {
        return None;
    }
    if hdr.num_sections == 0 {
        return (rva < bytes.len()).then_some(rva);
    }
    for i in 0..hdr.num_sections {
        let s = sec_table + i * 40;
        let vsize = read_le_u32(bytes, s + 8)? as usize;
        let va = read_le_u32(bytes, s + 12)? as usize;
        let raw_size = read_le_u32(bytes, s + 16)? as usize;
        let raw_ptr = read_le_u32(bytes, s + 20)? as usize;
        let span = vsize.max(raw_size);
        if rva >= va && rva < va.saturating_add(span) {
            let delta = rva - va;
            if delta < raw_size {
                let off = raw_ptr.checked_add(delta)?;
                return (off < bytes.len()).then_some(off);
            }
            return None;
        }
    }
    None
}

/// Extract up to `max_names` ASCII export symbol names from a PE32 Export Directory (`DataDirectory[0]`)
/// with bounded C-string scanning and checked arithmetic (zero panic / zero quadratic scan).
pub(crate) fn pe32_export_names(bytes: &[u8], max_names: usize) -> Option<Vec<&str>> {
    let hdr = parse_pe32_header(bytes)?;
    if hdr.opt_size < 104 || hdr.num_data_dirs < 1 || hdr.num_sections > 96 {
        return None;
    }
    let exp_rva = read_le_u32(bytes, hdr.opt_off.checked_add(96)?)? as usize;
    let exp_size = read_le_u32(bytes, hdr.opt_off.checked_add(100)?)? as usize;
    if exp_rva == 0 || exp_size == 0 {
        return None;
    }
    let exp_off = pe32_rva_to_offset(bytes, &hdr, exp_rva)?;
    let num_names = (read_le_u32(bytes, exp_off.checked_add(24)?)? as usize).min(max_names);
    let names_rva = read_le_u32(bytes, exp_off.checked_add(32)?)? as usize;
    let names_off = pe32_rva_to_offset(bytes, &hdr, names_rva)?;

    let mut out = Vec::with_capacity(num_names.min(64));
    for i in 0..num_names {
        let entry_off = names_off.checked_add(i.checked_mul(4)?)?;
        let Some(name_rva) = read_le_u32(bytes, entry_off).map(|v| v as usize) else {
            break;
        };
        let Some(name_off) = pe32_rva_to_offset(bytes, &hdr, name_rva) else {
            continue;
        };
        let cap = (bytes.len() - name_off).min(129);
        let slice = &bytes[name_off..name_off + cap];
        if let Some(end) = slice.iter().position(|&b| b == 0)
            && end > 0
            && end <= 128
            && let Ok(sym) = std::str::from_utf8(&slice[..end])
        {
            out.push(sym);
        }
    }
    Some(out)
}

fn read_exact_or_eof_at(f: &mut File, off: u64, dst: &mut [u8]) -> Option<usize> {
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut total = 0usize;
    while total < dst.len() {
        match f.read(&mut dst[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(total)
}

/// Extract up to `max_names` ASCII export symbol names from a PE32 DLL on disk by parsing only
/// the PE headers/section table and seek-reading the Export Directory (`DataDirectory[0]`).
/// Handles arbitrarily large DLLs (e.g. >14 MiB Ashita v4 `addons.dll`) without full-file reads.
pub(crate) fn pe32_export_names_from_file(path: &Path, max_names: usize) -> Option<Vec<String>> {
    const HEADER_CAP: usize = 64 * 1024;
    const MAX_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

    if !is_real_file(path) {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len == 0 {
        return None;
    }

    let hdr_want = (file_len.min(HEADER_CAP as u64)) as usize;
    let mut hdr_buf = vec![0u8; hdr_want];
    let hdr_read = read_exact_or_eof_at(&mut f, 0, &mut hdr_buf)?;
    hdr_buf.truncate(hdr_read);
    if file_len <= HEADER_CAP as u64 {
        return pe32_export_names(&hdr_buf, max_names)
            .map(|list| list.into_iter().map(String::from).collect());
    }

    let hdr = parse_pe32_header(&hdr_buf)?;
    if hdr.opt_size < 104 || hdr.num_data_dirs < 1 || hdr.num_sections > 96 {
        return None;
    }
    let exp_rva = u64::from(read_le_u32(&hdr_buf, hdr.opt_off.checked_add(96)?)?);
    let exp_size = u64::from(read_le_u32(&hdr_buf, hdr.opt_off.checked_add(100)?)?);
    if exp_rva == 0 || exp_size == 0 {
        return None;
    }

    let sec_table = hdr.opt_off.checked_add(hdr.opt_size)?;
    let sec_end = sec_table.checked_add(hdr.num_sections.checked_mul(40)?)?;
    if sec_end > hdr_buf.len() {
        return None;
    }
    let mut sections: Vec<(u64, u64, u64, u64)> = Vec::with_capacity(hdr.num_sections);
    for i in 0..hdr.num_sections {
        let s = sec_table + i * 40;
        let vsize = u64::from(read_le_u32(&hdr_buf, s + 8)?);
        let va = u64::from(read_le_u32(&hdr_buf, s + 12)?);
        let raw_size = u64::from(read_le_u32(&hdr_buf, s + 16)?);
        let raw_ptr = u64::from(read_le_u32(&hdr_buf, s + 20)?);
        sections.push((va, vsize.max(raw_size), raw_ptr, raw_size));
    }

    let rva_to_off = |rva: u64| -> Option<u64> {
        if sections.is_empty() {
            return (rva < file_len).then_some(rva);
        }
        for &(va, span, raw_ptr, raw_size) in &sections {
            if rva >= va && rva < va.saturating_add(span) {
                let delta = rva - va;
                if delta < raw_size {
                    let off = raw_ptr.checked_add(delta)?;
                    return (off < file_len).then_some(off);
                }
                return None;
            }
        }
        None
    };

    let exp_off = rva_to_off(exp_rva)?;
    let mut exp_dir = [0u8; 40];
    if read_exact_or_eof_at(&mut f, exp_off, &mut exp_dir)? < 40 {
        return None;
    }
    let num_names = (read_le_u32(&exp_dir, 24)? as usize).min(max_names);
    let names_rva = u64::from(read_le_u32(&exp_dir, 32)?);
    if num_names == 0 {
        return Some(Vec::new());
    }

    let names_off = rva_to_off(names_rva)?;
    let names_bytes = num_names.checked_mul(4)?;
    let mut names_buf = vec![0u8; names_bytes];
    let names_read = read_exact_or_eof_at(&mut f, names_off, &mut names_buf)?;
    let actual_entries = names_read / 4;

    let mut name_offs: Vec<u64> = Vec::with_capacity(actual_entries.min(64));
    for i in 0..actual_entries {
        if let Some(name_rva) = read_le_u32(&names_buf, i * 4).map(u64::from)
            && let Some(off) = rva_to_off(name_rva)
        {
            name_offs.push(off);
        }
    }
    if name_offs.is_empty() {
        return Some(Vec::new());
    }

    let min_off = name_offs.iter().copied().min().unwrap_or(0);
    let max_off = name_offs.iter().copied().max().unwrap_or(0);
    let window_end = max_off.saturating_add(129).min(file_len);
    let window_len = window_end.saturating_sub(min_off);

    let mut out = Vec::with_capacity(name_offs.len().min(64));
    if window_len <= MAX_WINDOW_BYTES {
        let mut window = vec![0u8; window_len as usize];
        let got = read_exact_or_eof_at(&mut f, min_off, &mut window)?;
        window.truncate(got);
        for off in name_offs {
            let rel = (off - min_off) as usize;
            if rel >= window.len() {
                continue;
            }
            let cap = (window.len() - rel).min(129);
            let slice = &window[rel..rel + cap];
            if let Some(end) = slice.iter().position(|&b| b == 0)
                && end > 0
                && end <= 128
                && let Ok(sym) = std::str::from_utf8(&slice[..end])
            {
                out.push(sym.to_string());
            }
        }
    } else {
        let mut cbuf = [0u8; 129];
        for off in name_offs {
            let Some(got) = read_exact_or_eof_at(&mut f, off, &mut cbuf) else {
                continue;
            };
            let slice = &cbuf[..got];
            if let Some(end) = slice.iter().position(|&b| b == 0)
                && end > 0
                && end <= 128
                && let Ok(sym) = std::str::from_utf8(&slice[..end])
            {
                out.push(sym.to_string());
            }
        }
    }
    Some(out)
}

/// Walk PE32 section headers and Import Directory (`DataDirectory[1]`) to check whether `bytes`
/// imports `target_symbol` by name from `target_dll` (case-insensitive DLL match).
pub(crate) fn pe32_imports_dll_symbol(bytes: &[u8], target_dll: &str, target_symbol: &str) -> bool {
    let Some(hdr) = parse_pe32_header(bytes) else {
        return false;
    };
    if hdr.opt_size < 112 || hdr.num_data_dirs < 2 {
        return false;
    }
    let Some(import_rva) = read_le_u32(bytes, hdr.opt_off + 104).map(|v| v as usize) else {
        return false;
    };
    if import_rva == 0 {
        return false;
    }

    let rva_to_off = |rva: usize| pe32_rva_to_offset(bytes, &hdr, rva);

    let read_cstr = |rva: usize| -> Option<&str> {
        let off = rva_to_off(rva)?;
        let max = (bytes.len() - off).min(256);
        let slice = &bytes[off..off + max];
        let nul = slice.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&slice[..nul]).ok()
    };

    let Some(mut desc_off) = rva_to_off(import_rva) else {
        return false;
    };
    for _ in 0..512 {
        let Some(desc) = bytes.get(desc_off..desc_off.saturating_add(20)) else {
            break;
        };
        if desc.iter().all(|&b| b == 0) {
            break;
        }
        let (Some(oft), Some(name_rva), Some(ft)) = (
            read_le_u32(desc, 0).map(|v| v as usize),
            read_le_u32(desc, 12).map(|v| v as usize),
            read_le_u32(desc, 16).map(|v| v as usize),
        ) else {
            break;
        };
        desc_off += 20;

        let Some(dll_name) = read_cstr(name_rva) else {
            continue;
        };
        if !dll_name.eq_ignore_ascii_case(target_dll) {
            continue;
        }
        let thunk_rva = if oft != 0 { oft } else { ft };
        let Some(mut thunk_off) = rva_to_off(thunk_rva) else {
            continue;
        };
        for _ in 0..4096 {
            let Some(entry) = read_le_u32(bytes, thunk_off) else {
                break;
            };
            thunk_off += 4;
            if entry == 0 {
                break;
            }
            if (entry & 0x8000_0000) == 0
                && let Some(sym) = read_cstr((entry as usize).saturating_add(2))
                && sym == target_symbol
            {
                return true;
            }
        }
    }
    false
}


