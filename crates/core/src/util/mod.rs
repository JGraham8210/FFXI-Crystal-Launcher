//! Core primitives: crypto/hex/zeroize re-exports from `crystal-ipc`, POSIX arg splitting,
//! atomic file writes, symlink-safe tree copy/merge, RAII scratch dirs, Win32 UAC & Authenticode,
//! PE32 inspection, system tool discovery, and ZIP Central Directory safety pre-scanning.

mod fs;
#[cfg(test)]
mod tests;
mod tools_pe;
#[cfg(windows)]
pub(crate) mod win32;
mod zip;

pub use crystal_ipc::{ct_eq, decode_hex, hex_lower, hex_nibble, Sha1, Sha256};
pub use fs::{write_atomic, write_private_atomic};
#[cfg(test)]
pub(crate) use fs::TestDir;
pub(crate) use fs::{
    canonicalize_with_tail, canonicalize_with_tail_no_symlink, copy_file_atomic_retry,
    copy_tree_with, create_dirs_confined, find_case_insensitive_entry, is_dir_writable,
    is_real_dir, is_real_file, join_case_insensitive, probe_dir_writable,
    reject_ancestor_symlinks, reject_if_symlink, reject_symlink_ancestors_in_root,
    reject_symlinks_in_tree, rename_with_retry, split_safe_rel_path, write_all_at, ScratchDir,
    TreeCopyAction, TreeCopyOpts,
};
#[cfg(any(windows, test))]
pub(crate) use tools_pe::quote_win32_arg;
#[cfg(windows)]
pub(crate) use tools_pe::{
    system_exe, system_powershell, system_wow64_dir, windows_system32_dir, windows_temp_dir,
};
pub(crate) use tools_pe::{
    find_on_path, inspect_pe32_file, is_valid_pe, parse_pe32_header, pe32_export_names,
    pe32_export_names_from_file, pe32_imports_dll_symbol, system_curl, system_curl_supports_http2,
    system_tar,
};
#[cfg(test)]
pub(crate) use tools_pe::parse_curl_version_supports_http2;
#[cfg(windows)]
pub(crate) use win32::{
    open_locked_share_read, run_elevated_windows, sha256_open_file_hex, spawn_elevated_windows,
    verify_authenticode, wide_nul,
};
pub use zip::check_zip_archive_safe;

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Open a file for sequential streaming reads (`FILE_FLAG_SEQUENTIAL_SCAN` on Windows).
pub(crate) fn open_sequential_read(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

/// Scrub `buf` in place using volatile byte writes and a `SeqCst` compiler fence.
pub fn zeroize_bytes(buf: &mut [u8]) {
    crystal_ipc::zeroize_byte_slice(buf);
}

/// Scrub the entire heap allocation of `s` (including spare capacity) before clearing its length.
pub fn zeroize_string(s: &mut String) {
    crystal_ipc::zeroize_string_in_place(s);
}

/// Decode an exact-length ASCII hex string into a fixed-size byte array.
pub(crate) fn decode_hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = decode_hex(s)?;
    bytes.try_into().ok()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let (digest, _) = sha256_file_bounded(path, None)?;
    Ok(hex_lower(&digest))
}

/// Stream SHA-256 of a regular non-symlink file, enforcing an optional byte ceiling.
pub(crate) fn sha256_file_bounded(path: &Path, max_bytes: Option<u64>) -> io::Result<([u8; 32], u64)> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file must be a regular non-symlink file",
        ));
    }
    if let Some(limit) = max_bytes
        && meta.len() > limit
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum size ({} > {limit})", meta.len()),
        ));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if let Some(limit) = max_bytes
            && total > limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("file exceeded maximum size ({limit} B)"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize(), total))
}

/// Verify a regular non-symlink file matches an expected hex SHA-256 digest.
pub(crate) fn verify_file_sha256_hex(path: &Path, expected_hex: &str) -> io::Result<()> {
    let actual = sha256_file_hex(path)?;
    if actual.eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SHA-256 mismatch (expected {expected_hex}, got {actual})"),
        ))
    }
}

/// Current UNIX timestamp in whole seconds (saturating at 0 if clock precedes epoch).
pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format byte sizes (`7.17 GB`, `50.0 MB`, `840 KB`, `512 B`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Strip line breaks, NULs, and control characters so a value stays safely on one INI line.
pub(crate) fn sanitize_ini_single_line(raw: &str) -> String {
    raw.split(['\r', '\n', '\0'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|&c| !c.is_control())
        .collect()
}

/// POSIX shell-style argument splitter supporting `'...'`, `"..."`, and `\` escapes.
/// Rejects NUL bytes, trailing unescaped `\`, and unclosed quotes without spawning a shell.
pub fn split_posix_args(input: &str) -> Result<Vec<String>, &'static str> {
    if input.contains('\0') {
        return Err("Arguments contain an invalid NUL character.");
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_ascii_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(c);
                }
                if !closed {
                    return Err("Close the single quote in the arguments.");
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => match chars.peek().copied() {
                            Some(next @ ('"' | '\\' | '$' | '`')) => {
                                chars.next();
                                cur.push(next);
                            }
                            Some('\n') => {
                                chars.next();
                            }
                            Some(_) => cur.push('\\'),
                            None => return Err("Close the double quote in the arguments."),
                        },
                        other => cur.push(other),
                    }
                }
                if !closed {
                    return Err("Close the double quote in the arguments.");
                }
            }
            '\\' => {
                in_token = true;
                match chars.next() {
                    Some('\n') => {}
                    Some(escaped) => cur.push(escaped),
                    None => return Err("Remove the trailing backslash in the arguments."),
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    Ok(args)
}

