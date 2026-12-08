//! Core primitives: streaming RFC 6234 SHA-256, POSIX argument splitting,
//! volatile memory zeroization, ZIP Central Directory safety pre-scanning,
//! and atomic `0600` file writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};

/// Initial SHA-256 state (`H0..H7`, FIPS 180-4 / RFC 6234).
const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (`K0..K63`, FIPS 180-4 / RFC 6234).
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming RFC 6234 SHA-256 hasher.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (head, rest) = data.split_at(64);
            let mut block = [0u8; 64];
            block.copy_from_slice(head);
            compress(&mut self.state, &block);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = 64 - self.buf_len;
            let zeros = [0u8; 64];
            self.update(&zeros[..pad]);
        }
        let pad = 56 - self.buf_len;
        let zeros = [0u8; 56];
        self.update(&zeros[..pad]);
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

/// Streaming RFC 3174 SHA-1 (used exclusively for matching Crystal Launcher 1.2.x account keys).
pub struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_sha1(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (head, rest) = data.split_at(64);
            let mut block = [0u8; 64];
            block.copy_from_slice(head);
            compress_sha1(&mut self.state, &block);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = 64 - self.buf_len;
            self.update(&[0u8; 64][..pad]);
        }
        let pad = 56 - self.buf_len;
        self.update(&[0u8; 56][..pad]);
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }
}

fn compress_sha1(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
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

/// Atomically write `bytes` to `path` with private `0600` permissions from creation (zero chmod race).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("crystal");
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{file_name}.{nonce:016x}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = rename_with_retry(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Rename `from` to `to`, retrying transient Windows Defender / AV sharing violations (`5` / `32`).
pub(crate) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        fs::rename(from, to)
    }
    #[cfg(windows)]
    {
        let mut attempt = 0u32;
        loop {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let transient = err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32));
                    if transient && attempt < 5 {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(
                            30 * u64::from(attempt),
                        ));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }
}

/// Scrub `buf` in place using volatile byte writes and a `SeqCst` compiler fence so dead-store
/// elimination cannot elide credential cleanup.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, uniquely borrowed `u8` reference.
        unsafe {
            std::ptr::write_volatile(byte, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
    std::hint::black_box(buf);
}

/// Scrub the entire heap allocation of `s` (including spare capacity) with volatile zero writes
/// before clearing its length.
pub fn zeroize_string(s: &mut String) {
    let cap = s.capacity();
    if cap > 0 {
        let ptr = s.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies within `String`'s owned heap allocation.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
    }
    s.clear();
    compiler_fence(Ordering::SeqCst);
    std::hint::black_box(s);
}

/// Append a single normal path segment `seg` onto `dir`, matching any existing entry in `dir`
/// case-insensitively on case-sensitive Unix filesystems (`ext4`/`btrfs`/`xfs`) so Wine/PlayOnline
/// files never split into duplicate case-colliding siblings (e.g. `imeuidll.dll` vs `ImeUiDll.dll`,
/// `drive_c/users` vs `drive_c/Users`, `USER` vs `user`).
pub(crate) fn join_case_insensitive(dir: &Path, seg: &std::ffi::OsStr) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join(seg)
    }
    #[cfg(not(windows))]
    {
        let exact = dir.join(seg);
        if fs::symlink_metadata(&exact).is_ok() {
            return exact;
        }
        let Some(want) = seg.to_str() else {
            return exact;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return exact;
        };
        let mut best: Option<std::ffi::OsString> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let matched = name
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(want) || s.to_lowercase() == want.to_lowercase());
            if matched {
                let replace = best.as_ref().is_none_or(|cur| name.as_os_str() < cur.as_os_str());
                if replace {
                    best = Some(name);
                }
            }
        }
        match best {
            Some(found) => dir.join(found),
            None => exact,
        }
    }
}

const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP_CDFH_SIG: u32 = 0x0201_4b50;
const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const MAX_ZIP_ENTRIES: u64 = 65_535;
const MAX_ZIP_CD_BYTES: u64 = 64 * 1024 * 1024;
const UNIX_S_IFMT: u32 = 0o170_000;
const UNIX_S_IFLNK: u32 = 0o120_000;
const UNIX_S_IFREG: u32 = 0o100_000;
const UNIX_S_IFDIR: u32 = 0o040_000;
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

fn validate_zip_entry_name(raw_name: &[u8]) -> io::Result<&str> {
    if raw_name.is_empty() || raw_name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive contains an empty or NUL entry path",
        ));
    }
    let name = std::str::from_utf8(raw_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive contains a non-UTF-8 entry path",
        )
    })?;
    if name.chars().any(|c| (c as u32) < 0x20)
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains(':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive contains unsafe entry path '{name}'"),
        ));
    }
    let normalized = name.replace('\\', "/");
    let mut saw_normal = false;
    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains path traversal '{name}'"),
            ));
        }
    }
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("ZIP archive contains non-relative path '{name}'"),
                ));
            }
        }
    }
    if !saw_normal {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive entry '{name}' has no normal path component"),
        ));
    }
    Ok(name)
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
) -> io::Result<(Option<u64>, Option<u64>, Option<u64>)> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + len > extra.len() {
            break;
        }
        if tag == 0x0001 {
            let field = &extra[pos..pos + len];
            let mut fpos = 0usize;
            let uncomp = if need_uncomp {
                if fpos + 8 > field.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated Zip64 uncompressed size",
                    ));
                }
                let v = u64::from_le_bytes(field[fpos..fpos + 8].try_into().unwrap());
                fpos += 8;
                Some(v)
            } else {
                None
            };
            let comp = if need_comp {
                if fpos + 8 > field.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated Zip64 compressed size",
                    ));
                }
                let v = u64::from_le_bytes(field[fpos..fpos + 8].try_into().unwrap());
                fpos += 8;
                Some(v)
            } else {
                None
            };
            let offset = if need_offset {
                if fpos + 8 > field.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated Zip64 header offset",
                    ));
                }
                Some(u64::from_le_bytes(field[fpos..fpos + 8].try_into().unwrap()))
            } else {
                None
            };
            return Ok((uncomp, comp, offset));
        }
        pos += len;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing required Zip64 extra field",
    ))
}

/// Pure-Rust ZIP Central Directory + Local File Header safety pre-scanner.
///
/// Rejects before any external extractor runs:
/// - Symlink archives or non-regular files
/// - Unix symlinks (`S_IFLNK` `0o120000`), device/FIFO/socket special entries, and Windows reparse points
/// - Path traversal (`..`), absolute paths (`/`, `\`), drive letters / NTFS ADS (`:`), and NUL/control bytes
/// - Central-Directory vs Local-File-Header filename spoofing
/// - Zip bombs whose cumulative uncompressed size exceeds `max_total_uncompressed` or entry count > 65,535
pub fn check_zip_archive_safe(zip_path: &Path, max_total_uncompressed: u64) -> io::Result<()> {
    let meta = fs::symlink_metadata(zip_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ZIP archive path must be a regular file (not a symlink)",
        ));
    }
    let file_len = meta.len();
    if file_len < 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is too small to be a valid ZIP archive",
        ));
    }

    let mut file = File::open(zip_path)?;
    let tail_len = file_len.min(22 + 65_535 + 20) as usize;
    let tail_start = file_len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    read_exact_at(&mut file, tail_start, &mut tail)?;

    let mut eocd_rel: Option<usize> = None;
    for i in (0..=tail_len - 22).rev() {
        let sig = u32::from_le_bytes([tail[i], tail[i + 1], tail[i + 2], tail[i + 3]]);
        if sig == ZIP_EOCD_SIG {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail_len {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let Some(eocd_idx) = eocd_rel else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP End of Central Directory record not found",
        ));
    };

    let eocd = &tail[eocd_idx..eocd_idx + 22];
    let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
    let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
    if (disk_num != 0 && disk_num != 0xFFFF) || (cd_disk != 0 && cd_disk != 0xFFFF) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multi-disk ZIP archives are not supported",
        ));
    }
    let entries_disk_16 = u16::from_le_bytes([eocd[8], eocd[9]]);
    let total_entries_16 = u16::from_le_bytes([eocd[10], eocd[11]]);
    let cd_size_32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]);
    let cd_offset_32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]);
    if entries_disk_16 != total_entries_16 && entries_disk_16 != 0xFFFF && total_entries_16 != 0xFFFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent ZIP Central Directory entry count",
        ));
    }

    let eocd_abs = tail_start + eocd_idx as u64;
    let needs_zip64 = total_entries_16 == 0xFFFF
        || cd_size_32 == 0xFFFF_FFFF
        || cd_offset_32 == 0xFFFF_FFFF;

    let (total_entries, cd_size, cd_offset, cd_end_limit) = if eocd_abs >= 20 {
        let mut loc = [0u8; 20];
        read_exact_at(&mut file, eocd_abs - 20, &mut loc)?;
        if u32::from_le_bytes([loc[0], loc[1], loc[2], loc[3]]) == ZIP64_LOCATOR_SIG {
            let z64_disk = u32::from_le_bytes([loc[4], loc[5], loc[6], loc[7]]);
            let z64_offset = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            let total_disks = u32::from_le_bytes([loc[16], loc[17], loc[18], loc[19]]);
            if z64_disk != 0 || total_disks > 1 || z64_offset + 56 > eocd_abs - 20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Zip64 EOCD locator",
                ));
            }
            let mut z64 = [0u8; 56];
            read_exact_at(&mut file, z64_offset, &mut z64)?;
            if u32::from_le_bytes([z64[0], z64[1], z64[2], z64[3]]) != ZIP64_EOCD_SIG {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Zip64 EOCD signature",
                ));
            }
            let d_num = u32::from_le_bytes([z64[16], z64[17], z64[18], z64[19]]);
            let cd_d = u32::from_le_bytes([z64[20], z64[21], z64[22], z64[23]]);
            let entries_d = u64::from_le_bytes(z64[24..32].try_into().unwrap());
            let entries_tot = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            let size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            let offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
            if d_num != 0 || cd_d != 0 || entries_d != entries_tot {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multi-disk Zip64 archives are not supported",
                ));
            }
            (entries_tot, size, offset, z64_offset)
        } else if needs_zip64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP archive requires Zip64 EOCD but locator is missing",
            ));
        } else {
            (
                u64::from(total_entries_16),
                u64::from(cd_size_32),
                u64::from(cd_offset_32),
                eocd_abs,
            )
        }
    } else if needs_zip64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive requires Zip64 EOCD",
        ));
    } else {
        (
            u64::from(total_entries_16),
            u64::from(cd_size_32),
            u64::from(cd_offset_32),
            eocd_abs,
        )
    };

    if total_entries > MAX_ZIP_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive exceeds maximum entry count ({total_entries} > {MAX_ZIP_ENTRIES})"),
        ));
    }
    if cd_size > MAX_ZIP_CD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory exceeds safety limit",
        ));
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory offset overflow",
        ));
    };
    if cd_end > cd_end_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory overlaps EOCD or exceeds file bounds",
        ));
    }

    let mut cd = vec![0u8; cd_size as usize];
    read_exact_at(&mut file, cd_offset, &mut cd)?;

    let mut pos = 0usize;
    let mut parsed_entries = 0u64;
    let mut total_uncompressed = 0u64;
    let mut lfh_buf = [0u8; 30];
    let mut lfh_name_buf = Vec::new();

    while pos < cd.len() {
        if pos + 46 > cd.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ZIP Central Directory header",
            ));
        }
        let sig = u32::from_le_bytes([cd[pos], cd[pos + 1], cd[pos + 2], cd[pos + 3]]);
        if sig != ZIP_CDFH_SIG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt ZIP Central Directory signature",
            ));
        }

        let version_made_by = u16::from_le_bytes([cd[pos + 4], cd[pos + 5]]);
        let host_os = (version_made_by >> 8) as u8;
        let comp_32 = u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]);
        let uncomp_32 =
            u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]);
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let external_attrs =
            u32::from_le_bytes([cd[pos + 38], cd[pos + 39], cd[pos + 40], cd[pos + 41]]);
        let lfh_off_32 =
            u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]);

        let entry_end = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ZIP header size overflow"))?;
        if entry_end > cd.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Central Directory entry extends past directory bounds",
            ));
        }

        let raw_name = &cd[pos + 46..pos + 46 + name_len];
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let entry_name = validate_zip_entry_name(raw_name)?;

        // Reject Unix symlinks (`S_IFLNK = 0o120000`) regardless of `host_os` (external extractors
        // like 7z/unzip/bsdtar honor Unix mode bits in upper 16 bits of external_attrs).
        let unix_mode = (external_attrs >> 16) & UNIX_S_IFMT;
        if unix_mode == UNIX_S_IFLNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains forbidden symlink entry '{entry_name}'"),
            ));
        }
        if matches!(host_os, 3 | 19)
            && unix_mode != 0
            && unix_mode != UNIX_S_IFREG
            && unix_mode != UNIX_S_IFDIR
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains non-regular special file '{entry_name}'"),
            ));
        }
        if matches!(host_os, 0 | 10 | 11)
            && (external_attrs & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains Windows reparse point '{entry_name}'"),
            ));
        }

        let need_u = uncomp_32 == 0xFFFF_FFFF;
        let need_c = comp_32 == 0xFFFF_FFFF;
        let need_o = lfh_off_32 == 0xFFFF_FFFF;
        let (mut uncomp_size, _comp_size, lfh_offset) = if need_u || need_c || need_o {
            let (u64_v, c64_v, o64_v) = parse_zip64_extra(extra, need_u, need_c, need_o)?;
            (
                u64_v.unwrap_or(u64::from(uncomp_32)),
                c64_v.unwrap_or(u64::from(comp_32)),
                o64_v.unwrap_or(u64::from(lfh_off_32)),
            )
        } else {
            (
                u64::from(uncomp_32),
                u64::from(comp_32),
                u64::from(lfh_off_32),
            )
        };

        // Cross-check Local File Header to prevent Central-Directory / LFH filename or size spoofing.
        let Some(lfh_hdr_end) = lfh_offset.checked_add(30) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header offset overflow",
            ));
        };
        if lfh_hdr_end > cd_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header overlaps Central Directory",
            ));
        }
        read_exact_at(&mut file, lfh_offset, &mut lfh_buf)?;
        if u32::from_le_bytes([lfh_buf[0], lfh_buf[1], lfh_buf[2], lfh_buf[3]]) != ZIP_LFH_SIG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt ZIP Local File Header signature",
            ));
        }
        let lfh_uncomp_32 =
            u32::from_le_bytes([lfh_buf[22], lfh_buf[23], lfh_buf[24], lfh_buf[25]]);
        if lfh_uncomp_32 != 0xFFFF_FFFF && u64::from(lfh_uncomp_32) > uncomp_size {
            uncomp_size = u64::from(lfh_uncomp_32);
        }
        let lfh_name_len = u16::from_le_bytes([lfh_buf[26], lfh_buf[27]]) as usize;
        if lfh_hdr_end.saturating_add(lfh_name_len as u64) > cd_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header filename exceeds bounds",
            ));
        }
        lfh_name_buf.resize(lfh_name_len, 0);
        read_exact_at(&mut file, lfh_hdr_end, &mut lfh_name_buf)?;
        let _ = validate_zip_entry_name(&lfh_name_buf)?;
        if lfh_name_buf.as_slice() != raw_name {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header filename does not match Central Directory",
            ));
        }

        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        if uncomp_size > max_total_uncompressed || total_uncompressed > max_total_uncompressed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ZIP archive uncompressed size ({total_uncompressed} B) exceeds safety limit ({max_total_uncompressed} B)"
                ),
            ));
        }

        parsed_entries += 1;
        pos = entry_end;
    }

    if parsed_entries != total_entries {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory entry count mismatch",
        ));
    }
    Ok(())
}

/// Open `path` with read-only sharing (`FILE_SHARE_READ` without `FILE_SHARE_WRITE` or
/// `FILE_SHARE_DELETE`) on Windows so no other process can modify, replace, or delete the file
/// while its hash and Authenticode signature are verified and executed.
#[cfg(windows)]
pub(crate) fn open_locked_share_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ_ONLY: u32 = 0x0000_0001;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path must be a regular non-symlink file",
        ));
    }
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_ONLY)
        .open(path)
}

/// Compute SHA-256 hex directly from an already-open `File` handle (rewinding to offset 0).
#[cfg(windows)]
pub(crate) fn sha256_open_file_hex(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hasher.finalize_hex())
}

/// Verify Windows Authenticode PE signature via `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)`,
/// optionally enforcing Microsoft Root CA chaining (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`).
#[cfg(windows)]
pub(crate) fn verify_authenticode(path: &Path, require_microsoft_root: bool) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[repr(C)]
    struct CryptProviderSgnr {
        cb_struct: u32,
        sft_verify_as_of: FileTime,
        cs_cert_chain: u32,
        pas_cert_chain: *mut c_void,
        dw_signer_type: u32,
        ps_signer: *mut c_void,
        dw_error: u32,
        cs_counter_signers: u32,
        pas_counter_signers: *mut CryptProviderSgnr,
        p_chain_context: *const c_void,
    }

    #[repr(C)]
    struct CertChainPolicyPara {
        cb_size: u32,
        dw_flags: u32,
        pv_extra_policy_para: *mut c_void,
    }

    #[repr(C)]
    struct CertChainPolicyStatus {
        cb_size: u32,
        dw_error: u32,
        l_chain_index: i32,
        l_element_index: i32,
        pv_extra_policy_status: *mut c_void,
    }

    #[link(name = "wintrust")]
    unsafe extern "system" {
        fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *const Guid, p_wvt_data: *mut WintrustData)
            -> i32;
        fn WTHelperProvDataFromStateData(h_state_data: *mut c_void) -> *mut c_void;
        fn WTHelperGetProvSignerFromChain(
            p_prov_data: *mut c_void,
            idx_signer: u32,
            f_counter_signer: i32,
            idx_counter_signer: u32,
        ) -> *mut CryptProviderSgnr;
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertVerifyCertificateChainPolicy(
            psz_policy_oid: *const u8,
            p_chain_context: *const c_void,
            p_policy_para: *const CertChainPolicyPara,
            p_policy_status: *mut CertChainPolicyStatus,
        ) -> i32;
    }

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_SAFER_FLAG: u32 = 0x0100;
    const CERT_CHAIN_POLICY_MICROSOFT_ROOT: *const u8 = 7usize as *const u8;

    let action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file_info = WintrustFileInfo {
        cb_struct: core::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: core::ptr::null_mut(),
        pg_known_subject: core::ptr::null(),
    };
    let mut wtd = WintrustData {
        cb_struct: core::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: core::ptr::null_mut(),
        p_sip_client_data: core::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: core::ptr::null_mut(),
        pwsz_url_reference: core::ptr::null(),
        dw_prov_flags: WTD_SAFER_FLAG,
        dw_ui_context: 0,
        p_signature_settings: core::ptr::null_mut(),
    };

    let invalid_hwnd = (-1isize) as *mut c_void;
    let status = unsafe { WinVerifyTrust(invalid_hwnd, &action_guid, &mut wtd) };

    let ms_root_check = if status == 0 && require_microsoft_root {
        unsafe {
            let prov = WTHelperProvDataFromStateData(wtd.h_wvt_state_data);
            if prov.is_null() {
                Err("Authenticode provider state unavailable.".to_string())
            } else {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                if sgnr.is_null() || (*sgnr).p_chain_context.is_null() {
                    Err("Authenticode signer certificate chain unavailable.".to_string())
                } else {
                    let para = CertChainPolicyPara {
                        cb_size: core::mem::size_of::<CertChainPolicyPara>() as u32,
                        dw_flags: 0,
                        pv_extra_policy_para: core::ptr::null_mut(),
                    };
                    let mut pol_status = CertChainPolicyStatus {
                        cb_size: core::mem::size_of::<CertChainPolicyStatus>() as u32,
                        dw_error: 1,
                        l_chain_index: 0,
                        l_element_index: 0,
                        pv_extra_policy_status: core::ptr::null_mut(),
                    };
                    let ok = CertVerifyCertificateChainPolicy(
                        CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                        (*sgnr).p_chain_context,
                        &para,
                        &mut pol_status,
                    );
                    if ok != 0 && pol_status.dw_error == 0 {
                        Ok(())
                    } else {
                        Err(format!(
                            "Executable is not chained to a Microsoft root CA (policy error 0x{:08X}).",
                            pol_status.dw_error
                        ))
                    }
                }
            }
        }
    } else {
        Ok(())
    };

    wtd.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(invalid_hwnd, &action_guid, &mut wtd);
    }

    if status != 0 {
        return Err(format!(
            "Authenticode signature verification failed for '{}' (0x{:08X}).",
            path.display(),
            status as u32
        ));
    }
    ms_root_check
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Verify streaming chunks match one-shot across block boundaries
        let mut h = Sha256::new();
        let data = vec![b'a'; 1000];
        for chunk in data.chunks(17) {
            h.update(chunk);
        }
        assert_eq!(h.finalize_hex(), sha256_hex(&data));
    }

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        let mut h = Sha1::new();
        h.update(b"abc");
        assert_eq!(h.finalize_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");

        let mut h2 = Sha1::new();
        h2.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(h2.finalize_hex(), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }

    #[test]
    fn posix_arg_splitter_handles_quotes_escapes_and_errors() {
        assert_eq!(
            split_posix_args(r#"--profile "Main Box" 'no $exp' foo\ bar "" ''"#).unwrap(),
            vec!["--profile", "Main Box", "no $exp", "foo bar", "", ""]
        );
        assert_eq!(
            split_posix_args(r#"--msg "a \"b\" \\c""#).unwrap(),
            vec!["--msg", r#"a "b" \c"#]
        );
        assert!(split_posix_args("--unclosed \"quote").is_err());
        assert!(split_posix_args("--unclosed 'quote").is_err());
        assert!(split_posix_args("trailing\\").is_err());
        assert!(split_posix_args("has\0nul").is_err());
    }

    #[test]
    fn write_private_atomic_creates_0600_file_without_leaving_temp() {
        let dir = std::env::temp_dir().join(format!("crystal-util-{}", rand::random::<u64>()));
        let target = dir.join("secret.bin");
        write_private_atomic(&target, b"top-secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"top-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    type TestZipEntry<'a> = (&'a str, &'a [u8], u16, u32, Option<u32>, Option<&'a str>);

    fn build_test_zip(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(cd_name, payload, version_made_by, external_attrs, declared_uncomp, lfh_name_override) in
            entries
        {
            let lfh_offset = out.len() as u32;
            let lfh_name = lfh_name_override.unwrap_or(cd_name).as_bytes();
            let uncomp = declared_uncomp.unwrap_or(payload.len() as u32);
            // Local File Header
            out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = store
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&uncomp.to_le_bytes());
            out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(lfh_name);
            out.extend_from_slice(payload);

            // Central Directory File Header
            let cd_name_b = cd_name.as_bytes();
            cd.extend_from_slice(&ZIP_CDFH_SIG.to_le_bytes());
            cd.extend_from_slice(&version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method
            cd.extend_from_slice(&0u16.to_le_bytes()); // time
            cd.extend_from_slice(&0u16.to_le_bytes()); // date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&uncomp.to_le_bytes());
            cd.extend_from_slice(&(cd_name_b.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(cd_name_b);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zeroize_bytes_and_string_scrub_contents_and_spare_capacity() {
        let mut bytes = vec![0xAAu8, 0xBB, 0xCC, 0xDD];
        zeroize_bytes(&mut bytes);
        assert_eq!(bytes, vec![0, 0, 0, 0]);

        let mut secret = String::with_capacity(32);
        secret.push_str("Hunter2Secret!");
        let ptr = secret.as_ptr();
        let cap = secret.capacity();
        zeroize_string(&mut secret);
        assert!(secret.is_empty());
        let raw_after = unsafe { std::slice::from_raw_parts(ptr, cap) };
        assert!(raw_after.iter().all(|&b| b == 0));
    }

    #[test]
    fn check_zip_archive_safe_accepts_clean_archives_and_rejects_symlinks_traversal_and_bombs() {
        let dir = std::env::temp_dir().join(format!("crystal-zip-safe-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();

        // 1. Valid archive passes.
        let clean = build_test_zip(&[
            ("Ashita-v4beta/Ashita.dll", b"MZ-clean", 0x031E, (0o100755u32) << 16, None, None),
            ("Ashita-v4beta/config/boot/retail.ini", b"[ashita]", 0x0014, 0x20, None, None),
        ]);
        let clean_path = dir.join("clean.zip");
        fs::write(&clean_path, &clean).unwrap();
        check_zip_archive_safe(&clean_path, 1024).unwrap();

        // 2. Unix symlink (`S_IFLNK = 0o120000`) is rejected even if host_os is forged as DOS (`0`).
        let symlink_zip = build_test_zip(&[(
            "Ashita-v4beta/config_link",
            b"/etc/passwd",
            0x0014,
            (0o120777u32) << 16,
            None,
            None,
        )]);
        let sym_path = dir.join("symlink.zip");
        fs::write(&sym_path, &symlink_zip).unwrap();
        assert!(check_zip_archive_safe(&sym_path, 1024).is_err());

        // 3. `..` traversal, leading `/`, backslash traversal, and drive letters / ADS are rejected.
        for bad_name in [
            "../evil.dll",
            "Ashita/../../evil.exe",
            r"Ashita\..\..\Startup\evil.exe",
            "/etc/cron.d/evil",
            r"C:\Windows\evil.dll",
        ] {
            let bad = build_test_zip(&[(bad_name, b"x", 0x031E, (0o100644u32) << 16, None, None)]);
            let p = dir.join("traversal.zip");
            fs::write(&p, &bad).unwrap();
            assert!(
                check_zip_archive_safe(&p, 1024).is_err(),
                "must reject unsafe entry '{bad_name}'"
            );
        }

        // 4. CD-vs-LFH filename spoofing is rejected.
        let spoof = build_test_zip(&[(
            "safe/file.txt",
            b"x",
            0x031E,
            (0o100644u32) << 16,
            None,
            Some("../spoofed.txt"),
        )]);
        let spoof_path = dir.join("spoof.zip");
        fs::write(&spoof_path, &spoof).unwrap();
        assert!(check_zip_archive_safe(&spoof_path, 1024).is_err());

        // 5. Zip bomb exceeding max_total_uncompressed is rejected.
        let bomb = build_test_zip(&[
            ("a.bin", b"x", 0x031E, (0o100644u32) << 16, Some(800), None),
            ("b.bin", b"y", 0x031E, (0o100644u32) << 16, Some(300), None),
        ]);
        let bomb_path = dir.join("bomb.zip");
        fs::write(&bomb_path, &bomb).unwrap();
        assert!(check_zip_archive_safe(&bomb_path, 1024).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
