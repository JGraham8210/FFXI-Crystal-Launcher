//! Zero-stagger in-process atomic file guard for Windower 4 & Ashita v4 settings files.
//!
//! Solves simultaneous multibox `settings.xml` / config corruption at the Win32 file-I/O layer
//! inside `pol.exe` with **0 ms launch delay** and zero edits to Windower/Ashita files on disk:
//! 1. **Per-file cross-process mutex (`Local\CrystalCfg_<hash64>`):** serializes concurrent
//!    reads and writes across all running `pol.exe` boxes (normalized across `.`/`..` and
//!    Proton/Wine `S:\`/`V:\`/`Z:\` drive-letter aliases) so no box ever hits a sharing
//!    violation or reads a half-written file.
//! 2. **Transparent atomic temp-swap (`CREATE_NEW` + `MoveFileExW`):** redirects truncating
//!    writes (`CREATE_ALWAYS` / `TRUNCATE_EXISTING` with `GENERIC_WRITE` or `FILE_WRITE_DATA`)
//!    to an exclusive random-nonce `.tmp` file and swaps it atomically on `CloseHandle` —
//!    refusing to overwrite an existing non-empty config file with a 0-byte write.

use std::path::Path;

/// Normalize a Windows file path into a canonical lowercase backslash key (stripping `\\?\`
/// and lexically resolving `.` and `..` segments so `..` never escapes `<hook_root>` or splits
/// per-file mutex hashes).
pub fn normalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| {
            trimmed
                .strip_prefix(r"\\?\")
                .or_else(|| trimmed.strip_prefix(r"\??\"))
                .map(str::to_string)
        })
        .unwrap_or_else(|| trimmed.to_string());

    let mut lowered = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        lowered.push(if ch == '/' { '\\' } else { ch.to_ascii_lowercase() });
    }
    while lowered.ends_with([' ', '\t', '\r', '\n']) {
        lowered.pop();
    }

    // Separate drive (`c:`), UNC (`\\server\share`), or rooted (`\`) prefix before resolving `.`/`..`.
    let bytes = lowered.as_bytes();
    let (prefix, is_rooted, tail) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &lowered[2..];
        let rooted = rest.starts_with('\\');
        (lowered[..2].to_string(), rooted, rest.trim_start_matches('\\'))
    } else if let Some(after_unc) = lowered.strip_prefix(r"\\") {
        let mut it = after_unc.splitn(3, '\\');
        let srv = it.next().unwrap_or("");
        let share = it.next().unwrap_or("");
        let rest = it.next().unwrap_or("");
        if !srv.is_empty() && !share.is_empty() {
            (format!(r"\\{srv}\{share}"), true, rest.trim_start_matches('\\'))
        } else {
            (String::new(), true, after_unc.trim_start_matches('\\'))
        }
    } else if let Some(after_root) = lowered.strip_prefix('\\') {
        (String::new(), true, after_root.trim_start_matches('\\'))
    } else {
        (String::new(), false, lowered.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.last().is_some_and(|&last| last != "..") {
                stack.pop();
            } else if !is_rooted {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }

    let joined = stack.join("\\");
    match (prefix.is_empty(), is_rooted, joined.is_empty()) {
        (false, true, true) => format!("{prefix}\\"),
        (false, true, false) => format!("{prefix}\\{joined}"),
        (false, false, true) => prefix,
        (false, false, false) => format!("{prefix}{joined}"),
        (true, true, true) => "\\".into(),
        (true, true, false) => format!("\\{joined}"),
        (true, false, _) => joined,
    }
}

/// Strip `\\?\` and convert `/` to `\` while preserving original casing for OS file operations.
pub fn clean_os_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);

    let mut out = String::with_capacity(stripped.len());
    let mut prev_slash = false;
    for (idx, ch) in stripped.chars().enumerate() {
        let mapped = if ch == '/' { '\\' } else { ch };
        if mapped == '\\' {
            if prev_slash && idx > 1 {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out.push(mapped);
    }
    while out.ends_with('\\') && out.len() > 3 {
        out.pop();
    }
    out
}

/// True when normalized `norm_path` is equal to or strictly inside normalized directory `root_norm`
/// on a `\` path boundary (never matching sibling `C:\Windower4_backup` against `C:\Windower4`).
pub fn is_norm_under_root(root_norm: &str, norm_path: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    let root = root_norm.trim_end_matches('\\');
    norm_path == root
        || (norm_path.starts_with(root) && norm_path.as_bytes().get(root.len()) == Some(&b'\\'))
}

/// Validate a root-relative path (`addons\...`, `plugins\...`, `config\...`) as a guarded config
/// target, returning the normalized relative path when eligible.
pub fn guarded_relative_subpath(rel_norm: &str) -> Option<&str> {
    let rest = rel_norm.trim_start_matches('\\');
    if rest.is_empty() || rest.starts_with("..") {
        return None;
    }
    // Never recurse on our own temp files, lock files, or generated launcher boot INIs.
    if rest.contains(".crystal.") || rest.contains("crystal-v2-") || rest == ".crystal-cfg.lock" {
        return None;
    }

    let is_ext = |ext: &str| rest.ends_with(ext);
    let guarded = if rest.starts_with("addons\\") || rest.starts_with("plugins\\") {
        is_ext(".xml") || is_ext(".json") || is_ext(".ini")
    } else if rest.starts_with("config\\") {
        is_ext(".xml") || is_ext(".json") || is_ext(".ini") || is_ext(".lua")
    } else {
        false
    };

    guarded.then_some(rest)
}

/// Decide whether `raw_path` is a Windower 4 or Ashita v4 addon/plugin config file under
/// `hook_root_norm` that should receive cross-process locking + atomic temp-swap protection.
///
/// Returns the canonical lowercase key (`"{canonical_root}\\{rel_subpath}"`) used to hash the
/// per-file named mutex.
#[cfg(test)]
pub fn is_guarded_config_path(hook_root_norm: &str, raw_path: &str) -> Option<String> {
    is_guarded_config_path_multi(std::slice::from_ref(&hook_root_norm), raw_path)
}

/// Multi-alias variant of `is_guarded_config_path`: matches `raw_path` against any alias root
/// (e.g. Proton/Wine `s:\...`, `v:\...`, and `z:\home\...`), always keying the returned canonical
/// mutex string off `roots[0]` so boxes using different drive-letter aliases lock the same mutex.
pub fn is_guarded_config_path_multi<S: AsRef<str>>(roots: &[S], raw_path: &str) -> Option<String> {
    let primary = roots.first()?.as_ref().trim_end_matches('\\');
    if primary.is_empty() {
        return None;
    }
    let norm = normalize_win_path(raw_path);
    for alias in roots {
        let root = alias.as_ref().trim_end_matches('\\');
        if root.is_empty() {
            continue;
        }
        if let Some(after) = norm.strip_prefix(root)
            && let Some(rest) = after.strip_prefix('\\')
            && let Some(valid_rel) = guarded_relative_subpath(rest)
        {
            return Some(format!("{primary}\\{valid_rel}"));
        }
    }
    None
}

/// Deterministic 64-bit FNV-1a hash used to derive per-file Windows named mutexes.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Build the Windows cross-process named mutex identifier for a canonical config file key.
pub fn mutex_name_for_key(canonical_key: &str) -> String {
    format!("Local\\CrystalCfg_{:016x}", fnv1a_64(canonical_key.as_bytes()))
}

/// Safety rule preventing empty/crashed writes from wiping existing non-empty settings files,
/// while still allowing brand-new 0-byte file creation (e.g. Windower `files.create()`).
pub const fn should_commit_temp(tmp_len: u64, target_existing_len: Option<u64>) -> bool {
    tmp_len > 0 || matches!(target_existing_len, None | Some(0))
}

/// Helper to normalize a hook tool root directory path for matching.
pub fn normalize_root_dir(dir: &Path) -> String {
    normalize_win_path(&dir.to_string_lossy())
}

/// True when a module basename is a hookable MSVC/UCRT runtime DLL (`ucrtbase.dll` or
/// `msvcr100.dll`/`msvcr110.dll`/`msvcr120.dll`/`msvcr140.dll`, etc.), strictly excluding
/// system `msvcrt.dll` so OS/FFXI `.DAT` I/O is never intercepted globally.
pub(crate) fn is_hookable_crt_basename(base_name: &str) -> bool {
    base_name.eq_ignore_ascii_case("ucrtbase.dll")
        || (base_name
            .as_bytes()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"msvcr"))
            && !base_name.eq_ignore_ascii_case("msvcrt.dll"))
}

trait PathUnit: Copy + Eq {
    fn from_ascii(b: u8) -> Self;
    fn is_nul(self) -> bool;
    fn is_ascii_ws(self) -> bool;
    fn norm_win(self) -> Self;
}

impl PathUnit for u8 {
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        b
    }
    #[inline(always)]
    fn is_nul(self) -> bool {
        self == 0
    }
    #[inline(always)]
    fn is_ascii_ws(self) -> bool {
        matches!(self, b' ' | b'\t' | b'\r' | b'\n')
    }
    #[inline(always)]
    fn norm_win(self) -> Self {
        if self == b'/' {
            b'\\'
        } else {
            self.to_ascii_lowercase()
        }
    }
}

impl PathUnit for u16 {
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        u16::from(b)
    }
    #[inline(always)]
    fn is_nul(self) -> bool {
        self == 0
    }
    #[inline(always)]
    fn is_ascii_ws(self) -> bool {
        matches!(self, 0x20 | 0x09 | 0x0D | 0x0A)
    }
    #[inline(always)]
    fn norm_win(self) -> Self {
        if self == u16::from(b'/') {
            u16::from(b'\\')
        } else if (u16::from(b'A')..=u16::from(b'Z')).contains(&self) {
            self + 32
        } else {
            self
        }
    }
}

unsafe fn match_ascii_dir_prefix<T: PathUnit>(
    ptr: *const T,
    start: usize,
    dir: &[u8],
) -> Option<usize> {
    let bs = T::from_ascii(b'\\');
    let mut idx = start;
    for &expected in dir {
        if idx >= 32_768 {
            return None;
        }
        let raw = unsafe { *ptr.add(idx) };
        if raw.is_nul() || raw.norm_win() != T::from_ascii(expected) {
            return None;
        }
        idx += 1;
    }
    if idx >= 32_768 {
        return None;
    }
    let sep = unsafe { *ptr.add(idx) };
    if sep.is_nul() || sep.norm_win() != bs {
        return None;
    }
    Some(idx + 1)
}

fn ends_with_ascii_ci<T: PathUnit>(slice: &[T], suffix: &[u8]) -> bool {
    if slice.len() < suffix.len() {
        return false;
    }
    let start = slice.len() - suffix.len();
    slice[start..]
        .iter()
        .zip(suffix.iter())
        .all(|(&a, &b)| a.norm_win() == T::from_ascii(b))
}

unsafe fn match_tail_subdir_and_ext<T: PathUnit>(ptr: *const T, idx: usize) -> bool {
    let bs = T::from_ascii(b'\\');
    let (tail_start, allow_lua) = if let Some(next) = unsafe { match_ascii_dir_prefix(ptr, idx, b"addons") }
    {
        (next, false)
    } else if let Some(next) = unsafe { match_ascii_dir_prefix(ptr, idx, b"plugins") } {
        (next, false)
    } else if let Some(next) = unsafe { match_ascii_dir_prefix(ptr, idx, b"config") } {
        (next, true)
    } else {
        return false;
    };

    unsafe {
        let mut end = tail_start;
        while end < 32_768 && !(*ptr.add(end)).is_nul() {
            end += 1;
        }
        while end > tail_start && (*ptr.add(end - 1)).is_ascii_ws() {
            end -= 1;
        }
        while end > tail_start && (*ptr.add(end - 1)).norm_win() == bs {
            end -= 1;
        }
        let tail = std::slice::from_raw_parts(ptr.add(tail_start), end - tail_start);
        ends_with_ascii_ci(tail, b".xml")
            || ends_with_ascii_ci(tail, b".json")
            || ends_with_ascii_ci(tail, b".ini")
            || (allow_lua && ends_with_ascii_ci(tail, b".lua"))
    }
}

/// Fast zero-allocation check for CWD-relative config paths (`addons\...`, `.\addons\...`,
/// `plugins\...`, `config\...`) so relative opens inside `<hook_root>` are never missed.
unsafe fn raw_ptr_matches_relative_guarded<T: PathUnit>(ptr: *const T) -> bool {
    if ptr.is_null() {
        return false;
    }
    let bs = T::from_ascii(b'\\');
    let dot = T::from_ascii(b'.');
    unsafe {
        let mut idx = 0usize;
        while idx < 32_768 {
            let cu = *ptr.add(idx);
            if cu.is_nul() {
                return false;
            }
            if !cu.is_ascii_ws() {
                break;
            }
            idx += 1;
        }
        // Optional leading `.\`
        if idx + 1 < 32_768 && *ptr.add(idx) == dot && (*ptr.add(idx + 1)).norm_win() == bs {
            idx += 2;
            while idx < 32_768 && (*ptr.add(idx)).norm_win() == bs {
                idx += 1;
            }
        }
        match_tail_subdir_and_ext(ptr, idx)
    }
}

/// Zero-allocation fast pre-filter for raw NUL-terminated Win32 paths (`*const u16` or `*const u8`).
unsafe fn raw_ptr_matches_guarded<T: PathUnit>(root: &[T], ptr: *const T) -> bool {
    if root.is_empty() || ptr.is_null() {
        return false;
    }
    unsafe {
        let mut idx = 0usize;
        while idx < 32_768 {
            let cu = *ptr.add(idx);
            if cu.is_nul() {
                return false;
            }
            if !cu.is_ascii_ws() {
                break;
            }
            idx += 1;
        }
        if idx >= 32_768 {
            return false;
        }

        let bs = T::from_ascii(b'\\');
        let qm = T::from_ascii(b'?');
        let c0 = *ptr.add(idx);
        if c0.is_nul() {
            return false;
        }
        if c0 == bs && idx + 3 < 32_768 {
            let c1 = *ptr.add(idx + 1);
            if !c1.is_nul() {
                let c2 = *ptr.add(idx + 2);
                if !c2.is_nul() {
                    let c3 = *ptr.add(idx + 3);
                    if (c1 == bs && c2 == qm && c3 == bs) || (c1 == qm && c2 == qm && c3 == bs) {
                        idx += 4;
                    }
                }
            }
        }

        let mut r_idx = 0usize;
        let mut logical_idx = 0usize;
        let mut prev_slash = false;
        while r_idx < root.len() {
            if idx >= 32_768 {
                return false;
            }
            let raw = *ptr.add(idx);
            if raw.is_nul() {
                return false;
            }
            idx += 1;
            let mapped = raw.norm_win();
            if mapped == bs {
                if prev_slash && logical_idx > 1 {
                    continue;
                }
                prev_slash = true;
            } else {
                prev_slash = false;
            }
            if mapped != root[r_idx] {
                return false;
            }
            r_idx += 1;
            logical_idx += 1;
        }

        let mut saw_sep = false;
        while idx < 32_768 {
            let raw = *ptr.add(idx);
            if raw.is_nul() {
                return false;
            }
            if raw.norm_win() == bs {
                saw_sep = true;
                idx += 1;
            } else {
                break;
            }
        }
        if !saw_sep {
            return false;
        }

        // Also catch `<root>\foo\..\addons\...` by allowing `..` anywhere after `<root>\` to
        // fall through to `open_guarded`'s lexical normalizer if extension matches.
        if match_tail_subdir_and_ext(ptr, idx) {
            return true;
        }
        let dot = T::from_ascii(b'.');
        let mut scan = idx;
        let mut has_dotdot = false;
        while scan < 32_768 && !(*ptr.add(scan)).is_nul() {
            if *ptr.add(scan) == dot && scan + 1 < 32_768 && *ptr.add(scan + 1) == dot {
                has_dotdot = true;
            }
            scan += 1;
        }
        if !has_dotdot {
            return false;
        }
        let tail = std::slice::from_raw_parts(ptr.add(idx), scan - idx);
        ends_with_ascii_ci(tail, b".xml")
            || ends_with_ascii_ci(tail, b".json")
            || ends_with_ascii_ci(tail, b".ini")
            || ends_with_ascii_ci(tail, b".lua")
    }
}

/// Zero-allocation fast pre-filter for raw UTF-16 NUL-terminated Win32 paths.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) unsafe fn fast_matches_guarded_wide(root_wide: &[u16], ptr: *const u16) -> bool {
    unsafe { raw_ptr_matches_guarded(root_wide, ptr) }
}

/// Zero-allocation fast pre-filter for raw ANSI NUL-terminated Win32 paths.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) unsafe fn fast_matches_guarded_ansi(root_ascii: &[u8], ptr: *const u8) -> bool {
    unsafe { raw_ptr_matches_guarded(root_ascii, ptr) }
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32 {
    use super::*;
    use crate::iat::{loaded_modules, patch_iat_in_module};
    use crate::windower_mmf::win32::OwnerOnlySecurity;
    use crystal_ipc::fill_os_random;
    use std::cell::Cell;
    use std::ffi::{c_void, CStr};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock, RwLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        GetLastError, SetLastError, BOOL, ERROR_FILE_EXISTS, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DeleteFileW, GetFileAttributesExW, GetFileExInfoStandard, GetFinalPathNameByHandleW,
        MoveFileExW, CREATE_ALWAYS, CREATE_NEW, CREATEFILE2_EXTENDED_PARAMETERS,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING, TRUNCATE_EXISTING, WIN32_FILE_ATTRIBUTE_DATA,
    };
    use windows_sys::Win32::System::Environment::GetCurrentDirectoryW;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleA, GetProcAddress,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, ReleaseMutex, WaitForSingleObject,
    };

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    #[repr(C)]
    struct RawOverlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: HANDLE,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            h_file: HANDLE,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut RawOverlapped,
        ) -> BOOL;
        fn UnlockFileEx(
            h_file: HANDLE,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut RawOverlapped,
        ) -> BOOL;
    }

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;
    /// `FILE_WRITE_DATA` (`0x0002`) — set by UCRT `_wfopen(..., L"w")` (`FILE_GENERIC_WRITE = 0x00120116`),
    /// which does NOT set bit 30 (`GENERIC_WRITE = 0x40000000`).
    const FILE_WRITE_DATA_BIT: u32 = 0x0000_0002;

    type FnCreateFileA = unsafe extern "system" fn(
        *const u8,
        u32,
        u32,
        *const c_void,
        u32,
        u32,
        HANDLE,
    ) -> HANDLE;
    type FnCreateFileW = unsafe extern "system" fn(
        *const u16,
        u32,
        u32,
        *const c_void,
        u32,
        u32,
        HANDLE,
    ) -> HANDLE;
    type FnCreateFile2 =
        unsafe extern "system" fn(*const u16, u32, u32, u32, *mut c_void) -> HANDLE;
    type FnCloseHandle = unsafe extern "system" fn(HANDLE) -> BOOL;

    struct HookRoot {
        norm: String,
        wide: Vec<u16>,
        ascii: Option<Vec<u8>>,
    }

    impl HookRoot {
        fn new(norm: String) -> Self {
            let clean = norm.trim_end_matches('\\').to_string();
            let wide: Vec<u16> = clean.encode_utf16().collect();
            let ascii = clean.is_ascii().then(|| clean.as_bytes().to_vec());
            Self {
                norm: clean,
                wide,
                ascii,
            }
        }
    }

    static HOOK_ROOTS: RwLock<Vec<HookRoot>> = RwLock::new(Vec::new());
    static LOCK_FILE_WIDE: OnceLock<Vec<u16>> = OnceLock::new();
    static PROC_TMP_SALT: OnceLock<u64> = OnceLock::new();
    static IS_WINE: OnceLock<bool> = OnceLock::new();
    static GUARD_ENABLED: AtomicBool = AtomicBool::new(false);
    static ACTIVE_HANDLES: AtomicUsize = AtomicUsize::new(0);
    static TMP_SEQ: AtomicU32 = AtomicU32::new(1);

    static ORIG_CREATE_FILE_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_FILE_2: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CLOSE_HANDLE: AtomicUsize = AtomicUsize::new(0);

    struct AtomicCommit {
        tmp_wide: Vec<u16>,
        target_wide: Vec<u16>,
        existed_before: bool,
    }

    struct GuardedHandle {
        handle: usize,
        mutex: usize,
        posix_lock_file: usize,
        posix_lock_offset: u32,
        commit: Option<AtomicCommit>,
    }

    static OPEN_GUARDED: Mutex<Vec<GuardedHandle>> = Mutex::new(Vec::new());

    thread_local! {
        static IN_GUARD: Cell<bool> = const { Cell::new(false) };
    }

    struct ReentrancyGuard;
    impl ReentrancyGuard {
        fn enter() -> Option<Self> {
            IN_GUARD.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    Some(Self)
                }
            })
        }
    }
    impl Drop for ReentrancyGuard {
        fn drop(&mut self) {
            IN_GUARD.with(|flag| flag.set(false));
        }
    }

    fn proc_salt() -> u64 {
        *PROC_TMP_SALT.get_or_init(|| {
            let mut b = [0u8; 8];
            if fill_os_random(&mut b).is_ok() {
                u64::from_le_bytes(b)
            } else {
                0x9E37_79B9_7F4A_7C15 ^ u64::from(std::process::id())
            }
        })
    }

    fn running_under_wine() -> bool {
        *IS_WINE.get_or_init(|| unsafe {
            let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
            !ntdll.is_null() && GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast()).is_some()
        })
    }

    fn push_root_alias(norm: String) {
        let trimmed = norm.trim_end_matches('\\').to_string();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut list) = HOOK_ROOTS.write()
            && !list.iter().any(|r| r.norm == trimmed)
        {
            list.push(HookRoot::new(trimmed));
        }
    }

    /// Resolve the OS/Wine canonical DOS drive path (e.g. `S:\...` or `V:\...` for a `Z:\home\...`
    /// path under Proton) via `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)` + `GetFinalPathNameByHandleW`.
    unsafe fn canonical_dos_dir(dir: &Path) -> Option<String> {
        unsafe {
            ensure_originals_resolved();
            let orig_w = ORIG_CREATE_FILE_W.load(Ordering::Relaxed);
            if orig_w == 0 {
                return None;
            }
            let create_w: FnCreateFileW = std::mem::transmute(orig_w);
            let wide = to_wide_nul(&dir.to_string_lossy());
            let h = create_w(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let n = GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) as usize;
            raw_close(h);
            if n > 0 && n < buf.len() {
                let s = String::from_utf16_lossy(&buf[..n]);
                let norm = normalize_win_path(&s);
                (!norm.is_empty()).then_some(norm)
            } else {
                None
            }
        }
    }

    /// Activate the atomic config guard for all config files under `hook_dir`, registering both
    /// the raw `LaunchSpec` path (`Z:\home\...`) and any Proton/Wine DOS drive alias (`S:\...` / `V:\...`).
    pub fn init_root(hook_dir: &Path) {
        let norm = normalize_root_dir(hook_dir);
        if norm.is_empty() {
            return;
        }
        let _ = LOCK_FILE_WIDE.set(to_wide_nul(&hook_dir.join(".crystal-cfg.lock").to_string_lossy()));
        push_root_alias(norm);
        if let Some(canon) = unsafe { canonical_dos_dir(hook_dir) } {
            push_root_alias(canon);
        }
        GUARD_ENABLED.store(true, Ordering::Release);
    }

    /// Also register the runtime parent directory reported by `GetModuleFileNameW(h_hook)` on
    /// loaded `Hook.dll` / `Ashita.dll` so Wine `S:\`/`V:\` module paths always match.
    pub unsafe fn register_loaded_hook_module_root(module: *mut c_void) {
        if module.is_null() {
            return;
        }
        unsafe {
            let mut buf = [0u16; 1024];
            let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
            if n > 0 && n < buf.len() {
                let full = String::from_utf16_lossy(&buf[..n]);
                if let Some(parent) = Path::new(&full).parent() {
                    let norm = normalize_root_dir(parent);
                    push_root_alias(norm);
                }
            }
        }
    }

    /// True when `dll_path` resides strictly inside any registered Windower/Ashita root alias.
    pub fn is_under_hook_root(dll_path: &str) -> bool {
        let norm = normalize_win_path(dll_path);
        if norm.is_empty() {
            return false;
        }
        HOOK_ROOTS
            .read()
            .is_ok_and(|roots| roots.iter().any(|r| is_norm_under_root(&r.norm, &norm)))
    }

    unsafe fn ensure_originals_resolved() {
        unsafe {
            let kbase = GetModuleHandleA(c"KERNELBASE.dll".as_ptr().cast());
            let k32 = GetModuleHandleA(c"KERNEL32.dll".as_ptr().cast());
            let pairs: &[(&std::ffi::CStr, &AtomicUsize)] = &[
                (c"CreateFileA", &ORIG_CREATE_FILE_A),
                (c"CreateFileW", &ORIG_CREATE_FILE_W),
                (c"CreateFile2", &ORIG_CREATE_FILE_2),
                (c"CloseHandle", &ORIG_CLOSE_HANDLE),
            ];
            for &(name, slot) in pairs {
                if slot.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                let proc = (!kbase.is_null())
                    .then(|| GetProcAddress(kbase, name.as_ptr().cast()))
                    .flatten()
                    .or_else(|| {
                        (!k32.is_null())
                            .then(|| GetProcAddress(k32, name.as_ptr().cast()))
                            .flatten()
                    });
                if let Some(p) = proc {
                    let _ = slot.compare_exchange(0, p as usize, Ordering::SeqCst, Ordering::SeqCst);
                }
            }
        }
    }

    /// Patch file I/O IAT slots in one target module (`Hook.dll`, `LuaCore.dll`, `Ashita.dll`,
    /// plugins under `<hook_root>`, or `ucrtbase.dll` / `msvcr*.dll`).
    pub unsafe fn install_in_module(module: *mut c_void) {
        unsafe {
            ensure_originals_resolved();
            let k32_hooks: &[(&str, *const c_void, &AtomicUsize)] = &[
                ("CreateFileA", hook_create_file_a as *const c_void, &ORIG_CREATE_FILE_A),
                ("CreateFileW", hook_create_file_w as *const c_void, &ORIG_CREATE_FILE_W),
                ("CreateFile2", hook_create_file_2 as *const c_void, &ORIG_CREATE_FILE_2),
                ("CloseHandle", hook_close_handle as *const c_void, &ORIG_CLOSE_HANDLE),
            ];
            for &(name, hook_fn, slot) in k32_hooks {
                if let Some(orig) = patch_iat_in_module(module, "KERNEL32.dll", name, hook_fn) {
                    let _ = slot.compare_exchange(
                        0,
                        orig as usize,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
            for &(dll, name, hook_fn, slot) in &[
                (
                    "api-ms-win-core-file-l1-1-0.dll",
                    "CreateFileW",
                    hook_create_file_w as *const c_void,
                    &ORIG_CREATE_FILE_W,
                ),
                (
                    "api-ms-win-core-file-l1-1-0.dll",
                    "CreateFile2",
                    hook_create_file_2 as *const c_void,
                    &ORIG_CREATE_FILE_2,
                ),
                (
                    "api-ms-win-core-handle-l1-1-0.dll",
                    "CloseHandle",
                    hook_close_handle as *const c_void,
                    &ORIG_CLOSE_HANDLE,
                ),
            ] {
                if let Some(orig) = patch_iat_in_module(module, dll, name, hook_fn) {
                    let _ = slot.compare_exchange(
                        0,
                        orig as usize,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
        }
    }

    /// Patch file I/O IAT slots ONLY in Windower/Ashita hook modules and CRT runtimes
    /// (`ucrtbase.dll` / `msvcr*.dll`), strictly excluding OS kernel DLLs to prevent recursion.
    pub unsafe fn install_hook_modules() {
        unsafe {
            ensure_originals_resolved();
            let self_mod = GetModuleHandleA(std::ptr::null());
            let mut buf = [0u16; 1024];
            for module in loaded_modules() {
                if module.is_null() || module == self_mod {
                    continue;
                }
                let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
                if n == 0 || n >= buf.len() {
                    continue;
                }
                let full_path = String::from_utf16_lossy(&buf[..n]);
                let base_name = full_path.rsplit(['\\', '/']).next().unwrap_or("");
                let is_crt = is_hookable_crt_basename(base_name);
                if is_under_hook_root(&full_path) || is_crt {
                    install_in_module(module);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn utf16_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        unsafe {
            let mut len = 0usize;
            while len < 32_768 && *ptr.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)))
        }
    }

    unsafe fn query_file_size(wide_path: &[u16]) -> Option<u64> {
        unsafe {
            let mut data: WIN32_FILE_ATTRIBUTE_DATA = std::mem::zeroed();
            if GetFileAttributesExW(
                wide_path.as_ptr(),
                GetFileExInfoStandard,
                &mut data as *mut _ as *mut c_void,
            ) == 0
            {
                return None;
            }
            Some((u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow))
        }
    }

    unsafe fn raw_close(h: HANDLE) {
        let orig = ORIG_CLOSE_HANDLE.load(Ordering::Relaxed);
        if orig != 0 && !h.is_null() && h != INVALID_HANDLE_VALUE {
            unsafe {
                let f: FnCloseHandle = std::mem::transmute(orig);
                let _ = f(h);
            }
        }
    }

    /// Resolve a CWD-relative path (`addons\...`, `config\...`) against `GetCurrentDirectoryW()`
    /// when `raw_path` has no drive or root prefix.
    unsafe fn expand_if_relative(raw_path: &str) -> String {
        let trimmed = raw_path.trim();
        let bytes = trimmed.as_bytes();
        let is_abs = trimmed.starts_with('\\')
            || trimmed.starts_with('/')
            || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
        if is_abs {
            return trimmed.to_string();
        }
        unsafe {
            let mut cwd_buf = [0u16; 1024];
            let n = GetCurrentDirectoryW(cwd_buf.len() as u32, cwd_buf.as_mut_ptr()) as usize;
            if n > 0 && n < cwd_buf.len() {
                let cwd = String::from_utf16_lossy(&cwd_buf[..n]);
                format!("{}\\{trimmed}", cwd.trim_end_matches(['\\', '/']))
            } else {
                trimmed.to_string()
            }
        }
    }

    /// Acquire a bounded 500ms POSIX-backed `LockFileEx` byte-range lock on `<hook_root>\.crystal-cfg.lock`
    /// under Wine/Proton so even separate Pressure Vessel containers serialize shared config I/O.
    unsafe fn acquire_wine_posix_lock(create_w: FnCreateFileW, hash: u64) -> (usize, u32) {
        let lock_offset = (hash & 0x7FFF_FFFF) as u32;
        if !running_under_wine() {
            return (0, lock_offset);
        }
        let Some(lock_wide) = LOCK_FILE_WIDE.get() else {
            return (0, lock_offset);
        };
        unsafe {
            let h = create_w(
                lock_wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                4, // OPEN_ALWAYS
                0x80,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return (0, lock_offset);
            }
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                let mut ov: RawOverlapped = std::mem::zeroed();
                ov.offset = lock_offset;
                if LockFileEx(
                    h,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut ov,
                ) != 0
                {
                    return (h as usize, lock_offset);
                }
                if Instant::now() >= deadline {
                    raw_close(h);
                    return (0, lock_offset);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    unsafe fn release_wine_posix_lock(h_raw: usize, lock_offset: u32) {
        if h_raw == 0 {
            return;
        }
        unsafe {
            let h = h_raw as HANDLE;
            let mut ov: RawOverlapped = std::mem::zeroed();
            ov.offset = lock_offset;
            let _ = UnlockFileEx(h, 0, 1, 0, &mut ov);
            raw_close(h);
        }
    }

    /// Core guarded open shared by `CreateFileA`, `CreateFileW`, and `CreateFile2`, carefully
    /// preserving the Win32 `GetLastError()` status returned to callers.
    unsafe fn open_guarded(
        raw_path: &str,
        desired_access: u32,
        share_mode: u32,
        security_attrs: *const c_void,
        creation_disposition: u32,
        flags_and_attrs: u32,
        template_file: HANDLE,
    ) -> Option<HANDLE> {
        let orig_w = ORIG_CREATE_FILE_W.load(Ordering::Relaxed);
        if orig_w == 0 {
            return None;
        }
        let _reentry = ReentrancyGuard::enter()?;

        unsafe {
            let saved_err = GetLastError();
            let expanded = expand_if_relative(raw_path);
            let canonical_opt = HOOK_ROOTS.read().ok().and_then(|roots| {
                let norms: Vec<&str> = roots.iter().map(|r| r.norm.as_str()).collect();
                is_guarded_config_path_multi(&norms, &expanded)
            });
            let Some(canonical) = canonical_opt else {
                SetLastError(saved_err);
                return None;
            };

            let create_w: FnCreateFileW = std::mem::transmute(orig_w);

            // 1. Acquire cross-process per-file mutex (with current-user-only DACL) + Wine file lock.
            let owner_sec = OwnerOnlySecurity::current_user();
            let sec_ptr = owner_sec
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr() as *const _);
            let mtx_wide = to_wide_nul(&mutex_name_for_key(&canonical));
            let mut mutex = CreateMutexW(sec_ptr, 0, mtx_wide.as_ptr());
            if !mutex.is_null() {
                let wait_rc = WaitForSingleObject(mutex, 500);
                if wait_rc != WAIT_OBJECT_0 && wait_rc != WAIT_ABANDONED {
                    raw_close(mutex);
                    mutex = std::ptr::null_mut();
                }
            }
            let (posix_lock, posix_lock_offset) =
                acquire_wine_posix_lock(create_w, fnv1a_64(canonical.as_bytes()));

            let target_clean = clean_os_path(&expanded);
            let target_wide = to_wide_nul(&target_clean);
            let existed_before = query_file_size(&target_wide).is_some();
            let permissive_share =
                share_mode | FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

            let is_truncating_write = (desired_access & (GENERIC_WRITE | FILE_WRITE_DATA_BIT)) != 0
                && matches!(creation_disposition, CREATE_ALWAYS | TRUNCATE_EXISTING);

            let op_last_err: u32;
            let (handle, commit) = if is_truncating_write {
                // `TRUNCATE_EXISTING` on a non-existent file must return `ERROR_FILE_NOT_FOUND`
                // without creating a new temp file.
                if creation_disposition == TRUNCATE_EXISTING && !existed_before {
                    let h_direct = create_w(
                        target_wide.as_ptr(),
                        desired_access,
                        permissive_share,
                        security_attrs,
                        creation_disposition,
                        flags_and_attrs,
                        template_file,
                    );
                    op_last_err = GetLastError();
                    (h_direct, None)
                } else {
                    // 2a. Redirect truncating writes to an exclusive (`CREATE_NEW`) random-nonce temp
                    // file WITHOUT `FILE_SHARE_WRITE` so symlinks and concurrent writers are rejected.
                    let salt = proc_salt();
                    let pid = std::process::id();
                    let mut created = None;
                    for retry in 0..3u32 {
                        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                        let nonce = salt.rotate_left(retry * 13) ^ u64::from(seq);
                        let tmp_str =
                            format!("{target_clean}.crystal.{pid}.{nonce:016x}.{seq}.tmp");
                        let tmp_wide = to_wide_nul(&tmp_str);
                        let h_tmp = create_w(
                            tmp_wide.as_ptr(),
                            desired_access,
                            FILE_SHARE_READ,
                            security_attrs,
                            CREATE_NEW,
                            flags_and_attrs,
                            template_file,
                        );
                        if h_tmp != INVALID_HANDLE_VALUE {
                            created = Some((
                                h_tmp,
                                AtomicCommit {
                                    tmp_wide,
                                    target_wide: target_wide.clone(),
                                    existed_before,
                                },
                            ));
                            break;
                        }
                        if GetLastError() != ERROR_FILE_EXISTS {
                            break;
                        }
                    }

                    if let Some((h_tmp, cmt)) = created {
                        // Match `CREATE_ALWAYS` Win32 contract (`ERROR_ALREADY_EXISTS = 183` when target existed).
                        op_last_err = if creation_disposition == CREATE_ALWAYS && existed_before {
                            183
                        } else {
                            0
                        };
                        (h_tmp, Some(cmt))
                    } else {
                        let h_direct = create_w(
                            target_wide.as_ptr(),
                            desired_access,
                            permissive_share,
                            security_attrs,
                            creation_disposition,
                            flags_and_attrs,
                            template_file,
                        );
                        op_last_err = GetLastError();
                        (h_direct, None)
                    }
                }
            } else {
                let h = create_w(
                    target_wide.as_ptr(),
                    desired_access,
                    permissive_share,
                    security_attrs,
                    creation_disposition,
                    flags_and_attrs,
                    template_file,
                );
                op_last_err = GetLastError();
                (h, None)
            };

            if handle == INVALID_HANDLE_VALUE {
                release_wine_posix_lock(posix_lock, posix_lock_offset);
                if !mutex.is_null() {
                    ReleaseMutex(mutex);
                    raw_close(mutex);
                }
                SetLastError(op_last_err);
                return Some(INVALID_HANDLE_VALUE);
            }

            if let Ok(mut list) = OPEN_GUARDED.lock() {
                list.push(GuardedHandle {
                    handle: handle as usize,
                    mutex: mutex as usize,
                    posix_lock_file: posix_lock,
                    posix_lock_offset,
                    commit,
                });
                ACTIVE_HANDLES.fetch_add(1, Ordering::Release);
            } else {
                release_wine_posix_lock(posix_lock, posix_lock_offset);
                if !mutex.is_null() {
                    ReleaseMutex(mutex);
                    raw_close(mutex);
                }
            }

            SetLastError(op_last_err);
            Some(handle)
        }
    }

    unsafe fn any_root_fast_matches_ansi(file_name: *const u8) -> bool {
        if unsafe { raw_ptr_matches_relative_guarded(file_name) } {
            return true;
        }
        HOOK_ROOTS.read().is_ok_and(|roots| {
            roots.iter().any(|r| match r.ascii.as_deref() {
                Some(ascii_root) => unsafe { fast_matches_guarded_ansi(ascii_root, file_name) },
                None => true,
            })
        })
    }

    unsafe fn any_root_fast_matches_wide(file_name: *const u16) -> bool {
        if unsafe { raw_ptr_matches_relative_guarded(file_name) } {
            return true;
        }
        HOOK_ROOTS.read().is_ok_and(|roots| {
            roots
                .iter()
                .any(|r| unsafe { fast_matches_guarded_wide(&r.wide, file_name) })
        })
    }

    unsafe extern "system" fn hook_create_file_a(
        file_name: *const u8,
        desired_access: u32,
        share_mode: u32,
        security_attrs: *const c_void,
        creation_disposition: u32,
        flags_and_attrs: u32,
        template_file: HANDLE,
    ) -> HANDLE {
        unsafe {
            if GUARD_ENABLED.load(Ordering::Acquire) && !file_name.is_null() {
                let entry_err = GetLastError();
                if any_root_fast_matches_ansi(file_name) {
                    let raw = CStr::from_ptr(file_name as *const i8).to_string_lossy();
                    if let Some(h) = open_guarded(
                        &raw,
                        desired_access,
                        share_mode,
                        security_attrs,
                        creation_disposition,
                        flags_and_attrs,
                        template_file,
                    ) {
                        return h;
                    }
                }
                SetLastError(entry_err);
            }
            let orig = ORIG_CREATE_FILE_A.load(Ordering::Relaxed);
            if orig == 0 {
                return INVALID_HANDLE_VALUE;
            }
            let f: FnCreateFileA = std::mem::transmute(orig);
            f(
                file_name,
                desired_access,
                share_mode,
                security_attrs,
                creation_disposition,
                flags_and_attrs,
                template_file,
            )
        }
    }

    unsafe extern "system" fn hook_create_file_w(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attrs: *const c_void,
        creation_disposition: u32,
        flags_and_attrs: u32,
        template_file: HANDLE,
    ) -> HANDLE {
        unsafe {
            if GUARD_ENABLED.load(Ordering::Acquire) && !file_name.is_null() {
                let entry_err = GetLastError();
                if any_root_fast_matches_wide(file_name)
                    && let Some(raw) = utf16_ptr_to_string(file_name)
                    && let Some(h) = open_guarded(
                        &raw,
                        desired_access,
                        share_mode,
                        security_attrs,
                        creation_disposition,
                        flags_and_attrs,
                        template_file,
                    )
                {
                    return h;
                }
                SetLastError(entry_err);
            }
            let orig = ORIG_CREATE_FILE_W.load(Ordering::Relaxed);
            if orig == 0 {
                return INVALID_HANDLE_VALUE;
            }
            let f: FnCreateFileW = std::mem::transmute(orig);
            f(
                file_name,
                desired_access,
                share_mode,
                security_attrs,
                creation_disposition,
                flags_and_attrs,
                template_file,
            )
        }
    }

    unsafe extern "system" fn hook_create_file_2(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        creation_disposition: u32,
        extended_params: *mut c_void,
    ) -> HANDLE {
        unsafe {
            if GUARD_ENABLED.load(Ordering::Acquire) && !file_name.is_null() {
                let entry_err = GetLastError();
                if any_root_fast_matches_wide(file_name)
                    && let Some(raw) = utf16_ptr_to_string(file_name)
                {
                    let (security_attrs, flags_and_attrs, template_file) =
                        if !extended_params.is_null() {
                            let ep = &*(extended_params as *const CREATEFILE2_EXTENDED_PARAMETERS);
                            if (ep.dwSize as usize)
                                >= std::mem::size_of::<CREATEFILE2_EXTENDED_PARAMETERS>()
                            {
                                let combined =
                                    ep.dwFileAttributes | ep.dwFileFlags | ep.dwSecurityQosFlags;
                                let attrs = if combined == 0 { 0x80 } else { combined };
                                (
                                    ep.lpSecurityAttributes as *const c_void,
                                    attrs,
                                    ep.hTemplateFile,
                                )
                            } else {
                                (std::ptr::null(), 0x80, std::ptr::null_mut())
                            }
                        } else {
                            (std::ptr::null(), 0x80, std::ptr::null_mut())
                        };
                    if let Some(h) = open_guarded(
                        &raw,
                        desired_access,
                        share_mode,
                        security_attrs,
                        creation_disposition,
                        flags_and_attrs,
                        template_file,
                    ) {
                        return h;
                    }
                }
                SetLastError(entry_err);
            }
            let orig = ORIG_CREATE_FILE_2.load(Ordering::Relaxed);
            if orig == 0 {
                return INVALID_HANDLE_VALUE;
            }
            let f: FnCreateFile2 = std::mem::transmute(orig);
            f(
                file_name,
                desired_access,
                share_mode,
                creation_disposition,
                extended_params,
            )
        }
    }

    unsafe extern "system" fn hook_close_handle(handle: HANDLE) -> BOOL {
        let orig = ORIG_CLOSE_HANDLE.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnCloseHandle = std::mem::transmute(orig);

            if ACTIVE_HANDLES.load(Ordering::Acquire) == 0
                || handle.is_null()
                || handle == INVALID_HANDLE_VALUE
            {
                return f(handle);
            }

            let saved_err = GetLastError();
            let entry = OPEN_GUARDED.lock().ok().and_then(|mut list| {
                let pos = list.iter().position(|e| e.handle == handle as usize)?;
                Some(list.swap_remove(pos))
            });

            let Some(entry) = entry else {
                SetLastError(saved_err);
                return f(handle);
            };
            ACTIVE_HANDLES.fetch_sub(1, Ordering::Release);

            let closed_ok = f(handle);
            let close_err = GetLastError();

            let _reentry = ReentrancyGuard::enter();
            if let Some(commit) = entry.commit {
                let tmp_len = query_file_size(&commit.tmp_wide).unwrap_or(0);
                let target_len = query_file_size(&commit.target_wide).or(commit.existed_before.then_some(1));

                if should_commit_temp(tmp_len, target_len) {
                    let mut swapped = false;
                    for attempt in 0..4 {
                        if MoveFileExW(
                            commit.tmp_wide.as_ptr(),
                            commit.target_wide.as_ptr(),
                            MOVEFILE_REPLACE_EXISTING,
                        ) != 0
                        {
                            swapped = true;
                            break;
                        }
                        if attempt < 3 {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    if !swapped {
                        let _ = DeleteFileW(commit.tmp_wide.as_ptr());
                    }
                } else {
                    let _ = DeleteFileW(commit.tmp_wide.as_ptr());
                }
            }

            release_wine_posix_lock(entry.posix_lock_file, entry.posix_lock_offset);
            if entry.mutex != 0 {
                let mtx = entry.mutex as HANDLE;
                ReleaseMutex(mtx);
                let _ = f(mtx);
            }

            SetLastError(close_err);
            closed_ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_windower_and_ashita_configs_blocks_dotdot_escape_and_unifies_wine_drive_aliases() {
        let w_root = normalize_win_path(r"C:\Games\Final Fantasy XI Programs\Windower 4\");
        assert!(
            is_guarded_config_path(
                &w_root,
                r"C:\Games\Final Fantasy XI Programs\Windower 4\addons\rolltracker\data/settings.xml"
            )
            .is_some()
        );
        // Sibling directory sharing prefix (`Windower 4_backup`) must NEVER match `is_norm_under_root`
        assert!(!is_norm_under_root(
            &w_root,
            &normalize_win_path(r"C:\Games\Final Fantasy XI Programs\Windower 4_backup\Hook.dll")
        ));
        assert!(is_norm_under_root(
            &w_root,
            &normalize_win_path(r"C:\Games\Final Fantasy XI Programs\Windower 4\plugins\LuaCore.dll")
        ));

        // `..` traversal escaping `<hook_root>` MUST be rejected
        assert!(
            is_guarded_config_path(
                &w_root,
                r"C:\Games\Final Fantasy XI Programs\Windower 4\config\..\..\..\outside\evil.lua"
            )
            .is_none()
        );
        // Interior `.`/`..` staying inside `<hook_root>` must resolve to the exact same canonical mutex key!
        let direct = is_guarded_config_path(
            &w_root,
            r"C:\Games\Final Fantasy XI Programs\Windower 4\addons\bar\data\settings.xml",
        )
        .unwrap();
        let via_dotdot = is_guarded_config_path(
            &w_root,
            r"C:\Games\Final Fantasy XI Programs\Windower 4\addons\foo\..\bar\.\data\settings.xml",
        )
        .unwrap();
        assert_eq!(direct, via_dotdot);

        // Proton/Wine drive aliases (`Z:\home\user\Ashita4` vs `S:\Ashita4`) must produce identical mutex keys!
        let roots = [
            normalize_win_path(r"Z:\home\user\.local\share\crystal-launcher\Ashita4"),
            normalize_win_path(r"S:\.local\share\crystal-launcher\Ashita4"),
        ];
        let k_z = is_guarded_config_path_multi(
            &roots,
            r"Z:\home\user\.local\share\crystal-launcher\Ashita4\config\addons\hxui\Player\settings.lua",
        )
        .unwrap();
        let k_s = is_guarded_config_path_multi(
            &roots,
            r"S:\.local\share\crystal-launcher\Ashita4\config\addons\hxui\Player\settings.lua",
        )
        .unwrap();
        assert_eq!(k_z, k_s);
    }

    #[test]
    fn mutex_key_is_case_and_slash_invariant_and_protects_empty_wipes() {
        let w_root = normalize_win_path(r"C:\Windower4");
        let k1 = is_guarded_config_path(&w_root, r"C:\Windower4\addons\GearSwap\data/settings.xml")
            .unwrap();
        let k2 = is_guarded_config_path(&w_root, r"c:\windower4\addons\gearswap\data\settings.xml")
            .unwrap();
        assert_eq!(k1, k2);
        assert_eq!(mutex_name_for_key(&k1), mutex_name_for_key(&k2));

        assert!(!should_commit_temp(0, Some(1024)));
        assert!(should_commit_temp(2048, Some(1024)));
        assert!(should_commit_temp(0, None));
        assert!(should_commit_temp(0, Some(0)));
    }

    #[test]
    fn zero_alloc_prefix_match_handles_utf16_and_ansi_paths() {
        let w_root = normalize_win_path(r"C:\Games\Windower 4\");
        let w_wide: Vec<u16> = w_root.encode_utf16().collect();
        let w_ascii: Vec<u8> = w_root.as_bytes().to_vec();

        let check = |path: &str, expected: bool| {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let ansi: Vec<u8> = path
                .as_bytes()
                .iter()
                .copied()
                .chain(std::iter::once(0))
                .collect();
            assert_eq!(
                unsafe { fast_matches_guarded_wide(&w_wide, wide.as_ptr()) },
                expected,
                "wide mismatch for {path}"
            );
            assert_eq!(
                unsafe { fast_matches_guarded_ansi(&w_ascii, ansi.as_ptr()) },
                expected,
                "ansi mismatch for {path}"
            );
        };

        check(r"C:\Games\Windower 4\addons\GearSwap\data\settings.xml", true);
        check(r"\\?\C:\Games\Windower 4\plugins\settings\FFXIDB.XML", true);
        check(r"\??\c:/games/windower 4//addons/rolltracker/data/settings.json", true);
        check(r"C:\Games\Windower 4\config\addons\hxui\Player\settings.lua", true);

        check(r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI\ROM\0\0.DAT", false);
        check(r"C:\Games\Windower 4\addons\GearSwap\GearSwap.lua", false);
        check(r"C:\Games\Windower 4\scripts\init.txt", false);
        check(r"C:\Games\Windower 4\res\items.lua", false);
        check(r"C:\Games\Windower 4_backup\addons\foo\settings.xml", false);
        check(r"\", false);
        check("", false);

        assert!(!unsafe { fast_matches_guarded_wide(&w_wide, std::ptr::null()) });
        assert!(!unsafe { fast_matches_guarded_ansi(&w_ascii, std::ptr::null()) });
    }

    #[test]
    fn crt_filter_excludes_system_msvcrt_while_keeping_ucrt_and_versioned_msvcr() {
        assert!(!is_hookable_crt_basename("msvcrt.dll"));
        assert!(!is_hookable_crt_basename("MSVCRT.DLL"));
        assert!(!is_hookable_crt_basename("kernel32.dll"));
        assert!(is_hookable_crt_basename("ucrtbase.dll"));
        assert!(is_hookable_crt_basename("UCRTBASE.DLL"));
        assert!(is_hookable_crt_basename("msvcr100.dll"));
        assert!(is_hookable_crt_basename("msvcr120.dll"));
        assert!(is_hookable_crt_basename("MSVCR140.dll"));
    }
}
