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

#[cfg(all(windows, target_arch = "x86"))]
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

/// Strip `\\?\UNC\` (rewriting to `\\`), `\\?\`, or `\??\` and convert `/` to `\` while
/// preserving original casing for OS file operations.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn clean_os_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = crate::win32_util::strip_prefix_ignore_ascii_case(trimmed, r"\\?\UNC\")
        .or_else(|| crate::win32_util::strip_prefix_ignore_ascii_case(trimmed, r"\??\UNC\"))
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| {
            trimmed
                .strip_prefix(r"\\?\")
                .or_else(|| trimmed.strip_prefix(r"\??\"))
                .map(str::to_string)
        })
        .unwrap_or_else(|| trimmed.to_string());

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
#[cfg(all(windows, target_arch = "x86"))]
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
    #[inline(always)] fn from_ascii(b: u8) -> Self { b }
    #[inline(always)] fn is_nul(self) -> bool { self == 0 }
    #[inline(always)] fn is_ascii_ws(self) -> bool { matches!(self, b' ' | b'\t' | b'\r' | b'\n') }
    #[inline(always)] fn norm_win(self) -> Self { if self == b'/' { b'\\' } else { self.to_ascii_lowercase() } }
}

impl PathUnit for u16 {
    #[inline(always)] fn from_ascii(b: u8) -> Self { u16::from(b) }
    #[inline(always)] fn is_nul(self) -> bool { self == 0 }
    #[inline(always)] fn is_ascii_ws(self) -> bool { matches!(self, 0x20 | 0x09 | 0x0D | 0x0A) }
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

fn has_guarded_ext<T: PathUnit>(tail: &[T], allow_lua: bool) -> bool {
    ends_with_ascii_ci(tail, b".xml")
        || ends_with_ascii_ci(tail, b".json")
        || ends_with_ascii_ci(tail, b".ini")
        || (allow_lua && ends_with_ascii_ci(tail, b".lua"))
}

unsafe fn skip_leading_ws<T: PathUnit>(ptr: *const T) -> Option<usize> {
    let mut idx = 0usize;
    while idx < 32_768 {
        let cu = unsafe { *ptr.add(idx) };
        if cu.is_nul() {
            return None;
        }
        if !cu.is_ascii_ws() {
            return Some(idx);
        }
        idx += 1;
    }
    None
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
        has_guarded_ext(tail, allow_lua)
    }
}

/// Fast zero-allocation check for CWD-relative config paths (`addons\...`, `.\addons\...`,
/// `plugins\...`, `config\...`) so relative opens inside `<hook_root>` are never missed.
#[cfg(all(windows, target_arch = "x86"))]
unsafe fn raw_ptr_matches_relative_guarded<T: PathUnit>(ptr: *const T) -> bool {
    if ptr.is_null() {
        return false;
    }
    let bs = T::from_ascii(b'\\');
    let dot = T::from_ascii(b'.');
    unsafe {
        let Some(mut idx) = skip_leading_ws(ptr) else {
            return false;
        };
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
        let Some(mut idx) = skip_leading_ws(ptr) else {
            return false;
        };

        let bs = T::from_ascii(b'\\');
        let qm = T::from_ascii(b'?');
        let c0 = *ptr.add(idx);
        if c0 == bs && idx + 3 < 32_768 {
            let c1 = *ptr.add(idx + 1);
            if !c1.is_nul() {
                let c2 = *ptr.add(idx + 2);
                if !c2.is_nul() {
                    let c3 = *ptr.add(idx + 3);
                    if ((c1 == bs && c2 == qm) || (c1 == qm && c2 == qm)) && c3 == bs {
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
        has_dotdot && has_guarded_ext(std::slice::from_raw_parts(ptr.add(idx), scan - idx), true)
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
pub mod win32;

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
    fn zero_alloc_prefix_match_never_reads_past_nul_on_short_backslash_paths() {
        for raw_root in [r"C:\Games\Windower 4\", r"\\filesrv\share\Windower4\"] {
            let root = normalize_win_path(raw_root);
            let root_wide: Vec<u16> = root.encode_utf16().collect();
            let root_ascii: Vec<u8> = root.as_bytes().to_vec();

            // Exact-length NUL-terminated allocations (no trailing slack bytes) covering 1..=4 char
            // backslash paths that previously read `ptr.add(idx + 2)` / `ptr.add(idx + 3)` past NUL.
            for short in ["\\", "\\a", "\\\\", "\\?", "\\\\?", "\\??", "\\\\?\\", "\\??\\"] {
                let ansi: Box<[u8]> = short
                    .as_bytes()
                    .iter()
                    .copied()
                    .chain(std::iter::once(0))
                    .collect();
                let wide: Box<[u16]> = short.encode_utf16().chain(std::iter::once(0)).collect();
                assert!(
                    !unsafe { fast_matches_guarded_ansi(&root_ascii, ansi.as_ptr()) },
                    "ansi short path {short:?} unexpectedly matched {raw_root}"
                );
                assert!(
                    !unsafe { fast_matches_guarded_wide(&root_wide, wide.as_ptr()) },
                    "wide short path {short:?} unexpectedly matched {raw_root}"
                );
            }
        }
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

    #[test]
    fn clean_os_path_normalizes_extended_unc_and_device_prefixes() {
        assert_eq!(
            clean_os_path(r"\\?\UNC\FileSrv\Share\Windower4\addons\GearSwap\data\settings.xml"),
            r"\\FileSrv\Share\Windower4\addons\GearSwap\data\settings.xml"
        );
        assert_eq!(
            clean_os_path(r"\??\unc\FileSrv\Share\Windower4/addons//foo/settings.xml"),
            r"\\FileSrv\Share\Windower4\addons\foo\settings.xml"
        );
        assert_eq!(
            clean_os_path(r"\\?\C:\Games\Windower4\plugins\settings.xml"),
            r"C:\Games\Windower4\plugins\settings.xml"
        );
        assert_eq!(
            clean_os_path(r"\??\C:/Games//Windower4/config/settings.lua"),
            r"C:\Games\Windower4\config\settings.lua"
        );
    }
}
