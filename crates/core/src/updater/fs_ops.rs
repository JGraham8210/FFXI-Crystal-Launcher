//! Confinement-checked staging, atomic replacement, permissions, and Viewer boot copy sync.

use super::manifest::resolve_safe_path;
use crate::util::{
    create_dirs_confined, is_real_file, join_case_insensitive, reject_if_symlink,
    reject_symlink_ancestors_in_root, rename_with_retry,
};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

pub(super) fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Resolve the `.tmp2` sibling of `target` case-insensitively on Unix (preferring exact case)
/// so staged downloads and pre-existing `.tmp2` files match consistently across scan, pool, and
/// commit phases.
pub(super) fn resolve_tmp2_path(target: &Path) -> PathBuf {
    let exact = sibling_with_suffix(target, ".tmp2");
    match (exact.parent(), exact.file_name()) {
        (Some(parent), Some(fname)) => join_case_insensitive(parent, fname),
        _ => exact,
    }
}

pub(super) fn make_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(perms.mode() | 0o200);
    }
    #[cfg(not(unix))]
    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "Windows read-only DAT files must be made writable before atomic patch replacement"
    )]
    {
        perms.set_readonly(false);
    }
    let _ = fs::set_permissions(path, perms);
}

/// Verify that `root` and every path component from `root` down to `target` is free of symlinks.
pub(super) fn reject_symlink_ancestors(root: &Path, target: &Path) -> std::io::Result<()> {
    reject_symlink_ancestors_in_root(root, target)
}

/// Create parent directories under `root` while verifying no component from `root` to `target`
/// is a symlink, then atomically replace `target` with `staged`.
pub(super) fn clear_readonly_and_replace_under(
    root: &Path,
    staged: &Path,
    target: &Path,
) -> std::io::Result<()> {
    reject_if_symlink(staged)?;
    reject_symlink_ancestors(root, target)?;
    if let Some(parent) = target.parent() {
        create_dirs_confined(root, parent)?;
    }
    reject_symlink_ancestors(root, target)?;
    make_writable(target);
    rename_with_retry(staged, target)
}

pub(super) fn clear_readonly_and_replace(staged: &Path, target: &Path) -> std::io::Result<()> {
    reject_if_symlink(staged)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
        reject_if_symlink(parent)?;
    }
    reject_if_symlink(target)?;
    make_writable(target);
    rename_with_retry(staged, target)
}

/// Write a patched file atomically under `root`, enforcing root-confined symlink checks so
/// symlinked OS/user ancestors above `root` (e.g. `/home -> /var/home`, symlinked `~/Games`, or
/// NTFS junctions) work while blocking symlink escapes inside `root`.
pub(super) fn stage_and_commit_atomic_under(
    root: &Path,
    target: &Path,
    payload: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    reject_symlink_ancestors(root, target)?;
    if let Some(parent) = target.parent() {
        create_dirs_confined(root, parent)?;
    }
    let tmp = sibling_with_suffix(target, &format!(".{:016x}.crystal-stage.tmp", rand::random::<u64>()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(payload)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = clear_readonly_and_replace_under(root, &tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn is_viewer_executable_or_dll(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("dll") || e.eq_ignore_ascii_case("exe"))
}

fn strip_prefix_dir_ascii_ci<'a>(entry: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() || entry.len() <= prefix.len() {
        return None;
    }
    if !entry.is_char_boundary(prefix.len()) {
        return None;
    }
    if entry[..prefix.len()].eq_ignore_ascii_case(prefix)
        && entry.as_bytes().get(prefix.len()) == Some(&b'/')
    {
        Some(&entry[prefix.len() + 1..])
    } else {
        None
    }
}

fn wine_drive_c_prefix_for(norm_pol: &str) -> Option<String> {
    let lower = norm_pol.to_ascii_lowercase();
    let needle = "/drive_c/";
    let idx = lower.rfind(needle)?;
    let tail = norm_pol.get(idx + needle.len()..)?;
    if tail.is_empty() {
        return None;
    }
    Some(format!("c:/{tail}"))
}

fn strip_tmp2_suffix_ci(rel: &str) -> Option<(&str, &str)> {
    let bytes = rel.as_bytes();
    const SUFFIX_LEN: usize = 5; // ".tmp2"
    if bytes.len() <= SUFFIX_LEN {
        return None;
    }
    let split = bytes.len() - SUFFIX_LEN;
    if rel.is_char_boundary(split) && rel[split..].eq_ignore_ascii_case(".tmp2") {
        Some((&rel[..split], &rel[split..]))
    } else {
        None
    }
}

/// Parse and confine a `[Rename]` path from `patch.ini` strictly inside `pol_dir` via
/// `resolve_safe_path`, rejecting `..` traversal, symlinks, and non-`.dll`/`.exe` targets.
/// When `allow_tmp2_src` is `true`, strips a trailing `.tmp2` suffix before validating the
/// underlying `.dll`/`.exe` stem and resolves the confined `.tmp2` sibling (matching official
/// PlayOnline `patch.ini` `[Rename]` lines of the form `<dst>=<dst>.tmp2`).
fn resolve_patch_ini_rename_entry(
    pol_dir: &Path,
    raw_entry: &str,
    allow_tmp2_src: bool,
) -> Option<PathBuf> {
    let trimmed = raw_entry.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let norm_entry = trimmed.replace('\\', "/");
    if norm_entry.split('/').any(|seg| seg == ".." || seg == ".") {
        return None;
    }
    let norm_pol = pol_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let wine_pol = wine_drive_c_prefix_for(&norm_pol);
    let rel = if let Some(rest) = strip_prefix_dir_ascii_ci(&norm_entry, &norm_pol) {
        rest
    } else if let Some(ref wp) = wine_pol
        && let Some(rest) = strip_prefix_dir_ascii_ci(&norm_entry, wp)
    {
        rest
    } else if !Path::new(&norm_entry).is_absolute() && !norm_entry.contains(':') {
        norm_entry.as_str()
    } else {
        return None;
    };
    let resolved = if allow_tmp2_src
        && let Some((base_rel, tmp2_ext)) = strip_tmp2_suffix_ci(rel)
    {
        let base_resolved = resolve_safe_path(pol_dir, base_rel).ok()?;
        if !is_viewer_executable_or_dll(&base_resolved) {
            return None;
        }
        let parent = base_resolved.parent()?;
        let mut fname = base_resolved.file_name()?.to_os_string();
        fname.push(tmp2_ext);
        join_case_insensitive(parent, &fname)
    } else {
        let base_resolved = resolve_safe_path(pol_dir, rel).ok()?;
        if !is_viewer_executable_or_dll(&base_resolved) {
            return None;
        }
        base_resolved
    };
    reject_symlink_ancestors(pol_dir, &resolved).ok()?;
    Some(resolved)
}

/// Sync updated Viewer DLLs (`patchfiles/PlayOnlineViewer/viewer/com/*.dll` -> `viewer/com/*.dll`)
/// and apply any leftover `patch.ini` `[Rename]` entries while enforcing strict directory
/// confinement and symlink checks on every ancestor component.
pub fn sync_viewer_boot_copies(pol_dir: &Path) -> std::io::Result<usize> {
    reject_if_symlink(pol_dir)?;
    let mut copied = 0usize;

    let ini_path = join_case_insensitive(pol_dir, std::ffi::OsStr::new("patch.ini"));
    reject_if_symlink(&ini_path)?;
    if ini_path.is_file()
        && let Ok(text) = fs::read_to_string(&ini_path)
    {
        let mut in_rename = false;
        let mut all_succeeded = true;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                in_rename = line.eq_ignore_ascii_case("[rename]");
                continue;
            }
            if !in_rename {
                continue;
            }
            let Some((dst_raw, src_raw)) = line.split_once('=') else {
                continue;
            };
            let (Some(dst), Some(src)) = (
                resolve_patch_ini_rename_entry(pol_dir, dst_raw, false),
                resolve_patch_ini_rename_entry(pol_dir, src_raw, true),
            ) else {
                all_succeeded = false;
                continue;
            };
            if src == dst || !is_real_file(&src) {
                continue;
            }
            if clear_readonly_and_replace_under(pol_dir, &src, &dst).is_ok() {
                copied += 1;
            } else {
                all_succeeded = false;
            }
        }
        if all_succeeded {
            let _ = fs::remove_file(&ini_path);
        }
    }

    for name in ["app.dll", "appEU.dll", "polcore.dll", "polcoreEU.dll"] {
        let staged = resolve_safe_path(pol_dir, &format!("patchfiles/PlayOnlineViewer/viewer/com/{name}"))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        reject_symlink_ancestors(pol_dir, &staged)?;
        if !is_real_file(&staged) {
            continue;
        }
        let live = resolve_safe_path(pol_dir, &format!("viewer/com/{name}"))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        reject_symlink_ancestors(pol_dir, &live)?;
        let needs_copy = match (fs::symlink_metadata(&staged), fs::symlink_metadata(&live)) {
            (Ok(sm), Ok(lm)) => sm.len() != lm.len() || sm.modified().ok() != lm.modified().ok(),
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if needs_copy {
            if let Some(live_dir) = live.parent() {
                create_dirs_confined(pol_dir, live_dir)?;
            }
            let tmp_copy = sibling_with_suffix(&live, ".crystal-bootcopy.tmp");
            reject_if_symlink(&tmp_copy)?;
            make_writable(&tmp_copy);
            let copy_res = (|| -> std::io::Result<()> {
                fs::copy(&staged, &tmp_copy)?;
                make_writable(&tmp_copy);
                if let Ok(mtime) = fs::symlink_metadata(&staged).and_then(|m| m.modified())
                    && let Ok(f) = File::options().write(true).open(&tmp_copy)
                {
                    let _ = f.set_modified(mtime);
                }
                clear_readonly_and_replace_under(pol_dir, &tmp_copy, &live)
            })();
            if let Err(err) = copy_res {
                let _ = fs::remove_file(&tmp_copy);
                return Err(err);
            }
            copied += 1;
        }
    }
    Ok(copied)
}
