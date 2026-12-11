//! Confinement-checked staging, atomic replacement, permissions, and Viewer boot copy sync.

use super::manifest::resolve_safe_path;
use crate::util::{is_real_file, join_case_insensitive, reject_if_symlink, rename_with_retry};
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

pub(super) fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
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
    reject_if_symlink(root)?;
    let rel = target.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing patch write outside root '{}': {}",
                root.display(),
                target.display()
            ),
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                reject_if_symlink(&cur)?;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing traversal in patch path: {}", target.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Ensure every directory between `root` and `dir` exists without crossing a symlink.
fn create_dirs_confined(root: &Path, dir: &Path) -> std::io::Result<()> {
    let rel = dir.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("target parent escaped root '{}'", root.display()),
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            reject_if_symlink(&cur)?;
            if !cur.exists() {
                fs::create_dir(&cur)?;
            }
            reject_if_symlink(&cur)?;
        }
    }
    Ok(())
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

/// Write a patched file atomically via a sibling `.crystal-stage.tmp` file + rename.
pub fn stage_and_commit_atomic(target: &Path, payload: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = sibling_with_suffix(target, ".crystal-stage.tmp");
    fs::write(&tmp, payload)?;
    clear_readonly_and_replace(&tmp, target)?;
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

/// Parse and confine a `[Rename]` path from `patch.ini` strictly inside `pol_dir` via
/// `resolve_safe_path`, rejecting `..` traversal, symlinks, and non-`.dll`/`.exe` targets.
fn resolve_patch_ini_rename_entry(pol_dir: &Path, raw_entry: &str) -> Option<PathBuf> {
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
    let resolved = resolve_safe_path(pol_dir, rel).ok()?;
    if !is_viewer_executable_or_dll(&resolved) {
        return None;
    }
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
                resolve_patch_ini_rename_entry(pol_dir, dst_raw),
                resolve_patch_ini_rename_entry(pol_dir, src_raw),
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
            fs::copy(&staged, &tmp_copy)?;
            make_writable(&tmp_copy);
            if let Ok(mtime) = fs::symlink_metadata(&staged).and_then(|m| m.modified())
                && let Ok(f) = File::options().write(true).open(&tmp_copy)
            {
                let _ = f.set_modified(mtime);
            }
            clear_readonly_and_replace_under(pol_dir, &tmp_copy, &live)?;
            copied += 1;
        }
    }
    Ok(copied)
}
