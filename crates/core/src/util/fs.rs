//! Symlink guards, atomic file writes, retry copy/rename, case-insensitive lookup,
//! tree copy/merge walkers, and RAII scratch/test directories.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

pub(crate) fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

pub(crate) fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

/// Reject `path` if it exists and is a symbolic link (including dangling symlinks).
pub(crate) fn reject_if_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing symbolic link at {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Recursively verify that `root` and all descendants contain zero symbolic links.
pub(crate) fn reject_symlinks_in_tree(root: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing symbolic link at {}", root.display()),
        ));
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("forbidden symbolic link: {}", p.display()),
            ));
        }
        if ft.is_dir() {
            reject_symlinks_in_tree(&p)?;
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `path` using a sibling temp file + `sync_all` + `rename_with_retry`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_inner(path, bytes, false)
}

/// Atomically write `bytes` to `path` with private `0600` permissions from creation (zero chmod race).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_inner(path, bytes, true)
}

fn write_atomic_inner(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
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
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;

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

/// Atomically copy `src` to `dst` via a sibling `.part` file + `rename_with_retry`.
pub(crate) fn copy_file_atomic_retry(src: &Path, dst: &Path) -> io::Result<()> {
    reject_if_symlink(dst)?;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let part = parent.join(format!(".crystal-{fname}.part"));
    let _ = fs::remove_file(&part);
    fs::copy(src, &part)?;
    if let Err(err) = rename_with_retry(&part, dst) {
        let _ = fs::remove_file(&part);
        return Err(err);
    }
    Ok(())
}

fn clear_readonly_non_symlink(path: &Path) {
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
        reason = "Windows read-only files must be made writable before atomic overwrite or rename"
    )]
    {
        perms.set_readonly(false);
    }
    let _ = fs::set_permissions(path, perms);
}

/// Rename `from` to `to`, clearing any read-only attribute on an existing non-symlink `to` and
/// retrying transient Windows Defender / AV sharing violations (`5` / `32`).
pub(crate) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    clear_readonly_non_symlink(to);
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
                        clear_readonly_non_symlink(to);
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

/// Probe whether `dir` is an existing non-symlink writable directory by creating & deleting a probe file.
pub(crate) fn probe_dir_writable(dir: &Path) -> io::Result<()> {
    if !is_real_dir(dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory is missing or a symlink",
        ));
    }
    let probe = dir.join(format!(".crystal-write-probe-{:032x}", rand::random::<u128>()));
    let f = OpenOptions::new().write(true).create_new(true).open(&probe)?;
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Returns `true` when `dir` is an existing writable non-symlink directory.
pub(crate) fn is_dir_writable(dir: &Path) -> bool {
    probe_dir_writable(dir).is_ok()
}

/// Write all of `buf` at `offset` in `file` without mutating the shared file cursor.
pub(crate) fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::fs::FileExt;

    while !buf.is_empty() {
        #[cfg(unix)]
        let n = file.write_at(buf, offset)?;
        #[cfg(windows)]
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write bytes at offset",
            ));
        }
        buf = &buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

/// Canonicalize the longest existing prefix of `path` and re-append any non-existent tail
/// segments lexically, handling symlinked prefixes and not-yet-created target files.
pub(crate) fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                if seg == "." {
                    continue;
                } else if seg == ".." {
                    let _ = out.pop();
                } else {
                    out.push(seg);
                }
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }

    let mut lexical = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => lexical.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = lexical.pop();
            }
            Component::Normal(seg) => lexical.push(seg),
            Component::Prefix(p) => lexical.push(p.as_os_str()),
        }
    }
    lexical
}

/// Canonicalize the deepest existing ancestor of `path`, rejecting any symlink at that ancestor.
pub(crate) fn canonicalize_with_tail_no_symlink(path: &Path) -> Result<PathBuf, String> {
    let mut missing_tail: Vec<&OsStr> = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlink at {}", cur.display()));
                }
                let mut base = fs::canonicalize(cur)
                    .map_err(|e| format!("canonicalize {}: {e}", cur.display()))?;
                for seg in missing_tail.iter().rev() {
                    base.push(seg);
                }
                return Ok(base);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(format!("root does not exist: {}", path.display()));
                };
                let Some(parent) = cur.parent() else {
                    return Err(format!("root does not exist: {}", path.display()));
                };
                missing_tail.push(name);
                cur = parent;
            }
            Err(e) => return Err(format!("inspect {}: {e}", cur.display())),
        }
    }
}

/// Append a single normal path segment `seg` onto `dir`, matching any existing entry in `dir`
/// case-insensitively on case-sensitive Unix filesystems (`ext4`/`btrfs`/`xfs`) so Wine/PlayOnline
/// files never split into duplicate case-colliding siblings.
pub(crate) fn join_case_insensitive(dir: &Path, seg: &OsStr) -> PathBuf {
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
        let mut best: Option<OsString> = None;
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

/// Find an existing file (`expect_dir == false`) or directory (`expect_dir == true`) inside `dir`
/// matching `name` case-insensitively.
pub(crate) fn find_case_insensitive_entry(dir: &Path, name: &str, expect_dir: bool) -> Option<PathBuf> {
    let cand = join_case_insensitive(dir, OsStr::new(name));
    if expect_dir {
        cand.is_dir().then_some(cand)
    } else {
        cand.is_file().then_some(cand)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeCopyAction {
    Copy,
    Skip,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TreeCopyOpts {
    pub max_depth: usize,
    pub case_insensitive_dest: bool,
    pub atomic_files: bool,
    pub reject_src_symlinks: bool,
    pub reject_dst_symlinks: bool,
    pub ignore_io_errors: bool,
}

impl Default for TreeCopyOpts {
    fn default() -> Self {
        Self {
            max_depth: 64,
            case_insensitive_dest: false,
            atomic_files: false,
            reject_src_symlinks: true,
            reject_dst_symlinks: true,
            ignore_io_errors: false,
        }
    }
}

/// Parameterized recursive tree copy/merge walker with symlink guards, optional case-insensitive
/// destination joining, optional atomic file replacement, and per-entry filtering.
///
/// `filter` receives `(lower_rel_components, dst_path, is_dir)`.
pub(crate) fn copy_tree_with<F>(
    src: &Path,
    dst: &Path,
    opts: &TreeCopyOpts,
    mut filter: F,
) -> io::Result<()>
where
    F: FnMut(&[String], &Path, bool) -> TreeCopyAction,
{
    let mut rel = Vec::new();
    copy_tree_rec(src, dst, opts, &mut rel, 0, &mut filter)
}

fn copy_tree_rec<F>(
    src: &Path,
    dst: &Path,
    opts: &TreeCopyOpts,
    rel: &mut Vec<String>,
    depth: usize,
    filter: &mut F,
) -> io::Result<()>
where
    F: FnMut(&[String], &Path, bool) -> TreeCopyAction,
{
    if depth > opts.max_depth {
        return Ok(());
    }
    let src_meta = fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() {
        return if opts.reject_src_symlinks {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing symbolic link at {}", src.display()),
            ))
        } else {
            Ok(())
        };
    }
    if !src_meta.is_dir() {
        return Ok(());
    }
    if opts.reject_dst_symlinks {
        reject_if_symlink(dst)?;
    }
    fs::create_dir_all(dst)?;

    for entry_res in fs::read_dir(src)? {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) if opts.ignore_io_errors => continue,
            Err(e) => return Err(e),
        };
        let name = entry.file_name();
        let src_path = entry.path();
        let ftype = match entry.file_type() {
            Ok(t) => t,
            Err(_) if opts.ignore_io_errors => continue,
            Err(e) => return Err(e),
        };
        if ftype.is_symlink() {
            if opts.reject_src_symlinks {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing symbolic link at {}", src_path.display()),
                ));
            }
            continue;
        }
        let dst_path = if opts.case_insensitive_dest {
            join_case_insensitive(dst, &name)
        } else {
            dst.join(&name)
        };
        let is_dir = ftype.is_dir();
        if !is_dir && !ftype.is_file() {
            continue;
        }
        rel.push(name.to_string_lossy().to_ascii_lowercase());
        let action = filter(rel, &dst_path, is_dir);
        let step_res = match action {
            TreeCopyAction::Skip => Ok(()),
            TreeCopyAction::Copy => {
                if opts.reject_dst_symlinks
                    && let Err(err) = reject_if_symlink(&dst_path)
                {
                    rel.pop();
                    return Err(err);
                }
                if is_dir {
                    copy_tree_rec(&src_path, &dst_path, opts, rel, depth + 1, filter)
                } else if opts.atomic_files {
                    copy_file_atomic_retry(&src_path, &dst_path)
                } else {
                    fs::copy(&src_path, &dst_path).map(|_| ())
                }
            }
        };
        rel.pop();
        if let Err(err) = step_res
            && !opts.ignore_io_errors
        {
            return Err(err);
        }
    }
    Ok(())
}

/// Walk every existing ancestor prefix of `path` (including `path` itself) and reject any symlink
/// or Windows reparse point.
pub(crate) fn reject_ancestor_symlinks(path: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        if fs::symlink_metadata(&cur).is_ok() {
            reject_if_symlink(&cur)?;
        }
    }
    Ok(())
}

/// Verify that `root` and every path component from `root` down to `target` is free of symlinks,
/// permitting symlinked OS/user ancestors above `root` (e.g. `/home -> /var/home` on Fedora
/// Atomic/Bazzite, symlinked `~/Games`, or Windows NTFS junctions above the install root).
pub(crate) fn reject_symlink_ancestors_in_root(root: &Path, target: &Path) -> io::Result<()> {
    reject_if_symlink(root)?;
    let rel = target.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing write outside root '{}': {}",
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
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing traversal in path: {}", target.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Validate and split a relative manifest/MSI file path into `(parent_segments, file_name)`,
/// rejecting NUL, `:`, traversal (`..`), roots/drive prefixes, and reserved updater suffixes.
pub(crate) fn split_safe_rel_path(
    rel: &str,
    unescape_bel: bool,
) -> Result<(Vec<String>, String), String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err("empty or NUL relative path".into());
    }
    let normalized = if unescape_bel && rel.contains('\x07') {
        rel.replace('\x07', " ").replace('\\', "/")
    } else {
        rel.replace('\\', "/")
    };
    let lower = normalized.to_ascii_lowercase();
    if lower.ends_with(".tmp")
        || lower.ends_with(".tmp1")
        || lower.ends_with(".tmp2")
        || lower.ends_with(".tmp3")
        || lower.ends_with(".state")
        || lower.contains(':')
    {
        return Err(format!("reserved or unsafe relative path '{rel}'"));
    }
    let mut segs: Vec<String> = Vec::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                if seg == "." || seg == ".." {
                    return Err(format!("unsafe path traversal: '{rel}'"));
                }
                segs.push(seg.to_string_lossy().into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("unsafe path traversal: '{rel}'"));
            }
        }
    }
    let Some(file_name) = segs.pop() else {
        return Err(format!("path has no normal file component: '{rel}'"));
    };
    Ok((segs, file_name))
}

/// Create `dir` (and any missing intermediate subdirectories) strictly under `root`, rejecting
/// symlinks/reparse points on `root` and every created or traversed component.
pub(crate) fn create_dirs_confined(root: &Path, dir: &Path) -> io::Result<()> {
    reject_if_symlink(root)?;
    let rel = dir.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("directory '{}' escapes root '{}'", dir.display(), root.display()),
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                reject_if_symlink(&cur)?;
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && is_real_dir(&cur) => {}
                    Err(e) => return Err(e),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("traversal in directory '{}'", dir.display()),
                ));
            }
        }
    }
    Ok(())
}

/// RAII temporary scratch directory removed automatically on `Drop` unless `disarm()`ed.
pub(crate) struct ScratchDir {
    path: PathBuf,
    armed: bool,
}

impl ScratchDir {
    pub(crate) fn new_in(parent: &Path, prefix: &str) -> io::Result<Self> {
        let path = parent.join(format!(
            "{prefix}-{}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&path)?;
        }
        Ok(Self { path, armed: true })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// RAII test directory for unit tests (`crystal-test-<tag>-<pid>-<rand>`), auto-cleaned on drop.
#[cfg(test)]
pub(crate) struct TestDir(pub(crate) PathBuf);

#[cfg(test)]
impl TestDir {
    pub(crate) fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "crystal-test-{tag}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl std::ops::Deref for TestDir {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

