//! Timestamped backup and restore for FFXI `USER\` macros/maps
//! and Windower/Ashita configuration files.

use crate::util::{
    canonicalize_with_tail_no_symlink, format_bytes, is_real_dir, is_real_file,
    join_case_insensitive, sha256_file_hex, write_atomic, write_private_atomic,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub rel_backup_path: String,
    pub original_path: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BackupManifest {
    id: String,
    timestamp: String,
    kind: String,
    files: Vec<BackupFileEntry>,
}

/// Summary shown in `Features -> Backups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    pub id: String,
    pub timestamp: String,
    pub kind: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub path: PathBuf,
}

impl BackupRecord {
    pub fn size_label(&self) -> String {
        format_bytes(self.total_bytes)
    }
}

/// List saved backups under `<data_dir>/backups/` sorted newest first.
pub fn list_backups(data_dir: &Path) -> Vec<BackupRecord> {
    let root = data_dir.join("backups");
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("manifest.toml");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(m) = toml::from_str::<BackupManifest>(&raw) else {
            continue;
        };
        let total_bytes: u64 = m.files.iter().map(|f| f.bytes).sum();
        records.push(BackupRecord {
            id: m.id,
            timestamp: m.timestamp,
            kind: m.kind,
            file_count: m.files.len(),
            total_bytes,
            path: dir,
        });
    }
    records.sort_by(|a, b| b.id.cmp(&a.id));
    records
}

/// Snapshot FFXI `USER\` macros/maps plus Windower/Ashita settings into `<data_dir>/backups/`.
pub fn create_backup(
    data_dir: &Path,
    ffxi_dirs: &[PathBuf],
    hook_dirs: &[PathBuf],
    kind: &str,
    keep_limit: usize,
) -> Result<BackupRecord, String> {
    create_backup_inner(data_dir, ffxi_dirs, hook_dirs, kind, Some(keep_limit.max(1)))
}

fn create_backup_inner(
    data_dir: &Path,
    ffxi_dirs: &[PathBuf],
    hook_dirs: &[PathBuf],
    kind: &str,
    prune_keep: Option<usize>,
) -> Result<BackupRecord, String> {
    let now = chrono::Local::now();
    let stamp = now.format("%Y-%m-%d %H:%M").to_string();
    let slug: String = kind
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let id = format!("{}-{}", now.format("%Y%m%d-%H%M%S-%3f"), slug.trim_matches('-'));
    let dest_dir = data_dir.join("backups").join(&id);
    fs::create_dir_all(&dest_dir).map_err(|e| format!("create backup dir: {e}"))?;

    let mut manifest_files = Vec::new();
    let mut seq = 0usize;

    // 1. FFXI USER\ character macros, equipment sets, and map markers (skip huge non-USER DATs).
    // Resolve `USER` case-insensitively on Unix (`USER` vs `user`) and never traverse symlinks.
    for ffxi_dir in ffxi_dirs {
        if !is_real_dir(ffxi_dir) {
            continue;
        }
        let user_dir = join_case_insensitive(ffxi_dir, OsStr::new("USER"));
        if is_real_dir(&user_dir) {
            collect_dir_files(&user_dir, 4, 2 * 1024 * 1024, &dest_dir, &mut manifest_files, &mut seq);
        }
    }

    // 2. Windower settings.xml + Ashita config\boot\*.ini
    for hook_dir in hook_dirs {
        if !is_real_dir(hook_dir) {
            continue;
        }
        let w_settings = join_case_insensitive(hook_dir, OsStr::new("settings.xml"));
        if is_real_file(&w_settings) {
            copy_single_file(&w_settings, &dest_dir, &mut manifest_files, &mut seq);
        }
        let cfg_dir = join_case_insensitive(hook_dir, OsStr::new("config"));
        if is_real_dir(&cfg_dir) {
            let ashita_boot = join_case_insensitive(&cfg_dir, OsStr::new("boot"));
            if is_real_dir(&ashita_boot) {
                collect_dir_files(
                    &ashita_boot,
                    2,
                    256 * 1024,
                    &dest_dir,
                    &mut manifest_files,
                    &mut seq,
                );
            }
        }
    }

    let total_bytes: u64 = manifest_files.iter().map(|f| f.bytes).sum();
    let file_count = manifest_files.len();
    let manifest = BackupManifest {
        id: id.clone(),
        timestamp: stamp.clone(),
        kind: kind.to_string(),
        files: manifest_files,
    };
    let toml_text =
        toml::to_string_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    write_private_atomic(&dest_dir.join("manifest.toml"), toml_text.as_bytes())
        .map_err(|e| format!("write manifest: {e}"))?;

    if let Some(keep) = prune_keep {
        prune_backups_preserving(data_dir, keep, &[]);
    }

    Ok(BackupRecord {
        id,
        timestamp: stamp,
        kind: kind.to_string(),
        file_count,
        total_bytes,
        path: dest_dir,
    })
}

fn is_safe_backup_rel(rel: &str) -> bool {
    let mut comps = Path::new(rel).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn reject_symlink_or_wrong_kind(path: &Path, expect_dir: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing backup restore through symlink: {}",
                    path.display()
                ));
            }
            if expect_dir && !meta.is_dir() {
                return Err(format!(
                    "restore ancestor is not a directory: {}",
                    path.display()
                ));
            }
            if !expect_dir && meta.is_dir() {
                return Err(format!(
                    "refusing to overwrite directory with file: {}",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("inspect {}: {e}", path.display())),
    }
}

fn walk_and_verify_rel(canon_root: &Path, segs: &[&OsStr]) -> Result<PathBuf, String> {
    let mut cur = canon_root.to_path_buf();
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        cur = join_case_insensitive(&cur, seg);
        reject_symlink_or_wrong_kind(&cur, !is_last)?;
    }
    Ok(cur)
}

fn resolve_confined_restore_target(
    raw_original: &str,
    canon_ffxi_roots: &[PathBuf],
    canon_hook_roots: &[PathBuf],
) -> Result<PathBuf, String> {
    if raw_original.is_empty() || raw_original.contains('\0') {
        return Err("backup manifest contains an empty or NUL original_path".into());
    }
    let orig = Path::new(raw_original);
    if !orig.is_absolute() {
        return Err(format!(
            "backup restore target must be an absolute path: {raw_original}"
        ));
    }
    for comp in orig.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "refusing traversal component in backup original_path: {raw_original}"
            ));
        }
    }

    let canon_candidate = canonicalize_with_tail_no_symlink(orig)
        .map_err(|e| format!("backup restore {e}"))?;

    // 1. Check `<ffxi_dir>/USER/<...>` (1..=5 segments under `USER`, case-insensitive on Unix).
    for root in canon_ffxi_roots {
        if let Ok(rel) = canon_candidate.strip_prefix(root) {
            let mut segs: Vec<&OsStr> = Vec::new();
            let mut clean = true;
            for comp in rel.components() {
                match comp {
                    Component::Normal(s) => segs.push(s),
                    _ => {
                        clean = false;
                        break;
                    }
                }
            }
            if clean
                && (2..=6).contains(&segs.len())
                && segs[0]
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("USER"))
            {
                return walk_and_verify_rel(root, &segs);
            }
        }
    }

    // 2. Check `<hook_dir>/settings.xml` or `<hook_dir>/config/boot/<...>` (depth 1..=2 under `boot`).
    for root in canon_hook_roots {
        if let Ok(rel) = canon_candidate.strip_prefix(root) {
            let mut segs: Vec<&OsStr> = Vec::new();
            let mut clean = true;
            for comp in rel.components() {
                match comp {
                    Component::Normal(s) => segs.push(s),
                    _ => {
                        clean = false;
                        break;
                    }
                }
            }
            if !clean {
                continue;
            }
            let is_windower_settings = segs.len() == 1
                && segs[0]
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("settings.xml"));
            let is_ashita_boot = (3..=4).contains(&segs.len())
                && segs[0]
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("config"))
                && segs[1]
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("boot"));
            if is_windower_settings || is_ashita_boot {
                return walk_and_verify_rel(root, &segs);
            }
        }
    }

    Err(format!(
        "refusing to restore file outside configured FFXI USER and tool config folders: {raw_original}"
    ))
}

fn copy_verified_atomic_no_symlink(
    src: &Path,
    dst: &Path,
    canon_roots: &[PathBuf],
) -> Result<(), String> {
    let Some(parent) = dst.parent() else {
        return Err(format!("invalid restore target: {}", dst.display()));
    };
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;

    // Re-verify that every directory from the owning canonical root down to `dst` is symlink-free.
    let owning_root = canon_roots
        .iter()
        .find(|r| dst.starts_with(r))
        .ok_or_else(|| format!("restore target escaped root: {}", dst.display()))?;
    let rel = dst
        .strip_prefix(owning_root)
        .map_err(|_| format!("restore target escaped root: {}", dst.display()))?;
    let mut check = owning_root.clone();
    let comps: Vec<Component<'_>> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Err(format!("unexpected path component in {}", dst.display()));
        };
        check.push(seg);
        reject_symlink_or_wrong_kind(&check, idx + 1 < comps.len())?;
    }

    let payload = fs::read(src).map_err(|e| format!("read backup payload {}: {e}", src.display()))?;
    write_atomic(dst, &payload).map_err(|e| format!("restore {}: {e}", dst.display()))
}

/// Restore a saved backup: verifies SHA-256 checksums and strict directory confinement before
/// modifying live files, and captures a pre-restore safety snapshot first.
pub fn restore_backup(
    data_dir: &Path,
    backup_id: &str,
    ffxi_dirs: &[PathBuf],
    hook_dirs: &[PathBuf],
    keep_limit: usize,
) -> Result<usize, String> {
    if !is_safe_backup_rel(backup_id) {
        return Err("invalid backup identifier".into());
    }
    let dir = data_dir.join("backups").join(backup_id);
    if !is_real_dir(&dir) {
        return Err("backup folder is missing or invalid".into());
    }
    let manifest_path = dir.join("manifest.toml");
    if !is_real_file(&manifest_path) {
        return Err("read backup manifest: missing or symlink manifest.toml".into());
    }
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read backup manifest: {e}"))?;
    let manifest: BackupManifest =
        toml::from_str(&raw).map_err(|e| format!("parse backup manifest: {e}"))?;

    let canon_ffxi_roots: Vec<PathBuf> = ffxi_dirs
        .iter()
        .filter(|d| is_real_dir(d))
        .filter_map(|d| fs::canonicalize(d).ok())
        .collect();
    let canon_hook_roots: Vec<PathBuf> = hook_dirs
        .iter()
        .filter(|d| is_real_dir(d))
        .filter_map(|d| fs::canonicalize(d).ok())
        .collect();

    let mut all_canon_roots = Vec::with_capacity(canon_ffxi_roots.len() + canon_hook_roots.len());
    all_canon_roots.extend(canon_ffxi_roots.iter().cloned());
    all_canon_roots.extend(canon_hook_roots.iter().cloned());

    // Verify every backup file's SHA-256, safe relative path, and confined restore target
    // BEFORE taking the pre-restore snapshot or mutating any live files.
    let mut plan: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        if !is_safe_backup_rel(&entry.rel_backup_path) {
            return Err(format!("unsafe backup entry path: {}", entry.rel_backup_path));
        }
        let src = dir.join(&entry.rel_backup_path);
        if !is_real_file(&src) {
            return Err(format!("missing backup payload: {}", entry.rel_backup_path));
        }
        if let Some(ref expected) = entry.sha256 {
            let actual = sha256_file_hex(&src)
                .map_err(|e| format!("hash {}: {e}", entry.rel_backup_path))?;
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(format!(
                    "backup integrity check failed for {}",
                    entry.rel_backup_path
                ));
            }
        }
        let safe_dst = resolve_confined_restore_target(
            &entry.original_path,
            &canon_ffxi_roots,
            &canon_hook_roots,
        )?;
        plan.push((src, safe_dst));
    }

    // Safety net: snapshot current live files without pruning so the target backup cannot be
    // deleted out from under us at steady-state `keep_limit`. Propagate safety-backup errors.
    let pre_restore = create_backup_inner(data_dir, ffxi_dirs, hook_dirs, "Before restore", None)
        .map_err(|e| format!("pre-restore safety backup failed: {e}"))?;

    let mut restored = 0usize;
    for (src, dst) in &plan {
        copy_verified_atomic_no_symlink(src, dst, &all_canon_roots)?;
        restored += 1;
    }
    prune_backups_preserving(data_dir, keep_limit.max(1), &[backup_id, &pre_restore.id]);
    Ok(restored)
}

fn collect_dir_files(
    dir: &Path,
    max_depth: usize,
    max_file_bytes: u64,
    dest_dir: &Path,
    out: &mut Vec<BackupFileEntry>,
    seq: &mut usize,
) {
    if max_depth == 0 || !is_real_dir(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_dir_files(&path, max_depth - 1, max_file_bytes, dest_dir, out, seq);
        } else if ft.is_file()
            && let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= max_file_bytes
        {
            copy_single_file(&path, dest_dir, out, seq);
        }
    }
}

fn copy_single_file(
    src: &Path,
    dest_dir: &Path,
    out: &mut Vec<BackupFileEntry>,
    seq: &mut usize,
) {
    let file_name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    *seq += 1;
    let rel = format!("f{:04}_{file_name}", *seq);
    let dst = dest_dir.join(&rel);
    if let Ok(bytes) = fs::copy(src, &dst) {
        let sha256 = sha256_file_hex(&dst).ok();
        out.push(BackupFileEntry {
            rel_backup_path: rel,
            original_path: src.to_string_lossy().into_owned(),
            bytes,
            sha256,
        });
    }
}

fn prune_backups_preserving(data_dir: &Path, keep_limit: usize, preserve_ids: &[&str]) {
    let all = list_backups(data_dir);
    let preserved_count = all
        .iter()
        .filter(|r| preserve_ids.iter().any(|pid| *pid == r.id))
        .count();
    let mut normal_budget = keep_limit.saturating_sub(preserved_count);
    for rec in all {
        if preserve_ids.iter().any(|pid| *pid == rec.id) {
            continue;
        }
        if normal_budget > 0 {
            normal_budget -= 1;
        } else {
            let _ = fs::remove_dir_all(&rec.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_lists_restores_and_prunes_backups_cleanly() {
        let root = std::env::temp_dir().join(format!("crystal-backup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data_dir = root.join("data");
        let ffxi_dir = root.join("ffxi");
        let user_dir = ffxi_dir.join("USER").join("12345678");
        fs::create_dir_all(&user_dir).unwrap();
        let macro_file = user_dir.join("mcr0.dat");
        fs::write(&macro_file, b"original-macros").unwrap();

        let rec = create_backup(&data_dir, std::slice::from_ref(&ffxi_dir), &[], "Manual", 5).unwrap();
        assert_eq!(rec.file_count, 1);
        assert_eq!(rec.total_bytes, 15);
        assert_eq!(list_backups(&data_dir).len(), 1);

        // Mutate file and verify restore brings original bytes back + creates a pre-restore backup
        fs::write(&macro_file, b"corrupted").unwrap();
        let restored = restore_backup(&data_dir, &rec.id, std::slice::from_ref(&ffxi_dir), &[], 5).unwrap();
        assert_eq!(restored, 1);
        assert_eq!(fs::read(&macro_file).unwrap(), b"original-macros");
        assert_eq!(list_backups(&data_dir).len(), 2);

        // Tampered backup payload must fail SHA-256 verification before touching live files
        let backup_payload = fs::read_dir(&rec.path)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("f0001_")))
            .unwrap();
        fs::write(&backup_payload, b"tampered-bytes").unwrap();
        let err = restore_backup(&data_dir, &rec.id, std::slice::from_ref(&ffxi_dir), &[], 5)
            .unwrap_err();
        assert!(err.contains("integrity check failed"), "unexpected err: {err}");
        assert_eq!(fs::read(&macro_file).unwrap(), b"original-macros");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_confines_original_path_rejects_symlinks_and_supports_lowercase_user_dir() {
        let root = std::env::temp_dir().join(format!(
            "crystal-backup-sec-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data_dir = root.join("data");
        let ffxi_dir = root.join("ffxi");
        let hook_dir = root.join("hook");
        let outside_file = root.join("outside-victim.txt");
        fs::write(&outside_file, b"untouched").unwrap();

        // Lowercase `user/` on Unix + Windower `settings.xml` + Ashita `config/boot/main.ini`
        let lower_user = ffxi_dir.join("user").join("87654321");
        fs::create_dir_all(&lower_user).unwrap();
        fs::write(lower_user.join("mcr1.dat"), b"lowercase-user-macro").unwrap();
        fs::create_dir_all(hook_dir.join("config/boot")).unwrap();
        fs::write(hook_dir.join("settings.xml"), b"<settings/>").unwrap();
        fs::write(hook_dir.join("config/boot/main.ini"), b"[ashita]").unwrap();

        #[cfg(unix)]
        {
            // Symlink inside `user/` must NOT be exfiltrated by `collect_dir_files`.
            std::os::unix::fs::symlink(&outside_file, lower_user.join("exfil.dat")).unwrap();
        }

        let rec = create_backup(
            &data_dir,
            std::slice::from_ref(&ffxi_dir),
            std::slice::from_ref(&hook_dir),
            "Manual",
            5,
        )
        .unwrap();
        assert_eq!(rec.file_count, 3, "lowercase user + settings.xml + boot ini without symlink");

        // 1. Tampering `original_path` in `manifest.toml` to point outside `<ffxi_dir>/USER` (or via `..`) must fail.
        for bad_target in [
            outside_file.to_string_lossy().into_owned(),
            ffxi_dir.join("FFXiMain.dll").to_string_lossy().into_owned(),
            ffxi_dir
                .join("user/87654321/../../../outside-victim.txt")
                .to_string_lossy()
                .into_owned(),
        ] {
            let payload_path = rec.path.join("f0001_mcr1.dat");
            fs::write(&payload_path, b"evil").unwrap();
            let evil_sha = sha256_file_hex(&payload_path).unwrap();
            let forged = BackupManifest {
                id: rec.id.clone(),
                timestamp: "2026-12-08 00:00".into(),
                kind: "Forged".into(),
                files: vec![BackupFileEntry {
                    rel_backup_path: "f0001_mcr1.dat".into(),
                    original_path: bad_target.clone(),
                    bytes: 4,
                    sha256: Some(evil_sha),
                }],
            };
            fs::write(
                rec.path.join("manifest.toml"),
                toml::to_string_pretty(&forged).unwrap(),
            )
            .unwrap();
            let err = restore_backup(
                &data_dir,
                &rec.id,
                std::slice::from_ref(&ffxi_dir),
                std::slice::from_ref(&hook_dir),
                5,
            )
            .unwrap_err();
            assert!(
                err.contains("outside") || err.contains("traversal"),
                "expected confinement error for {bad_target}, got: {err}"
            );
            assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");
        }

        #[cfg(unix)]
        {
            // 2. Restoring onto a symlink planted inside `<ffxi_dir>/user/` must be rejected without touching victim.
            let planted_link = lower_user.join("planted.dat");
            std::os::unix::fs::symlink(&outside_file, &planted_link).unwrap();
            let payload_path = rec.path.join("f0001_mcr1.dat");
            fs::write(&payload_path, b"evil").unwrap();
            let evil_sha = sha256_file_hex(&payload_path).unwrap();
            let sym_manifest = BackupManifest {
                id: rec.id.clone(),
                timestamp: "2026-12-08 00:00".into(),
                kind: "Sym".into(),
                files: vec![BackupFileEntry {
                    rel_backup_path: "f0001_mcr1.dat".into(),
                    original_path: planted_link.to_string_lossy().into_owned(),
                    bytes: 4,
                    sha256: Some(evil_sha),
                }],
            };
            fs::write(
                rec.path.join("manifest.toml"),
                toml::to_string_pretty(&sym_manifest).unwrap(),
            )
            .unwrap();
            let err = restore_backup(
                &data_dir,
                &rec.id,
                std::slice::from_ref(&ffxi_dir),
                std::slice::from_ref(&hook_dir),
                5,
            )
            .unwrap_err();
            assert!(err.contains("symlink"), "expected symlink rejection, got: {err}");
            assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_oldest_backup_at_steady_state_keep_limit_preserves_and_restores_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "crystal-backup-keep-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data_dir = root.join("data");
        let ffxi_dir = root.join("ffxi");
        let user_dir = ffxi_dir.join("USER").join("11111111");
        fs::create_dir_all(&user_dir).unwrap();
        let macro_file = user_dir.join("mcr0.dat");

        fs::write(&macro_file, b"v1-oldest").unwrap();
        let b1 = create_backup(&data_dir, std::slice::from_ref(&ffxi_dir), &[], "One", 2).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(&macro_file, b"v2-newer").unwrap();
        let _b2 = create_backup(&data_dir, std::slice::from_ref(&ffxi_dir), &[], "Two", 2).unwrap();
        assert_eq!(list_backups(&data_dir).len(), 2);

        // Mutate live file and restore oldest backup `b1` at steady-state `keep_limit = 2`.
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(&macro_file, b"v3-live").unwrap();
        let restored =
            restore_backup(&data_dir, &b1.id, std::slice::from_ref(&ffxi_dir), &[], 2).unwrap();
        assert_eq!(restored, 1);
        assert_eq!(fs::read(&macro_file).unwrap(), b"v1-oldest");

        let remaining = list_backups(&data_dir);
        assert_eq!(remaining.len(), 2);
        assert!(
            remaining.iter().any(|r| r.id == b1.id),
            "restored oldest backup must be preserved"
        );
        assert!(
            remaining.iter().any(|r| r.kind == "Before restore"),
            "pre-restore safety backup must be preserved"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
