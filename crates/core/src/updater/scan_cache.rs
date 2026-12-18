//! Persistent `(rel_path, size, mtime) -> FileMetrics` cache for fast incremental POLP scans.
//!
//! Stored inside Crystal's own app-data directory (`verify-cache/<hash>.bin`) so game folders
//! remain completely clean. Bypassed on full Repair (`force_verify = true`), and refreshed with
//! newly hashed/patched entries after each run.

use super::manifest::FileMetrics;
use crate::config::LauncherConfig;
use crate::util::write_atomic;
use crystal_ipc::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_MAGIC: &[u8; 4] = b"CRVC";
const CACHE_VERSION: u32 = 1;
const MAX_CACHE_ENTRIES: usize = 250_000;
const MAX_CACHE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CachedFileMetrics {
    pub(crate) len: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) mtime_nanos: u32,
    pub(crate) metrics: FileMetrics,
}

#[derive(Debug, Default)]
pub(crate) struct VerifyCache {
    pub(crate) entries: HashMap<String, CachedFileMetrics>,
}

impl VerifyCache {
    pub(crate) fn load_for_root(root: &Path) -> Self {
        let Some(path) = cache_path_for_root(root) else {
            return Self::default();
        };
        Self::load_from_path(&path).unwrap_or_default()
    }

    pub(crate) fn save_for_root(&self, root: &Path) {
        if let Some((base_root, path)) = cache_root_and_path(root) {
            let _ = self.save_to_path_under(&base_root, &path);
        }
    }

    pub(crate) fn load_from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 12 || meta.len() > MAX_CACHE_BYTES {
            return None;
        }
        let raw = fs::read(path).ok()?;
        if raw.len() < 12 || &raw[0..4] != CACHE_MAGIC {
            return None;
        }
        let ver = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if ver != CACHE_VERSION {
            return None;
        }
        let count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        if count > MAX_CACHE_ENTRIES {
            return None;
        }
        let max_possible = raw.len().saturating_sub(12) / 30;
        let mut entries = HashMap::with_capacity(count.min(max_possible));
        let mut cur = 12usize;
        for _ in 0..count {
            if cur + 2 > raw.len() {
                return None;
            }
            let plen = u16::from_le_bytes([raw[cur], raw[cur + 1]]) as usize;
            cur += 2;
            if cur + plen + 28 > raw.len() {
                return None;
            }
            let key = std::str::from_utf8(&raw[cur..cur + plen]).ok()?.to_string();
            cur += plen;
            let len = u64::from_le_bytes(raw[cur..cur + 8].try_into().ok()?);
            let mtime_secs = i64::from_le_bytes(raw[cur + 8..cur + 16].try_into().ok()?);
            let mtime_nanos = u32::from_le_bytes(raw[cur + 16..cur + 20].try_into().ok()?);
            let signed_sum = i32::from_le_bytes(raw[cur + 20..cur + 24].try_into().ok()?);
            let md5_word = i32::from_le_bytes(raw[cur + 24..cur + 28].try_into().ok()?);
            cur += 28;
            entries.insert(
                key,
                CachedFileMetrics {
                    len,
                    mtime_secs,
                    mtime_nanos,
                    metrics: FileMetrics {
                        len,
                        signed_sum,
                        md5_word,
                    },
                },
            );
        }
        Some(Self { entries })
    }

    pub(crate) fn save_to_path_under(&self, root: &Path, path: &Path) -> std::io::Result<()> {
        fs::create_dir_all(root)?;
        crate::util::reject_symlink_ancestors_in_root(root, path)?;
        if let Some(parent) = path.parent() {
            crate::util::create_dirs_confined(root, parent)?;
        }
        self.write_encoded(path)
    }

    #[cfg(test)]
    pub(crate) fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        crate::util::reject_if_symlink(path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            crate::util::reject_if_symlink(parent)?;
        }
        self.write_encoded(path)
    }

    fn write_encoded(&self, path: &Path) -> std::io::Result<()> {
        let mut out = Vec::with_capacity(12 + self.entries.len() * 52);
        out.extend_from_slice(CACHE_MAGIC);
        out.extend_from_slice(&CACHE_VERSION.to_le_bytes());
        let valid_count = self
            .entries
            .keys()
            .filter(|k| k.len() <= u16::MAX as usize)
            .count()
            .min(MAX_CACHE_ENTRIES);
        out.extend_from_slice(&(valid_count as u32).to_le_bytes());
        for (key, val) in self
            .entries
            .iter()
            .filter(|(k, _)| k.len() <= u16::MAX as usize)
            .take(valid_count)
        {
            out.extend_from_slice(&(key.len() as u16).to_le_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(&val.len.to_le_bytes());
            out.extend_from_slice(&val.mtime_secs.to_le_bytes());
            out.extend_from_slice(&val.mtime_nanos.to_le_bytes());
            out.extend_from_slice(&val.metrics.signed_sum.to_le_bytes());
            out.extend_from_slice(&val.metrics.md5_word.to_le_bytes());
        }
        write_atomic(path, &out)
    }

    #[inline]
    pub(crate) fn get_matching(
        &self,
        norm_key: &str,
        len: u64,
        mtime: (i64, u32),
    ) -> Option<FileMetrics> {
        let e = self.entries.get(norm_key)?;
        (e.len == len && e.mtime_secs == mtime.0 && e.mtime_nanos == mtime.1).then_some(e.metrics)
    }

    #[inline]
    pub(crate) fn insert_entry(&mut self, norm_key: String, mtime: (i64, u32), metrics: FileMetrics) {
        self.entries.insert(
            norm_key,
            CachedFileMetrics {
                len: metrics.len,
                mtime_secs: mtime.0,
                mtime_nanos: mtime.1,
                metrics,
            },
        );
    }
}

pub(crate) fn system_time_to_pair(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    }
}

pub(crate) fn normalize_cache_key(rel: &str) -> String {
    rel.replace('\\', "/")
        .replace('\x07', " ")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn cache_root_and_path(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let key = canon.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    let digest = h.finalize();
    let hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    let data_dir = crate::util::canonicalize_with_tail(&LauncherConfig::default_data_dir());
    let cache_file = data_dir.join("verify-cache").join(format!("{hex}.bin"));
    Some((data_dir, cache_file))
}

fn cache_path_for_root(root: &Path) -> Option<PathBuf> {
    cache_root_and_path(root).map(|(_, p)| p)
}

// ─── Directory-batched single-`read_dir` scanner ─────────────────────────────

use super::fs_ops::{make_writable, sibling_with_suffix};
use super::manifest::{
    compute_file_metrics_with_buf, compute_pe_laa_normalized_metrics, plan_for_matched_line,
    pol_version_value, FilePlan, FilePlanKind, PatchBlockAttr, PatchFileBlock,
};
use super::UpdaterError;
use crate::util::{join_case_insensitive, reject_if_symlink};
use std::ffi::OsString;

pub(super) struct DirEntrySnap {
    exact_name: OsString,
    is_file: bool,
    is_symlink: bool,
    len: u64,
    mtime: Option<(i64, u32)>,
}

pub(super) struct ConfinedDirListing {
    dir_path: PathBuf,
    entries: HashMap<String, Vec<DirEntrySnap>>,
    has_any_tmp2: bool,
}

/// Split a `patch.cfg` relative path into `(parent_rel_components, filename)` while enforcing the
/// exact same safety rules as `resolve_safe_path`.
pub(super) fn split_safe_manifest_path(rel: &str) -> Result<(Vec<String>, String), UpdaterError> {
    crate::util::split_safe_rel_path(rel, true).map_err(UpdaterError::Protocol)
}

pub(super) struct DirPlanOpts<'a> {
    pub(super) manifest_scan: bool,
    pub(super) local_ver: &'a str,
    pub(super) use_cache: bool,
    pub(super) cache: &'a VerifyCache,
}

impl ConfinedDirListing {
    /// Verify `root` and every component of `dir_segs` is symlink-free ONCE, then read all
    /// directory entries in a single OS `read_dir` / `FindFirstFileW` pass.
    pub(super) fn open(root: &Path, dir_segs: &[String]) -> Result<Self, UpdaterError> {
        reject_if_symlink(root)?;
        let mut dir_path = root.to_path_buf();
        for seg in dir_segs {
            dir_path = join_case_insensitive(&dir_path, std::ffi::OsStr::new(seg));
            reject_if_symlink(&dir_path)?;
        }
        let mut entries: HashMap<String, Vec<DirEntrySnap>> = HashMap::new();
        let mut has_any_tmp2 = false;
        if let Ok(rd) = fs::read_dir(&dir_path) {
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                let exact_name = ent.file_name();
                let low = exact_name.to_string_lossy().to_ascii_lowercase();
                if low.ends_with(".tmp2") {
                    has_any_tmp2 = true;
                }
                let is_symlink = ft.is_symlink();
                let is_file = ft.is_file();
                let (len, mtime) = if is_file && !is_symlink {
                    match ent.metadata() {
                        Ok(m) => (m.len(), m.modified().ok().map(system_time_to_pair)),
                        Err(_) => (0, None),
                    }
                } else {
                    (0, None)
                };
                entries.entry(low).or_default().push(DirEntrySnap {
                    exact_name,
                    is_file,
                    is_symlink,
                    len,
                    mtime,
                });
            }
        }
        Ok(Self {
            dir_path,
            entries,
            has_any_tmp2,
        })
    }

    /// Resolve an entry inside this directory matching `join_case_insensitive` semantics:
    /// prefer an exact-case match first, else the lexicographically smallest case-insensitive match.
    fn lookup(&self, exact_wanted: &std::ffi::OsStr, lower_key: &str) -> Option<&DirEntrySnap> {
        let bucket = self.entries.get(lower_key)?;
        bucket
            .iter()
            .find(|s| s.exact_name == exact_wanted)
            .or_else(|| bucket.iter().min_by(|a, b| a.exact_name.cmp(&b.exact_name)))
    }

    /// Decide the `FilePlan` for `block` using the cached directory listing, a caller-reused
    /// read buffer, and an optional verified-file cache.
    pub(super) fn decide_file_plan(
        &self,
        block: &PatchFileBlock,
        file_name: &str,
        opts: &DirPlanOpts<'_>,
        scratch_buf: &mut [u8],
        fresh_updates: &mut Vec<(String, (i64, u32), FileMetrics)>,
    ) -> Result<FilePlan, UpdaterError> {
        let latest = block.latest();
        if opts.manifest_scan
            && !opts.local_ver.is_empty()
            && pol_version_value(&latest.stamp) <= pol_version_value(opts.local_ver)
        {
            return Ok(FilePlan {
                kind: FilePlanKind::Skip,
                from_idx: 0,
                bytes: 0,
                from_tmp2: false,
            });
        }

        let name_low = file_name.to_ascii_lowercase();
        let snap = self.lookup(std::ffi::OsStr::new(file_name), &name_low);
        if let Some(s) = snap
            && s.is_symlink
        {
            return Err(UpdaterError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to follow symlink at {}",
                    self.dir_path.join(&s.exact_name).display()
                ),
            )));
        }
        let target = match snap {
            Some(s) => self.dir_path.join(&s.exact_name),
            None => self.dir_path.join(file_name),
        };

        if self.has_any_tmp2 {
            let tmp2_low = format!("{name_low}.tmp2");
            let exact_tmp2_name = {
                let mut os = snap
                    .map(|s| s.exact_name.clone())
                    .unwrap_or_else(|| OsString::from(file_name));
                os.push(".tmp2");
                os
            };
            if let Some(t2) = self.lookup(&exact_tmp2_name, &tmp2_low) {
                let tmp2 = self.dir_path.join(&t2.exact_name);
                if t2.is_symlink {
                    return Err(UpdaterError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing to follow symlink at {}", tmp2.display()),
                    )));
                }
                if t2.is_file {
                    if block.lines.iter().any(|l| l.sig.len == t2.len)
                        && let Ok(sig) = compute_file_metrics_with_buf(&tmp2, scratch_buf)
                        && let Some(k) = block.lines.iter().rposition(|l| l.sig == sig)
                    {
                        return Ok(plan_for_matched_line(block, k, true, opts.local_ver));
                    }
                    make_writable(&tmp2);
                    if let Err(err) = fs::remove_file(&tmp2)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(UpdaterError::Io(err));
                    }
                }
            } else {
                let tmp2 = sibling_with_suffix(&target, ".tmp2");
                if fs::symlink_metadata(&tmp2).is_ok() {
                    reject_if_symlink(&tmp2)?;
                    if tmp2.is_file() {
                        if let Ok(sig) = compute_file_metrics_with_buf(&tmp2, scratch_buf)
                            && let Some(k) = block.lines.iter().rposition(|l| l.sig == sig)
                        {
                            return Ok(plan_for_matched_line(block, k, true, opts.local_ver));
                        }
                        make_writable(&tmp2);
                        let _ = fs::remove_file(&tmp2);
                    }
                }
            }
        }

        let Some(entry) = snap.filter(|s| s.is_file) else {
            return Ok(if block.attr == PatchBlockAttr::Option {
                FilePlan {
                    kind: FilePlanKind::Skip,
                    from_idx: 0,
                    bytes: 0,
                    from_tmp2: false,
                }
            } else {
                FilePlan {
                    kind: FilePlanKind::Direct,
                    from_idx: 0,
                    bytes: latest.slc_len,
                    from_tmp2: false,
                }
            });
        };

        // Size fast-path: skip opening/hashing when file length matches no known manifest version.
        if !block.lines.iter().any(|l| l.sig.len == entry.len) {
            return Ok(FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            });
        }

        let cache_key = normalize_cache_key(&block.name);
        if opts.use_cache
            && let Some(mtime) = entry.mtime
            && let Some(cached_sig) = opts.cache.get_matching(&cache_key, entry.len, mtime)
            && let Some(k) = block.lines.iter().rposition(|l| l.sig == cached_sig)
        {
            return Ok(plan_for_matched_line(block, k, false, opts.local_ver));
        }

        let Ok(sig) = compute_file_metrics_with_buf(&target, scratch_buf) else {
            return Ok(FilePlan {
                kind: FilePlanKind::Direct,
                from_idx: 0,
                bytes: latest.slc_len,
                from_tmp2: false,
            });
        };
        if let Some(k) = block.lines.iter().rposition(|l| l.sig == sig) {
            if let Some(mtime) = entry.mtime {
                fresh_updates.push((cache_key, mtime, sig));
            }
            return Ok(plan_for_matched_line(block, k, false, opts.local_ver));
        }
        if name_low == "pol.exe"
            && let Some(norm_sig) = compute_pe_laa_normalized_metrics(&target, scratch_buf)
            && norm_sig == latest.sig
        {
            if let Some(mtime) = entry.mtime {
                fresh_updates.push((cache_key, mtime, norm_sig));
            }
            return Ok(FilePlan {
                kind: FilePlanKind::Current,
                from_idx: 0,
                bytes: 0,
                from_tmp2: false,
            });
        }
        Ok(FilePlan {
            kind: FilePlanKind::Direct,
            from_idx: 0,
            bytes: latest.slc_len,
            from_tmp2: false,
        })
    }
}
