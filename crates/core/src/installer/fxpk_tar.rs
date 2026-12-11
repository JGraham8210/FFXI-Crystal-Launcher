//! Official Square Enix `manifest_{us,eu,jp}.json` + `FXPK` v1 + parallel LZMS + secure TAR extractor.
//!
//! Streams concatenated `FFXI_{US,EU,JP}.p01..p0N` parts through SHA-256 verification, parallel
//! 8 MiB `lzms-block` decompression, and a strict POSIX USTAR/PAX/GNU-LongName TAR extractor
//! directly into `<installer_dir>/extracted/FFXIFullSetup_{US,EU,JP}/`.

use super::extract::emit_cancelled;
use super::lzms::{decompress_ms_lzms_buffer, LzmsScratch};
use super::tar::{StreamingTarExtractor, MAX_TAR_TOTAL_BYTES};
use super::{
    find_setup_exe, pe_has_authenticode_cert_table, InstallJobProgress, InstallStage,
    InstallerError, MAX_INSTALLER_PART_BYTES,
};
use crate::util::{
    format_bytes, reject_if_symlink, reject_symlinks_in_tree, rename_with_retry, write_atomic,
};
use crystal_ipc::{Region, Sha256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub(super) const FFXI_DOWNLOADER_USER_AGENT: &str = "FFXIDownloader/1.0";
pub(super) const FFXI_DOWNLOADER_USER_AGENT_HDR: &str = "User-Agent: FFXIDownloader/1.0";
pub(super) const MAX_MANIFEST_BYTES: u64 = 128 * 1024;
const FXPK_MAGIC: &[u8; 4] = b"FXPK";
const MAX_FXPK_BLOCK_SIZE: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_PARTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OfficialManifest {
    pub(super) format_version: u32,
    pub(super) payload_name: String,
    pub(super) payload_version: String,
    pub(super) archive: String,
    pub(super) compression: String,
    pub(super) block_size: u64,
    pub(super) split_size: u64,
    pub(super) file_count: u64,
    pub(super) total_uncompressed_size: u64,
    pub(super) total_compressed_size: u64,
    pub(super) archive_sha256: String,
    #[serde(default)]
    pub(super) created_at: String,
    pub(super) parts: Vec<ManifestPart>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ManifestPart {
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) sha256: String,
}

pub(super) const fn region_path_seg(region: Region) -> &'static str {
    match region {
        Region::Us => "us",
        Region::Eu => "eu",
        Region::Jp => "jp",
    }
}

pub(super) const fn official_manifest_url(region: Region) -> &'static str {
    match region {
        Region::Us => "https://download.playonline.com/installer/us/manifest_us.json",
        Region::Eu => "https://download.playonline.com/installer/eu/manifest_eu.json",
        Region::Jp => "https://download.playonline.com/installer/jp/manifest_jp.json",
    }
}

pub(super) const fn local_manifest_filename(region: Region) -> &'static str {
    match region {
        Region::Us => "manifest_us.json",
        Region::Eu => "manifest_eu.json",
        Region::Jp => "manifest_jp.json",
    }
}

pub(super) fn fxpk_part_url(region: Region, part_name: &str) -> String {
    format!(
        "https://download.playonline.com/installer/{}/{part_name}",
        region_path_seg(region)
    )
}

pub(super) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validate `FFXI_{US,EU,JP}.p01..p99` part filenames (no slashes, traversal, or junk).
pub(super) fn is_valid_fxpk_part_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("ffxi_") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 6
        && matches!(&rest[0..2], "us" | "eu" | "jp")
        && &rest[2..4] == ".p"
        && bytes[4].is_ascii_digit()
        && bytes[5].is_ascii_digit()
        && &rest[4..6] != "00"
}

pub(super) fn parse_fxpk_part_number(region: Region, filename_lower: &str) -> Option<usize> {
    let stem = filename_lower.strip_suffix(".crystal-part").unwrap_or(filename_lower);
    if !is_valid_fxpk_part_filename(stem) {
        return None;
    }
    let expected_prefix = format!("ffxi_{}.p", region_path_seg(region));
    if !stem.starts_with(&expected_prefix) {
        return None;
    }
    stem[stem.len() - 2..].parse::<usize>().ok().filter(|&n| n >= 1)
}

pub(super) fn parse_official_manifest(
    raw_json: &str,
    region: Region,
) -> Result<OfficialManifest, InstallerError> {
    let mut manifest: OfficialManifest = serde_json::from_str(raw_json)
        .map_err(|e| InstallerError::Network(format!("invalid official manifest JSON: {e}")))?;
    if manifest.format_version != 1 {
        return Err(InstallerError::Network(format!(
            "unsupported official installer formatVersion {}",
            manifest.format_version
        )));
    }
    if manifest.archive != "tar" || manifest.compression != "lzms-block" {
        return Err(InstallerError::Network(format!(
            "unsupported official installer encoding ({}/{})",
            manifest.archive, manifest.compression
        )));
    }
    if manifest.block_size == 0 || manifest.block_size > MAX_FXPK_BLOCK_SIZE as u64 {
        return Err(InstallerError::Network(format!(
            "invalid manifest blockSize {}",
            manifest.block_size
        )));
    }
    if manifest.total_uncompressed_size == 0 || manifest.total_uncompressed_size > MAX_TAR_TOTAL_BYTES
    {
        return Err(InstallerError::Network(format!(
            "invalid manifest totalUncompressedSize {}",
            manifest.total_uncompressed_size
        )));
    }
    manifest.archive_sha256 = manifest.archive_sha256.to_ascii_lowercase();
    if !is_valid_sha256_hex(&manifest.archive_sha256) {
        return Err(InstallerError::Network(
            "invalid manifest archiveSha256".into(),
        ));
    }
    if manifest.parts.is_empty() || manifest.parts.len() > MAX_MANIFEST_PARTS {
        return Err(InstallerError::Network(format!(
            "invalid manifest part count {}",
            manifest.parts.len()
        )));
    }
    manifest.parts.sort_by_key(|p| p.index);
    let expected_prefix = format!("ffxi_{}.p", region_path_seg(region));
    let mut sum_bytes = 0u64;
    for (i, part) in manifest.parts.iter_mut().enumerate() {
        if part.index != i + 1 {
            return Err(InstallerError::Network(format!(
                "non-contiguous manifest part index {} (expected {})",
                part.index,
                i + 1
            )));
        }
        let lower_name = part.name.to_ascii_lowercase();
        if !is_valid_fxpk_part_filename(&part.name) || !lower_name.starts_with(&expected_prefix) {
            return Err(InstallerError::Network(format!(
                "refused unsafe or cross-region manifest part name: {}",
                part.name
            )));
        }
        if part.size == 0 || part.size > MAX_INSTALLER_PART_BYTES {
            return Err(InstallerError::Network(format!(
                "invalid size {} for manifest part {}",
                part.size, part.name
            )));
        }
        part.sha256 = part.sha256.to_ascii_lowercase();
        if !is_valid_sha256_hex(&part.sha256) {
            return Err(InstallerError::Network(format!(
                "invalid sha256 for manifest part {}",
                part.name
            )));
        }
        sum_bytes = sum_bytes.saturating_add(part.size);
    }
    if sum_bytes != manifest.total_compressed_size {
        return Err(InstallerError::Network(format!(
            "manifest part sizes ({sum_bytes}) do not match totalCompressedSize ({})",
            manifest.total_compressed_size
        )));
    }
    Ok(manifest)
}

pub(super) fn load_local_manifest(dir: &Path, region: Region) -> Option<OfficialManifest> {
    let path = dir.join(local_manifest_filename(region));
    if reject_if_symlink(&path).is_err() {
        return None;
    }
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(&path).ok()?;
    parse_official_manifest(&raw, region).ok()
}

pub(super) fn save_local_manifest(
    dir: &Path,
    region: Region,
    raw_json: &str,
) -> Result<(), InstallerError> {
    let dest = dir.join(local_manifest_filename(region));
    reject_if_symlink(&dest).map_err(|e| InstallerError::Extract(e.to_string()))?;
    write_atomic(&dest, raw_json.as_bytes())?;
    Ok(())
}

/// Detect whether `dir` holds a new-format `FXPK` installer (`manifest_*.json` or `FFXI_*.p01`).
pub(super) fn detect_fxpk_archive(
    dir: &Path,
    region: Region,
) -> Option<(Option<OfficialManifest>, Vec<PathBuf>)> {
    if let Some(manifest) = load_local_manifest(dir, region) {
        let paths: Vec<PathBuf> = manifest.parts.iter().map(|p| dir.join(&p.name)).collect();
        if paths.first().is_some_and(|p| p.is_file()) {
            return Some((Some(manifest), paths));
        }
    }
    let prefix = format!("FFXI_{}.p", region.label());
    let first = dir.join(format!("{prefix}01"));
    if !first.is_file() {
        return None;
    }
    let mut paths = Vec::new();
    for idx in 1..=MAX_MANIFEST_PARTS {
        let candidate = dir.join(format!("{prefix}{idx:02}"));
        if candidate.is_file() {
            paths.push(candidate);
        } else {
            break;
        }
    }
    Some((None, paths))
}

struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    fn create(parent: &Path) -> Result<Self, InstallerError> {
        let nonce: u64 = rand::random();
        let path = parent.join(format!(".fxpk-staging-{nonce:016x}"));
        reject_if_symlink(&path).map_err(|e| InstallerError::Extract(e.to_string()))?;
        std::fs::create_dir(&path)?;
        Ok(Self { path, armed: true })
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Extract an `FXPK` v1 multi-part archive into a verified staging folder, then atomically swap
/// into `<extract_dir>/FFXIFullSetup_{US,EU,JP}/` and return the verified `FFXISetup.exe` path.
pub(super) fn extract_fxpk_official_installer(
    region: Region,
    dir: &Path,
    extract_dir: &Path,
    manifest: Option<&OfficialManifest>,
    parts: &[PathBuf],
    cancel: &AtomicBool,
    tx: &Sender<InstallJobProgress>,
) -> Result<PathBuf, InstallerError> {
    if let Some(m) = manifest {
        for (part_meta, path) in m.parts.iter().zip(parts.iter()) {
            reject_if_symlink(path).map_err(|e| InstallerError::Extract(e.to_string()))?;
            let meta = std::fs::metadata(path).map_err(|_| {
                InstallerError::MissingArchive(format!(
                    "{} (missing {} — finish Step 1 download first)",
                    dir.display(),
                    part_meta.name
                ))
            })?;
            if meta.len() != part_meta.size {
                return Err(InstallerError::Extract(format!(
                    "{} is incomplete ({} / {} bytes) — resume Step 1 download first",
                    part_meta.name,
                    meta.len(),
                    part_meta.size
                )));
            }
        }
    } else {
        for p in parts {
            reject_if_symlink(p).map_err(|e| InstallerError::Extract(e.to_string()))?;
        }
    }

    let target_root = extract_dir.join(format!("FFXIFullSetup_{}", region.label()));
    reject_if_symlink(&target_root).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let mut staging = StagingDirGuard::create(extract_dir)?;

    let expected_uncomp = manifest.map(|m| m.total_uncompressed_size).unwrap_or(0);
    let expected_sha256 = manifest.map(|m| m.archive_sha256.as_str());
    let total_comp_bytes: u64 = parts
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    let display_total = if expected_uncomp > 0 {
        expected_uncomp
    } else {
        total_comp_bytes.max(1)
    };

    InstallJobProgress::emit(
        tx,
        InstallJobProgress {
            region,
            stage: InstallStage::Extracting,
            active: true,
            percent: 1,
            step: "Extracting official FXPK/LZMS archive…".into(),
            detail: format!("Target folder: {}", target_root.display()),
            parts_done: 0,
            parts_total: parts.len(),
            bytes_done: 0,
            bytes_total: display_total,
            rescan_installs: false,
            part_percents: Vec::new(),
        },
    );

    let start = Instant::now();
    let mut last_emit = Instant::now();
    let res = extract_fxpk_parts_to_dir(
        parts,
        &staging.path,
        expected_sha256,
        cancel,
        |uncomp_done, files_done| {
            if last_emit.elapsed() < Duration::from_millis(200) {
                return;
            }
            last_emit = Instant::now();
            let pct = ((uncomp_done.saturating_mul(100)) / display_total.max(1)).clamp(1, 99) as u8;
            let dt = start.elapsed().as_secs_f64();
            let speed = if dt >= 0.25 {
                let bps = ((uncomp_done as f64) / dt).round() as u64;
                format!(" · {}/s", format_bytes(bps))
            } else {
                String::new()
            };
            InstallJobProgress::emit(
                tx,
                InstallJobProgress {
                    region,
                    stage: InstallStage::Extracting,
                    active: true,
                    percent: pct,
                    step: format!("Extracting official archive ({files_done} files)…"),
                    detail: format!(
                        "{} / {}{speed}",
                        format_bytes(uncomp_done),
                        format_bytes(display_total)
                    ),
                    parts_done: 0,
                    parts_total: parts.len(),
                    bytes_done: uncomp_done,
                    bytes_total: display_total,
                    rescan_installs: false,
                    part_percents: Vec::new(),
                },
            );
        },
    );

    match res {
        Ok(_) => {}
        Err(InstallerError::Cancelled) => {
            emit_cancelled(region, tx, 0, parts.len());
            return Err(InstallerError::Cancelled);
        }
        Err(err) => return Err(err),
    }

    reject_symlinks_in_tree(&staging.path).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let staged_setup = find_setup_exe(&staging.path).ok_or_else(|| {
        InstallerError::Extract("FXPK extraction finished without producing FFXISetup.exe".into())
    })?;
    if !pe_has_authenticode_cert_table(&staged_setup) {
        return Err(InstallerError::Extract(format!(
            "{} is missing its Square Enix Authenticode signature — re-download Step 1",
            staged_setup.display()
        )));
    }
    #[cfg(target_os = "windows")]
    {
        let _lock = crate::util::open_locked_share_read(&staged_setup)?;
        crate::util::verify_authenticode(&staged_setup, false).map_err(InstallerError::Extract)?;
    }

    // All integrity, symlink, and Authenticode checks passed — swap staging into final target_root.
    if target_root.exists() {
        std::fs::remove_dir_all(&target_root)?;
    }
    rename_with_retry(&staging.path, &target_root)?;
    staging.disarm();

    find_setup_exe(&target_root).ok_or_else(|| {
        InstallerError::Extract("FFXISetup.exe missing after staging commit".into())
    })
}

struct MultiPartReader {
    paths: Vec<PathBuf>,
    idx: usize,
    cur: Option<File>,
    hasher: Sha256,
}

impl MultiPartReader {
    fn open(paths: &[PathBuf]) -> Result<Self, InstallerError> {
        if paths.is_empty() {
            return Err(InstallerError::Extract("no FXPK archive parts supplied".into()));
        }
        reject_if_symlink(&paths[0]).map_err(|e| InstallerError::Extract(e.to_string()))?;
        let first = File::open(&paths[0])?;
        Ok(Self {
            paths: paths.to_vec(),
            idx: 0,
            cur: Some(first),
            hasher: Sha256::new(),
        })
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, InstallerError> {
        loop {
            let Some(ref mut file) = self.cur else {
                return Ok(0);
            };
            let n = file.read(buf)?;
            if n > 0 {
                self.hasher.update(&buf[..n]);
                return Ok(n);
            }
            self.idx += 1;
            if self.idx >= self.paths.len() {
                self.cur = None;
                return Ok(0);
            }
            reject_if_symlink(&self.paths[self.idx])
                .map_err(|e| InstallerError::Extract(e.to_string()))?;
            self.cur = Some(File::open(&self.paths[self.idx])?);
        }
    }

    fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> Result<bool, InstallerError> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self.read_chunk(&mut buf[filled..])?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(InstallerError::Extract(
                    "unexpected EOF in FXPK block header".into(),
                ));
            }
            filled += n;
        }
        Ok(true)
    }

    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), InstallerError> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self.read_chunk(&mut buf[filled..])?;
            if n == 0 {
                return Err(InstallerError::Extract(
                    "unexpected EOF inside FXPK block payload".into(),
                ));
            }
            filled += n;
        }
        Ok(())
    }

    fn finish_and_verify(mut self, expected_sha256: Option<&str>) -> Result<(), InstallerError> {
        // Ensure we consumed every remaining byte across all parts for exact archive SHA-256.
        let mut sink = [0u8; 4096];
        let mut extra = 0u64;
        loop {
            let n = self.read_chunk(&mut sink)?;
            if n == 0 {
                break;
            }
            extra = extra.saturating_add(n as u64);
        }
        if extra > 0 {
            return Err(InstallerError::Extract(format!(
                "unexpected {extra} trailing bytes after FXPK stream"
            )));
        }
        if let Some(expected) = expected_sha256 {
            let actual = self.hasher.finalize_hex();
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(InstallerError::Extract(format!(
                    "archive SHA-256 mismatch (expected {expected}, got {actual}) — re-download Step 1"
                )));
            }
        }
        Ok(())
    }
}

struct WorkBlock {
    seq: u64,
    comp: Vec<u8>,
    uncomp_len: usize,
}

/// Parallel `FXPK` v1 -> LZMS -> secure TAR extraction entry point (also used by unit tests).
pub(super) fn extract_fxpk_parts_to_dir<F>(
    parts: &[PathBuf],
    dest_root: &Path,
    expected_archive_sha256: Option<&str>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<usize, InstallerError>
where
    F: FnMut(u64, usize),
{
    let mut reader = MultiPartReader::open(parts)?;
    let mut hdr = [0u8; 16];
    reader.read_exact_bytes(&mut hdr)?;
    if &hdr[0..4] != FXPK_MAGIC {
        return Err(InstallerError::Extract(
            "invalid FXPK archive magic — expected Square Enix FXPK v1 container".into(),
        ));
    }
    let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let block_size = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let reserved = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    if version != 1 || block_size == 0 || block_size > MAX_FXPK_BLOCK_SIZE || reserved != 0 {
        return Err(InstallerError::Extract(format!(
            "unsupported FXPK header (version={version}, block_size={block_size}, reserved={reserved})"
        )));
    }

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(1, 6);
    let max_in_flight = workers * 2;

    let work_queue: Mutex<(VecDeque<WorkBlock>, bool)> =
        Mutex::new((VecDeque::with_capacity(max_in_flight), false));
    let work_cv = Condvar::new();
    let abort = AtomicBool::new(false);
    let (done_tx, done_rx) =
        std::sync::mpsc::channel::<(u64, Result<Vec<u8>, InstallerError>)>();

    let mut tar = StreamingTarExtractor::new(dest_root.to_path_buf());
    let mut uncomp_written = 0u64;

    let stream_res: Result<(), InstallerError> = std::thread::scope(|scope| {
        for _ in 0..workers {
            let q = &work_queue;
            let cv = &work_cv;
            let ab = &abort;
            let tx = done_tx.clone();
            scope.spawn(move || {
                let mut scratch = LzmsScratch::new();
                loop {
                    let item = {
                        let Ok(mut guard) = q.lock() else { return };
                        while guard.0.is_empty() && !guard.1 && !ab.load(Ordering::Acquire) {
                            let Ok(g) = cv.wait(guard) else { return };
                            guard = g;
                        }
                        if ab.load(Ordering::Acquire) {
                            return;
                        }
                        guard.0.pop_front()
                    };
                    let Some(job) = item else {
                        return;
                    };
                    let decoded = decompress_ms_lzms_buffer(&job.comp, job.uncomp_len, &mut scratch);
                    let failed = decoded.is_err();
                    if tx.send((job.seq, decoded)).is_err() || failed {
                        if failed {
                            ab.store(true, Ordering::Release);
                            cv.notify_all();
                        }
                        return;
                    }
                }
            });
        }
        drop(done_tx);

        let mut next_submit = 0u64;
        let mut next_write = 0u64;
        let mut in_flight = 0usize;
        let mut eof = false;
        let mut ready: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut blk_hdr = [0u8; 8];

        let run_res: Result<(), InstallerError> = (|| {
            loop {
                if cancel.load(Ordering::Acquire) {
                    return Err(InstallerError::Cancelled);
                }

                while !eof && (in_flight + ready.len()) < max_in_flight {
                    if !reader.read_exact_or_eof(&mut blk_hdr)? {
                        eof = true;
                        if let Ok(mut guard) = work_queue.lock() {
                            guard.1 = true;
                        }
                        work_cv.notify_all();
                        break;
                    }
                    let comp_len =
                        u32::from_le_bytes([blk_hdr[0], blk_hdr[1], blk_hdr[2], blk_hdr[3]])
                            as usize;
                    let uncomp_len =
                        u32::from_le_bytes([blk_hdr[4], blk_hdr[5], blk_hdr[6], blk_hdr[7]])
                            as usize;
                    if uncomp_len == 0
                        || uncomp_len > block_size
                        || comp_len == 0
                        || comp_len > block_size.saturating_mul(2)
                    {
                        return Err(InstallerError::Extract(format!(
                            "corrupt FXPK block header (comp={comp_len}, uncomp={uncomp_len}, max={block_size})"
                        )));
                    }
                    let mut comp = vec![0u8; comp_len];
                    reader.read_exact_bytes(&mut comp)?;
                    {
                        let mut guard = work_queue
                            .lock()
                            .map_err(|_| InstallerError::Extract("worker queue poisoned".into()))?;
                        guard.0.push_back(WorkBlock {
                            seq: next_submit,
                            comp,
                            uncomp_len,
                        });
                    }
                    work_cv.notify_one();
                    next_submit += 1;
                    in_flight += 1;
                }

                if in_flight == 0 && eof {
                    break;
                }

                let (seq, decoded_res) = done_rx
                    .recv()
                    .map_err(|_| InstallerError::Extract("LZMS worker terminated unexpectedly".into()))?;
                in_flight -= 1;
                let plain = decoded_res?;
                ready.insert(seq, plain);

                while let Some(block_data) = ready.remove(&next_write) {
                    tar.write_bytes(&block_data)?;
                    uncomp_written = uncomp_written.saturating_add(block_data.len() as u64);
                    next_write += 1;
                    on_progress(uncomp_written, tar.files_extracted);
                }
            }
            Ok(())
        })();

        if run_res.is_err() {
            abort.store(true, Ordering::Release);
            if let Ok(mut guard) = work_queue.lock() {
                guard.1 = true;
            }
            work_cv.notify_all();
        }
        run_res
    });

    let files_extracted = tar.files_extracted;
    let finish_res = stream_res.and_then(|()| tar.finish());
    // Drop TAR extractor before any cleanup so all open output File handles are closed on Windows.
    drop(tar);
    if let Err(err) = finish_res {
        let _ = std::fs::remove_dir_all(dest_root);
        return Err(err);
    }
    if let Err(err) = reader.finish_and_verify(expected_archive_sha256) {
        let _ = std::fs::remove_dir_all(dest_root);
        return Err(err);
    }
    Ok(files_extracted)
}
