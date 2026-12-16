//! Official Square Enix `manifest_{us,eu,jp}.json` + `FXPK` v1 + parallel LZMS + secure TAR extractor.
//!
//! Streams concatenated `FFXI_{US,EU,JP}.p01..p0N` parts through SHA-256 verification, parallel
//! 8 MiB `lzms-block` decompression, and a strict POSIX USTAR/PAX/GNU-LongName TAR extractor
//! directly into `<installer_dir>/extracted/FFXIFullSetup_{US,EU,JP}/`.

use super::extract::emit_cancelled;
use super::tar::{DiskTarSink, StreamingTarParser, TarSink, MAX_TAR_TOTAL_BYTES};
use super::win_accel::{ArchiveSha256, FxpkLzmsDecoder};
use super::{
    find_setup_exe, pe_has_authenticode_cert_table, InstallJobProgress, InstallStage,
    InstallerError, MAX_INSTALLER_PART_BYTES,
};
use crate::util::{
    format_bytes, reject_if_symlink, reject_symlinks_in_tree, rename_with_retry, write_atomic,
};
use crystal_ipc::Region;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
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
    match region { Region::Us => "us", Region::Eu => "eu", Region::Jp => "jp" }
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
    format!("https://download.playonline.com/installer/{}/{part_name}", region_path_seg(region))
}

pub(super) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validate `FFXI_{US,EU,JP}.p01..p99` part filenames (no slashes, traversal, or junk).
pub(super) fn is_valid_fxpk_part_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("ffxi_") else { return false };
    let b = rest.as_bytes();
    b.len() == 6
        && matches!(&rest[0..2], "us" | "eu" | "jp")
        && &rest[2..4] == ".p"
        && b[4].is_ascii_digit()
        && b[5].is_ascii_digit()
        && &rest[4..6] != "00"
}

pub(super) fn parse_fxpk_part_number(region: Region, filename_lower: &str) -> Option<usize> {
    let stem = filename_lower.strip_suffix(".crystal-part").unwrap_or(filename_lower);
    let prefix = format!("ffxi_{}.p", region_path_seg(region));
    if !is_valid_fxpk_part_filename(stem) || !stem.starts_with(&prefix) {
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
    let mut staging = crate::util::ScratchDir::new_in(extract_dir, ".fxpk-staging")?;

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

    let emit_extract = |percent: u8, step: String, detail: String, bytes_done: u64| {
        InstallJobProgress::emit(
            tx,
            InstallJobProgress {
                region,
                stage: InstallStage::Extracting,
                active: true,
                percent,
                step,
                detail,
                parts_done: 0,
                parts_total: parts.len(),
                bytes_done,
                bytes_total: display_total,
                rescan_installs: false,
                part_percents: Vec::new(),
            },
        );
    };
    emit_extract(
        1,
        "Extracting official FXPK/LZMS archive…".into(),
        format!("Target folder: {}", target_root.display()),
        0,
    );

    let start = Instant::now();
    let mut last_emit = Instant::now();
    let res = extract_fxpk_parts_to_dir(
        parts,
        staging.path(),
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
            emit_extract(
                pct,
                format!("Extracting official archive ({files_done} files)…"),
                format!("{} / {}{speed}", format_bytes(uncomp_done), format_bytes(display_total)),
                uncomp_done,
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

    reject_symlinks_in_tree(staging.path()).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let staged_setup = find_setup_exe(staging.path()).ok_or_else(|| {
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
    rename_with_retry(staging.path(), &target_root)?;
    staging.disarm();

    find_setup_exe(&target_root).ok_or_else(|| {
        InstallerError::Extract("FFXISetup.exe missing after staging commit".into())
    })
}

fn open_fxpk_part(path: &Path) -> std::io::Result<BufReader<File>> {
    Ok(BufReader::with_capacity(
        512 * 1024,
        crate::util::open_sequential_read(path)?,
    ))
}

enum HashChunk {
    Inline([u8; 16], usize),
    Block(Arc<Vec<u8>>),
}

/// Ordered byte source feeding an `FXPK` v1 container (either local `.p01..p0N` files or a live
/// parallel HTTPS range stream).
pub(super) trait FxpkByteSource {
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, InstallerError>;
}

fn read_exact_or_eof<R: FxpkByteSource>(src: &mut R, buf: &mut [u8]) -> Result<bool, InstallerError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = src.read_bytes(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 { return Ok(false); }
            return Err(InstallerError::Extract("unexpected EOF in FXPK block header".into()));
        }
        filled += n;
    }
    Ok(true)
}

fn read_exact_bytes<R: FxpkByteSource>(src: &mut R, buf: &mut [u8]) -> Result<(), InstallerError> {
    if !read_exact_or_eof(src, buf)? {
        return Err(InstallerError::Extract("unexpected EOF inside FXPK block payload".into()));
    }
    Ok(())
}

fn ensure_source_eof<R: FxpkByteSource>(src: &mut R) -> Result<(), InstallerError> {
    let (mut sink, mut extra) = ([0u8; 4096], 0u64);
    while let n @ 1.. = src.read_bytes(&mut sink)? {
        extra = extra.saturating_add(n as u64);
    }
    if extra > 0 {
        return Err(InstallerError::Extract(format!("unexpected {extra} trailing bytes after FXPK stream")));
    }
    Ok(())
}

pub(super) struct MultiPartReader {
    paths: Vec<PathBuf>,
    idx: usize,
    cur: Option<BufReader<File>>,
}

impl MultiPartReader {
    pub(super) fn open(paths: &[PathBuf]) -> Result<Self, InstallerError> {
        if paths.is_empty() {
            return Err(InstallerError::Extract("no FXPK archive parts supplied".into()));
        }
        reject_if_symlink(&paths[0]).map_err(|e| InstallerError::Extract(e.to_string()))?;
        let first = open_fxpk_part(&paths[0])?;
        Ok(Self {
            paths: paths.to_vec(),
            idx: 0,
            cur: Some(first),
        })
    }
}

impl FxpkByteSource for MultiPartReader {
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, InstallerError> {
        loop {
            let Some(ref mut file) = self.cur else {
                return Ok(0);
            };
            let n = file.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.idx += 1;
            if self.idx >= self.paths.len() {
                self.cur = None;
                return Ok(0);
            }
            reject_if_symlink(&self.paths[self.idx])
                .map_err(|e| InstallerError::Extract(e.to_string()))?;
            self.cur = Some(open_fxpk_part(&self.paths[self.idx])?);
        }
    }
}

struct WorkBlock {
    seq: u64,
    comp: Arc<Vec<u8>>,
    uncomp_len: usize,
}

/// Parallel `FXPK` v1 -> LZMS -> secure TAR extraction to disk (used by legacy extract & tests).
pub(super) fn extract_fxpk_parts_to_dir<F>(
    parts: &[PathBuf],
    dest_root: &Path,
    expected_archive_sha256: Option<&str>,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<usize, InstallerError>
where
    F: FnMut(u64, usize),
{
    let reader = MultiPartReader::open(parts)?;
    let mut sink = DiskTarSink::new(dest_root.to_path_buf());
    let res = stream_fxpk_to_sink(
        reader,
        expected_archive_sha256,
        None,
        cancel,
        on_progress,
        &mut sink,
    );
    // Drop sink before cleanup so any open output File handle is closed on Windows.
    drop(sink);
    if let Err(err) = res {
        let _ = std::fs::remove_dir_all(dest_root);
        return Err(err);
    }
    res
}

/// Parallel `FXPK` v1 -> off-thread SHA-256 -> LZMS -> strict streaming TAR parser into any `TarSink`.
pub(super) fn stream_fxpk_to_sink<R, S, F>(
    mut reader: R,
    expected_archive_sha256: Option<&str>,
    worker_cap: Option<usize>,
    cancel: &AtomicBool,
    mut on_progress: F,
    sink: &mut S,
) -> Result<usize, InstallerError>
where
    R: FxpkByteSource,
    S: TarSink,
    F: FnMut(u64, usize),
{
    let mut hdr = [0u8; 16];
    read_exact_bytes(&mut reader, &mut hdr)?;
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

    let default_workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(1, 6);
    let workers = worker_cap
        .map(|cap| cap.clamp(1, default_workers))
        .unwrap_or(default_workers);
    let max_in_flight = workers * 2;

    let work_queue: Mutex<(VecDeque<WorkBlock>, bool)> =
        Mutex::new((VecDeque::with_capacity(max_in_flight), false));
    let work_cv = Condvar::new();
    let abort = AtomicBool::new(false);
    let (done_tx, done_rx) =
        std::sync::mpsc::channel::<(u64, Result<Vec<u8>, InstallerError>)>();

    let mut tar = StreamingTarParser::new(sink);
    let mut uncomp_written = 0u64;

    let (stream_res, sha_actual): (Result<(), InstallerError>, Option<String>) =
        std::thread::scope(|scope| {
            struct ScopeWakeGuard<'a> {
                q: &'a Mutex<(VecDeque<WorkBlock>, bool)>,
                cv: &'a Condvar,
                ab: &'a AtomicBool,
            }
            impl Drop for ScopeWakeGuard<'_> {
                fn drop(&mut self) {
                    self.ab.store(true, Ordering::Release);
                    if let Ok(mut guard) = self.q.lock() {
                        guard.1 = true;
                    }
                    self.cv.notify_all();
                }
            }
            let _wake_guard = ScopeWakeGuard {
                q: &work_queue,
                cv: &work_cv,
                ab: &abort,
            };

            // Run archive SHA-256 verification on a dedicated background thread so single-threaded
            // software SHA-256 never blocks the FXPK reader or LZMS workers.
            let (hash_tx, h_hash) = if expected_archive_sha256.is_some() {
                let (htx, hrx) = std::sync::mpsc::sync_channel::<HashChunk>(max_in_flight * 2);
                let _ = htx.send(HashChunk::Inline(hdr, 16));
                let handle = scope.spawn(move || -> String {
                    let mut hasher = ArchiveSha256::new();
                    while let Ok(chunk) = hrx.recv() {
                        match chunk {
                            HashChunk::Inline(buf, n) => hasher.update(&buf[..n]),
                            HashChunk::Block(arc) => hasher.update(&arc),
                        }
                    }
                    hasher.finalize_hex()
                });
                (Some(htx), Some(handle))
            } else {
                (None, None)
            };

            for _ in 0..workers {
                let q = &work_queue;
                let cv = &work_cv;
                let ab = &abort;
                let tx = done_tx.clone();
                scope.spawn(move || {
                    let mut decoder = FxpkLzmsDecoder::new();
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
                        let decoded = decoder.decompress(&job.comp, job.uncomp_len);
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
                        if !read_exact_or_eof(&mut reader, &mut blk_hdr)? {
                            eof = true;
                            if let Ok(mut guard) = work_queue.lock() {
                                guard.1 = true;
                            }
                            work_cv.notify_all();
                            break;
                        }
                        if let Some(ref htx) = hash_tx {
                            let mut pad = [0u8; 16];
                            pad[..8].copy_from_slice(&blk_hdr);
                            let _ = htx.send(HashChunk::Inline(pad, 8));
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
                        read_exact_bytes(&mut reader, &mut comp)?;
                        let comp_arc = Arc::new(comp);
                        if let Some(ref htx) = hash_tx {
                            let _ = htx.send(HashChunk::Block(Arc::clone(&comp_arc)));
                        }
                        {
                            let mut guard = work_queue.lock().map_err(|_| {
                                InstallerError::Extract("worker queue poisoned".into())
                            })?;
                            guard.0.push_back(WorkBlock {
                                seq: next_submit,
                                comp: comp_arc,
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

                    let (seq, decoded_res) = done_rx.recv().map_err(|_| {
                        InstallerError::Extract("LZMS worker terminated unexpectedly".into())
                    })?;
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

            drop(hash_tx);
            if run_res.is_ok() {
                if let Ok(mut guard) = work_queue.lock() {
                    guard.1 = true;
                }
                work_cv.notify_all();
            } else {
                drop(_wake_guard);
            }
            let digest = h_hash.and_then(|h| h.join().ok());
            (run_res, digest)
        });

    let files_extracted = tar.files_extracted;
    stream_res?;
    tar.finish()?;
    ensure_source_eof(&mut reader)?;
    if let Some(expected) = expected_archive_sha256 {
        let actual = sha_actual.unwrap_or_default();
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(InstallerError::Extract(format!(
                "archive SHA-256 mismatch (expected {expected}, got {actual}) — retry download"
            )));
        }
    }
    Ok(files_extracted)
}
