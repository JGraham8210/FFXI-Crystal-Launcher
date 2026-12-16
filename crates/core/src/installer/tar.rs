//! Strict streaming POSIX USTAR / PAX / GNU-LongName TAR parser and extractor.
//!
//! Feeds arbitrary byte chunks (such as decompressed 8 MiB `FXPK` blocks) through a `TarSink`
//! (either directly to disk via `DiskTarSink` or straight into in-memory MSI / streaming CAB
//! extractors with zero temp files) while rejecting path traversal (`..`), absolute roots,
//! Windows drive prefixes, backslashes, symlinks, hardlinks, device nodes, FIFOs, and oversized
//! payloads.

use super::{InstallerError, IO_BUF_BYTES, MAX_INSTALLER_PART_BYTES};
use crate::util::{create_dirs_confined, reject_if_symlink};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

pub(super) const MAX_TAR_TOTAL_BYTES: u64 = 32 * 1024 * 1024 * 1024;
const MAX_PAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_TAR_FILES: usize = 10_000;
const TAR_BLOCK: usize = 512;

/// Streaming consumer for validated, path-sanitized TAR entries.
pub(super) trait TarSink {
    fn on_dir(&mut self, rel_path: &Path) -> Result<(), InstallerError>;
    fn on_file_start(&mut self, rel_path: &Path, size: u64) -> Result<(), InstallerError>;
    fn on_file_data(&mut self, data: &[u8]) -> Result<(), InstallerError>;
    fn on_file_end(&mut self) -> Result<(), InstallerError>;
}

/// Disk-backed `TarSink` writing validated TAR members safely under `dest_root`.
pub(super) struct DiskTarSink {
    dest_root: PathBuf,
    current: Option<BufWriter<File>>,
}

impl DiskTarSink {
    pub(super) fn new(dest_root: PathBuf) -> Self {
        Self {
            dest_root,
            current: None,
        }
    }
}

impl TarSink for DiskTarSink {
    fn on_dir(&mut self, rel_path: &Path) -> Result<(), InstallerError> {
        let target = self.dest_root.join(rel_path);
        create_dirs_confined(&self.dest_root, &target)
            .map_err(|e| InstallerError::Extract(e.to_string()))
    }

    fn on_file_start(&mut self, rel_path: &Path, size: u64) -> Result<(), InstallerError> {
        let target = self.dest_root.join(rel_path);
        if let Some(parent) = target.parent() {
            create_dirs_confined(&self.dest_root, parent)
                .map_err(|e| InstallerError::Extract(e.to_string()))?;
        }
        reject_if_symlink(&target).map_err(|e| InstallerError::Extract(e.to_string()))?;
        let file = File::create(&target)?;
        if size > 0 {
            self.current = Some(BufWriter::with_capacity(IO_BUF_BYTES, file));
        }
        Ok(())
    }

    fn on_file_data(&mut self, data: &[u8]) -> Result<(), InstallerError> {
        if let Some(ref mut writer) = self.current {
            writer.write_all(data)?;
        }
        Ok(())
    }

    fn on_file_end(&mut self) -> Result<(), InstallerError> {
        if let Some(mut writer) = self.current.take() {
            writer.flush()?;
        }
        Ok(())
    }
}

enum TarState {
    Header { filled: usize },
    FileData { remaining: u64, pad: usize },
    MetaData { kind: MetaKind, buf: Vec<u8>, remaining: usize, pad: usize },
    SkipPad { remaining: usize },
    Done,
}

#[derive(Clone, Copy)]
enum MetaKind {
    GnuLongName,
    PaxLocal,
    PaxGlobal,
}

#[derive(Default)]
struct PaxAttrs {
    path: Option<String>,
    size: Option<u64>,
}

pub(super) struct StreamingTarParser<'a, S: TarSink> {
    sink: &'a mut S,
    hdr_buf: [u8; TAR_BLOCK],
    state: TarState,
    zero_blocks: u8,
    gnu_long_name: Option<String>,
    pax_global: PaxAttrs,
    pax_local: PaxAttrs,
    pub(super) files_extracted: usize,
    total_written: u64,
}

impl<'a, S: TarSink> StreamingTarParser<'a, S> {
    pub(super) fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            hdr_buf: [0u8; TAR_BLOCK],
            state: TarState::Header { filled: 0 },
            zero_blocks: 0,
            gnu_long_name: None,
            pax_global: PaxAttrs::default(),
            pax_local: PaxAttrs::default(),
            files_extracted: 0,
            total_written: 0,
        }
    }

    pub(super) fn write_bytes(&mut self, mut data: &[u8]) -> Result<(), InstallerError> {
        while !data.is_empty() {
            let state = std::mem::replace(&mut self.state, TarState::Done);
            match state {
                TarState::Done => {
                    return Ok(());
                }
                TarState::Header { mut filled } => {
                    let take = (TAR_BLOCK - filled).min(data.len());
                    self.hdr_buf[filled..filled + take].copy_from_slice(&data[..take]);
                    filled += take;
                    data = &data[take..];
                    if filled < TAR_BLOCK {
                        self.state = TarState::Header { filled };
                    } else {
                        let hdr = self.hdr_buf;
                        self.state = self.handle_header(&hdr)?;
                    }
                }
                TarState::FileData { mut remaining, pad } => {
                    let take = remaining.min(data.len() as u64) as usize;
                    self.sink.on_file_data(&data[..take])?;
                    data = &data[take..];
                    remaining -= take as u64;
                    if remaining == 0 {
                        self.sink.on_file_end()?;
                        self.state = if pad > 0 {
                            TarState::SkipPad { remaining: pad }
                        } else {
                            TarState::Header { filled: 0 }
                        };
                    } else {
                        self.state = TarState::FileData { remaining, pad };
                    }
                }
                TarState::MetaData {
                    kind,
                    mut buf,
                    mut remaining,
                    pad,
                } => {
                    let take = remaining.min(data.len());
                    buf.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    remaining -= take;
                    if remaining == 0 {
                        self.apply_metadata(kind, &buf)?;
                        self.state = if pad > 0 {
                            TarState::SkipPad { remaining: pad }
                        } else {
                            TarState::Header { filled: 0 }
                        };
                    } else {
                        self.state = TarState::MetaData {
                            kind,
                            buf,
                            remaining,
                            pad,
                        };
                    }
                }
                TarState::SkipPad { mut remaining } => {
                    let take = remaining.min(data.len());
                    data = &data[take..];
                    remaining -= take;
                    self.state = if remaining == 0 {
                        TarState::Header { filled: 0 }
                    } else {
                        TarState::SkipPad { remaining }
                    };
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<(), InstallerError> {
        match &self.state {
            TarState::Done | TarState::Header { filled: 0 } => Ok(()),
            _ => Err(InstallerError::Extract(
                "truncated TAR entry inside FXPK archive".into(),
            )),
        }
    }

    fn handle_header(&mut self, hdr: &[u8; TAR_BLOCK]) -> Result<TarState, InstallerError> {
        if hdr.iter().all(|&b| b == 0) {
            self.zero_blocks = self.zero_blocks.saturating_add(1);
            if self.zero_blocks >= 2 {
                return Ok(TarState::Done);
            }
            return Ok(TarState::Header { filled: 0 });
        }
        self.zero_blocks = 0;
        verify_tar_checksum(hdr)?;

        let typeflag = hdr[156];
        let hdr_size = parse_tar_size(&hdr[124..136])?;
        let pad = ((TAR_BLOCK as u64 - (hdr_size % TAR_BLOCK as u64)) % TAR_BLOCK as u64) as usize;

        match typeflag {
            b'L' | b'x' | b'g' => {
                let len = usize::try_from(hdr_size)
                    .ok()
                    .filter(|&n| n <= MAX_PAX_RECORD_BYTES)
                    .ok_or_else(|| {
                        InstallerError::Extract(format!(
                            "oversized TAR metadata entry ({hdr_size} bytes)"
                        ))
                    })?;
                let kind = match typeflag {
                    b'L' => MetaKind::GnuLongName,
                    b'x' => MetaKind::PaxLocal,
                    _ => MetaKind::PaxGlobal,
                };
                if len == 0 {
                    return Ok(TarState::Header { filled: 0 });
                }
                return Ok(TarState::MetaData {
                    kind,
                    buf: Vec::with_capacity(len),
                    remaining: len,
                    pad,
                });
            }
            _ => {}
        }

        // Consume both per-entry overrides unconditionally so neither can leak onto the next member.
        let pax_path = self.pax_local.path.take();
        let gnu_path = self.gnu_long_name.take();
        let raw_name = pax_path
            .or(gnu_path)
            .or_else(|| self.pax_global.path.clone())
            .unwrap_or_else(|| decode_ustar_name(hdr));
        let size = self
            .pax_local
            .size
            .take()
            .or(self.pax_global.size)
            .unwrap_or(hdr_size);
        let pad = ((TAR_BLOCK as u64 - (size % TAR_BLOCK as u64)) % TAR_BLOCK as u64) as usize;

        match typeflag {
            b'5' => {
                if size != 0 {
                    return Err(InstallerError::Extract(format!(
                        "refused TAR directory entry {raw_name:?} with non-zero size ({size})"
                    )));
                }
                if let Some(rel) = sanitize_tar_rel_path(&raw_name)? {
                    self.sink.on_dir(&rel)?;
                }
                Ok(TarState::Header { filled: 0 })
            }
            b'0' | 0 => {
                if self.files_extracted >= MAX_TAR_FILES {
                    return Err(InstallerError::Extract(
                        "TAR archive exceeded maximum file count".into(),
                    ));
                }
                if size > MAX_INSTALLER_PART_BYTES {
                    return Err(InstallerError::Extract(format!(
                        "refused oversized TAR member {raw_name} ({size} bytes)"
                    )));
                }
                self.total_written = self
                    .total_written
                    .checked_add(size)
                    .filter(|&t| t <= MAX_TAR_TOTAL_BYTES)
                    .ok_or_else(|| {
                        InstallerError::Extract(
                            "TAR archive exceeded total extraction ceiling".into(),
                        )
                    })?;

                let rel = sanitize_tar_rel_path(&raw_name)?.ok_or_else(|| {
                    InstallerError::Extract(format!("invalid empty TAR file path: {raw_name:?}"))
                })?;
                self.sink.on_file_start(&rel, size)?;
                self.files_extracted += 1;
                if size == 0 {
                    self.sink.on_file_end()?;
                    Ok(TarState::Header { filled: 0 })
                } else {
                    Ok(TarState::FileData {
                        remaining: size,
                        pad,
                    })
                }
            }
            other => Err(InstallerError::Extract(format!(
                "refused unsupported or unsafe TAR entry type '{}' for {raw_name}",
                other as char
            ))),
        }
    }

    fn apply_metadata(&mut self, kind: MetaKind, raw: &[u8]) -> Result<(), InstallerError> {
        match kind {
            MetaKind::GnuLongName => {
                let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
                let name = std::str::from_utf8(trimmed).map_err(|_| {
                    InstallerError::Extract("non-UTF-8 GNU LongName TAR entry".into())
                })?;
                self.gnu_long_name = Some(name.to_string());
            }
            MetaKind::PaxLocal | MetaKind::PaxGlobal => {
                let attrs = if matches!(kind, MetaKind::PaxLocal) {
                    &mut self.pax_local
                } else {
                    &mut self.pax_global
                };
                parse_pax_records(raw, attrs)?;
            }
        }
        Ok(())
    }
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK]) -> Result<(), InstallerError> {
    let stored = parse_octal(&hdr[148..156])?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(v);
        signed_sum += i64::from(v as i8);
    }
    if stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64) {
        Ok(())
    } else {
        Err(InstallerError::Extract(format!(
            "corrupt TAR header checksum (stored {stored}, computed {unsigned_sum})"
        )))
    }
}

fn parse_octal(field: &[u8]) -> Result<u64, InstallerError> {
    let trimmed = field.split(|&b| b == 0).next().unwrap_or(field);
    let s = std::str::from_utf8(trimmed)
        .map_err(|_| InstallerError::Extract("invalid non-ASCII TAR octal field".into()))?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| InstallerError::Extract(format!("invalid TAR octal number: {s:?}")))
}

pub(super) fn parse_tar_size(field: &[u8]) -> Result<u64, InstallerError> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        if (field[0] & 0x40) != 0 {
            return Err(InstallerError::Extract(
                "negative TAR base-256 size not allowed".into(),
            ));
        }
        let mut val = u64::from(field[0] & 0x3F);
        for &b in &field[1..] {
            val = val
                .checked_mul(256)
                .map(|v| v | u64::from(b))
                .ok_or_else(|| InstallerError::Extract("TAR base-256 size overflow".into()))?;
        }
        Ok(val)
    } else {
        parse_octal(field)
    }
}

fn decode_ustar_name(hdr: &[u8; TAR_BLOCK]) -> String {
    let name_bytes = hdr[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
    let name = String::from_utf8_lossy(name_bytes);
    if &hdr[257..263] == b"ustar\0" {
        let prefix_bytes = hdr[345..500].split(|&b| b == 0).next().unwrap_or(&[]);
        if !prefix_bytes.is_empty() {
            let prefix = String::from_utf8_lossy(prefix_bytes);
            return format!("{prefix}/{name}");
        }
    }
    name.into_owned()
}

fn parse_pax_records(raw: &[u8], out: &mut PaxAttrs) -> Result<(), InstallerError> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(sp_rel) = raw[pos..].iter().position(|&b| b == b' ') else {
            return Err(InstallerError::Extract("malformed PAX header record".into()));
        };
        let len_str = std::str::from_utf8(&raw[pos..pos + sp_rel])
            .map_err(|_| InstallerError::Extract("invalid PAX length".into()))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| InstallerError::Extract("invalid PAX record length".into()))?;
        if rec_len <= sp_rel + 1 || pos.checked_add(rec_len).is_none_or(|e| e > raw.len()) {
            return Err(InstallerError::Extract(
                "PAX record length out of bounds".into(),
            ));
        }
        let body = &raw[pos + sp_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Ok(kv) = std::str::from_utf8(body)
            && let Some((k, v)) = kv.split_once('=')
        {
            match k {
                "path" => out.path = Some(v.to_string()),
                "size" => {
                    let sz = v.parse::<u64>().map_err(|_| {
                        InstallerError::Extract(format!("invalid PAX size value: {v:?}"))
                    })?;
                    out.size = Some(sz);
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
    Ok(())
}

/// Strictly validate a relative TAR path, rejecting traversal (`..`), absolute roots,
/// Windows drive prefixes, backslashes, and control bytes.
pub(super) fn sanitize_tar_rel_path(raw: &str) -> Result<Option<PathBuf>, InstallerError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.contains('\\') {
        return Err(InstallerError::Extract(format!(
            "refused unsafe TAR path: {raw:?}"
        )));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if trimmed.starts_with('/') {
        return Err(InstallerError::Extract(format!(
            "refused absolute TAR path: {raw:?}"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(InstallerError::Extract(format!(
                        "refused drive-prefixed TAR path: {raw:?}"
                    )));
                }
                clean.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallerError::Extract(format!(
                    "refused traversal TAR path: {raw:?}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}
