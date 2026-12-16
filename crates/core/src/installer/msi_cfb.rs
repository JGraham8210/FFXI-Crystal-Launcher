//! Pure-Rust Windows Installer (`.msi`) relational table reader backed by `cfb::CfbFile`.
//!
//! Reads Square Enix's `PlayOnlineViewer.msi` and `FINAL_FANTASY_XI.msi` directly (US/EU/JP):
//! directory trees, file-to-CAB mappings, `MsiFileHash` MD5 digests, embedded `#cab1.cab`,
//! and `Registry` / `Class` / `ProgId` / `TypeLib` / `Property` tables (2-byte and 3-byte
//! `0x8000` string pools plus 64 KiB+ string continuations).

use super::cfb::CfbFile;
use super::InstallerError;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

const MAX_MSI_TABLE_ROWS: usize = 250_000;

// ─── MSI Relational Table Reader ──────────────────────────────────────────────

#[derive(Debug, Clone)]
pub(crate) enum MsiVal {
    Str(Arc<str>),
    Int(Option<i32>),
}

impl MsiVal {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            Self::Int(_) => "",
        }
    }

    pub(crate) fn as_int(&self) -> Option<i32> {
        match self {
            Self::Int(v) => *v,
            Self::Str(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ColSpec {
    num: i32,
    ctype: u16,
}

/// Decoded MSI database supporting fast table reads and embedded CAB extraction.
pub(crate) struct MsiDatabase {
    cfb: CfbFile,
    str_bytes: usize,
    strings: Vec<Arc<str>>,
    columns: HashMap<String, Vec<ColSpec>>,
}

impl MsiDatabase {
    pub(crate) fn open(path: &Path) -> Result<Self, InstallerError> {
        Self::from_cfb(CfbFile::open(path)?)
    }

    /// Parse an MSI database directly from an in-memory buffer (zero disk staging).
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Result<Self, InstallerError> {
        Self::from_cfb(CfbFile::from_bytes(bytes)?)
    }

    fn from_cfb(mut cfb: CfbFile) -> Result<Self, InstallerError> {
        let sp = cfb.read_stream("!_StringPool")?;
        let sd = cfb.read_stream("!_StringData")?;
        let (str_bytes, strings) = parse_msi_string_pool(&sp, &sd)?;

        let col_raw = cfb.read_stream("!_Columns")?;
        let row_sz = str_bytes * 2 + 4;
        if row_sz == 0 || !col_raw.len().is_multiple_of(row_sz) {
            return Err(InstallerError::Extract("corrupt MSI _Columns table".into()));
        }
        let nrows = col_raw.len() / row_sz;
        if nrows > MAX_MSI_TABLE_ROWS {
            return Err(InstallerError::Extract(format!(
                "MSI _Columns table exceeds row limit ({nrows})"
            )));
        }
        let c0 = &col_raw[0..nrows * str_bytes];
        let c1 = &col_raw[nrows * str_bytes..nrows * str_bytes + nrows * 2];
        let c3 = &col_raw[nrows * str_bytes * 2 + nrows * 2..nrows * str_bytes * 2 + nrows * 4];

        let mut columns: HashMap<String, Vec<ColSpec>> = HashMap::new();
        for r in 0..nrows {
            let tid = read_str_idx(c0, r * str_bytes, str_bytes);
            let tname = strings
                .get(tid)
                .map(|s| s.as_ref().to_string())
                .unwrap_or_default();
            let num = u16::from_le_bytes([c1[r * 2], c1[r * 2 + 1]]) as i32 - 0x8000;
            let ctype = u16::from_le_bytes([c3[r * 2], c3[r * 2 + 1]]);
            columns.entry(tname).or_default().push(ColSpec { num, ctype });
        }
        for cols in columns.values_mut() {
            cols.sort_by_key(|c| c.num);
        }

        Ok(Self {
            cfb,
            str_bytes,
            strings,
            columns,
        })
    }

    /// Stream an embedded MSI cabinet directly into `on_chunk` without staging a `.cab` on disk.
    pub(crate) fn stream_embedded<F>(
        &mut self,
        stream_name: &str,
        on_chunk: F,
    ) -> Result<u64, InstallerError>
    where
        F: FnMut(&[u8]) -> Result<(), InstallerError>,
    {
        self.cfb.stream_into(stream_name, on_chunk)
    }

    pub(crate) fn read_table(&mut self, table: &str) -> Result<Vec<Vec<MsiVal>>, InstallerError> {
        let stream_name = format!("!{table}");
        if !self.cfb.has_stream(&stream_name) {
            return Ok(Vec::new());
        }
        let Some(cols) = self.columns.get(table).cloned() else {
            return Ok(Vec::new());
        };
        let raw = self.cfb.read_stream(&stream_name)?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }

        #[derive(Clone, Copy)]
        enum ColKind {
            Str,
            I2,
            I4,
        }
        let mut specs = Vec::with_capacity(cols.len());
        let mut row_sz = 0usize;
        for c in &cols {
            let (kind, width) = if (c.ctype & 0x0F00) == 0x0900 {
                (ColKind::I2, 2)
            } else if (c.ctype & 0x0800) != 0 {
                (ColKind::Str, self.str_bytes)
            } else {
                let w = (c.ctype & 0xFF) as usize;
                match w {
                    2 => (ColKind::I2, 2),
                    4 => (ColKind::I4, 4),
                    _ => {
                        return Err(InstallerError::Extract(format!(
                            "unsupported MSI column width {w} in table '{table}'"
                        )));
                    }
                }
            };
            specs.push((kind, width));
            row_sz += width;
        }
        if row_sz == 0 || !raw.len().is_multiple_of(row_sz) {
            return Err(InstallerError::Extract(format!(
                "corrupt MSI table '{table}' length {} (row_sz={row_sz})",
                raw.len()
            )));
        }
        let nrows = raw.len() / row_sz;
        if nrows > MAX_MSI_TABLE_ROWS {
            return Err(InstallerError::Extract(format!(
                "MSI table '{table}' exceeds row limit ({nrows})"
            )));
        }
        let empty_str: Arc<str> = Arc::from("");
        let mut rows: Vec<Vec<MsiVal>> = (0..nrows)
            .map(|_| Vec::with_capacity(specs.len()))
            .collect();
        let mut off = 0usize;
        for (kind, width) in specs {
            let chunk = &raw[off..off + nrows * width];
            off += nrows * width;
            for (r, row) in rows.iter_mut().enumerate() {
                let val = match kind {
                    ColKind::Str => {
                        let idx = read_str_idx(chunk, r * width, width);
                        MsiVal::Str(
                            self.strings
                                .get(idx)
                                .map(Arc::clone)
                                .unwrap_or_else(|| Arc::clone(&empty_str)),
                        )
                    }
                    ColKind::I2 => {
                        let v = u16::from_le_bytes([chunk[r * 2], chunk[r * 2 + 1]]);
                        MsiVal::Int((v != 0).then(|| i32::from(v) - 0x8000))
                    }
                    ColKind::I4 => {
                        let v = u32::from_le_bytes([
                            chunk[r * 4],
                            chunk[r * 4 + 1],
                            chunk[r * 4 + 2],
                            chunk[r * 4 + 3],
                        ]);
                        MsiVal::Int((v != 0).then(|| v.wrapping_sub(0x8000_0000) as i32))
                    }
                };
                row.push(val);
            }
        }
        Ok(rows)
    }
}

/// Parse MSI `_StringPool` + `_StringData` into `(str_bytes, strings)` (1-based indexing).
pub(super) fn parse_msi_string_pool(
    sp: &[u8],
    sd: &[u8],
) -> Result<(usize, Vec<Arc<str>>), InstallerError> {
    if sp.len() < 4 {
        return Err(InstallerError::Extract("truncated MSI _StringPool".into()));
    }
    let flags = u16::from_le_bytes([sp[2], sp[3]]);
    let str_bytes = if (flags & 0x8000) != 0 { 3 } else { 2 };

    let empty: Arc<str> = Arc::from("");
    let mut strings = Vec::with_capacity((sp.len() / 4 + 1).min(MAX_MSI_TABLE_ROWS));
    strings.push(Arc::clone(&empty));
    let mut pos = 0usize;
    let mut cur = 4usize;
    while cur + 4 <= sp.len() {
        let slen = u16::from_le_bytes([sp[cur], sp[cur + 1]]) as usize;
        let refs = u16::from_le_bytes([sp[cur + 2], sp[cur + 3]]);
        cur += 4;
        if slen == 0 && refs == 0 {
            strings.push(Arc::clone(&empty));
            continue;
        }
        let byte_len = if slen == 0 && refs > 0 {
            if cur + 4 > sp.len() {
                return Err(InstallerError::Extract("truncated MSI 64K+ string header".into()));
            }
            // Extended 64 KiB+ string consumes 1 string ID (NOT 2) even though its 32-bit length
            // occupies an extra 4 bytes in `_StringPool` (verified against live `FINAL_FANTASY_XI.msi`).
            let ext =
                u32::from_le_bytes([sp[cur], sp[cur + 1], sp[cur + 2], sp[cur + 3]]) as usize;
            cur += 4;
            ext
        } else {
            slen
        };
        let Some(end) = pos.checked_add(byte_len) else {
            return Err(InstallerError::Extract("MSI _StringData length overflow".into()));
        };
        if end > sd.len() {
            return Err(InstallerError::Extract("MSI _StringData out of bounds".into()));
        }
        strings.push(Arc::from(decode_cp1252(&sd[pos..end])));
        pos = end;
    }
    Ok((str_bytes, strings))
}

#[inline]
fn read_str_idx(buf: &[u8], off: usize, width: usize) -> usize {
    if width == 3 {
        (buf[off] as usize) | ((buf[off + 1] as usize) << 8) | ((buf[off + 2] as usize) << 16)
    } else {
        u16::from_le_bytes([buf[off], buf[off + 1]]) as usize
    }
}

/// Decode CP1252/Latin-1 MSI strings cleanly (preserves ASCII fast path + UTF-8 if already valid).
fn decode_cp1252(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

// ─── High-Level Parsed MSI Package Model ──────────────────────────────────────

#[derive(Debug, Clone)]
pub(crate) struct MsiFileRecord {
    /// Key inside the CAB archive (e.g. `fls...`).
    pub(crate) cab_key: String,
    /// Relative path under `INSTALLFOLDER` using `/` separators.
    pub(crate) rel_path: String,
    pub(crate) file_size: u64,
    /// Optional 16-byte MD5 digest from `MsiFileHash`.
    pub(crate) md5: Option<[u8; 16]>,
}

#[derive(Debug, Clone)]
pub(crate) struct MsiMediaRecord {
    pub(crate) last_sequence: i32,
    pub(crate) cabinet: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MsiRegRow {
    pub(crate) root: i32,
    pub(crate) key: String,
    pub(crate) name: String,
    pub(crate) value: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MsiClassRow {
    pub(crate) clsid: String,
    pub(crate) context: String,
    pub(crate) dll_rel_path: String,
    pub(crate) prog_id_default: String,
    pub(crate) description: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MsiProgIdRow {
    pub(crate) prog_id: String,
    pub(crate) prog_id_parent: String,
    pub(crate) clsid: String,
    pub(crate) description: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MsiTypeLibRow {
    pub(crate) lib_id: String,
    pub(crate) version: i32,
    pub(crate) description: String,
    pub(crate) dll_rel_path: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedMsiPackage {
    pub(crate) product_name: String,
    pub(crate) product_version: String,
    pub(crate) product_code: String,
    pub(crate) manufacturer: String,
    pub(crate) media: Vec<MsiMediaRecord>,
    pub(crate) files: Vec<MsiFileRecord>,
    pub(crate) registry: Vec<MsiRegRow>,
    pub(crate) classes: Vec<MsiClassRow>,
    pub(crate) prog_ids: Vec<MsiProgIdRow>,
    pub(crate) typelibs: Vec<MsiTypeLibRow>,
}

/// Extract the long target filename from an MSI `short|long[:source]` string.
fn msi_long_name(raw: &str) -> &str {
    let target = raw.split(':').next().unwrap_or(raw);
    target.rsplit('|').next().unwrap_or(target)
}

impl MsiDatabase {
    /// Parse all installation metadata needed to extract files and register the product.
    pub(crate) fn parse_package(&mut self) -> Result<ParsedMsiPackage, InstallerError> {
        let mut props = HashMap::<String, String>::new();
        for row in self.read_table("Property")? {
            if row.len() >= 2 {
                props.insert(row[0].as_str().to_string(), row[1].as_str().to_string());
            }
        }

        // Directory table: Directory -> (Parent, DefaultDir)
        let mut dir_map = HashMap::<String, (String, String)>::new();
        for row in self.read_table("Directory")? {
            if row.len() >= 3 {
                dir_map.insert(
                    row[0].as_str().to_string(),
                    (row[1].as_str().to_string(), row[2].as_str().to_string()),
                );
            }
        }

        // Resolve relative path beneath `INSTALLFOLDER` for each Directory ID.
        let mut resolved_dirs = HashMap::<String, Option<String>>::new();
        for dir_id in dir_map.keys() {
            let rel = resolve_dir_below_installfolder(dir_id, &dir_map);
            resolved_dirs.insert(dir_id.clone(), rel);
        }

        // Component table: Component -> (Directory_, KeyPath)
        let mut comp_dir = HashMap::<String, String>::new();
        let mut comp_keypath = HashMap::<String, String>::new();
        for row in self.read_table("Component")? {
            if row.len() >= 6 {
                let cid = row[0].as_str().to_string();
                comp_dir.insert(cid.clone(), row[2].as_str().to_string());
                comp_keypath.insert(cid, row[5].as_str().to_string());
            }
        }

        // MsiFileHash table: File_ -> [u8; 16] MD5
        let mut file_hashes = HashMap::<String, [u8; 16]>::new();
        for row in self.read_table("MsiFileHash")? {
            if row.len() >= 6
                && let (Some(h1), Some(h2), Some(h3), Some(h4)) = (
                    row[2].as_int(),
                    row[3].as_int(),
                    row[4].as_int(),
                    row[5].as_int(),
                )
            {
                let mut md5 = [0u8; 16];
                md5[0..4].copy_from_slice(&h1.to_le_bytes());
                md5[4..8].copy_from_slice(&h2.to_le_bytes());
                md5[8..12].copy_from_slice(&h3.to_le_bytes());
                md5[12..16].copy_from_slice(&h4.to_le_bytes());
                file_hashes.insert(row[0].as_str().to_string(), md5);
            }
        }

        // File table: (File, Component_, FileName, FileSize, Version, Language, Attributes, Sequence)
        let mut files = Vec::new();
        let mut file_id_to_rel = HashMap::<String, String>::new();
        for row in self.read_table("File")? {
            if row.len() < 8 {
                continue;
            }
            let cab_key = row[0].as_str().to_string();
            let comp_id = row[1].as_str();
            let fname = msi_long_name(row[2].as_str());
            let file_size = row[3].as_int().unwrap_or(0).max(0) as u64;
            let Some(dir_id) = comp_dir.get(comp_id) else {
                continue;
            };
            let Some(Some(dir_rel)) = resolved_dirs.get(dir_id) else {
                continue;
            };
            let rel_path = if dir_rel.is_empty() {
                fname.to_string()
            } else {
                format!("{dir_rel}/{fname}")
            };
            file_id_to_rel.insert(cab_key.clone(), rel_path.clone());
            let md5 = file_hashes
                .get(&cab_key)
                .copied()
                .filter(|m| file_size > 0 || *m != [0u8; 16]);
            files.push(MsiFileRecord {
                cab_key,
                rel_path,
                file_size,
                md5,
            });
        }

        // Media table: (DiskId, LastSequence, DiskPrompt, Cabinet, VolumeLabel, Source)
        let mut media = Vec::new();
        for row in self.read_table("Media")? {
            if row.len() >= 4 {
                let last_sequence = row[1].as_int().unwrap_or(0);
                let cabinet = row[3].as_str().to_string();
                if !cabinet.is_empty() {
                    media.push(MsiMediaRecord {
                        last_sequence,
                        cabinet,
                    });
                }
            }
        }
        media.sort_by_key(|m| m.last_sequence);

        // Registry table: (Registry, Root, Key, Name, Value, Component_)
        let mut registry = Vec::new();
        for row in self.read_table("Registry")? {
            if row.len() >= 5 {
                registry.push(MsiRegRow {
                    root: row[1].as_int().unwrap_or(2),
                    key: row[2].as_str().to_string(),
                    name: row[3].as_str().to_string(),
                    value: row[4].as_str().to_string(),
                });
            }
        }

        // Class table: (CLSID, Context, Component_, ProgId_Default, Description, ...)
        let mut classes = Vec::new();
        for row in self.read_table("Class")? {
            if row.len() >= 5 {
                let comp_id = row[2].as_str();
                if let Some(kp) = comp_keypath.get(comp_id)
                    && let Some(dll_rel_path) = file_id_to_rel.get(kp)
                {
                    classes.push(MsiClassRow {
                        clsid: row[0].as_str().to_string(),
                        context: row[1].as_str().to_string(),
                        dll_rel_path: dll_rel_path.clone(),
                        prog_id_default: row[3].as_str().to_string(),
                        description: row[4].as_str().to_string(),
                    });
                }
            }
        }

        // ProgId table: (ProgId, ProgId_Parent, Class_, Description, ...)
        let mut prog_ids = Vec::new();
        for row in self.read_table("ProgId")? {
            if row.len() >= 4 {
                prog_ids.push(MsiProgIdRow {
                    prog_id: row[0].as_str().to_string(),
                    prog_id_parent: row[1].as_str().to_string(),
                    clsid: row[2].as_str().to_string(),
                    description: row[3].as_str().to_string(),
                });
            }
        }

        // TypeLib table: (LibID, Language, Component_, Version, Description, Directory_, ...)
        let mut typelibs = Vec::new();
        for row in self.read_table("TypeLib")? {
            if row.len() >= 5 {
                let comp_id = row[2].as_str();
                if let Some(kp) = comp_keypath.get(comp_id)
                    && let Some(dll_rel_path) = file_id_to_rel.get(kp)
                {
                    typelibs.push(MsiTypeLibRow {
                        lib_id: row[0].as_str().to_string(),
                        version: row[3].as_int().unwrap_or(0x1_0000),
                        description: row[4].as_str().to_string(),
                        dll_rel_path: dll_rel_path.clone(),
                    });
                }
            }
        }

        Ok(ParsedMsiPackage {
            product_name: props.get("ProductName").cloned().unwrap_or_default(),
            product_version: props.get("ProductVersion").cloned().unwrap_or_default(),
            product_code: props.get("ProductCode").cloned().unwrap_or_default(),
            manufacturer: props.get("Manufacturer").cloned().unwrap_or_default(),
            media,
            files,
            registry,
            classes,
            prog_ids,
            typelibs,
        })
    }
}

fn resolve_dir_below_installfolder(
    dir_id: &str,
    dir_map: &HashMap<String, (String, String)>,
) -> Option<String> {
    let mut parts = Vec::<String>::new();
    let mut cur = dir_id;
    for _ in 0..64 {
        if cur.eq_ignore_ascii_case("INSTALLFOLDER") {
            parts.reverse();
            return Some(parts.join("/"));
        }
        let (parent, default_dir) = dir_map.get(cur)?;
        let seg = msi_long_name(default_dir);
        if !seg.is_empty() && seg != "." && !seg.eq_ignore_ascii_case("SourceDir") {
            parts.push(seg.to_string());
        }
        if parent.is_empty() || parent == cur {
            return None;
        }
        cur = parent.as_str();
    }
    None
}
