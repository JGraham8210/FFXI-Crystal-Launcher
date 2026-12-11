//! Hardened ZIP Central Directory pre-scanner (symlink, traversal, overlap, and bomb checks).

use super::tools_pe::read_le_u64;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path};

pub(super) const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
pub(super) const ZIP_CDFH_SIG: u32 = 0x0201_4b50;
pub(super) const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const MAX_ZIP_ENTRIES: u64 = 65_535;
const MAX_ZIP_CD_BYTES: u64 = 64 * 1024 * 1024;
const UNIX_S_IFMT: u32 = 0o170_000;
const UNIX_S_IFLNK: u32 = 0o120_000;
const UNIX_S_IFREG: u32 = 0o100_000;
const UNIX_S_IFDIR: u32 = 0o040_000;
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

fn validate_zip_entry_name(raw_name: &[u8]) -> io::Result<&str> {
    if raw_name.is_empty() || raw_name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive contains an empty or NUL entry path",
        ));
    }
    let name = std::str::from_utf8(raw_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive contains a non-UTF-8 entry path",
        )
    })?;
    if name.chars().any(|c| (c as u32) < 0x20)
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains(':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive contains unsafe entry path '{name}'"),
        ));
    }
    let normalized = name.replace('\\', "/");
    let mut saw_normal = false;
    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains path traversal '{name}'"),
            ));
        }
    }
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("ZIP archive contains non-relative path '{name}'"),
                ));
            }
        }
    }
    if !saw_normal {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive entry '{name}' has no normal path component"),
        ));
    }
    Ok(name)
}

/// Inspect ZIP extra fields for Info-ZIP Unicode Path (`0x7075`) overrides and validate every
/// embedded path through `validate_zip_entry_name`.
fn validate_zip_extra_unicode_paths(extra: &[u8]) -> io::Result<()> {
    const INFOZIP_UNICODE_PATH_TAG: u16 = 0x7075;
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + len > extra.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ZIP extra field",
            ));
        }
        if tag == INFOZIP_UNICODE_PATH_TAG {
            if len < 5 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated Info-ZIP Unicode Path (0x7075) extra field",
                ));
            }
            let unicode_name = &extra[pos + 5..pos + len];
            let _ = validate_zip_entry_name(unicode_name)?;
        }
        pos += len;
    }
    Ok(())
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
) -> io::Result<(Option<u64>, Option<u64>, Option<u64>)> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + len > extra.len() {
            break;
        }
        if tag == 0x0001 {
            let field = &extra[pos..pos + len];
            let mut fpos = 0usize;
            let uncomp = if need_uncomp {
                let v = read_le_u64(field, fpos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated Zip64 uncompressed size")
                })?;
                fpos += 8;
                Some(v)
            } else {
                None
            };
            let comp = if need_comp {
                let v = read_le_u64(field, fpos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated Zip64 compressed size")
                })?;
                fpos += 8;
                Some(v)
            } else {
                None
            };
            let offset = if need_offset {
                let v = read_le_u64(field, fpos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated Zip64 header offset")
                })?;
                Some(v)
            } else {
                None
            };
            return Ok((uncomp, comp, offset));
        }
        pos += len;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing required Zip64 extra field",
    ))
}

/// Pure-Rust ZIP Central Directory + Local File Header safety pre-scanner.
pub fn check_zip_archive_safe(zip_path: &Path, max_total_uncompressed: u64) -> io::Result<()> {
    let meta = fs::symlink_metadata(zip_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ZIP archive path must be a regular file (not a symlink)",
        ));
    }
    let file_len = meta.len();
    if file_len < 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is too small to be a valid ZIP archive",
        ));
    }

    let mut file = File::open(zip_path)?;
    let tail_len = file_len.min(22 + 65_535 + 20) as usize;
    let tail_start = file_len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    read_exact_at(&mut file, tail_start, &mut tail)?;

    let mut eocd_rel: Option<usize> = None;
    for i in (0..=tail_len - 22).rev() {
        let sig = u32::from_le_bytes([tail[i], tail[i + 1], tail[i + 2], tail[i + 3]]);
        if sig == ZIP_EOCD_SIG {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail_len {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let Some(eocd_idx) = eocd_rel else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP End of Central Directory record not found",
        ));
    };

    let eocd = &tail[eocd_idx..eocd_idx + 22];
    let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
    let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
    if (disk_num != 0 && disk_num != 0xFFFF) || (cd_disk != 0 && cd_disk != 0xFFFF) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multi-disk ZIP archives are not supported",
        ));
    }
    let entries_disk_16 = u16::from_le_bytes([eocd[8], eocd[9]]);
    let total_entries_16 = u16::from_le_bytes([eocd[10], eocd[11]]);
    let cd_size_32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]);
    let cd_offset_32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]);
    if entries_disk_16 != total_entries_16 && entries_disk_16 != 0xFFFF && total_entries_16 != 0xFFFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent ZIP Central Directory entry count",
        ));
    }

    let eocd_abs = tail_start + eocd_idx as u64;
    let needs_zip64 = total_entries_16 == 0xFFFF
        || cd_size_32 == 0xFFFF_FFFF
        || cd_offset_32 == 0xFFFF_FFFF;

    let (total_entries, cd_size, cd_offset, cd_end_limit) = if eocd_abs >= 20 {
        let mut loc = [0u8; 20];
        read_exact_at(&mut file, eocd_abs - 20, &mut loc)?;
        if u32::from_le_bytes([loc[0], loc[1], loc[2], loc[3]]) == ZIP64_LOCATOR_SIG {
            let z64_disk = u32::from_le_bytes([loc[4], loc[5], loc[6], loc[7]]);
            let z64_offset = read_le_u64(&loc, 8).unwrap_or(u64::MAX);
            let total_disks = u32::from_le_bytes([loc[16], loc[17], loc[18], loc[19]]);
            if z64_disk != 0 || total_disks > 1 || z64_offset.saturating_add(56) > eocd_abs - 20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Zip64 EOCD locator",
                ));
            }
            let mut z64 = [0u8; 56];
            read_exact_at(&mut file, z64_offset, &mut z64)?;
            if u32::from_le_bytes([z64[0], z64[1], z64[2], z64[3]]) != ZIP64_EOCD_SIG {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Zip64 EOCD signature",
                ));
            }
            let d_num = u32::from_le_bytes([z64[16], z64[17], z64[18], z64[19]]);
            let cd_d = u32::from_le_bytes([z64[20], z64[21], z64[22], z64[23]]);
            let entries_d = read_le_u64(&z64, 24).unwrap_or(0);
            let entries_tot = read_le_u64(&z64, 32).unwrap_or(0);
            let size = read_le_u64(&z64, 40).unwrap_or(0);
            let offset = read_le_u64(&z64, 48).unwrap_or(0);
            if d_num != 0 || cd_d != 0 || entries_d != entries_tot {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multi-disk Zip64 archives are not supported",
                ));
            }
            (entries_tot, size, offset, z64_offset)
        } else if needs_zip64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP archive requires Zip64 EOCD but locator is missing",
            ));
        } else {
            (
                u64::from(total_entries_16),
                u64::from(cd_size_32),
                u64::from(cd_offset_32),
                eocd_abs,
            )
        }
    } else if needs_zip64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP archive requires Zip64 EOCD",
        ));
    } else {
        (
            u64::from(total_entries_16),
            u64::from(cd_size_32),
            u64::from(cd_offset_32),
            eocd_abs,
        )
    };

    if total_entries > MAX_ZIP_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ZIP archive exceeds maximum entry count ({total_entries} > {MAX_ZIP_ENTRIES})"),
        ));
    }
    if cd_size > MAX_ZIP_CD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory exceeds safety limit",
        ));
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory offset overflow",
        ));
    };
    if cd_end > cd_end_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory overlaps EOCD or exceeds file bounds",
        ));
    }

    let mut cd = vec![0u8; cd_size as usize];
    read_exact_at(&mut file, cd_offset, &mut cd)?;

    let mut pos = 0usize;
    let mut parsed_entries = 0u64;
    let mut total_uncompressed = 0u64;
    let mut lfh_buf = [0u8; 30];
    let mut lfh_name_buf = Vec::new();
    let mut lfh_extra_buf = Vec::new();
    let mut entry_spans: Vec<(u64, u64)> = Vec::with_capacity(total_entries.min(4096) as usize);

    while pos < cd.len() {
        if pos + 46 > cd.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ZIP Central Directory header",
            ));
        }
        let sig = u32::from_le_bytes([cd[pos], cd[pos + 1], cd[pos + 2], cd[pos + 3]]);
        if sig != ZIP_CDFH_SIG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt ZIP Central Directory signature",
            ));
        }

        let version_made_by = u16::from_le_bytes([cd[pos + 4], cd[pos + 5]]);
        let host_os = (version_made_by >> 8) as u8;
        let comp_32 = u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]);
        let uncomp_32 =
            u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]);
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let external_attrs =
            u32::from_le_bytes([cd[pos + 38], cd[pos + 39], cd[pos + 40], cd[pos + 41]]);
        let lfh_off_32 =
            u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]);

        let entry_end = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ZIP header size overflow"))?;
        if entry_end > cd.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Central Directory entry extends past directory bounds",
            ));
        }

        let raw_name = &cd[pos + 46..pos + 46 + name_len];
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let entry_name = validate_zip_entry_name(raw_name)?;
        validate_zip_extra_unicode_paths(extra)?;

        let unix_mode = (external_attrs >> 16) & UNIX_S_IFMT;
        if unix_mode == UNIX_S_IFLNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains forbidden symlink entry '{entry_name}'"),
            ));
        }
        if matches!(host_os, 3 | 19)
            && unix_mode != 0
            && unix_mode != UNIX_S_IFREG
            && unix_mode != UNIX_S_IFDIR
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains non-regular special file '{entry_name}'"),
            ));
        }
        if matches!(host_os, 0 | 10 | 11)
            && (external_attrs & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ZIP archive contains Windows reparse point '{entry_name}'"),
            ));
        }

        let need_u = uncomp_32 == 0xFFFF_FFFF;
        let need_c = comp_32 == 0xFFFF_FFFF;
        let need_o = lfh_off_32 == 0xFFFF_FFFF;
        let (mut uncomp_size, mut comp_size, lfh_offset) = if need_u || need_c || need_o {
            let (u64_v, c64_v, o64_v) = parse_zip64_extra(extra, need_u, need_c, need_o)?;
            (
                u64_v.unwrap_or(u64::from(uncomp_32)),
                c64_v.unwrap_or(u64::from(comp_32)),
                o64_v.unwrap_or(u64::from(lfh_off_32)),
            )
        } else {
            (
                u64::from(uncomp_32),
                u64::from(comp_32),
                u64::from(lfh_off_32),
            )
        };

        let Some(lfh_hdr_end) = lfh_offset.checked_add(30) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header offset overflow",
            ));
        };
        if lfh_hdr_end > cd_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header overlaps Central Directory",
            ));
        }
        read_exact_at(&mut file, lfh_offset, &mut lfh_buf)?;
        if u32::from_le_bytes([lfh_buf[0], lfh_buf[1], lfh_buf[2], lfh_buf[3]]) != ZIP_LFH_SIG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt ZIP Local File Header signature",
            ));
        }
        let lfh_comp_32 =
            u32::from_le_bytes([lfh_buf[18], lfh_buf[19], lfh_buf[20], lfh_buf[21]]);
        let lfh_uncomp_32 =
            u32::from_le_bytes([lfh_buf[22], lfh_buf[23], lfh_buf[24], lfh_buf[25]]);
        let lfh_name_len = u16::from_le_bytes([lfh_buf[26], lfh_buf[27]]) as usize;
        let lfh_extra_len = u16::from_le_bytes([lfh_buf[28], lfh_buf[29]]) as usize;
        let Some(lfh_extra_start) = lfh_hdr_end.checked_add(lfh_name_len as u64) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header filename offset overflow",
            ));
        };
        let Some(lfh_data_start) = lfh_extra_start.checked_add(lfh_extra_len as u64) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header extra field offset overflow",
            ));
        };
        if lfh_data_start > cd_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header exceeds Central Directory bounds",
            ));
        }
        lfh_name_buf.resize(lfh_name_len, 0);
        read_exact_at(&mut file, lfh_hdr_end, &mut lfh_name_buf)?;
        let _ = validate_zip_entry_name(&lfh_name_buf)?;
        if lfh_name_buf.as_slice() != raw_name {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP Local File Header filename does not match Central Directory",
            ));
        }
        lfh_extra_buf.resize(lfh_extra_len, 0);
        if lfh_extra_len > 0 {
            read_exact_at(&mut file, lfh_extra_start, &mut lfh_extra_buf)?;
            validate_zip_extra_unicode_paths(&lfh_extra_buf)?;
        }
        if lfh_uncomp_32 == 0xFFFF_FFFF || lfh_comp_32 == 0xFFFF_FFFF {
            let (lfh_u64, lfh_c64, _) = parse_zip64_extra(&lfh_extra_buf, true, true, false)
                .or_else(|_| {
                    parse_zip64_extra(
                        &lfh_extra_buf,
                        lfh_uncomp_32 == 0xFFFF_FFFF,
                        lfh_comp_32 == 0xFFFF_FFFF,
                        false,
                    )
                })?;
            if let Some(u) = lfh_u64
                && u > uncomp_size
            {
                uncomp_size = u;
            }
            if let Some(c) = lfh_c64
                && c > comp_size
            {
                comp_size = c;
            }
        } else {
            if u64::from(lfh_uncomp_32) > uncomp_size {
                uncomp_size = u64::from(lfh_uncomp_32);
            }
            if u64::from(lfh_comp_32) > comp_size {
                comp_size = u64::from(lfh_comp_32);
            }
        }

        let Some(entry_data_end) = lfh_data_start.checked_add(comp_size) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP entry compressed size overflow",
            ));
        };
        if entry_data_end > cd_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP entry compressed payload overlaps Central Directory",
            ));
        }
        entry_spans.push((lfh_offset, entry_data_end));

        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        if uncomp_size > max_total_uncompressed || total_uncompressed > max_total_uncompressed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ZIP archive uncompressed size ({total_uncompressed} B) exceeds safety limit ({max_total_uncompressed} B)"
                ),
            ));
        }

        parsed_entries += 1;
        pos = entry_end;
    }

    if parsed_entries != total_entries {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZIP Central Directory entry count mismatch",
        ));
    }
    entry_spans.sort_unstable_by_key(|&(start, end)| (start, end));
    for pair in entry_spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP archive contains overlapping entry ranges",
            ));
        }
    }
    Ok(())
}

