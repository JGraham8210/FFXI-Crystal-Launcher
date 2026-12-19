//! Comment-preserving XML helpers and bounded file I/O for Windower 4 & Ashita v4 configs.

use super::sanitize_meta_text;
use crate::util::{is_real_file, reject_if_symlink, write_private_atomic};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub(super) struct TagSpan {
    pub open_start: usize,
    pub header_end: usize,
    pub inner_end: usize,
    pub close_end: usize,
    pub self_closing: bool,
}

const MAX_ORIG_BACKUP_BYTES: u64 = 4 * 1024 * 1024;

pub(super) fn ensure_one_time_orig_backup(target: &Path) -> Result<(), String> {
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("config");
    reject_if_symlink(target).map_err(|_| format!("Refused symbolic link for {fname}."))?;
    if !is_real_file(target) {
        return Ok(());
    }
    let orig_name = format!("{fname}.crystal-orig");
    let orig = target.with_file_name(&orig_name);
    reject_if_symlink(&orig).map_err(|_| format!("Refused symbolic link for {orig_name}."))?;
    if fs::symlink_metadata(&orig).is_err() {
        let mut bytes = Vec::new();
        File::open(target)
            .and_then(|f| f.take(MAX_ORIG_BACKUP_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("Read {fname} failed: {e}"))?;
        if bytes.len() as u64 > MAX_ORIG_BACKUP_BYTES {
            return Err(format!(
                "Refused backup for {fname}: file exceeds 4 MiB safety limit."
            ));
        }
        write_private_atomic(&orig, &bytes)
            .map_err(|e| format!("Backup {orig_name} failed: {e}"))?;
    }
    Ok(())
}

pub(super) fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    if !is_real_file(path) {
        return None;
    }
    let mut raw = Vec::new();
    File::open(path).ok()?.take(max_bytes + 1).read_to_end(&mut raw).ok()?;
    (raw.len() as u64 <= max_bytes && !raw.contains(&0)).then(|| String::from_utf8(raw).ok())?
}

/// Strip all `<!-- ... -->` XML comments from `xml`.
pub fn strip_xml_comments(xml: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(xml.len()), xml);
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let Some(end) = after.find("-->") else { return out };
        rest = &after[end + 3..];
    }
    out.push_str(rest);
    out
}

pub(crate) fn decode_xml_entities(raw: &str) -> String {
    sanitize_meta_text(&crate::news::decode_xml_entities(raw))
}

pub(super) fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
}

/// Locate the next uncommented `<tag ...>...</tag>` or `<tag ... />` span starting at `from`.
pub(super) fn find_uncommented_tag(xml: &str, from: usize, tag: &str) -> Option<TagSpan> {
    let (bytes, tb) = (xml.as_bytes(), tag.as_bytes());
    let mut i = from;
    while i < bytes.len() {
        if bytes.get(i..i + 4) == Some(b"<!--") {
            i += 7 + xml[i + 4..].find("-->")?;
            continue;
        }
        if bytes[i] == b'<'
            && bytes.get(i + 1..i + 1 + tb.len()).is_some_and(|s| s.eq_ignore_ascii_case(tb))
            && matches!(bytes.get(i + 1 + tb.len()), Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
        {
            let gt = i + xml[i..].find('>')?;
            let header_end = gt + 1;
            if xml[i..gt].trim_end().ends_with('/') {
                return Some(TagSpan {
                    open_start: i,
                    header_end,
                    inner_end: header_end,
                    close_end: header_end,
                    self_closing: true,
                });
            }
            let mut j = header_end;
            while j < bytes.len() {
                if bytes.get(j..j + 4) == Some(b"<!--") {
                    j += 7 + xml[j + 4..].find("-->")?;
                    continue;
                }
                if bytes.get(j..j + 2) == Some(b"</")
                    && bytes.get(j + 2..j + 2 + tb.len()).is_some_and(|s| s.eq_ignore_ascii_case(tb))
                {
                    let tail = j + 2 + tb.len();
                    let close_gt = xml[tail..].find('>')?;
                    if xml[tail..tail + close_gt].bytes().all(|b| b.is_ascii_whitespace()) {
                        return Some(TagSpan {
                            open_start: i,
                            header_end,
                            inner_end: j,
                            close_end: tail + close_gt + 1,
                            self_closing: false,
                        });
                    }
                }
                j += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

pub(super) fn extract_tag_value(xml: &str, tag: &str) -> Option<String> {
    let sp = find_uncommented_tag(xml, 0, tag)?;
    (!sp.self_closing).then(|| xml[sp.header_end..sp.inner_end].trim().to_string())
}

pub(super) fn extract_all_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), 0usize);
    while let Some(sp) = find_uncommented_tag(xml, cur, tag) {
        if !sp.self_closing {
            let v = xml[sp.header_end..sp.inner_end].trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
        cur = sp.close_end;
    }
    out
}

pub(super) fn extract_attr_value<'a>(header: &'a str, attr: &str) -> Option<&'a str> {
    let (start, end) = find_attr_value_span(header, attr)?;
    Some(&header[start..end])
}

fn find_attr_value_span(header: &str, attr: &str) -> Option<(usize, usize)> {
    let (lower, mut cur) = (header.to_ascii_lowercase(), 0usize);
    let attr_lower = attr.to_ascii_lowercase();
    while let Some(rel) = lower[cur..].find(&attr_lower) {
        let pos = cur + rel;
        let before_ok = pos == 0 || header.as_bytes()[pos - 1].is_ascii_whitespace();
        let after_start = pos + attr_lower.len();
        let after = header[after_start..].trim_start();
        if before_ok
            && let Some(after_eq) = after.strip_prefix('=')
            && let Some(q) = after_eq.trim_start().chars().next()
            && (q == '"' || q == '\'')
        {
            let trimmed_eq = after_eq.trim_start();
            let val_start = header.len() - trimmed_eq.len() + 1;
            if let Some(end_rel) = header[val_start..].find(q) {
                return Some((val_start, val_start + end_rel));
            }
        }
        cur = after_start;
    }
    None
}

pub(super) fn replace_attr_value(header: &str, attr: &str, new_val_escaped: &str) -> Option<String> {
    let (start, end) = find_attr_value_span(header, attr)?;
    Some(format!(
        "{}{}{}",
        &header[..start],
        new_val_escaped,
        &header[end..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TestDir;

    #[test]
    fn ensure_one_time_orig_backup_caps_read_at_4_mib() {
        let tmp = TestDir::new("xml-backup-cap");
        let small = tmp.join("settings.xml");
        fs::write(&small, b"<settings />").unwrap();
        ensure_one_time_orig_backup(&small).unwrap();
        assert_eq!(
            fs::read(tmp.join("settings.xml.crystal-orig")).unwrap(),
            b"<settings />"
        );

        let huge = tmp.join("huge.xml");
        fs::write(&huge, vec![b'x'; (MAX_ORIG_BACKUP_BYTES as usize) + 1]).unwrap();
        let err = ensure_one_time_orig_backup(&huge).unwrap_err();
        assert!(err.contains("4 MiB"), "unexpected error: {err}");
        assert!(!tmp.join("huge.xml.crystal-orig").exists());
    }
}
