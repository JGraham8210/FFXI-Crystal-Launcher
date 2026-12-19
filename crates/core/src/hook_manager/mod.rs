//! In-launcher Windower 4 & Ashita v4 Addon, Plugin & Profile Manager.

mod ashita;
mod github;
mod github_inspect;
#[cfg(test)]
mod github_tests;
#[cfg(test)]
mod tests;
mod windower;
mod windower_scripts;
mod xml;

pub use ashita::*;
pub use github::*;
pub use github_inspect::*;
pub use windower::*;
pub use windower_scripts::*;
pub use xml::strip_xml_comments;

use crate::util::{canonicalize_with_tail_no_symlink, is_real_file, join_case_insensitive};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const LUA_META_MAX_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HookManagerTool { Windower4, Ashita4 }

impl HookManagerTool {
    pub const fn label(self) -> &'static str {
        match self { Self::Windower4 => "Windower 4", Self::Ashita4 => "Ashita v4" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HookItemKind { Plugin, Addon, PolPlugin }

impl HookItemKind {
    pub const fn label(self) -> &'static str {
        match self { Self::Plugin => "Plugin", Self::Addon => "Addon", Self::PolPlugin => "POL Plugin" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookItemSource { Official, Custom, Required }

impl HookItemSource {
    pub const fn label(self) -> &'static str {
        match self { Self::Official => "Official", Self::Custom => "Custom", Self::Required => "Required" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookGithubTracking {
    pub repo_slug: String,
    pub subpath: String,
    pub installed_sha: String,
    pub update_available_sha: Option<String>,
    pub compare_url: Option<String>,
    pub capabilities: Vec<CapabilityFlag>,
    pub new_capabilities_warning: Vec<CapabilityFlag>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookManagedItem {
    pub id: String,
    pub name: String,
    pub kind: HookItemKind,
    pub source: HookItemSource,
    pub installed: bool,
    pub enabled: bool,
    pub via_init_txt: bool,
    /// 1-based load order in Windower `<autoload>` or Ashita main startup script / boot INI (`None` if not enabled there).
    pub autoload_order: Option<usize>,
    /// 1-based load order in Windower `scripts/init.txt` (or `<initcommand>`/`exec`) or Ashita `/exec` sub-scripts.
    pub init_txt_order: Option<usize>,
    pub version: String,
    pub author: String,
    pub description: String,
    pub has_data_dir: bool,
    pub url: Option<String>,
    pub github: Option<HookGithubTracking>,
}

/// Parsed display-override fields of a Windower 4 `<profile>` for cached conflict diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowerProfileDisplay {
    pub name: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub window_mode: Option<String>,
    pub ui_scale: f32,
    pub ui_width: Option<u32>,
    pub ui_height: Option<u32>,
}

impl Default for WindowerProfileDisplay {
    fn default() -> Self {
        Self {
            name: String::new(),
            width: None,
            height: None,
            window_mode: None,
            ui_scale: 1.0,
            ui_width: None,
            ui_height: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WindowerProfileSummary {
    pub name: String,
    pub console_key: String,
    pub ui_scale: f32,
    pub always_enable_gamepad: bool,
    pub allow_win_key: bool,
}

impl Default for WindowerProfileSummary {
    fn default() -> Self {
        Self { name: String::new(), console_key: "Insert".into(), ui_scale: 1.0, always_enable_gamepad: false, allow_win_key: false }
    }
}

impl WindowerProfileSummary {
    pub fn is_default(&self) -> bool { self.name.trim().is_empty() }
}

#[derive(Debug, Clone, Default)]
pub struct HookManagerInventory {
    pub windower_detected: bool,
    pub windower_items: Vec<HookManagedItem>,
    pub windower_profiles: Vec<WindowerProfileSummary>,
    pub windower_catalog_loaded: bool,
    pub windower_catalog_busy: bool,
    pub windower_init_txt_count: usize,
    pub windower_overlap_count: usize,
    pub ashita_detected: bool,
    pub ashita_boot_inis: Vec<String>,
    pub ashita_selected_ini: String,
    pub ashita_script_name: String,
    pub ashita_items: Vec<HookManagedItem>,
    pub ashita_addons_plugin_enabled: bool,
    pub busy_item: Option<(HookManagerTool, HookItemKind, String)>,
    pub status_notice: Option<(bool, String)>,
    pub github_inspect_busy: bool,
    pub github_inspect_result: Option<Result<GithubInspectReport, String>>,
    pub github_check_busy: bool,
    pub github_batch_busy: bool,
    pub github_updates_available: usize,
    pub github_tracked_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LuaAddonMeta {
    pub name: String,
    pub author: String,
    pub version: String,
    pub description: String,
    pub url: Option<String>,
}

pub(super) fn order_of(list: &[String], id: &str) -> Option<usize> {
    list.iter().position(|x| x == id).map(|pos| pos + 1)
}

/// Extract the first whitespace-delimited argument from a script command tail, honoring
/// single- or double-quoted segments. Unquoted characters in `stop_comments` (e.g. `#`, `;`)
/// end scanning immediately.
pub(super) fn first_script_arg(rest: &str, stop_comments: &[char]) -> Option<String> {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    for ch in rest.trim_start().chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                out.push(ch);
            }
            continue;
        }
        if stop_comments.contains(&ch) {
            break;
        }
        if ch.is_ascii_whitespace() {
            if !out.is_empty() {
                break;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        out.push(ch);
    }
    (!out.is_empty()).then_some(out)
}

/// Resolve a relative Windower or Ashita `exec` script target strictly confined within
/// `scripts_dir` / `canon_scripts` (blocking absolute paths, drive letters, `..` traversal,
/// and symlink escapes, while matching path segments case-insensitively and falling back to
/// `<target>.txt`).
pub(super) fn resolve_confined_script(
    scripts_dir: &Path,
    canon_scripts: &Path,
    raw_rel: &str,
) -> Option<PathBuf> {
    let trimmed = raw_rel.trim().trim_matches(['"', '\'']).trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains([':', '\0'])
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    if norm.starts_with('/') {
        return None;
    }
    let try_walk = |rel: &str| -> Option<PathBuf> {
        let mut cur = scripts_dir.to_path_buf();
        let mut saw_comp = false;
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            if !matches!(Path::new(seg).components().next(), Some(Component::Normal(_))) {
                return None;
            }
            saw_comp = true;
            cur = join_case_insensitive(&cur, OsStr::new(seg));
        }
        if !saw_comp || !is_real_file(&cur) {
            return None;
        }
        let canon = canonicalize_with_tail_no_symlink(&cur).ok()?;
        canon.starts_with(canon_scripts).then_some(canon)
    };
    try_walk(&norm).or_else(|| {
        (!norm.to_ascii_lowercase().ends_with(".txt"))
            .then(|| try_walk(&format!("{norm}.txt")))
            .flatten()
    })
}

pub(crate) fn is_reserved_windows_device_stem(name: &str) -> bool {
    matches!(
        name.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

pub(crate) fn strip_dll_suffix_ci(token: &str) -> &str {
    if token.len() > 4 && token.as_bytes()[token.len() - 4..].eq_ignore_ascii_case(b".dll") {
        &token[..token.len() - 4]
    } else {
        token
    }
}

pub fn is_safe_hook_item_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name.starts_with(['.', '-']) || name.ends_with('.') || name.contains("..")
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    !is_reserved_windows_device_stem(name)
}

pub(crate) fn is_safe_http_url(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 512 || s.bytes().any(|b| b <= 0x20 || b == 0x7f) { return false; }
    let rest = if s.len() > 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"https://") { &s[8..] }
    else if s.len() > 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"http://") { &s[7..] }
    else { return false; };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && host.contains('.') && !host.contains(['@', '\\'])
}

/// Safely extract `_addon.*` (Windower) and `addon.*` (Ashita) metadata from plain-text Lua source
/// (scanning only the first 16 KiB with zero Lua execution).
pub fn parse_lua_addon_meta(src: &str) -> LuaAddonMeta {
    let mut limit = src.len().min(LUA_META_MAX_BYTES);
    while limit > 0 && !src.is_char_boundary(limit) { limit -= 1; }
    let text = &src[..limit];
    let bytes = text.as_bytes();
    let mut meta = LuaAddonMeta::default();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b';' { i += 1; continue; }
        if bytes.get(i..i + 2) == Some(b"--") {
            if let Some((eqs, body)) = match_long_bracket(bytes, i + 2) {
                i = skip_long_bracket(bytes, body, eqs).1;
            } else {
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            i = parse_quoted_lua_str(text, i).map_or(i + 1, |(_, n)| n);
            continue;
        }
        if let Some((eqs, body)) = match_long_bracket(bytes, i) {
            i = skip_long_bracket(bytes, body, eqs).1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            if matches!(&text[start..i], "_addon" | "addon") {
                if let Some((field, val, next_i)) = parse_lua_field_assignment(text, i) {
                    apply_meta_field(&mut meta, &field, val);
                    i = next_i;
                } else if let Some(next_i) = parse_lua_table_meta(text, i, &mut meta) {
                    i = next_i;
                }
            }
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    meta
}

pub(crate) fn read_lua_addon_meta_file(path: &Path) -> LuaAddonMeta {
    if !is_real_file(path) { return LuaAddonMeta::default(); }
    let mut buf = Vec::with_capacity(4096);
    let Ok(f) = File::open(path) else { return LuaAddonMeta::default(); };
    if f.take(LUA_META_MAX_BYTES as u64).read_to_end(&mut buf).is_err() { return LuaAddonMeta::default(); }
    match std::str::from_utf8(&buf) {
        Ok(s) => parse_lua_addon_meta(s),
        Err(e) if e.error_len().is_none() => parse_lua_addon_meta(&String::from_utf8_lossy(&buf[..e.valid_up_to()])),
        Err(_) => parse_lua_addon_meta(&String::from_utf8_lossy(&buf)),
    }
}

pub(super) fn match_long_bracket(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if bytes.get(pos) != Some(&b'[') { return None; }
    let mut j = pos + 1;
    while bytes.get(j) == Some(&b'=') { j += 1; }
    (bytes.get(j) == Some(&b'[')).then_some((j - pos - 1, j + 1))
}

pub(super) fn skip_long_bracket(bytes: &[u8], body_start: usize, eqs: usize) -> (usize, usize) {
    let mut j = body_start;
    while j < bytes.len() {
        if bytes[j] == b']'
            && bytes.get(j + 1..j + 1 + eqs).is_some_and(|s| s.iter().all(|&c| c == b'='))
            && bytes.get(j + 1 + eqs) == Some(&b']')
        {
            return (j, j + 2 + eqs);
        }
        j += 1;
    }
    (bytes.len(), bytes.len())
}

fn parse_quoted_lua_str(text: &str, quote_pos: usize) -> Option<(String, usize)> {
    let (bytes, q) = (text.as_bytes(), *text.as_bytes().get(quote_pos)?);
    let (mut out, mut i) = (String::new(), quote_pos + 1);
    while i < bytes.len() {
        match bytes[i] {
            c if c == q || c == b'\n' || c == b'\r' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                if let Some(&esc) = bytes.get(i) {
                    let ch = text[i..].chars().next().unwrap_or(' ');
                    match esc { b'n' | b't' => out.push(' '), b'r' => {} _ => out.push(ch) }
                    i += ch.len_utf8();
                }
            }
            _ => { let ch = text[i..].chars().next()?; out.push(ch); i += ch.len_utf8(); }
        }
    }
    Some((out, bytes.len()))
}

fn apply_meta_field(meta: &mut LuaAddonMeta, field: &str, val: String) {
    if val.is_empty() { return; }
    match field {
        "name" if meta.name.is_empty() => meta.name = val,
        "author" if meta.author.is_empty() => meta.author = val,
        "version" if meta.version.is_empty() => meta.version = val,
        "description" => meta.description = val,
        "desc" if meta.description.is_empty() => meta.description = val,
        "link" | "url" if meta.url.is_none() && is_safe_http_url(&val) => meta.url = Some(val),
        _ => {}
    }
}

fn parse_lua_table_meta(text: &str, after_ident: usize, meta: &mut LuaAddonMeta) -> Option<usize> {
    let bytes = text.as_bytes();
    let skip_ws = |mut k: usize| { while k < bytes.len() && bytes[k].is_ascii_whitespace() { k += 1; } k };
    let eq = skip_ws(after_ident);
    if bytes.get(eq) != Some(&b'=') || bytes.get(eq + 1) == Some(&b'=') { return None; }
    let lb = skip_ws(eq + 1);
    if bytes.get(lb) != Some(&b'{') { return None; }
    let (mut i, mut depth) = (lb + 1, 1usize);
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' || b == b';' { i += 1; continue; }
        if bytes.get(i..i + 2) == Some(b"--") {
            if let Some((eqs, body)) = match_long_bracket(bytes, i + 2) { i = skip_long_bracket(bytes, body, eqs).1; }
            else { while i < bytes.len() && bytes[i] != b'\n' { i += 1; } }
            continue;
        }
        if b == b'{' { depth += 1; i += 1; continue; }
        if b == b'}' { depth -= 1; i += 1; continue; }
        if depth == 1 && (b.is_ascii_alphabetic() || b == b'_') {
            let fs = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            let field = text[fs..i].to_ascii_lowercase();
            let eq2 = skip_ws(i);
            if bytes.get(eq2) == Some(&b'=') && bytes.get(eq2 + 1) != Some(&b'=') {
                let v = skip_ws(eq2 + 1);
                if let Some((val, next_i)) = parse_lua_scalar_value(text, v) {
                    apply_meta_field(meta, &field, val);
                    i = next_i;
                    continue;
                }
            }
            continue;
        }
        if b == b'\'' || b == b'"' { i = parse_quoted_lua_str(text, i).map_or(i + 1, |(_, n)| n); continue; }
        if let Some((eqs, body)) = match_long_bracket(bytes, i) { i = skip_long_bracket(bytes, body, eqs).1; continue; }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    Some(i)
}

fn parse_lua_scalar_value(text: &str, v: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    match *bytes.get(v)? {
        b'\'' | b'"' => parse_quoted_lua_str(text, v).map(|(s, n)| (sanitize_meta_text(&s), n)),
        b'[' => match_long_bracket(bytes, v).map(|(eqs, bs)| {
            let (be, n) = skip_long_bracket(bytes, bs, eqs);
            (sanitize_meta_text(text[bs..be].trim_start_matches(['\r', '\n'])), n)
        }),
        c if c.is_ascii_digit() => {
            let mut n = v;
            while n < bytes.len() && (bytes[n].is_ascii_digit() || bytes[n] == b'.') { n += 1; }
            Some((text[v..n].trim().to_string(), n))
        }
        _ => None,
    }
}

fn parse_lua_field_assignment(text: &str, after_ident: usize) -> Option<(String, String, usize)> {
    let bytes = text.as_bytes();
    let skip_ws = |mut k: usize| { while k < bytes.len() && bytes[k].is_ascii_whitespace() { k += 1; } k };
    let k = skip_ws(after_ident);
    if bytes.get(k) != Some(&b'.') { return None; }
    let mut f = skip_ws(k + 1);
    let f_start = f;
    while f < bytes.len() && (bytes[f].is_ascii_alphanumeric() || bytes[f] == b'_') { f += 1; }
    if f == f_start { return None; }
    let (field, eq) = (text[f_start..f].to_ascii_lowercase(), skip_ws(f));
    if bytes.get(eq) != Some(&b'=') || bytes.get(eq + 1) == Some(&b'=') { return None; }
    let v = skip_ws(eq + 1);
    parse_lua_scalar_value(text, v).map(|(val, n)| (field, val, n))
}

pub(crate) fn sanitize_meta_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_whitespace() { if !out.is_empty() && !out.ends_with(' ') { out.push(' '); } }
        else if !ch.is_control() { out.push(ch); }
    }
    out.trim().to_string()
}
