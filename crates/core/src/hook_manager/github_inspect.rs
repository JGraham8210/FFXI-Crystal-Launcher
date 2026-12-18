//! Zero-execution GitHub repository URL parser, Git Smart HTTP `info/refs` parser,
//! PE32 export classifier (Ashita v4 / v3 / Windower 4), static Lua capability scanner,
//! and per-directory addon/plugin candidate discovery.

use super::{
    is_reserved_windows_device_stem, is_safe_hook_item_name, match_long_bracket,
    parse_lua_addon_meta, read_lua_addon_meta_file, skip_long_bracket, HookItemKind,
    HookManagerTool,
};
use crate::util::{
    is_real_dir, is_real_file, pe32_export_names, pe32_export_names_from_file, sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) const GITHUB_TREE_MAX_DEPTH: usize = 8;
const MAX_LUA_SCAN_FILE_BYTES: u64 = 512 * 1024;
const MAX_LUA_SCAN_TOTAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HASH_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// Parsed, validated GitHub repository reference from user input (`owner/repo` or `https://github.com/...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubRepoRef {
    pub owner: String,
    pub repo: String,
    pub branch: Option<String>,
}

impl GithubRepoRef {
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    pub fn web_url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.repo)
    }
}

/// Static risk capabilities detected in an unpacked GitHub addon or plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CapabilityFlag {
    OsExecute,
    NativeFfi,
    Network,
    FileIo,
    Clipboard,
    NativeDll,
    ObfuscatedBytecode,
}

impl CapabilityFlag {
    pub const fn label(self) -> &'static str {
        match self {
            Self::OsExecute => "Runs commands",
            Self::NativeFfi => "Native FFI / Memory",
            Self::Network => "Network",
            Self::FileIo => "File I/O",
            Self::Clipboard => "Clipboard",
            Self::NativeDll => "Compiled DLL",
            Self::ObfuscatedBytecode => "Bytecode",
        }
    }
}

/// Return capabilities present in `next` that were NOT previously approved in `approved`.
pub fn added_capabilities(approved: &[CapabilityFlag], next: &[CapabilityFlag]) -> Vec<CapabilityFlag> {
    let old: BTreeSet<CapabilityFlag> = approved.iter().copied().collect();
    let mut added: Vec<CapabilityFlag> = next.iter().copied().filter(|c| !old.contains(c)).collect();
    added.sort();
    added.dedup();
    added
}

/// One installable addon or plugin discovered inside a GitHub archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubCandidate {
    pub tool: HookManagerTool,
    pub kind: HookItemKind,
    pub name: String,
    /// Relative forward-slash path inside the repo root (`""` for single-addon repo root,
    /// `"PartyBuffs"` for mono-repo subdir, `"plugins/Foo.dll"` for a binary plugin).
    pub subpath: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub capabilities: Vec<CapabilityFlag>,
    pub content_hash: String,
    pub already_installed: bool,
}

/// Result of inspecting a GitHub repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubInspectReport {
    pub owner: String,
    pub repo: String,
    pub branch: String,
    pub commit_sha: String,
    pub repo_url: String,
    pub candidates: Vec<GithubCandidate>,
    pub skipped_v3: usize,
    pub skipped_gearswap: usize,
    pub skipped_w5: usize,
}

impl GithubInspectReport {
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}

pub(super) fn is_valid_github_owner(s: &str) -> bool {
    !s.is_empty() && s.len() <= 39 && !s.starts_with('-') && !s.ends_with('-') && !s.contains("--")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(super) fn is_valid_github_repo(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s != "." && s != ".." && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn is_valid_git_path(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && !s.starts_with(['.', '-', '/']) && !s.ends_with(['.', '/'])
        && !s.contains("..") && !s.contains("//")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

pub fn is_valid_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_safe_subpath(subpath: &str) -> bool {
    if subpath.is_empty() { return true; }
    if subpath.len() > 256 || subpath.starts_with('/') || subpath.ends_with('/') || subpath.contains(['\\', ':', '\0']) || subpath.chars().any(char::is_control) {
        return false;
    }
    subpath.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.ends_with(['.', ' ']) && !is_reserved_windows_device_stem(seg))
}

fn strip_suffix_ascii_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let sb = s.as_bytes();
    let suf = suffix.as_bytes();
    (sb.len() > suf.len() && sb[sb.len() - suf.len()..].eq_ignore_ascii_case(suf))
        .then(|| &s[..sb.len() - suf.len()])
}

/// Parse a GitHub `owner/repo` slug or `https://github.com/owner/repo[/tree/branch]` URL.
pub fn parse_github_repo_input(raw: &str) -> Result<GithubRepoRef, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Enter a GitHub repository like owner/repo or https://github.com/owner/repo.".into());
    }
    if trimmed.contains(['@', '\\', '?', '#']) {
        return Err("Invalid GitHub repository URL.".into());
    }
    let path_part = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        let (host, tail) = rest
            .split_once('/')
            .ok_or_else(|| "Enter a full GitHub repository URL (https://github.com/owner/repo).".to_string())?;
        if !host.eq_ignore_ascii_case("github.com") && !host.eq_ignore_ascii_case("www.github.com") {
            return Err("Only github.com repositories are supported.".into());
        }
        tail
    } else if let Some(tail) = trimmed
        .strip_prefix("github.com/")
        .or_else(|| trimmed.strip_prefix("www.github.com/"))
    {
        tail
    } else if trimmed.contains("://") {
        return Err("Only https://github.com repositories are supported.".into());
    } else {
        trimmed
    };

    let segs: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return Err("Enter both owner and repository (for example, AkadenTK/superwarp).".into());
    }
    let owner = segs[0];
    let repo_raw = segs[1];
    let repo = strip_suffix_ascii_ci(repo_raw, ".git").unwrap_or(repo_raw);
    if !is_valid_github_owner(owner) || !is_valid_github_repo(repo) {
        return Err("Invalid GitHub owner or repository name.".into());
    }
    let branch = if segs.len() >= 4 && segs[2].eq_ignore_ascii_case("tree") {
        let joined = segs[3..].join("/");
        if !is_valid_git_path(&joined, 256) {
            return Err("Invalid GitHub branch name.".into());
        }
        Some(joined)
    } else {
        None
    };
    Ok(GithubRepoRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
        branch,
    })
}

/// Parse Git Smart HTTP `GET .../info/refs?service=git-upload-pack` pkt-line output
/// into `(resolved_branch, commit_sha_40_hex)` without spawning `git`.
pub fn parse_git_smart_http_refs(body: &[u8], requested_branch: Option<&str>) -> Result<(String, String), String> {
    let mut pos = 0usize;
    let mut head_sha: Option<String> = None;
    let mut head_symref: Option<String> = None;
    let mut branches: BTreeMap<String, String> = BTreeMap::new();

    while pos + 4 <= body.len() {
        let len_str = std::str::from_utf8(&body[pos..pos + 4]).unwrap_or("");
        let Ok(pkt_len) = usize::from_str_radix(len_str, 16) else { break };
        pos += 4;
        if pkt_len == 0 {
            continue;
        }
        if pkt_len < 4 || pos + (pkt_len - 4) > body.len() {
            break;
        }
        let payload = &body[pos..pos + pkt_len - 4];
        pos += pkt_len - 4;
        if payload.starts_with(b"# service=") {
            continue;
        }
        let (main_part, caps_part) = match payload.iter().position(|&b| b == 0) {
            Some(nul) => (&payload[..nul], Some(&payload[nul + 1..])),
            None => (payload, None),
        };
        let line = std::str::from_utf8(main_part).unwrap_or("").trim_end_matches(['\r', '\n']);
        let Some((sha, refname)) = line.split_once(' ') else { continue };
        if !is_valid_commit_sha(sha) {
            continue;
        }
        let sha_lower = sha.to_ascii_lowercase();
        if refname == "HEAD" {
            head_sha = Some(sha_lower.clone());
            if let Some(caps) = caps_part.and_then(|c| std::str::from_utf8(c).ok()) {
                for tok in caps.split_ascii_whitespace() {
                    if let Some(target) = tok.strip_prefix("symref=HEAD:refs/heads/")
                        && is_valid_git_path(target, 96)
                    {
                        head_symref = Some(target.to_string());
                    }
                }
            }
        } else if let Some(br) = refname.strip_prefix("refs/heads/") {
            branches.insert(br.to_string(), sha_lower);
        }
    }

    if let Some(req) = requested_branch.filter(|b| !b.is_empty()) {
        if let Some(sha) = branches.get(req) {
            return Ok((req.to_string(), sha.clone()));
        }
        if let Some((br, sha)) = branches
            .iter()
            .filter(|(br, _)| {
                req.len() > br.len()
                    && req.starts_with(br.as_str())
                    && req.as_bytes().get(br.len()) == Some(&b'/')
                    && is_valid_git_path(br, 96)
            })
            .max_by_key(|(br, _)| br.len())
        {
            return Ok((br.clone(), sha.clone()));
        }
        return Err(format!("Branch '{req}' was not found in this repository."));
    }
    if let Some(ref sym) = head_symref
        && let Some(sha) = branches.get(sym).or(head_sha.as_ref())
    {
        return Ok((sym.clone(), sha.clone()));
    }
    if let Some(sha) = head_sha {
        if let Some((br, _)) = branches.iter().find(|(_, s)| **s == sha) {
            return Ok((br.clone(), sha));
        }
        return Ok(("HEAD".into(), sha));
    }
    for fallback in ["main", "master", "live"] {
        if let Some(sha) = branches.get(fallback) {
            return Ok((fallback.into(), sha.clone()));
        }
    }
    Err("Could not read default branch commit from GitHub repository.".into())
}

/// Classification result for a 32-bit x86 Windows PE DLL via its export directory (zero execution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeDllClassification {
    AshitaV4Plugin,
    AshitaV4PolPlugin,
    AshitaV3Legacy,
    Windower4Plugin,
    Unknown,
}

fn classify_pe32_export_set<'a>(exports: impl IntoIterator<Item = &'a str>) -> PeDllClassification {
    let exports: BTreeSet<&str> = exports.into_iter().collect();
    let has = |k: &str| exports.contains(k);
    if has("expCreatePlugin") && has("expDestroyPlugin") && has("expGetInterfaceVersion") {
        PeDllClassification::AshitaV4Plugin
    } else if has("expCreatePolPlugin") && has("expDestroyPlugin") && has("expGetInterfaceVersion") {
        PeDllClassification::AshitaV4PolPlugin
    } else if has("CreatePlugin") && has("GetInterfaceVersion") {
        PeDllClassification::AshitaV3Legacy
    } else if has("CreateInstance") && has("GetInterfaceVersion") {
        PeDllClassification::Windower4Plugin
    } else {
        PeDllClassification::Unknown
    }
}

/// Inspect a PE32 (`0x014C` / `0x010B`) export table directly from raw bytes without executing code.
pub fn classify_pe32_bytes(data: &[u8]) -> PeDllClassification {
    let Some(export_list) = pe32_export_names(data, 2048) else {
        return PeDllClassification::Unknown;
    };
    classify_pe32_export_set(export_list)
}

pub fn classify_pe32_file(path: &Path) -> PeDllClassification {
    let Some(export_list) = pe32_export_names_from_file(path, 2048) else {
        return PeDllClassification::Unknown;
    };
    classify_pe32_export_set(export_list.iter().map(String::as_str))
}

/// Strip Lua line/block comments (`--...`, `--[[...]]`) while keeping code, quoted strings,
/// and long-bracket strings (`[[...]]`, `[=[...]=]`) intact so comments inside string literals
/// can never hide code from the capability scanner.
fn strip_lua_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if bytes.get(i..i + 2) == Some(b"--") {
            if let Some((eqs, body)) = match_long_bracket(bytes, i + 2) {
                i = skip_long_bracket(bytes, body, eqs).1;
                out.push(' ');
            } else {
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            }
            continue;
        }
        if b == b'['
            && let Some((eqs, body)) = match_long_bracket(bytes, i)
        {
            let (_, end) = skip_long_bracket(bytes, body, eqs);
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = b;
            out.push(q as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    let ch = src[i + 1..].chars().next().unwrap_or(' ');
                    out.push('\\');
                    out.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                let ch = src[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
                if c == q || c == b'\n' { break; }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_lua_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Detect global Lua call `ident(...)`, `ident "..."`, `ident '...'`, or `ident [[...]]`
/// (excluding method calls like `config.load(...)` or `obj:load(...)`).
fn has_lua_global_call(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = code[i..].find(ident) {
        let pos = i + rel;
        let prev_ok = pos == 0 || {
            let p = bytes[pos - 1];
            !is_lua_ident_byte(p) && p != b'.' && p != b':'
        };
        let after = pos + ident.len();
        let next = bytes.get(after..).and_then(|s| s.iter().find(|b| !b.is_ascii_whitespace())).copied();
        if prev_ok && matches!(next, Some(b'(' | b'\'' | b'"' | b'[')) {
            return true;
        }
        i = after;
    }
    false
}

/// Detect `require` loading a module matching `mod_name` across `require('x')`, `require ("x")`,
/// `require 'x'`, and `require [[x]]` / `require [=[x]=]` forms.
fn has_lua_require(code: &str, mod_name: &str, allow_submodules: bool) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = code[i..].find("require") {
        let pos = i + rel;
        let prev_ok = pos == 0 || (!is_lua_ident_byte(bytes[pos - 1]) && bytes[pos - 1] != b'.' && bytes[pos - 1] != b':');
        let mut cur = pos + 7;
        i = cur;
        if !prev_ok || bytes.get(cur).is_some_and(|&b| is_lua_ident_byte(b)) {
            continue;
        }
        while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) { cur += 1; }
        if bytes.get(cur) == Some(&b'(') {
            cur += 1;
            while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) { cur += 1; }
        }
        let target = match bytes.get(cur) {
            Some(&q @ (b'\'' | b'"')) => {
                let start = cur + 1;
                bytes.get(start..).and_then(|s| s.iter().position(|&b| b == q)).map(|e| &code[start..start + e])
            }
            Some(&b'[') => match_long_bracket(bytes, cur).map(|(eqs, body)| {
                let (end_body, _) = skip_long_bracket(bytes, body, eqs);
                &code[body..end_body]
            }),
            _ => None,
        };
        if let Some(m) = target {
            let matched = m.eq_ignore_ascii_case(mod_name)
                || (allow_submodules
                    && m.len() > mod_name.len()
                    && m.as_bytes()[..mod_name.len()].eq_ignore_ascii_case(mod_name.as_bytes())
                    && m.as_bytes()[mod_name.len()] == b'.');
            if matched {
                return true;
            }
        }
    }
    false
}

/// Statically detect risky OS/FFI/network/file/clipboard/bytecode capabilities in Lua source bytes.
pub fn scan_lua_bytes_capabilities(raw: &[u8], flags: &mut BTreeSet<CapabilityFlag>) {
    if raw.starts_with(b"\x1bLJ") || raw.starts_with(b"\x1bLua") || raw.first() == Some(&0x1b) {
        flags.insert(CapabilityFlag::ObfuscatedBytecode);
        return;
    }
    let src = String::from_utf8_lossy(raw);
    let code = strip_lua_comments(&src);
    let has_any = |needles: &[&str]| needles.iter().any(|n| code.contains(n));

    if has_any(&[
        "windower.execute", "windower.open_url", "ashita.misc.execute",
        "ashita.misc.open_url", "os.execute", "io.popen",
    ]) {
        flags.insert(CapabilityFlag::OsExecute);
    }
    if has_lua_require(&code, "ffi", true)
        || has_any(&[
            "ffi.load", "ffi.cdef", "package.loadlib", "ashita.memory.assembler",
            "ashita.memory.unprotect", "ashita.memory.alloc",
        ])
        || has_lua_global_call(&code, "loadstring")
        || has_lua_global_call(&code, "loadfile")
        || has_lua_global_call(&code, "dofile")
        || has_lua_global_call(&code, "load")
    {
        flags.insert(CapabilityFlag::NativeFfi);
    }
    if has_lua_require(&code, "socket", true)
        || has_lua_require(&code, "ssl", true)
        || has_any(&["socket.http", "ssl.https", "luasocket", "luasec"])
    {
        flags.insert(CapabilityFlag::Network);
    }
    if has_any(&[
        "io.open", "io.lines", "io.output", "ashita.fs.remove", "ashita.fs.rename",
        "os.remove", "os.rename",
    ]) {
        flags.insert(CapabilityFlag::FileIo);
    }
    if has_any(&["get_from_clipboard", "get_clipboard", "copy_to_clipboard", "set_clipboard"]) {
        flags.insert(CapabilityFlag::Clipboard);
    }
}

/// Walk an addon directory (matching the installer's exact dotfile/depth/`data/` copy filter)
/// to scan every copied file for capabilities and compute a deterministic SHA-256 content hash.
/// If any `.lua` file exceeds scan byte caps, marks `ObfuscatedBytecode` so it is never silently clean.
pub fn scan_dir_capabilities_and_hash(dir: &Path, skip_top_data: bool) -> (Vec<CapabilityFlag>, String) {
    let mut flags = BTreeSet::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_scannable_files(dir, dir, skip_top_data, &mut files, 0);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_lua = 0u64;
    let mut total_hash = 0u64;
    let mut manifest_buf = Vec::new();
    for (rel, full) in &files {
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".dll") || lower.ends_with(".exe") {
            flags.insert(CapabilityFlag::NativeDll);
        }
        let Ok(f) = File::open(full) else { continue };
        let is_lua = lower.ends_with(".lua");
        let cap = if is_lua { MAX_LUA_SCAN_FILE_BYTES + 1 } else { 1024 * 1024 };
        let mut buf = Vec::new();
        if f.take(cap).read_to_end(&mut buf).is_err() { continue; }
        if is_lua {
            if buf.len() as u64 > MAX_LUA_SCAN_FILE_BYTES || total_lua >= MAX_LUA_SCAN_TOTAL_BYTES {
                flags.insert(CapabilityFlag::ObfuscatedBytecode);
            } else {
                total_lua += buf.len() as u64;
                scan_lua_bytes_capabilities(&buf, &mut flags);
            }
        }
        if total_hash < MAX_HASH_TOTAL_BYTES {
            total_hash += buf.len() as u64;
            manifest_buf.extend_from_slice(rel.as_bytes());
            manifest_buf.push(0);
            manifest_buf.extend_from_slice(sha256_hex(&buf).as_bytes());
            manifest_buf.push(b'\n');
        }
    }
    (flags.into_iter().collect(), sha256_hex(&manifest_buf))
}

fn collect_scannable_files(
    root: &Path,
    cur: &Path,
    skip_top_data: bool,
    out: &mut Vec<(String, PathBuf)>,
    depth: usize,
) {
    if depth > GITHUB_TREE_MAX_DEPTH || !is_real_dir(cur) { return; }
    let Ok(entries) = fs::read_dir(cur) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') { continue; }
        if is_real_dir(&p) {
            if skip_top_data && depth == 0 && name.eq_ignore_ascii_case("data") { continue; }
            collect_scannable_files(root, &p, skip_top_data, out, depth + 1);
        } else if is_real_file(&p)
            && let Ok(rel) = p.strip_prefix(root)
        {
            let norm = rel.to_string_lossy().replace('\\', "/");
            out.push((norm, p));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LuaEntryKind {
    Windower4,
    Ashita4,
    Ashita3Legacy,
    GearSwapProfile,
    Unknown,
}

fn classify_lua_entry(src: &str) -> LuaEntryKind {
    let code = strip_lua_comments(src);
    let has_ashita4_event = code.contains("ashita.events.register");
    let has_ashita3_event = code.contains("ashita.register_event");
    let has_windower_api = code.contains("windower.register_event")
        || code.contains("windower.add_to_chat")
        || code.contains("windower.send_command")
        || code.contains("windower.ffxi");
    let has_underscore_addon = has_ident_prefix(&code, "_addon");
    let has_plain_addon = has_ident_prefix(&code, "addon");

    if has_ashita4_event || (has_plain_addon && !has_underscore_addon && !has_windower_api && !has_ashita3_event) {
        return LuaEntryKind::Ashita4;
    }
    if has_ashita3_event {
        return LuaEntryKind::Ashita3Legacy;
    }
    if has_underscore_addon || has_windower_api {
        return LuaEntryKind::Windower4;
    }
    if code.contains("function get_sets") || code.contains("function user_setup") || code.contains("function init_gear_sets") {
        return LuaEntryKind::GearSwapProfile;
    }
    LuaEntryKind::Unknown
}

fn has_ident_prefix(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let ib = ident.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = code[i..].find(ident) {
        let pos = i + rel;
        let prev_ok = pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let after = pos + ib.len();
        let next = bytes.get(after..).and_then(|s| s.iter().find(|b| !b.is_ascii_whitespace())).copied();
        if prev_ok && matches!(next, Some(b'.' | b'=')) {
            return true;
        }
        i = after;
    }
    false
}

fn is_windower5_package_dir(dir: &Path) -> bool {
    let p = dir.join("manifest.xml");
    if !is_real_file(&p) { return false; }
    let mut s = String::new();
    let Ok(f) = File::open(&p) else { return false };
    if f.take(8192).read_to_string(&mut s).is_err() { return false; }
    s.contains("<package>") && s.contains("<type>")
}

pub(super) fn find_unpacked_repo_root(unpacked_dir: &Path) -> PathBuf {
    let mut subdirs = Vec::new();
    if let Ok(entries) = fs::read_dir(unpacked_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if is_real_dir(&p) { subdirs.push(p); } else if is_real_file(&p) { return unpacked_dir.to_path_buf(); }
        }
    }
    if subdirs.len() == 1 { subdirs.remove(0) } else { unpacked_dir.to_path_buf() }
}

struct CandidateScan<'a> {
    root: &'a Path,
    out: Vec<GithubCandidate>,
    seen: BTreeSet<(HookManagerTool, HookItemKind, String)>,
    skip_v3: usize,
    skip_gs: usize,
    skip_w5: usize,
}

/// Discover all Windower 4 / Ashita v4 Lua addons and verified PE32 DLL plugins inside an
/// unpacked GitHub repository archive.
pub fn discover_archive_candidates(
    unpacked_dir: &Path,
    repo_name: &str,
) -> (Vec<GithubCandidate>, usize, usize, usize) {
    let root = find_unpacked_repo_root(unpacked_dir);
    let mut scan = CandidateScan { root: &root, out: Vec::new(), seen: BTreeSet::new(), skip_v3: 0, skip_gs: 0, skip_w5: 0 };

    if let Some(entry_lua) = find_root_single_addon_lua(&root, repo_name) {
        try_add_lua_candidate(&mut scan, &root, &entry_lua, repo_name);
    }
    walk_candidates(&mut scan, &root, 0);
    scan.out.sort_by(|a, b| {
        (usize::from(a.tool != HookManagerTool::Windower4), a.name.to_ascii_lowercase(), &a.subpath)
            .cmp(&(usize::from(b.tool != HookManagerTool::Windower4), b.name.to_ascii_lowercase(), &b.subpath))
    });
    (scan.out, scan.skip_v3, scan.skip_gs, scan.skip_w5)
}

fn find_root_single_addon_lua(root: &Path, repo_name: &str) -> Option<PathBuf> {
    let mut lua_files = Vec::new();
    let Ok(entries) = fs::read_dir(root) else { return None };
    for e in entries.flatten() {
        let p = e.path();
        let fname = e.file_name().to_string_lossy().into_owned();
        if is_real_file(&p) && let Some(stem) = strip_suffix_ascii_ci(&fname, ".lua") {
            lua_files.push((stem.to_string(), p));
        }
    }
    if let Some((_, p)) = lua_files.iter().find(|(stem, _)| stem.eq_ignore_ascii_case(repo_name)) {
        return Some(p.clone());
    }
    for (stem, p) in &lua_files {
        let meta = read_lua_addon_meta_file(p);
        if !meta.name.is_empty() && (meta.name.eq_ignore_ascii_case(stem) || lua_files.len() == 1) {
            return Some(p.clone());
        }
    }
    None
}

fn walk_candidates(scan: &mut CandidateScan<'_>, dir: &Path, depth: usize) {
    if depth > 3 || !is_real_dir(dir) { return; }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') { continue; }
        if is_real_file(&p) && let Some(stem) = strip_suffix_ascii_ci(&fname, ".dll") {
            if !is_safe_hook_item_name(stem) { continue; }
            match classify_pe32_file(&p) {
                PeDllClassification::AshitaV4Plugin => push_dll_candidate(scan, &p, stem, HookManagerTool::Ashita4, HookItemKind::Plugin),
                PeDllClassification::AshitaV4PolPlugin => push_dll_candidate(scan, &p, stem, HookManagerTool::Ashita4, HookItemKind::PolPlugin),
                PeDllClassification::AshitaV3Legacy => scan.skip_v3 += 1,
                PeDllClassification::Windower4Plugin | PeDllClassification::Unknown => {}
            }
            continue;
        }
        if !is_real_dir(&p) { continue; }
        let low = fname.to_ascii_lowercase();
        if matches!(low.as_str(), "libs" | "data" | "docs" | "config" | "scripts" | "res" | "resources" | "sdk" | "src" | "build" | "bin") {
            continue;
        }
        if is_windower5_package_dir(&p) {
            scan.skip_w5 += 1;
            continue;
        }
        if let Some(entry_lua) = crate::tool_updates::find_case_insensitive_file(&p, &format!("{fname}.lua"))
            && try_add_lua_candidate(scan, &p, &entry_lua, &fname)
        {
            continue;
        }
        walk_candidates(scan, &p, depth + 1);
    }
}

fn push_dll_candidate(
    scan: &mut CandidateScan<'_>,
    dll_path: &Path,
    stem: &str,
    tool: HookManagerTool,
    kind: HookItemKind,
) {
    let key = (tool, kind, stem.to_ascii_lowercase());
    if !scan.seen.insert(key) { return; }
    let subpath = dll_path.strip_prefix(scan.root).ok().map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
    let ver = crate::tool_updates::read_pe_file_version(dll_path)
        .map(crate::tool_updates::format_dotted_version)
        .unwrap_or_default();
    let hash = crate::util::sha256_file_hex(dll_path).unwrap_or_default();
    scan.out.push(GithubCandidate {
        tool, kind, name: stem.to_string(), subpath, version: ver,
        author: String::new(), description: String::new(),
        capabilities: vec![CapabilityFlag::NativeDll], content_hash: hash, already_installed: false,
    });
}

fn try_add_lua_candidate(
    scan: &mut CandidateScan<'_>,
    addon_dir: &Path,
    entry_lua: &Path,
    fallback_name: &str,
) -> bool {
    if is_windower5_package_dir(addon_dir) {
        scan.skip_w5 += 1;
        return true;
    }
    let mut raw = Vec::new();
    let Ok(f) = File::open(entry_lua) else { return false };
    if f.take(128 * 1024).read_to_end(&mut raw).is_err() { return false; }
    let src = String::from_utf8_lossy(&raw);
    let tool = match classify_lua_entry(&src) {
        LuaEntryKind::Windower4 => HookManagerTool::Windower4,
        LuaEntryKind::Ashita4 => HookManagerTool::Ashita4,
        LuaEntryKind::Ashita3Legacy => { scan.skip_v3 += 1; return true; }
        LuaEntryKind::GearSwapProfile => { scan.skip_gs += 1; return true; }
        LuaEntryKind::Unknown => return false,
    };

    let meta = parse_lua_addon_meta(&src);
    let stem = entry_lua.file_stem().and_then(|s| s.to_str()).unwrap_or(fallback_name);
    let raw_name = if is_safe_hook_item_name(stem) { stem } else { fallback_name };
    if !is_safe_hook_item_name(raw_name) { return false; }
    let display_name = if meta.name.eq_ignore_ascii_case(raw_name) && is_safe_hook_item_name(&meta.name) {
        meta.name.clone()
    } else {
        raw_name.to_string()
    };

    let key = (tool, HookItemKind::Addon, display_name.to_ascii_lowercase());
    if !scan.seen.insert(key) { return true; }

    let subpath = addon_dir
        .strip_prefix(scan.root)
        .ok()
        .map(|r| r.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let (capabilities, content_hash) = scan_dir_capabilities_and_hash(addon_dir, false);
    scan.out.push(GithubCandidate {
        tool, kind: HookItemKind::Addon, name: display_name, subpath,
        version: meta.version, author: meta.author, description: meta.description,
        capabilities, content_hash, already_installed: false,
    });
    true
}
