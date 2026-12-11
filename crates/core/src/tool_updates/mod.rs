//! Native HTTPS update checking and parallel updating for Windower 4 and Ashita v4.
//!
//! - **Windower 4:** Checks `files.windower.net/4/live/manifest.xml` (`Hook.dll`, `Windower.exe`,
//!   installed/required plugins via PE `VS_FIXEDFILEINFO`), `files.windower.net/res/manifest.xml`
//!   (`res/*.lua`), and `Windower/Lua` `live` (`addons/libs/*` + already-installed addons, strictly
//!   preserving `data/`, `settings.xml`, and third-party addons). Runs natively on Windows and
//!   Linux without launching `Windower.exe` or requiring `.NET 4.8`.
//! - **Ashita v4:** Checks `AshitaXI/Ashita-v4beta` (`main` commit + Git blob SHA-1 verification
//!   against installed binaries) and updates non-destructively while preserving `config/`,
//!   `scripts/`, and custom addons.

mod ashita;
mod windower;

pub use ashita::*;
pub use windower::*;

use crate::http::{
    fetch_https, host_matches_any, parse_https_host_and_path, validate_redirect_location,
    RequestOpts,
};
use crate::util::{
    find_case_insensitive_entry,
    write_private_atomic, Sha1,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) const WINDOWER_MANIFEST_URL: &str = "https://files.windower.net/4/live/manifest.xml";
pub(crate) const WINDOWER_FILES_BASE: &str = "https://files.windower.net/4/live";
pub(super) const WINDOWER_RES_MANIFEST_URL: &str = "https://files.windower.net/res/manifest.xml";
pub(super) const WINDOWER_RES_LUA_BASE: &str = "https://files.windower.net/res/lua";
pub(super) const WINDOWER_LUA_COMMIT_API: &str = "https://api.github.com/repos/Windower/Lua/commits/live";
pub(crate) const WINDOWER_LUA_ARCHIVE_URL: &str = "https://github.com/Windower/Lua/archive/refs/heads/live.zip";

pub(super) const ASHITA_COMMIT_API: &str = "https://api.github.com/repos/AshitaXI/Ashita-v4beta/commits/main";
pub(super) const ASHITA_TREE_API: &str =
    "https://api.github.com/repos/AshitaXI/Ashita-v4beta/git/trees/main?recursive=1";

pub(super) const WINDOWER_STAMP_FILE: &str = ".crystal-windower-state.json";
pub(super) const ASHITA_STAMP_FILE: &str = ".crystal-ashita-state.json";

pub(super) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Live update state for a detected Windower 4 or Ashita v4 installation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HookUpdateState {
    #[default]
    NotInstalled,
    Checking,
    UpToDate {
        version_label: String,
    },
    Available {
        summary: String,
        badge: String,
    },
    Updating {
        percent: u8,
        step: String,
    },
    Error(String),
}

impl HookUpdateState {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Updating { .. })
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(super) struct WindowerStamp {
    #[serde(default)]
    hook_version: String,
    #[serde(default)]
    launcher_version: String,
    #[serde(default)]
    res_etag: String,
    #[serde(default)]
    res_last_modified: String,
    #[serde(default)]
    res_items_size: u64,
    #[serde(default)]
    lua_commit_sha: String,
    #[serde(default)]
    lua_tree_sha: String,
}

impl WindowerStamp {
    fn merged_from_plan(prev: Self, plan: &WindowerUpdatePlan) -> Self {
        let pick = |new: &str, old: String| if !new.is_empty() { new.to_string() } else { old };
        Self {
            hook_version: pick(&plan.hook_version_remote, prev.hook_version),
            launcher_version: pick(&plan.launcher_version_remote, prev.launcher_version),
            res_etag: pick(&plan.res_etag, prev.res_etag),
            res_last_modified: pick(&plan.res_last_modified, prev.res_last_modified),
            res_items_size: if plan.res_items_size > 0 {
                plan.res_items_size
            } else {
                prev.res_items_size
            },
            lua_commit_sha: pick(&plan.lua_commit_sha, prev.lua_commit_sha),
            lua_tree_sha: pick(&plan.lua_tree_sha, prev.lua_tree_sha),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(super) struct AshitaStamp {
    #[serde(default)]
    commit_sha: String,
    #[serde(default)]
    commit_date: String,
    #[serde(default)]
    ashita_dll_sha1: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowerPluginSpec {
    pub name: String,
    pub version: String,
    pub required: bool,
    pub hidden: bool,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowerManifest {
    pub launcher_version: String,
    pub hook_version: String,
    pub plugins: Vec<WindowerPluginSpec>,
}

/// Concrete Windower 4 update plan computed by [`check_windower_updates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowerUpdatePlan {
    pub windower_dir: PathBuf,
    pub hook_version_local: Option<String>,
    pub hook_version_remote: String,
    pub update_hook: bool,
    pub launcher_version_remote: String,
    pub update_launcher: bool,
    pub plugins_to_update: Vec<WindowerPluginSpec>,
    pub update_resources: bool,
    pub resource_files: Vec<String>,
    pub res_manifest_xml: String,
    pub res_etag: String,
    pub res_last_modified: String,
    pub res_items_size: u64,
    pub update_lua_addons: bool,
    pub lua_commit_sha: String,
    pub lua_tree_sha: String,
    pub raw_manifest_xml: String,
}

impl WindowerUpdatePlan {
    pub fn has_updates(&self) -> bool {
        self.update_hook
            || self.update_launcher
            || !self.plugins_to_update.is_empty()
            || self.update_resources
            || self.update_lua_addons
    }

    pub fn version_label(&self) -> String {
        let mut parts = Vec::new();
        if !self.hook_version_remote.is_empty() {
            parts.push(format!("Hook {}", self.hook_version_remote));
        }
        if let Some(date) = short_http_date(&self.res_last_modified) {
            parts.push(format!("res {date}"));
        }
        if parts.is_empty() {
            "Up to date".into()
        } else {
            parts.join(" · ")
        }
    }

    pub fn summary_and_badge(&self) -> (String, String) {
        let mut items = Vec::new();
        if self.update_hook {
            items.push(format!("Hook {}", self.hook_version_remote));
        }
        if self.update_launcher {
            items.push(format!("Windower {}", self.launcher_version_remote));
        }
        if !self.plugins_to_update.is_empty() {
            let names: Vec<&str> = self
                .plugins_to_update
                .iter()
                .take(3)
                .map(|p| p.name.as_str())
                .collect();
            if self.plugins_to_update.len() <= 3 {
                items.push(format!("plugins ({})", names.join(", ")));
            } else {
                items.push(format!("{} plugins", self.plugins_to_update.len()));
            }
        }
        if self.update_resources {
            items.push(format!("resources ({} files)", self.resource_files.len()));
        }
        if self.update_lua_addons {
            items.push("Lua addons & libs".into());
        }
        let count = usize::from(self.update_hook)
            + usize::from(self.update_launcher)
            + self.plugins_to_update.len()
            + usize::from(self.update_resources)
            + usize::from(self.update_lua_addons);
        let badge = if count == 1 {
            "1 update".into()
        } else {
            format!("{count} updates")
        };
        (items.join(", "), badge)
    }
}

/// Concrete Ashita v4 update plan computed by [`check_ashita_updates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AshitaUpdatePlan {
    pub ashita_dir: PathBuf,
    pub remote_sha: String,
    pub remote_date: String,
    pub remote_subject: String,
    pub changed_files: usize,
    pub needs_update: bool,
}

impl AshitaUpdatePlan {
    pub fn short_sha(&self) -> &str {
        match self.remote_sha.char_indices().nth(7) {
            Some((byte_idx, _)) => &self.remote_sha[..byte_idx],
            None => &self.remote_sha,
        }
    }

    pub fn version_label(&self) -> String {
        if !self.remote_date.is_empty() {
            format!("{} · {}", self.short_sha(), self.remote_date)
        } else if !self.remote_sha.is_empty() {
            self.short_sha().to_string()
        } else {
            "Up to date".into()
        }
    }

    pub fn summary_and_badge(&self) -> (String, String) {
        let subj = self.remote_subject.trim();
        let summary = if !subj.is_empty() {
            format!("{} ({}) — {subj}", self.short_sha(), self.remote_date)
        } else if self.changed_files > 0 {
            format!(
                "{} ({} file(s) changed)",
                self.short_sha(),
                self.changed_files
            )
        } else {
            format!("{} ({})", self.short_sha(), self.remote_date)
        };
        let badge = if !self.remote_date.is_empty() {
            format!("Update · {}", self.remote_date)
        } else {
            "Update available".into()
        };
        (summary, badge)
    }
}

/// Strictly validate that a filename/stem from an external XML manifest is a safe single path
/// component with no directory separators, `..`, or control characters.
pub fn is_safe_manifest_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 64
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse 4-part dotted version strings (`"4.7.9.8"`) into a comparable tuple.
pub fn parse_dotted_version(raw: &str) -> Option<(u16, u16, u16, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = [0u16; 4];
    let mut count = 0usize;
    for seg in trimmed.split('.') {
        if count >= 4 {
            return None;
        }
        parts[count] = seg.trim().parse::<u16>().ok()?;
        count += 1;
    }
    (count >= 2).then_some((parts[0], parts[1], parts[2], parts[3]))
}

pub fn format_dotted_version(v: (u16, u16, u16, u16)) -> String {
    format!("{}.{}.{}.{}", v.0, v.1, v.2, v.3)
}

/// Extract Windows PE `VS_FIXEDFILEINFO` file version (`dwFileVersionMS`/`dwFileVersionLS`)
/// directly from any PE32/PE32+ binary without OS-specific APIs.
pub fn read_pe_file_version(path: &Path) -> Option<(u16, u16, u16, u16)> {
    let bytes = fs::read(path).ok()?;
    parse_pe_file_version_bytes(&bytes)
}

pub fn parse_pe_file_version_bytes(bytes: &[u8]) -> Option<(u16, u16, u16, u16)> {
    const VS_FFI_SIGNATURE: [u8; 4] = [0xBD, 0x04, 0xEF, 0xFE]; // 0xFEEF04BD LE
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let mut pos = 0usize;
    while pos + 52 <= bytes.len() {
        let rel = bytes[pos..]
            .windows(4)
            .position(|w| w == VS_FFI_SIGNATURE)?;
        let idx = pos + rel;
        if idx + 16 <= bytes.len() {
            let struc_ver = u32::from_le_bytes(bytes[idx + 4..idx + 8].try_into().ok()?);
            if struc_ver == 0x0001_0000 {
                let fms = u32::from_le_bytes(bytes[idx + 8..idx + 12].try_into().ok()?);
                let fls = u32::from_le_bytes(bytes[idx + 12..idx + 16].try_into().ok()?);
                return Some((
                    (fms >> 16) as u16,
                    (fms & 0xFFFF) as u16,
                    (fls >> 16) as u16,
                    (fls & 0xFFFF) as u16,
                ));
            }
        }
        pos = idx + 4;
    }
    None
}

/// Compute Git's exact blob object SHA-1 (`sha1("blob <size>\0" + bytes)`) for a local file.
pub fn git_blob_sha1_file(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    Ok(git_blob_sha1_bytes(&bytes))
}

pub fn git_blob_sha1_bytes(bytes: &[u8]) -> String {
    let header = format!("blob {}\0", bytes.len());
    let mut hasher = Sha1::new();
    hasher.update(header.as_bytes());
    hasher.update(bytes);
    hasher.finalize_hex()
}

/// Parse Windower 4's `manifest.xml` (`<launcher>`, `<hook>`, `<plugins>`).
pub fn parse_windower_manifest(xml: &str) -> Result<WindowerManifest, String> {
    let launcher_block = extract_xml_tag(xml, "launcher").unwrap_or("");
    let hook_block = extract_xml_tag(xml, "hook").unwrap_or("");
    let launcher_version = extract_xml_tag(launcher_block, "version")
        .unwrap_or("")
        .trim()
        .to_string();
    let hook_version = extract_xml_tag(hook_block, "version")
        .unwrap_or("")
        .trim()
        .to_string();
    if hook_version.is_empty() {
        return Err("Windower manifest.xml is missing <hook><version>".into());
    }

    let mut plugins = Vec::new();
    let plugins_block = extract_xml_tag(xml, "plugins").unwrap_or(xml);
    let mut rest = plugins_block;
    while let Some(start) = rest.find("<plugin>") {
        let after = &rest[start + "<plugin>".len()..];
        let Some(end) = after.find("</plugin>") else {
            break;
        };
        let body = &after[..end];
        if let Some(name) = extract_xml_tag(body, "name").map(str::trim)
            && is_safe_manifest_token(name)
            && let Some(ver) = extract_xml_tag(body, "version").map(str::trim)
            && !ver.is_empty()
        {
            let required = extract_xml_tag(body, "required")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
            let hidden = extract_xml_tag(body, "hidden")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
            let description = extract_xml_tag(body, "description")
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            plugins.push(WindowerPluginSpec {
                name: name.to_string(),
                version: ver.to_string(),
                required,
                hidden,
                description,
            });
        }
        rest = &after[end + "</plugin>".len()..];
    }

    Ok(WindowerManifest {
        launcher_version,
        hook_version,
        plugins,
    })
}

/// Parse Windower 4's `res/manifest.xml` (`<file>items</file>`...).
pub fn parse_windower_resources_manifest(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<file>") {
        let after = &rest[start + "<file>".len()..];
        let Some(end) = after.find("</file>") else {
            break;
        };
        let stem = after[..end].trim();
        if is_safe_manifest_token(stem) {
            out.push(stem.to_string());
        }
        rest = &after[end + "</file>".len()..];
    }
    out
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

pub(super) fn short_http_date(raw: &str) -> Option<String> {
    // e.g. "Tue, 08 Dec 2026 12:36:10 GMT" -> "08 Dec 2026"
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 4 && parts[0].ends_with(',') {
        Some(format!("{} {} {}", parts[1], parts[2], parts[3]))
    } else if let Some(prefix) = raw.get(..10)
        && prefix.as_bytes()[4] == b'-'
    {
        Some(prefix.to_string())
    } else {
        None
    }
}

pub(super) const ALLOWED_FEED_DOMAINS: &[&str] = &["windower.net"];
pub(super) const ALLOWED_FEED_EXACT_HOSTS: &[&str] = &["api.github.com", "github.com", "codeload.github.com"];

pub(super) fn is_allowed_feed_url(url: &str) -> bool {
    parse_https_host_and_path(url).is_some_and(|(h, path)| {
        host_matches_any(&h, ALLOWED_FEED_DOMAINS)
            || ALLOWED_FEED_EXACT_HOSTS.contains(&h.as_str())
            || (h == "raw.githubusercontent.com"
                && path.to_ascii_lowercase().starts_with("/windower/lua/"))
    })
}

pub(super) fn is_allowed_feed_redirect(location: &str) -> bool {
    validate_redirect_location(location, is_allowed_feed_url, |p| {
        p.starts_with('/') && !p.starts_with("//")
    })
}

pub(crate) fn curl_https_get_with_headers(
    url: &str,
    extra_headers: &[&str],
    max_bytes: u64,
    head_only: bool,
) -> Result<(BTreeMap<String, String>, Vec<u8>), String> {
    let mut headers = Vec::with_capacity(1 + extra_headers.len());
    headers.push("User-Agent: Crystal-Launcher");
    headers.extend_from_slice(extra_headers);
    let opts = RequestOpts {
        headers: &headers,
        cookie: None,
        connect_timeout_secs: 10,
        max_time_secs: 20,
        max_redirs: 5,
        max_bytes,
        http2: false,
        head_only,
    };
    let resp = fetch_https(url, &opts, Some(&is_allowed_feed_redirect), Some(&is_allowed_feed_url))
        .map_err(|e| e.to_string())?;
    Ok((resp.headers, resp.body))
}

fn is_valid_git_hex_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_github_commit_json(body: &[u8]) -> Result<(String, String, String, String), String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("Invalid GitHub JSON: {e}"))?;
    let sha = v
        .get("sha")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| is_valid_git_hex_sha(s))
        .ok_or_else(|| "GitHub commit response missing valid hex sha".to_string())?
        .to_string();
    let tree_sha = v
        .pointer("/commit/tree/sha")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| is_valid_git_hex_sha(s))
        .unwrap_or("")
        .to_string();
    let raw_date = v
        .pointer("/commit/committer/date")
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let date = raw_date.get(..10).unwrap_or(raw_date).to_string();
    let subject = v
        .pointer("/commit/message")
        .and_then(|s| s.as_str())
        .and_then(|m| m.lines().next())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok((sha, tree_sha, date, subject))
}

pub(super) fn fetch_github_commit(api_url: &str) -> Result<(String, String, String, String), String> {
    let (_, body) = curl_https_get_with_headers(
        api_url,
        &["Accept: application/vnd.github+json"],
        512 * 1024,
        false,
    )?;
    parse_github_commit_json(&body)
}

pub(crate) fn find_case_insensitive_file(dir: &Path, target_name: &str) -> Option<PathBuf> {
    find_case_insensitive_entry(dir, target_name, false)
}

pub(crate) fn find_case_insensitive_dir(dir: &Path, target_name: &str) -> Option<PathBuf> {
    find_case_insensitive_entry(dir, target_name, true)
}

pub(super) fn read_windower_stamp(windower_dir: &Path) -> Option<WindowerStamp> {
    let text = fs::read_to_string(windower_dir.join(WINDOWER_STAMP_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

pub(super) fn write_windower_stamp(windower_dir: &Path, stamp: &WindowerStamp) -> io::Result<()> {
    let json = serde_json::to_string_pretty(stamp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_private_atomic(&windower_dir.join(WINDOWER_STAMP_FILE), json.as_bytes())
}

pub(super) fn read_ashita_stamp(ashita_dir: &Path) -> Option<AshitaStamp> {
    let text = fs::read_to_string(ashita_dir.join(ASHITA_STAMP_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

pub(super) fn write_ashita_stamp(ashita_dir: &Path, stamp: &AshitaStamp) -> io::Result<()> {
    let json = serde_json::to_string_pretty(stamp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_private_atomic(&ashita_dir.join(ASHITA_STAMP_FILE), json.as_bytes())
}

#[cfg(test)]
mod utf8_boundary_tests {
    use super::*;

    #[test]
    fn short_http_date_and_short_sha_handle_multibyte_utf8_straddling_byte_boundaries() {
        assert_eq!(
            short_http_date("Tue, 08 Dec 2026 12:36:10 GMT").as_deref(),
            Some("08 Dec 2026")
        );
        assert_eq!(
            short_http_date("2026-12-11T08:30:00Z").as_deref(),
            Some("2026-12-11")
        );
        // 2-byte 'é' (9..11), 3-byte 'あ' (9..12), and 4-byte '🦀' (9..13) straddling byte 10.
        assert_eq!(short_http_date("2026-12-1é0"), None);
        assert_eq!(short_http_date("2026-12-1あ0"), None);
        assert_eq!(short_http_date("2026-12-1🦀0"), None);

        let mk_plan = |sha: &str| AshitaUpdatePlan {
            ashita_dir: PathBuf::new(),
            remote_sha: sha.to_string(),
            remote_date: "2026-12-11".into(),
            remote_subject: "update".into(),
            changed_files: 1,
            needs_update: true,
        };
        assert_eq!(
            mk_plan("0123456789abcdef0123456789abcdef01234567").short_sha(),
            "0123456"
        );
        assert_eq!(mk_plan("abc").short_sha(), "abc");
        // Multi-byte UTF-8 straddling byte 7: 'é' at 6..8, 'あ' at 6..9, '🦀' at 5..9.
        assert_eq!(mk_plan("abcdefé123").short_sha(), "abcdefé");
        assert_eq!(mk_plan("abcdefあ123").short_sha(), "abcdefあ");
        assert_eq!(mk_plan("12345🦀89").short_sha(), "12345🦀8");
    }

    #[test]
    fn parse_github_commit_json_validates_ascii_hex_sha_and_utf8_dates() {
        let valid = br#"{
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "commit": {
                "tree": { "sha": "fedcba9876543210fedcba9876543210fedcba98" },
                "committer": { "date": "2026-12-11T08:00:00Z" },
                "message": "Fix D3D8 reset\nDetails"
            }
        }"#;
        let (sha, tree, date, subj) = parse_github_commit_json(valid).unwrap();
        assert_eq!(sha, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(tree, "fedcba9876543210fedcba9876543210fedcba98");
        assert_eq!(date, "2026-12-11");
        assert_eq!(subj, "Fix D3D8 reset");

        // Reject non-hex, UTF-8, or too-short commit sha values.
        for bad_sha in ["abcdef🦀1234", "../../etc/passwd", "123456", "not-hex-sha!!"] {
            let payload = format!(r#"{{"sha":"{bad_sha}","commit":{{}}}}"#);
            assert!(parse_github_commit_json(payload.as_bytes()).is_err());
        }

        // Multi-byte UTF-8 straddling byte 10 in committer.date never panics.
        let parsed = serde_json::json!({
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "commit": {
                "tree": { "sha": "not-hex-tree" },
                "committer": { "date": "2026-12-1🦀0" },
                "message": "ok"
            }
        });
        let (_, tree2, date2, _) =
            parse_github_commit_json(parsed.to_string().as_bytes()).unwrap();
        assert_eq!(tree2, "");
        assert_eq!(date2, "2026-12-1🦀0");
    }
}

