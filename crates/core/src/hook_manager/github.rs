//! Zero-quota GitHub addon/plugin installer, update checker (`info/refs`), capability-diff
//! safety gate, persistence (`github_addons.json`), and Ashita v4 custom uninstall.

use super::ashita::toggle_ashita_item;
use super::github_inspect::{
    added_capabilities, classify_pe32_file, discover_archive_candidates, find_unpacked_repo_root,
    is_safe_subpath, is_valid_commit_sha, is_valid_git_path, is_valid_github_owner,
    is_valid_github_repo, parse_git_smart_http_refs, parse_github_repo_input,
    scan_dir_capabilities_and_hash, CapabilityFlag, GithubInspectReport, PeDllClassification,
    GITHUB_TREE_MAX_DEPTH,
};
use super::windower::install_windower_plugin_with_opts;
use super::windower_scripts::{toggle_windower_autoload, windower_init_loads_item};
use super::{is_safe_hook_item_name, HookItemKind, HookManagerTool};
use crate::http::{
    download_file_to_path, fetch_https, parse_https_host, validate_redirect_location,
    FileDownloadSpec, RequestOpts,
};
use crate::installer::extract_zip_archive;
use crate::tool_updates::{find_case_insensitive_dir, find_case_insensitive_file};
use crate::util::{
    canonicalize_with_tail_no_symlink, copy_file_atomic_retry, copy_tree_with, is_real_dir,
    is_real_file, reject_if_symlink, reject_symlinks_in_tree, sha256_file_hex, unix_now_secs,
    write_private_atomic, ScratchDir, TreeCopyAction, TreeCopyOpts,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const GITHUB_TRACKED_FILE: &str = "github_addons.json";
const MAX_INFO_REFS_BYTES: u64 = 512 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const GITHUB_ARCHIVE_HOSTS: &[&str] = &[
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedGithubItem {
    pub tool: HookManagerTool,
    pub kind: HookItemKind,
    pub name: String,
    pub owner: String,
    pub repo: String,
    pub branch: String,
    #[serde(default)]
    pub subpath: String,
    pub installed_sha: String,
    #[serde(default)]
    pub installed_content_hash: String,
    #[serde(default)]
    pub approved_capabilities: Vec<CapabilityFlag>,
    #[serde(default)]
    pub latest_remote_sha: Option<String>,
    #[serde(default)]
    pub pending_capability_review: Vec<CapabilityFlag>,
    #[serde(default)]
    pub last_checked_unix: u64,
}

impl TrackedGithubItem {
    pub fn repo_slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    pub fn repo_url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.repo)
    }

    pub fn compare_url(&self) -> Option<String> {
        let remote = self.latest_remote_sha.as_deref()?;
        if !is_valid_commit_sha(&self.installed_sha)
            || !is_valid_commit_sha(remote)
            || remote.eq_ignore_ascii_case(&self.installed_sha)
        {
            return None;
        }
        Some(format!(
            "https://github.com/{}/{}/compare/{}..{}",
            self.owner,
            self.repo,
            &self.installed_sha[..12],
            &remote[..12]
        ))
    }

    pub fn has_update(&self) -> bool {
        self.latest_remote_sha
            .as_deref()
            .is_some_and(|r| is_valid_commit_sha(r) && !r.eq_ignore_ascii_case(&self.installed_sha))
    }

    pub fn matches_item(&self, tool: HookManagerTool, kind: HookItemKind, name: &str) -> bool {
        self.tool == tool && self.kind == kind && self.name.eq_ignore_ascii_case(name)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TrackedGithubStore {
    #[serde(default)]
    items: Vec<TrackedGithubItem>,
}

fn is_valid_tracked_branch(branch: &str) -> bool {
    branch.is_empty() || branch == "HEAD" || is_valid_git_path(branch, 96)
}

pub fn load_tracked_github_items(data_dir: &Path) -> Vec<TrackedGithubItem> {
    let path = data_dir.join(GITHUB_TRACKED_FILE);
    if !is_real_file(&path) {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(&path) else { return Vec::new() };
    let Ok(store) = serde_json::from_str::<TrackedGithubStore>(&raw) else { return Vec::new() };
    store
        .items
        .into_iter()
        .filter(|it| {
            is_safe_hook_item_name(&it.name)
                && is_safe_subpath(&it.subpath)
                && is_valid_commit_sha(&it.installed_sha)
                && is_valid_github_owner(&it.owner)
                && is_valid_github_repo(&it.repo)
                && is_valid_tracked_branch(&it.branch)
        })
        .collect()
}

pub fn save_tracked_github_items(data_dir: &Path, items: &[TrackedGithubItem]) -> Result<(), String> {
    let path = data_dir.join(GITHUB_TRACKED_FILE);
    let payload = serde_json::to_string_pretty(&TrackedGithubStore { items: items.to_vec() })
        .map_err(|e| format!("Serialize github_addons.json failed: {e}"))?;
    write_private_atomic(&path, payload.as_bytes())
        .map_err(|e| format!("Save github_addons.json failed: {e}"))
}

fn is_allowed_github_url(url: &str, hosts: &[&str]) -> bool {
    parse_https_host(url).is_some_and(|h| hosts.iter().any(|d| h.eq_ignore_ascii_case(d)))
}

/// Zero-quota commit SHA lookup via Git Smart HTTP `info/refs` (~200 bytes, no `api.github.com`).
pub fn fetch_github_head_sha(owner: &str, repo: &str, branch: Option<&str>) -> Result<(String, String), String> {
    if !is_valid_github_owner(owner) || !is_valid_github_repo(repo) {
        return Err("Invalid GitHub owner or repository name.".into());
    }
    if let Some(br) = branch.filter(|b| !b.is_empty())
        && !is_valid_git_path(br, 96)
    {
        return Err("Invalid GitHub branch name.".into());
    }
    let url = format!("https://github.com/{owner}/{repo}.git/info/refs?service=git-upload-pack");
    let opts = RequestOpts {
        headers: &["User-Agent: git/2.45 (CrystalLauncher)"],
        connect_timeout_secs: 10,
        max_time_secs: 20,
        max_redirs: 3,
        max_bytes: MAX_INFO_REFS_BYTES,
        http2: true,
        ..Default::default()
    };
    let check_redir = |loc: &str| {
        validate_redirect_location(loc, |u| is_allowed_github_url(u, &["github.com"]), |r| r.starts_with('/'))
    };
    let check_eff = |eff: &str| is_allowed_github_url(eff, &["github.com"]);
    let resp = fetch_https(&url, &opts, Some(&check_redir), Some(&check_eff))
        .map_err(|e| format!("Could not reach github.com/{owner}/{repo}: {e}"))?;
    if resp.status != 200 {
        return Err(format!("GitHub returned HTTP {} for {owner}/{repo}.", resp.status));
    }
    parse_git_smart_http_refs(&resp.body, branch)
}

fn download_commit_archive(owner: &str, repo: &str, commit_sha: &str, zip_path: &Path) -> Result<(), String> {
    if !is_valid_github_owner(owner) || !is_valid_github_repo(repo) || !is_valid_commit_sha(commit_sha) {
        return Err("Invalid GitHub archive parameters.".into());
    }
    let url = format!("https://github.com/{owner}/{repo}/archive/{commit_sha}.zip");
    let spec = FileDownloadSpec {
        url: &url,
        dest: zip_path,
        headers: &["User-Agent: CrystalLauncher/1.3"],
        expected_size: None,
        max_bytes: MAX_ARCHIVE_BYTES,
        max_redirs: 5,
        connect_timeout_secs: 15,
        max_time_secs: Some(90),
        retries: 2,
        http2: true,
        allow_resume: false,
    };
    let check_redir = |loc: &str| {
        validate_redirect_location(loc, |u| is_allowed_github_url(u, GITHUB_ARCHIVE_HOSTS), |r| r.starts_with('/'))
    };
    let check_eff = |eff: &str| is_allowed_github_url(eff, GITHUB_ARCHIVE_HOSTS);
    download_file_to_path(&spec, &AtomicBool::new(false), Some(&check_redir), &check_eff, |_, _| {})
        .map(|_| ())
        .map_err(|e| format!("Download archive for {owner}/{repo} failed: {e}"))
}

/// Fetch a GitHub repo's commit-pinned archive into a temporary scratch dir and statically inspect
/// every Windower 4 / Ashita v4 addon & plugin candidate (zero code execution, zero REST API calls).
pub fn inspect_github_repo(
    raw_input: &str,
    scratch_parent: &Path,
    installed_keys: &HashSet<(HookManagerTool, HookItemKind, String)>,
) -> Result<GithubInspectReport, String> {
    let parsed = parse_github_repo_input(raw_input)?;
    let (branch, commit_sha) = fetch_github_head_sha(&parsed.owner, &parsed.repo, parsed.branch.as_deref())?;

    let stage = ScratchDir::new_in(scratch_parent, ".crystal-gh-inspect")
        .map_err(|e| format!("Create staging dir failed: {e}"))?;
    let (zip_path, unpacked) = (stage.path().join("repo.zip"), stage.path().join("unpacked"));
    download_commit_archive(&parsed.owner, &parsed.repo, &commit_sha, &zip_path)?;
    fs::create_dir_all(&unpacked).map_err(|e| format!("Create unpack dir failed: {e}"))?;
    extract_zip_archive(&zip_path, &unpacked).map_err(|e| format!("Extract GitHub archive failed: {e}"))?;

    let (mut candidates, skipped_v3, skipped_gearswap, skipped_w5) =
        discover_archive_candidates(&unpacked, &parsed.repo);
    for c in &mut candidates {
        c.already_installed = installed_keys.contains(&(c.tool, c.kind, c.name.to_ascii_lowercase()));
    }
    Ok(GithubInspectReport {
        owner: parsed.owner.clone(),
        repo: parsed.repo.clone(),
        branch,
        commit_sha,
        repo_url: parsed.web_url(),
        candidates,
        skipped_v3,
        skipped_gearswap,
        skipped_w5,
    })
}

/// Request parameters for installing a specific inspected GitHub candidate.
#[derive(Debug, Clone)]
pub struct GithubInstallRequest {
    pub owner: String,
    pub repo: String,
    pub branch: String,
    pub commit_sha: String,
    pub subpath: String,
    pub tool: HookManagerTool,
    pub kind: HookItemKind,
    pub name: String,
}

fn resolve_confined_subpath(repo_root: &Path, subpath: &str) -> Result<PathBuf, String> {
    if !is_safe_subpath(subpath) {
        return Err("Invalid repository subpath.".into());
    }
    let target = if subpath.is_empty() {
        repo_root.to_path_buf()
    } else {
        let mut p = repo_root.to_path_buf();
        for seg in subpath.split('/') {
            p.push(seg);
        }
        p
    };
    let canon_root = canonicalize_with_tail_no_symlink(repo_root)?;
    let canon_target = canonicalize_with_tail_no_symlink(&target)?;
    if !canon_target.starts_with(&canon_root) {
        return Err("Refused unconfined path inside GitHub archive.".into());
    }
    Ok(target)
}

/// Copy a GitHub addon tree using the exact same dotfile, max-depth, symlink, and `data/`
/// filters enforced by `scan_dir_capabilities_and_hash` so no unscanned file is ever written.
pub(super) fn copy_github_addon_tree(src: &Path, dst: &Path, skip_top_data: bool) -> std::io::Result<()> {
    let opts = TreeCopyOpts {
        max_depth: GITHUB_TREE_MAX_DEPTH,
        case_insensitive_dest: true,
        atomic_files: true,
        reject_src_symlinks: true,
        reject_dst_symlinks: true,
        ignore_io_errors: false,
    };
    reject_if_symlink(src)?;
    copy_tree_with(src, dst, &opts, |rel, dst_path, is_dir| {
        let leaf = rel.last().map(String::as_str).unwrap_or("");
        if leaf.starts_with('.') {
            return TreeCopyAction::Skip;
        }
        if skip_top_data && rel.len() == 1 && is_dir && leaf == "data" {
            return TreeCopyAction::Skip;
        }
        if !is_dir && leaf == "settings.xml" && fs::symlink_metadata(dst_path).is_ok() {
            return TreeCopyAction::Skip;
        }
        TreeCopyAction::Copy
    })
}

fn should_skip_top_data_for_addon(tool_dir: &Path, tool: HookManagerTool, name: &str) -> bool {
    if tool != HookManagerTool::Windower4 {
        return false;
    }
    find_case_insensitive_dir(tool_dir, "addons")
        .and_then(|ad| find_case_insensitive_dir(&ad, name))
        .and_then(|d| find_case_insensitive_dir(&d, "data"))
        .is_some()
}

#[derive(Clone, Copy)]
enum CopyEnableMode {
    Skip,
    Enable { windower_prefer_init_txt: bool },
}

fn copy_candidate_into_tool(
    tool_dir: &Path,
    ashita_ini: &str,
    tool: HookManagerTool,
    kind: HookItemKind,
    name: &str,
    src_path: &Path,
    enable_mode: CopyEnableMode,
) -> Result<(Vec<CapabilityFlag>, String), String> {
    if !is_real_dir(tool_dir) || !is_safe_hook_item_name(name) {
        return Err("Invalid target folder or item name.".into());
    }
    let prefer_init = matches!(
        enable_mode,
        CopyEnableMode::Enable {
            windower_prefer_init_txt: true
        }
    );
    match (tool, kind) {
        (_, HookItemKind::Addon) => {
            if !is_real_dir(src_path) {
                return Err(format!("Addon folder '{name}' was not found in archive."));
            }
            if tool == HookManagerTool::Windower4
                && find_case_insensitive_dir(tool_dir, "plugins")
                    .and_then(|d| find_case_insensitive_file(&d, "LuaCore.dll"))
                    .is_none()
            {
                let _ = install_windower_plugin_with_opts(tool_dir, "LuaCore", prefer_init);
            }
            let dst_addons = find_case_insensitive_dir(tool_dir, "addons").unwrap_or_else(|| tool_dir.join("addons"));
            reject_if_symlink(&dst_addons).map_err(|_| "Refused symbolic link for addons dir.".to_string())?;
            fs::create_dir_all(&dst_addons).map_err(|e| format!("Create addons dir failed: {e}"))?;
            let dst_dir = find_case_insensitive_dir(&dst_addons, name).unwrap_or_else(|| dst_addons.join(name));
            let skip_top_data = tool == HookManagerTool::Windower4
                && find_case_insensitive_dir(&dst_dir, "data").is_some();
            let (caps, hash) = scan_dir_capabilities_and_hash(src_path, skip_top_data);
            copy_github_addon_tree(src_path, &dst_dir, skip_top_data)
                .map_err(|e| format!("Install {} addon '{name}' failed: {e}", tool.label()))?;
            if let CopyEnableMode::Enable {
                windower_prefer_init_txt,
            } = enable_mode
            {
                match tool {
                    HookManagerTool::Windower4 => {
                        if !windower_prefer_init_txt
                            && !windower_init_loads_item(tool_dir, HookItemKind::Addon, name)
                        {
                            toggle_windower_autoload(tool_dir, HookItemKind::Addon, name, true)?;
                        }
                    }
                    HookManagerTool::Ashita4 => toggle_ashita_item(tool_dir, ashita_ini, HookItemKind::Addon, name, true)?,
                }
            }
            Ok((caps, hash))
        }
        (HookManagerTool::Ashita4, HookItemKind::Plugin | HookItemKind::PolPlugin) => {
            if !is_real_file(src_path) {
                return Err(format!("Plugin DLL '{name}.dll' was not found in archive."));
            }
            let expected = if kind == HookItemKind::PolPlugin {
                PeDllClassification::AshitaV4PolPlugin
            } else {
                PeDllClassification::AshitaV4Plugin
            };
            if classify_pe32_file(src_path) != expected {
                return Err(format!("'{name}.dll' is not a valid Ashita v4 {}.", kind.label()));
            }
            let hash = sha256_file_hex(src_path).map_err(|e| format!("Hash DLL failed: {e}"))?;
            let folder = if kind == HookItemKind::PolPlugin { "polplugins" } else { "plugins" };
            let dst_dir = find_case_insensitive_dir(tool_dir, folder).unwrap_or_else(|| tool_dir.join(folder));
            reject_if_symlink(&dst_dir).map_err(|_| format!("Refused symbolic link for {folder} dir."))?;
            fs::create_dir_all(&dst_dir).map_err(|e| format!("Create {folder} dir failed: {e}"))?;
            let fname = format!("{name}.dll");
            let dst = find_case_insensitive_file(&dst_dir, &fname).unwrap_or_else(|| dst_dir.join(&fname));
            copy_file_atomic_retry(src_path, &dst)
                .map_err(|e| format!("Install '{fname}' failed: {e}"))?;
            if matches!(enable_mode, CopyEnableMode::Enable { .. }) {
                toggle_ashita_item(tool_dir, ashita_ini, kind, name, true)?;
            }
            Ok((vec![CapabilityFlag::NativeDll], hash))
        }
        (HookManagerTool::Windower4, HookItemKind::Plugin | HookItemKind::PolPlugin) => {
            Err("Windower 4 third-party DLL plugins are not supported.".into())
        }
    }
}

/// Download a commit-pinned GitHub archive, install the selected addon/plugin (preserving user
/// `data/`), enable it (unless Windower `init.txt` already loads it or `windower_prefer_init_txt`
/// is set), and return the `TrackedGithubItem` record.
pub fn install_github_item(
    tool_dir: &Path,
    ashita_ini: &str,
    req: &GithubInstallRequest,
) -> Result<TrackedGithubItem, String> {
    install_github_item_with_opts(tool_dir, ashita_ini, req, false)
}

/// Variant of `install_github_item` allowing callers to pass `windower_prefer_init_txt`.
pub fn install_github_item_with_opts(
    tool_dir: &Path,
    ashita_ini: &str,
    req: &GithubInstallRequest,
    windower_prefer_init_txt: bool,
) -> Result<TrackedGithubItem, String> {
    if !is_valid_github_owner(&req.owner)
        || !is_valid_github_repo(&req.repo)
        || !is_valid_tracked_branch(&req.branch)
        || !is_valid_commit_sha(&req.commit_sha)
        || !is_safe_subpath(&req.subpath)
        || !is_safe_hook_item_name(&req.name)
    {
        return Err("Invalid GitHub install parameters.".into());
    }
    let stage = ScratchDir::new_in(tool_dir, ".crystal-gh-install")
        .map_err(|e| format!("Create staging dir failed: {e}"))?;
    let (zip_path, unpacked) = (stage.path().join("repo.zip"), stage.path().join("unpacked"));
    download_commit_archive(&req.owner, &req.repo, &req.commit_sha, &zip_path)?;
    fs::create_dir_all(&unpacked).map_err(|e| format!("Create unpack dir failed: {e}"))?;
    extract_zip_archive(&zip_path, &unpacked).map_err(|e| format!("Extract GitHub archive failed: {e}"))?;

    let repo_root = find_unpacked_repo_root(&unpacked);
    let src_path = resolve_confined_subpath(&repo_root, &req.subpath)?;
    let (caps, content_hash) = copy_candidate_into_tool(
        tool_dir,
        ashita_ini,
        req.tool,
        req.kind,
        &req.name,
        &src_path,
        CopyEnableMode::Enable {
            windower_prefer_init_txt,
        },
    )?;

    Ok(TrackedGithubItem {
        tool: req.tool,
        kind: req.kind,
        name: req.name.clone(),
        owner: req.owner.clone(),
        repo: req.repo.clone(),
        branch: req.branch.clone(),
        subpath: req.subpath.clone(),
        installed_sha: req.commit_sha.to_ascii_lowercase(),
        installed_content_hash: content_hash,
        approved_capabilities: caps,
        latest_remote_sha: None,
        pending_capability_review: Vec::new(),
        last_checked_unix: unix_now_secs(),
    })
}

/// Outcome of checking remote HEAD SHAs across all tracked GitHub addons (deduped by repo+branch).
#[derive(Debug, Clone)]
pub struct GithubUpdateCheckReport {
    pub updated_items: Vec<TrackedGithubItem>,
    pub updates_found: usize,
    pub failed_repos: Vec<String>,
}

/// Zero-quota batch update check for all tracked GitHub items via `info/refs` (deduped per repo).
pub fn check_tracked_github_updates(items: &[TrackedGithubItem]) -> GithubUpdateCheckReport {
    let mut repo_cache: BTreeMap<(String, String, String), Result<String, String>> = BTreeMap::new();
    let now = unix_now_secs();
    let mut out = items.to_vec();
    let mut failed_repos = Vec::new();
    let mut updates_found = 0usize;

    for it in &mut out {
        let key = (it.owner.to_ascii_lowercase(), it.repo.to_ascii_lowercase(), it.branch.clone());
        let res = repo_cache.entry(key).or_insert_with(|| {
            let br_opt = (!it.branch.is_empty() && it.branch != "HEAD").then_some(it.branch.as_str());
            fetch_github_head_sha(&it.owner, &it.repo, br_opt).map(|(_, sha)| sha)
        });
        match res {
            Ok(remote_sha) => {
                it.last_checked_unix = now;
                if !remote_sha.eq_ignore_ascii_case(&it.installed_sha) {
                    if it.latest_remote_sha.as_deref() != Some(remote_sha.as_str()) {
                        it.pending_capability_review.clear();
                    }
                    it.latest_remote_sha = Some(remote_sha.clone());
                    updates_found += 1;
                } else {
                    it.latest_remote_sha = None;
                    it.pending_capability_review.clear();
                }
            }
            Err(_) => {
                let slug = it.repo_slug();
                if !failed_repos.contains(&slug) {
                    failed_repos.push(slug);
                }
            }
        }
    }
    GithubUpdateCheckReport { updated_items: out, updates_found, failed_repos }
}

/// Result of updating one tracked GitHub addon with the capability-diff safety gate.
#[derive(Debug, Clone)]
pub enum GithubUpdateOutcome {
    Updated(TrackedGithubItem),
    UnchangedSubpath(TrackedGithubItem),
    PausedNewCapabilities {
        item: TrackedGithubItem,
        added: Vec<CapabilityFlag>,
    },
}

/// Apply an already-unpacked GitHub archive root against `item` with the capability-diff +
/// TOCTOU commit-SHA approval gate (extracted so tests verify every gate without network I/O).
pub(super) fn apply_unpacked_github_update(
    tool_dir: &Path,
    ashita_ini: &str,
    item: &TrackedGithubItem,
    unpacked_dir: &Path,
    target_sha: &str,
    approved_target_sha: Option<&str>,
) -> Result<GithubUpdateOutcome, String> {
    let repo_root = find_unpacked_repo_root(unpacked_dir);
    let src_path = resolve_confined_subpath(&repo_root, &item.subpath)?;

    let (new_caps, new_hash) = match item.kind {
        HookItemKind::Addon => {
            if !is_real_dir(&src_path) {
                return Err(format!("Path '{}' no longer exists in {}.", item.subpath, item.repo_slug()));
            }
            let skip_top_data = should_skip_top_data_for_addon(tool_dir, item.tool, &item.name);
            scan_dir_capabilities_and_hash(&src_path, skip_top_data)
        }
        HookItemKind::Plugin | HookItemKind::PolPlugin => {
            if !is_real_file(&src_path) {
                return Err(format!("File '{}' no longer exists in {}.", item.subpath, item.repo_slug()));
            }
            let hash = sha256_file_hex(&src_path).map_err(|e| format!("Hash DLL failed: {e}"))?;
            (vec![CapabilityFlag::NativeDll], hash)
        }
    };

    // Mono-repo optimization: if this addon's own files did not change, advance commit SHA cleanly.
    if !item.installed_content_hash.is_empty() && new_hash == item.installed_content_hash {
        let mut unchanged = item.clone();
        unchanged.installed_sha = target_sha.to_ascii_lowercase();
        unchanged.latest_remote_sha = None;
        unchanged.pending_capability_review.clear();
        unchanged.last_checked_unix = unix_now_secs();
        return Ok(GithubUpdateOutcome::UnchangedSubpath(unchanged));
    }

    // Bind explicit approval strictly to the exact reviewed commit SHA so a race against a newer
    // push can never approve unreviewed code.
    let approval_matches = approved_target_sha.is_some_and(|exp| {
        is_valid_commit_sha(exp)
            && exp.eq_ignore_ascii_case(target_sha)
            && !item.pending_capability_review.is_empty()
    });

    // Capability-diff safety gate: block silent updates if new risky capabilities appeared,
    // or whenever a compiled DLL binary changed (native payloads cannot be capability-diffed).
    let mut added = added_capabilities(&item.approved_capabilities, &new_caps);
    if !approval_matches
        && new_caps.contains(&CapabilityFlag::NativeDll)
        && !added.contains(&CapabilityFlag::NativeDll)
    {
        added.push(CapabilityFlag::NativeDll);
    }
    if !approval_matches && !added.is_empty() {
        let mut paused = item.clone();
        paused.latest_remote_sha = Some(target_sha.to_ascii_lowercase());
        paused.pending_capability_review = added.clone();
        paused.last_checked_unix = unix_now_secs();
        return Ok(GithubUpdateOutcome::PausedNewCapabilities { item: paused, added });
    }

    let _ = copy_candidate_into_tool(
        tool_dir,
        ashita_ini,
        item.tool,
        item.kind,
        &item.name,
        &src_path,
        CopyEnableMode::Skip,
    )?;
    let mut updated = item.clone();
    updated.installed_sha = target_sha.to_ascii_lowercase();
    updated.installed_content_hash = new_hash;
    updated.approved_capabilities = new_caps;
    updated.latest_remote_sha = None;
    updated.pending_capability_review.clear();
    updated.last_checked_unix = unix_now_secs();
    Ok(GithubUpdateOutcome::Updated(updated))
}

/// Update one tracked GitHub addon/plugin to `target_sha` (or fresh `info/refs` HEAD).
/// If `approved_target_sha` does not match `target_sha` (or `pending_capability_review` is empty)
/// and the new commit introduces capabilities or changes a compiled DLL, pauses without touching
/// disk and returns `PausedNewCapabilities`.
pub fn update_tracked_github_item(
    tool_dir: &Path,
    ashita_ini: &str,
    item: &TrackedGithubItem,
    approved_target_sha: Option<&str>,
) -> Result<GithubUpdateOutcome, String> {
    if !is_valid_github_owner(&item.owner)
        || !is_valid_github_repo(&item.repo)
        || !is_valid_tracked_branch(&item.branch)
    {
        return Err("Invalid GitHub repository tracking metadata.".into());
    }
    let target_sha = match item.latest_remote_sha.as_deref().filter(|s| is_valid_commit_sha(s)) {
        Some(sha) => sha.to_ascii_lowercase(),
        None => {
            let br_opt = (!item.branch.is_empty() && item.branch != "HEAD").then_some(item.branch.as_str());
            fetch_github_head_sha(&item.owner, &item.repo, br_opt)?.1
        }
    };
    if target_sha.eq_ignore_ascii_case(&item.installed_sha) {
        let mut clean = item.clone();
        clean.latest_remote_sha = None;
        clean.pending_capability_review.clear();
        clean.last_checked_unix = unix_now_secs();
        return Ok(GithubUpdateOutcome::UnchangedSubpath(clean));
    }

    let stage = ScratchDir::new_in(tool_dir, ".crystal-gh-update")
        .map_err(|e| format!("Create staging dir failed: {e}"))?;
    let (zip_path, unpacked) = (stage.path().join("repo.zip"), stage.path().join("unpacked"));
    download_commit_archive(&item.owner, &item.repo, &target_sha, &zip_path)?;
    fs::create_dir_all(&unpacked).map_err(|e| format!("Create unpack dir failed: {e}"))?;
    extract_zip_archive(&zip_path, &unpacked).map_err(|e| format!("Extract GitHub archive failed: {e}"))?;

    apply_unpacked_github_update(tool_dir, ashita_ini, item, &unpacked, &target_sha, approved_target_sha)
}

/// Disable and uninstall a custom Ashita v4 addon or plugin, preserving `config/` user data.
pub fn uninstall_ashita_item(
    ashita_dir: &Path,
    ashita_ini: &str,
    kind: HookItemKind,
    name: &str,
) -> Result<(), String> {
    if !is_safe_hook_item_name(name) || name.eq_ignore_ascii_case("libs") || !is_real_dir(ashita_dir) {
        return Err("Invalid Ashita item name.".into());
    }
    if kind == HookItemKind::Plugin && name.eq_ignore_ascii_case("addons") {
        return Err("Cannot uninstall Ashita's core addons plugin.".into());
    }
    let _ = toggle_ashita_item(ashita_dir, ashita_ini, kind, name, false);
    let canon_root = canonicalize_with_tail_no_symlink(ashita_dir)?;
    match kind {
        HookItemKind::Plugin | HookItemKind::PolPlugin => {
            let folder = if kind == HookItemKind::PolPlugin { "polplugins" } else { "plugins" };
            if let Some(pdir) = find_case_insensitive_dir(ashita_dir, folder)
                && let Some(dll) = find_case_insensitive_file(&pdir, &format!("{name}.dll"))
            {
                let (canon_pdir, canon_dll) = (
                    canonicalize_with_tail_no_symlink(&pdir)?,
                    canonicalize_with_tail_no_symlink(&dll)?,
                );
                if !canon_pdir.starts_with(&canon_root)
                    || canon_pdir == canon_root
                    || !canon_dll.starts_with(&canon_pdir)
                    || !is_real_dir(&pdir)
                    || !is_real_file(&dll)
                {
                    return Err("Refused unconfined plugin path.".into());
                }
                fs::remove_file(&dll).map_err(|e| format!("Remove '{name}.dll' failed: {e}"))?;
            }
        }
        HookItemKind::Addon => {
            if let Some(adir) = find_case_insensitive_dir(ashita_dir, "addons")
                && let Some(target) = find_case_insensitive_dir(&adir, name)
            {
                let (canon_adir, canon_target) =
                    (canonicalize_with_tail_no_symlink(&adir)?, canonicalize_with_tail_no_symlink(&target)?);
                if !canon_adir.starts_with(&canon_root)
                    || !canon_target.starts_with(&canon_adir)
                    || canon_target == canon_adir
                    || !is_real_dir(&target)
                {
                    return Err("Refused unconfined addon folder.".into());
                }
                reject_symlinks_in_tree(&target).map_err(|_| format!("Refused symbolic link inside '{name}'."))?;
                fs::remove_dir_all(&target).map_err(|e| format!("Remove '{name}' failed: {e}"))?;
            }
        }
    }
    Ok(())
}
