//! Signed launcher auto-update channel and atomic self-update helper.
//!
//! Uses in-process RFC 8032 Ed25519 + SHA-512 + SHA-256 verification and SemVer 2.0
//! comparison. Compatible with Crystal Launcher 1.2.9's `launcher-update.json` release asset
//! (Windows) and `launcher-update-linux-x86_64.json` (Linux). Downloaded archives are verified
//! and staged under `<data_dir>/updates/`; clicking **Install & Restart** hands off to a
//! detached copy of this binary (`--apply-launcher-update`) that re-verifies SHA-256, swaps
//! files with rollback, and relaunches without stopping running FFXI processes.

mod apply;
mod ed25519;
mod swap;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod win_relaunch;

use apply::verify_signed_envelope_for_archive;
pub use apply::{run_apply_helper_if_requested, start_apply_update};

use crate::http::{stream_https_to_writer, HttpError, RequestOpts};
use crate::locale::phrase;
use crate::util::{
    decode_hex_array, is_real_dir, is_real_file, sha256_file_bounded, write_private_atomic, ScratchDir,
};
use serde::Deserialize;
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const RELEASES_BASE_URL: &str =
    "https://github.com/Offset437/FFXI-Crystal-Launcher/releases/download";
pub const RELEASES_LATEST_BASE_URL: &str =
    "https://github.com/Offset437/FFXI-Crystal-Launcher/releases/latest/download";
/// Public Ed25519 verification key published with Crystal Launcher releases.
pub const RELEASE_PUBLIC_KEY_HEX: &str =
    "ba31195ae6c4b8a98d97521adbeb57d0840d2ed9d3f2fed9d86f1c46e6d1d761";

pub(super) const ARCHIVE_LIMIT: u64 = 256 * 1024 * 1024;
pub(super) const METADATA_LIMIT: u64 = 32 * 1024;

pub(super) static LAST_VERIFIED_ENVELOPE: Mutex<Option<Vec<u8>>> = Mutex::new(None);

pub(super) fn sig_sidecar_path(archive: &Path) -> PathBuf {
    let fname = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "release".into());
    archive.with_file_name(format!("{fname}.sig.json"))
}

pub type ReleaseResult<T> = std::result::Result<T, &'static str>;
type FetchFn = fn(&str, u64, &mut dyn Write) -> ReleaseResult<bool>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCheck {
    Unpublished,
    Current,
    Available(SignedRelease),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    pub version: String,
    pub filename: String,
    pub url: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ReleaseUpdateState {
    #[default]
    Idle,
    Checking,
    Unpublished,
    UpToDate,
    Available(SignedRelease),
    Downloading {
        version: String,
    },
    Downloaded {
        version: String,
        path: PathBuf,
        sha256: [u8; 32],
    },
    Applying {
        version: String,
    },
    Failed(String),
}

impl SignedRelease {
    /// Download and SHA-256-verify this release archive into `<updates_dir>/v<ver>-<os>/<filename>`.
    pub fn download(&self, updates_dir: &Path) -> ReleaseResult<PathBuf> {
        self.stage_with(updates_dir, fetch_https)
    }

    fn stage_with(&self, updates_dir: &Path, get: FetchFn) -> ReleaseResult<PathBuf> {
        fs::create_dir_all(updates_dir).map_err(|_| storage_error())?;
        let release_dir = updates_dir.join(format!("v{}-{}", self.version, std::env::consts::OS));
        let destination = release_dir.join(&self.filename);
        if let Ok(meta) = fs::symlink_metadata(&release_dir) {
            if !meta.file_type().is_symlink()
                && meta.is_dir()
                && self.verify_file(&destination).is_ok()
            {
                return Ok(destination);
            }
            if !meta.file_type().is_symlink() && meta.is_dir() {
                fs::remove_dir_all(&release_dir).map_err(|_| storage_error())?;
            } else {
                fs::remove_file(&release_dir).map_err(|_| storage_error())?;
            }
        }
        let scratch =
            ScratchDir::new_in(updates_dir, ".crystal-release").map_err(|_| storage_error())?;
        let staged_path = scratch.path().join(&self.filename);
        let mut file = File::create_new(&staged_path).map_err(|_| storage_error())?;
        if !get(&self.url, self.size, &mut file)? {
            return Err(phrase(
                "The signed archive is missing from the release.",
                "署名されたアーカイブがリリースにありません。",
            ));
        }
        file.sync_all().map_err(|_| storage_error())?;
        drop(file);
        self.verify_file(&staged_path)?;
        if fs::rename(scratch.path(), &release_dir).is_err() {
            self.verify_file(&destination)?;
        }
        let cached_env = LAST_VERIFIED_ENVELOPE
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(env_bytes) = cached_env
            && verify_signed_envelope_for_archive(&env_bytes, &self.sha256, &destination).is_ok()
        {
            let _ = write_private_atomic(&sig_sidecar_path(&destination), &env_bytes);
        }
        Ok(destination)
    }

    fn verify_file(&self, path: &Path) -> ReleaseResult<()> {
        if !fs::symlink_metadata(path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() == self.size)
        {
            return Err(integrity_error());
        }
        let (digest, total) = sha256_file_bounded(path, Some(self.size)).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData {
                integrity_error()
            } else {
                storage_error()
            }
        })?;
        if total != self.size || digest != self.sha256 {
            return Err(integrity_error());
        }
        Ok(())
    }
}

pub fn updates_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("updates")
}

/// Remove any leftover update-helper binaries or markers left over from a previous upgrade,
/// logging and returning any `apply-error-*.txt` diagnostics before removing them.
pub fn clean_stale_apply_helpers(updates_dir: &Path) -> Vec<String> {
    let mut logged_errors = Vec::new();
    let Ok(entries) = fs::read_dir(updates_dir) else {
        return logged_errors;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let p = entry.path();
        if name_str.starts_with("apply-error-") {
            if is_real_file(&p)
                && let Ok(mut f) = File::open(&p)
            {
                let mut buf = Vec::with_capacity(512);
                let _ = (&mut f).take(4096).read_to_end(&mut buf);
                let msg: String = String::from_utf8_lossy(&buf)
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !msg.is_empty() {
                    append_release_error_to_log(updates_dir, &msg);
                    logged_errors.push(msg);
                }
            }
            let _ = fs::remove_file(&p);
            continue;
        }
        if name_str.starts_with("apply-helper")
            || name_str.starts_with("helper-ready")
            || name_str.starts_with("helper-cancel")
            || name_str.starts_with(".crystal-apply-")
            || name_str.starts_with(".crystal-release-")
        {
            if is_real_dir(&p) {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    logged_errors
}

/// Remove stale `.crystal-inuse-*` directories and legacy `.crystal-inuse-pol-*.exe` files
/// left in `install_dir` when a previous self-update replaced `pol.exe` while FFXI boxes were
/// still running. Active Windows processes keep their EXE locked so removal silently skips them.
pub fn clean_stale_inuse_pol_files(install_dir: &Path) {
    let Ok(entries) = fs::read_dir(install_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".crystal-inuse-") {
            continue;
        }
        let p = entry.path();
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        if is_real_dir(&p) {
            let _ = fs::remove_dir_all(&p);
        } else if is_real_file(&p) {
            let _ = fs::remove_file(&p);
        }
    }
}

pub(super) fn append_release_error_to_log(updates_dir: &Path, msg: &str) {
    let Some(data_dir) = updates_dir.parent() else {
        return;
    };
    let log_path = data_dir.join("crystal.log");
    if fs::symlink_metadata(&log_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&log_path) {
        let stamp = chrono::Local::now().format("%H:%M:%S%.3f");
        let _ = writeln!(
            f,
            "[{stamp}] [WARN] [release] Previous launcher self-update failed: {msg}"
        );
    }
}

/// Acknowledge a clean startup to Crystal Launcher 1.2.9's in-place self-updater helper.
///
/// When a 1.2.9 installation auto-updates to 1.3.0+, its helper writes
/// `.crystal-previous-<pid>-<stamp>/awaiting-start` beside the launcher executable and waits
/// for the new version to delete that marker before considering the update successful.
pub fn acknowledge_v1_update_started() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(folder) = exe.parent() else {
        return;
    };
    acknowledge_v1_update_started_in(folder);
}

pub(super) fn acknowledge_v1_update_started_in(folder: &Path) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".crystal-previous-") {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let awaiting = path.join("awaiting-start");
        if awaiting.exists() {
            let _ = fs::remove_file(&awaiting);
        }
        // Clean up finished backup folders from earlier updates (never delete failed-restore backups).
        if !path.join("restore-failed.txt").exists() && !awaiting.exists() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}


pub fn check_for_update() -> ReleaseResult<ReleaseCheck> {
    let key = decode_hex_array::<32>(RELEASE_PUBLIC_KEY_HEX).ok_or_else(signature_error)?;
    check_with(fetch_https, &key, feed_platform()?, env!("CARGO_PKG_VERSION"))
}

pub(super) fn manifest_filename(platform: &str) -> &'static str {
    match platform {
        "windows-x86_64" => "launcher-update.json",
        "linux-x86_64" => "launcher-update-linux-x86_64.json",
        _ => "launcher-update.json",
    }
}

pub(super) fn check_with(
    get: FetchFn,
    public_key: &[u8; 32],
    platform: &str,
    running_version: &str,
) -> ReleaseResult<ReleaseCheck> {
    let mut bytes = Vec::new();
    let feed = format!("{RELEASES_LATEST_BASE_URL}/{}", manifest_filename(platform));
    if !get(&feed, METADATA_LIMIT, &mut bytes)? {
        return Ok(ReleaseCheck::Unpublished);
    }
    let payload_text = authenticate_envelope(&bytes, public_key)?;
    let check = interpret_signed_payload(&payload_text, platform, running_version)?;
    if matches!(check, ReleaseCheck::Available(_))
        && let Ok(mut slot) = LAST_VERIFIED_ENVELOPE.lock()
    {
        *slot = Some(bytes);
    }
    Ok(check)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManifestPayload {
    format: u32,
    platform: String,
    version: String,
    url: String,
    size: u64,
    sha256: String,
}

pub(super) fn authenticate_envelope(bytes: &[u8], public_key: &[u8; 32]) -> ReleaseResult<String> {
    if bytes.len() as u64 > METADATA_LIMIT {
        return Err(manifest_error());
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| signature_error())?;
    let signature = decode_hex_array::<64>(&envelope.signature).ok_or_else(signature_error)?;
    if !ed25519::verify(public_key, envelope.payload.as_bytes(), &signature) {
        return Err(signature_error());
    }
    Ok(envelope.payload)
}

pub(super) fn interpret_signed_payload(
    text: &str,
    platform: &str,
    running: &str,
) -> ReleaseResult<ReleaseCheck> {
    let payload: ManifestPayload = serde_json::from_str(text).map_err(|_| manifest_error())?;
    let version = SemVer::parse(&payload.version).ok_or_else(manifest_error)?;
    if version.major == 0
        || !version.build.is_empty()
        || payload.format != 1
        || payload.platform != platform
        || payload.size == 0
        || payload.size > ARCHIVE_LIMIT
    {
        return Err(manifest_error());
    }
    let allowed_filenames: Vec<String> = match platform {
        "windows-x86_64" => vec![
            format!("Crystal-Launcher-{}-Windows-x86_64.zip", payload.version),
            format!("Crystal-Launcher-{}.zip", payload.version),
        ],
        "linux-x86_64" => vec![format!(
            "Crystal-Launcher-{}-Linux-x86_64.tar.gz",
            payload.version
        )],
        _ => return Err(manifest_error()),
    };
    let Some(filename) = allowed_filenames.into_iter().find(|fname| {
        let expected_url = format!("{RELEASES_BASE_URL}/v{}/{fname}", payload.version);
        payload.url == expected_url
    }) else {
        return Err(manifest_error());
    };
    let expected_url = format!("{RELEASES_BASE_URL}/v{}/{filename}", payload.version);
    let sha256 = decode_hex_array::<32>(&payload.sha256).ok_or_else(manifest_error)?;
    let running_ver = SemVer::parse(running).ok_or_else(manifest_error)?;
    if version.cmp_precedence(&running_ver) != Ordering::Greater {
        return Ok(ReleaseCheck::Current);
    }
    if version.major == 1 && version.minor < 3 {
        return Err(manifest_error());
    }
    Ok(ReleaseCheck::Available(SignedRelease {
        version: payload.version,
        filename,
        url: expected_url,
        size: payload.size,
        sha256,
    }))
}

pub(super) fn feed_platform() -> ReleaseResult<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("windows-x86_64"),
        ("linux", "x86_64") => Ok("linux-x86_64"),
        _ => Err(phrase(
            "Launcher updates are unavailable for this platform.",
            "この環境用のランチャー更新はありません。",
        )),
    }
}

pub(super) fn storage_error() -> &'static str {
    phrase(
        "Could not stage the archive in the launcher updates folder.",
        "ランチャーの更新フォルダーにアーカイブを保存できませんでした。",
    )
}

pub(super) fn integrity_error() -> &'static str {
    phrase(
        "The archive failed its signed size or SHA-256 check.",
        "アーカイブのサイズまたは SHA-256 が署名された値と一致しません。",
    )
}

pub(super) fn manifest_error() -> &'static str {
    phrase(
        "The signed manifest does not describe a valid Crystal Launcher archive for this platform.",
        "署名されたマニフェストにこの環境用の有効なアーカイブがありません。",
    )
}

pub(super) fn signature_error() -> &'static str {
    phrase(
        "The release signature could not be verified.",
        "リリースの署名を検証できませんでした。",
    )
}

pub(super) fn fetch_https(url: &str, limit: u64, target: &mut dyn Write) -> ReleaseResult<bool> {
    let opts = RequestOpts {
        connect_timeout_secs: 10,
        max_time_secs: 180,
        max_bytes: limit,
        ..RequestOpts::default()
    };
    stream_https_to_writer(url, &opts, target).map_err(|err| match err {
        HttpError::MissingCurl => phrase(
            "System curl is required for launcher updates.",
            "ランチャー更新にはシステムの curl が必要です。",
        ),
        HttpError::TooLarge(_) => integrity_error(),
        _ => phrase(
            "Could not reach the launcher release feed.",
            "ランチャーのリリースに接続できませんでした。",
        ),
    })
}

/// Strict SemVer 2.0 parser and precedence comparator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
    build: String,
}

impl SemVer {
    fn parse(input: &str) -> Option<Self> {
        let (core_pre, build) = match input.split_once('+') {
            Some((a, b)) if !b.is_empty() && b.split('.').all(is_ident) => (a, b.to_string()),
            Some(_) => return None,
            None => (input, String::new()),
        };
        let (core, pre) = match core_pre.split_once('-') {
            Some((a, p)) => {
                if p.is_empty() {
                    return None;
                }
                let mut parts = Vec::new();
                for part in p.split('.') {
                    if !is_ident(part) {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit())
                        && part.len() > 1
                        && part.starts_with('0')
                    {
                        return None;
                    }
                    parts.push(part.to_string());
                }
                (a, parts)
            }
            None => (core_pre, Vec::new()),
        };
        let mut nums = core.split('.');
        let major = parse_numeric_ident(nums.next()?)?;
        let minor = parse_numeric_ident(nums.next()?)?;
        let patch = parse_numeric_ident(nums.next()?)?;
        if nums.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
            build,
        })
    }

    fn cmp_precedence(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = match (a.parse::<u128>(), b.parse::<u128>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_numeric_ident(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

