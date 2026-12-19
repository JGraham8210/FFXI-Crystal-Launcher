use crystal_ipc::LogLevel;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

const DEFAULT_RING_CAPACITY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}

/// Thread-safe in-memory ring buffer backing the built-in virtualized Logs tab and diagnostic export,
/// with optional buffered mirroring to `<data_dir>\crystal.log` (flushed immediately on warnings,
/// errors, explicit `flush()`, and `Drop`).
#[derive(Debug, Clone)]
pub struct LogRing {
    inner: Arc<Mutex<VecDeque<LogEntry>>>,
    file: Arc<Mutex<Option<BufWriter<File>>>>,
    capacity: usize,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new(DEFAULT_RING_CAPACITY)
    }
}

impl Drop for LogRing {
    fn drop(&mut self) {
        self.flush();
    }
}

impl LogRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity.min(1024)))),
            file: Arc::new(Mutex::new(None)),
            capacity: capacity.max(64),
        }
    }

    /// Create a `LogRing` that mirrors log lines to `log_path` (fresh per run) through a
    /// buffered writer, flushing immediately on warnings/errors and on `Drop`.
    pub fn with_file(capacity: usize, log_path: impl AsRef<Path>) -> Self {
        let ring = Self::new(capacity);
        let path = log_path.as_ref();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const LINUX_O_NOFOLLOW: i32 = 0o100_000;
            #[cfg(all(
                target_os = "linux",
                not(any(target_arch = "aarch64", target_arch = "arm"))
            ))]
            const LINUX_O_NOFOLLOW: i32 = 0o400_000;
            #[cfg(target_os = "linux")]
            opts.custom_flags(LINUX_O_NOFOLLOW);
        }
        if let Ok(f) = opts.open(path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            let mut writer = BufWriter::new(f);
            let banner = format!(
                "=== Crystal Launcher session started {} ===\n",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
            );
            let _ = writer.write_all(banner.as_bytes());
            let _ = writer.flush();
            if let Ok(mut guard) = ring.file.lock() {
                *guard = Some(writer);
            }
        }
        ring
    }

    pub fn push(&self, level: LogLevel, target: impl Into<String>, message: impl Into<String>) {
        let timestamp = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
        let entry = LogEntry {
            timestamp,
            level,
            target: target.into(),
            message: message.into(),
        };
        let line = format_log_line(&entry);
        if let Ok(mut guard) = self.inner.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
        if let Ok(mut fguard) = self.file.lock()
            && let Some(ref mut f) = *fguard
        {
            let _ = f.write_all(line.as_bytes());
            if matches!(level, LogLevel::Warn | LogLevel::Error) {
                let _ = f.flush();
            }
        }
    }

    /// Flush any buffered log lines to the backing `crystal.log` file.
    pub fn flush(&self) {
        if let Ok(mut fguard) = self.file.lock()
            && let Some(ref mut f) = *fguard
        {
            let _ = f.flush();
        }
    }

    pub fn info(&self, target: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Info, target, message);
    }

    pub fn warn(&self, target: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Warn, target, message);
    }

    pub fn error(&self, target: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Error, target, message);
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.inner
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn latest(&self) -> Option<LogEntry> {
        self.inner.lock().ok().and_then(|g| g.back().cloned())
    }

    pub fn export_plain_text(&self) -> String {
        let mut out = String::new();
        for e in self.snapshot() {
            out.push_str(&format_log_line(&e));
        }
        out
    }

    /// Export diagnostics with account names, POL IDs, SE usernames, secrets/tokens, and local
    /// user/home paths (native, slash-flipped, and Wine/Proton forms) redacted.
    pub fn export_sanitized_text(&self, sensitive_tokens: &[String]) -> String {
        sanitize_log_text(&self.export_plain_text(), sensitive_tokens)
    }
}

/// Scrub sensitive account/credential tokens, structured bearer/OTP/password patterns, and local
/// user/home paths (native, forward-slash, and Wine/Proton forms) from diagnostic or live log text.
pub fn sanitize_log_text(raw: &str, sensitive_tokens: &[String]) -> String {
    let mut text = raw.to_string();
    let mut owned: Vec<String> = sensitive_tokens
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| t.len() >= 3)
        .collect();

    for env_key in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(env_key) {
            push_home_path_variants(&mut owned, &home);
        }
    }
    for user_key in ["USER", "USERNAME"] {
        if let Ok(user) = std::env::var(user_key) {
            push_username_path_variants(&mut owned, &user);
        }
    }

    // Scrub longest tokens first so partial substrings never leave fragments behind.
    owned.sort_by_key(|t| std::cmp::Reverse(t.len()));
    owned.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    for tok in &owned {
        text = replace_ascii_case_insensitive(&text, tok, "[redacted]");
    }
    text = scrub_arbitrary_user_paths(&text);
    scrub_structured_secrets(&text)
}

fn push_home_path_variants(owned: &mut Vec<String>, home: &str) {
    let trimmed = home.trim().trim_end_matches(['/', '\\']);
    if trimmed.len() < 4 {
        return;
    }
    owned.push(trimmed.to_string());
    let fwd = trimmed.replace('\\', "/");
    let back = trimmed.replace('/', "\\");
    owned.push(fwd.clone());
    owned.push(back.clone());
    if trimmed.starts_with('/') {
        owned.push(format!("Z:{back}"));
        owned.push(format!("Z:{fwd}"));
    }
}

fn push_username_path_variants(owned: &mut Vec<String>, user: &str) {
    let u = user.trim();
    if u.len() < 3 {
        return;
    }
    for prefix in [
        "/home/",
        "/Users/",
        "/run/media/",
        "/media/",
        "C:\\Users\\",
        "C:/Users/",
        "C:\\users\\",
        "C:/users/",
        "\\Users\\",
        "\\home\\",
    ] {
        owned.push(format!("{prefix}{u}"));
    }
}

fn scrub_known_user_dir_prefix(s: &str, prefix: &str, sep: char) -> String {
    let p_low = prefix.to_ascii_lowercase();
    let mut current = s.to_string();
    loop {
        let c_low = current.to_ascii_lowercase();
        let mut replaced = false;
        let mut search_from = 0usize;
        while let Some(rel) = c_low[search_from..].find(&p_low) {
            let start = search_from + rel;
            let user_start = start + prefix.len();
            if !current.is_char_boundary(start) || !current.is_char_boundary(user_start) {
                search_from = user_start.min(current.len());
                continue;
            }
            let rest = &current[user_start..];
            if rest.starts_with("[redacted]") {
                search_from = user_start + "[redacted]".len();
                if search_from >= current.len() {
                    break;
                }
                continue;
            }
            let seg_len = rest
                .find([sep, '/', '\\', ' ', '\t', '\r', '\n', '"', '\'', ')', ']', ',', ';'])
                .unwrap_or(rest.len());
            let seg = &rest[..seg_len];
            if !seg.is_empty()
                && !seg.eq_ignore_ascii_case("Public")
                && !seg.eq_ignore_ascii_case("Default")
                && !seg.eq_ignore_ascii_case("All Users")
                && !seg.eq_ignore_ascii_case("Default User")
            {
                let mut next = String::with_capacity(current.len());
                next.push_str(&current[..user_start]);
                next.push_str("[redacted]");
                next.push_str(&rest[seg_len..]);
                current = next;
                replaced = true;
                break;
            }
            let advance = if seg_len > 0 {
                seg_len
            } else {
                rest.chars().next().map(char::len_utf8).unwrap_or(1)
            };
            search_from = user_start + advance;
            if search_from >= current.len() {
                break;
            }
        }
        if !replaced {
            break;
        }
    }
    current
}

fn scrub_arbitrary_user_paths(input: &str) -> String {
    let mut out = input.to_string();
    for (prefix, sep) in [
        ("/home/", '/'),
        ("/Users/", '/'),
        ("/run/media/", '/'),
        ("/media/", '/'),
        ("\\Users\\", '\\'),
        ("\\home\\", '\\'),
        (":/Users/", '/'),
    ] {
        out = scrub_known_user_dir_prefix(&out, prefix, sep);
    }
    out
}

fn scrub_structured_secrets(input: &str) -> String {
    let mut text = scrub_uri_scheme(input, "otpauth://");
    for key in [
        "--password=",
        "--pass=",
        "password=",
        "pol_password=",
        "se_password=",
        "lsb_password=",
        "totp_secret=",
        "CRYSTAL_IPC_TOKEN=",
    ] {
        text = scrub_kv_secret(&text, key);
    }
    text
}

fn scrub_uri_scheme(haystack: &str, scheme: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let needle = scheme.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle) {
        let start = cursor + rel;
        out.push_str(&haystack[cursor..start]);
        let rest = &haystack[start..];
        let end_rel = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(rest.len());
        out.push_str(scheme);
        out.push_str("[redacted]");
        cursor = start + end_rel;
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn scrub_kv_secret(haystack: &str, key_eq: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let needle = key_eq.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle) {
        let start = cursor + rel;
        let val_start = start + key_eq.len();
        out.push_str(&haystack[cursor..val_start]);
        let rest = &haystack[val_start..];
        let end_rel = if let Some(q) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            rest[1..]
                .find(q)
                .map(|i| i + 2)
                .unwrap_or(rest.len())
        } else {
            rest.find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
                .unwrap_or(rest.len())
        };
        out.push_str("[redacted]");
        cursor = val_start + end_rel;
    }
    out.push_str(&haystack[cursor..]);
    out
}

/// Remove archived diagnostic `.log` files older than `max_age_days` (never touches active `crystal.log`).
pub fn prune_old_logs(data_dir: &Path, max_age_days: u64) -> usize {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return 0;
    };
    let cutoff = std::time::Duration::from_secs(max_age_days.saturating_mul(86_400));
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".log") || name.eq_ignore_ascii_case("crystal.log") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(modified)
            && age > cutoff
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let lower_h = haystack.to_ascii_lowercase();
    let lower_n = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower_h[cursor..].find(&lower_n) {
        let start = cursor + rel;
        out.push_str(&haystack[cursor..start]);
        out.push_str(replacement);
        cursor = start + needle.len();
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn format_log_line(e: &LogEntry) -> String {
    let lvl = match e.level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO ",
        LogLevel::Warn => "WARN ",
        LogLevel::Error => "ERROR",
    };
    format!("[{}] {} [{}] {}\n", e.timestamp, lvl, e.target, e.message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_export_redacts_account_names_and_pol_ids_case_insensitively() {
        let ring = LogRing::default();
        ring.info("accounts", "Launching 'Hero' (POL ID abcd1234)");
        let out = ring.export_sanitized_text(&["Hero".into(), "ABCD1234".into()]);
        assert!(!out.contains("Hero"));
        assert!(!out.contains("abcd1234"));
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn sanitized_export_scrubs_native_and_wine_home_paths() {
        let ring = LogRing::default();
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim().trim_end_matches('/');
            let wine_home = format!("Z:{}", trimmed.replace('/', "\\"));
            ring.info("runner", format!("Opening {trimmed}/Games and {wine_home}\\Games"));
            let out = ring.export_sanitized_text(&[]);
            assert!(!out.contains(trimmed));
            assert!(!out.contains(&wine_home));
        }
    }

    #[test]
    fn buffered_file_flushes_on_warn_error_explicit_flush_and_drop() {
        let path = std::env::temp_dir().join(format!(
            "crystal-logring-buf-{}.log",
            rand::random::<u64>()
        ));
        {
            let ring = LogRing::with_file(64, &path);
            // Info lines stay buffered until warn/error, flush(), or Drop.
            ring.info("engine", "buffered-info-line");
            let before_flush = std::fs::read_to_string(&path).unwrap();
            assert!(before_flush.contains("Crystal Launcher session started"));
            assert!(!before_flush.contains("buffered-info-line"));

            // Warn immediately flushes both itself and preceding buffered Info lines.
            ring.warn("engine", "immediate-warn-line");
            let after_warn = std::fs::read_to_string(&path).unwrap();
            assert!(after_warn.contains("buffered-info-line"));
            assert!(after_warn.contains("immediate-warn-line"));

            // Explicit flush() persists Info lines.
            ring.info("engine", "explicit-flush-line");
            ring.flush();
            let after_flush = std::fs::read_to_string(&path).unwrap();
            assert!(after_flush.contains("explicit-flush-line"));

            // Error immediately flushes.
            ring.error("engine", "immediate-error-line");
            let after_error = std::fs::read_to_string(&path).unwrap();
            assert!(after_error.contains("immediate-error-line"));

            // Final Info line is flushed automatically when LogRing drops.
            ring.info("engine", "drop-flushed-line");
        }
        let after_drop = std::fs::read_to_string(&path).unwrap();
        assert!(after_drop.contains("drop-flushed-line"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "crystal.log must be created with private 0600 permissions");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sanitize_log_text_scrubs_structured_secrets_and_cross_drive_user_paths() {
        let raw = "cmd --password=MySuperSecret otpauth://totp/SQEX?secret=JBSWY3DPEHPK3PXP path=C:\\users\\alice\\Games unix=/home/Bob/FFXI mac=/Users/Carol/Docs wine=Z:\\home\\Dave\\Games [C:\\Users\\Eva]";
        let scrubbed = sanitize_log_text(raw, &["TokHexSecret123".into()]);
        assert!(!scrubbed.contains("MySuperSecret"));
        assert!(!scrubbed.contains("JBSWY3DPEHPK3PXP"));
        assert!(scrubbed.contains("otpauth://[redacted]"));
        assert!(!scrubbed.contains("alice"), "Windows user path leaked: {scrubbed}");
        assert!(!scrubbed.contains("Bob"), "/home user path leaked: {scrubbed}");
        assert!(!scrubbed.contains("Carol"), "/Users user path leaked: {scrubbed}");
        assert!(!scrubbed.contains("Dave"), "Wine Z:\\home user path leaked: {scrubbed}");
        assert!(!scrubbed.contains("Eva"), "Bracketed user path leaked: {scrubbed}");
        assert!(scrubbed.contains("Games"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn log_ring_with_file_refuses_to_follow_symlink_via_o_nofollow() {
        let dir = crate::util::TestDir::new("log-nofollow");
        let victim = dir.join("victim.txt");
        let link = dir.join("crystal.log");
        std::fs::write(&victim, "DO_NOT_OVERWRITE").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let ring = LogRing::with_file(32, &link);
        ring.error("test", "should not overwrite symlink target");
        drop(ring);

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "DO_NOT_OVERWRITE");
    }
}
