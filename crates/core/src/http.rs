//! Unified HTTPS transport (hardened system `curl` with `-q`, HTTPS-only redirects, streaming
//! byte ceilings, effective-URL validation, and resumable file downloads) plus shared HTML helpers.

use crate::util::{reject_if_symlink, system_curl, system_curl_supports_http2};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EFFECTIVE_URL_MARKER: &str = "CRYSTAL_EFFECTIVE_URL:";

#[derive(Debug)]
pub(crate) enum HttpError {
    MissingCurl,
    Cancelled,
    TooLarge(String),
    DisallowedUrl(String),
    Network(String),
    Io(io::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCurl => write!(f, "System curl is required for HTTPS requests."),
            Self::Cancelled => write!(f, "Download cancelled."),
            Self::TooLarge(m) | Self::DisallowedUrl(m) | Self::Network(m) => f.write_str(m),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl From<io::Error> for HttpError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Strictly parse an `https://host[:port][/path...]` URL, rejecting control bytes,
/// whitespace, userinfo (`@`), backslashes, and malformed authorities.
pub(crate) fn parse_https_url(url: &str) -> Option<(String, u16, &str)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let rest = url
        .as_bytes()
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case(b"https://"))
        .map(|_| &url[8..])?;
    let split_idx = rest.find(['/', '?', '#']);
    let (authority, tail) = match split_idx {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|&v| v > 0)?),
        None => (authority, 443),
    };
    if host.is_empty() || host.contains([':', '[', ']']) || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let path = if tail.starts_with('/') { tail } else { "/" };
    Some((host.to_ascii_lowercase(), port, path))
}

pub(crate) fn parse_https_host_and_path(url: &str) -> Option<(String, &str)> {
    let (host, _, path) = parse_https_url(url)?;
    Some((host, path))
}

pub(crate) fn parse_https_host(url: &str) -> Option<String> {
    parse_https_url(url).map(|(h, _, _)| h)
}

/// Case-insensitive exact or subdomain match (`host == domain || host.ends_with(".{domain}")`).
pub(crate) fn host_matches_domain(host: &str, domain: &str) -> bool {
    let hb = host.as_bytes();
    let db = domain.as_bytes();
    hb.eq_ignore_ascii_case(db)
        || (hb.len() > db.len()
            && hb[hb.len() - db.len() - 1] == b'.'
            && hb[hb.len() - db.len()..].eq_ignore_ascii_case(db))
}

pub(crate) fn host_matches_any(host: &str, domains: &[&str]) -> bool {
    domains.iter().any(|d| host_matches_domain(host, d))
}

/// Validate a redirect `Location:` header value, disallowing HTTP downgrades, non-HTTPS schemes,
/// and control bytes (matching schemes case-insensitively per RFC 3986).
pub(crate) fn validate_redirect_location(
    location: &str,
    allow_url: impl Fn(&str) -> bool,
    allow_relative: impl Fn(&str) -> bool,
) -> bool {
    let loc = location.trim();
    if loc.is_empty() || loc.contains('\\') || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if loc
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        return false;
    }
    if loc
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        return allow_url(&format!("https://{}", &loc[8..]));
    }
    if loc.starts_with("//") {
        return allow_url(&format!("https:{loc}"));
    }
    // Reject any other explicit URI scheme (e.g. `ftp:`, `file:`, `https:host`) before
    // falling through to `allow_relative`.
    if let Some(colon) = loc.find(':') {
        let before_delim = loc.find(['/', '?', '#']).unwrap_or(loc.len());
        if colon < before_delim {
            return false;
        }
    }
    allow_relative(loc)
}

/// Strip HTML tags `<...>` with optional whitespace collapsing and character ceiling.
pub(crate) fn strip_html_tags(raw: &str, collapse_ws: bool, max_chars: Option<usize>) -> String {
    let cap = max_chars.map_or(raw.len(), |m| raw.len().min(m + 16));
    let mut out = String::with_capacity(cap);
    let mut in_tag = false;
    let mut count = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => {
                if collapse_ws && ch.is_whitespace() {
                    if !out.ends_with(' ') {
                        out.push(' ');
                        count += 1;
                    }
                } else {
                    out.push(ch);
                    count += 1;
                }
                if max_chars.is_some_and(|lim| count >= lim) {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) struct RequestOpts<'a> {
    pub headers: &'a [&'a str],
    pub cookie: Option<&'a str>,
    pub connect_timeout_secs: u32,
    pub max_time_secs: u32,
    pub max_redirs: u32,
    pub max_bytes: u64,
    pub http2: bool,
    pub head_only: bool,
}

impl Default for RequestOpts<'_> {
    fn default() -> Self {
        Self {
            headers: &[],
            cookie: None,
            connect_timeout_secs: 10,
            max_time_secs: 20,
            max_redirs: 5,
            max_bytes: 2 * 1024 * 1024,
            http2: false,
            head_only: false,
        }
    }
}

pub(crate) struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

fn spawn_curl_base(opts: &RequestOpts<'_>, include_headers: bool) -> Result<Command, HttpError> {
    let curl = system_curl().ok_or(HttpError::MissingCurl)?;
    let mut cmd = Command::new(curl);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "-q", "--silent", "--show-error", "--fail", "--location",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-redirs", &opts.max_redirs.to_string(),
            "--connect-timeout", &opts.connect_timeout_secs.to_string(),
            "--max-time", &opts.max_time_secs.to_string(),
        ]);
    if opts.max_bytes > 0 && !opts.head_only {
        cmd.args(["--max-filesize", &opts.max_bytes.to_string()]);
    }
    if opts.http2 && system_curl_supports_http2() {
        cmd.arg("--http2");
    }
    if include_headers {
        cmd.arg("--include");
    }
    if opts.head_only {
        cmd.arg("--head");
    }
    for h in opts.headers {
        cmd.args(["-H", h]);
    }
    if let Some(cookie) = opts.cookie {
        cmd.args(["--cookie", cookie]);
    }
    Ok(cmd)
}

/// Perform an HTTPS GET or HEAD request with streaming stdout byte cap, response header capture,
/// redirect `Location:` verification, and effective-URL verification.
pub(crate) fn fetch_https(
    url: &str,
    opts: &RequestOpts<'_>,
    check_redirect: Option<&dyn Fn(&str) -> bool>,
    check_effective: Option<&dyn Fn(&str) -> bool>,
) -> Result<HttpResponse, HttpError> {
    if parse_https_url(url).is_none() {
        return Err(HttpError::DisallowedUrl(format!("Refused non-HTTPS URL: {url}")));
    }
    let mut cmd = spawn_curl_base(opts, true)?;
    cmd.args([
        "--write-out", &format!("%{{stderr}}\n{EFFECTIVE_URL_MARKER}%{{url_effective}}\n"),
        "--", url,
    ]);
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take()
        .ok_or_else(|| HttpError::Network("Failed to capture curl stdout.".into()))?;
    let stream_cap = opts.max_bytes.saturating_add(64 * 1024);
    let mut raw = Vec::new();
    let copied = stdout.take(stream_cap.saturating_add(1)).read_to_end(&mut raw)?;
    if copied as u64 > stream_cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err(HttpError::TooLarge("Remote HTTPS response exceeded safety size limit.".into()));
    }
    let output = child.wait_with_output()?;
    let effective_url = extract_effective_url_from_stderr(&output.stderr);

    if !output.status.success() {
        let trimmed = clean_curl_stderr(&output.stderr);
        return Err(if output.status.code() == Some(63) {
            HttpError::TooLarge("Remote HTTPS response exceeded safety size limit.".into())
        } else if trimmed.is_empty() {
            HttpError::Network(format!("HTTPS request failed ({})", output.status))
        } else {
            HttpError::Network(format!("HTTPS request failed: {trimmed}"))
        });
    }

    // Parse all HTTP header blocks across redirects, keeping the final hop's status + headers.
    let (last_status, last_headers, cursor) =
        parse_included_http_headers(&raw, opts.head_only, check_redirect)?;

    if let Some(check) = check_effective
        && (effective_url.is_empty() || !check(&effective_url))
    {
        return Err(HttpError::DisallowedUrl(format!("Refused redirected host: {effective_url}")));
    }

    let body = if opts.head_only { Vec::new() } else { raw[cursor..].to_vec() };
    if body.len() as u64 > opts.max_bytes {
        return Err(HttpError::TooLarge("Remote HTTPS response exceeded safety size limit.".into()));
    }

    Ok(HttpResponse { status: last_status, headers: last_headers, body })
}

/// Stream an HTTPS GET response directly into `target` with a strict `opts.max_bytes` ceiling.
/// Returns `Ok(true)` on HTTP 200, `Ok(false)` on HTTP 404.
pub(crate) fn stream_https_to_writer(
    url: &str,
    opts: &RequestOpts<'_>,
    target: &mut dyn Write,
) -> Result<bool, HttpError> {
    if parse_https_url(url).is_none() {
        return Err(HttpError::DisallowedUrl(format!("Refused non-HTTPS URL: {url}")));
    }
    let mut cmd = spawn_curl_base(opts, false)?;
    cmd.args(["--write-out", "%{stderr}%{http_code}", "--", url]);
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take()
        .ok_or_else(|| HttpError::Network("Failed to capture curl stdout.".into()))?;
    match io::copy(&mut stdout.take(opts.max_bytes.saturating_add(1)), target) {
        Ok(n) if n <= opts.max_bytes => {}
        Ok(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HttpError::TooLarge("Remote response exceeded size limit.".into()));
        }
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.into());
        }
    }
    let output = child.wait_with_output()?;
    let code_str = String::from_utf8_lossy(&output.stderr);
    let trimmed = code_str.trim();
    match (output.status.code(), trimmed.ends_with("200"), trimmed.ends_with("404")) {
        (Some(0), true, _) => Ok(true),
        (Some(22), _, true) => Ok(false),
        (Some(63), _, _) => Err(HttpError::TooLarge("Remote response exceeded size limit.".into())),
        _ => Err(HttpError::Network(format!("HTTPS stream failed ({})", output.status))),
    }
}

pub(crate) fn parse_included_http_headers(
    raw: &[u8],
    head_only: bool,
    check_redirect: Option<&dyn Fn(&str) -> bool>,
) -> Result<(u16, BTreeMap<String, String>, usize), HttpError> {
    let mut cursor = 0usize;
    let mut last_status: u16 = 0;
    let mut last_headers = BTreeMap::new();
    while raw
        .get(cursor..cursor.saturating_add(5))
        .is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/"))
    {
        let slice = &raw[cursor..];
        let crlf = slice.windows(4).position(|w| w == b"\r\n\r\n").map(|p| (p, 4));
        let lf = slice.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2));
        let sep_opt = match (crlf, lf) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some((hdr_end, sep_len)) = sep_opt else {
            break;
        };
        let hdr_text = String::from_utf8_lossy(&slice[..hdr_end]);
        let mut lines = hdr_text.lines();
        let (block_status, is_proxy_connect) = lines
            .next()
            .and_then(|s| parse_http_status_line(s.trim()))
            .unwrap_or((0, false));
        if block_status != 0 {
            last_status = block_status;
        }
        let mut parsed = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "location"
                    && let Some(check) = check_redirect
                    && !check(&val)
                {
                    return Err(HttpError::DisallowedUrl(format!(
                        "Refused untrusted redirect host: {val}"
                    )));
                }
                parsed.insert(key, val);
            }
        }
        last_headers = parsed;
        cursor += hdr_end + sep_len;
        let is_interim_or_redirect = is_proxy_connect
            || (100..200).contains(&block_status)
            || (300..400).contains(&block_status);
        if !is_interim_or_redirect || (head_only && cursor >= raw.len()) {
            break;
        }
    }
    Ok((last_status, last_headers, cursor))
}

fn parse_http_status_line(trimmed: &str) -> Option<(u16, bool)> {
    if !trimmed.as_bytes().get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"http/")) {
        return None;
    }
    let rest = trimmed.split_once(char::is_whitespace)?.1.trim_start();
    let (code_str, reason) = match rest.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim_start()),
        None => (rest, ""),
    };
    let code = code_str.parse::<u16>().ok()?;
    let proxy_connect =
        code == 200 && reason.to_ascii_lowercase().contains("connection established");
    Some((code, proxy_connect))
}

pub(crate) fn parse_probe_range_headers<R: BufRead>(
    reader: &mut R,
    check_redirect: &dyn Fn(&str) -> bool,
) -> bool {
    let mut status_code: u16 = 0;
    let mut is_proxy_connect = false;
    let mut redirect_ok = true;
    let mut raw_line = Vec::with_capacity(256);
    while reader.read_until(b'\n', &mut raw_line).unwrap_or(0) > 0 {
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if let Some((code, proxy_connect)) = parse_http_status_line(trimmed) {
            status_code = code;
            is_proxy_connect = proxy_connect;
        } else if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("location")
            && !check_redirect(v.trim())
        {
            redirect_ok = false;
            break;
        } else if trimmed.is_empty() && status_code != 0 {
            if is_proxy_connect
                || (100..200).contains(&status_code)
                || (300..400).contains(&status_code)
            {
                is_proxy_connect = false;
            } else {
                break;
            }
        }
        raw_line.clear();
    }
    redirect_ok && status_code == 206
}

pub(crate) fn parse_download_header_stream<R: BufRead>(
    reader: &mut R,
    check_redirect: Option<&dyn Fn(&str) -> bool>,
    on_status: &dyn Fn(u16),
) -> bool {
    let mut raw_line = Vec::with_capacity(256);
    while reader.read_until(b'\n', &mut raw_line).unwrap_or(0) > 0 {
        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if let Some((code, proxy_connect)) = parse_http_status_line(trimmed) {
            if !proxy_connect {
                on_status(code);
            }
        } else if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("location")
            && let Some(chk) = check_redirect
            && !chk(v.trim())
        {
            return true;
        }
        raw_line.clear();
    }
    false
}

pub(crate) fn extract_effective_url_from_stderr(stderr_bytes: &[u8]) -> String {
    String::from_utf8_lossy(stderr_bytes)
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(EFFECTIVE_URL_MARKER))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn clean_curl_stderr(stderr_bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr_bytes);
    let cleaned = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(EFFECTIVE_URL_MARKER))
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.len() <= 240 {
        cleaned
    } else {
        let mut end = 240;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &cleaned[..end])
    }
}

/// Probe whether `url` supports HTTP byte ranges (`206 Partial Content`) with a 1-byte `0-0` GET.
pub(crate) fn probe_single_byte_range(
    url: &str,
    headers: &[&str],
    check_redirect: &dyn Fn(&str) -> bool,
) -> bool {
    let Some(curl_bin) = system_curl() else {
        return false;
    };
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = Command::new(curl_bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.args([
        "-q", "-fsSL",
        "--proto", "=https", "--proto-redir", "=https",
        "--max-redirs", "5", "--max-time", "8",
        "-r", "0-0", "-D", "-", "-o", null_dev,
    ]);
    if system_curl_supports_http2() {
        cmd.arg("--http2");
    }
    for h in headers {
        cmd.args(["-H", h]);
    }
    let Ok(mut child) = cmd
        .args(["--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let ok = child
        .stdout
        .take()
        .is_some_and(|stdout| parse_probe_range_headers(&mut BufReader::new(stdout), check_redirect));
    let _ = child.kill();
    let _ = child.wait();
    ok
}

/// Resumable HTTPS file download with redirect-hop checking, effective-URL validation,
/// HTTP 416 / curl-33 clean-restart retry, byte ceiling, cancellation, and throughput callbacks.
pub(crate) struct FileDownloadSpec<'a> {
    pub url: &'a str,
    pub dest: &'a Path,
    pub headers: &'a [&'a str],
    pub expected_size: Option<u64>,
    pub max_bytes: u64,
    pub max_redirs: u32,
    pub connect_timeout_secs: u32,
    pub max_time_secs: Option<u32>,
    pub retries: u32,
    pub http2: bool,
    pub allow_resume: bool,
}

fn append_download_timeout_args(cmd: &mut Command, max_time_secs: Option<u32>) {
    if let Some(mt) = max_time_secs {
        cmd.args(["--max-time", &mt.to_string()]);
    } else {
        cmd.args(["--speed-limit", "1", "--speed-time", "30"]);
    }
}

pub(crate) fn download_file_to_path<F>(
    spec: &FileDownloadSpec<'_>,
    cancel: &AtomicBool,
    check_redirect: Option<&(dyn Fn(&str) -> bool + Sync)>,
    check_effective: &(dyn Fn(&str) -> bool + Sync),
    mut on_progress: F,
) -> Result<u64, HttpError>
where
    F: FnMut(u64, u64),
{
    if let Some(exp) = spec.expected_size
        && exp > spec.max_bytes
    {
        return Err(HttpError::TooLarge(format!(
            "refused download exceeding {} byte limit ({exp} bytes)",
            spec.max_bytes
        )));
    }
    reject_if_symlink(spec.dest)?;

    let curl_bin = system_curl().ok_or(HttpError::MissingCurl)?;
    let attempts = if spec.allow_resume { 2u8 } else { 1u8 };

    for attempt in 0..attempts {
        let existing = if spec.allow_resume && attempt == 0 {
            std::fs::metadata(spec.dest).map(|m| m.len()).unwrap_or(0)
        } else {
            let _ = std::fs::remove_file(spec.dest);
            0
        };
        if existing > spec.max_bytes {
            let _ = std::fs::remove_file(spec.dest);
            if spec.allow_resume && attempt + 1 < attempts {
                continue;
            }
        }
        if spec.allow_resume
            && let Some(exp) = spec.expected_size
            && existing == exp
            && exp > 0
        {
            on_progress(existing, 0);
            return Ok(existing);
        }

        let max_size_str = spec.max_bytes.to_string();
        let mut cmd = Command::new(&curl_bin);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.args([
            "-q", "-fsSL",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-redirs", &spec.max_redirs.to_string(),
            "--max-filesize", &max_size_str,
            "--tcp-nodelay",
            "--connect-timeout", &spec.connect_timeout_secs.to_string(),
            "-D", "-",
            "--write-out", &format!("%{{stderr}}\n{EFFECTIVE_URL_MARKER}%{{url_effective}}\n"),
        ]);
        if spec.http2 && system_curl_supports_http2() {
            cmd.arg("--http2");
        }
        append_download_timeout_args(&mut cmd, spec.max_time_secs);
        if spec.retries > 0 {
            cmd.args(["--retry", &spec.retries.to_string()]);
        }
        if existing > 0 {
            cmd.args(["-C", "-"]);
        }
        for h in spec.headers {
            cmd.args(["-H", h]);
        }
        cmd.arg("-o").arg(spec.dest).arg("--").arg(spec.url)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        let redirect_violation = Arc::new(AtomicBool::new(false));
        let meta_state: Arc<Mutex<(u16, String, String)>> =
            Arc::new(Mutex::new((0, String::new(), String::new())));

        let wait_result = std::thread::scope(|scope| {
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let violation = Arc::clone(&redirect_violation);
            let state = Arc::clone(&meta_state);
            let hdr_handle = scope.spawn(move || {
                let Some(pipe) = stdout else { return };
                let mut reader = BufReader::new(pipe);
                let chk = |loc: &str| check_redirect.is_none_or(|f| f(loc));
                let violated = parse_download_header_stream(&mut reader, Some(&chk), &|code| {
                    if let Ok(mut st) = state.lock() {
                        st.0 = code;
                    }
                });
                if violated {
                    violation.store(true, Ordering::Release);
                }
            });
            let err_state = Arc::clone(&meta_state);
            let err_handle = scope.spawn(move || {
                let Some(pipe) = stderr else { return };
                let mut raw_err = Vec::new();
                let _ = pipe.take(16 * 1024).read_to_end(&mut raw_err);
                let eff = extract_effective_url_from_stderr(&raw_err);
                let detail = clean_curl_stderr(&raw_err);
                if let Ok(mut st) = err_state.lock() {
                    st.1 = eff;
                    st.2 = detail;
                }
            });

            let mut last_bytes = existing;
            let mut last_tick = Instant::now();
            let res: Result<std::process::ExitStatus, HttpError> = loop {
                if cancel.load(Ordering::Acquire) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(HttpError::Cancelled);
                }
                if redirect_violation.load(Ordering::Acquire) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(spec.dest);
                    break Err(HttpError::DisallowedUrl(format!(
                        "refused disallowed redirect while downloading {}",
                        spec.url
                    )));
                }
                let cur_bytes = std::fs::metadata(spec.dest).map(|m| m.len()).unwrap_or(0);
                if cur_bytes > spec.max_bytes {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(spec.dest);
                    break Err(HttpError::TooLarge(
                        "download exceeded safety size cap".into(),
                    ));
                }
                let dt = last_tick.elapsed().as_secs_f64();
                if dt >= 0.25 {
                    let delta = cur_bytes.saturating_sub(last_bytes);
                    let bps = ((delta as f64) / dt).round() as u64;
                    on_progress(cur_bytes, bps);
                    last_bytes = cur_bytes;
                    last_tick = Instant::now();
                }
                if let Some(status) = child.try_wait()? {
                    break Ok(status);
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            let _ = hdr_handle.join();
            let _ = err_handle.join();
            res
        });

        let status = match wait_result {
            Ok(s) => s,
            Err(HttpError::Cancelled) => {
                if !spec.allow_resume {
                    let _ = std::fs::remove_file(spec.dest);
                }
                return Err(HttpError::Cancelled);
            }
            Err(e) => return Err(e),
        };

        let (http_code, eff_url, err_detail) = meta_state
            .lock()
            .map(|g| (g.0, g.1.clone(), g.2.clone()))
            .unwrap_or_default();
        if redirect_violation.load(Ordering::Acquire)
            || (status.success() && !check_effective(&eff_url))
        {
            let _ = std::fs::remove_file(spec.dest);
            return Err(HttpError::DisallowedUrl(format!(
                "download redirected to disallowed URL: {eff_url}"
            )));
        }
        if spec.allow_resume
            && attempt == 0
            && existing > 0
            && !status.success()
            && (status.code() == Some(33) || http_code == 416)
        {
            let _ = std::fs::remove_file(spec.dest);
            on_progress(0, 0);
            continue;
        }
        if status.success() {
            let final_bytes = std::fs::metadata(spec.dest).map(|m| m.len()).unwrap_or(0);
            if final_bytes > spec.max_bytes {
                let _ = std::fs::remove_file(spec.dest);
                return Err(HttpError::TooLarge("completed file exceeded safety size cap".into()));
            }
            on_progress(final_bytes, 0);
            return Ok(final_bytes);
        }

        if !spec.allow_resume {
            let _ = std::fs::remove_file(spec.dest);
        }
        return Err(HttpError::Network(if err_detail.is_empty() {
            format!("download failed ({status}, HTTP {http_code}) for {}", spec.url)
        } else {
            format!("download failed ({status}, HTTP {http_code}: {err_detail}) for {}", spec.url)
        }));
    }

    Err(HttpError::Network(format!(
        "download failed after range-restart fallback for {}",
        spec.url
    )))
}

#[cfg(test)]
mod tests {
    use super::append_download_timeout_args;
    use std::ffi::OsStr;
    use std::process::Command;

    #[test]
    fn download_timeout_args_add_low_speed_stall_guard_when_max_time_is_none() {
        let mut unbounded = Command::new("curl");
        append_download_timeout_args(&mut unbounded, None);
        let args: Vec<&OsStr> = unbounded.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("--speed-limit"),
                OsStr::new("1"),
                OsStr::new("--speed-time"),
                OsStr::new("30"),
            ]
        );

        let mut bounded = Command::new("curl");
        append_download_timeout_args(&mut bounded, Some(45));
        let bargs: Vec<&OsStr> = bounded.get_args().collect();
        assert_eq!(bargs, vec![OsStr::new("--max-time"), OsStr::new("45")]);
    }
}
