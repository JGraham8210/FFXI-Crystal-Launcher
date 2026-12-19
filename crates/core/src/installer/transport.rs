//! HTTPS page/HEAD/resumable helpers and pooled WinHTTP (`RangeTransport`) / `curl` byte-range engine.

use super::chunk_queue::RemotePartMeta;
use super::fxpk_tar::{FFXI_DOWNLOADER_USER_AGENT_HDR, MAX_MANIFEST_BYTES};
use super::{
    InstallerError, UrlTrustPolicy, IO_BUF_BYTES, MAX_INSTALLER_PART_BYTES, MAX_PAGE_HTML_BYTES,
};
use crate::http::{self, FileDownloadSpec, RequestOpts};
#[cfg(not(windows))]
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// WinHTTP `WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP` (`winhttp.h` = `1`).
/// (`NEVER` = `0`, `DISALLOW_HTTPS_TO_HTTP` = `1`, `ALWAYS` = `2`.)
#[cfg(any(windows, test))]
pub(super) const WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP: u32 = 1;

fn installer_request_headers(url: &str) -> &'static [&'static str] {
    if http::parse_https_host(url).as_deref() == Some("download.playonline.com") {
        &[FFXI_DOWNLOADER_USER_AGENT_HDR]
    } else {
        &[]
    }
}

pub(super) fn fetch_manifest_json(url: &str) -> Result<String, InstallerError> {
    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let opts = RequestOpts {
        headers: installer_request_headers(url),
        max_time_secs: 15,
        http2: true,
        max_bytes: MAX_MANIFEST_BYTES,
        ..Default::default()
    };
    let check_redir = |loc: &str| policy.allows_redirect_location(loc);
    let check_eff = |eff: &str| policy.allows_effective_url(eff);
    let resp = http::fetch_https(url, &opts, Some(&check_redir), Some(&check_eff))?;
    String::from_utf8(resp.body)
        .map_err(|_| InstallerError::Network("official manifest was not valid UTF-8".into()))
}

pub(crate) fn fetch_page_html(url: &str) -> Result<String, InstallerError> {
    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let opts = RequestOpts {
        headers: installer_request_headers(url),
        max_time_secs: 15,
        max_bytes: MAX_PAGE_HTML_BYTES,
        ..Default::default()
    };
    let check_redir = |loc: &str| policy.allows_redirect_location(loc);
    let check_eff = |eff: &str| policy.allows_effective_url(eff);
    let resp = http::fetch_https(url, &opts, Some(&check_redir), Some(&check_eff))?;
    Ok(String::from_utf8_lossy(&resp.body).into_owned())
}

pub(super) fn probe_remote_meta(url: &str) -> RemotePartMeta {
    let Ok(policy) = UrlTrustPolicy::from_initial_url(url) else {
        return RemotePartMeta::default();
    };
    let headers = installer_request_headers(url);
    let opts = RequestOpts {
        headers,
        max_time_secs: 10,
        http2: true,
        head_only: true,
        max_bytes: 0,
        ..Default::default()
    };
    let check_redir = |loc: &str| policy.allows_redirect_location(loc);
    let check_eff = |eff: &str| policy.allows_effective_url(eff);
    let Ok(resp) = http::fetch_https(url, &opts, Some(&check_redir), Some(&check_eff)) else {
        return RemotePartMeta::default();
    };
    if resp.status != 200 {
        return RemotePartMeta::default();
    }
    let size_bytes = resp
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&sz| sz > 0 && sz <= MAX_INSTALLER_PART_BYTES);
    let accept_low = resp
        .headers
        .get("accept-ranges")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let mut accepts_ranges = accept_low.contains("bytes");
    let saw_explicit_none = accept_low.contains("none");
    if size_bytes.is_some() && !accepts_ranges && !saw_explicit_none {
        accepts_ranges = http::probe_single_byte_range(url, headers, &check_redir);
    }
    RemotePartMeta {
        size_bytes,
        accepts_ranges,
    }
}

pub(crate) fn download_file_resumable<F>(
    url: &str,
    staging_path: &Path,
    expected_size: Option<u64>,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<u64, InstallerError>
where
    F: FnMut(u64, u64),
{
    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let spec = FileDownloadSpec {
        url,
        dest: staging_path,
        headers: installer_request_headers(url),
        expected_size,
        max_bytes: MAX_INSTALLER_PART_BYTES,
        max_redirs: 5,
        connect_timeout_secs: 15,
        max_time_secs: None,
        retries: 3,
        http2: true,
        allow_resume: true,
    };
    let check_redir = move |loc: &str| policy.allows_redirect_location(loc);
    let check_eff = move |eff: &str| policy.allows_effective_url(eff);
    http::download_file_to_path(&spec, cancel, Some(&check_redir), &check_eff, on_progress)
        .map_err(InstallerError::from)
}

#[cfg(not(windows))]
pub(super) struct RangeTransport;

#[cfg(not(windows))]
impl RangeTransport {
    pub(super) fn new(_user_agent: Option<&str>) -> Self {
        Self
    }
}

/// Parse `curl -i` response headers before streaming any range body bytes.
///
/// Validate an HTTP `206 Partial Content` `Content-Range` header against requested `[start, end]`.
pub(super) fn validate_content_range_header(
    cr: &str,
    start: u64,
    end: u64,
) -> Result<(), InstallerError> {
    let trimmed = cr.trim();
    let expected_prefix = format!("{start}-{end}/");
    let valid_range = trimmed
        .as_bytes()
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bytes "))
        && trimmed[6..]
            .trim_start()
            .strip_prefix(&expected_prefix)
            .is_some_and(|total| {
                let t = total.trim();
                t == "*" || t.parse::<u64>().is_ok_and(|sz| sz > end)
            });
    if !valid_range {
        return Err(InstallerError::Network(format!(
            "unexpected Content-Range '{cr}' for range {start}-{end}"
        )));
    }
    Ok(())
}

/// Validates every intermediate redirect `Location` against `policy` and verifies the final
/// response status is HTTP `206` (and that any `Content-Range` matches `start-end`), skipping
/// `1xx` interim responses and HTTPS proxy `200 Connection established` tunnel headers.
#[cfg(any(not(windows), test))]
pub(super) fn parse_curl_range_response_headers<R: std::io::BufRead>(
    reader: &mut R,
    policy: UrlTrustPolicy,
    start: u64,
    end: u64,
) -> Result<u16, InstallerError> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_HEADER_BLOCKS: usize = 12;

    let mut total_bytes = 0usize;
    let mut line_buf = Vec::with_capacity(256);

    for _ in 0..MAX_HEADER_BLOCKS {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            return Err(InstallerError::Network(
                "empty HTTP header block from curl".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > MAX_HEADER_BYTES {
            return Err(InstallerError::Network(
                "HTTP response headers exceeded 64 KiB limit".into(),
            ));
        }
        let status_line = String::from_utf8_lossy(&line_buf);
        let status_trimmed = status_line.trim_end_matches(['\r', '\n']);
        let mut parts = status_trimmed.splitn(3, char::is_whitespace);
        let proto = parts.next().unwrap_or("");
        let code_str = parts.next().unwrap_or("").trim();
        let reason = parts.next().unwrap_or("").trim();
        if proto.len() < 5 || !proto.as_bytes()[..5].eq_ignore_ascii_case(b"http/") {
            return Err(InstallerError::Network(format!(
                "invalid HTTP status line: {status_trimmed}"
            )));
        }
        let status: u16 = code_str.parse().map_err(|_| {
            InstallerError::Network(format!("invalid HTTP status code in: {status_trimmed}"))
        })?;
        let is_connect_ok =
            status == 200 && reason.to_ascii_lowercase().contains("connection established");

        let mut location: Option<String> = None;
        let mut content_range: Option<String> = None;
        loop {
            line_buf.clear();
            let hn = reader.read_until(b'\n', &mut line_buf)?;
            if hn == 0 {
                return Err(InstallerError::Network(
                    "unexpected EOF inside HTTP response headers".into(),
                ));
            }
            total_bytes = total_bytes.saturating_add(hn);
            if total_bytes > MAX_HEADER_BYTES {
                return Err(InstallerError::Network(
                    "HTTP response headers exceeded 64 KiB limit".into(),
                ));
            }
            let raw = String::from_utf8_lossy(&line_buf);
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                let key = name.trim();
                let val = val.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-range") {
                    content_range = Some(val.to_string());
                }
            }
        }

        if (100..=199).contains(&status) || is_connect_ok {
            continue;
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = location
        {
            if !policy.allows_redirect_location(&loc) {
                return Err(InstallerError::Network(format!(
                    "range request redirected to disallowed location: {loc}"
                )));
            }
            continue;
        }

        if status != 206 {
            return Err(InstallerError::Network(format!(
                "expected HTTP 206 for range request, got {status}"
            )));
        }
        if let Some(cr) = content_range {
            validate_content_range_header(&cr, start, end)?;
        }
        return Ok(status);
    }

    Err(InstallerError::Network(
        "too many HTTP response header blocks".into(),
    ))
}

#[cfg(not(windows))]
pub(super) fn download_range_chunk<F>(
    _transport: &mut RangeTransport,
    url: &str,
    start: u64,
    end: u64,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), InstallerError>
where
    F: FnMut(&[u8]) -> Result<(), InstallerError>,
{
    use std::process::{Command, Stdio};

    let policy = UrlTrustPolicy::from_initial_url(url)?;
    let curl_bin = crate::util::system_curl()
        .ok_or_else(|| InstallerError::Network("curl binary not found on system".into()))?;
    let expected_span = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .filter(|&len| len > 0 && len <= MAX_INSTALLER_PART_BYTES)
        .ok_or_else(|| InstallerError::Network(format!("invalid byte range {start}-{end}")))?;
    let range_arg = format!("{start}-{end}");
    let max_size_str = expected_span.to_string();
    let mut cmd = Command::new(curl_bin);
    cmd.args([
        "-q", "-fsSLi",
        "--proto", "=https", "--proto-redir", "=https",
        "--max-redirs", "5", "--max-filesize", &max_size_str,
        "--tcp-nodelay", "--connect-timeout", "15",
        "--speed-time", "20", "--speed-limit", "1024",
        "-r", &range_arg,
        "--write-out",
        "%{stderr}\nCRYSTAL_HTTP_CODE:%{http_code}\nCRYSTAL_EFFECTIVE_URL:%{url_effective}\n",
    ]);
    if crate::util::system_curl_supports_http2() {
        cmd.arg("--http2");
    }
    for h in installer_request_headers(url) {
        cmd.args(["-H", h]);
    }
    let mut child = cmd
        .args(["--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| InstallerError::Network("failed to capture curl stream".into()))?;
    let mut reader = BufReader::with_capacity(IO_BUF_BYTES, stdout);
    let stderr = child.stderr.take();

    if let Err(header_err) = parse_curl_range_response_headers(&mut reader, policy, start, end) {
        let _ = child.kill();
        let wait_status = child.wait().ok();
        if cancel.load(Ordering::Acquire) {
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(st) = wait_status
            && !st.success()
            && header_err.to_string().contains("empty HTTP header block")
        {
            return Err(InstallerError::Network(format!(
                "range {range_arg} failed ({st})"
            )));
        }
        return Err(header_err);
    }

    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total_read = 0u64;

    loop {
        if cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Cancelled);
        }
        if abort_flag.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(());
        }
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(InstallerError::Io(err));
            }
        };
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected_span {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallerError::Network(format!(
                "range {range_arg} exceeded requested length ({total_read} > {expected_span})"
            )));
        }
        if let Err(err) = on_chunk(&buf[..n]) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    }

    let status = child.wait()?;
    let mut err_raw = Vec::new();
    if let Some(err_pipe) = stderr {
        let _ = err_pipe.take(8192).read_to_end(&mut err_raw);
    }
    let err_buf = String::from_utf8_lossy(&err_raw);
    if !status.success() {
        return Err(InstallerError::Network(format!(
            "range {range_arg} failed ({status})"
        )));
    }
    let http_code = err_buf
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("CRYSTAL_HTTP_CODE:"))
        .map(str::trim)
        .and_then(|s| s.parse::<u16>().ok());
    if http_code != Some(206) {
        return Err(InstallerError::Network(format!(
            "expected HTTP 206 for range request, got {http_code:?}"
        )));
    }
    let eff = err_buf
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("CRYSTAL_EFFECTIVE_URL:"))
        .map(str::trim)
        .unwrap_or("");
    if !policy.allows_effective_url(eff) {
        return Err(InstallerError::Network(format!(
            "range request redirected to disallowed host: {eff}"
        )));
    }
    Ok(())
}

// ─── Pooled Windows WinHTTP transport for 128 MiB coalesced-span downloads ───

#[cfg(windows)]
struct WinHttpHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn winhttp_query_header_string(req: *mut core::ffi::c_void, query_id: u32) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpQueryHeaders;
    let mut buf = [0u16; 128];
    let mut byte_len = (buf.len() * 2) as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            query_id,
            std::ptr::null(),
            buf.as_mut_ptr() as _,
            &mut byte_len,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let units = (byte_len as usize / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..units])
            .trim_matches('\0')
            .trim()
            .to_string(),
    )
}

#[cfg(windows)]
fn winhttp_query_status_code(req: *mut core::ffi::c_void) -> Option<u16> {
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    winhttp_query_header_string(req, WINHTTP_QUERY_STATUS_CODE)?
        .parse::<u16>()
        .ok()
}

#[cfg(windows)]
fn winhttp_query_effective_url(req: *mut core::ffi::c_void) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::WinHttpQueryOption;
    const WINHTTP_OPTION_URL: u32 = 34;

    let mut buf = vec![0u16; 2048];
    let mut byte_len = (buf.len() * 2) as u32;
    let ok = unsafe {
        WinHttpQueryOption(req, WINHTTP_OPTION_URL, buf.as_mut_ptr().cast(), &mut byte_len)
    };
    if ok == 0 {
        let needed_units = (byte_len as usize).div_ceil(2).saturating_add(1);
        if needed_units <= buf.len() || needed_units > 16 * 1024 {
            return None;
        }
        buf.resize(needed_units, 0);
        byte_len = (buf.len() * 2) as u32;
        if unsafe {
            WinHttpQueryOption(req, WINHTTP_OPTION_URL, buf.as_mut_ptr().cast(), &mut byte_len)
        } == 0
        {
            return None;
        }
    }
    let units = (byte_len as usize / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..units])
            .trim_matches('\0')
            .trim()
            .to_string(),
    )
}

#[cfg(windows)]
enum WinHttpEvent<'a> {
    Status(u16),
    Chunk(&'a [u8]),
}

#[cfg(windows)]
pub(super) struct RangeTransport {
    user_agent: String,
    // Declared BEFORE `session` so child connection handles close before the parent session handle.
    conns: std::collections::HashMap<(String, u16), WinHttpHandle>,
    session: Option<WinHttpHandle>,
}

#[cfg(windows)]
impl RangeTransport {
    pub(super) fn new(user_agent: Option<&str>) -> Self {
        let ua = user_agent.unwrap_or("CrystalLauncher/2.0").to_string();
        let session = winhttp_open_session(&ua).ok();
        Self {
            user_agent: ua,
            conns: std::collections::HashMap::new(),
            session,
        }
    }

    fn open_request(
        &mut self,
        url: &str,
        verb: &str,
    ) -> Result<(UrlTrustPolicy, String, u16, WinHttpHandle), InstallerError> {
        use crate::util::wide_nul;
        use windows_sys::Win32::Networking::WinHttp::{
            WINHTTP_FLAG_SECURE, WinHttpConnect, WinHttpOpenRequest,
        };

        let policy = UrlTrustPolicy::from_initial_url(url)?;
        let (host, port, path) = http::parse_https_url(url)
            .ok_or_else(|| InstallerError::Network(format!("invalid HTTPS URL: {url}")))?;
        let session_ptr = match self.session.as_ref() {
            Some(s) => s.0,
            None => {
                let s = winhttp_open_session(&self.user_agent)?;
                let ptr = s.0;
                self.session = Some(s);
                ptr
            }
        };

        let key = (host.clone(), port);
        let conn_ptr = match self.conns.entry(key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.get().0,
            std::collections::hash_map::Entry::Vacant(vacant) => {
                let w_host = wide_nul(&host);
                let conn = WinHttpHandle(unsafe {
                    WinHttpConnect(session_ptr, w_host.as_ptr(), port, 0)
                });
                if conn.0.is_null() {
                    return Err(InstallerError::Network("WinHttpConnect failed".into()));
                }
                vacant.insert(conn).0
            }
        };
        let w_verb = wide_nul(verb);
        let w_path = wide_nul(path);
        let req = WinHttpHandle(unsafe {
            WinHttpOpenRequest(
                conn_ptr,
                w_verb.as_ptr(),
                w_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                WINHTTP_FLAG_SECURE,
            )
        });
        if req.0.is_null() {
            self.conns.remove(&key);
            return Err(InstallerError::Network("WinHttpOpenRequest failed".into()));
        }
        Ok((policy, host, port, req))
    }

    fn reset_connection(&mut self, host: &str, port: u16) {
        self.conns.remove(&(host.to_string(), port));
    }
}

#[cfg(windows)]
fn winhttp_open_session(user_agent: &str) -> Result<WinHttpHandle, InstallerError> {
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WinHttpOpen, WinHttpSetOption,
    };
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: u32 = 89;
    const WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL: u32 = 133;
    const WINHTTP_PROTOCOL_FLAG_HTTP2: u32 = 0x1;

    let ua = crate::util::wide_nul(user_agent);
    let session = WinHttpHandle(unsafe {
        WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(InstallerError::Network("WinHttpOpen failed".into()));
    }
    let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    let max_redirs: u32 = 5;
    let http2_flag: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
    unsafe {
        if WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redirect_policy as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        ) == 0
        {
            return Err(InstallerError::Network(
                "WinHttpSetOption(DISALLOW_HTTPS_TO_HTTP) failed".into(),
            ));
        }
        let _ = WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
            (&max_redirs as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
            (&http2_flag as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );
    }
    Ok(session)
}

#[cfg(windows)]
pub(super) fn download_range_chunk<F>(
    transport: &mut RangeTransport,
    url: &str,
    start: u64,
    end: u64,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), InstallerError>
where
    F: FnMut(&[u8]) -> Result<(), InstallerError>,
{
    let expected_span = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .filter(|&len| len > 0 && len <= MAX_INSTALLER_PART_BYTES)
        .ok_or_else(|| InstallerError::Network(format!("invalid byte range {start}-{end}")))?;
    let range_hdr = format!("Range: bytes={start}-{end}\r\n");
    let (policy, host, port, req) = transport.open_request(url, "GET")?;
    let res = winhttp_execute_request_with_status(
        &req,
        policy,
        Some(&range_hdr),
        Some((start, end)),
        expected_span,
        cancel,
        abort_flag,
        |ev| match ev {
            WinHttpEvent::Status(206) => Ok(()),
            WinHttpEvent::Status(code) => Err(InstallerError::Network(format!(
                "expected HTTP 206 for range request, got {code}"
            ))),
            WinHttpEvent::Chunk(chunk) => on_chunk(chunk),
        },
    );
    // Close the child WinHTTP request handle BEFORE potentially closing its parent connection handle.
    drop(req);
    if res.is_err() || abort_flag.load(Ordering::Acquire) {
        transport.reset_connection(&host, port);
    }
    res
}

#[cfg(windows)]
#[expect(
    clippy::too_many_arguments,
    reason = "WinHTTP streaming executor forwards trust policy, optional byte range validation, and cancel flags"
)]
fn winhttp_execute_request_with_status<F>(
    req: &WinHttpHandle,
    policy: UrlTrustPolicy,
    extra_headers: Option<&str>,
    expected_range: Option<(u64, u64)>,
    max_body_bytes: u64,
    cancel: &AtomicBool,
    abort_flag: &AtomicBool,
    mut on_event: F,
) -> Result<(), InstallerError>
where
    F: FnMut(WinHttpEvent<'_>) -> Result<(), InstallerError>,
{
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_QUERY_CONTENT_RANGE, WinHttpQueryDataAvailable, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest,
    };

    let w_hdrs = extra_headers.map(crate::util::wide_nul);
    let (hdr_ptr, hdr_len) = match &w_hdrs {
        Some(v) => (v.as_ptr(), v.len().saturating_sub(1) as u32),
        None => (std::ptr::null(), 0),
    };

    unsafe {
        if WinHttpSendRequest(req.0, hdr_ptr, hdr_len, std::ptr::null_mut(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(req.0, std::ptr::null_mut()) == 0
        {
            return Err(InstallerError::Network("WinHTTP request failed".into()));
        }

        let eff_url = winhttp_query_effective_url(req.0).ok_or_else(|| {
            InstallerError::Network("WinHttpQueryOption(WINHTTP_OPTION_URL) failed".into())
        })?;
        if !policy.allows_effective_url(&eff_url) {
            return Err(InstallerError::Network(format!(
                "WinHTTP redirected to disallowed URL: {eff_url}"
            )));
        }

        let code = winhttp_query_status_code(req.0).ok_or_else(|| {
            InstallerError::Network("WinHTTP response missing HTTP status code".into())
        })?;
        const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
        const WINHTTP_QUERY_CONTENT_ENCODING: u32 = 29;
        let has_encoding = winhttp_query_header_string(req.0, WINHTTP_QUERY_CONTENT_ENCODING)
            .is_some_and(|v| !v.trim().is_empty());
        let expected_content_len = if !has_encoding && matches!(code, 200 | 206) {
            winhttp_query_header_string(req.0, WINHTTP_QUERY_CONTENT_LENGTH)
                .and_then(|v| v.trim().parse::<u64>().ok())
        } else {
            None
        };
        if code == 206
            && let Some((range_start, range_end)) = expected_range
        {
            let cr = winhttp_query_header_string(req.0, WINHTTP_QUERY_CONTENT_RANGE).ok_or_else(
                || {
                    InstallerError::Network(format!(
                        "WinHTTP 206 response missing Content-Range for range {range_start}-{range_end}"
                    ))
                },
            )?;
            validate_content_range_header(&cr, range_start, range_end)?;
        }
        on_event(WinHttpEvent::Status(code))?;

        let mut buf = vec![0u8; IO_BUF_BYTES];
        let mut total_read = 0u64;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(InstallerError::Cancelled);
            }
            if abort_flag.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 {
                return Err(InstallerError::Network(format!(
                    "WinHTTP query failed after {total_read} bytes: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if avail == 0 {
                break;
            }
            let chunk_len = (avail as usize).min(buf.len());
            let mut read = 0u32;
            if WinHttpReadData(req.0, buf.as_mut_ptr() as _, chunk_len as u32, &mut read) == 0 {
                return Err(InstallerError::Network(format!(
                    "WinHTTP read failed after {total_read} bytes: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if read == 0 {
                break;
            }
            total_read = total_read.saturating_add(read as u64);
            if total_read > max_body_bytes {
                return Err(InstallerError::Network(format!(
                    "WinHTTP response body exceeded {max_body_bytes} byte limit"
                )));
            }
            on_event(WinHttpEvent::Chunk(&buf[..read as usize]))?;
        }
        if let Some(expected) = expected_content_len
            && total_read != expected
        {
            return Err(InstallerError::Network(format!(
                "WinHTTP response truncated ({total_read} of {expected} bytes)"
            )));
        }
        Ok(())
    }
}

