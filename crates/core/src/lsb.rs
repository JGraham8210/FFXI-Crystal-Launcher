//! Native 64-bit LandSandBoat (`xi_connect`) private-server authentication & TOFU pinning.

use crate::lsb_json::{
    LsbJsonRequest, LsbJsonResponse, encode_auth_json, parse_auth_json, parse_required_2x_version,
};
use crate::lsb_tls::LsbStream;
use crate::util::{ct_eq, write_private_atomic, zeroize_bytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

pub const LSB_OP_LOGIN: u8 = 0x10;
pub const LSB_OP_CREATE_ACCOUNT: u8 = 0x20;
pub const LSB_OP_CHANGE_PASSWORD: u8 = 0x30;
pub const LSB_RES_LOGIN_FAIL: u8 = 0x00;
pub const LSB_RES_LOGIN_SUCCESS: u8 = 0x01;
pub const LSB_RES_LOGIN_ERROR: u8 = 0x02;
pub const LSB_RES_CREATE_SUCCESS: u8 = 0x03;
pub const LSB_RES_CREATE_TAKEN: u8 = 0x04;
pub const LSB_RES_VERSION_MISMATCH: u8 = 0x05;
pub const LSB_RES_CHANGE_PASSWORD_SUCCESS: u8 = 0x06;
pub const LSB_RES_CHANGE_PASSWORD_ERROR: u8 = 0x07;
pub const LSB_RES_CREATE_DISABLED: u8 = 0x08;
pub const LSB_RES_CREATE_FAILED: u8 = 0x09;
pub const LSB_RES_ALREADY_LOGGED_IN: u8 = 0x0A;
pub const LSB_RES_VERSION_UNSUPPORTED: u8 = 0x0B;

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_AUTH_JSON_BYTES: usize = 8192;

pub fn describe_reject_code(code: u8) -> &'static str {
    match code {
        LSB_RES_LOGIN_FAIL => "account is banned or disabled",
        LSB_RES_LOGIN_ERROR => "invalid username, password, or authenticator code",
        LSB_RES_CREATE_TAKEN => "username is already taken",
        LSB_RES_VERSION_MISMATCH | LSB_RES_VERSION_UNSUPPORTED => "client version unsupported by server",
        LSB_RES_CHANGE_PASSWORD_ERROR => "password change rejected (verify current password)",
        LSB_RES_CREATE_DISABLED => "account creation is disabled on this server",
        LSB_RES_CREATE_FAILED => "server could not create account",
        LSB_RES_ALREADY_LOGGED_IN => "account is already logged in",
        _ => "request rejected by server",
    }
}

fn describe_reject_ref(code: &u8) -> &'static str {
    describe_reject_code(*code)
}

#[derive(Debug, Error)]
pub enum LsbError {
    #[error("username and password are required")]
    EmptyCredentials,
    #[error("username or password exceeds LandSandBoat field limit")]
    CredentialTooLong,
    #[error("username and password must contain printable ASCII characters")]
    InvalidCredentialChars,
    #[error("server certificate fingerprint mismatch (expected {expected}, got {actual})")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("{desc} (0x{0:02X})", desc = describe_reject_ref(.0))]
    Rejected(u8),
    #[error("client version mismatch with private server")]
    VersionMismatch,
    #[error("refusing cleartext LandSandBoat login to non-loopback host '{0}' without TLS")]
    InsecurePlaintextEndpoint(String),
    #[error("could not resolve IPv4 address for '{0}'")]
    InvalidEndpoint(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("{0}")]
    ServerMessage(String),
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsbSession { pub account_id: u32, pub session_hash: [u8; 16] }
impl Drop for LsbSession {
    fn drop(&mut self) { zeroize_bytes(&mut self.session_hash); }
}

#[derive(Debug, Clone)]
pub struct LsbEndpoint {
    pub host: String,
    pub auth_port: u16,
    pub tls: bool,
    pub pinned_fingerprint_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsbAuthOutcome {
    pub session: LsbSession,
    pub resolved_ipv4: Ipv4Addr,
    pub fingerprint_sha256: Option<String>,
    pub first_seen_tofu: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsbAccountOpOutcome {
    pub resolved_ipv4: Ipv4Addr,
    pub fingerprint_sha256: Option<String>,
    pub first_seen_tofu: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustDecision {
    Trusted,
    FirstSeen { fingerprint: String },
    Mismatch { expected: String, actual: String },
    InvalidFingerprint { actual: String },
}

/// Persisted `known_servers.toml` TOFU store mapping `"host:port"` -> lowercase SHA-256 hex.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownServers { pub fingerprints: BTreeMap<String, String> }

impl KnownServers {
    fn server_key(host: &str, port: u16) -> Option<String> {
        let t = host.trim();
        (!t.is_empty() && port > 0).then(|| format!("{}:{port}", t.to_ascii_lowercase()))
    }
    pub fn load_or_default(data_dir: &Path) -> Self {
        std::fs::read_to_string(data_dir.join("known_servers.toml"))
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let body = toml::to_string_pretty(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_private_atomic(&data_dir.join("known_servers.toml"), body.as_bytes())
    }
    pub fn get_fingerprint(&self, host: &str, port: u16) -> Option<&str> {
        self.fingerprints.get(&Self::server_key(host, port)?).map(String::as_str).filter(|fp| is_valid_sha256_hex(fp))
    }
    pub fn remove_fingerprint(&mut self, host: &str, port: u16) -> Option<String> {
        self.fingerprints.remove(&Self::server_key(host, port)?)
    }
    pub fn verify_tofu(&mut self, host: &str, port: u16, sha256_hex: &str) -> TrustDecision {
        let norm = sha256_hex.trim().to_ascii_lowercase();
        let Some(key) = Self::server_key(host, port).filter(|_| is_valid_sha256_hex(&norm)) else {
            return TrustDecision::InvalidFingerprint { actual: norm };
        };
        match self.fingerprints.get(&key) {
            None => {
                self.fingerprints.insert(key, norm.clone());
                TrustDecision::FirstSeen { fingerprint: norm }
            }
            Some(exp) if is_valid_sha256_hex(exp) && ct_eq(exp.as_bytes(), norm.as_bytes()) => TrustDecision::Trusted,
            Some(exp) => TrustDecision::Mismatch { expected: exp.clone(), actual: norm },
        }
    }
}

pub(crate) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn resolve_lsb_ipv4(host: &str, port: u16) -> Result<Ipv4Addr, LsbError> {
    let t = host.trim();
    if t.is_empty() || port == 0 {
        return Err(LsbError::InvalidEndpoint(format!("{t}:{port}")));
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    (t, port)
        .to_socket_addrs()
        .map_err(|_| LsbError::InvalidEndpoint(format!("{t}:{port}")))?
        .find_map(|a| match a { SocketAddr::V4(v4) => Some(*v4.ip()), SocketAddr::V6(_) => None })
        .ok_or_else(|| LsbError::InvalidEndpoint(format!("{t}:{port}")))
}

fn validate_json_field(val: &str, max_len: usize) -> Result<(), LsbError> {
    if val.is_empty() { return Err(LsbError::EmptyCredentials); }
    if val.len() > max_len { return Err(LsbError::CredentialTooLong); }
    if !val.bytes().all(|b| (0x20..=0x7E).contains(&b)) { return Err(LsbError::InvalidCredentialChars); }
    Ok(())
}

pub fn pack_auth_request(opcode: u8, username: &str, password: &str) -> Result<[u8; 33], LsbError> {
    let (u, p) = (username.as_bytes(), password.as_bytes());
    if u.len() > 16 || p.len() > 16 {
        return Err(LsbError::CredentialTooLong);
    }
    let mut pkt = [0u8; 33];
    pkt[..u.len()].copy_from_slice(u);
    pkt[16..16 + p.len()].copy_from_slice(p);
    pkt[32] = opcode;
    Ok(pkt)
}

fn read_binary_auth_tail(stream: &mut TcpStream, code: u8) -> Result<LsbSession, LsbError> {
    match code {
        LSB_RES_LOGIN_SUCCESS | LSB_RES_CREATE_SUCCESS => {
            let mut body = [0u8; 20];
            if let Err(err) = stream.read_exact(&mut body) { zeroize_bytes(&mut body); return Err(LsbError::Io(err)); }
            let account_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            let mut session_hash = [0u8; 16];
            session_hash.copy_from_slice(&body[4..20]);
            zeroize_bytes(&mut body);
            Ok(LsbSession { account_id, session_hash })
        }
        LSB_RES_VERSION_MISMATCH | LSB_RES_VERSION_UNSUPPORTED => Err(LsbError::VersionMismatch),
        other => Err(LsbError::Rejected(other)),
    }
}

pub fn authenticate_lsb(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    username: &str,
    password: &str,
    otp: Option<&str>,
) -> Result<LsbAuthOutcome, LsbError> {
    let (user, otp_clean) = (username.trim(), otp.map(str::trim).unwrap_or(""));
    let resolved_ipv4 = resolve_lsb_ipv4(&endpoint.host, endpoint.auth_port)?;
    if !endpoint.tls && otp_clean.is_empty() && user.len() <= 16 && password.len() <= 16
        && let Some(res) = maybe_run_legacy(resolved_ipv4, endpoint.auth_port, LSB_OP_LOGIN, user, password)
    {
        let session = res?.ok_or(LsbError::Rejected(LSB_RES_LOGIN_ERROR))?;
        return Ok(LsbAuthOutcome { session, resolved_ipv4, fingerprint_sha256: None, first_seen_tofu: false });
    }
    validate_json_field(user, 15)?;
    validate_json_field(password, 31)?;
    let mut req = LsbJsonRequest { command: LSB_OP_LOGIN, username: user, password, new_password: "", otp: otp_clean, version: [3, 0, 0] };
    let (resp, fingerprint_sha256, first_seen_tofu) = execute_json_with_fallback(data_dir, endpoint, resolved_ipv4, &mut req)?;
    if resp.result != Some(LSB_RES_LOGIN_SUCCESS) {
        return Err(map_json_failure(&resp));
    }
    let account_id = resp.account_id.ok_or_else(|| LsbError::ServerMessage("server omitted account_id".into()))?;
    let session_hash = resp.session_hash.ok_or_else(|| LsbError::ServerMessage("server omitted session_hash".into()))?;
    Ok(LsbAuthOutcome { session: LsbSession { account_id, session_hash }, resolved_ipv4, fingerprint_sha256, first_seen_tofu })
}

pub fn create_lsb_account(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    username: &str,
    password: &str,
) -> Result<LsbAccountOpOutcome, LsbError> {
    let user = username.trim();
    let resolved_ipv4 = resolve_lsb_ipv4(&endpoint.host, endpoint.auth_port)?;
    if !endpoint.tls && user.len() <= 16 && password.len() <= 16
        && let Some(res) = maybe_run_legacy(resolved_ipv4, endpoint.auth_port, LSB_OP_CREATE_ACCOUNT, user, password)
    {
        res?;
        return Ok(LsbAccountOpOutcome { resolved_ipv4, fingerprint_sha256: None, first_seen_tofu: false });
    }
    validate_json_field(user, 15)?;
    validate_json_field(password, 31)?;
    let mut req = LsbJsonRequest { command: LSB_OP_CREATE_ACCOUNT, username: user, password, new_password: "", otp: "", version: [3, 0, 0] };
    run_checked_account_op(data_dir, endpoint, resolved_ipv4, &mut req, LSB_RES_CREATE_SUCCESS)
}

pub fn change_lsb_password(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    username: &str,
    current_password: &str,
    new_password: &str,
) -> Result<LsbAccountOpOutcome, LsbError> {
    let user = username.trim();
    validate_json_field(user, 15)?;
    validate_json_field(current_password, 31)?;
    validate_json_field(new_password, 31)?;
    let resolved_ipv4 = resolve_lsb_ipv4(&endpoint.host, endpoint.auth_port)?;
    let mut req = LsbJsonRequest { command: LSB_OP_CHANGE_PASSWORD, username: user, password: current_password, new_password, otp: "", version: [3, 0, 0] };
    run_checked_account_op(data_dir, endpoint, resolved_ipv4, &mut req, LSB_RES_CHANGE_PASSWORD_SUCCESS)
}

fn maybe_run_legacy(
    resolved_ipv4: Ipv4Addr,
    port: u16,
    opcode: u8,
    user: &str,
    password: &str,
) -> Option<Result<Option<LsbSession>, LsbError>> {
    if user.is_empty() || password.is_empty() {
        return Some(Err(LsbError::EmptyCredentials));
    }
    match try_legacy_binary_op(resolved_ipv4, port, opcode, user, password) {
        LegacyAttempt::Done(res) => Some(res),
        LegacyAttempt::RetryAsJson => None,
    }
}

fn run_checked_account_op(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    resolved_ipv4: Ipv4Addr,
    req: &mut LsbJsonRequest<'_>,
    expected_code: u8,
) -> Result<LsbAccountOpOutcome, LsbError> {
    let (resp, fingerprint_sha256, first_seen_tofu) =
        execute_json_with_fallback(data_dir, endpoint, resolved_ipv4, req)?;
    if resp.result == Some(expected_code) {
        Ok(LsbAccountOpOutcome { resolved_ipv4, fingerprint_sha256, first_seen_tofu })
    } else {
        Err(map_json_failure(&resp))
    }
}

enum LegacyAttempt {
    Done(Result<Option<LsbSession>, LsbError>),
    RetryAsJson,
}

fn try_legacy_binary_op(
    resolved_ipv4: Ipv4Addr,
    port: u16,
    opcode: u8,
    username: &str,
    password: &str,
) -> LegacyAttempt {
    let mut req = match pack_auth_request(opcode, username, password) {
        Ok(r) => r,
        Err(e) => return LegacyAttempt::Done(Err(e)),
    };
    let addr = SocketAddr::V4(SocketAddrV4::new(resolved_ipv4, port));
    let mut stream = match TcpStream::connect_timeout(&addr, AUTH_TIMEOUT) {
        Ok(s) => s,
        Err(e) => { zeroize_bytes(&mut req); return LegacyAttempt::Done(Err(LsbError::Io(e))); }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(AUTH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(AUTH_TIMEOUT));
    let write_res = stream.write_all(&req);
    zeroize_bytes(&mut req);
    if let Err(e) = write_res { return LegacyAttempt::Done(Err(LsbError::Io(e))); }
    let mut hdr = [0u8; 1];
    if let Err(e) = stream.read_exact(&mut hdr) { return LegacyAttempt::Done(Err(LsbError::Io(e))); }
    if hdr[0] == b'{' { return LegacyAttempt::RetryAsJson; }
    if opcode == LSB_OP_CREATE_ACCOUNT && hdr[0] == LSB_RES_CREATE_SUCCESS {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let mut drain = [0u8; 20];
        let _ = stream.read(&mut drain);
        zeroize_bytes(&mut drain);
        return LegacyAttempt::Done(Ok(None));
    }
    LegacyAttempt::Done(read_binary_auth_tail(&mut stream, hdr[0]).map(Some))
}

fn execute_json_with_fallback(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    resolved_ipv4: Ipv4Addr,
    req: &mut LsbJsonRequest<'_>,
) -> Result<(LsbJsonResponse, Option<String>, bool), LsbError> {
    let (resp, fp, first_seen) = execute_single_json_roundtrip(data_dir, endpoint, resolved_ipv4, req)?;
    let fallback_v2 = resp
        .error_message
        .as_deref()
        .and_then(parse_required_2x_version)
        .or_else(|| {
            matches!(resp.result, Some(LSB_RES_VERSION_MISMATCH | LSB_RES_VERSION_UNSUPPORTED))
                .then_some([2, 2, 0])
        });
    if let Some(v2) = fallback_v2 {
        req.version = v2;
        let (resp2, fp2, first_seen2) =
            execute_single_json_roundtrip(data_dir, endpoint, resolved_ipv4, req)?;
        return Ok((resp2, fp2.or(fp), first_seen || first_seen2));
    }
    Ok((resp, fp, first_seen))
}

fn verify_lsb_cert_fingerprint(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    actual_hex: &str,
) -> Result<(String, bool), LsbError> {
    let actual_norm = actual_hex.trim().to_ascii_lowercase();
    if let Some(cfg_fp) = endpoint
        .pinned_fingerprint_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected = cfg_fp.to_ascii_lowercase();
        if !is_valid_sha256_hex(&expected)
            || !is_valid_sha256_hex(&actual_norm)
            || !ct_eq(expected.as_bytes(), actual_norm.as_bytes())
        {
            return Err(LsbError::FingerprintMismatch {
                expected,
                actual: actual_norm,
            });
        }
        return Ok((actual_norm, false));
    }
    let mut store = KnownServers::load_or_default(data_dir);
    match store.verify_tofu(&endpoint.host, endpoint.auth_port, &actual_norm) {
        TrustDecision::Trusted => Ok((actual_norm, false)),
        TrustDecision::FirstSeen { fingerprint } => {
            store.save(data_dir)?;
            Ok((fingerprint, true))
        }
        TrustDecision::Mismatch { expected, actual } => {
            Err(LsbError::FingerprintMismatch { expected, actual })
        }
        TrustDecision::InvalidFingerprint { actual } => {
            Err(LsbError::Tls(format!("invalid SHA-256 '{actual}'")))
        }
    }
}

fn execute_single_json_roundtrip(
    data_dir: &Path,
    endpoint: &LsbEndpoint,
    resolved_ipv4: Ipv4Addr,
    req: &LsbJsonRequest<'_>,
) -> Result<(LsbJsonResponse, Option<String>, bool), LsbError> {
    let addr = SocketAddr::V4(SocketAddrV4::new(resolved_ipv4, endpoint.auth_port));
    let mut verified_fp: Option<String> = None;
    let mut first_seen = false;

    let mut stream = LsbStream::connect(addr, &endpoint.host, endpoint.tls, AUTH_TIMEOUT, |actual_hex| {
        let (fp, seen) = verify_lsb_cert_fingerprint(data_dir, endpoint, actual_hex)?;
        verified_fp = Some(fp);
        first_seen = seen;
        Ok(())
    })?;
    let mut payload = encode_auth_json(req);
    let write_res = stream.write_all(&payload).and_then(|()| stream.flush());
    zeroize_bytes(&mut payload);
    write_res?;

    let (mut raw, mut chunk) = (Vec::with_capacity(256), [0u8; 1024]);
    loop {
        if raw.len() >= MAX_AUTH_JSON_BYTES {
            zeroize_bytes(&mut raw);
            return Err(LsbError::ServerMessage("oversized response from xi_connect".into()));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 { break; }
        raw.extend_from_slice(&chunk[..n]);
        zeroize_bytes(&mut chunk[..n]);
        if json_object_complete(&raw) { break; }
    }

    let trimmed = raw.iter().position(|b| !b.is_ascii_whitespace()).map_or(&[][..], |i| &raw[i..]);
    if trimmed.is_empty() {
        zeroize_bytes(&mut raw);
        return Err(LsbError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "empty xi_connect reply")));
    }
    if trimmed[0] != b'{' {
        let code = trimmed[0];
        zeroize_bytes(&mut raw);
        return if matches!(code, LSB_RES_VERSION_MISMATCH | LSB_RES_VERSION_UNSUPPORTED) {
            Ok((
                LsbJsonResponse {
                    result: Some(code),
                    account_id: None,
                    session_hash: None,
                    error_message: None,
                },
                verified_fp,
                first_seen,
            ))
        } else {
            Err(LsbError::Rejected(code))
        };
    }
    let parsed = parse_auth_json(trimmed).map_err(LsbError::ServerMessage);
    zeroize_bytes(&mut raw);
    Ok((parsed?, verified_fp, first_seen))
}

fn json_object_complete(raw: &[u8]) -> bool {
    let Some(start) = raw.iter().position(|b| !b.is_ascii_whitespace()).filter(|&i| raw[i] == b'{') else {
        return false;
    };
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for &b in &raw[start..] {
        if in_str {
            if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { in_str = false; }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' if { depth -= 1; depth == 0 } => return true,
                _ => {}
            }
        }
    }
    false
}

fn map_json_failure(resp: &LsbJsonResponse) -> LsbError {
    if let Some(msg) = resp.error_message.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return LsbError::ServerMessage(msg.to_string());
    }
    match resp.result {
        Some(LSB_RES_VERSION_MISMATCH | LSB_RES_VERSION_UNSUPPORTED) => LsbError::VersionMismatch,
        Some(code) => LsbError::Rejected(code),
        None => LsbError::ServerMessage("unrecognized response from private server".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn tofu_pins_first_seen_supports_get_remove_and_blocks_fingerprint_swap() {
        let mut store = KnownServers::default();
        let (fp1, fp2) = ("aa".repeat(32), "ff".repeat(32));
        assert_eq!(store.get_fingerprint("play.example.org", 54231), None);
        assert_eq!(store.verify_tofu("play.example.org", 54231, &fp1), TrustDecision::FirstSeen { fingerprint: fp1.clone() });
        assert_eq!(store.get_fingerprint("PLAY.EXAMPLE.ORG", 54231), Some(fp1.as_str()));
        assert_eq!(store.verify_tofu("play.example.org", 54231, &fp1), TrustDecision::Trusted);
        assert_eq!(store.verify_tofu("play.example.org", 54231, &fp2), TrustDecision::Mismatch { expected: fp1.clone(), actual: fp2 });
        for bad in ["", "not-hex", "aabbcc", &"z".repeat(64)] {
            assert!(matches!(store.verify_tofu("new.example.org", 54231, bad), TrustDecision::InvalidFingerprint { .. }));
        }
        let dir = crate::util::TestDir::new("crystal-lsb-tofu");
        store.save(dir.path()).unwrap();
        let mut reloaded = KnownServers::load_or_default(dir.path());
        assert_eq!(reloaded.remove_fingerprint("play.example.org", 54231), Some(fp1));
        assert_eq!(reloaded.get_fingerprint("play.example.org", 54231), None);
    }

    #[test]
    fn explicit_pinned_fingerprint_bypasses_stale_tofu_entry() {
        let dir = crate::util::TestDir::new("crystal-lsb-pin-bypass");
        let old_fp = "11".repeat(32);
        let new_fp = "22".repeat(32);
        let mut store = KnownServers::default();
        assert!(matches!(
            store.verify_tofu("play.example.org", 54231, &old_fp),
            TrustDecision::FirstSeen { .. }
        ));
        store.save(dir.path()).unwrap();

        // Without an explicit pin, rotated cert triggers TOFU mismatch against stale `old_fp`.
        let unpinned = LsbEndpoint {
            host: "play.example.org".into(),
            auth_port: 54231,
            tls: true,
            pinned_fingerprint_sha256: None,
        };
        assert!(matches!(
            verify_lsb_cert_fingerprint(dir.path(), &unpinned, &new_fp),
            Err(LsbError::FingerprintMismatch { .. })
        ));

        // With an explicit pin matching the rotated cert, TOFU is bypassed cleanly.
        let pinned_ok = LsbEndpoint {
            host: "play.example.org".into(),
            auth_port: 54231,
            tls: true,
            pinned_fingerprint_sha256: Some(new_fp.to_ascii_uppercase()),
        };
        assert_eq!(
            verify_lsb_cert_fingerprint(dir.path(), &pinned_ok, &new_fp).unwrap(),
            (new_fp.clone(), false)
        );
        // Stale TOFU file was not overwritten by explicit pin path.
        let reloaded = KnownServers::load_or_default(dir.path());
        assert_eq!(
            reloaded.get_fingerprint("play.example.org", 54231),
            Some(old_fp.as_str())
        );

        // Wrong explicit pin still fails even if cert matches TOFU store.
        let pinned_wrong = LsbEndpoint {
            host: "play.example.org".into(),
            auth_port: 54231,
            tls: true,
            pinned_fingerprint_sha256: Some(new_fp),
        };
        assert!(matches!(
            verify_lsb_cert_fingerprint(dir.path(), &pinned_wrong, &old_fp),
            Err(LsbError::FingerprintMismatch { .. })
        ));
    }

    #[test]
    fn json_v3_auth_auto_2x_fallback_create_and_change_password_work_end_to_end() {
        let tmp = crate::util::TestDir::new("lsb-json-ops");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let mut b = [0u8; 512];
            let (mut s1, _) = listener.accept().unwrap();
            let n1 = s1.read(&mut b).unwrap();
            let v1: serde_json::Value = serde_json::from_slice(&b[..n1]).unwrap();
            assert_eq!((v1["command"].as_u64(), v1["otp"].as_str()), (Some(16), Some("123456")));
            s1.write_all(br#"{"error_message":"Server requires version 2.2.x"}"#).unwrap();
            drop(s1);

            let (mut s2, _) = listener.accept().unwrap();
            let n2 = s2.read(&mut b).unwrap();
            let v2: serde_json::Value = serde_json::from_slice(&b[..n2]).unwrap();
            assert_eq!(v2["version"], serde_json::json!([2, 2, 0]));
            s2.write_all(br#"{"result":1,"account_id":777,"session_hash":[9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9]}"#).unwrap();
            drop(s2);

            let (mut s3p, _) = listener.accept().unwrap();
            let _ = s3p.read(&mut b).unwrap();
            s3p.write_all(br#"{"error_message":"expected JSON"}"#).unwrap();
            drop(s3p);

            let (mut s3, _) = listener.accept().unwrap();
            let n3 = s3.read(&mut b).unwrap();
            let v3: serde_json::Value = serde_json::from_slice(&b[..n3]).unwrap();
            assert_eq!(v3["command"], 32);
            s3.write_all(br#"{"result":3}"#).unwrap();
            drop(s3);

            let (mut s4, _) = listener.accept().unwrap();
            let n4 = s4.read(&mut b).unwrap();
            let v4: serde_json::Value = serde_json::from_slice(&b[..n4]).unwrap();
            assert_eq!((v4["command"].as_u64(), v4["new_password"].as_str()), (Some(48), Some("newpass123")));
            s4.write_all(br#"{"result":6}"#).unwrap();
        });
        let ep = LsbEndpoint { host: "127.0.0.1".into(), auth_port: port, tls: false, pinned_fingerprint_sha256: None };
        let auth = authenticate_lsb(tmp.path(), &ep, "hero", "oldpass", Some("123456")).unwrap();
        assert_eq!((auth.session.account_id, auth.session.session_hash), (777, [9u8; 16]));
        create_lsb_account(tmp.path(), &ep, "hero", "oldpass").unwrap();
        change_lsb_password(tmp.path(), &ep, "hero", "oldpass", "newpass123").unwrap();
        srv.join().unwrap();
    }
}
