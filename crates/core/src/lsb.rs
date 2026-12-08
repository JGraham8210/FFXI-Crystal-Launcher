//! Native 64-bit LandSandBoat (`xi_connect`) private-server authentication & TOFU pinning.
//!
//! Eliminates external `xiloader.exe` dependencies:
//! - Binary `xi_connect` auth wire framing (TCP 54231): Login (`0x10`), CreateAccount (`0x20`),
//!   ChangePassword (`0x30`)
//! - TOFU (Trust-On-First-Use) SHA-256 certificate fingerprint store (`KnownServers`) with
//!   constant-time comparison so self-signed private servers work safely while MITM swaps are blocked.

use crate::util::{write_private_atomic, zeroize_bytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

pub const LSB_OP_LOGIN: u8 = 0x10;
pub const LSB_OP_CREATE_ACCOUNT: u8 = 0x20;
pub const LSB_OP_CHANGE_PASSWORD: u8 = 0x30;

pub const LSB_RES_LOGIN_SUCCESS: u8 = 0x01;
pub const LSB_RES_LOGIN_ERROR: u8 = 0x02;
pub const LSB_RES_CREATE_SUCCESS: u8 = 0x03;
pub const LSB_RES_CREATE_ERROR: u8 = 0x04;
pub const LSB_RES_VERSION_MISMATCH: u8 = 0x05;

#[derive(Debug, Error)]
pub enum LsbError {
    #[error("username or password exceeds 16-byte LandSandBoat field limit")]
    CredentialTooLong,
    #[error("server certificate fingerprint mismatch (expected {expected}, got {actual})")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("login rejected by server (code 0x{0:02X})")]
    Rejected(u8),
    #[error("client version mismatch with private server")]
    VersionMismatch,
    #[error("refusing cleartext LandSandBoat login to non-loopback host '{0}' without TLS")]
    InsecurePlaintextEndpoint(String),
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Authenticated LandSandBoat session returned by `xi_connect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsbSession {
    pub account_id: u32,
    pub session_hash: [u8; 16],
}

impl Drop for LsbSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.session_hash);
    }
}

/// TOFU decision for a private server's TLS SHA-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustDecision {
    Trusted,
    FirstSeen { fingerprint: String },
    Mismatch { expected: String, actual: String },
    InvalidFingerprint { actual: String },
}

/// Persisted `known_servers.toml` TOFU store mapping `"host:port"` -> lowercase SHA-256 hex.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownServers {
    pub fingerprints: BTreeMap<String, String>,
}

impl KnownServers {
    pub fn load_or_default(data_dir: &Path) -> Self {
        let path = data_dir.join("known_servers.toml");
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let path = data_dir.join("known_servers.toml");
        let body = toml::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_private_atomic(&path, body.as_bytes())
    }

    pub fn verify_tofu(&mut self, host: &str, port: u16, sha256_hex: &str) -> TrustDecision {
        let key = format!("{}:{port}", host.trim().to_ascii_lowercase());
        let normalized = sha256_hex.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&normalized) || host.trim().is_empty() {
            return TrustDecision::InvalidFingerprint { actual: normalized };
        }
        match self.fingerprints.get(&key) {
            None => {
                self.fingerprints.insert(key, normalized.clone());
                TrustDecision::FirstSeen {
                    fingerprint: normalized,
                }
            }
            Some(expected) => {
                if is_valid_sha256_hex(expected) && ct_eq(expected.as_bytes(), normalized.as_bytes()) {
                    TrustDecision::Trusted
                } else {
                    TrustDecision::Mismatch {
                        expected: expected.clone(),
                        actual: normalized,
                    }
                }
            }
        }
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Pack a fixed 33-byte LandSandBoat auth packet (`username[16] + password[16] + command[1]`).
pub fn pack_auth_request(opcode: u8, username: &str, password: &str) -> Result<[u8; 33], LsbError> {
    let u = username.as_bytes();
    let p = password.as_bytes();
    if u.len() > 16 || p.len() > 16 {
        return Err(LsbError::CredentialTooLong);
    }
    let mut pkt = [0u8; 33];
    pkt[..u.len()].copy_from_slice(u);
    pkt[16..16 + p.len()].copy_from_slice(p);
    pkt[32] = opcode;
    Ok(pkt)
}

/// Authenticate against a plaintext **loopback-only** LandSandBoat `xi_connect` endpoint.
///
/// Remote (non-loopback) cleartext authentication is strictly refused so private-server
/// passwords are never transmitted unencrypted across a network.
pub fn authenticate_plaintext(
    host: &str,
    port: u16,
    opcode: u8,
    username: &str,
    password: &str,
) -> Result<LsbSession, LsbError> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| !a.ip().is_loopback()) {
        return Err(LsbError::InsecurePlaintextEndpoint(format!("{host}:{port}")));
    }

    let mut req = pack_auth_request(opcode, username, password)?;
    let io_res = (|| -> Result<LsbSession, LsbError> {
        let mut stream = TcpStream::connect(&addrs[..])?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(&req)?;
        read_auth_response(&mut stream)
    })();
    zeroize_bytes(&mut req);
    io_res
}

fn read_auth_response(stream: &mut TcpStream) -> Result<LsbSession, LsbError> {
    let mut hdr = [0u8; 1];
    stream.read_exact(&mut hdr)?;
    match hdr[0] {
        LSB_RES_LOGIN_SUCCESS | LSB_RES_CREATE_SUCCESS => {
            let mut body = [0u8; 20];
            let read_res = stream.read_exact(&mut body);
            if let Err(err) = read_res {
                zeroize_bytes(&mut body);
                return Err(LsbError::Io(err));
            }
            let account_id = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let mut session_hash = [0u8; 16];
            session_hash.copy_from_slice(&body[4..20]);
            zeroize_bytes(&mut body);
            Ok(LsbSession {
                account_id,
                session_hash,
            })
        }
        LSB_RES_VERSION_MISMATCH => Err(LsbError::VersionMismatch),
        code => Err(LsbError::Rejected(code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn tofu_pins_first_seen_and_blocks_fingerprint_swap() {
        let mut store = KnownServers::default();
        let fp1 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let fp2 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        assert_eq!(
            store.verify_tofu("play.example.org", 54231, fp1),
            TrustDecision::FirstSeen {
                fingerprint: fp1.into()
            }
        );
        assert_eq!(
            store.verify_tofu("play.example.org", 54231, fp1),
            TrustDecision::Trusted
        );
        assert_eq!(
            store.verify_tofu("play.example.org", 54231, fp2),
            TrustDecision::Mismatch {
                expected: fp1.into(),
                actual: fp2.into()
            }
        );

        // Reject malformed / empty / non-hex fingerprints without polluting KnownServers.
        for bad in ["", "not-hex", "aabbcc", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
            assert!(matches!(
                store.verify_tofu("new.example.org", 54231, bad),
                TrustDecision::InvalidFingerprint { .. }
            ));
        }
        assert!(!store.fingerprints.contains_key("new.example.org:54231"));

        // Verify KnownServers::save writes private 0600 file atomically.
        let dir = std::env::temp_dir().join(format!("crystal-lsb-test-{}", rand::random::<u64>()));
        store.save(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("known_servers.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded = KnownServers::load_or_default(&dir);
        assert_eq!(reloaded.fingerprints, store.fingerprints);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_login_refuses_non_loopback_hosts() {
        let err = authenticate_plaintext("192.0.2.10", 54231, LSB_OP_LOGIN, "hero", "secret")
            .unwrap_err();
        assert!(matches!(err, LsbError::InsecurePlaintextEndpoint(_)));
    }

    #[test]
    fn plaintext_login_roundtrip_against_mock_xi_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 33];
            sock.read_exact(&mut buf).unwrap();
            assert_eq!(buf[32], LSB_OP_LOGIN);
            assert_eq!(&buf[0..4], b"hero");
            assert_eq!(&buf[16..22], b"secret");

            let mut resp = [0u8; 21];
            resp[0] = LSB_RES_LOGIN_SUCCESS;
            resp[1..5].copy_from_slice(&42u32.to_le_bytes());
            resp[5..21].copy_from_slice(&[0xAB; 16]);
            sock.write_all(&resp).unwrap();
        });

        let session = authenticate_plaintext("127.0.0.1", port, LSB_OP_LOGIN, "hero", "secret")
            .expect("mock LSB login should succeed");
        assert_eq!(session.account_id, 42);
        assert_eq!(session.session_hash, [0xAB; 16]);
        server.join().unwrap();
    }
}
