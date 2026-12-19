//! Per-instance LandSandBoat (`xi_connect`) local loopback TLS terminator & `data_port` <-> `view_port`
//! state machine (`LsbLobbyProxy`, `127.0.0.1:0` ephemeral view port, `/logout` re-entry, `0x0B` hairpin).

use crate::lsb::{LsbError, is_valid_sha256_hex};
use crate::lsb_json::md5;
use crate::lsb_tls::{LsbStream, TcpShutdownHandle};
use crate::util::{ct_eq, hex_lower, zeroize_bytes};
use rand::RngCore;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DATA_POLL_TIMEOUT: Duration = Duration::from_millis(200);
const VIEW_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const VIEW_MUX_TIMEOUT: Duration = Duration::from_millis(2);
const VIEW_PREFACE_MAGIC: &[u8; 4] = b"CRVP";
const VIEW_PREFACE_BYTES: usize = 20;
const ULIST_REPLY_BYTES: usize = 0x148;

pub struct LsbProxyConfig {
    pub host: String,
    pub resolved_ipv4: Ipv4Addr,
    pub data_port: u16,
    pub view_port: u16,
    pub tls: bool,
    pub hairpin: bool,
    pub account_id: u32,
    pub session_hash: [u8; 16],
    pub expected_cert_sha256: Option<String>,
}

impl Drop for LsbProxyConfig {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.session_hash);
    }
}

struct ActiveViewHandles {
    local: TcpStream,
    remote: Option<TcpShutdownHandle>,
}

struct ProxyShared {
    host: String,
    resolved_ipv4: Ipv4Addr,
    view_port: u16,
    tls: bool,
    hairpin: bool,
    account_id: u32,
    expected_cert_sha256: Option<String>,
    shutdown: AtomicBool,
    key_counter: AtomicU32,
    session_hash: Mutex<[u8; 16]>,
    local_auth_token: Mutex<[u8; 16]>,
    active_view: Mutex<Option<ActiveViewHandles>>,
}

impl ProxyShared {
    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn read_session_hash(&self) -> [u8; 16] {
        self.session_hash.lock().map(|g| *g).unwrap_or([0u8; 16])
    }

    fn read_local_auth_token(&self) -> [u8; 16] {
        self.local_auth_token.lock().map(|g| *g).unwrap_or([0u8; 16])
    }

    fn scrub_secrets(&self) {
        if let Ok(mut guard) = self.session_hash.lock() {
            zeroize_bytes(&mut *guard);
        }
        if let Ok(mut guard) = self.local_auth_token.lock() {
            zeroize_bytes(&mut *guard);
        }
    }
}

impl Drop for ProxyShared {
    fn drop(&mut self) {
        self.scrub_secrets();
    }
}

pub struct LsbLobbyProxy {
    local_view_port: u16,
    shared: Arc<ProxyShared>,
    data_shutdown: Option<TcpShutdownHandle>,
    data_thread: Option<JoinHandle<()>>,
    view_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LsbLobbyProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LsbLobbyProxy")
            .field("local_view_port", &self.local_view_port)
            .finish()
    }
}

impl LsbLobbyProxy {
    pub fn start(cfg: LsbProxyConfig) -> Result<Self, LsbError> {
        let view_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))?;
        let local_view_port = view_listener.local_addr()?.port();

        let mut local_auth_token = [0u8; 16];
        rand::rng().fill_bytes(&mut local_auth_token);

        let shared = Arc::new(ProxyShared {
            host: cfg.host.clone(),
            resolved_ipv4: cfg.resolved_ipv4,
            view_port: cfg.view_port,
            tls: cfg.tls,
            hairpin: cfg.hairpin,
            account_id: cfg.account_id,
            expected_cert_sha256: cfg.expected_cert_sha256.clone(),
            shutdown: AtomicBool::new(false),
            key_counter: AtomicU32::new(0),
            session_hash: Mutex::new(cfg.session_hash),
            local_auth_token: Mutex::new(local_auth_token),
            active_view: Mutex::new(None),
        });
        zeroize_bytes(&mut local_auth_token);

        let mut data_stream = connect_remote_port(&shared, cfg.data_port)?;
        // Bind `data_session` (`54230`) immediately with 28-byte `0xFE` before `pol.exe` spawns.
        let mut fe_pkt = [0u8; 28];
        fe_pkt[0] = 0xFE;
        fe_pkt[12..28].copy_from_slice(&shared.read_session_hash());
        let bind_res = data_stream.write_all(&fe_pkt).and_then(|()| data_stream.flush());
        zeroize_bytes(&mut fe_pkt);
        bind_res?;

        let data_shutdown = data_stream.shutdown_handle().ok();
        let shared_data = Arc::clone(&shared);
        let data_thread = thread::Builder::new()
            .name("crystal-lsb-data".into())
            .spawn(move || run_data_loop(data_stream, &shared_data))?;

        let shared_view = Arc::clone(&shared);
        let view_thread = thread::Builder::new()
            .name("crystal-lsb-view".into())
            .spawn(move || run_view_accept_loop(view_listener, &shared_view))?;

        Ok(Self {
            local_view_port,
            shared,
            data_shutdown,
            data_thread: Some(data_thread),
            view_thread: Some(view_thread),
        })
    }

    pub const fn local_view_port(&self) -> u16 {
        self.local_view_port
    }

    /// Per-instance lowercase 32-char hex authentication token required in the 20-byte
    /// `b"CRVP" || token[0..16]` loopback preface before the proxy dials `remote_view`.
    pub fn view_proxy_token(&self) -> String {
        let mut tok = self.shared.read_local_auth_token();
        let hex = hex_lower(&tok);
        zeroize_bytes(&mut tok);
        hex
    }
}

impl Drop for LsbLobbyProxy {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.scrub_secrets();
        if let Some(ref h) = self.data_shutdown {
            h.shutdown();
        }
        if let Ok(mut guard) = self.shared.active_view.lock()
            && let Some(active) = guard.take()
        {
            let _ = active.local.shutdown(Shutdown::Both);
            if let Some(rem) = active.remote {
                rem.shutdown();
            }
        }
        let wake_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.local_view_port));
        let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(50));

        if let Some(handle) = self.data_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.view_thread.take() {
            let _ = handle.join();
        }
    }
}

fn connect_remote_port(shared: &ProxyShared, port: u16) -> Result<LsbStream, LsbError> {
    let pinned_sha256 = if shared.tls {
        let raw = shared.expected_cert_sha256.as_deref().ok_or_else(|| {
            LsbError::Tls(
                "TLS lobby proxy requires a pinned SHA-256 certificate fingerprint".into(),
            )
        })?;
        let norm = raw.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&norm) {
            return Err(LsbError::Tls(
                "TLS lobby proxy received an invalid pinned SHA-256 fingerprint".into(),
            ));
        }
        Some(norm)
    } else {
        None
    };
    let addr = SocketAddr::V4(SocketAddrV4::new(shared.resolved_ipv4, port));
    LsbStream::connect(addr, &shared.host, shared.tls, CONNECT_TIMEOUT, |actual_hex| {
        let Some(ref norm) = pinned_sha256 else {
            return Err(LsbError::Tls(
                "TLS lobby proxy requires a pinned SHA-256 certificate fingerprint".into(),
            ));
        };
        if !is_valid_sha256_hex(actual_hex) || !ct_eq(norm.as_bytes(), actual_hex.as_bytes()) {
            return Err(LsbError::FingerprintMismatch {
                expected: norm.clone(),
                actual: actual_hex.to_string(),
            });
        }
        Ok(())
    })
}

fn is_timeout_or_wouldblock(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

fn read_exact_interruptible(
    stream: &mut LsbStream,
    buf: &mut [u8],
    shared: &ProxyShared,
) -> io::Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if shared.is_shutdown() {
            return Ok(false);
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Ok(false)
                } else {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated data_port frame"))
                };
            }
            Ok(n) => filled += n,
            Err(ref e) if is_timeout_or_wouldblock(e) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn run_data_loop(mut stream: LsbStream, shared: &ProxyShared) {
    let _ = stream.set_read_timeout(Some(DATA_POLL_TIMEOUT));
    let mut trigger = [0u8; 5];
    let mut ulist_drain = vec![0u8; ULIST_REPLY_BYTES];

    while !shared.is_shutdown() {
        match read_exact_interruptible(&mut stream, &mut trigger, shared) {
            Ok(true) => {}
            Ok(false) | Err(_) => break,
        }
        match trigger[0] {
            0x01 => {
                let mut pkt = [0u8; 28];
                pkt[0] = 0xA1;
                pkt[1..5].copy_from_slice(&shared.account_id.to_le_bytes());
                pkt[5..9].copy_from_slice(&shared.resolved_ipv4.octets());
                let mut hash = shared.read_session_hash();
                pkt[12..28].copy_from_slice(&hash);
                zeroize_bytes(&mut hash);
                let ok = stream.write_all(&pkt).and_then(|()| stream.flush()).is_ok();
                zeroize_bytes(&mut pkt);
                if !ok {
                    break;
                }
                match read_exact_interruptible(&mut stream, &mut ulist_drain, shared) {
                    Ok(true) => zeroize_bytes(&mut ulist_drain),
                    Ok(false) | Err(_) => break,
                }
            }
            0x02 => {
                let mut hash = shared.read_session_hash();
                let mut digest = md5(&hash);
                zeroize_bytes(&mut hash);
                let kc = shared.key_counter.load(Ordering::Acquire).wrapping_add(3);
                let mut pkt = [0u8; 28];
                pkt[0] = 0xA2;
                pkt[1..17].copy_from_slice(&digest);
                pkt[17..21].copy_from_slice(&kc.to_le_bytes());
                zeroize_bytes(&mut digest);
                let ok = stream.write_all(&pkt).and_then(|()| stream.flush()).is_ok();
                zeroize_bytes(&mut pkt);
                if !ok {
                    break;
                }
            }
            _ => {}
        }
    }
    zeroize_bytes(&mut ulist_drain);
}

fn authenticate_local_view_client(local: &mut TcpStream, shared: &ProxyShared) -> bool {
    let _ = local.set_read_timeout(Some(VIEW_AUTH_TIMEOUT));
    let mut preface = [0u8; VIEW_PREFACE_BYTES];
    let read_ok = local.read_exact(&mut preface).is_ok();
    let mut expected = shared.read_local_auth_token();
    let valid = read_ok
        && &preface[..4] == VIEW_PREFACE_MAGIC
        && ct_eq(&preface[4..20], &expected);
    zeroize_bytes(&mut preface);
    zeroize_bytes(&mut expected);
    valid
}

fn run_view_accept_loop(listener: TcpListener, shared: &ProxyShared) {
    while !shared.is_shutdown() {
        let Ok((mut local_tcp, _)) = listener.accept() else {
            if shared.is_shutdown() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        if shared.is_shutdown() {
            break;
        }
        if !authenticate_local_view_client(&mut local_tcp, shared) || shared.is_shutdown() {
            let _ = local_tcp.shutdown(Shutdown::Both);
            continue;
        }
        let Ok(remote_view) = connect_remote_port(shared, shared.view_port) else {
            let _ = local_tcp.shutdown(Shutdown::Both);
            continue;
        };
        if let Ok(local_clone) = local_tcp.try_clone()
            && let Ok(mut guard) = shared.active_view.lock()
        {
            *guard = Some(ActiveViewHandles {
                local: local_clone,
                remote: remote_view.shutdown_handle().ok(),
            });
        }
        bridge_single_view_session(local_tcp, remote_view, shared);
        if let Ok(mut guard) = shared.active_view.lock() {
            *guard = None;
        }
    }
}

fn bridge_single_view_session(mut local: TcpStream, mut remote: LsbStream, shared: &ProxyShared) {
    let _ = local.set_nodelay(true);
    let _ = local.set_read_timeout(Some(VIEW_MUX_TIMEOUT));
    let _ = local.set_write_timeout(Some(CONNECT_TIMEOUT));
    let _ = remote.set_read_timeout(Some(VIEW_MUX_TIMEOUT));
    let _ = remote.set_write_timeout(Some(CONNECT_TIMEOUT));

    let mut out_buf = Vec::with_capacity(512);
    let mut in_buf = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];
    let mut last_client_op: Option<u32> = None;

    while !shared.is_shutdown() {
        match local.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                out_buf.extend_from_slice(&scratch[..n]);
                loop {
                    match pop_ixff_frame(&mut out_buf) {
                        Ok(Some(mut pkt)) => {
                            let mut hash = shared.read_session_hash();
                            transform_outbound_ixff(&mut pkt, &hash, &shared.key_counter, &mut last_client_op);
                            zeroize_bytes(&mut hash);
                            let ok = remote.write_all(&pkt).and_then(|()| remote.flush()).is_ok();
                            zeroize_bytes(&mut pkt);
                            if !ok {
                                zeroize_bytes(&mut out_buf);
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            zeroize_bytes(&mut out_buf);
                            return;
                        }
                    }
                }
            }
            Err(ref e) if is_timeout_or_wouldblock(e) => {}
            Err(_) => break,
        }

        match remote.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                in_buf.extend_from_slice(&scratch[..n]);
                loop {
                    match pop_ixff_frame(&mut in_buf) {
                        Ok(Some(mut pkt)) => {
                            transform_inbound_ixff(
                                &mut pkt,
                                shared.hairpin,
                                shared.resolved_ipv4,
                                &shared.key_counter,
                                &mut last_client_op,
                            );
                            if local.write_all(&pkt).and_then(|()| local.flush()).is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
            }
            Err(ref e) if is_timeout_or_wouldblock(e) => {}
            Err(_) => break,
        }
    }
    zeroize_bytes(&mut out_buf);
}

/// Extract one complete `IXFF` frame (`28..=4032` bytes) from a fragmented TCP byte stream.
pub(crate) fn pop_ixff_frame(buf: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let pkt_size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if &buf[4..8] != b"IXFF" || !(28..=4032).contains(&pkt_size) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed IXFF lobby header"));
    }
    if buf.len() < pkt_size {
        return Ok(None);
    }
    Ok(Some(buf.drain(..pkt_size).collect()))
}

pub(crate) fn transform_outbound_ixff(
    pkt: &mut [u8],
    session_hash: &[u8; 16],
    key_counter: &AtomicU32,
    last_client_op: &mut Option<u32>,
) {
    let op = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]) & 0x7FFF_FFFF;
    *last_client_op = Some(op);
    if matches!(op, 0x07 | 0x14 | 0x1F | 0x21 | 0x22 | 0x24 | 0x28 | 0x2B) {
        key_counter.fetch_add(1, Ordering::AcqRel);
    }
    pkt[0x0C..0x1C].copy_from_slice(session_hash);
}

pub(crate) fn transform_inbound_ixff(
    pkt: &mut [u8],
    hairpin: bool,
    resolved_ipv4: Ipv4Addr,
    key_counter: &AtomicU32,
    last_client_op: &mut Option<u32>,
) {
    let op = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]) & 0x7FFF_FFFF;
    match op {
        0x05 if pkt.len() >= 0x20 => {
            let seed = u32::from_le_bytes([pkt[0x1C], pkt[0x1D], pkt[0x1E], pkt[0x1F]]);
            key_counter.store(seed.wrapping_add(1), Ordering::Release);
            *last_client_op = None;
        }
        0x03 | 0x0B | 0x20 | 0x23 => {
            key_counter.fetch_add(1, Ordering::AcqRel);
            *last_client_op = None;
        }
        0x04 => {
            if matches!(last_client_op.take(), Some(0x22 | 0x24 | 0x28 | 0x2B)) {
                key_counter.fetch_add(1, Ordering::AcqRel);
            }
        }
        _ => *last_client_op = None,
    }

    if hairpin && op == 0x0B && pkt.len() >= 0x48 {
        let ip = resolved_ipv4.octets();
        pkt[0x38..0x3C].copy_from_slice(&ip);
        pkt[0x40..0x44].copy_from_slice(&ip);
        reseal_ixff_md5(pkt);
    }
}

/// Recompute `FFXiMain!sub_10116690` `IXFF` packet MD5 over `pkt[0..pkt_size]` with `0x0C..0x1C` zeroed.
pub(crate) fn reseal_ixff_md5(pkt: &mut [u8]) {
    if pkt.len() < 28 {
        return;
    }
    let pkt_size = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
    if (28..=pkt.len()).contains(&pkt_size) {
        pkt[0x0C..0x1C].fill(0);
        let digest = md5(&pkt[..pkt_size]);
        pkt[0x0C..0x1C].copy_from_slice(&digest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsb::{LsbEndpoint, authenticate_lsb};

    fn make_ixff(opcode: u32, payload: &[u8]) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        pkt[4..8].copy_from_slice(b"IXFF");
        pkt[8..12].copy_from_slice(&opcode.to_le_bytes());
        pkt[28..].copy_from_slice(payload);
        reseal_ixff_md5(&mut pkt);
        pkt
    }

    fn verify_ixff_md5(pkt: &[u8]) -> bool {
        let mut copy = pkt.to_vec();
        copy[0x0C..0x1C].fill(0);
        md5(&copy) == pkt[0x0C..0x1C]
    }

    #[test]
    fn full_xi_connect_auth_and_lobby_proxy_state_machine_with_hairpin_reseal_and_relogin() {
        let tmp = crate::util::TestDir::new("lsb-proxy-e2e");
        let auth_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let view_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let auth_port = auth_listener.local_addr().unwrap().port();
        let data_port = data_listener.local_addr().unwrap().port();
        let view_port = view_listener.local_addr().unwrap().port();

        let expected_hash = [0x5Au8; 16];
        let server = thread::spawn(move || {
            // 1. Auth port (`54231`): JSON v3.0 login
            let (mut auth_s, _) = auth_listener.accept().unwrap();
            let mut abuf = [0u8; 512];
            let an = auth_s.read(&mut abuf).unwrap();
            let av: serde_json::Value = serde_json::from_slice(&abuf[..an]).unwrap();
            assert_eq!(av["command"], 16);
            assert_eq!(av["otp"], "654321");
            auth_s
                .write_all(br#"{"result":1,"account_id":4242,"session_hash":[90,90,90,90,90,90,90,90,90,90,90,90,90,90,90,90]}"#)
                .unwrap();
            drop(auth_s);

            // 2. Data port (`54230`): expect 28-byte `0xFE` bind immediately on proxy start
            let (mut data_s, _) = data_listener.accept().unwrap();
            let mut fe = [0u8; 28];
            data_s.read_exact(&mut fe).unwrap();
            assert_eq!(fe[0], 0xFE);
            assert_eq!(&fe[1..12], &[0u8; 11]);
            assert_eq!(&fe[12..28], &expected_hash);

            // 3. View port (`54001`): session 1 (`0x1F` -> `0x01`/`0xA1` -> `0x05`+`0x20` -> `0x07` -> `0x02`/`0xA2` -> `0x0B`)
            let (mut view_s, _) = view_listener.accept().unwrap();
            let mut pkt_1f = [0u8; 44];
            view_s.read_exact(&mut pkt_1f).unwrap();
            assert_eq!(u32::from_le_bytes(pkt_1f[8..12].try_into().unwrap()), 0x1F);
            assert_eq!(&pkt_1f[12..28], &expected_hash);

            // Trigger `0x01` on `data_port` -> expect `0xA1` + send `0x148`-byte `uList`
            data_s.write_all(&[0x01, 0, 0, 0, 0]).unwrap();
            let mut a1 = [0u8; 28];
            data_s.read_exact(&mut a1).unwrap();
            assert_eq!(a1[0], 0xA1);
            assert_eq!(u32::from_le_bytes(a1[1..5].try_into().unwrap()), 4242);
            assert_eq!(&a1[5..9], &[127, 0, 0, 1]);
            assert_eq!(&a1[12..28], &expected_hash);
            let mut ulist = [0u8; ULIST_REPLY_BYTES];
            ulist[0] = 0x03;
            data_s.write_all(&ulist).unwrap();

            // Send `0x05` (seed = 100 -> key_counter = 101) and `0x20` (key_counter = 102) coalesced!
            let pkt_05 = make_ixff(0x05, &100u32.to_le_bytes());
            let pkt_20 = make_ixff(0x20, &0u32.to_le_bytes());
            view_s.write_all(&pkt_05).unwrap();
            view_s.write_all(&pkt_20).unwrap();

            // Receive `0x07` char select (key_counter becomes 103)
            let mut pkt_07 = [0u8; 88];
            view_s.read_exact(&mut pkt_07).unwrap();
            assert_eq!(u32::from_le_bytes(pkt_07[8..12].try_into().unwrap()), 0x07);
            assert_eq!(&pkt_07[12..28], &expected_hash);

            // Trigger `0x02` on `data_port` -> expect `0xA2` with `MD5(session_hash)` and `103 + 3 = 106`
            data_s.write_all(&[0x02, 0, 0, 0, 0]).unwrap();
            let mut a2 = [0u8; 28];
            data_s.read_exact(&mut a2).unwrap();
            assert_eq!(a2[0], 0xA2);
            assert_eq!(&a2[1..17], &md5(&expected_hash));
            assert_eq!(u32::from_le_bytes(a2[17..21].try_into().unwrap()), 106);

            // Send `0x0B` (`0x48` = 72 bytes) with WAN Zone IP `203.0.113.55` & Search IP `203.0.113.56`
            let mut body_0b = [0u8; 0x48 - 28];
            body_0b[0x38 - 28..0x3C - 28].copy_from_slice(&[203, 0, 113, 55]);
            body_0b[0x3C - 28..0x40 - 28].copy_from_slice(&54230u32.to_le_bytes());
            body_0b[0x40 - 28..0x44 - 28].copy_from_slice(&[203, 0, 113, 56]);
            body_0b[0x44 - 28..0x48 - 28].copy_from_slice(&54002u32.to_le_bytes());
            let pkt_0b = make_ixff(0x0B, &body_0b);
            view_s.write_all(&pkt_0b).unwrap();
            drop(view_s);

            // 4. Sequential lobby reconnect across `/logout`
            let (mut view_s2, _) = view_listener.accept().unwrap();
            let mut pkt2 = [0u8; 44];
            view_s2.read_exact(&mut pkt2).unwrap();
            assert_eq!(&pkt2[12..28], &expected_hash);
            view_s2.write_all(&make_ixff(0x03, &[0u8; 4])).unwrap();
        });

        let ep = LsbEndpoint {
            host: "127.0.0.1".into(),
            auth_port,
            tls: false,
            pinned_fingerprint_sha256: None,
        };
        let auth = authenticate_lsb(tmp.path(), &ep, "adventurer", "pw123", Some("654321")).unwrap();
        let proxy = LsbLobbyProxy::start(LsbProxyConfig {
            host: "127.0.0.1".into(),
            resolved_ipv4: auth.resolved_ipv4,
            data_port,
            view_port,
            tls: false,
            hairpin: true,
            account_id: auth.session.account_id,
            session_hash: auth.session.session_hash,
            expected_cert_sha256: None,
        })
        .unwrap();

        let write_view_preface = |stream: &mut TcpStream, token_hex: &str| {
            let tok = crate::util::decode_hex_array::<16>(token_hex).unwrap();
            let mut preface = [0u8; VIEW_PREFACE_BYTES];
            preface[..4].copy_from_slice(VIEW_PREFACE_MAGIC);
            preface[4..20].copy_from_slice(&tok);
            stream.write_all(&preface).unwrap();
        };

        let mut ffxi = TcpStream::connect(("127.0.0.1", proxy.local_view_port())).unwrap();
        ffxi.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let view_token = proxy.view_proxy_token();
        assert_eq!(view_token.len(), 32);
        write_view_preface(&mut ffxi, &view_token);
        // Fragment outbound `0x1F` across two TCP writes to verify stream deframing
        let c_1f = make_ixff(0x1F, &[0u8; 16]);
        ffxi.write_all(&c_1f[..10]).unwrap();
        thread::sleep(Duration::from_millis(5));
        ffxi.write_all(&c_1f[10..]).unwrap();

        let mut r_05 = [0u8; 32];
        let mut r_20 = [0u8; 32];
        ffxi.read_exact(&mut r_05).unwrap();
        ffxi.read_exact(&mut r_20).unwrap();
        assert!(verify_ixff_md5(&r_05) && verify_ixff_md5(&r_20));

        let c_07 = make_ixff(0x07, &[0u8; 60]);
        ffxi.write_all(&c_07).unwrap();

        let mut r_0b = [0u8; 0x48];
        ffxi.read_exact(&mut r_0b).unwrap();
        assert_eq!(&r_0b[0x38..0x3C], &[127, 0, 0, 1], "Zone IP must be hairpinned");
        assert_eq!(&r_0b[0x40..0x44], &[127, 0, 0, 1], "Search IP must be hairpinned");
        assert!(verify_ixff_md5(&r_0b), "hairpinned 0x0B must have valid resealed IXFF MD5");
        drop(ffxi);

        // Reconnect simulating `/logout` back to Character Select
        let mut ffxi2 = TcpStream::connect(("127.0.0.1", proxy.local_view_port())).unwrap();
        ffxi2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write_view_preface(&mut ffxi2, &view_token);
        ffxi2.write_all(&c_1f).unwrap();
        let mut r_03 = [0u8; 32];
        ffxi2.read_exact(&mut r_03).unwrap();
        assert!(verify_ixff_md5(&r_03));
        drop(ffxi2);

        drop(proxy);
        server.join().unwrap();
    }

    #[test]
    fn unauthenticated_loopback_view_clients_are_rejected_without_dialing_remote() {
        use std::sync::atomic::AtomicUsize;

        let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let view_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let data_port = data_listener.local_addr().unwrap().port();
        let view_port = view_listener.local_addr().unwrap().port();
        let remote_accepts = Arc::new(AtomicUsize::new(0));
        let remote_accepts_srv = Arc::clone(&remote_accepts);

        let srv = thread::spawn(move || {
            let (mut data_s, _) = data_listener.accept().unwrap();
            let mut fe = [0u8; 28];
            data_s.read_exact(&mut fe).unwrap();
            let (mut view_s, _) = view_listener.accept().unwrap();
            remote_accepts_srv.fetch_add(1, Ordering::AcqRel);
            let mut pkt = [0u8; 44];
            view_s.read_exact(&mut pkt).unwrap();
            assert_eq!(&pkt[12..28], &[0x33u8; 16]);
            view_s.write_all(&make_ixff(0x03, &[0u8; 4])).unwrap();
        });

        let proxy = LsbLobbyProxy::start(LsbProxyConfig {
            host: "127.0.0.1".into(),
            resolved_ipv4: Ipv4Addr::LOCALHOST,
            data_port,
            view_port,
            tls: false,
            hairpin: false,
            account_id: 77,
            session_hash: [0x33u8; 16],
            expected_cert_sha256: None,
        })
        .unwrap();

        // 1. Raw IXFF without CRVP preface is immediately rejected without dialing remote_view.
        let mut bad_raw = TcpStream::connect(("127.0.0.1", proxy.local_view_port())).unwrap();
        bad_raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        bad_raw.write_all(&make_ixff(0x1F, &[0u8; 16])).unwrap();
        let mut sink = [0u8; 16];
        let n_raw = bad_raw.read(&mut sink).unwrap_or(0);
        assert_eq!(n_raw, 0, "unauthenticated raw IXFF connection must be closed");
        assert_eq!(remote_accepts.load(Ordering::Acquire), 0);

        // 2. Wrong CRVP token is rejected without dialing remote_view.
        let mut bad_tok = TcpStream::connect(("127.0.0.1", proxy.local_view_port())).unwrap();
        bad_tok.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut wrong_preface = [0u8; VIEW_PREFACE_BYTES];
        wrong_preface[..4].copy_from_slice(VIEW_PREFACE_MAGIC);
        wrong_preface[4..20].fill(0xAA);
        bad_tok.write_all(&wrong_preface).unwrap();
        let n_tok = bad_tok.read(&mut sink).unwrap_or(0);
        assert_eq!(n_tok, 0, "wrong CRVP token connection must be closed");
        assert_eq!(remote_accepts.load(Ordering::Acquire), 0);

        // 3. Valid CRVP preface authenticates and forwards to remote_view.
        let mut good = TcpStream::connect(("127.0.0.1", proxy.local_view_port())).unwrap();
        good.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let tok = crate::util::decode_hex_array::<16>(&proxy.view_proxy_token()).unwrap();
        let mut preface = [0u8; VIEW_PREFACE_BYTES];
        preface[..4].copy_from_slice(VIEW_PREFACE_MAGIC);
        preface[4..20].copy_from_slice(&tok);
        good.write_all(&preface).unwrap();
        good.write_all(&make_ixff(0x1F, &[0u8; 16])).unwrap();
        let mut r_03 = [0u8; 32];
        good.read_exact(&mut r_03).unwrap();
        assert!(verify_ixff_md5(&r_03));
        assert_eq!(remote_accepts.load(Ordering::Acquire), 1);

        drop(good);
        drop(proxy);
        srv.join().unwrap();
    }

    #[test]
    fn tls_proxy_fails_closed_without_valid_pinned_cert_sha256() {
        let missing = LsbLobbyProxy::start(LsbProxyConfig {
            host: "127.0.0.1".into(),
            resolved_ipv4: Ipv4Addr::LOCALHOST,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: false,
            account_id: 1,
            session_hash: [0x11u8; 16],
            expected_cert_sha256: None,
        });
        assert!(
            matches!(missing, Err(LsbError::Tls(_))),
            "TLS proxy without expected_cert_sha256 must fail closed, got {missing:?}"
        );

        let malformed = LsbLobbyProxy::start(LsbProxyConfig {
            host: "127.0.0.1".into(),
            resolved_ipv4: Ipv4Addr::LOCALHOST,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: false,
            account_id: 1,
            session_hash: [0x11u8; 16],
            expected_cert_sha256: Some("not-a-sha256".into()),
        });
        assert!(
            matches!(malformed, Err(LsbError::Tls(_))),
            "TLS proxy with malformed expected_cert_sha256 must fail closed, got {malformed:?}"
        );
    }
}
