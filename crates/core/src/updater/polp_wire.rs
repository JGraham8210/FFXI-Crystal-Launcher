//! Binary TCP `POLP` wire framing, MD5 header sealing, version probes, and socket link.

use super::fs_ops::stage_and_commit_atomic_under;
use super::manifest::{
    is_version_up_to_date, read_patch_ver_only, unescape_pol_path,
};
use super::UpdaterError;
use crate::config::Installation;
use crate::pol_codecs::{
    encode_patch_ver, md5_digest, patch_ver_key, read_interface_value, read_pol_contents_wire_tag,
    read_pol_env_region, read_pol_env_value,
};
use crystal_ipc::Region;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(super) const POLP_CMD_MANIFEST: u32 = 1;
pub(super) const POLP_CMD_MANIFEST_DATA: u32 = 2;
pub(super) const POLP_CMD_RANGE: u32 = 3;
pub(super) const POLP_CMD_RANGE_DATA: u32 = 4;
pub(super) const POLP_CMD_VERSION: u32 = 7;
pub(super) const POLP_CMD_VERSION_DATA: u32 = 8;
pub(super) const POLP_MAX_RANGE: usize = 0x10000;
pub(super) const POLP_MAX_FRAME_LEN: usize = 64 * 1024 * 1024;
pub(super) const POLP_MAX_CONNECTIONS: usize = 16;
pub(super) const POLP_MAX_PIPELINE_DEPTH: usize = 16;
pub(super) const POLP_CONNECT_SPACING: Duration = Duration::from_millis(100);
pub(super) const POLP_BACKOFF_BASE: Duration = Duration::from_secs(1);
pub(super) const POLP_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const POLP_READ_POLL: Duration = Duration::from_secs(2);
pub(super) const POLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
pub(super) const POLP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(55);
pub(super) const POLP_STORE_CHANNEL_CAP: usize = 256;
pub(super) const POLP_MIN_RESUME_CHUNKS: usize = 4;
pub(super) const POLP_RESUME_SAVE_STRIDE: usize = 16;
pub(super) const POLP_MAX_FILE_ATTEMPTS: u8 = 3;
pub(super) const POLP_MAX_CHUNK_NET_RETRIES: u8 = 4;

// ─── `POLP` product metadata & binary TCP wire client ─────────────────────────

#[derive(Debug, Clone)]
pub(crate) struct PolpProduct {
    pub(super) name: &'static str,
    pub(crate) id: u32,
    pub(super) product_code: &'static str,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) tag_wire: &'static str,
    pub(super) tag_filter: &'static str,
    pub(crate) folder: PathBuf,
    pub(super) pol_dir: PathBuf,
    pub(super) region: Region,
    pub(super) wine_prefix: Option<String>,
}

impl PolpProduct {
    pub(super) fn viewer(install: &Installation) -> Self {
        let pol_dir = PathBuf::from(&install.pol_dir);
        let (default_host, tag) = match install.region {
            Region::Jp => ("pt004.pol.com", "W20"),
            Region::Us | Region::Eu => ("pt008.pol.com", "W2U"),
        };
        let other_host = if install.region == Region::Jp {
            "pt008.pol.com"
        } else {
            "pt004.pol.com"
        };
        let host = read_pol_env_value(&pol_dir, "PATCH_SERVER_DOMAIN")
            .filter(|h| is_pol_host(h) && !h.eq_ignore_ascii_case(other_host))
            .unwrap_or_else(|| default_host.to_string());
        Self {
            name: "PlayOnline Viewer",
            id: 1000,
            product_code: "1000",
            host,
            port: 54000,
            tag_wire: tag,
            tag_filter: tag,
            folder: pol_dir.clone(),
            pol_dir,
            region: install.region,
            wine_prefix: install.wine_prefix.clone(),
        }
    }

    pub(super) fn ffxi(install: &Installation) -> Self {
        let tag_filter = match install.region {
            Region::Jp => "W20",
            Region::Us | Region::Eu => "W2U",
        };
        Self {
            name: "FINAL FANTASY XI",
            id: 1,
            product_code: "0001",
            host: format!("pc001{tag_filter}.pol.com"),
            port: 53001,
            tag_wire: "W20",
            tag_filter,
            folder: PathBuf::from(&install.ffxi_dir),
            pol_dir: PathBuf::from(&install.pol_dir),
            region: install.region,
            wine_prefix: install.wine_prefix.clone(),
        }
    }

    fn verify_region_stream(&self) -> Result<(), UpdaterError> {
        let want_jp = self.region == Region::Jp;
        if let Some(env_reg) = read_pol_env_region(&self.pol_dir)
            && (env_reg == Region::Jp) != want_jp
        {
            return Err(UpdaterError::Protocol(format!(
                "PlayOnline install is {} but configured as {} — refusing cross-region patch",
                env_reg.label(),
                self.region.label()
            )));
        }
        if let Some(cts_tag) = read_pol_contents_wire_tag(&self.pol_dir, self.id)
            && cts_tag != self.tag_wire
        {
            return Err(UpdaterError::Protocol(format!(
                "sqpolcts.bin wire tag '{cts_tag}' does not match '{}' for {}",
                self.tag_wire, self.name
            )));
        }
        Ok(())
    }

    fn local_version(&self) -> String {
        read_patch_ver_only(&self.folder, self.region, self.id, self.wine_prefix.as_deref())
            .unwrap_or_default()
    }

    pub(crate) fn write_patch_ver(&self, server_version: &str) -> Result<(), UpdaterError> {
        self.write_patch_ver_with_interface_fallback(server_version, None)
    }

    pub(crate) fn write_patch_ver_with_interface_fallback(
        &self,
        server_version: &str,
        fallback_interface: Option<&str>,
    ) -> Result<(), UpdaterError> {
        let iface = read_interface_value(
            self.region,
            self.id,
            self.wine_prefix.as_deref(),
            Some(&self.folder),
        )
        .or_else(|| fallback_interface.map(str::to_string));
        let key = patch_ver_key(self.id, iface.as_deref());
        let blob = encode_patch_ver(server_version, key)?;
        stage_and_commit_atomic_under(&self.folder, &self.folder.join("patch.ver"), &blob)?;
        Ok(())
    }
}

/// Returns `true` iff `host` is strictly `pol.com` or `*.pol.com` (never an arbitrary IP or domain).
pub fn is_pol_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.chars().any(char::is_whitespace) || h.parse::<IpAddr>().is_ok() {
        return false;
    }
    let hb = h.as_bytes();
    let suffix = b".pol.com";
    hb.eq_ignore_ascii_case(b"pol.com")
        || (hb.len() > suffix.len() && hb[hb.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
}

pub(super) fn polp_build_frame(cmd: u32, len: usize) -> Vec<u8> {
    let mut f = vec![0u8; len];
    f[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    f[8..12].copy_from_slice(b"POLP");
    f[12..16].copy_from_slice(&cmd.to_le_bytes());
    f
}

pub(super) fn polp_write_ids(dst: &mut [u8], tag: &str, product: &str) {
    let tb = tag.as_bytes();
    let tn = tb.len().min(3);
    dst[..tn].copy_from_slice(&tb[..tn]);
    let pb = product.as_bytes();
    let pn = pb.len().min(4);
    dst[4..4 + pn].copy_from_slice(&pb[..pn]);
}

pub(super) fn polp_seal(mut f: Vec<u8>) -> Vec<u8> {
    let digest = md5_digest(&f[8..]);
    f[4..8].copy_from_slice(&digest[0..4]);
    f
}

pub fn polp_version_request(tag: &str, product: &str, local_ver: &str) -> Vec<u8> {
    let mut f = polp_build_frame(POLP_CMD_VERSION, 0x58);
    polp_write_ids(&mut f[16..24], tag, product);
    let raw: Vec<u8> = local_ver.chars().take(63).map(|c| c as u8).collect();
    f[24..24 + raw.len()].copy_from_slice(&raw);
    polp_seal(f)
}

pub fn polp_manifest_request(tag: &str, product: &str) -> Vec<u8> {
    let mut f = polp_build_frame(POLP_CMD_MANIFEST, 0x18);
    polp_write_ids(&mut f[16..24], tag, product);
    polp_seal(f)
}

pub fn polp_range_request(offset: u64, len: usize, tag: &str, product: &str, path: &str) -> Vec<u8> {
    let unescaped = unescape_pol_path(path);
    let pb: Vec<u8> = unescaped.chars().map(|c| c as u8).collect();
    let mut f = polp_build_frame(POLP_CMD_RANGE, pb.len() + 0x25);
    f[16..20].copy_from_slice(&(offset as u32).to_le_bytes());
    f[20..24].copy_from_slice(&(len as u32).to_le_bytes());
    polp_write_ids(&mut f[24..32], tag, product);
    f[32..36].copy_from_slice(&((pb.len() + 1) as u32).to_le_bytes());
    f[36..36 + pb.len()].copy_from_slice(&pb);
    polp_seal(f)
}

pub(super) fn polp_verify_frame(f: &[u8], expected_cmd: u32) -> Result<(), UpdaterError> {
    if f.len() < 16 {
        return Err(UpdaterError::Protocol("short POLP frame".into()));
    }
    let declared = u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize;
    if declared != f.len() || &f[8..12] != b"POLP" {
        return Err(UpdaterError::Protocol("damaged POLP frame header".into()));
    }
    let digest = md5_digest(&f[8..]);
    if digest[0..4] != f[4..8] {
        return Err(UpdaterError::Protocol("POLP frame MD5 mismatch".into()));
    }
    let cmd = u32::from_le_bytes([f[12], f[13], f[14], f[15]]);
    if cmd != expected_cmd {
        return Err(UpdaterError::Protocol(format!(
            "unexpected POLP command {cmd} (expected {expected_cmd})"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct PolpVersionReply {
    pub(super) server: String,
    pub(super) s0: String,
    pub(super) s1: String,
}

pub(super) fn polp_parse_version_reply(f: &[u8]) -> Result<PolpVersionReply, UpdaterError> {
    polp_verify_frame(f, POLP_CMD_VERSION_DATA)?;
    if f.len() < 92 {
        return Err(UpdaterError::Protocol("short VersionData reply".into()));
    }
    let vlen = i32::from_le_bytes([f[88], f[89], f[90], f[91]]);
    if !(0..0x100).contains(&vlen) || 92 + vlen as usize > f.len() {
        return Err(UpdaterError::Protocol("invalid server version length".into()));
    }
    let server: String = f[92..92 + vlen as usize]
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let meta: String = f[24..88].iter().map(|&b| b as char).collect();
    let mut parts = meta.split('\0');
    let s0 = parts.next().unwrap_or("").to_string();
    let s1 = parts.next().unwrap_or("").to_string();
    Ok(PolpVersionReply { server, s0, s1 })
}

#[cfg(windows)]
pub(super) fn tune_windows_tcp_ack(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    const SIO_TCP_SET_ACK_FREQUENCY: u32 = 0x9800_0017;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *const core::ffi::c_void,
        ) -> i32;
    }
    let freq: u32 = 1;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_TCP_SET_ACK_FREQUENCY,
            (&freq as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
            core::ptr::null_mut(),
            0,
            &mut bytes_returned,
            core::ptr::null_mut(),
            core::ptr::null(),
        );
    }
}

pub(super) fn parse_polp_range_reply<'a>(
    rep: &'a [u8],
    expected_len: usize,
    expected_wire_path: &str,
) -> Result<&'a [u8], UpdaterError> {
    polp_verify_frame(rep, POLP_CMD_RANGE_DATA)?;
    if rep.len() < 28 {
        return Err(UpdaterError::Protocol("short RangeData reply".into()));
    }
    let rlen = u32::from_le_bytes([rep[20], rep[21], rep[22], rep[23]]) as usize;
    let plen = u32::from_le_bytes([rep[24], rep[25], rep[26], rep[27]]) as usize;
    if rlen != expected_len || 28usize.saturating_add(plen).saturating_add(rlen) > rep.len() {
        return Err(UpdaterError::Protocol(format!(
            "corrupt RangeData bounds (got {rlen}, expected {expected_len})"
        )));
    }
    if plen > 0 {
        let echoed = &rep[28..28 + plen];
        let trimmed = echoed
            .iter()
            .rposition(|&b| b != 0)
            .map_or(&[][..], |end| &echoed[..=end]);
        if trimmed != expected_wire_path.as_bytes() {
            return Err(UpdaterError::Protocol(format!(
                "RangeData echoed path mismatch (expected '{expected_wire_path}')"
            )));
        }
    }
    Ok(&rep[28 + plen..28 + plen + rlen])
}

pub(super) struct PolpLink {
    pub(super) stream: TcpStream,
    pub(super) peer_ip: IpAddr,
    pub(super) last_io: Instant,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    rx_len: usize,
}

impl PolpLink {
    fn connect_host(host: &str, port: u16) -> Result<Self, UpdaterError> {
        let mut addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| UpdaterError::Protocol(format!("DNS resolve '{host}:{port}' failed: {e}")))?
            .collect();
        addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        let mut last_err = None;
        for addr in addrs {
            match Self::connect_addr(addr) {
                Ok(link) => return Ok(link),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            UpdaterError::Protocol(format!("no addresses resolved for '{host}:{port}'"))
        }))
    }

    pub(super) fn connect_addr(addr: SocketAddr) -> Result<Self, UpdaterError> {
        let stream = TcpStream::connect_timeout(&addr, POLP_CONNECT_TIMEOUT)?;
        let _ = stream.set_nodelay(true);
        #[cfg(windows)]
        tune_windows_tcp_ack(&stream);
        let _ = stream.set_read_timeout(Some(POLP_READ_POLL));
        let _ = stream.set_write_timeout(Some(POLP_IO_TIMEOUT));
        Ok(Self {
            stream,
            peer_ip: addr.ip(),
            last_io: Instant::now(),
            rx_buf: vec![0u8; 64 * 1024],
            rx_pos: 0,
            rx_len: 0,
        })
    }

    pub(super) fn send_all(&mut self, bytes: &[u8]) -> Result<(), UpdaterError> {
        self.stream.write_all(bytes)?;
        self.last_io = Instant::now();
        Ok(())
    }

    fn read_exact_cancellable(
        &mut self,
        buf: &mut [u8],
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<(), UpdaterError> {
        let mut filled = 0usize;
        let mut silent_since = Instant::now();
        while filled < buf.len() {
            if self.rx_pos < self.rx_len {
                let avail = self.rx_len - self.rx_pos;
                let take = avail.min(buf.len() - filled);
                buf[filled..filled + take]
                    .copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
                self.rx_pos += take;
                filled += take;
                if self.rx_pos == self.rx_len {
                    self.rx_pos = 0;
                    self.rx_len = 0;
                }
                continue;
            }
            if cancel.load(Ordering::Relaxed)
                || abort.is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                return Err(UpdaterError::Cancelled);
            }
            // Large remaining reads bypass the internal buffer directly into caller's slice.
            let need = buf.len() - filled;
            let res = if need >= self.rx_buf.len() {
                self.stream.read(&mut buf[filled..]).map(|n| (n, true))
            } else {
                self.stream.read(&mut self.rx_buf).map(|n| (n, false))
            };
            match res {
                Ok((0, _)) => {
                    return Err(UpdaterError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "PlayOnline patch server closed connection",
                    )));
                }
                Ok((n, true)) => {
                    filled += n;
                    silent_since = Instant::now();
                }
                Ok((n, false)) => {
                    self.rx_pos = 0;
                    self.rx_len = n;
                    silent_since = Instant::now();
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if silent_since.elapsed() >= POLP_IO_TIMEOUT {
                        return Err(UpdaterError::Io(e));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(UpdaterError::Io(e)),
            }
        }
        self.last_io = Instant::now();
        Ok(())
    }

    pub(super) fn read_frame_cancellable(
        &mut self,
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, UpdaterError> {
        let mut len_buf = [0u8; 4];
        self.read_exact_cancellable(&mut len_buf, cancel, abort)?;
        let total = u32::from_le_bytes(len_buf) as usize;
        if !(16..=POLP_MAX_FRAME_LEN).contains(&total) {
            return Err(UpdaterError::Protocol(format!(
                "invalid POLP reply length {total}"
            )));
        }
        let mut frame = vec![0u8; total];
        frame[0..4].copy_from_slice(&len_buf);
        self.read_exact_cancellable(&mut frame[4..], cancel, abort)?;
        Ok(frame)
    }

    pub(super) fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>, UpdaterError> {
        let never = AtomicBool::new(false);
        self.send_all(req)?;
        self.read_frame_cancellable(&never, None)
    }

    pub(super) fn keepalive_if_idle(
        &mut self,
        product: &PolpProduct,
        cancel: &AtomicBool,
        abort: Option<&AtomicBool>,
    ) -> Result<(), UpdaterError> {
        if self.last_io.elapsed() >= POLP_KEEPALIVE_INTERVAL {
            let req = polp_version_request(product.tag_wire, product.product_code, "");
            self.send_all(&req)?;
            let rep = self.read_frame_cancellable(cancel, abort)?;
            let _ = polp_parse_version_reply(&rep)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(super) struct ProductVersionCheck {
    pub(super) local: String,
    pub(super) server: String,
    pub(super) endpoint: SocketAddr,
}

impl ProductVersionCheck {
    pub(super) fn up_to_date(&self) -> bool {
        is_version_up_to_date(&self.local, &self.server)
    }
}

pub(super) fn check_product_version(
    product: &PolpProduct,
) -> Result<ProductVersionCheck, UpdaterError> {
    product.verify_region_stream()?;
    let local = product.local_version();
    let mut link = PolpLink::connect_host(&product.host, product.port)?;
    let req = polp_version_request(product.tag_wire, product.product_code, &local);
    let rep_bytes = link.exchange(&req)?;
    let rep = polp_parse_version_reply(&rep_bytes)?;
    if rep.s0 == "unknown" {
        return Err(UpdaterError::Protocol(format!(
            "server rejected product '{}'",
            product.name
        )));
    }
    if rep.server.is_empty() {
        return Err(UpdaterError::Protocol("server returned empty version".into()));
    }
    let mut endpoint = SocketAddr::new(link.peer_ip, product.port);
    if !rep.s1.is_empty() {
        let same_ip = rep.s1 == link.peer_ip.to_string();
        if !same_ip && !is_pol_host(&rep.s1) {
            return Err(UpdaterError::Protocol(format!(
                "refused non-pol.com redirect host '{}'",
                rep.s1
            )));
        }
        if !same_ip {
            drop(link);
            if let Ok(next) = PolpLink::connect_host(&rep.s1, product.port) {
                endpoint = SocketAddr::new(next.peer_ip, product.port);
            }
        }
    }
    Ok(ProductVersionCheck {
        local,
        server: rep.server,
        endpoint,
    })
}

// ─── Adaptive-pipelined and chunk-striped `POLP` download engine ──────────────

#[derive(Debug, Clone, Copy)]
pub(super) struct PolpDownloadConfig {
    pub(super) max_connections: usize,
    pub(super) max_pipeline_depth: usize,
    pub(super) connect_spacing: Duration,
    pub(super) backoff_base: Duration,
    pub(super) max_file_attempts: u8,
}

impl Default for PolpDownloadConfig {
    fn default() -> Self {
        Self {
            max_connections: POLP_MAX_CONNECTIONS,
            max_pipeline_depth: POLP_MAX_PIPELINE_DEPTH,
            connect_spacing: POLP_CONNECT_SPACING,
            backoff_base: POLP_BACKOFF_BASE,
            max_file_attempts: POLP_MAX_FILE_ATTEMPTS,
        }
    }
}

pub(super) fn backoff_delay(base: Duration, attempt: u32) -> Duration {
    base.saturating_mul(1u32 << attempt.saturating_sub(1).min(3))
        .min(Duration::from_secs(8))
}

pub(super) fn atomic_sub_saturating(atom: &AtomicU64, amount: u64) {
    let mut cur = atom.load(Ordering::Relaxed);
    while let Err(next) = atom.compare_exchange_weak(
        cur,
        cur.saturating_sub(amount),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = next;
    }
}

