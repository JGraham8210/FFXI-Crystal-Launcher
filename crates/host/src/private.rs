//! Native LandSandBoat (`xi_connect` / private server) runtime state, RFC 1321 MD5,
//! `*.pol.com` hostname classifier, and incremental `IXFF` `0x20` character-slot stream parser.

use crystal_ipc::ServerTarget;

/// Command-line parameter block passed to `polcore.dll` for direct FFXI launch
/// (title token `eAZcFcB` = FFXI, `-net 3` = live TCP session).
pub const POLCORE_DIRECT_GAME_PARAM: &str = " /game eAZcFcB -net 3";

/// Private-server launch parameters distilled from `ServerTarget::LandSandBoat`.
#[derive(Debug, Clone)]
pub struct PrivateLaunchPlan {
    pub server_name: String,
    pub host: String,
    pub auth_port: u16,
    pub data_port: u16,
    pub view_port: u16,
    pub tls: bool,
    pub hairpin: bool,
}

impl PrivateLaunchPlan {
    pub fn from_target(target: &ServerTarget) -> Option<Self> {
        let ServerTarget::LandSandBoat {
            name, host, auth_port, data_port, view_port, tls, hairpin, ..
        } = target
        else {
            return None;
        };
        Some(Self {
            server_name: name.clone(),
            host: host.clone(),
            auth_port: *auth_port,
            data_port: *data_port,
            view_port: *view_port,
            tls: *tls,
            hairpin: *hairpin,
        })
    }

    pub const fn polcore_param_string(&self) -> &'static str {
        POLCORE_DIRECT_GAME_PARAM
    }

    pub fn summary(&self) -> String {
        format!(
            "Native LandSandBoat '{}' ({}:auth={}, data={}, view={}, tls={}, hairpin={}, params='{}')",
            self.server_name, self.host, self.auth_port, self.data_port,
            self.view_port, self.tls, self.hairpin, self.polcore_param_string(),
        )
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
mod runtime {
    use crystal_ipc::{zeroize_byte_slice, PrivateSessionSpec};
    use std::fmt;
    use std::sync::Mutex;

    pub const IXFF_MIN_PACKET_SIZE: usize = 28;
    pub const IXFF_MAX_PACKET_SIZE: usize = 4032;
    pub const IXFF_MAGIC: &[u8; 4] = b"IXFF";
    pub const IXFF_OP_CHAR_LIST: u32 = 0x20;
    pub const CHAR_SLOT_RECORD_BYTES: usize = 104;
    pub const CHAR_SLOT_TABLE_COUNT: usize = 16;
    pub const IXFF_0X20_ENTRY_BYTES: usize = 140;

    /// Magic prefix for the 20-byte loopback `LsbLobbyProxy` authentication preface
    /// (`b"CRVP" || token[0..16]`).
    pub const VIEW_PROXY_PREFACE_MAGIC: &[u8; 4] = b"CRVP";
    pub const VIEW_PROXY_TOKEN_BYTES: usize = 16;
    pub const VIEW_PROXY_PREFACE_BYTES: usize = 20;

    /// Exact WinSock2 `SOCKADDR_IN` size in bytes (`sin_family` + `sin_port` + `sin_addr` + `sin_zero`).
    pub const SOCKADDR_IN_BYTES: usize = 16;

    pub use crystal_ipc::md5_digest as md5;

    /// Signed-safe bounds check for Winsock `namelen`/`tolen`/`*fromlen` (`i32`) against
    /// `sizeof(SOCKADDR_IN)`, rejecting negative values that would wrap under `as usize`.
    #[inline]
    pub const fn is_valid_sockaddr_in_len(len: i32) -> bool {
        len >= SOCKADDR_IN_BYTES as i32
    }

    /// Decode a 32-character ASCII hex `view_proxy_token` into 16 raw authentication bytes.
    pub fn decode_view_proxy_token_hex(hex: &str) -> Option<[u8; VIEW_PROXY_TOKEN_BYTES]> {
        let bytes = hex.as_bytes();
        if bytes.len() != VIEW_PROXY_TOKEN_BYTES * 2 {
            return None;
        }
        let mut out = [0u8; VIEW_PROXY_TOKEN_BYTES];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = crystal_ipc::hex_nibble(bytes[i * 2])?;
            let lo = crystal_ipc::hex_nibble(bytes[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(out)
    }

    /// Build the 20-byte binary `LsbLobbyProxy` authentication preface (`b"CRVP" || token[0..16]`).
    pub fn build_view_proxy_preface(
        token: &[u8; VIEW_PROXY_TOKEN_BYTES],
    ) -> [u8; VIEW_PROXY_PREFACE_BYTES] {
        let mut out = [0u8; VIEW_PROXY_PREFACE_BYTES];
        out[..4].copy_from_slice(VIEW_PROXY_PREFACE_MAGIC);
        out[4..VIEW_PROXY_PREFACE_BYTES].copy_from_slice(token);
        out
    }

    /// Outcome of one `send()` attempt while transmitting the `LsbLobbyProxy` `CRVP` preface.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PrefaceSendStep {
        Sent(usize),
        WouldBlock,
        Fatal(i32),
    }

    /// Drive transmission of a 20-byte `CRVP` preface from `offset`, retrying `WouldBlock` via
    /// `wait_writable` until all 20 bytes are sent or a fatal error / timeout occurs.
    pub fn drive_view_proxy_preface_send<FSend, FWait>(
        preface: &[u8; VIEW_PROXY_PREFACE_BYTES],
        offset: &mut usize,
        max_attempts: usize,
        mut try_send: FSend,
        mut wait_writable: FWait,
    ) -> Result<(), i32>
    where
        FSend: FnMut(&[u8]) -> PrefaceSendStep,
        FWait: FnMut() -> Result<bool, i32>,
    {
        const WSAECONNRESET: i32 = 10054;
        const WSAETIMEDOUT: i32 = 10060;
        let mut attempts = 0usize;
        while *offset < preface.len() {
            match try_send(&preface[*offset..]) {
                PrefaceSendStep::Sent(0) => return Err(WSAECONNRESET),
                PrefaceSendStep::Sent(n) => {
                    *offset = (*offset).saturating_add(n).min(preface.len());
                    attempts = 0;
                }
                PrefaceSendStep::WouldBlock => {
                    attempts += 1;
                    if attempts > max_attempts {
                        return Err(WSAETIMEDOUT);
                    }
                    match wait_writable() {
                        Ok(true) | Ok(false) => {}
                        Err(code) => return Err(code),
                    }
                }
                PrefaceSendStep::Fatal(code) => return Err(code),
            }
        }
        Ok(())
    }

    /// Disposition for `WS2_32!gethostbyname` during a private-server session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PolHostDisposition {
        RedirectLoopback,
        BlockRetail,
        Passthrough,
    }

    /// Classify a DNS lookup hostname for private-server isolation.
    pub fn classify_pol_hostname(host: &str) -> PolHostDisposition {
        let normalized = host.trim().trim_end_matches('.');
        if normalized.eq_ignore_ascii_case("ffxi00.pol.com") {
            PolHostDisposition::RedirectLoopback
        } else if normalized.eq_ignore_ascii_case("pol.com")
            || crate::win32_util::ends_with_ignore_ascii_case(normalized, ".pol.com")
        {
            PolHostDisposition::BlockRetail
        } else {
            PolHostDisposition::Passthrough
        }
    }

    /// Parse an inbound `IXFF` `0x20` character-list frame and populate up to 16 104-byte
    /// `polcore` Slot 177 character content-ID records (with handle-linked bit 15 = `0x8000` set).
    pub fn parse_ixff_0x20_char_slots(
        pkt: &[u8],
        out: &mut [[u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT],
    ) -> usize {
        if pkt.len() < 32 || &pkt[4..8] != IXFF_MAGIC {
            return 0;
        }
        let pkt_size = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
        if !(32..=IXFF_MAX_PACKET_SIZE).contains(&pkt_size) || pkt.len() < pkt_size {
            return 0;
        }
        let opcode = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]) & 0x7FFF_FFFF;
        if opcode != IXFF_OP_CHAR_LIST {
            return 0;
        }

        *out = [[0u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT];
        let declared = u32::from_le_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]) as usize;
        let max_fit = (pkt_size - 32) / IXFF_0X20_ENTRY_BYTES;
        let count = declared.min(CHAR_SLOT_TABLE_COUNT).min(max_fit);

        for (i, slot) in out.iter_mut().take(count).enumerate() {
            let base = 32 + i * IXFF_0X20_ENTRY_BYTES;
            let sub = &pkt[base..base + IXFF_0X20_ENTRY_BYTES];
            slot[0..2].copy_from_slice(&1u16.to_le_bytes());
            slot[2..4].copy_from_slice(&1u16.to_le_bytes());
            slot[4..6].copy_from_slice(&sub[4..6]);
            slot[6] = sub[6];
            slot[7] = sub[11];
            slot[8..12].copy_from_slice(&sub[0..4]);
            slot[12..16].copy_from_slice(&[0u8; 4]);
            slot[16..18].copy_from_slice(&0x8000u16.to_le_bytes());
        }
        count
    }

    /// Incremental TCP stream deframer for `FFXiMain.dll`'s lobby view socket (`recv()`).
    #[derive(Debug, Default)]
    pub struct IxffStreamScanner {
        buf: Vec<u8>,
    }

    impl IxffStreamScanner {
        const MAX_BUFFER_BYTES: usize = IXFF_MAX_PACKET_SIZE * 4;

        pub const fn new() -> Self {
            Self { buf: Vec::new() }
        }

        pub fn reset(&mut self) {
            self.buf.clear();
        }

        pub fn feed(
            &mut self,
            chunk: &[u8],
            char_slots: &mut [[u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT],
        ) -> Option<usize> {
            if chunk.is_empty() {
                return None;
            }
            if self.buf.len().saturating_add(chunk.len()) > Self::MAX_BUFFER_BYTES {
                self.buf.clear();
            }
            self.buf.extend_from_slice(chunk);

            let mut updated_count = None;
            loop {
                if self.buf.len() < 8 {
                    break;
                }
                let pkt_size =
                    u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
                let header_valid = &self.buf[4..8] == IXFF_MAGIC
                    && (IXFF_MIN_PACKET_SIZE..=IXFF_MAX_PACKET_SIZE).contains(&pkt_size);
                if !header_valid {
                    if let Some(rel) = self.buf[5..].windows(4).position(|w| w == IXFF_MAGIC) {
                        self.buf.drain(..(5 + rel) - 4);
                        continue;
                    }
                    if self.buf.len() > 7 {
                        let drop_len = self.buf.len() - 7;
                        self.buf.drain(..drop_len);
                    }
                    break;
                }
                if self.buf.len() < pkt_size {
                    break;
                }
                let opcode =
                    u32::from_le_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]])
                        & 0x7FFF_FFFF;
                if opcode == IXFF_OP_CHAR_LIST {
                    updated_count =
                        Some(parse_ixff_0x20_char_slots(&self.buf[..pkt_size], char_slots));
                }
                self.buf.drain(..pkt_size);
            }
            updated_count
        }
    }

    /// Active private-server runtime state backing `polcore` `fn_table` overrides and `WS2_32` hooks.
    pub struct PrivateRuntimeState {
        pub slot1003_key: [u8; 16],
        pub view_proxy_token: Mutex<Option<[u8; VIEW_PROXY_TOKEN_BYTES]>>,
        pub resolved_server_ip: [u8; 4],
        pub local_view_port: u16,
        pub hairpin: bool,
        pub char_slots: Mutex<[[u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT]>,
    }

    impl PrivateRuntimeState {
        pub fn from_session_spec(spec: &PrivateSessionSpec) -> Self {
            let view_proxy_token = spec
                .view_proxy_token
                .as_deref()
                .and_then(decode_view_proxy_token_hex);
            Self {
                slot1003_key: md5(&spec.session_hash),
                view_proxy_token: Mutex::new(view_proxy_token),
                resolved_server_ip: spec.resolved_server_ip,
                local_view_port: spec.local_view_port,
                hairpin: spec.hairpin,
                char_slots: Mutex::new([[0u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT]),
            }
        }

        pub fn copy_slot1003_key(&self) -> [u8; 16] {
            self.slot1003_key
        }

        pub fn copy_view_proxy_preface(&self) -> Option<[u8; VIEW_PROXY_PREFACE_BYTES]> {
            let guard = self
                .view_proxy_token
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(build_view_proxy_preface)
        }

        #[cfg(any(test, all(windows, target_arch = "x86")))]
        pub fn scrub_view_proxy_token_nonblocking(&self) {
            if let Ok(mut guard) = self.view_proxy_token.try_lock() {
                if let Some(ref mut tok) = *guard {
                    zeroize_byte_slice(tok);
                }
                *guard = None;
            }
        }

        pub fn copy_char_slot(&self, idx: usize, dst: &mut [u8; CHAR_SLOT_RECORD_BYTES]) {
            if idx < CHAR_SLOT_TABLE_COUNT {
                let guard = self.char_slots.lock().unwrap_or_else(|e| e.into_inner());
                *dst = guard[idx];
            } else {
                dst.fill(0);
            }
        }

        pub fn ingest_lobby_chunk(
            &self,
            scanner: &mut IxffStreamScanner,
            chunk: &[u8],
        ) -> Option<usize> {
            let mut guard = self.char_slots.lock().unwrap_or_else(|e| e.into_inner());
            scanner.feed(chunk, &mut guard)
        }
    }

    impl fmt::Debug for PrivateRuntimeState {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let has_token = self
                .view_proxy_token
                .lock()
                .ok()
                .is_some_and(|g| g.is_some());
            f.debug_struct("PrivateRuntimeState")
                .field("slot1003_key", &"<redacted>")
                .field("view_proxy_token", &has_token.then_some("<redacted>"))
                .field("resolved_server_ip", &self.resolved_server_ip)
                .field("local_view_port", &self.local_view_port)
                .field("hairpin", &self.hairpin)
                .finish()
        }
    }

    impl Drop for PrivateRuntimeState {
        fn drop(&mut self) {
            zeroize_byte_slice(&mut self.slot1003_key);
            if let Ok(mut tok) = self.view_proxy_token.lock() {
                if let Some(ref mut bytes) = *tok {
                    zeroize_byte_slice(bytes);
                }
                *tok = None;
            }
            let mut guard = self.char_slots.lock().unwrap_or_else(|e| e.into_inner());
            for slot in guard.iter_mut() {
                zeroize_byte_slice(slot);
            }
        }
    }
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub use runtime::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::{hex_lower, PrivateSessionSpec};

    fn build_ixff_packet(opcode: u32, payload: &[u8]) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        pkt[4..8].copy_from_slice(IXFF_MAGIC);
        pkt[8..12].copy_from_slice(&opcode.to_le_bytes());
        pkt[28..].copy_from_slice(payload);
        let digest = md5(&pkt);
        pkt[12..28].copy_from_slice(&digest);
        pkt
    }

    #[test]
    fn builds_private_launch_plan_without_legacy_hairpin_cmdline_flag() {
        let target = ServerTarget::LandSandBoat {
            name: "LocalLSB".into(),
            host: "play.very-long-private-server-domain.example.org".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        };
        let plan = PrivateLaunchPlan::from_target(&target).expect("should parse LSB target");
        assert_eq!(plan.server_name, "LocalLSB");
        assert_eq!(plan.polcore_param_string(), POLCORE_DIRECT_GAME_PARAM);
        assert!(!plan.polcore_param_string().contains("-hairpin"));
        assert!(plan.summary().contains("data=54230") && plan.summary().contains("hairpin=true"));
    }

    #[test]
    fn md5_matches_rfc1321_vectors_and_padding_boundaries() {
        let rfc_vectors: &[(&[u8], &str)] = &[
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for &(msg, expected_hex) in rfc_vectors {
            assert_eq!(hex_lower(&md5(msg)), expected_hex);
        }
        let boundary_vectors: &[(usize, &str)] = &[
            (55, "52c0e574e1198de5fe3f8f11440dcb1b"),
            (56, "46c9907fc908ee68b1e7b8e71286a518"),
            (57, "1c805dd236c35cab25fcb1bc73802c51"),
            (63, "a62f6d59e837867693f042f5b8f5a236"),
            (64, "7160b8fb5e9e4023d549c3971fbaeead"),
            (65, "70bd662e7aefbda85a0f7244167b7897"),
        ];
        for &(len, expected_hex) in boundary_vectors {
            let sample: Vec<u8> = (0..len).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
            assert_eq!(hex_lower(&md5(&sample)), expected_hex, "len={len}");
        }
    }

    #[test]
    fn classify_pol_hostname_redirects_ffxi00_blocks_retail_pol_and_passes_others() {
        assert_eq!(classify_pol_hostname("ffxi00.pol.com"), PolHostDisposition::RedirectLoopback);
        assert_eq!(classify_pol_hostname("FFXI00.POL.COM."), PolHostDisposition::RedirectLoopback);
        for blocked in ["pol.com", "POL.COM.", "pp000.pol.com", "wh000.pol.com", "ffxi01.pol.com", "sub.region.pol.com"] {
            assert_eq!(classify_pol_hostname(blocked), PolHostDisposition::BlockRetail, "{blocked}");
        }
        for allowed in ["", "127.0.0.1", "notpol.com", "pol.com.example.org", "play.landsandboat.org", "my-desktop-pc"] {
            assert_eq!(classify_pol_hostname(allowed), PolHostDisposition::Passthrough, "{allowed}");
        }
    }

    #[test]
    fn parses_ixff_0x20_character_slots_across_byte_by_byte_stream_fragmentation_and_resync() {
        let mut payload = Vec::with_capacity(4 + 2 * IXFF_0X20_ENTRY_BYTES);
        payload.extend_from_slice(&2u32.to_le_bytes());

        let mut e0 = [0u8; IXFF_0X20_ENTRY_BYTES];
        e0[0..4].copy_from_slice(&0x0010_0001u32.to_le_bytes());
        e0[4..6].copy_from_slice(&0x1234u16.to_le_bytes());
        e0[6] = 0x05;
        e0[11] = 0x02;
        payload.extend_from_slice(&e0);

        let mut e1 = [0u8; IXFF_0X20_ENTRY_BYTES];
        e1[0..4].copy_from_slice(&0x0010_0002u32.to_le_bytes());
        e1[4..6].copy_from_slice(&0xABCDu16.to_le_bytes());
        e1[6] = 0x07;
        e1[11] = 0x01;
        payload.extend_from_slice(&e1);

        let mut wire = Vec::from(b"GARBAGE".as_slice());
        wire.extend_from_slice(&build_ixff_packet(0x05, &[1; 12]));
        wire.extend_from_slice(&build_ixff_packet(0x8000_0020, &payload));
        wire.extend_from_slice(&build_ixff_packet(0x23, &[0u8; 24]));

        let spec = PrivateSessionSpec {
            account_id: 1001, session_hash: [0x42; 16], resolved_server_ip: [192, 168, 1, 50],
            local_view_port: 54999, hairpin: true, view_proxy_token: None,
        };
        let state = PrivateRuntimeState::from_session_spec(&spec);
        assert_eq!(state.copy_slot1003_key(), md5(&[0x42; 16]));
        assert!(format!("{state:?}").contains("<redacted>"));

        let mut scanner = IxffStreamScanner::new();
        let updates: Vec<usize> = wire.iter().filter_map(|&b| state.ingest_lobby_chunk(&mut scanner, &[b])).collect();
        assert_eq!(updates, vec![2]);

        let (mut s0, mut s1, mut s_unused) = ([0u8; 104], [0u8; 104], [0xFFu8; 104]);
        state.copy_char_slot(0, &mut s0);
        assert_eq!(
            (&s0[0..2], &s0[2..4], &s0[4..6]),
            (1u16.to_le_bytes().as_slice(), 1u16.to_le_bytes().as_slice(), 0x1234u16.to_le_bytes().as_slice()),
        );
        assert_eq!(
            (s0[6], s0[7], &s0[8..12], &s0[12..16], &s0[16..18]),
            (0x05, 0x02, 0x0010_0001u32.to_le_bytes().as_slice(), [0u8; 4].as_slice(), 0x8000u16.to_le_bytes().as_slice()),
        );

        state.copy_char_slot(1, &mut s1);
        assert_eq!(
            (&s1[4..6], s1[6], s1[7], &s1[8..12], &s1[16..18]),
            (0xABCDu16.to_le_bytes().as_slice(), 0x07, 0x01, 0x0010_0002u32.to_le_bytes().as_slice(), 0x8000u16.to_le_bytes().as_slice()),
        );

        state.copy_char_slot(2, &mut s_unused);
        assert_eq!(s_unused, [0u8; CHAR_SLOT_RECORD_BYTES]);
        s_unused.fill(0xFF);
        state.copy_char_slot(40, &mut s_unused);
        assert_eq!(s_unused, [0u8; CHAR_SLOT_RECORD_BYTES]);
        scanner.reset();
    }

    #[test]
    fn private_runtime_state_drop_zeroizes_slot1003_key() {
        let spec = PrivateSessionSpec {
            account_id: 77,
            session_hash: [0x9B; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54001,
            hairpin: false,
            view_proxy_token: Some("00112233445566778899aabbccddeeff".into()),
        };
        let mut slot = std::mem::MaybeUninit::new(PrivateRuntimeState::from_session_spec(&spec));
        let post_drop_key: [u8; 16] = unsafe {
            let ptr = slot.as_mut_ptr();
            assert_ne!((*ptr).slot1003_key, [0u8; 16]);
            std::ptr::drop_in_place(ptr);
            std::ptr::read_volatile(&raw const (*ptr).slot1003_key)
        };
        assert_eq!(post_drop_key, [0u8; 16]);
    }

    #[test]
    fn view_proxy_preface_decodes_hex_frames_crvp_and_handles_partial_wouldblock_writes() {
        let token_hex = "0123456789abcdefdeadbeefcafebabe";
        let expected_bytes: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
        ];
        assert_eq!(decode_view_proxy_token_hex(token_hex), Some(expected_bytes));
        assert_eq!(
            decode_view_proxy_token_hex(&token_hex.to_ascii_uppercase()),
            Some(expected_bytes)
        );
        assert_eq!(decode_view_proxy_token_hex("short"), None);
        assert_eq!(decode_view_proxy_token_hex("0123456789abcdefdeadbeefcafebabg"), None);
        assert_eq!(decode_view_proxy_token_hex("0123456789abcdefdeadbeefcafebabe00"), None);

        let preface = build_view_proxy_preface(&expected_bytes);
        assert_eq!(&preface[..4], b"CRVP");
        assert_eq!(&preface[4..20], &expected_bytes);

        let spec = PrivateSessionSpec {
            account_id: 1,
            session_hash: [0x11; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54099,
            hairpin: false,
            view_proxy_token: Some(token_hex.into()),
        };
        let state = PrivateRuntimeState::from_session_spec(&spec);
        assert_eq!(state.copy_view_proxy_preface(), Some(preface));
        let dbg = format!("{state:?}");
        assert!(dbg.contains("<redacted>") && !dbg.contains("deadbeef"));

        // Partial writes interleaved with WSAEWOULDBLOCK must emit exact 20-byte preface once.
        let mut wire = Vec::new();
        let mut offset = 0usize;
        let mut step = 0usize;
        let mut waits = 0usize;
        let res = drive_view_proxy_preface_send(
            &preface,
            &mut offset,
            8,
            |rem| {
                step += 1;
                match step {
                    1 => PrefaceSendStep::WouldBlock,
                    2 => {
                        let take = rem.len().min(7);
                        wire.extend_from_slice(&rem[..take]);
                        PrefaceSendStep::Sent(take)
                    }
                    3 => PrefaceSendStep::WouldBlock,
                    _ => {
                        wire.extend_from_slice(rem);
                        PrefaceSendStep::Sent(rem.len())
                    }
                }
            },
            || {
                waits += 1;
                Ok(true)
            },
        );
        assert_eq!(res, Ok(()));
        assert_eq!(offset, VIEW_PROXY_PREFACE_BYTES);
        assert_eq!(waits, 2);
        assert_eq!(wire.as_slice(), &preface);

        // Exceeding retry limit returns WSAETIMEDOUT (10060).
        let mut offset2 = 0usize;
        let timeout_res = drive_view_proxy_preface_send(
            &preface,
            &mut offset2,
            3,
            |_| PrefaceSendStep::WouldBlock,
            || Ok(false),
        );
        assert_eq!(timeout_res, Err(10060));

        // Peer close (Sent(0)) maps to WSAECONNRESET (10054) and fatal send errors propagate verbatim.
        let mut offset3 = 0usize;
        assert_eq!(
            drive_view_proxy_preface_send(
                &preface,
                &mut offset3,
                3,
                |_| PrefaceSendStep::Sent(0),
                || Ok(true),
            ),
            Err(10054)
        );
        let mut offset4 = 0usize;
        assert_eq!(
            drive_view_proxy_preface_send(
                &preface,
                &mut offset4,
                3,
                |_| PrefaceSendStep::Fatal(10053),
                || Ok(true),
            ),
            Err(10053)
        );

        // Non-blocking crash scrub wipes token cleanly.
        state.scrub_view_proxy_token_nonblocking();
        assert_eq!(state.copy_view_proxy_preface(), None);
    }

    #[test]
    fn sockaddr_in_len_rejects_negative_and_truncated_lengths() {
        assert!(!is_valid_sockaddr_in_len(i32::MIN));
        assert!(!is_valid_sockaddr_in_len(-16));
        assert!(!is_valid_sockaddr_in_len(-1));
        assert!(!is_valid_sockaddr_in_len(0));
        assert!(!is_valid_sockaddr_in_len(15));
        assert!(is_valid_sockaddr_in_len(16));
        assert!(is_valid_sockaddr_in_len(28));
        assert!(is_valid_sockaddr_in_len(i32::MAX));
    }
}
