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

    const MD5_SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    const MD5_K: [u32; 64] = [
        0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
        0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE, 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
        0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
        0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
        0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C, 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
        0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
        0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
        0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1, 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
    ];

    fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) & 15),
                32..=47 => (b ^ c ^ d, (3 * i + 5) & 15),
                _ => (c ^ (b | !d), (7 * i) & 15),
            };
            let next_b = b.wrapping_add(
                a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]).rotate_left(MD5_SHIFTS[i]),
            );
            (a, d, c, b) = (d, c, b, next_b);
        }
        for word in &mut m {
            unsafe { std::ptr::write_volatile(word, 0) };
        }
        for (dst, add) in state.iter_mut().zip([a, b, c, d]) {
            *dst = dst.wrapping_add(add);
        }
    }

    /// Pure-Rust RFC 1321 MD5 digest (`MD5(session_hash)` drives `polcore` Slot 1003 -> `xi_map` Blowfish key).
    pub fn md5(data: &[u8]) -> [u8; 16] {
        let mut state: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            md5_compress(&mut state, block);
        }
        let mut tail = [0u8; 64];
        tail[..rem.len()].copy_from_slice(rem);
        tail[rem.len()] = 0x80;
        if rem.len() >= 56 {
            md5_compress(&mut state, &tail);
            tail.fill(0);
        }
        tail[56..64].copy_from_slice(&bit_len.to_le_bytes());
        md5_compress(&mut state, &tail);
        zeroize_byte_slice(&mut tail);

        let mut out = [0u8; 16];
        for (i, word) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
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

    /// Parse an inbound `IXFF` `0x20` character-list frame (`FFXiMain!sub_10116F30:227011`) and
    /// populate up to 16 104-byte `polcore` Slot 177 character content-ID records (`sub_100EFEE0` /
    /// `sub_100EE2A0:194169` with handle-linked bit 15 = `0x8000` set).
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
        pub resolved_server_ip: [u8; 4],
        pub local_view_port: u16,
        pub hairpin: bool,
        pub char_slots: Mutex<[[u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT]>,
    }

    impl PrivateRuntimeState {
        pub fn from_session_spec(spec: &PrivateSessionSpec) -> Self {
            Self {
                slot1003_key: md5(&spec.session_hash),
                resolved_server_ip: spec.resolved_server_ip,
                local_view_port: spec.local_view_port,
                hairpin: spec.hairpin,
                char_slots: Mutex::new([[0u8; CHAR_SLOT_RECORD_BYTES]; CHAR_SLOT_TABLE_COUNT]),
            }
        }

        pub fn copy_slot1003_key(&self) -> [u8; 16] {
            self.slot1003_key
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
            f.debug_struct("PrivateRuntimeState")
                .field("slot1003_key", &"<redacted>")
                .field("resolved_server_ip", &self.resolved_server_ip)
                .field("local_view_port", &self.local_view_port)
                .field("hairpin", &self.hairpin)
                .finish()
        }
    }

    impl Drop for PrivateRuntimeState {
        fn drop(&mut self) {
            zeroize_byte_slice(&mut self.slot1003_key);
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
            local_view_port: 54999, hairpin: true,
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
}
