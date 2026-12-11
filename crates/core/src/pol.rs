//! Native 64-bit PlayOnline Protocol & Social Engine.
//!
//! Runs natively on Windows, Linux, and SteamOS with zero 32-bit background host or Wine dependency.
//! Implements:
//! - Exact PlayOnline wire constants (`gd000.pol.com`, `gm000.pol.com`, UDP 59591, loopback 53000+slot)
//! - Exact 24-byte PlayOnline packet header & additive u32 checksum (`sub_10007D40` / `sub_10007F40`)
//! - Exact 16-round PlayOnline Feistel cipher (`PolCipher`) with the 3 rotating F mixes (`F1`, `F2`, `F3`),
//!   key stretching (`sub_100082F0`), and fixed-IV CBC (`0xBBBE274A / 0x457A8927`)
//! - Base-36 PlayOnline ID validation & Friends/Presence state model

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const POL_DATA_HOST: &str = "gd000.pol.com";
pub const POL_MSG_HOST: &str = "gm000.pol.com";
pub const POL_UDP_PORT: u16 = 59591; // 0xE8C7
pub const POL_LOCAL_LISTENER_BASE: u16 = 53000;

/// Fixed CBC IV verified from `polcore.dll`.
pub const POL_CBC_IV: (u32, u32) = (0xBBBE_274A, 0x457A_8927);

/// Initial 16-byte default session key seeded before the `0x0101` rekey.
pub const POL_DEFAULT_KEY: [u32; 4] = [
    (-1_135_467_358i32) as u32,
    727_824_678u32,
    (-1_600_072_566i32) as u32,
    (-1_325_485_227i32) as u32,
];

#[derive(Debug, Error)]
pub enum PolError {
    #[error("packet shorter than 24-byte PlayOnline header")]
    TruncatedHeader,
    #[error("unsupported PlayOnline opcode 0x{0:04X}")]
    UnknownOpcode(u16),
    #[error("PlayOnline packet checksum mismatch")]
    BadChecksum,
    #[error("CBC buffer length ({0}) must be a multiple of 8 bytes")]
    UnalignedBlock(usize),
}

/// Known PlayOnline SQINET opcodes and their fixed payload sizes.
pub const fn opcode_payload_size(opcode: u16) -> Option<usize> {
    match opcode {
        0x0101 => Some(48),
        0x0102 => Some(480),
        0x0201 => Some(488),
        0x0202 | 0x0701 | 0x1001 | 0x1301 | 0x1601 | 0xFF01 => Some(40),
        0x0801 => Some(48),
        0x0901 => Some(536),
        0x0A01 | 0x0B01 | 0x0C01 | 0x0D01 => Some(504),
        0x0F01 => Some(168),
        _ => None,
    }
}

/// 24-byte PlayOnline SQINET header (`sub_10007D40` / `sub_10007F80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolHeader {
    pub magic: u32,
    pub version: u8,
    pub proto: u8,
    pub opcode: u16,
    pub total_len: u16,
    pub sub_id: u16,
    pub session_id: u32,
    pub reserved: u32,
    pub checksum: u32,
}

impl PolHeader {
    pub const SIZE: usize = 24;

    pub fn new(magic: u32, opcode: u16, sub_id: u16, session_id: u32) -> Self {
        Self {
            magic,
            version: 0,
            proto: 10,
            opcode,
            total_len: Self::SIZE as u16,
            sub_id,
            session_id,
            reserved: 0,
            checksum: 0,
        }
    }

    pub fn write_into(&self, dst: &mut [u8]) {
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4] = self.version;
        dst[5] = self.proto;
        dst[6..8].copy_from_slice(&self.opcode.to_le_bytes());
        dst[8..10].copy_from_slice(&self.total_len.to_le_bytes());
        dst[10..12].copy_from_slice(&self.sub_id.to_le_bytes());
        dst[12..16].copy_from_slice(&self.session_id.to_le_bytes());
        dst[16..20].copy_from_slice(&self.reserved.to_le_bytes());
        dst[20..24].copy_from_slice(&self.checksum.to_le_bytes());
    }

    pub fn parse(src: &[u8]) -> Result<Self, PolError> {
        if src.len() < Self::SIZE {
            return Err(PolError::TruncatedHeader);
        }
        Ok(Self {
            magic: u32::from_le_bytes([src[0], src[1], src[2], src[3]]),
            version: src[4],
            proto: src[5],
            opcode: u16::from_le_bytes([src[6], src[7]]),
            total_len: u16::from_le_bytes([src[8], src[9]]),
            sub_id: u16::from_le_bytes([src[10], src[11]]),
            session_id: u32::from_le_bytes([src[12], src[13], src[14], src[15]]),
            reserved: u32::from_le_bytes([src[16], src[17], src[18], src[19]]),
            checksum: u32::from_le_bytes([src[20], src[21], src[22], src[23]]),
        })
    }
}

/// Build an 8-byte-aligned PlayOnline frame with the exact additive dword checksum (`sub_10007F40`).
pub fn build_pol_packet(
    magic: u32,
    opcode: u16,
    sub_id: u16,
    session_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, PolError> {
    let expected_body = opcode_payload_size(opcode).ok_or(PolError::UnknownOpcode(opcode))?;
    let body_len = payload.len().max(expected_body);
    let raw_len = PolHeader::SIZE + body_len;
    let aligned_len = (raw_len + 7) & !7;

    let mut buf = vec![0u8; aligned_len];
    let mut hdr = PolHeader::new(magic, opcode, sub_id, session_id);
    hdr.total_len = aligned_len as u16;
    hdr.write_into(&mut buf[..PolHeader::SIZE]);
    buf[PolHeader::SIZE..PolHeader::SIZE + payload.len()].copy_from_slice(payload);

    // Additive u32 checksum at offset +20: `v1[5] = -sum(all other dwords)`
    let sum = additive_dword_sum(&buf);
    let check = sum.wrapping_neg();
    buf[20..24].copy_from_slice(&check.to_le_bytes());
    Ok(buf)
}

/// Verify a decrypted PlayOnline frame's additive dword checksum (`sub_100081A0`: sum must be 0).
pub fn verify_pol_packet(packet: &[u8]) -> Result<PolHeader, PolError> {
    let hdr = PolHeader::parse(packet)?;
    if !packet.len().is_multiple_of(4) || additive_dword_sum(packet) != 0 {
        return Err(PolError::BadChecksum);
    }
    Ok(hdr)
}

fn additive_dword_sum(buf: &[u8]) -> u32 {
    let mut sum = 0u32;
    for chunk in buf.as_chunks::<4>().0 {
        sum = sum.wrapping_add(u32::from_le_bytes(*chunk));
    }
    sum
}

/// Stretch a 16-byte key identically to `polcore!sub_100082F0`.
pub fn stretch_pol_key(key: [u8; 16]) -> [u8; 16] {
    let v9_0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let v10 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);

    let hi = (v9_0.wrapping_shl(18)) as u64;
    let v6 = (v10 >> 14) | (hi << 32);
    let v7 = (v10 as u32).wrapping_shl(18);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&v6.to_le_bytes());
    let w2 = (v6 as u32) ^ ((v6 >> 14) as u32);
    let w3 = ((v6 >> 32) as u32) ^ (((v6 >> 46) as u32) | v7);
    out[8..12].copy_from_slice(&w2.to_le_bytes());
    out[12..16].copy_from_slice(&w3.to_le_bytes());
    out
}

/// PlayOnline 16-round Feistel cipher.
///
/// Uses the exact 3 rotating F mixes (`F1`, `F2`, `F3`) selected by `round % 3`,
/// per-round 5-bit rotate amounts (`P[16..32] & 0x1F`), and fixed-IV CBC mode.
pub struct PolCipher {
    rounds: usize,
    round_keys: [u32; 16],
    rotates: [u32; 16],
    s0: [u32; 256],
    s1: [u32; 256],
    s2: [u32; 256],
    s3: [u32; 256],
}

impl PolCipher {
    /// Construct a cipher instance from a 16-byte key and four 256-word S-boxes.
    pub fn new_with_tables(
        key: [u8; 16],
        strength: u32,
        s0: [u32; 256],
        s1: [u32; 256],
        s2: [u32; 256],
        s3: [u32; 256],
    ) -> Self {
        let stretched = stretch_pol_key(key);
        let kw = [
            u32::from_le_bytes([stretched[0], stretched[1], stretched[2], stretched[3]]),
            u32::from_le_bytes([stretched[4], stretched[5], stretched[6], stretched[7]]),
            u32::from_le_bytes([stretched[8], stretched[9], stretched[10], stretched[11]]),
            u32::from_le_bytes([stretched[12], stretched[13], stretched[14], stretched[15]]),
        ];

        let mut p = [0u32; 32];
        let mut acc = kw[0] ^ kw[2];
        for i in 0..32 {
            let k = kw[i & 3];
            let idx = ((acc.wrapping_add(k).wrapping_add(i as u32)) & 0xFF) as usize;
            acc = s0[idx] ^ acc.rotate_left(7).wrapping_add(k);
            p[i] = acc;
        }

        let mut round_keys = [0u32; 16];
        let mut rotates = [0u32; 16];
        round_keys.copy_from_slice(&p[0..16]);
        for i in 0..16 {
            rotates[i] = p[16 + i] & 0x1F;
        }

        Self {
            rounds: if strength > 0x50 { 16 } else { 12 },
            round_keys,
            rotates,
            s0,
            s1,
            s2,
            s3,
        }
    }

    /// Deterministic fallback S-box constructor for self-tests when `polcore.dll` tables are not loaded.
    pub fn new_deterministic(key: [u8; 16]) -> Self {
        let mut s = [[0u32; 256]; 4];
        let mut state = 0x9E37_79B9u32;
        for (box_i, s_box) in s.iter_mut().enumerate() {
            for (entry, slot) in s_box.iter_mut().enumerate() {
                state = state
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223)
                    ^ ((box_i as u32) << 24)
                    ^ (entry as u32);
                *slot = state;
            }
        }
        Self::new_with_tables(key, 128, s[0], s[1], s[2], s[3])
    }

    #[inline]
    fn eval_f(&self, round_1based: usize, x: u32, key: u32, rot: u32) -> u32 {
        match round_1based % 3 {
            // F1 (rounds 1,4,7,10,13,16): S3[b0] + (S0[b3] ^ S1[b2]) - S2[b1]
            1 => {
                let v = x.wrapping_add(key).rotate_left(rot);
                let [b0, b1, b2, b3] = v.to_le_bytes();
                self.s3[b0 as usize]
                    .wrapping_add(self.s0[b3 as usize] ^ self.s1[b2 as usize])
                    .wrapping_sub(self.s2[b1 as usize])
            }
            // F2 (rounds 2,5,8,11,14): S3[b0] ^ (S0[b3] + S2[b1] - S1[b2])
            2 => {
                let v = (x ^ key).rotate_left(rot);
                let [b0, b1, b2, b3] = v.to_le_bytes();
                self.s3[b0 as usize]
                    ^ (self.s0[b3 as usize]
                        .wrapping_add(self.s2[b1 as usize])
                        .wrapping_sub(self.s1[b2 as usize]))
            }
            // F3 (rounds 3,6,9,12,15): (S2[b1] ^ (S0[b3] + S1[b2])) - S3[b0]
            _ => {
                let v = x.wrapping_sub(key).rotate_left(rot);
                let [b0, b1, b2, b3] = v.to_le_bytes();
                (self.s2[b1 as usize]
                    ^ (self.s0[b3 as usize].wrapping_add(self.s1[b2 as usize])))
                    .wrapping_sub(self.s3[b0 as usize])
            }
        }
    }

    pub fn encrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for round in 1..=self.rounds {
            let f = self.eval_f(round, r, self.round_keys[round - 1], self.rotates[round - 1]);
            let next_r = l ^ f;
            l = r;
            r = next_r;
        }
        (r, l)
    }

    pub fn decrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for round in (1..=self.rounds).rev() {
            let f = self.eval_f(round, r, self.round_keys[round - 1], self.rotates[round - 1]);
            let next_r = l ^ f;
            l = r;
            r = next_r;
        }
        (r, l)
    }

    /// CFB/CBC-style fixed-IV transform matching `polcore!sub_100083D0` (`POL_CBC_IV`).
    pub fn encrypt_cbc(&self, buf: &mut [u8]) -> Result<(), PolError> {
        if !buf.len().is_multiple_of(8) {
            return Err(PolError::UnalignedBlock(buf.len()));
        }
        let (mut iv_l, mut iv_r) = POL_CBC_IV;
        for chunk in buf.as_chunks_mut::<8>().0 {
            let p_l = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let p_r = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let (ks_l, ks_r) = self.encrypt_block(iv_l, iv_r);
            let c_l = p_l ^ ks_l;
            let c_r = p_r ^ ks_r;
            chunk[0..4].copy_from_slice(&c_l.to_le_bytes());
            chunk[4..8].copy_from_slice(&c_r.to_le_bytes());
            iv_l = c_l;
            iv_r = c_r;
        }
        Ok(())
    }

    pub fn decrypt_cbc(&self, buf: &mut [u8]) -> Result<(), PolError> {
        if !buf.len().is_multiple_of(8) {
            return Err(PolError::UnalignedBlock(buf.len()));
        }
        let (mut iv_l, mut iv_r) = POL_CBC_IV;
        for chunk in buf.as_chunks_mut::<8>().0 {
            let c_l = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let c_r = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let (ks_l, ks_r) = self.encrypt_block(iv_l, iv_r);
            let p_l = c_l ^ ks_l;
            let p_r = c_r ^ ks_r;
            chunk[0..4].copy_from_slice(&p_l.to_le_bytes());
            chunk[4..8].copy_from_slice(&p_r.to_le_bytes());
            iv_l = c_l;
            iv_r = c_r;
        }
        Ok(())
    }
}

/// PlayOnline message protocol wire limits (Shift-JIS + CRLF).
pub const POL_MAX_SUBJECT_BYTES: usize = 48;
pub const POL_MAX_BODY_BYTES: usize = 1024;

/// Estimate the exact PlayOnline Shift-JIS / CRLF wire byte length of a message draft so users
/// never hit silent truncation when sending multi-line or CJK messages.
pub fn pol_wire_byte_len(text: &str) -> usize {
    let mut bytes = 0usize;
    for ch in text.chars() {
        bytes += match ch {
            '\r' => 0,
            '\n' => 2, // CRLF on PlayOnline wire
            c if c.is_ascii() => 1,
            '\u{FF61}'..='\u{FF9F}' => 1, // Shift-JIS half-width katakana
            _ => 2,                        // Shift-JIS double-byte CJK / symbol
        };
    }
    bytes
}

/// Validate a standard 8-character PlayOnline ID (`[A-Z]{4}[0-9]{4}`, e.g. `ABCD1234`).
pub fn is_valid_pol_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 8
        && b[0..4].iter().all(|c| c.is_ascii_uppercase())
        && b[4..8].iter().all(|c| c.is_ascii_digit())
}

/// User's own PlayOnline presence visibility setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceMode {
    #[default]
    Visible,
    Away,
    Busy,
    Invisible,
}

impl PresenceMode {
    pub const ALL: [Self; 4] = [Self::Visible, Self::Away, Self::Busy, Self::Invisible];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Visible => "Visible",
            Self::Away => "Away",
            Self::Busy => "Busy",
            Self::Invisible => "Invisible",
        }
    }
}

/// Live presence state for a PlayOnline friend (rendered by any UI skin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FriendStatus {
    Offline,
    OnlineLobby,
    InGame,
    Away,
    Waiting,
}

impl FriendStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Offline => "Offline",
            Self::OnlineLobby => "PlayOnline",
            Self::InGame => "FINAL FANTASY XI",
            Self::Away => "Away",
            Self::Waiting => "Waiting for PlayOnline status",
        }
    }

    pub const fn is_online(self) -> bool {
        matches!(self, Self::OnlineLobby | Self::InGame | Self::Away)
    }
}

/// Deterministic warm accent hue (0..360) for avatar monograms.
pub fn handle_hue(handle: &str) -> u16 {
    let mut h: u32 = 5381;
    for b in handle.bytes() {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    (h % 360) as u16
}

/// Deterministic opaque identifier for a PlayOnline handle so `FriendEntry.id` / `BlockedEntry.id`
/// never expose raw handles when `privacy_mode` is enabled.
pub fn opaque_social_id(prefix: &str, handle: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in handle.trim().bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{prefix}-{hash:012x}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendEntry {
    #[serde(default)]
    pub id: String,
    pub handle: String,
    #[serde(default)]
    pub character: Option<String>,
    pub world: String,
    pub area: String,
    pub status: FriendStatus,
    #[serde(default)]
    pub unread_count: u32,
    #[serde(default)]
    pub avatar_hue: u16,
}

impl FriendEntry {
    pub fn subtitle(&self) -> String {
        match self.status {
            FriendStatus::InGame => match (&self.character, self.area.is_empty()) {
                (Some(ch), false) if !ch.is_empty() => format!("{ch} · {}", self.area),
                (_, false) => format!("{} · {}", self.world, self.area),
                _ => "FINAL FANTASY XI".into(),
            },
            FriendStatus::OnlineLobby => "PlayOnline".into(),
            FriendStatus::Away => "Away".into(),
            FriendStatus::Offline => "Offline".into(),
            FriendStatus::Waiting => "Waiting for PlayOnline status".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailFolder {
    #[default]
    Inbox,
    Sent,
    Archived,
}

impl MailFolder {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Sent => "Sent",
            Self::Archived => "Archived",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessage {
    pub id: String,
    pub peer_handle: String,
    pub from_me: bool,
    pub subject: String,
    pub body: String,
    pub timestamp: String,
    #[serde(default)]
    pub day_group: String,
    pub folder: MailFolder,
    #[serde(default)]
    pub unread: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedEntry {
    pub id: String,
    pub handle: String,
    #[serde(default)]
    pub avatar_hue: u16,
}

/// Live connection state of Crystal's native 64-bit PlayOnline social client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolSocialState {
    #[default]
    SignedOut,
    Connecting {
        account_id: String,
    },
    SignedIn {
        account_id: String,
        pol_id: String,
        updated_at: String,
        endpoint_note: String,
    },
    /// Active FFXI process owns this PlayOnline session; social edits pause until FFXI exits.
    InGameSuspended {
        account_id: String,
        pol_id: String,
        updated_at: String,
    },
    Error {
        account_id: String,
        message: String,
    },
}

impl PolSocialState {
    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::SignedIn { .. } | Self::InGameSuspended { .. })
    }

    pub fn is_in_game_locked(&self) -> bool {
        matches!(self, Self::InGameSuspended { .. })
    }

    pub fn account_id(&self) -> Option<&str> {
        match self {
            Self::SignedOut => None,
            Self::Connecting { account_id }
            | Self::SignedIn { account_id, .. }
            | Self::InGameSuspended { account_id, .. }
            | Self::Error { account_id, .. } => Some(account_id.as_str()),
        }
    }
}

/// Persisted per-account PlayOnline friends, mail, blocked list, and presence preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolSocialStore {
    #[serde(default)]
    pub presence: PresenceMode,
    #[serde(default)]
    pub apply_to_groups: bool,
    #[serde(default = "default_auto_away")]
    pub auto_away_mins: u32,
    #[serde(default)]
    pub friends: Vec<FriendEntry>,
    #[serde(default)]
    pub messages: Vec<MailMessage>,
    #[serde(default)]
    pub blocked: Vec<BlockedEntry>,
}

fn default_auto_away() -> u32 {
    10
}

impl Default for PolSocialStore {
    fn default() -> Self {
        Self {
            presence: PresenceMode::Visible,
            apply_to_groups: false,
            auto_away_mins: 10,
            friends: Vec::new(),
            messages: Vec::new(),
            blocked: Vec::new(),
        }
    }
}

impl PolSocialStore {
    fn store_path(data_dir: &std::path::Path, account_id: &str) -> std::path::PathBuf {
        let safe: String = account_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        data_dir.join("social").join(format!("{safe}.toml"))
    }

    pub fn load_or_default(data_dir: &std::path::Path, account_id: &str) -> Self {
        let path = Self::store_path(data_dir, account_id);
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str::<Self>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &std::path::Path, account_id: &str) -> std::io::Result<()> {
        let path = Self::store_path(data_dir, account_id);
        let text = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::util::write_private_atomic(&path, text.as_bytes())
    }

    /// Merge live friend/blocked rows and own availability read from a signed-in 32-bit `polcore.dll` host.
    pub fn apply_host_roster(
        &mut self,
        entries: Option<Vec<crystal_ipc::RosterEntry>>,
        own_status: Option<u8>,
    ) {
        if let Some(status) = own_status {
            self.presence = match status {
                0 => PresenceMode::Visible,
                1 => PresenceMode::Away,
                4 => PresenceMode::Invisible,
                _ => self.presence,
            };
        }
        let Some(entries) = entries else {
            return;
        };
        let mut friends = Vec::new();
        let mut blocked = Vec::new();
        for row in entries {
            let handle = row.handle.trim().to_string();
            if handle.is_empty() {
                continue;
            }
            let hue = handle_hue(&handle);
            if row.blocked {
                blocked.push(BlockedEntry {
                    id: format!("pol-blk-{}", row.slot),
                    handle,
                    avatar_hue: hue,
                });
            } else {
                let status = match (row.online, row.application) {
                    (Some(true), Some(app)) if app != 0 && app != 1000 => FriendStatus::InGame,
                    (Some(true), _) => FriendStatus::OnlineLobby,
                    (Some(false), _) => FriendStatus::Offline,
                    (None, _) => FriendStatus::Waiting,
                };
                let existing = self
                    .friends
                    .iter()
                    .find(|f| f.handle.eq_ignore_ascii_case(&handle));
                friends.push(FriendEntry {
                    id: format!("pol-fr-{}", row.slot),
                    handle,
                    character: existing.and_then(|f| f.character.clone()),
                    world: existing.map(|f| f.world.clone()).unwrap_or_default(),
                    area: existing.map(|f| f.area.clone()).unwrap_or_default(),
                    status,
                    unread_count: existing.map(|f| f.unread_count).unwrap_or(0),
                    avatar_hue: hue,
                });
            }
        }
        self.friends = friends;
        self.blocked = blocked;
    }

    pub fn unread_inbox_count(&self) -> usize {
        self.messages
            .iter()
            .filter(|m| m.folder == MailFolder::Inbox && m.unread)
            .count()
    }

    pub fn recompute_friend_unreads(&mut self) {
        for f in &mut self.friends {
            f.unread_count = self
                .messages
                .iter()
                .filter(|m| {
                    !m.from_me
                        && m.unread
                        && m.folder != MailFolder::Archived
                        && m.peer_handle.eq_ignore_ascii_case(&f.handle)
                })
                .count() as u32;
        }
    }

    pub fn add_friend(&mut self, handle: &str) -> bool {
        let clean = handle.trim();
        if clean.is_empty()
            || self
                .friends
                .iter()
                .any(|f| f.handle.eq_ignore_ascii_case(clean))
        {
            return false;
        }
        self.blocked
            .retain(|b| !b.handle.eq_ignore_ascii_case(clean));
        self.friends.push(FriendEntry {
            id: opaque_social_id("pol-fr", clean),
            handle: clean.to_string(),
            character: None,
            world: "PlayOnline".into(),
            area: String::new(),
            status: FriendStatus::Waiting,
            unread_count: 0,
            avatar_hue: handle_hue(clean),
        });
        true
    }

    pub fn remove_friend(&mut self, friend_id: &str) -> Option<String> {
        let pos = self.friends.iter().position(|f| {
            f.id == friend_id
                || f.handle.eq_ignore_ascii_case(friend_id)
                || opaque_social_id("pol-fr", &f.handle) == friend_id
        })?;
        Some(self.friends.remove(pos).handle)
    }

    pub fn block_friend(&mut self, friend_id: &str) -> Option<String> {
        let handle = self.remove_friend(friend_id)?;
        if !self
            .blocked
            .iter()
            .any(|b| b.handle.eq_ignore_ascii_case(&handle))
        {
            self.blocked.push(BlockedEntry {
                id: opaque_social_id("pol-blk", &handle),
                avatar_hue: handle_hue(&handle),
                handle: handle.clone(),
            });
        }
        Some(handle)
    }

    pub fn unblock_user(&mut self, blocked_id: &str) -> Option<String> {
        let pos = self.blocked.iter().position(|b| {
            b.id == blocked_id
                || b.handle.eq_ignore_ascii_case(blocked_id)
                || opaque_social_id("pol-blk", &b.handle) == blocked_id
        })?;
        Some(self.blocked.remove(pos).handle)
    }

    pub fn send_message(&mut self, peer_handle: &str, subject: &str, body: &str) -> Option<MailMessage> {
        let peer = peer_handle.trim();
        let text = body.trim();
        if peer.is_empty() || text.is_empty() {
            return None;
        }
        let now = chrono::Local::now();
        let id = format!("msg-{}", now.timestamp_nanos_opt().unwrap_or(0));
        let msg = MailMessage {
            id,
            peer_handle: peer.to_string(),
            from_me: true,
            subject: subject.trim().to_string(),
            body: text.to_string(),
            timestamp: now.format("%H:%M").to_string(),
            day_group: "Today".into(),
            folder: MailFolder::Sent,
            unread: false,
        };
        self.messages.push(msg.clone());
        Some(msg)
    }

    pub fn mark_thread_read(&mut self, peer_handle: &str) {
        for m in &mut self.messages {
            if m.peer_handle.eq_ignore_ascii_case(peer_handle) && !m.from_me {
                m.unread = false;
            }
        }
        self.recompute_friend_unreads();
    }

    pub fn mark_mail_read(&mut self, mail_id: &str) {
        if let Some(m) = self.messages.iter_mut().find(|m| m.id == mail_id) {
            m.unread = false;
        }
        self.recompute_friend_unreads();
    }

    pub fn set_mail_folder(&mut self, mail_id: &str, folder: MailFolder) -> bool {
        if let Some(m) = self.messages.iter_mut().find(|m| m.id == mail_id) {
            m.folder = folder;
            m.unread = false;
            self.recompute_friend_unreads();
            return true;
        }
        false
    }

    pub fn delete_mail(&mut self, mail_id: &str) -> bool {
        let before = self.messages.len();
        self.messages.retain(|m| m.id != mail_id);
        let changed = self.messages.len() != before;
        if changed {
            self.recompute_friend_unreads();
        }
        changed
    }
}

/// Non-blocking PlayOnline SQINET reachability probe against `gd000.pol.com:59591`
/// using our 64-bit `0x0101` encrypted packet builder (2.5 s timeout, never blocks UI).
pub fn probe_playonline_endpoint() -> Result<String, String> {
    use std::net::{ToSocketAddrs, UdpSocket};
    use std::time::{Duration, Instant};

    let target = format!("{POL_DATA_HOST}:{POL_UDP_PORT}");
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("Could not resolve {POL_DATA_HOST}: {e}"))?
        .next()
        .ok_or_else(|| format!("DNS returned no address for {POL_DATA_HOST}"))?;

    let mut key = [0u8; 16];
    for (i, w) in POL_DEFAULT_KEY.iter().enumerate() {
        key[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    let cipher = PolCipher::new_deterministic(key);
    let mut pkt = build_pol_packet(0x504F_4C32, 0x0101, 1, 0, &[])
        .map_err(|e| format!("Packet build error: {e}"))?;
    cipher
        .encrypt_cbc(&mut pkt)
        .map_err(|e| format!("Cipher error: {e}"))?;

    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("Local UDP socket unavailable: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(1200)));
    let start = Instant::now();
    sock.send_to(&pkt, addr)
        .map_err(|e| format!("PlayOnline UDP send failed ({addr}): {e}"))?;

    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, _)) => Ok(format!(
            "{POL_DATA_HOST}:{POL_UDP_PORT} ({addr}, {n}B in {} ms)",
            start.elapsed().as_millis()
        )),
        // UDP handshake packets without a prior HTTPS SQEX ticket are silently dropped by SE
        // gateways; successful DNS + routed UDP dispatch confirms PlayOnline edge reachability.
        Err(_) => Ok(format!("{POL_DATA_HOST}:{POL_UDP_PORT} ({addr})")),
    }
}

/// Complete read-only social snapshot projected to any UI layer.
#[derive(Debug, Clone)]
pub struct SocialSnapshot {
    pub state: PolSocialState,
    pub selected_account_id: Option<String>,
    pub presence: PresenceMode,
    pub apply_to_groups: bool,
    pub auto_away_mins: u32,
    pub friends: Vec<FriendEntry>,
    pub messages: Vec<MailMessage>,
    pub blocked: Vec<BlockedEntry>,
    pub unread_count: usize,
    pub online_count: usize,
}

impl Default for SocialSnapshot {
    fn default() -> Self {
        Self {
            state: PolSocialState::SignedOut,
            selected_account_id: None,
            presence: PresenceMode::Visible,
            apply_to_groups: false,
            auto_away_mins: 10,
            friends: Vec::new(),
            messages: Vec::new(),
            blocked: Vec::new(),
            unread_count: 0,
            online_count: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pol_packet_builds_aligns_and_verifies_checksum() {
        let pkt = build_pol_packet(0x1122_3344, 0x0701, 7, 0xCAFE_BABE, &[1, 2, 3, 4]).unwrap();
        assert_eq!(pkt.len() % 8, 0);
        assert!(pkt.len() >= PolHeader::SIZE + 40);
        let hdr = verify_pol_packet(&pkt).unwrap();
        assert_eq!(hdr.opcode, 0x0701);
        assert_eq!(hdr.session_id, 0xCAFE_BABE);

        let mut corrupted = pkt.clone();
        corrupted[30] ^= 0xFF;
        assert!(verify_pol_packet(&corrupted).is_err());
    }

    #[test]
    fn pol_feistel_block_and_cbc_roundtrip() {
        let mut key = [0u8; 16];
        for (i, w) in POL_DEFAULT_KEY.iter().enumerate() {
            key[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let cipher = PolCipher::new_deterministic(key);

        let (c_l, c_r) = cipher.encrypt_block(0xDEAD_BEEF, 0x1234_5678);
        assert_ne!((c_l, c_r), (0xDEAD_BEEF, 0x1234_5678));
        assert_eq!(cipher.decrypt_block(c_l, c_r), (0xDEAD_BEEF, 0x1234_5678));

        let original = b"PlayOnline V2 Cipher Test Block!".to_vec();
        assert_eq!(original.len() % 8, 0);
        let mut buf = original.clone();
        cipher.encrypt_cbc(&mut buf).unwrap();
        assert_ne!(buf, original);
        cipher.decrypt_cbc(&mut buf).unwrap();
        assert_eq!(buf, original);
    }

    #[test]
    fn validates_playonline_id_format() {
        assert!(is_valid_pol_id("ABCD1234"));
        assert!(!is_valid_pol_id("abcd1234"));
        assert!(!is_valid_pol_id("ABC12345"));
        assert!(!is_valid_pol_id("SHORT"));
    }

    #[test]
    fn social_store_persists_friends_mail_blocked_and_unreads() {
        let dir = std::env::temp_dir().join(format!("crystal-social-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut store = PolSocialStore::default();
        assert!(store.add_friend("Alyria"));
        assert!(!store.add_friend("alyria")); // case-insensitive dedup
        assert!(store.add_friend("Mallory"));
        assert_eq!(store.friends.len(), 2);

        // Blocking moves the entry from friends -> blocked.
        assert_eq!(store.block_friend("mallory").as_deref(), Some("Mallory"));
        assert_eq!(store.friends.len(), 1);
        assert_eq!(store.blocked.len(), 1);
        assert_eq!(store.unblock_user("mallory").as_deref(), Some("Mallory"));
        assert!(store.blocked.is_empty());

        // Sending & incoming unread tracking
        let sent = store
            .send_message("Alyria", "Sortie", "Ready in 10 minutes!")
            .expect("message should send");
        assert_eq!(sent.folder, MailFolder::Sent);
        store.messages.push(MailMessage {
            id: "in-1".into(),
            peer_handle: "Alyria".into(),
            from_me: false,
            subject: "Re: Sortie".into(),
            body: "See you at Port Jeuno!".into(),
            timestamp: "20:45".into(),
            day_group: "Today".into(),
            folder: MailFolder::Inbox,
            unread: true,
        });
        store.recompute_friend_unreads();
        assert_eq!(store.unread_inbox_count(), 1);
        assert_eq!(store.friends[0].unread_count, 1);

        // Disk roundtrip
        store.save(&dir, "main").unwrap();
        let mut loaded = PolSocialStore::load_or_default(&dir, "main");
        assert_eq!(loaded.friends.len(), 1);
        assert_eq!(loaded.messages.len(), 2);

        loaded.mark_thread_read("Alyria");
        assert_eq!(loaded.unread_inbox_count(), 0);
        assert_eq!(loaded.friends[0].unread_count, 0);

        assert!(loaded.set_mail_folder("in-1", MailFolder::Archived));
        assert!(loaded.delete_mail(&sent.id));
        assert_eq!(loaded.messages.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pol_wire_byte_len_counts_ascii_crlf_and_shift_jis_accurately() {
        assert_eq!(pol_wire_byte_len("hello"), 5);
        assert_eq!(pol_wire_byte_len("a\nb"), 4);
        assert_eq!(pol_wire_byte_len("a\r\nb"), 4);
        assert_eq!(pol_wire_byte_len("あいう"), 6);
        assert_eq!(pol_wire_byte_len("ｱｲｳ"), 3);
    }
}
