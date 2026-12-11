//! Headless `polcore.dll` COM bridge and PlayOnline + Square Enix auth driver.
//!
//! Instantiates `POLCoreCom` directly from `<pol_dir>\viewer\com\polcore.dll` and drives the
//! Ethernet + PlayOnline + Square Enix (+ TOTP) authentication state machine without
//! loading `app.dll` or creating a PlayOnline Viewer window.
//!
//! COM GUIDs, vtable indices, `GetCommonFunctionTable` slots, Ethernet profile offsets,
//! password encoders, and SHA-1 hashing formulas match `polcore.dll` and `app.dll`.

#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::com_util::ComGuid;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crate::win32_util::starts_with_ignore_ascii_case;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use crystal_ipc::{zeroize_byte_slice, Region, Sha1};

/// Per-region `(CLSID_POLCoreCom, IID_IPOLCoreCom)` verified from `pol.exe` and `polcore.dll`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const CLSID_POLCORE_JP: ComGuid =
    ComGuid::new(0x0797_4581, 0x0DF6, 0x4EF0, [0xBD, 0x05, 0x60, 0x4B, 0x3A, 0xDA, 0x9B, 0xE9]);
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const IID_POLCORE_JP: ComGuid =
    ComGuid::new(0x9A30_D565, 0xA74C, 0x4B56, [0xB9, 0x71, 0xDC, 0xF0, 0x21, 0x85, 0xB1, 0x0D]);

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const CLSID_POLCORE_US: ComGuid =
    ComGuid::new(0x3501_F5DD, 0x7894, 0x42DF, [0x86, 0x6A, 0xA2, 0xB6, 0x52, 0x7D, 0x80, 0x49]);
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const IID_POLCORE_US: ComGuid =
    ComGuid::new(0xE051_6654, 0xEF77, 0x435D, [0xAA, 0x7D, 0x50, 0xD2, 0xC0, 0x69, 0xCE, 0x34]);

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const CLSID_POLCORE_EU: ComGuid =
    ComGuid::new(0xE596_6FB3, 0xC97B, 0x42EB, [0x84, 0xBF, 0x37, 0xF9, 0x5E, 0xE5, 0x4A, 0x9F]);
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const IID_POLCORE_EU: ComGuid =
    ComGuid::new(0xDFEC_2E93, 0x4971, 0x4A54, [0xB8, 0xED, 0x63, 0x81, 0x5C, 0x20, 0x8C, 0x5A]);

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn polcore_guids(region: Region) -> (ComGuid, ComGuid) {
    match region {
        Region::Jp => (CLSID_POLCORE_JP, IID_POLCORE_JP),
        Region::Us => (CLSID_POLCORE_US, IID_POLCORE_US),
        Region::Eu => (CLSID_POLCORE_EU, IID_POLCORE_EU),
    }
}

/// FIPS 180-4 / RFC 3174 SHA-1 digest.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}

/// Square Enix PlayOnline password hash (`app.dll!sub_10133960`):
/// `SHA1(hex_lower(SHA1(se_password)) + "playonline")`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn sqex_password_hash(se_password: &str) -> [u8; 20] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut first = sha1_digest(se_password.as_bytes());
    let mut salted = [0u8; 50];
    for (i, &byte) in first.iter().enumerate() {
        salted[i * 2] = HEX[(byte >> 4) as usize];
        salted[i * 2 + 1] = HEX[(byte & 0x0F) as usize];
    }
    salted[40..50].copy_from_slice(b"playonline");
    let digest = sha1_digest(&salted);
    zeroize_byte_slice(&mut first);
    zeroize_byte_slice(&mut salted);
    digest
}

/// Encode a PlayOnline password into the 17-byte buffer consumed by `SetPolPassword` (slot 852)
/// and decoded by `ActivateNetProfile` (`polcore.dll!sub_10042040(0xFF, ..., 0)`).
///
/// Exact inverse verified against `app.dll!sub_1013D3D4` and `polcore.dll!sub_10041FA0(0xFF, ...)`.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn encode_pol_password_key255(password: &str) -> [u8; 17] {
    let raw = password.as_bytes();
    let len = raw.len().min(15);
    let mut src = [0u8; 16];
    src[..len].copy_from_slice(&raw[..len]);
    src[len] = 0;

    let n = len + 1;
    let mut out = [0u8; 17];
    out[16] = n as u8;
    for i in 0..n {
        let mut b = src[n - i - 1];
        if (i & 1) != 0 {
            b = !b;
        }
        out[i] = b.rotate_left((i & 7) as u32);
    }
    zeroize_byte_slice(&mut src);
    out
}

/// Decode a 17-byte key-255 POL password buffer (`polcore.dll!sub_10042040(0xFF, ..., 0)`).
#[cfg(test)]
fn decode_pol_password_key255(encoded: &[u8; 17]) -> String {
    let n = (encoded[16] as usize).min(16);
    let mut dst = [0u8; 16];
    for i in 0..n {
        let mut b = encoded[i].rotate_right((i & 7) as u32);
        if (i & 1) != 0 {
            b = !b;
        }
        dst[n - i - 1] = b;
    }
    let end = dst[..n].iter().position(|&c| c == 0).unwrap_or(n);
    String::from_utf8_lossy(&dst[..end]).into_owned()
}

/// Map negative PlayOnline / `polcore.dll` error codes to actionable, human-readable messages.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub fn describe_pol_error(code: i32) -> String {
    match code {
        -1 => "POL-0001: general PlayOnline failure (verify account has an active PlayOnline handle)".into(),
        -11 => "POL-0011: network connection failed or timed out".into(),
        -12 => "POL-0012: network service busy".into(),
        -25 => "POL-0025: PlayOnline server connection closed".into(),
        -34 | -33 => format!("POL-{:04}: network communication timeout", code.unsigned_abs()),
        -202 => "POL-0202: PlayOnline ID or PlayOnline password incorrect (separate from Square Enix password)".into(),
        -203 => "POL-0203: Square Enix ID, password, or One-Time Password rejected".into(),
        -204 => "POL-0204: PlayOnline account login restricted or expired".into(),
        -205 => "POL-0205: PlayOnline login temporarily locked after failed attempts (wait 15-30 min) or account restricted".into(),
        -207 => "POL-0207: PlayOnline authentication session error".into(),
        -250 => "POL-0250: PlayOnline server connection timed out (no response)".into(),
        -252 | -251 | -249..=-221 => format!(
            "POL-{:04}: Square Enix ID, password, or One-Time Password rejected",
            code.unsigned_abs()
        ),
        -256 => "POL-0256: PlayOnline request queue full (no free job slot)".into(),
        -260 => "POL-0260: PlayOnline handle/status record unavailable".into(),
        -261 => "POL-0261: PlayOnline handle list is stale; retry sync".into(),
        -263 => "POL-0263: PlayOnline status update rejected (handle not ready)".into(),
        -512 => "POL-0512: PlayOnline lobby RPC state or parameter error".into(),
        -515 => "POL-0515: PlayOnline lobby session offline/disconnected (check client version or concurrent login)".into(),
        -1024 => "POL-1024: PlayOnline lobby socket closed unexpectedly".into(),
        -1025 => "POL-1025: PlayOnline network interface/link lost".into(),
        -1027 => "POL-1027: PlayOnline authentication or connection rejected".into(),
        -1035..=-1028 | -1026 => format!(
            "POL-{:04}: PlayOnline lobby communication error",
            code.unsigned_abs()
        ),
        -1036 => "POL-1036: PlayOnline login cancelled or aborted".into(),
        -1037 => "POL-1037: PlayOnline server flagged account status or maintenance".into(),
        -1038 => "POL-1038: PlayOnline network link/carrier timeout".into(),
        -1039 => "POL-1039: PlayOnline session kicked (same PlayOnline ID logged in elsewhere)".into(),
        -1041 => "POL-1041: PlayOnline connection/idle timeout".into(),
        -1042 => "POL-1042: PlayOnline connection dropped".into(),
        -1043 => "POL-1043: PlayOnline session idle disconnect".into(),
        -1055 => "POL-1055: PlayOnline chat link unavailable".into(),
        -1186..=-1152 => format!("POL-{:04}: PlayOnline server busy or under maintenance", code.unsigned_abs()),
        -2071 => "POL-2071: PlayOnline network subsystem not initialized".into(),
        -5310 => "POL-5310: Square Enix account authentication service unavailable".into(),
        -5311 => "POL-5311: Square Enix auth/OTP rejected (wait for next 30s TOTP code if just used)".into(),
        -5312 => "POL-5312: Square Enix ID or password incorrect".into(),
        -5365..=-5313 => format!(
            "POL-{:04}: Square Enix account notice or authentication restriction",
            code.unsigned_abs()
        ),
        -7200..=-7168 => format!("POL-{:04}: PlayOnline friend/handle storage error", code.unsigned_abs()),
        -11264 => "POL-11264: network profile table not initialized".into(),
        -11265 => "POL-11265: network allocators not registered".into(),
        -11266 => "POL-11266: network header not allocated".into(),
        -11267 => "POL-11267: named Ethernet profile not found".into(),
        -11268 => "POL-11268: unsupported network transport mode".into(),
        _ => format!("POL-{:04} (raw code {code})", code.unsigned_abs()),
    }
}

/// Whether a negative `PumpLogin()` code indicates Square Enix auth / OTP failure that may succeed
/// after prompting the user for a fresh 6-digit One-Time Password.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const fn is_otp_or_sqex_auth_error(code: i32) -> bool {
    matches!(code, -252 | -251 | -249..=-221 | -203 | -5311)
}

/// Locate the region-appropriate `polcore` COM DLL inside a PlayOnline Viewer root directory.
#[cfg(all(windows, target_arch = "x86"))]
pub fn locate_polcore_dll_for_region(
    pol_dir: &std::path::Path,
    region: Region,
) -> Option<std::path::PathBuf> {
    let names = match region {
        Region::Eu => ["polcoreEU.dll", "polcore.dll"],
        Region::Us | Region::Jp => ["polcore.dll", "polcoreEU.dll"],
    };
    for name in names {
        let nested = pol_dir.join("viewer").join("com").join(name);
        if nested.is_file() {
            return Some(nested);
        }
        let flat = pol_dir.join(name);
        if flat.is_file() {
            return Some(flat);
        }
    }
    None
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
#[inline]
fn is_polcore_slot_nibble(b: u8) -> bool {
    // `polcore.dll!sub_1002AB20` formats `'f'`/`'b'` + two `'A'..='P'` nibbles (`((a1>>4)&0xF)+65`);
    // also accept standard ASCII hex digits for full coverage.
    matches!(b, b'A'..=b'P' | b'0'..=b'9' | b'a'..=b'f')
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
fn is_polcore_internal_sync_name(raw_name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sqinet",
        "sqsock",
        "sqpocon",
        "sq_",
        "profdb",
        "privatedata",
        "kbsearch",
        "messanger",
        "messenger",
    ];
    if PREFIXES
        .iter()
        .any(|p| starts_with_ignore_ascii_case(raw_name, p))
    {
        return true;
    }

    if raw_name.eq_ignore_ascii_case("irc")
        || (starts_with_ignore_ascii_case(raw_name, "irc")
            && raw_name.len() > 3
            && raw_name.as_bytes()[3..]
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b'_'))
    {
        return true;
    }

    let bytes = raw_name.as_bytes();
    bytes.len() == 3
        && matches!(bytes[0], b'f' | b'b')
        && is_polcore_slot_nibble(bytes[1])
        && is_polcore_slot_nibble(bytes[2])
}

/// Namespace `polcore.dll`'s internal named Win32 mutexes and semaphores with `::crystal-pid-{pid}`
/// so simultaneous multibox launches never serialize or collide across processes.
///
/// Always returns a per-PID suffixed name (`Some(...)`) and never `NULL`/anonymous, because
/// `polcore.dll!sub_10043220` (`CreateMutexA(NULL, FALSE, "SqPocon")`) creates multiple handles
/// expecting intra-process sharing across indices.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn namespace_polcore_sync_name(raw_name: &str, pid: u32) -> Option<String> {
    if raw_name.is_empty()
        || raw_name.contains("::crystal-pid-")
        || raw_name.contains('\\')
    {
        return None;
    }
    is_polcore_internal_sync_name(raw_name).then(|| format!("{raw_name}::crystal-pid-{pid}"))
}

/// Poll outcome while `polcore.dll` is paused at `PumpLogin` state 27 awaiting deferred
/// Square Enix credentials + fresh TOTP for a shared-SE-ID multibox wave.
pub enum DeferredSqexPoll {
    /// Still waiting for the next 30-second TOTP window (`PumpBackground` keeps sending `cmd 29` pings).
    Pending,
    /// Fresh Square Enix credentials arrived; volatile-zeroized immediately after `set_sqex_auth`.
    Ready {
        se_id: String,
        se_password: String,
        otp: Option<String>,
    },
    /// Cancelled or disconnected while waiting.
    Cancelled,
}

impl std::fmt::Debug for DeferredSqexPoll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("DeferredSqexPoll::Pending"),
            Self::Ready { otp, .. } => f
                .debug_struct("DeferredSqexPoll::Ready")
                .field("se_id", &"<redacted>")
                .field("se_password", &"<redacted>")
                .field("has_otp", &otp.is_some())
                .finish(),
            Self::Cancelled => f.write_str("DeferredSqexPoll::Cancelled"),
        }
    }
}

impl Drop for DeferredSqexPoll {
    fn drop(&mut self) {
        if let Self::Ready {
            se_id,
            se_password,
            otp,
        } = self
        {
            crystal_ipc::zeroize_string_in_place(se_id);
            crystal_ipc::zeroize_string_in_place(se_password);
            if let Some(code) = otp {
                crystal_ipc::zeroize_string_in_place(code);
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub mod win32 {
    pub(crate) use crate::polcore_hooks::*;
    pub use crate::polcore_session::PolCoreSession;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::hex_lower;

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        assert_eq!(
            hex_lower(&sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_lower(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_lower(&sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn sqex_password_hash_matches_double_sha1_playonline_formula() {
        // SHA1("abc") = "a9993e364706816aba3e25717850c26c9cd0d89d"
        let expected = sha1_digest(b"a9993e364706816aba3e25717850c26c9cd0d89dplayonline");
        assert_eq!(sqex_password_hash("abc"), expected);
    }

    #[test]
    fn pol_password_key255_round_trips_identically() {
        for sample in ["", "a", "Pass1234", "123456789012345"] {
            let enc = encode_pol_password_key255(sample);
            assert_eq!(enc[16] as usize, sample.len() + 1);
            assert_eq!(decode_pol_password_key255(&enc), sample);
        }
        // Passwords longer than 15 bytes are safely clamped to 15 + NUL = 16
        let long_enc = encode_pol_password_key255("12345678901234567890");
        assert_eq!(long_enc[16], 16);
        assert_eq!(decode_pol_password_key255(&long_enc), "123456789012345");
    }

    #[test]
    fn polcore_guids_differ_by_region() {
        let (jp_c, jp_i) = polcore_guids(Region::Jp);
        let (us_c, us_i) = polcore_guids(Region::Us);
        let (eu_c, eu_i) = polcore_guids(Region::Eu);
        assert_ne!(jp_c, us_c);
        assert_ne!(us_c, eu_c);
        assert_ne!(jp_i, us_i);
        assert_ne!(us_i, eu_i);
    }

    #[test]
    fn describe_pol_error_covers_re_verified_lobby_disconnect_codes() {
        assert!(describe_pol_error(-202).contains("PlayOnline password"));
        assert!(describe_pol_error(-205).contains("locked"));
        assert!(describe_pol_error(-250).contains("timed out"));
        assert!(describe_pol_error(-515).contains("POL-0515"));
        assert!(describe_pol_error(-1039).contains("logged in elsewhere"));
        assert!(describe_pol_error(-1024).contains("POL-1024"));
        assert!(describe_pol_error(-1038).contains("POL-1038"));
        assert!(describe_pol_error(-263).contains("POL-0263"));
        assert!(!is_otp_or_sqex_auth_error(-250));
        assert!(is_otp_or_sqex_auth_error(-221));
        assert!(is_otp_or_sqex_auth_error(-5311));
        assert!(!is_otp_or_sqex_auth_error(-515));
    }

    #[test]
    fn namespace_polcore_sync_name_rewrites_all_internal_primitives_without_null() {
        let pid = 4242;
        for sample in [
            "sqinet",
            "SQINET",
            "IRC00",
            "IRC0f",
            "irc1a",
            "sqsocket00000001",
            "SQSOCKET1234abcd",
            "sqsocku00000002",
            "SQSOCKUdeadbeef",
            "sqsock00000003",
            "SqPocon",
            "SQPOCON",
            "PROFDB",
            "ProfDB",
            "PRIVATEDATA",
            "PrivateData",
            "KBSearch",
            "Messanger",
            "SQ_FTP_LOCK12345678",
            "SQ_GM_CALL_LOCK987654",
            "SQ_LOG_LOCK_0_12345678",
            "SQ_ENVVAR_LOCK",
            "fAA",
            "bPP",
            "f0a",
            "b1f",
        ] {
            let rewritten = namespace_polcore_sync_name(sample, pid)
                .unwrap_or_else(|| panic!("expected polcore sync name '{sample}' to be namespaced"));
            assert_eq!(rewritten, format!("{sample}::crystal-pid-{pid}"));
            assert_eq!(namespace_polcore_sync_name(&rewritten, pid), None);
        }

        for ignored in [
            "",
            "Final Fantasy XI",
            "Local\\CrystalPolHomeSlot_10",
            "Global\\OtherAppLock",
            "IRControl",
            "foo",
            "bar",
            "WindowerMMFSettingsHandler",
        ] {
            assert_eq!(
                namespace_polcore_sync_name(ignored, pid),
                None,
                "expected '{ignored}' to remain untouched"
            );
        }
    }

    #[test]
    fn deferred_sqex_poll_redacts_secrets_in_debug() {
        let ready = DeferredSqexPoll::Ready {
            se_id: "user@example.test".into(),
            se_password: "super-secret-password".into(),
            otp: Some("123456".into()),
        };
        let dbg = format!("{ready:?}");
        assert!(!dbg.contains("user@example.test"));
        assert!(!dbg.contains("super-secret-password"));
        assert!(!dbg.contains("123456"));
        assert!(dbg.contains("has_otp: true"));
    }
}
