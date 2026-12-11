//! RFC-8259 JSON codecs for LandSandBoat `xi_connect` (`54231`) and pure-Rust RFC 1321 MD5.

use crate::util::{decode_hex_array, zeroize_bytes};
use serde::Deserialize;

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// Pure-Rust RFC 1321 MD5 digest (used ONLY for FFXI `IXFF` lobby packet sealing and LSB `0xA2` keys).
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        md5_compress(&mut state, chunk);
    }
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8).to_le_bytes();
    tail[total_len - 8..total_len].copy_from_slice(&bit_len);
    for chunk in tail[..total_len].as_chunks::<64>().0 {
        md5_compress(&mut state, chunk);
    }
    zeroize_bytes(&mut tail);
    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn md5_compress(state: &mut [u32; 4], block: &[u8]) {
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        let o = i * 4;
        *w = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let (f, g) = match i {
            0..=15 => ((b & c) | (!b & d), i),
            16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g])
                .rotate_left(MD5_S[i]),
        );
        a = tmp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

pub(crate) struct LsbJsonRequest<'a> {
    pub command: u8, pub username: &'a str, pub password: &'a str,
    pub new_password: &'a str, pub otp: &'a str, pub version: [u8; 3],
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LsbJsonResponse {
    pub result: Option<u8>, pub account_id: Option<u32>,
    pub session_hash: Option<[u8; 16]>, pub error_message: Option<String>,
}

impl Drop for LsbJsonResponse {
    fn drop(&mut self) {
        if let Some(ref mut h) = self.session_hash { zeroize_bytes(h); }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SessionHashWire { Bytes([u8; 16]), Hex(String) }

#[derive(Deserialize)]
struct RawAuthResponse {
    #[serde(default)] result: Option<u8>,
    #[serde(default)] account_id: Option<u32>,
    #[serde(default)] session_hash: Option<SessionHashWire>,
    #[serde(default)] error_message: Option<String>,
}

fn push_json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Serialize a `xi_connect` port `54231` auth request into a single contiguous UTF-8 RFC-8259
/// JSON buffer so credentials can be volatile-zeroized immediately after write.
pub(crate) fn encode_auth_json(req: &LsbJsonRequest<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(224);
    out.extend_from_slice(b"{\"command\":");
    out.extend_from_slice(req.command.to_string().as_bytes());
    for (k, v) in [
        (",\"username\":", req.username),
        (",\"password\":", req.password),
        (",\"new_password\":", req.new_password),
        (",\"otp\":", req.otp),
        (",\"trust_token\":", ""),
    ] {
        out.extend_from_slice(k.as_bytes());
        push_json_str(&mut out, v);
    }
    let [v0, v1, v2] = req.version;
    out.extend_from_slice(
        format!(",\"trust_this_computer\":false,\"version\":[{v0},{v1},{v2}]}}").as_bytes(),
    );
    out
}

/// Parse a `xi_connect` port `54231` JSON response object.
pub(crate) fn parse_auth_json(raw: &[u8]) -> Result<LsbJsonResponse, String> {
    let mut parsed: RawAuthResponse =
        serde_json::from_slice(raw).map_err(|e| format!("invalid xi_connect JSON response: {e}"))?;
    let session_hash = match parsed.session_hash.take() {
        None => None,
        Some(SessionHashWire::Bytes(mut arr)) => {
            let copy = arr;
            zeroize_bytes(&mut arr);
            Some(copy)
        }
        Some(SessionHashWire::Hex(mut hex_str)) => {
            let res = decode_hex_array::<16>(hex_str.trim());
            crate::util::zeroize_string(&mut hex_str);
            Some(res.ok_or_else(|| "invalid 32-hex session_hash in JSON".to_string())?)
        }
    };
    Ok(LsbJsonResponse { result: parsed.result, account_id: parsed.account_id, session_hash, error_message: parsed.error_message })
}

/// Extract a required `2.x` version tuple (`[2, minor, patch_or_0]`) from an LSB `error_message`
/// such as `"Server requires version 2.2.x"` or `"Unsupported version (expected 2.1.3)"`.
pub(crate) fn parse_required_2x_version(error_message: &str) -> Option<[u8; 3]> {
    let bytes = error_message.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'2'
            && bytes[i + 1] == b'.'
            && (i == 0 || !bytes[i - 1].is_ascii_digit())
            && bytes[i + 2].is_ascii_digit()
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let minor = error_message[i + 2..j].parse::<u8>().ok()?;
            let mut patch = 0u8;
            if bytes.get(j) == Some(&b'.') {
                let k_start = j + 1;
                let mut k = k_start;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k > k_start {
                    patch = error_message[k_start..k].parse::<u8>().unwrap_or(0);
                }
            }
            return Some([2, minor, patch]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::hex_lower;

    #[test]
    fn md5_matches_all_rfc1321_test_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (msg, expected) in vectors {
            assert_eq!(hex_lower(&md5(msg.as_bytes())), expected);
        }
    }

    #[test]
    fn auth_json_roundtrips_escapes_and_parses_2x_fallback_versions() {
        let encoded = encode_auth_json(&LsbJsonRequest {
            command: 16,
            username: "hero",
            password: "pw\"\\!\t",
            new_password: "",
            otp: "654321",
            version: [3, 0, 0],
        });
        let v: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(v["command"], 16);
        assert_eq!(v["username"], "hero");
        assert_eq!(v["password"], "pw\"\\!\t");
        assert_eq!(v["otp"], "654321");
        assert_eq!(v["version"], serde_json::json!([3, 0, 0]));

        let ok_json = br#"{"result":1,"account_id":1042,"session_hash":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,255],"extra":[true,null]}"#;
        let parsed = parse_auth_json(ok_json).unwrap();
        assert_eq!(parsed.result, Some(1));
        assert_eq!(parsed.account_id, Some(1042));
        assert_eq!(parsed.session_hash, Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 255]));

        assert_eq!(parse_required_2x_version("Server requires version 2.2.x"), Some([2, 2, 0]));
        assert_eq!(parse_required_2x_version("expected v2.1.4 client"), Some([2, 1, 4]));
        assert_eq!(parse_required_2x_version("requires version 3.0.0"), None);
    }
}
