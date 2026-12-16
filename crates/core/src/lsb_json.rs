//! RFC-8259 JSON codecs for LandSandBoat `xi_connect` (`54231`).

use crate::util::{decode_hex_array, zeroize_bytes};
pub use crystal_ipc::md5_digest as md5;
use serde::Deserialize;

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
