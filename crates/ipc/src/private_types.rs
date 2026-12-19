use crate::types::{Region, zeroize_byte_slice, zeroize_string_in_place};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Retail PlayOnline vs. Private Server connection target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerTarget {
    Retail {
        region: Region,
    },
    LandSandBoat {
        name: String,
        host: String,
        auth_port: u16,
        data_port: u16,
        view_port: u16,
        tls: bool,
        hairpin: bool,
        fingerprint_sha256: Option<String>,
    },
    ExternalBootloader {
        name: String,
        exe_path: String,
        args: Vec<String>,
    },
}

impl Default for ServerTarget {
    fn default() -> Self {
        Self::Retail { region: Region::Us }
    }
}

impl ServerTarget {
    pub fn short_name(&self) -> &str {
        match self {
            Self::Retail { .. } => "Retail",
            Self::LandSandBoat { name, .. } => name.as_str(),
            Self::ExternalBootloader { name, .. } => name.as_str(),
        }
    }

    pub const fn is_private(&self) -> bool {
        !matches!(self, Self::Retail { .. })
    }
}

/// Pre-authenticated LandSandBoat (`xi_connect`) session token and loopback proxy parameters
/// sent from 64-bit `crystal-core` to 32-bit `crystal-host` over authenticated loopback IPC.
///
/// User passwords and TOTP secrets never cross IPC for private servers; only the ephemeral
/// 16-byte `session_hash` is transmitted and volatile-zeroized on `Drop`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateSessionSpec {
    pub account_id: u32,
    pub session_hash: [u8; 16],
    pub resolved_server_ip: [u8; 4],
    pub local_view_port: u16,
    pub hairpin: bool,
    /// Ephemeral 128-bit (32 lowercase hex chars) loopback authentication token required by
    /// `LsbLobbyProxy` (`b"CRVP" || token[0..16]`) before forwarding lobby traffic.
    #[serde(default)]
    pub view_proxy_token: Option<String>,
}

impl PrivateSessionSpec {
    /// Explicitly scrub `session_hash` and `view_proxy_token` in place using volatile zero writes.
    pub fn zeroize(&mut self) {
        zeroize_byte_slice(&mut self.session_hash);
        if let Some(ref mut token) = self.view_proxy_token {
            zeroize_string_in_place(token);
        }
        self.view_proxy_token = None;
    }
}

impl Drop for PrivateSessionSpec {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for PrivateSessionSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateSessionSpec")
            .field("account_id", &self.account_id)
            .field("session_hash", &"<redacted>")
            .field("resolved_server_ip", &self.resolved_server_ip)
            .field("local_view_port", &self.local_view_port)
            .field("hairpin", &self.hairpin)
            .field(
                "view_proxy_token",
                &self.view_proxy_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_target_helpers_and_serde_roundtrip() {
        let retail = ServerTarget::default();
        assert!(!retail.is_private());
        assert_eq!(retail.short_name(), "Retail");

        let lsb = ServerTarget::LandSandBoat {
            name: "HorizonLSB".into(),
            host: "play.example.org".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: true,
            fingerprint_sha256: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            ),
        };
        assert!(lsb.is_private());
        assert_eq!(lsb.short_name(), "HorizonLSB");

        let ext = ServerTarget::ExternalBootloader {
            name: "CustomLoader".into(),
            exe_path: r"C:\Tools\loader.exe".into(),
            args: vec!["--server".into(), "127.0.0.1".into()],
        };
        assert!(ext.is_private());
        assert_eq!(ext.short_name(), "CustomLoader");

        for target in [retail, lsb, ext] {
            let json = serde_json::to_string(&target).unwrap();
            let decoded: ServerTarget = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, target);
        }
    }

    #[test]
    fn private_session_spec_serde_roundtrip() {
        let spec = PrivateSessionSpec {
            account_id: 4242,
            session_hash: [
                0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC,
                0xED, 0xFE, 0x0F,
            ],
            resolved_server_ip: [192, 168, 1, 77],
            local_view_port: 51999,
            hairpin: true,
            view_proxy_token: Some("0123456789abcdef0123456789abcdef".into()),
        };
        let json = serde_json::to_string(&spec).unwrap();
        let decoded: PrivateSessionSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, spec);

        // Legacy JSON without `view_proxy_token` must default cleanly to `None`.
        let legacy_json = r#"{
            "account_id": 4242,
            "session_hash": [16,33,50,67,84,101,118,135,152,169,186,203,220,237,254,15],
            "resolved_server_ip": [192,168,1,77],
            "local_view_port": 51999,
            "hairpin": true
        }"#;
        let legacy_decoded: PrivateSessionSpec = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_decoded.view_proxy_token, None);
        assert_eq!(legacy_decoded.account_id, 4242);
    }

    #[test]
    fn private_session_spec_debug_redacts_session_hash() {
        let secret_bytes: [u8; 16] = [
            211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226,
        ];
        let spec = PrivateSessionSpec {
            account_id: 99,
            session_hash: secret_bytes,
            resolved_server_ip: [10, 0, 0, 8],
            local_view_port: 50123,
            hairpin: false,
            view_proxy_token: Some("deadbeefcafebabe0123456789abcdef".into()),
        };
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("account_id: 99"));
        assert!(dbg.contains("local_view_port: 50123"));
        for byte in secret_bytes {
            let dec = byte.to_string();
            assert!(
                !dbg.contains(&dec),
                "Debug output leaked session_hash byte {dec}: {dbg}"
            );
        }
        assert!(!dbg.to_ascii_lowercase().contains("d3d4d5"));
        assert!(
            !dbg.to_ascii_lowercase().contains("deadbeef"),
            "Debug output leaked view_proxy_token: {dbg}"
        );
    }

    #[test]
    fn private_session_spec_zeroize_and_drop_scrubs_session_hash() {
        let mut spec = PrivateSessionSpec {
            account_id: 7,
            session_hash: [0xEE; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54001,
            hairpin: true,
            view_proxy_token: Some("00112233445566778899aabbccddeeff".into()),
        };
        spec.zeroize();
        assert_eq!(spec.session_hash, [0u8; 16]);
        assert!(spec.view_proxy_token.is_none());

        assert!(std::mem::needs_drop::<PrivateSessionSpec>());
        let mut slot = std::mem::MaybeUninit::new(PrivateSessionSpec {
            account_id: 8,
            session_hash: [0xA5; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54002,
            hairpin: false,
            view_proxy_token: Some("ffeeddccbbaa99887766554433221100".into()),
        });
        let post_drop_bytes: [u8; 16] = unsafe {
            let ptr = slot.as_mut_ptr();
            std::ptr::drop_in_place(ptr);
            std::ptr::read_volatile(&raw const (*ptr).session_hash)
        };
        assert_eq!(post_drop_bytes, [0u8; 16]);
    }
}
