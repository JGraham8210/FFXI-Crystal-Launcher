//! Opt-in Discord Rich Presence IPC client.
//!
//! Speaks Discord's native binary IPC framing directly over:
//! - Windows: `\\.\pipe\discord-ipc-0`..`9`
//! - Linux / SteamOS: `$XDG_RUNTIME_DIR/discord-ipc-0`..`9`
//!
//! Automatically scrubs character & account identifiers whenever `privacy_mode` is enabled.

use serde_json::json;
use std::io::{Read, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

pub const DISCORD_OP_HANDSHAKE: u32 = 0;
pub const DISCORD_OP_FRAME: u32 = 1;
pub const DISCORD_OP_CLOSE: u32 = 2;

/// Official Crystal Launcher Discord Application ID (`crystal` large / `ffxi` small art assets).
pub const DEFAULT_DISCORD_APP_ID: &str = "1569489361571942442";

/// Live connection state of Crystal's native Discord IPC client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiscordStatus {
    #[default]
    Disabled,
    Waiting,
    Connected,
}

impl DiscordStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Off",
            Self::Waiting => "Waiting — Discord not running",
            Self::Connected => "Connected to Discord",
        }
    }
}

/// High-level presence state published to Discord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceSnapshot {
    pub running_accounts: usize,
    pub active_label: Option<String>,
    pub privacy_mode: bool,
    /// Unix timestamp (seconds) when the current active play session began (`None` when idle).
    pub session_start_unix: Option<u64>,
}

impl PresenceSnapshot {
    pub fn format_lines(&self) -> (String, String) {
        if self.running_accounts == 0 {
            return ("Crystal Launcher".into(), "Ready in Vana'diel".into());
        }
        let details = if self.privacy_mode {
            "Exploring Vana'diel".into()
        } else if let Some(ref label) = self.active_label {
            label.clone()
        } else {
            "FINAL FANTASY XI".into()
        };
        let state = if self.running_accounts == 1 {
            "1 session active".into()
        } else {
            format!("Multiboxing ({} sessions)", self.running_accounts)
        };
        (details, state)
    }
}

/// Encode one Discord IPC packet (`opcode: u32 LE` + `length: u32 LE` + UTF-8 JSON).
pub fn encode_ipc_frame(opcode: u32, payload: &serde_json::Value) -> Vec<u8> {
    let json_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let mut out = Vec::with_capacity(8 + json_bytes.len());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&json_bytes);
    out
}

/// Decode one Discord IPC packet from a reader.
pub fn decode_ipc_frame<R: Read + ?Sized>(
    reader: &mut R,
) -> std::io::Result<(u32, serde_json::Value)> {
    let mut hdr = [0u8; 8];
    reader.read_exact(&mut hdr)?;
    let op = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if len > 256 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Discord IPC frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let val = serde_json::from_slice(&body)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok((op, val))
}

/// Build the `SET_ACTIVITY` JSON payload for Discord IPC.
pub fn build_set_activity_payload(pid: u32, snap: &PresenceSnapshot) -> serde_json::Value {
    let (details, state) = snap.format_lines();
    let mut activity = json!({
        "details": details,
        "state": state,
        "assets": {
            "large_image": "crystal",
            "large_text": "Crystal Launcher",
            "small_image": "ffxi",
            "small_text": "FINAL FANTASY XI"
        }
    });
    if snap.running_accounts > 0
        && let Some(start) = snap.session_start_unix
    {
        activity["timestamps"] = json!({ "start": start });
    }
    json!({
        "cmd": "SET_ACTIVITY",
        "args": {
            "pid": pid,
            "activity": activity
        },
        "nonce": format!("crystal-{pid}")
    })
}

/// Verify that a decoded Discord IPC handshake reply is an authenticated `DISPATCH` `READY` frame
/// (and never a `DISCORD_OP_CLOSE` / error rejection).
pub fn is_ready_handshake_response(opcode: u32, payload: &serde_json::Value) -> bool {
    opcode == DISCORD_OP_FRAME
        && payload.get("cmd").and_then(|v| v.as_str()) == Some("DISPATCH")
        && payload.get("evt").and_then(|v| v.as_str()) == Some("READY")
}

/// Candidate Discord IPC endpoints for the current OS (including Linux Flatpak & Snap sandboxes).
pub fn candidate_ipc_paths() -> Vec<String> {
    #[cfg(windows)]
    {
        (0..10)
            .map(|i| format!(r"\\.\pipe\discord-ipc-{i}"))
            .collect()
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_RUNTIME_DIR")
            .or_else(|_| std::env::var("TMPDIR"))
            .unwrap_or_else(|_| "/tmp".into());
        candidate_unix_ipc_paths(&base)
    }
}

#[cfg(any(not(windows), test))]
pub(crate) fn candidate_unix_ipc_paths(base: &str) -> Vec<String> {
    let base = base.trim_end_matches('/');
    let prefixes = [
        base.to_string(),
        format!("{base}/app/com.discordapp.Discord"),
        format!("{base}/app/com.discordapp.DiscordCanary"),
        format!("{base}/snap.discord"),
        format!("{base}/.flatpak/com.discordapp.Discord/xdg-run"),
    ];
    let mut out = Vec::with_capacity(prefixes.len() * 10);
    for dir in prefixes {
        for i in 0..10 {
            out.push(format!("{dir}/discord-ipc-{i}"));
        }
    }
    out
}

trait IpcStream: Read + Write + Send {}
impl<T: Read + Write + Send> IpcStream for T {}

fn connect_authenticated_ipc(app_id: &str) -> Option<Box<dyn IpcStream>> {
    let handshake = encode_ipc_frame(
        DISCORD_OP_HANDSHAKE,
        &json!({ "v": 1, "client_id": app_id }),
    );

    #[cfg(windows)]
    {
        for pipe_path in candidate_ipc_paths() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_path)
                && f.write_all(&handshake).is_ok()
                && let Ok((op, val)) = decode_ipc_frame(&mut f)
                && is_ready_handshake_response(op, &val)
            {
                return Some(Box::new(f));
            }
        }
        None
    }

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        for sock_path in candidate_ipc_paths() {
            if let Ok(mut sock) = UnixStream::connect(&sock_path) {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                if sock.write_all(&handshake).is_ok()
                    && let Ok((op, val)) = decode_ipc_frame(&mut sock)
                    && is_ready_handshake_response(op, &val)
                {
                    return Some(Box::new(sock));
                }
            }
        }
        None
    }
}

fn send_activity_on_stream(stream: &mut dyn IpcStream, snap: &PresenceSnapshot) -> bool {
    let activity = encode_ipc_frame(
        DISCORD_OP_FRAME,
        &build_set_activity_payload(std::process::id(), snap),
    );
    if stream.write_all(&activity).is_err() || stream.flush().is_err() {
        return false;
    }
    match decode_ipc_frame(stream) {
        Ok((op, _)) => op == DISCORD_OP_FRAME,
        Err(_) => false,
    }
}

enum DiscordWorkerCmd {
    Update(PresenceSnapshot),
    Disable,
}

/// Persistent background Discord Rich Presence IPC client.
///
/// Keeps the authenticated Discord IPC pipe/socket open while `discord_rpc` is enabled
/// (Discord clears activity immediately when the IPC socket closes) and drops the connection
/// cleanly when disabled or when Crystal Launcher exits.
pub struct DiscordRpcWorker {
    cmd_tx: Sender<DiscordWorkerCmd>,
}

impl DiscordRpcWorker {
    pub fn spawn(
        app_id: &'static str,
        status_tx: Sender<DiscordStatus>,
        logs: crate::logging::LogRing,
    ) -> Self {
        let (cmd_tx, cmd_rx): (Sender<DiscordWorkerCmd>, Receiver<DiscordWorkerCmd>) =
            mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("crystal-discord-rpc".into())
            .spawn(move || {
                let mut conn: Option<Box<dyn IpcStream>> = None;
                let mut desired: Option<PresenceSnapshot> = None;
                let mut last_status = DiscordStatus::Disabled;

                loop {
                    let timeout = if desired.is_some() && conn.is_none() {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_secs(3600)
                    };

                    match cmd_rx.recv_timeout(timeout) {
                        Ok(DiscordWorkerCmd::Update(mut snap)) => {
                            let mut disabled = false;
                            // Coalesce bursty state updates to the newest snapshot.
                            while let Ok(next) = cmd_rx.try_recv() {
                                match next {
                                    DiscordWorkerCmd::Update(newer) => {
                                        snap = newer;
                                        disabled = false;
                                    }
                                    DiscordWorkerCmd::Disable => {
                                        conn = None;
                                        desired = None;
                                        if last_status != DiscordStatus::Disabled {
                                            last_status = DiscordStatus::Disabled;
                                            let _ = status_tx.send(DiscordStatus::Disabled);
                                        }
                                        disabled = true;
                                    }
                                }
                            }
                            if disabled {
                                continue;
                            }
                            desired = Some(snap);
                        }
                        Ok(DiscordWorkerCmd::Disable) => {
                            conn = None;
                            desired = None;
                            if last_status != DiscordStatus::Disabled {
                                last_status = DiscordStatus::Disabled;
                                let _ = status_tx.send(DiscordStatus::Disabled);
                            }
                            continue;
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }

                    let Some(ref snap) = desired else {
                        continue;
                    };

                    let mut published = false;
                    if let Some(ref mut live) = conn {
                        if send_activity_on_stream(&mut **live, snap) {
                            published = true;
                        } else {
                            conn = None;
                        }
                    }

                    if !published
                        && let Some(mut fresh) = connect_authenticated_ipc(app_id)
                        && send_activity_on_stream(&mut *fresh, snap)
                    {
                        conn = Some(fresh);
                        published = true;
                        logs.info("discord", "Connected persistent Discord Rich Presence IPC");
                    }

                    let next_status = if published {
                        DiscordStatus::Connected
                    } else {
                        DiscordStatus::Waiting
                    };
                    if next_status != last_status {
                        last_status = next_status;
                        let _ = status_tx.send(next_status);
                    }
                }
            });
        Self { cmd_tx }
    }

    pub fn update(&self, snap: PresenceSnapshot) {
        let _ = self.cmd_tx.send(DiscordWorkerCmd::Update(snap));
    }

    pub fn disable(&self) {
        let _ = self.cmd_tx.send(DiscordWorkerCmd::Disable);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn encodes_and_decodes_discord_ipc_frame_and_honors_privacy() {
        let snap = PresenceSnapshot {
            running_accounts: 2,
            active_label: Some("MainCharacter - Asura".into()),
            privacy_mode: true,
            session_start_unix: Some(1_700_000_000),
        };
        let payload = build_set_activity_payload(1234, &snap);
        let serialized = payload.to_string();
        assert!(!serialized.contains("MainCharacter"));
        assert!(serialized.contains("Exploring Vana'diel"));
        assert_eq!(
            payload["args"]["activity"]["timestamps"]["start"],
            json!(1_700_000_000u64)
        );

        let wire = encode_ipc_frame(DISCORD_OP_FRAME, &payload);
        let mut cursor = Cursor::new(wire);
        let (op, decoded) = decode_ipc_frame(&mut cursor).unwrap();
        assert_eq!(op, DISCORD_OP_FRAME);
        assert_eq!(decoded["cmd"], "SET_ACTIVITY");
        assert_eq!(
            decoded["args"]["activity"]["timestamps"]["start"],
            json!(1_700_000_000u64)
        );

        // Idle presence (0 running accounts) must omit timestamps even if a stale value was passed.
        let idle = PresenceSnapshot {
            running_accounts: 0,
            active_label: None,
            privacy_mode: false,
            session_start_unix: Some(1_700_000_000),
        };
        let idle_payload = build_set_activity_payload(1234, &idle);
        assert!(idle_payload["args"]["activity"].get("timestamps").is_none());

        // Active session with `session_start_unix: None` omits timestamps cleanly.
        let active_no_ts = PresenceSnapshot {
            running_accounts: 1,
            active_label: Some("Main".into()),
            privacy_mode: false,
            session_start_unix: None,
        };
        let no_ts_payload = build_set_activity_payload(1234, &active_no_ts);
        assert!(no_ts_payload["args"]["activity"].get("timestamps").is_none());

        // Verify READY check rejects DISCORD_OP_CLOSE / error payloads
        assert!(is_ready_handshake_response(
            DISCORD_OP_FRAME,
            &json!({"cmd": "DISPATCH", "evt": "READY", "data": {}})
        ));
        assert!(!is_ready_handshake_response(
            DISCORD_OP_CLOSE,
            &json!({"code": 4000, "message": "Invalid Client ID"})
        ));
        assert!(!is_ready_handshake_response(
            DISCORD_OP_FRAME,
            &json!({"cmd": "DISPATCH", "evt": "ERROR"})
        ));

        let unix_paths = candidate_unix_ipc_paths("/run/user/1000");
        assert!(unix_paths.contains(&"/run/user/1000/discord-ipc-0".to_string()));
        assert!(unix_paths.contains(&"/run/user/1000/app/com.discordapp.Discord/discord-ipc-0".to_string()));
        assert!(unix_paths.contains(&"/run/user/1000/snap.discord/discord-ipc-0".to_string()));
    }
}
