use crate::types::{
    EcoMode, EcoPolicy, LaunchSpec, NativeFpsMode, ParkSpec, zeroize_string_in_place,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Active frame-pacing and render state reported live by `crystal-host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EcoRuntimeState {
    #[default]
    Full,
    ForegroundCap,
    EcoFps,
    ZeroGpuBlack,
    ZeroGpuPeek,
    HoverPeek,
    Ghost,
    CutsceneBoost,
    ZoneSafeCap,
    Passthrough,
}

impl EcoRuntimeState {
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::ForegroundCap => "Cap",
            Self::EcoFps => "Eco",
            Self::ZeroGpuBlack => "0-GPU",
            Self::ZeroGpuPeek => "Peek",
            Self::HoverPeek => "Hover",
            Self::Ghost => "Ghost",
            Self::CutsceneBoost => "CS",
            Self::ZoneSafeCap => "Zone",
            Self::Passthrough => "XIris",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// Live stage reported by `GameRuntime` inside `crystal-host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum RuntimeStage {
    Spawning,
    Parked,
    Authenticating,
    WaitingTotpWindow,
    SignedIn,
    HostingPol,
    LoadingGame,
    Lobby,
    Characters { slot: u8, total: u8 },
    Confirm,
    StillLoggedInRetry { attempt: u32 },
    InGame { zone: Option<String> },
    Disconnected,
    SigningOut,
    Exited { code: i32 },
}

impl RuntimeStage {
    pub fn label(&self) -> String {
        match self {
            Self::Spawning => "Starting".into(),
            Self::Parked => "Ready".into(),
            Self::Authenticating => "Signing in".into(),
            Self::WaitingTotpWindow => "Waiting for OTP window".into(),
            Self::SignedIn => "Signed in".into(),
            Self::HostingPol => "PlayOnline".into(),
            Self::LoadingGame => "Loading FFXI".into(),
            Self::Lobby => "Lobby".into(),
            Self::Characters { slot, .. } => format!("Character slot {slot}"),
            Self::Confirm => "Confirming".into(),
            Self::StillLoggedInRetry { attempt } => format!("Retrying ({attempt})"),
            Self::InGame { zone: Some(z) } => z.clone(),
            Self::InGame { zone: None } => "In game".into(),
            Self::Disconnected => "Disconnected".into(),
            Self::SigningOut => "Signing out".into(),
            Self::Exited { .. } => "Stopped".into(),
        }
    }
}

/// Periodic live metrics pushed from `crystal-host` to `crystal-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Telemetry {
    pub fps: f32,
    pub gpu_draw_skipped: bool,
    pub window_hidden: bool,
    pub focused: bool,
    pub frame_count: u64,
    /// Live visible non-minimized game window bounds `(x, y, width, height)` in virtual desktop pixels.
    #[serde(default)]
    pub window_rect: Option<(i32, i32, u32, u32)>,
    /// Live game window title reported via `GetWindowTextW` (e.g. character name set by Windower/Ashita).
    #[serde(default)]
    pub window_title: Option<String>,
    /// Actual GPU-presented redraws per second (e.g. `1.0` in 0-GPU Peek, `0.0` in Black/Ghost).
    #[serde(default)]
    pub draw_fps: f32,
    /// Smoothed process CPU utilization (`0.0..=100.0`, normalized by logical CPU cores).
    #[serde(default)]
    pub cpu_percent: f32,
    /// Resident working-set RAM in MiB.
    #[serde(default)]
    pub ram_mb: u32,
    /// Active frame-pacing state for compact UI badges.
    #[serde(default)]
    pub eco_state: EcoRuntimeState,
    /// True when `FFXiMain.dll` 3D scene-skip is active (vs. D3D8-only fallback).
    #[serde(default)]
    pub cpu_skip_active: bool,
    /// True when the game's audio session is currently muted in the background.
    #[serde(default)]
    pub audio_muted: bool,
    /// Measured live FFXI Class-0 asset pool size in MiB (`192`, `512`, `1024`, `64` on fallback, or `0` until initialized).
    #[serde(default)]
    pub asset_pool_mib: u16,
    /// True when the live Class-0 asset pool matched the requested target size and passed boundary-tag validation.
    #[serde(default)]
    pub asset_pool_verified: bool,
}

/// Commands sent from 64-bit `crystal` supervisor -> 32-bit `pol.exe` host.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HostCommand {
    /// Warm-spawn `pol.exe` and preload `polcore.dll` with zero credentials or network traffic.
    Park(Box<ParkSpec>),
    /// Authenticate (and launch FFXI unless `start_game_immediately == false`).
    Launch(Box<LaunchSpec>),
    /// Immediately launch FFXI on an already `SignedIn` host using refreshed runtime settings.
    StartGame(Box<LaunchSpec>),
    /// Spawn a sibling process directly inside this host's Windows/Wine session via `CreateProcessW`.
    SpawnSibling {
        request_id: u64,
        exe: String,
        args: Vec<String>,
        cwd: String,
        env: Vec<(String, String)>,
    },
    /// Read the signed-in host's retained PlayOnline friend/blocked catalog and own availability.
    ReadFriendRoster,
    /// Sign out of PlayOnline and exit an idle `SignedIn` or `Parked` host.
    SignOut,
    /// Update whether this host stays signed into PlayOnline after FFXI exits.
    SetKeepSignedIn { enabled: bool },
    SubmitOtp { code: String },
    /// Deliver fresh Square Enix credentials and TOTP after `HostEvent::ReadyForSqexAuth`.
    SubmitDeferredSqexAuth {
        se_id: String,
        se_password: String,
        otp: Option<String>,
    },
    SetEcoMode(EcoMode),
    /// Update frame-pacing, 0-GPU peek redraw, cutscene/zone caps, hover-peek, and RAM-trim policy live.
    SetEcoPolicy(EcoPolicy),
    /// Update native 60 FPS frame-rate divisor mode live without restarting the game.
    SetNativeFps { mode: NativeFpsMode },
    /// Trigger an immediate controller device re-enumeration / reconnect inside the host.
    ReconnectController,
    /// Update background audio session muting live without restarting the game.
    SetMuteInBackground { enabled: bool },
    /// Update unfocused controller input blocking live without restarting the game.
    SetBlockUnfocusedPad { enabled: bool },
    /// Authoritative OS/compositor focus override for environments (e.g. Linux Wayland under
    /// Wine/XWayland) where Win32 `GetForegroundWindow()` cannot observe native desktop windows.
    /// `Some(bool)` overrides focus; `None` restores pure Win32 focus detection.
    SetExternalFocus { focused: Option<bool> },
    FocusWindow,
    /// Capture current Win32 `WINDOWPLACEMENT` (and restore maximized state) before applying a layout.
    CaptureWindowPlacement,
    /// Undo the last layout move by restoring the previously captured Win32 `WINDOWPLACEMENT`.
    RestoreWindowPlacement,
    MoveWindow {
        x: i32,
        y: i32,
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
    },
    /// Resize the game window in physical pixels without changing its `(x, y)` origin (`SWP_NOMOVE`).
    /// Keeps Wine's `WM_NORMAL_HINTS` in sync with Wayland compositors without XWayland move unmaps.
    ResizeWindow {
        width: u32,
        height: u32,
    },
    SetPreventIdlePriority { prevent: bool },
    /// Suppress controller buttons consumed by a global launcher hotkey until physically released.
    ConsumePadButtons { mask: u32 },
    Shutdown,
    ForceTerminate,
}

impl HostCommand {
    /// Scrub any in-memory credentials or secret tokens held by this command in place
    /// using volatile zero writes.
    pub fn zeroize_secrets(&mut self) {
        match self {
            Self::Launch(spec) | Self::StartGame(spec) => {
                spec.zeroize_secrets();
            }
            Self::SpawnSibling { env, .. } => {
                for (_, val) in env.iter_mut() {
                    zeroize_string_in_place(val);
                }
                env.clear();
            }
            Self::SubmitOtp { code } => {
                zeroize_string_in_place(code);
            }
            Self::SubmitDeferredSqexAuth {
                se_id,
                se_password,
                otp,
            } => {
                zeroize_string_in_place(se_id);
                zeroize_string_in_place(se_password);
                if let Some(code) = otp {
                    zeroize_string_in_place(code);
                }
                *otp = None;
            }
            _ => {}
        }
    }
}

impl Drop for HostCommand {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl fmt::Debug for HostCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Park(spec) => f.debug_tuple("Park").field(spec).finish(),
            Self::Launch(spec) => f.debug_tuple("Launch").field(spec).finish(),
            Self::StartGame(spec) => f.debug_tuple("StartGame").field(spec).finish(),
            Self::SpawnSibling {
                request_id,
                exe,
                args,
                cwd,
                env,
            } => f
                .debug_struct("SpawnSibling")
                .field("request_id", request_id)
                .field("exe", exe)
                .field("args", args)
                .field("cwd", cwd)
                .field("env_count", &env.len())
                .finish(),
            Self::ReadFriendRoster => f.write_str("ReadFriendRoster"),
            Self::SignOut => f.write_str("SignOut"),
            Self::SetKeepSignedIn { enabled } => f
                .debug_struct("SetKeepSignedIn")
                .field("enabled", enabled)
                .finish(),
            Self::SubmitOtp { .. } => f.write_str("SubmitOtp([redacted])"),
            Self::SubmitDeferredSqexAuth { .. } => {
                f.write_str("SubmitDeferredSqexAuth([redacted])")
            }
            Self::SetEcoMode(mode) => f.debug_tuple("SetEcoMode").field(mode).finish(),
            Self::SetEcoPolicy(policy) => f.debug_tuple("SetEcoPolicy").field(policy).finish(),
            Self::SetNativeFps { mode } => f
                .debug_struct("SetNativeFps")
                .field("mode", mode)
                .finish(),
            Self::ReconnectController => f.write_str("ReconnectController"),
            Self::SetMuteInBackground { enabled } => f
                .debug_struct("SetMuteInBackground")
                .field("enabled", enabled)
                .finish(),
            Self::SetBlockUnfocusedPad { enabled } => f
                .debug_struct("SetBlockUnfocusedPad")
                .field("enabled", enabled)
                .finish(),
            Self::SetExternalFocus { focused } => f
                .debug_struct("SetExternalFocus")
                .field("focused", focused)
                .finish(),
            Self::FocusWindow => f.write_str("FocusWindow"),
            Self::CaptureWindowPlacement => f.write_str("CaptureWindowPlacement"),
            Self::RestoreWindowPlacement => f.write_str("RestoreWindowPlacement"),
            Self::MoveWindow {
                x,
                y,
                width,
                height,
            } => f
                .debug_struct("MoveWindow")
                .field("x", x)
                .field("y", y)
                .field("width", width)
                .field("height", height)
                .finish(),
            Self::ResizeWindow { width, height } => f
                .debug_struct("ResizeWindow")
                .field("width", width)
                .field("height", height)
                .finish(),
            Self::SetPreventIdlePriority { prevent } => f
                .debug_struct("SetPreventIdlePriority")
                .field("prevent", prevent)
                .finish(),
            Self::ConsumePadButtons { mask } => f
                .debug_struct("ConsumePadButtons")
                .field("mask", mask)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
            Self::ForceTerminate => f.write_str("ForceTerminate"),
        }
    }
}

/// A PlayOnline friend or blocked entry copied from the signed-in 32-bit `polcore.dll` catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    pub slot: u16,
    pub handle: String,
    pub blocked: bool,
    pub online: Option<bool>,
    pub application: Option<u16>,
}

/// Events sent from 32-bit `pol.exe` host -> 64-bit `crystal` supervisor.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evt", rename_all = "snake_case")]
pub enum HostEvent {
    Hello {
        #[serde(default)]
        supports_friend_roster: bool,
        /// True when this `pol.exe` host understands live `SetEcoPolicy` and `SetMuteInBackground`.
        #[serde(default)]
        supports_eco_policy: bool,
        pid: u32,
        wine_version: Option<String>,
        /// Ephemeral loopback port on `127.0.0.1` where this live `pol.exe` accepts authenticated
        /// Crystal Launcher reattachment if the UI closes and reopens while FFXI stays in game.
        #[serde(default)]
        reattach_port: Option<u16>,
        /// Distinct 256-bit hex token generated in-process by `pol.exe` exclusively for
        /// `reattach_port` (never passed via environment variables or inherited by child processes).
        #[serde(default)]
        reattach_token: Option<String>,
        /// Process creation timestamp (`GetProcessTimes` 64-bit `FILETIME` on Windows) used to
        /// prevent PID/port-reuse impersonation before reattaching.
        #[serde(default)]
        start_time: u64,
    },
    Stage(RuntimeStage),
    NeedOtp,
    /// Emitted when `PumpLogin` reaches state 27 with `RetailAuthSpec::defer_sqex_auth == true`
    /// and is paused waiting for `HostCommand::SubmitDeferredSqexAuth`.
    ReadyForSqexAuth,
    /// Result of a `HostCommand::SpawnSibling` request executed inside the host's session.
    SiblingSpawnResult {
        request_id: u64,
        ok: bool,
        pid: Option<u32>,
        error: Option<String>,
    },
    FriendRoster {
        entries: Option<Vec<RosterEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        own_status: Option<u8>,
    },
    Telemetry(Telemetry),
    Log {
        level: LogLevel,
        target: String,
        message: String,
    },
    CrashNotice {
        dump_path: Option<String>,
        summary: String,
    },
    FatalError {
        message: String,
    },
}

impl HostEvent {
    /// Scrub any sensitive token material (such as the 256-bit `reattach_token`) in place
    /// using volatile zero writes.
    pub fn zeroize_secrets(&mut self) {
        if let Self::Hello { reattach_token, .. } = self {
            if let Some(tok) = reattach_token {
                zeroize_string_in_place(tok);
            }
            *reattach_token = None;
        }
    }
}

impl Drop for HostEvent {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl fmt::Debug for HostEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                supports_friend_roster,
                supports_eco_policy,
                pid,
                wine_version,
                reattach_port,
                reattach_token,
                start_time,
            } => f
                .debug_struct("Hello")
                .field("supports_friend_roster", supports_friend_roster)
                .field("supports_eco_policy", supports_eco_policy)
                .field("pid", pid)
                .field("wine_version", wine_version)
                .field("reattach_port", reattach_port)
                .field(
                    "reattach_token",
                    &reattach_token.as_ref().map(|_| "[redacted]"),
                )
                .field("start_time", start_time)
                .finish(),
            Self::Stage(stage) => f.debug_tuple("Stage").field(stage).finish(),
            Self::NeedOtp => f.write_str("NeedOtp"),
            Self::ReadyForSqexAuth => f.write_str("ReadyForSqexAuth"),
            Self::SiblingSpawnResult {
                request_id,
                ok,
                pid,
                error,
            } => f
                .debug_struct("SiblingSpawnResult")
                .field("request_id", request_id)
                .field("ok", ok)
                .field("pid", pid)
                .field("error", error)
                .finish(),
            Self::FriendRoster {
                entries,
                own_status,
            } => f
                .debug_struct("FriendRoster")
                .field("entries", entries)
                .field("own_status", own_status)
                .finish(),
            Self::Telemetry(t) => f.debug_tuple("Telemetry").field(t).finish(),
            Self::Log {
                level,
                target,
                message,
            } => f
                .debug_struct("Log")
                .field("level", level)
                .field("target", target)
                .field("message", message)
                .finish(),
            Self::CrashNotice { dump_path, summary } => f
                .debug_struct("CrashNotice")
                .field("dump_path", dump_path)
                .field("summary", summary)
                .finish(),
            Self::FatalError { message } => f
                .debug_struct("FatalError")
                .field("message", message)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_types::{PrivateSessionSpec, ServerTarget};
    use crate::types::{
        AnisoMode, AssetPoolSize, GraphicsWrapper, HookLayer, RetailAuthSpec, VirtualGameConfig,
    };

    #[test]
    fn runtime_stage_waiting_totp_window_label_and_json() {
        let stage = RuntimeStage::WaitingTotpWindow;
        assert_eq!(stage.label(), "Waiting for OTP window");
        let json = serde_json::to_string(&stage).unwrap();
        assert_eq!(json, r#"{"stage":"waiting_totp_window"}"#);
        let decoded: RuntimeStage = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, stage);
    }

    #[test]
    fn host_command_zeroize_and_debug_redacts_secrets() {
        let mut deferred = HostCommand::SubmitDeferredSqexAuth {
            se_id: "hero_se".into(),
            se_password: "SuperSecretSqexPassword".into(),
            otp: Some("123456".into()),
        };
        let dbg = format!("{deferred:?}");
        assert!(!dbg.contains("SuperSecretSqexPassword"));
        assert!(!dbg.contains("123456"));
        assert!(!dbg.contains("hero_se"));

        deferred.zeroize_secrets();
        match &deferred {
            HostCommand::SubmitDeferredSqexAuth {
                se_id,
                se_password,
                otp,
            } => {
                assert!(se_id.is_empty());
                assert!(se_password.is_empty());
                assert!(otp.is_none());
            }
            _ => panic!("unexpected variant"),
        }

        let mut spawn = HostCommand::SpawnSibling {
            request_id: 7,
            exe: r"C:\POL\pol.exe".into(),
            args: vec![],
            cwd: r"C:\POL".into(),
            env: vec![("CRYSTAL_IPC_TOKEN".into(), "deadbeef_secret_token".into())],
        };
        let spawn_dbg = format!("{spawn:?}");
        assert!(!spawn_dbg.contains("deadbeef_secret_token"));
        spawn.zeroize_secrets();
        match &spawn {
            HostCommand::SpawnSibling { env, .. } => assert!(env.is_empty()),
            _ => panic!("unexpected variant"),
        }

        let base_spec = LaunchSpec {
            account_id: "acct-priv".into(),
            display_name: "PrivateHero".into(),
            target: ServerTarget::LandSandBoat {
                name: "LocalLSB".into(),
                host: "127.0.0.1".into(),
                auth_port: 54231,
                data_port: 54230,
                view_port: 54001,
                tls: true,
                hairpin: true,
                fingerprint_sha256: None,
            },
            hook: HookLayer::Vanilla,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: None,
            wrapper: GraphicsWrapper::DxvkD3d8,
            eco: EcoMode::Full,
            eco_policy: EcoPolicy::default(),
            asset_pool: AssetPoolSize::Stock,
            low_va_compat: false,
            native_fps: NativeFpsMode::Off,
            anisotropic_filtering: AnisoMode::Off,
            ultrawide_aspect: false,
            zero_dsp_mute: true,
            crash_minidumps: true,
            crash_dir: None,
            auto_login_slot: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            mute_in_background: false,
            start_game_immediately: true,
            keep_signed_in: false,
            virtual_config: VirtualGameConfig::default(),
            retail_auth: Some(RetailAuthSpec {
                pol_id: "ABCD1234".into(),
                pol_password: "PolSecretPassword".into(),
                se_id: "hero".into(),
                se_password: "SeSecretPassword".into(),
                initial_otp: Some("654321".into()),
                requires_otp: true,
                defer_sqex_auth: false,
            }),
            private_session: Some(PrivateSessionSpec {
                account_id: 42,
                session_hash: [187; 16],
                resolved_server_ip: [127, 0, 0, 1],
                local_view_port: 51234,
                hairpin: true,
                view_proxy_token: Some("fedcba9876543210fedcba9876543210".into()),
            }),
        };

        for mut cmd in [
            HostCommand::Launch(Box::new(base_spec.clone())),
            HostCommand::StartGame(Box::new(base_spec)),
        ] {
            let cmd_dbg = format!("{cmd:?}");
            assert!(cmd_dbg.contains("session_hash: \"<redacted>\""));
            assert!(!cmd_dbg.contains("187") && !cmd_dbg.contains("187, 187"));
            assert!(!cmd_dbg.contains("fedcba9876543210"));
            assert!(!cmd_dbg.contains("PolSecretPassword"));
            cmd.zeroize_secrets();
            match &cmd {
                HostCommand::Launch(spec) | HostCommand::StartGame(spec) => {
                    assert!(spec.retail_auth.as_ref().unwrap().pol_password.is_empty());
                    assert_eq!(
                        spec.private_session.as_ref().unwrap().session_hash,
                        [0u8; 16]
                    );
                    assert!(
                        spec.private_session
                            .as_ref()
                            .unwrap()
                            .view_proxy_token
                            .is_none()
                    );
                }
                _ => panic!("unexpected variant"),
            }
        }

        assert!(std::mem::needs_drop::<HostCommand>());
        assert!(std::mem::needs_drop::<HostEvent>());

        let mut hello = HostEvent::Hello {
            supports_friend_roster: true,
            supports_eco_policy: true,
            pid: 4242,
            wine_version: None,
            reattach_port: Some(55123),
            reattach_token: Some("cafebabe_super_secret_reattach_token".into()),
            start_time: 12345,
        };
        let hello_dbg = format!("{hello:?}");
        assert!(!hello_dbg.contains("cafebabe_super_secret_reattach_token"));
        assert!(hello_dbg.contains("[redacted]"));
        assert!(hello_dbg.contains("4242"));
        hello.zeroize_secrets();
        match &hello {
            HostEvent::Hello { reattach_token, .. } => assert!(reattach_token.is_none()),
            _ => panic!("unexpected variant"),
        }
    }
}
