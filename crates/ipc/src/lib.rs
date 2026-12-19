pub mod events;
pub mod private_types;
pub mod types;
pub mod wire;

pub use types::*;
pub use wire::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    #[test]
    fn token_hex_roundtrip() {
        let mut token = [0u8; 32];
        for (i, b) in token.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(3);
        }
        let hex = encode_token_hex(&token);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_token_hex(&hex).unwrap(), token);
        assert!(decode_token_hex("short").is_err());
    }

    #[test]
    fn loopback_handshake_and_frame_roundtrip() {
        let token = [0xABu8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            accept_server_handshake(&mut stream, &token).unwrap();
            let cmd: HostCommand = read_frame(&mut stream).unwrap().unwrap();
            assert_eq!(cmd, HostCommand::SetEcoMode(EcoMode::default_zero_gpu()));
            write_frame(
                &mut stream,
                &HostEvent::Hello {
                    supports_friend_roster: true,
                    supports_eco_policy: true,
                    pid: 4242,
                    wine_version: None,
                    reattach_port: Some(55123),
                    reattach_token: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
                    start_time: 133_700_000_000_000_000,
                },
            )
            .unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        write_client_handshake(&mut client, &token).unwrap();
        write_frame(
            &mut client,
            &HostCommand::SetEcoMode(EcoMode::default_zero_gpu()),
        )
        .unwrap();
        let evt: HostEvent = read_frame(&mut client).unwrap().unwrap();
        assert_eq!(
            evt,
            HostEvent::Hello {
                supports_friend_roster: true,
                supports_eco_policy: true,
                pid: 4242,
                wine_version: None,
                reattach_port: Some(55123),
                reattach_token: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
                start_time: 133_700_000_000_000_000,
            }
        );
        server.join().unwrap();
    }

    #[test]
    fn rejects_bad_token() {
        let expected = [0x11u8; 32];
        let wrong = [0x22u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(
                accept_server_handshake(&mut stream, &expected),
                Err(WireError::Unauthorized)
            ));
        });

        let mut client = TcpStream::connect(addr).unwrap();
        assert!(matches!(
            write_client_handshake(&mut client, &wrong),
            Err(WireError::Unauthorized)
        ));
        server.join().unwrap();
    }

    #[test]
    fn every_host_command_and_event_roundtrips_json() {
        let sample_park = ParkSpec {
            account_id: "acct-1".into(),
            display_name: "Main".into(),
            region: Region::Us,
            pol_dir: "C:\\POL".into(),
            ffxi_dir: "C:\\FFXI".into(),
        };
        let sample_launch = LaunchSpec {
            account_id: "acct-1".into(),
            display_name: "Main".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Ashita4,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: None,
            wrapper: GraphicsWrapper::DxvkD3d8,
            eco: EcoMode::default_ghost(),
            eco_policy: EcoPolicy::default(),
            asset_pool: AssetPoolSize::Gb1,
            low_va_compat: false,
            native_fps: NativeFpsMode::Fps60SafeCutscenes,
            anisotropic_filtering: AnisoMode::X16,
            ultrawide_aspect: true,
            zero_dsp_mute: true,
            crash_minidumps: true,
            crash_dir: Some(r"C:\Crystal\crashes".into()),
            auto_login_slot: Some(1),
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            mute_in_background: false,
            start_game_immediately: true,
            keep_signed_in: false,
            virtual_config: VirtualGameConfig::default(),
            retail_auth: None,
            private_session: None,
        };
        let mut sample_private_launch = sample_launch.clone();
        sample_private_launch.target = ServerTarget::LandSandBoat {
            name: "LocalLSB".into(),
            host: "127.0.0.1".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        };
        sample_private_launch.private_session = Some(PrivateSessionSpec {
            account_id: 1001,
            session_hash: [0x7E; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54111,
            hairpin: true,
            view_proxy_token: Some("0123456789abcdef0123456789abcdef".into()),
        });
        let cmds = vec![
            HostCommand::Park(Box::new(sample_park)),
            HostCommand::Launch(Box::new(sample_launch.clone())),
            HostCommand::Launch(Box::new(sample_private_launch)),
            HostCommand::StartGame(Box::new(sample_launch)),
            HostCommand::SpawnSibling {
                request_id: 42,
                exe: r"C:\POL\pol.exe".into(),
                args: vec!["--flag".into()],
                cwd: r"C:\POL".into(),
                env: vec![("CRYSTAL_IPC_ADDR".into(), "127.0.0.1:41234".into())],
            },
            HostCommand::ReadFriendRoster,
            HostCommand::SignOut,
            HostCommand::SetKeepSignedIn { enabled: true },
            HostCommand::SubmitOtp { code: "123456".into() },
            HostCommand::SubmitDeferredSqexAuth {
                se_id: "adventurer".into(),
                se_password: "SePassword".into(),
                otp: Some("654321".into()),
            },
            HostCommand::SubmitDeferredSqexAuth {
                se_id: "adventurer".into(),
                se_password: "SePassword".into(),
                otp: None,
            },
            HostCommand::SetEcoMode(EcoMode::Full),
            HostCommand::SetEcoMode(EcoMode::default_eco()),
            HostCommand::SetEcoMode(EcoMode::default_zero_gpu()),
            HostCommand::SetEcoMode(EcoMode::default_ghost()),
            HostCommand::SetEcoPolicy(EcoPolicy {
                foreground_fps_cap: Some(144),
                zero_gpu_peek_x10: 10,
                uncap_cutscenes: true,
                zone_fps_cap: Some(60),
                hover_to_peek: true,
                trim_ghost_memory: true,
            }),
            HostCommand::SetNativeFps {
                mode: NativeFpsMode::Off,
            },
            HostCommand::SetNativeFps {
                mode: NativeFpsMode::Fps30,
            },
            HostCommand::SetNativeFps {
                mode: NativeFpsMode::Fps60SafeCutscenes,
            },
            HostCommand::SetNativeFps {
                mode: NativeFpsMode::Fps60All,
            },
            HostCommand::ReconnectController,
            HostCommand::SetMuteInBackground { enabled: true },
            HostCommand::SetBlockUnfocusedPad { enabled: true },
            HostCommand::SetExternalFocus { focused: None },
            HostCommand::SetExternalFocus { focused: Some(false) },
            HostCommand::SetExternalFocus { focused: Some(true) },
            HostCommand::FocusWindow,
            HostCommand::CaptureWindowPlacement,
            HostCommand::RestoreWindowPlacement,
            HostCommand::MoveWindow {
                x: 100,
                y: 200,
                width: Some(1920),
                height: Some(1080),
            },
            HostCommand::ResizeWindow {
                width: 3840,
                height: 2160,
            },
            HostCommand::SetPreventIdlePriority { prevent: true },
            HostCommand::ConsumePadButtons { mask: 0x0300 },
            HostCommand::Shutdown,
            HostCommand::ForceTerminate,
        ];
        for cmd in cmds {
            let mut buf = Vec::new();
            write_frame(&mut buf, &cmd).unwrap_or_else(|e| panic!("encode failed for {cmd:?}: {e}"));
            let mut cur = std::io::Cursor::new(buf);
            let decoded: HostCommand = read_frame(&mut cur)
                .unwrap_or_else(|e| panic!("decode failed for {cmd:?}: {e}"))
                .unwrap();
            assert_eq!(decoded, cmd);
        }

        let events = vec![
            HostEvent::Hello {
                supports_friend_roster: true,
                supports_eco_policy: true,
                pid: 1234,
                wine_version: Some("10.0".into()),
                reattach_port: Some(45000),
                reattach_token: None,
                start_time: 99,
            },
            HostEvent::Stage(RuntimeStage::WaitingTotpWindow),
            HostEvent::Stage(RuntimeStage::InGame { zone: None }),
            HostEvent::Stage(RuntimeStage::Characters { slot: 1, total: 3 }),
            HostEvent::NeedOtp,
            HostEvent::ReadyForSqexAuth,
            HostEvent::SiblingSpawnResult {
                request_id: 42,
                ok: true,
                pid: Some(9001),
                error: None,
            },
            HostEvent::SiblingSpawnResult {
                request_id: 43,
                ok: false,
                pid: None,
                error: Some("CreateProcessW failed (2)".into()),
            },
            HostEvent::FriendRoster {
                entries: Some(vec![RosterEntry {
                    slot: 0,
                    handle: "Hero".into(),
                    blocked: false,
                    online: Some(true),
                    application: Some(1000),
                }]),
                own_status: Some(0),
            },
            HostEvent::Telemetry(Telemetry {
                fps: 12.0,
                gpu_draw_skipped: true,
                window_hidden: true,
                focused: false,
                frame_count: 99,
                window_rect: Some((0, 0, 1920, 1080)),
                window_title: Some("Kupofriend".into()),
                draw_fps: 1.0,
                cpu_percent: 1.4,
                ram_mb: 312,
                eco_state: EcoRuntimeState::ZeroGpuPeek,
                cpu_skip_active: true,
                audio_muted: true,
                asset_pool_mib: 1024,
                asset_pool_verified: true,
            }),
            HostEvent::Log {
                level: LogLevel::Info,
                target: "d3d8".into(),
                message: "ok".into(),
            },
            HostEvent::CrashNotice {
                dump_path: None,
                summary: "test".into(),
            },
            HostEvent::FatalError {
                message: "boom".into(),
            },
        ];
        for evt in events {
            let mut buf = Vec::new();
            write_frame(&mut buf, &evt).unwrap_or_else(|e| panic!("encode failed for {evt:?}: {e}"));
            let mut cur = std::io::Cursor::new(buf);
            let decoded: HostEvent = read_frame(&mut cur)
                .unwrap_or_else(|e| panic!("decode failed for {evt:?}: {e}"))
                .unwrap();
            assert_eq!(decoded, evt);
        }

        // Verify RetailAuthSpec debug output never leaks secrets
        let auth = RetailAuthSpec {
            pol_id: "XBDB1234".into(),
            pol_password: "SecretPolPassword".into(),
            se_id: "adventurer".into(),
            se_password: "SecretSePassword".into(),
            initial_otp: Some("999999".into()),
            requires_otp: true,
            defer_sqex_auth: true,
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("SecretPolPassword") && !dbg.contains("SecretSePassword") && !dbg.contains("999999"));

        // Verify PrivateSessionSpec debug output never leaks session_hash or view_proxy_token
        let priv_spec = PrivateSessionSpec {
            account_id: 500,
            session_hash: [241; 16],
            resolved_server_ip: [127, 0, 0, 1],
            local_view_port: 54222,
            hairpin: false,
            view_proxy_token: Some("abcdef0123456789abcdef0123456789".into()),
        };
        let priv_dbg = format!("{priv_spec:?}");
        assert!(
            priv_dbg.contains("<redacted>")
                && !priv_dbg.contains("241")
                && !priv_dbg.contains("abcdef0123456789")
        );
    }

    #[test]
    fn rogue_server_sending_ack_byte_cannot_impersonate_host_or_extract_token() {
        use std::io::{Read, Write};
        let secret = [0x5Au8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let rogue = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hello = [0u8; 37];
            sock.read_exact(&mut hello).unwrap();
            // Client must never transmit raw secret token in hello
            assert_ne!(&hello[5..37], &secret);
            // Rogue server sends bogus 64-byte challenge (or 0x01 bytes) hoping client trusts it
            sock.write_all(&[0x01u8; 64]).unwrap();
            sock.flush().unwrap();
            let mut resp = [0u8; 32];
            let _ = sock.read(&mut resp);
            assert_ne!(&resp, &secret);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        assert!(matches!(
            write_client_handshake(&mut client, &secret),
            Err(WireError::Unauthorized)
        ));
        rogue.join().unwrap();
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2_and_retail_auth_zeroizes() {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        // RFC 4231 Test Vector 2: 4-byte "Jefe" zero-padded to 32 bytes has the exact same
        // 64-byte HMAC key block, so digest must match the RFC vector verbatim.
        let mac1 = wire::hmac_sha256(&key, &[b"what do ya want ", b"for nothing?"]);
        let mac2 = wire::hmac_sha256(&key, &[b"what do ya want for nothing?"]);
        assert_eq!(mac1, mac2);
        assert_eq!(
            encode_token_hex(&mac1),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // FIPS 180-4 SHA-1 vector ("abc") and wire JSON compatibility for SetNativeFps.
        let mut sha1 = Sha1::new();
        sha1.update(b"abc");
        assert_eq!(sha1.finalize_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let fps_json = serde_json::to_string(&HostCommand::SetNativeFps {
            mode: NativeFpsMode::Fps60SafeCutscenes,
        })
        .unwrap();
        assert_eq!(
            fps_json,
            r#"{"cmd":"set_native_fps","mode":"fps60_safe_cutscenes"}"#
        );

        // Verify spare-capacity scrubbing when a secret string shrinks before zeroization.
        let mut secret = String::from("TopSecretPassword12345");
        secret.truncate(3);
        let cap = secret.capacity();
        zeroize_string_in_place(&mut secret);
        assert!(secret.is_empty());
        let raw = unsafe { std::slice::from_raw_parts(secret.as_ptr(), cap) };
        assert!(raw.iter().all(|&b| b == 0));

        let mut auth = RetailAuthSpec {
            pol_id: "ABCD1234".into(),
            pol_password: "PolSecretPassword".into(),
            se_id: "hero".into(),
            se_password: "SeSecretPassword".into(),
            initial_otp: Some("654321".into()),
            requires_otp: true,
            defer_sqex_auth: true,
        };
        auth.zeroize();
        assert!(auth.pol_id.is_empty());
        assert!(auth.pol_password.is_empty());
        assert!(auth.se_id.is_empty());
        assert!(auth.se_password.is_empty());
        assert!(auth.initial_otp.is_none());
        assert!(!auth.defer_sqex_auth);
    }

    #[test]
    fn eof_is_clean_only_between_frames() {
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        assert_eq!(read_frame::<_, HostCommand>(&mut empty).unwrap(), None);

        let mut partial_header = std::io::Cursor::new(vec![0x04, 0x00]);
        assert!(matches!(
            read_frame::<_, HostCommand>(&mut partial_header),
            Err(WireError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }
}
