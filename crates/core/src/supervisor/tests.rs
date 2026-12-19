use super::drive::{accept_and_drive, SessionDriveCtx};
#[cfg(not(target_os = "windows"))]
use super::process::canonical_prefix_key;
use super::*;
#[cfg(not(target_os = "windows"))]
use crystal_ipc::decode_token_hex;
use crystal_ipc::{
    accept_server_handshake, read_frame, write_client_handshake, write_frame,
    EcoMode, GraphicsWrapper, HookLayer, Region, ServerTarget, VirtualGameConfig,
};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

#[test]
fn spawns_real_32bit_host_and_completes_full_ipc_lifecycle() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let Some(host_exe) = [
        target_dir.join("i686-pc-windows-msvc/debug/pol.exe"),
        target_dir.join("i686-pc-windows-msvc/release/pol.exe"),
    ]
    .into_iter()
    .find(|p| p.exists()) else {
        // Only runs when 32-bit `pol.exe` has been built
        return;
    };

    let logs = LogRing::default();
    let (sup, rx) = Supervisor::new(host_exe, logs);
    let install = Installation {
        id: "test-lsb".into(),
        name: "Test LSB".into(),
        region: Region::Us,
        ffxi_dir: r"C:\Nonexistent\FFXI-DryRun".into(),
        pol_dir: r"C:\Nonexistent\POL-DryRun".into(),
        patch_locked: true,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: None,
        proton_path: None,
    };
    let spec = LaunchSpec {
        account_id: "e2e-1".into(),
        display_name: "E2EBox".into(),
        target: ServerTarget::LandSandBoat {
            name: "TestLSB".into(),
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
        eco_policy: crystal_ipc::EcoPolicy::default(),
        asset_pool: crystal_ipc::AssetPoolSize::Stock,
        low_va_compat: false,
        native_fps: crystal_ipc::NativeFpsMode::Off,
        anisotropic_filtering: crystal_ipc::AnisoMode::Off,
        ultrawide_aspect: false,
        zero_dsp_mute: true,
        crash_minidumps: true,
        crash_dir: None,
        auto_login_slot: Some(1),
        prevent_idle_priority: true,
        block_unfocused_pad: true,
        mute_in_background: false,
        virtual_config: VirtualGameConfig {
            ffxi_dir: install.ffxi_dir.clone(),
            pol_dir: install.pol_dir.clone(),
            ..Default::default()
        },
        retail_auth: None,
        private_session: None,
        start_game_immediately: true,
        keep_signed_in: false,
    };

    sup.launch(spec, &install).expect("launch 32-bit pol.exe");

    let mut got_hello = false;
    let mut got_regvirt_log = false;
    let mut got_hosting_pol = false;

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !(got_hello && got_regvirt_log && got_hosting_pol)
    {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
            match &ev.event {
                HostEvent::Hello { pid, .. } => {
                    assert!(*pid > 0);
                    got_hello = true;
                }
                HostEvent::Log { target, .. } if target == "regvirt" => {
                    got_regvirt_log = true;
                }
                HostEvent::Stage(RuntimeStage::HostingPol) => {
                    got_hosting_pol = true;
                }
                _ => {}
            }
        }
    }

    assert!(got_hello, "expected HostEvent::Hello from 32-bit pol.exe");
    assert!(got_regvirt_log, "expected regvirt log from 32-bit pol.exe");
    assert!(got_hosting_pol, "expected HostingPol stage from 32-bit pol.exe");

    sup.send("e2e-1", HostCommand::SetEcoMode(EcoMode::default_zero_gpu()))
        .expect("live eco update");
    sup.send("e2e-1", HostCommand::Shutdown)
        .expect("clean shutdown");

    let mut exited_clean = false;
    let shutdown_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < shutdown_deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200))
            && let HostEvent::Stage(RuntimeStage::Exited { code }) = &ev.event
        {
            assert_eq!(*code, 0);
            exited_clean = true;
            break;
        }
    }
    assert!(exited_clean, "expected clean exit code 0 from 32-bit pol.exe");
}

type MockDriveResult = Result<(bool, Option<i32>), crystal_ipc::WireError>;
type MockHostsMap = Arc<Mutex<HashMap<String, ActiveHost>>>;

fn run_mock_drive_session<F>(
    account_id: &str,
    session_id: u64,
    token: [u8; 32],
    peer_fn: F,
) -> (MockDriveResult, MockHostsMap)
where
    F: FnOnce(std::net::SocketAddr, [u8; 32], mpsc::Sender<Option<HostCommand>>) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (cmd_tx, cmd_rx) = mpsc::channel::<Option<HostCommand>>();
    let writer_close_tx = cmd_tx.clone();
    let (evt_tx, _evt_rx) = mpsc::channel::<SessionEvent>();
    let hosts = Arc::new(Mutex::new(HashMap::new()));
    #[cfg(not(target_os = "windows"))]
    let pending_siblings = Arc::new(Mutex::new(HashMap::new()));
    let detached = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(AtomicBool::new(false));
    let supports_sibling_spawn = Arc::new(AtomicBool::new(false));
    hosts.lock().unwrap().insert(
        account_id.into(),
        ActiveHost {
            session_id,
            cmd_tx: cmd_tx.clone(),
            detached: Arc::clone(&detached),
            connected: Arc::clone(&connected),
            supports_sibling_spawn: Arc::clone(&supports_sibling_spawn),
            token_hex: encode_token_hex(&token),
            prefix_key: None,
            wrapper: GraphicsWrapper::default(),
            #[cfg(not(target_os = "windows"))]
            used_ashita_cli: false,
            child_pid: None,
            exited: Arc::new((Mutex::new(false), Condvar::new())),
            lsb_proxy: None,
        },
    );
    let peer = thread::spawn(move || peer_fn(addr, token, cmd_tx));
    let logs = LogRing::default();
    let ctx = SessionDriveCtx {
        account_id,
        session_id,
        detached: &detached,
        connected: &connected,
        supports_sibling_spawn: &supports_sibling_spawn,
        hosts: &hosts,
        #[cfg(not(target_os = "windows"))]
        prefix_key: None,
        #[cfg(not(target_os = "windows"))]
        pending_siblings: &pending_siblings,
        evt_tx: &evt_tx,
        logs: &logs,
    };
    let result = accept_and_drive(listener, token, None, false, cmd_rx, writer_close_tx, &ctx);
    peer.join().unwrap();
    (result, hosts)
}

#[test]
fn host_self_exit_unblocks_writer_without_deadlock_or_reset_error() {
    let (result, hosts) = run_mock_drive_session("self-exit", 1, [0x42u8; 32], |addr, token, _| {
        let mut probe = TcpStream::connect(addr).unwrap();
        let _ = std::io::Write::write_all(&mut probe, b"NOPE");
        drop(probe);

        let mut client = TcpStream::connect(addr).unwrap();
        write_client_handshake(&mut client, &token).unwrap();
        write_frame(&mut client, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
        drop(client);
    });

    assert!(result.is_ok(), "clean self-exit must return Ok(()), got {result:?}");
    assert!(
        hosts.lock().unwrap().is_empty(),
        "active host entry must be cleared before writer_thread joins"
    );
}

#[test]
fn reattach_connects_to_live_host_listener_and_exchanges_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x7Au8; 32];
    let token_hex = encode_token_hex(&token);

    let fake_host = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        accept_server_handshake(&mut s, &token).unwrap();
        write_frame(
            &mut s,
            &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
        )
        .unwrap();
        let cmd: HostCommand = read_frame(&mut s).unwrap().unwrap();
        assert_eq!(cmd, HostCommand::FocusWindow);
        write_frame(&mut s, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
    });

    let (sup, rx) = Supervisor::new(PathBuf::from("unused"), LogRing::default());
    sup.reattach(ReattachTarget {
        account_id: "acct-1".into(),
        display_name: "Main",
        reattach_port: port,
        token_hex: &token_hex,
        expected_pid: 0,
        expected_start_time: 0,
        install: None,
        bootstrapped_with_ashita: false,
        host_wrapper: GraphicsWrapper::default(),
    })
    .expect("reattach to live listener");
    assert!(sup.has_host("acct-1"));

    let ev = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(ev.account_id, "acct-1");
    assert_eq!(ev.event, HostEvent::Stage(RuntimeStage::InGame { zone: None }));

    sup.send("acct-1", HostCommand::FocusWindow).unwrap();
    fake_host.join().unwrap();
}

#[test]
fn explicit_shutdown_without_exited_frame_maps_to_clean_exit_while_abrupt_eof_flags_crash() {
    let (res1, _) =
        run_mock_drive_session("explicit-stop", 1, [0x33u8; 32], |addr, token, cmd_tx| {
            let mut client = TcpStream::connect(addr).unwrap();
            write_client_handshake(&mut client, &token).unwrap();
            write_frame(&mut client, &HostEvent::Stage(RuntimeStage::HostingPol)).unwrap();
            let _ = cmd_tx.send(Some(HostCommand::Shutdown));
            let cmd: HostCommand = read_frame(&mut client).unwrap().unwrap();
            assert_eq!(cmd, HostCommand::Shutdown);
            drop(client);
        });
    let (clean_exit, reported_code) = res1.expect("explicit shutdown stream must end cleanly");
    assert!(clean_exit, "explicit Shutdown must mark clean_exit = true");
    assert_eq!(reported_code, None);

    let (res2, _) = run_mock_drive_session("abrupt-crash", 2, [0x44u8; 32], |addr, token, _| {
        let mut client = TcpStream::connect(addr).unwrap();
        write_client_handshake(&mut client, &token).unwrap();
        write_frame(
            &mut client,
            &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
        )
        .unwrap();
        drop(client);
    });
    let (clean_exit, reported_code) = res2.expect("EOF between frames returns Ok");
    assert!(
        !clean_exit,
        "unexpected EOF without Shutdown/Exited must leave clean_exit = false for crash recovery"
    );
    assert_eq!(reported_code, None);
}

#[cfg(not(target_os = "windows"))]
#[test]
fn canonical_prefix_key_isolates_distinct_prefixes_and_unifies_proton_pfx() {
    let inst_a_root = Installation {
        id: "a1".into(),
        name: "A1".into(),
        region: Region::Us,
        ffxi_dir: "/tmp/crystal-pfx-a/pfx/drive_c/FFXI".into(),
        pol_dir: "/tmp/crystal-pfx-a/pfx/drive_c/POL".into(),
        patch_locked: false,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: Some("/tmp/crystal-pfx-a".into()),
        proton_path: None,
    };
    let inst_a_pfx = Installation {
        wine_prefix: Some("/tmp/crystal-pfx-a/pfx".into()),
        ..inst_a_root.clone()
    };
    let inst_b = Installation {
        id: "b1".into(),
        wine_prefix: Some("/tmp/crystal-pfx-b".into()),
        ffxi_dir: "/tmp/crystal-pfx-b/drive_c/FFXI".into(),
        pol_dir: "/tmp/crystal-pfx-b/drive_c/POL".into(),
        ..inst_a_root.clone()
    };
    assert_eq!(
        canonical_prefix_key(&inst_a_root),
        canonical_prefix_key(&inst_a_pfx)
    );
    assert_ne!(
        canonical_prefix_key(&inst_a_root),
        canonical_prefix_key(&inst_b)
    );
}

#[cfg(not(target_os = "windows"))]
#[test]
fn linux_sibling_spawn_reuses_connected_anchor_and_handles_ashita_and_fallback() {
    let tmp = crate::util::TestDir::new("crystal-sup-sibling");
    let root = tmp.path();
    let pfx = root.join("pfx");
    let pol_host = root.join("pol.exe");
    let ashita_dir = pfx.join("drive_c/Ashita");
    std::fs::create_dir_all(&ashita_dir).unwrap();
    std::fs::write(&pol_host, b"MZ-POL").unwrap();
    std::fs::write(ashita_dir.join("Ashita.dll"), b"MZ-ASH").unwrap();
    std::fs::write(ashita_dir.join("Ashita-cli.exe"), b"MZ-CLI").unwrap();

    let install = Installation {
        id: "retail".into(),
        name: "Retail".into(),
        region: Region::Us,
        ffxi_dir: pfx.join("drive_c/FFXI").to_string_lossy().into_owned(),
        pol_dir: pfx.join("drive_c/POL").to_string_lossy().into_owned(),
        patch_locked: false,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: Some(pfx.to_string_lossy().into_owned()),
        proton_path: None,
    };

    let anchor_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let anchor_port = anchor_listener.local_addr().unwrap().port();
    let anchor_token = [0x91u8; 32];
    let anchor_token_hex = encode_token_hex(&anchor_token);

    let anchor_thread = thread::spawn(move || {
        let (mut s, _) = anchor_listener.accept().unwrap();
        accept_server_handshake(&mut s, &anchor_token).unwrap();
        write_frame(
            &mut s,
            &HostEvent::Hello {
                supports_friend_roster: true,
                supports_eco_policy: true,
                pid: 1000,
                wine_version: Some("10.0".into()),
                reattach_port: None,
                reattach_token: None,
                start_time: 1,
            },
        )
        .unwrap();

        let cmd: HostCommand = read_frame(&mut s).unwrap().unwrap();
        let (req_id, sib_addr, sib_token_hex) = match &cmd {
            HostCommand::SpawnSibling {
                request_id,
                exe,
                args,
                cwd,
                env,
            } => {
                assert_eq!(exe, r"C:\Ashita\Ashita-cli.exe");
                assert_eq!(args, &vec!["crystal-v2-sib-ash.ini".to_string()]);
                assert_eq!(cwd, r"C:\Ashita");
                assert!(env.iter().any(|(k, v)| k == runner::ENV_ASHITA_INJECTED && v == "1"));
                let addr = env
                    .iter()
                    .find(|(k, _)| k == crystal_ipc::ENV_IPC_ADDR)
                    .unwrap()
                    .1
                    .clone();
                let tok = env
                    .iter()
                    .find(|(k, _)| k == crystal_ipc::ENV_IPC_TOKEN)
                    .unwrap()
                    .1
                    .clone();
                (*request_id, addr, tok)
            }
            other => panic!("expected SpawnSibling, got {other:?}"),
        };

        let sib_thread = thread::spawn(move || {
            let mut sib_stream = TcpStream::connect(&sib_addr).unwrap();
            let tok = decode_token_hex(&sib_token_hex).unwrap();
            write_client_handshake(&mut sib_stream, &tok).unwrap();
            let launch_cmd: HostCommand = read_frame(&mut sib_stream).unwrap().unwrap();
            assert!(matches!(launch_cmd, HostCommand::Launch(_)));
            write_frame(
                &mut sib_stream,
                &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
            )
            .unwrap();
            write_frame(
                &mut sib_stream,
                &HostEvent::Stage(RuntimeStage::Exited { code: 0 }),
            )
            .unwrap();
        });

        write_frame(
            &mut s,
            &HostEvent::SiblingSpawnResult {
                request_id: req_id,
                ok: true,
                pid: Some(2002),
                error: None,
            },
        )
        .unwrap();
        sib_thread.join().unwrap();

        let cmd2: HostCommand = read_frame(&mut s).unwrap().unwrap();
        let req_id2 = match &cmd2 {
            HostCommand::SpawnSibling { request_id, .. } => *request_id,
            other => panic!("expected 2nd SpawnSibling, got {other:?}"),
        };
        write_frame(
            &mut s,
            &HostEvent::SiblingSpawnResult {
                request_id: req_id2,
                ok: false,
                pid: None,
                error: Some("sibling spawn unavailable".into()),
            },
        )
        .unwrap();

        write_frame(&mut s, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
    });

    let (sup, rx) = Supervisor::new(pol_host.clone(), LogRing::default());
    sup.reattach(ReattachTarget {
        account_id: "anchor-1".into(),
        display_name: "Anchor",
        reattach_port: anchor_port,
        token_hex: &anchor_token_hex,
        expected_pid: 0,
        expected_start_time: 0,
        install: Some(&install),
        bootstrapped_with_ashita: false,
        host_wrapper: install.wrapper,
    })
    .unwrap();

    let hello = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(hello.event, HostEvent::Hello { .. }));
    assert!(sup.has_connected_anchor_in_prefix(&install));

    let spec = LaunchSpec {
        account_id: "sib-ash".into(),
        display_name: "Sibling Ashita".into(),
        target: ServerTarget::Retail { region: Region::Us },
        hook: HookLayer::Ashita4,
        hook_dll_path: Some(ashita_dir.join("Ashita.dll").to_string_lossy().into_owned()),
        windower_profile: None,
        ashita_ini: None,
        wrapper: GraphicsWrapper::DxvkD3d8,
        eco: EcoMode::Full,
        eco_policy: crystal_ipc::EcoPolicy::default(),
        asset_pool: crystal_ipc::AssetPoolSize::Stock,
        low_va_compat: false,
        native_fps: crystal_ipc::NativeFpsMode::Off,
        anisotropic_filtering: crystal_ipc::AnisoMode::Off,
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
        retail_auth: None,
        private_session: None,
    };
    let used_ashita = sup.launch(spec, &install).expect("sibling launch succeeds");
    assert!(used_ashita);

    let mut saw_in_game = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_in_game {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200))
            && ev.account_id == "sib-ash"
            && matches!(ev.event, HostEvent::Stage(RuntimeStage::InGame { .. }))
        {
            saw_in_game = true;
        }
    }
    assert!(saw_in_game, "expected sibling host to connect and reach InGame");

    let plan = runner::plan_linux_sibling_park(&pol_host, &install, "127.0.0.1:9", "00").unwrap();
    let res = sup.try_spawn_via_sibling_anchor(
        &canonical_prefix_key(&install),
        install.wrapper,
        false,
        plan,
    );
    assert!(matches!(res, SiblingSpawnAttempt::Declined));
    assert!(
        !sup.has_connected_anchor_in_prefix(&install),
        "unavailable anchor must be marked ineligible for subsequent sibling spawns"
    );

    anchor_thread.join().unwrap();
}

#[test]
fn supervisor_send_delivers_force_terminate_after_shutdown_and_errors_after_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x5Au8; 32];
    let token_hex = encode_token_hex(&token);

    let fake_host = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        accept_server_handshake(&mut s, &token).unwrap();
        write_frame(
            &mut s,
            &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
        )
        .unwrap();
        let first: HostCommand = read_frame(&mut s).unwrap().unwrap();
        assert_eq!(first, HostCommand::Shutdown);
        let second: HostCommand = read_frame(&mut s).unwrap().unwrap();
        assert_eq!(second, HostCommand::ForceTerminate);
        write_frame(&mut s, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
    });

    let (sup, rx) = Supervisor::new(PathBuf::from("unused"), LogRing::default());
    sup.reattach(ReattachTarget {
        account_id: "hung-1".into(),
        display_name: "Hung",
        reattach_port: port,
        token_hex: &token_hex,
        expected_pid: 0,
        expected_start_time: 0,
        install: None,
        bootstrapped_with_ashita: false,
        host_wrapper: GraphicsWrapper::default(),
    })
    .expect("reattach succeeds");

    #[cfg(not(windows))]
    {
        let guard = sup.hosts.lock().unwrap();
        assert_eq!(guard["hung-1"].child_pid, None);
    }

    let _ = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    sup.send("hung-1", HostCommand::Shutdown)
        .expect("Shutdown sends cleanly");
    sup.send("hung-1", HostCommand::ForceTerminate)
        .expect("ForceTerminate after Shutdown must still reach writer_thread");

    fake_host.join().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while sup.send("hung-1", HostCommand::FocusWindow).is_ok() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        sup.send("hung-1", HostCommand::FocusWindow).is_err(),
        "Supervisor::send must return Err once writer/session closes"
    );
}

#[cfg(not(windows))]
#[test]
fn linux_reattach_does_not_store_win32_pid_in_child_pid() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = [0x6Bu8; 32];
    let token_hex = encode_token_hex(&token);

    let fake_host = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        accept_server_handshake(&mut s, &token).unwrap();
        let _ = read_frame::<_, HostCommand>(&mut s);
    });

    let (sup, _rx) = Supervisor::new(PathBuf::from("unused"), LogRing::default());
    sup.reattach(ReattachTarget {
        account_id: "wine-1".into(),
        display_name: "WineBox",
        reattach_port: port,
        token_hex: &token_hex,
        expected_pid: 12345,
        expected_start_time: 99,
        install: None,
        bootstrapped_with_ashita: true,
        host_wrapper: GraphicsWrapper::XIris,
    })
    .expect("reattach succeeds");
    {
        let guard = sup.hosts.lock().unwrap();
        assert_eq!(
            guard["wine-1"].child_pid, None,
            "Win32 PID from Wine must never be stored as Linux child_pid"
        );
        assert_eq!(guard["wine-1"].wrapper, GraphicsWrapper::XIris);
        assert!(guard["wine-1"].used_ashita_cli);
    }
    let _ = sup.stop_and_wait_many(
        &["wine-1".into()],
        || HostCommand::SignOut,
        Duration::from_millis(400),
    );
    fake_host.join().unwrap();
}

#[test]
fn attached_lsb_proxy_shuts_down_cleanly_when_host_stops() {
    let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let data_port = data_listener.local_addr().unwrap().port();
    let view_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let view_port = view_listener.local_addr().unwrap().port();
    let mock_data = thread::spawn(move || {
        let (mut s, _) = data_listener.accept().unwrap();
        let mut fe = [0u8; 28];
        s.read_exact(&mut fe).unwrap();
        assert_eq!(fe[0], 0xFE);
    });

    let proxy = crate::lsb_proxy::LsbLobbyProxy::start(crate::lsb_proxy::LsbProxyConfig {
        host: "127.0.0.1".into(),
        resolved_ipv4: std::net::Ipv4Addr::LOCALHOST,
        data_port,
        view_port,
        tls: false,
        hairpin: true,
        account_id: 77,
        session_hash: [0x5Cu8; 16],
        expected_cert_sha256: None,
    })
    .unwrap();
    let local_view_port = proxy.local_view_port();
    mock_data.join().unwrap();

    let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    let token = [0x19u8; 32];
    let token_hex = encode_token_hex(&token);
    let fake_host = thread::spawn(move || {
        let (mut s, _) = host_listener.accept().unwrap();
        accept_server_handshake(&mut s, &token).unwrap();
        let _ = read_frame::<_, HostCommand>(&mut s);
        write_frame(&mut s, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
    });

    let (sup, _rx) = Supervisor::new(PathBuf::from("unused"), LogRing::default());
    sup.reattach(ReattachTarget {
        account_id: "lsb-1".into(),
        display_name: "LsbBox",
        reattach_port: host_port,
        token_hex: &token_hex,
        expected_pid: 0,
        expected_start_time: 0,
        install: None,
        bootstrapped_with_ashita: false,
        host_wrapper: GraphicsWrapper::default(),
    })
    .unwrap();
    sup.hosts
        .lock()
        .unwrap()
        .get_mut("lsb-1")
        .unwrap()
        .lsb_proxy = Some(proxy);
    assert_eq!(
        sup.stop_and_wait_many(
            &["lsb-1".into()],
            || HostCommand::SignOut,
            Duration::from_millis(500),
        ),
        1
    );
    fake_host.join().unwrap();

    assert!(
        TcpStream::connect(("127.0.0.1", local_view_port)).is_err(),
        "local_view_port listener must close once ActiveHost stops"
    );
    drop(view_listener);
}

#[test]
fn crash_notice_prevents_late_exit_zero_override_unless_explicit_shutdown_sent() {
    // 1. Live crash followed by watchdog `Exited { code: 0 }` WITHOUT explicit shutdown
    //    must preserve `reported_exit_code = Some(-1)` and `clean_exit = false`.
    let (res_crash, _) = run_mock_drive_session("live-crash", 10, [0x91u8; 32], |addr, token, _| {
        let mut client = TcpStream::connect(addr).unwrap();
        write_client_handshake(&mut client, &token).unwrap();
        write_frame(
            &mut client,
            &HostEvent::CrashNotice {
                summary: "AV in LuaCore.dll".into(),
                dump_path: None,
            },
        )
        .unwrap();
        write_frame(&mut client, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
        drop(client);
    });
    assert_eq!(res_crash.unwrap(), (false, Some(-1)));

    // 2. Crash during explicit shutdown (`HostCommand::Shutdown` sent) allows `Exited { code: 0 }`
    //    to report clean exit `(true, Some(0))`.
    let (res_shut, _) =
        run_mock_drive_session("shutdown-crash", 11, [0x92u8; 32], |addr, token, cmd_tx| {
            let mut client = TcpStream::connect(addr).unwrap();
            write_client_handshake(&mut client, &token).unwrap();
            let _ = cmd_tx.send(Some(HostCommand::Shutdown));
            let _ = read_frame::<_, HostCommand>(&mut client);
            write_frame(
                &mut client,
                &HostEvent::CrashNotice {
                    summary: "teardown AV".into(),
                    dump_path: None,
                },
            )
            .unwrap();
            write_frame(&mut client, &HostEvent::Stage(RuntimeStage::Exited { code: 0 })).unwrap();
            drop(client);
        });
    assert_eq!(res_shut.unwrap(), (true, Some(0)));
}

#[test]
fn p1_15_and_p2_host_image_basename_and_hello_pid_update() {
    use super::drive::update_host_child_pid_from_hello;
    use super::process::is_pol_host_image_basename;

    assert!(is_pol_host_image_basename("pol.exe"));
    assert!(is_pol_host_image_basename("POL.EXE"));
    assert!(is_pol_host_image_basename(".crystal-inuse-pol-173456.exe"));
    assert!(is_pol_host_image_basename(".CRYSTAL-INUSE-POL-99.EXE"));
    assert!(!is_pol_host_image_basename("notepad.exe"));
    assert!(!is_pol_host_image_basename(".crystal-inuse-pol-173456.dll"));
    assert!(!is_pol_host_image_basename("pol.exe.bak"));

    let hosts: MockHostsMap = Arc::new(Mutex::new(HashMap::new()));
    let (cmd_tx, _cmd_rx) = mpsc::channel();
    hosts.lock().unwrap().insert(
        "ashita-1".into(),
        ActiveHost {
            session_id: 42,
            cmd_tx,
            detached: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(true)),
            supports_sibling_spawn: Arc::new(AtomicBool::new(true)),
            token_hex: String::new(),
            prefix_key: None,
            wrapper: GraphicsWrapper::Native,
            #[cfg(not(target_os = "windows"))]
            used_ashita_cli: true,
            child_pid: None,
            exited: Arc::new((Mutex::new(false), Condvar::new())),
            lsb_proxy: None,
        },
    );
    // Mismatched session_id or pid == 0 are ignored.
    update_host_child_pid_from_hello(&hosts, "ashita-1", 99, 5555);
    assert_eq!(hosts.lock().unwrap()["ashita-1"].child_pid, None);
    update_host_child_pid_from_hello(&hosts, "ashita-1", 42, 0);
    assert_eq!(hosts.lock().unwrap()["ashita-1"].child_pid, None);
    // Matching session_id updates ActiveHost.child_pid to real pol.exe PID.
    update_host_child_pid_from_hello(&hosts, "ashita-1", 42, 8888);
    assert_eq!(hosts.lock().unwrap()["ashita-1"].child_pid, Some(8888));
}

#[cfg(not(target_os = "windows"))]
#[test]
fn p0_1_has_remaining_prefix_sibling_guards_shared_linux_prefix_from_wrapper_kill() {
    let mut hosts = HashMap::new();
    let make_host = |pfx: PathBuf| {
        let (cmd_tx, _cmd_rx) = mpsc::channel();
        ActiveHost {
            session_id: 1,
            cmd_tx,
            detached: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(true)),
            supports_sibling_spawn: Arc::new(AtomicBool::new(true)),
            token_hex: String::new(),
            prefix_key: Some(pfx),
            wrapper: GraphicsWrapper::DxvkD3d8,
            used_ashita_cli: false,
            child_pid: Some(12345),
            exited: Arc::new((Mutex::new(false), Condvar::new())),
            lsb_proxy: None,
        }
    };
    let pfx_a = PathBuf::from("/tmp/prefix-a");
    let pfx_b = PathBuf::from("/tmp/prefix-b");
    hosts.insert("box-1".into(), make_host(pfx_a.clone()));
    hosts.insert("box-2".into(), make_host(pfx_a.clone()));
    hosts.insert("box-3".into(), make_host(pfx_b.clone()));

    assert!(has_remaining_prefix_sibling(&hosts, Some(&pfx_a), Some("box-1")));
    assert!(!has_remaining_prefix_sibling(&hosts, Some(&pfx_b), Some("box-3")));
    hosts.remove("box-2");
    assert!(!has_remaining_prefix_sibling(&hosts, Some(&pfx_a), Some("box-1")));
    assert!(has_remaining_prefix_sibling(&hosts, Some(&pfx_a), None));
}
