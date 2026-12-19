use super::*;
use crate::config::Installation;
use crate::lsb::{
    KnownServers, LSB_OP_CHANGE_PASSWORD, LSB_OP_CREATE_ACCOUNT, LSB_OP_LOGIN,
    LSB_RES_CHANGE_PASSWORD_SUCCESS, LSB_RES_CREATE_SUCCESS, LSB_RES_LOGIN_SUCCESS,
};
use crate::lsb_json::parse_auth_json;
use crystal_ipc::{GraphicsWrapper, HookLayer, Region};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn add_lsb_test_account(
    engine: &mut Engine,
    host: &str,
    auth_port: u16,
    data_port: u16,
    view_port: u16,
    tls: bool,
) -> String {
    if !engine.config.installations.iter().any(|i| i.id == "lsb-inst") {
        engine.config.installations.push(Installation {
            id: "lsb-inst".into(),
            name: "Private FFXI".into(),
            region: Region::Us,
            ffxi_dir: engine.data_dir.join("FFXI").to_string_lossy().into_owned(),
            pol_dir: engine.data_dir.join("POL").to_string_lossy().into_owned(),
            patch_locked: true,
            wrapper: GraphicsWrapper::Native,
            wine_prefix: None,
            proton_path: None,
        });
    }
    let inst_id = "lsb-inst".to_string();
    let acc_id = "lsb-acc-1".to_string();
    engine.dispatch(EngineAction::AddAccount(Box::new(AccountProfile {
        id: acc_id.clone(),
        name: "BahamutPriv".into(),
        pol_id: String::new(),
        install_id: inst_id,
        target: ServerTarget::LandSandBoat {
            name: "PrivateXI".into(),
            host: host.into(),
            auth_port,
            data_port,
            view_port,
            tls,
            hairpin: true,
            fingerprint_sha256: None,
        },
        hook: HookLayer::Vanilla,
        windower_profile: None,
        windower_path: None,
        ashita_ini: None,
        eco: EcoMode::Full,
        asset_pool: None,
        mute_in_background: false,
        auto_login_slot: Some(1),
        pre_sign_in: None,
        prevent_idle_priority: true,
        block_unfocused_pad: false,
        checked: true,
        portrait: None,
        virtual_config: VirtualGameConfig::default(),
        playtime_secs: 0,
        sessions_count: 0,
        last_played: None,
    })));
    acc_id
}

fn read_json_req(stream: &mut std::net::TcpStream) -> Vec<u8> {
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'}') {
            break;
        }
    }
    buf
}

#[test]
fn create_account_and_change_password_update_vault_and_fallback_in_privacy_mode() {
    let dir = TestDir::new("lsb-account-ops");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let auth_port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        // 1. Expect JSON CreateAccount (0x20) — or legacy binary probe followed by JSON upgrade
        let (mut s1, _) = listener.accept().unwrap();
        let mut first = [0u8; 1];
        s1.read_exact(&mut first).unwrap();
        let req1 = if first[0] != b'{' {
            let mut rest = [0u8; 32];
            s1.read_exact(&mut rest).unwrap();
            assert_eq!(rest[31], LSB_OP_CREATE_ACCOUNT);
            s1.write_all(b"{\"result\":5}").unwrap();
            drop(s1);
            let (mut s1_json, _) = listener.accept().unwrap();
            let raw = read_json_req(&mut s1_json);
            s1_json
                .write_all(format!("{{\"result\":{LSB_RES_CREATE_SUCCESS}}}").as_bytes())
                .unwrap();
            raw
        } else {
            let mut raw = vec![b'{'];
            raw.extend_from_slice(&read_json_req(&mut s1));
            s1.write_all(format!("{{\"result\":{LSB_RES_CREATE_SUCCESS}}}").as_bytes())
                .unwrap();
            raw
        };
        let req1_str = String::from_utf8(req1).unwrap();
        assert!(req1_str.contains(&format!("\"command\":{LSB_OP_CREATE_ACCOUNT}")));
        assert!(req1_str.contains("\"username\":\"kupohero\""));
        assert!(req1_str.contains("\"password\":\"InitialPass!1\""));

        // 2. Expect JSON ChangePassword (0x30) using vault fallback username + current_password
        let (mut s2, _) = listener.accept().unwrap();
        let raw2 = String::from_utf8(read_json_req(&mut s2)).unwrap();
        assert!(raw2.contains(&format!("\"command\":{LSB_OP_CHANGE_PASSWORD}")));
        assert!(raw2.contains("\"username\":\"kupohero\""));
        assert!(raw2.contains("\"password\":\"InitialPass!1\""));
        assert!(raw2.contains("\"new_password\":\"RotatedPass!2\""));
        s2.write_all(format!("{{\"result\":{LSB_RES_CHANGE_PASSWORD_SUCCESS}}}").as_bytes())
            .unwrap();
    });

    let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let acc_id = add_lsb_test_account(&mut engine, "127.0.0.1", auth_port, 54230, 54001, false);

    engine.dispatch(EngineAction::CreateLsbAccount {
        account_id: acc_id.clone(),
        username: "kupohero".into(),
        password: "InitialPass!1".into(),
    });
    assert!(engine.any_working());
    assert!(engine.snapshot().lsb_op_status.as_ref().unwrap().busy);

    let deadline = Instant::now() + Duration::from_secs(3);
    while engine.snapshot().lsb_op_status.as_ref().unwrap().busy && Instant::now() < deadline {
        let _ = engine.poll_events();
        thread::sleep(Duration::from_millis(10));
    }
    let st1 = engine.snapshot().lsb_op_status.unwrap();
    assert!(st1.ok, "CreateLsbAccount failed: {}", st1.message);
    let saved1 = engine.vault.get(&acc_id).expect("credentials saved to vault");
    assert_eq!(saved1.lsb_username, "kupohero");
    assert_eq!(saved1.lsb_password, "InitialPass!1");

    // Turn Privacy Mode ON and dispatch ChangeLsbPassword with empty/masked fields -> must fall back to vault!
    engine.dispatch(EngineAction::TogglePrivacy);
    engine.dispatch(EngineAction::ChangeLsbPassword {
        account_id: acc_id.clone(),
        username: String::new(),
        current_password: "••••••••".into(),
        new_password: "RotatedPass!2".into(),
    });
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while engine.snapshot().lsb_op_status.as_ref().unwrap().busy && Instant::now() < deadline2 {
        let _ = engine.poll_events();
        thread::sleep(Duration::from_millis(10));
    }
    let st2 = engine.snapshot().lsb_op_status.unwrap();
    assert!(st2.ok, "ChangeLsbPassword failed: {}", st2.message);
    let saved2 = engine.vault.get(&acc_id).unwrap();
    assert_eq!(saved2.lsb_username, "kupohero");
    assert_eq!(saved2.lsb_password, "RotatedPass!2");

    server.join().unwrap();
}

#[test]
fn tofu_fingerprint_populates_and_resets_cleanly_under_privacy_mode() {
    let dir = TestDir::new("lsb-tofu-privacy");
    let fp = "ab12c3d4e5f60718293a4b5c6d7e8f90ab12c3d4e5f60718293a4b5c6d7e8f90";
    let mut known = KnownServers::default();
    let _ = known.verify_tofu("play.private-xi.example", 54231, fp);
    known.save(dir.path()).unwrap();

    let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let acc_id = add_lsb_test_account(
        &mut engine,
        "play.private-xi.example",
        54231,
        54230,
        54001,
        true,
    );
    let unmasked_snap = engine.snapshot();
    assert!(!unmasked_snap.settings.privacy_mode);
    assert_eq!(unmasked_snap.accounts[0].lsb_cert_fingerprint.as_deref(), Some(fp));

    engine.logs.info(
        "lsb",
        format!(
            "Pinned PrivateXI cert {fp} ({}…{})",
            &fp[..6],
            &fp[fp.len() - 6..]
        ),
    );
    engine.dispatch(EngineAction::TogglePrivacy);

    let snap = engine.snapshot();
    assert!(snap.settings.privacy_mode);
    let view = &snap.accounts[0];
    assert_eq!(
        view.lsb_cert_fingerprint, None,
        "Privacy Mode must hide lsb_cert_fingerprint on AccountView"
    );
    assert!(
        !snap.logs.iter().any(|e| {
            e.message.contains(fp)
                || e.message.contains(&format!("{}…{}", &fp[..6], &fp[fp.len() - 6..]))
                || e.message.contains("PrivateXI")
        }),
        "Privacy Mode must scrub pinned cert fingerprints and LandSandBoat server names from logs"
    );
    if let ServerTarget::LandSandBoat { ref host, .. } = view.target {
        assert_eq!(host, "••••••••");
    } else {
        panic!("expected LandSandBoat target");
    }

    // Reset trust while Privacy Mode is ON -> resolves real host from config, removes pin, scrubs status!
    engine.dispatch(EngineAction::ResetLsbServerTrust {
        account_id: acc_id.clone(),
    });
    let after = engine.snapshot();
    assert_eq!(after.accounts[0].lsb_cert_fingerprint, None);
    let status = after.lsb_op_status.expect("reset trust sets op_status");
    assert!(status.ok && !status.busy);
    assert!(
        !status.message.contains("play.private-xi.example"),
        "Privacy Mode must scrub server hostname in lsb_op_status: {}",
        status.message
    );
    assert!(
        KnownServers::load_or_default(dir.path())
            .get_fingerprint("play.private-xi.example", 54231)
            .is_none()
    );
}

#[test]
fn nonblocking_private_launch_sends_totp_binds_proxy_and_supports_cancel() {
    let dir = TestDir::new("lsb-nonblocking-launch");

    // 1. Slow server to test non-blocking `"Authenticating…"` + immediate cancellation via ShutdownOne
    let slow_auth = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_port = slow_auth.local_addr().unwrap().port();
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let slow_srv = thread::spawn(move || {
        if let Ok((_sock, _)) = slow_auth.accept() {
            let _ = hold_rx.recv_timeout(Duration::from_millis(400));
        }
    });

    let mut engine = Engine::new(dir.path().to_path_buf(), PathBuf::from("nonexistent-pol.exe"));
    let idx = {
        let acc_id = add_lsb_test_account(&mut engine, "127.0.0.1", slow_port, 54230, 54001, false);
        assert_eq!(acc_id, "lsb-acc-1");
        0usize
    };
    engine.dispatch(EngineAction::SaveAccountCredentials {
        idx,
        creds: AccountCredentials {
            se_id: String::new(),
            se_password: String::new(),
            pol_password: String::new(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            lsb_username: "taru1".into(),
            lsb_password: "Secret!123".into(),
        },
    });

    engine.dispatch(EngineAction::LaunchOne(idx));
    let snap_working = engine.snapshot();
    assert_eq!(snap_working.accounts[idx].lamp, AccountLamp::Working);
    assert_eq!(snap_working.accounts[idx].status_text, "Authenticating…");

    engine.dispatch(EngineAction::ShutdownOne(idx));
    let snap_cancelled = engine.snapshot();
    assert_eq!(snap_cancelled.accounts[idx].lamp, AccountLamp::Ready);
    assert_eq!(snap_cancelled.accounts[idx].status_text, "Ready");
    let _ = hold_tx.send(());
    slow_srv.join().unwrap();

    // 2. Full auth (with automatic 6-digit TOTP) + data_port 0xFE bind before host spawn attempt
    let auth_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let auth_port = auth_listener.local_addr().unwrap().port();
    let data_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let data_port = data_listener.local_addr().unwrap().port();
    let (fe_tx, fe_rx) = mpsc::channel::<[u8; 28]>();

    let mock_srv = thread::spawn(move || {
        let (mut sa, _) = auth_listener.accept().unwrap();
        let raw = read_json_req(&mut sa);
        let req_txt = String::from_utf8(raw.clone()).unwrap();
        assert!(req_txt.contains(&format!("\"command\":{LSB_OP_LOGIN}")));
        assert!(req_txt.contains("\"username\":\"taru1\""));
        let parsed = parse_auth_json(&raw);
        let _ = parsed;
        // Verify 6-digit numeric OTP was generated from vaulted totp_secret
        let otp_pos = req_txt.find("\"otp\":\"").expect("otp key present") + 7;
        let otp_val = &req_txt[otp_pos..otp_pos + 6];
        assert!(otp_val.chars().all(|c| c.is_ascii_digit()), "expected 6-digit OTP, got {otp_val}");

        sa.write_all(
            format!(
                "{{\"result\":{LSB_RES_LOGIN_SUCCESS},\"account_id\":4096,\"session_hash\":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}}"
            )
            .as_bytes(),
        )
        .unwrap();

        let (mut sd, _) = data_listener.accept().unwrap();
        let mut fe = [0u8; 28];
        sd.read_exact(&mut fe).unwrap();
        fe_tx.send(fe).unwrap();
    });

    if let ServerTarget::LandSandBoat {
        auth_port: ref mut ap,
        data_port: ref mut dp,
        ..
    } = engine.config.accounts[idx].target
    {
        *ap = auth_port;
        *dp = data_port;
    }

    engine.dispatch(EngineAction::LaunchOne(idx));
    let deadline = Instant::now() + Duration::from_secs(3);
    while engine.snapshot().accounts[idx].status_text == "Authenticating…"
        && Instant::now() < deadline
    {
        let _ = engine.poll_events();
        thread::sleep(Duration::from_millis(10));
    }

    let fe = fe_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(fe[0], 0xFE);
    assert_eq!(&fe[12..28], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    // Because `nonexistent-pol.exe` does not exist, supervisor spawn transitions cleanly to Host error
    // and drops the proxy immediately without leaking sockets.
    assert_eq!(engine.snapshot().accounts[idx].lamp, AccountLamp::Error);
    assert_eq!(engine.snapshot().accounts[idx].status_text, "Host error");
    mock_srv.join().unwrap();
}
