use super::controls::build_profile_dropdown_options;
use super::draft::{
    format_totp_preview_code, pol_password_exceeds_limit, AccountSheetDraft, SheetField,
};
use super::private_controls::{format_tofu_fingerprint, resolve_lsb_op_for_account};
use crate::sanitize::{display_ashita_ini_name, display_profile_name};
use crate::widgets::format_input_display;
use crystal_core::{AccountLamp, AccountView, LsbOpStatus};
use crystal_ipc::{AssetPoolSize, EcoMode, HookLayer, Region, ServerTarget, Telemetry};
use std::collections::BTreeMap;

fn empty_draft() -> AccountSheetDraft {
    AccountSheetDraft::default()
}

#[core::prelude::v1::test]
fn draft_debug_redacts_secrets_and_scrub_clears_all_fields() {
    let mut draft = empty_draft();
    draft.account_id = "acc-1".into();
    draft.pol_id = "ABCD1234".into();
    draft.pol_password = "secret_pol_pass".into();
    draft.username = "se_account".into();
    draft.password = "secret_se_password".into();
    draft.totp_secret = "JBSWY3DPEHPK3PXP".into();
    draft.lsb_new_password = "new_lsb_password".into();
    draft.lsb_change_pw_open = true;
    draft.show_pol_id = true;
    draft.show_totp = true;
    draft.opened_in_privacy = true;
    let dbg = format!("{draft:?}");
    assert!(!dbg.contains("ABCD1234"));
    assert!(!dbg.contains("secret_pol_pass"));
    assert!(!dbg.contains("se_account"));
    assert!(!dbg.contains("secret_se_password"));
    assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
    assert!(!dbg.contains("new_lsb_password"));
    assert!(dbg.contains("[REDACTED]"));

    draft.scrub();
    assert!(draft.pol_password.is_empty() && draft.pol_password.capacity() == 0);
    assert!(draft.password.is_empty() && draft.password.capacity() == 0);
    assert!(draft.totp_secret.is_empty() && draft.totp_secret.capacity() == 0);
    assert!(draft.lsb_new_password.is_empty() && draft.lsb_new_password.capacity() == 0);
    assert!(!draft.lsb_change_pw_open);
    assert!(!draft.show_pol_id && !draft.show_totp && !draft.opened_in_privacy);
}

#[core::prelude::v1::test]
fn build_target_preserves_external_bootloader_and_custom_lsb_fields() {
    let bootloader = ServerTarget::ExternalBootloader {
        name: "CustomServer".into(),
        exe_path: r"C:\Games\CustomServer\loader.exe".into(),
        args: vec!["--user".into(), "hero".into()],
    };
    let mut draft_bl = empty_draft();
    draft_bl.orig_target = bootloader.clone();
    draft_bl.is_private = true;
    draft_bl.server_host = "CustomServer".into();
    assert_eq!(draft_bl.build_target(), bootloader);

    let custom_lsb = ServerTarget::LandSandBoat {
        name: "ExampleLSB".into(),
        host: "play.example.org".into(),
        auth_port: 54331,
        data_port: 54330,
        view_port: 54002,
        tls: false,
        hairpin: false,
        fingerprint_sha256: Some("aa".repeat(32)),
    };
    let mut draft_lsb = empty_draft();
    draft_lsb.orig_target = custom_lsb;
    draft_lsb.is_private = true;
    draft_lsb.server_host = "play.example.org:54331".into();
    draft_lsb.hairpin = true;
    assert_eq!(
        draft_lsb.build_target(),
        ServerTarget::LandSandBoat {
            name: "ExampleLSB".into(),
            host: "play.example.org".into(),
            auth_port: 54331,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: true,
            fingerprint_sha256: Some("aa".repeat(32)),
        }
    );

    // Changing host:port updates auth_port and drops the old host's TOFU fingerprint.
    draft_lsb.server_host = "new.server.org:55555".into();
    assert_eq!(
        draft_lsb.build_target(),
        ServerTarget::LandSandBoat {
            name: "new.server.org".into(),
            host: "new.server.org".into(),
            auth_port: 55555,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: true,
            fingerprint_sha256: None,
        }
    );
}

#[core::prelude::v1::test]
fn pol_password_length_guard_and_totp_preview_masking() {
    assert!(!pol_password_exceeds_limit(""));
    assert!(!pol_password_exceeds_limit("123456789012345"));
    assert!(pol_password_exceeds_limit("1234567890123456"));
    assert!(pol_password_exceeds_limit("パスワード123"));

    let (code, secs_left) = crystal_core::preview_totp(
        "otpauth://totp/SquareEnix:hero?secret=JBSWY3DPEHPK3PXP&issuer=SquareEnix",
    )
    .expect("valid otpauth URI should preview");
    assert_eq!(code.len(), 6);
    assert!((1..=30).contains(&secs_left));
    assert_eq!(format_totp_preview_code(&code, false), code);
    assert_eq!(format_totp_preview_code(&code, true), "••••••");
    assert!(crystal_core::preview_totp("not-a-valid-secret!!!").is_none());
}

fn sample_account(raw_name: &str, pol_id: &str, target: ServerTarget) -> AccountView {
    let is_private = target.is_private();
    AccountView {
        index: 0,
        id: "acc-1".into(),
        display_name: raw_name.into(),
        raw_name: raw_name.into(),
        pol_id: pol_id.into(),
        checked: true,
        selected: true,
        is_private,
        server_label: "Retail".into(),
        target,
        install_id: "retail-us".into(),
        hook: HookLayer::Windower4,
        windower_profile: None,
        ashita_ini: None,
        portrait: None,
        eco: EcoMode::Full,
        asset_pool: None,
        effective_asset_pool: AssetPoolSize::Stock,
        mute_in_background: false,
        auto_login_slot: None,
        pre_sign_in: None,
        effective_pre_sign_in: false,
        prevent_idle_priority: false,
        block_unfocused_pad: false,
        resolution: (1920, 1080),
        window_mode: 3,
        window_pos: None,
        window_size: None,
        sound_enabled: true,
        virtual_dwords: BTreeMap::new(),
        effective_dwords: BTreeMap::new(),
        overrides: crystal_core::AccountOverrideDiagnostics::default(),
        pad_flags: [false; 6],
        padsin: [0; 32],
        playtime_secs: 0,
        sessions_count: 0,
        last_played: None,
        session_elapsed_label: None,
        session_started_clock: None,
        has_saved_credentials: true,
        has_totp: true,
        lsb_cert_fingerprint: None,
        lamp: AccountLamp::Ready,
        status_text: "Ready".into(),
        shutting_down: false,
        pre_signing_in: false,
        needs_otp: false,
        telemetry: Telemetry::default(),
    }
}

#[core::prelude::v1::test]
fn privacy_mode_draft_leaves_masked_fields_blank_and_preserves_identity() {
    let retail_masked = sample_account(
        "Account 1",
        "••••••••",
        ServerTarget::Retail { region: Region::Us },
    );
    let mut draft = AccountSheetDraft::from_account(&retail_masked, true);
    assert!(draft.opened_in_privacy);
    assert!(draft.name.is_empty());
    assert!(draft.pol_id.is_empty());
    assert!(draft.server_host.is_empty());
    assert!(!draft.has_identity_edits(&retail_masked));
    assert!(draft.build_identity_update(&retail_masked, true).is_none());

    // Changing Region in Privacy Mode never sends masked placeholders.
    draft.region = Region::Eu;
    assert!(draft.has_identity_edits(&retail_masked));
    let upd = draft
        .build_identity_update(&retail_masked, true)
        .expect("region edit must build update");
    assert!(upd.name.is_empty());
    assert!(upd.pol_id.is_empty());
    assert_eq!(upd.target, ServerTarget::Retail { region: Region::Eu });

    // If privacy mode is toggled off while the sheet stays open, untouched fields keep real values.
    let retail_real = sample_account(
        "MainChar",
        "ABCD1234",
        ServerTarget::Retail { region: Region::Us },
    );
    let upd_unmasked = draft
        .build_identity_update(&retail_real, false)
        .expect("region edit after toggling privacy off must build update");
    assert_eq!(upd_unmasked.name, "MainChar");
    assert_eq!(upd_unmasked.pol_id, "ABCD1234");

    // LandSandBoat account opened in Privacy Mode never clobbers host with "••••••••" or "127.0.0.1".
    let lsb_masked = sample_account(
        "Account 2",
        "",
        ServerTarget::LandSandBoat {
            name: "Private Server".into(),
            host: "••••••••".into(),
            auth_port: 54331,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: false,
            fingerprint_sha256: None,
        },
    );
    let mut lsb_draft = AccountSheetDraft::from_account(&lsb_masked, true);
    assert!(lsb_draft.server_host.is_empty());
    assert!(!lsb_draft.has_identity_edits(&lsb_masked));
    assert!(lsb_draft.build_identity_update(&lsb_masked, true).is_none());

    lsb_draft.hairpin = true;
    assert!(lsb_draft.has_identity_edits(&lsb_masked));
    let lsb_upd = lsb_draft
        .build_identity_update(&lsb_masked, true)
        .expect("hairpin edit must build update");
    assert!(lsb_upd.name.is_empty());
    assert_eq!(
        lsb_upd.target,
        ServerTarget::LandSandBoat {
            name: String::new(),
            host: String::new(),
            auth_port: 54331,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: true,
            fingerprint_sha256: None,
        }
    );

    // Explicitly typing a new server host in Privacy Mode applies the new host and port.
    lsb_draft.server_host = "play.new.org:55555".into();
    let lsb_host_upd = lsb_draft
        .build_identity_update(&lsb_masked, true)
        .expect("explicit host edit must build update");
    assert_eq!(
        lsb_host_upd.target,
        ServerTarget::LandSandBoat {
            name: "play.new.org".into(),
            host: "play.new.org".into(),
            auth_port: 55555,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: true,
            fingerprint_sha256: None,
        }
    );
}

#[core::prelude::v1::test]
fn non_editing_access_preserves_clear_totp_and_confirm_clear_vault_until_actual_edit() {
    let mut draft = empty_draft();
    draft.active_field = Some(SheetField::TotpSecret);
    draft.clear_totp_requested = true;
    draft.confirm_clear_vault = true;

    // Accessing the active buffer (as happens on Shift/Ctrl/Alt/Arrow/Delete) must not mutate flags.
    assert!(draft.active_buf_mut().is_some());
    assert!(draft.clear_totp_requested);
    assert!(draft.confirm_clear_vault);

    // Only an actual text mutation clears the relevant confirmation flags.
    draft.on_active_field_edited();
    assert!(!draft.clear_totp_requested);
    assert!(!draft.confirm_clear_vault);

    // Editing a non-TOTP credential field clears `confirm_clear_vault` while preserving TOTP removal.
    draft.active_field = Some(SheetField::PolPassword);
    draft.clear_totp_requested = true;
    draft.confirm_clear_vault = true;
    assert!(draft.active_buf_mut().is_some());
    assert!(draft.confirm_clear_vault);
    draft.on_active_field_edited();
    assert!(draft.clear_totp_requested);
    assert!(!draft.confirm_clear_vault);

    // Editing Display Name preserves both credential flags.
    draft.active_field = Some(SheetField::Name);
    draft.clear_totp_requested = true;
    draft.confirm_clear_vault = true;
    draft.on_active_field_edited();
    assert!(draft.clear_totp_requested);
    assert!(draft.confirm_clear_vault);
}

#[core::prelude::v1::test]
fn tofu_fingerprint_truncation_and_op_status_account_matching() {
    let raw_sha256 = "AB12C300112233445566778899AABBCCDDEEFF001122334455667788999F01E2";
    assert_eq!(
        format_tofu_fingerprint(raw_sha256).as_deref(),
        Some("ab12c3…9f01e2")
    );
    let colon_sha256 = "AB:12:C3:44:55:66:77:88:99:AA:9F:01:E2";
    assert_eq!(
        format_tofu_fingerprint(colon_sha256).as_deref(),
        Some("ab12c3…9f01e2")
    );
    assert_eq!(format_tofu_fingerprint("a1b2c3").as_deref(), Some("a1b2c3"));
    assert!(format_tofu_fingerprint("   :::  ").is_none());

    let st = LsbOpStatus {
        account_id: "acc-1".into(),
        busy: false,
        ok: true,
        message: "Created account".into(),
    };
    assert_eq!(resolve_lsb_op_for_account(Some(&st), "acc-1"), Some(&st));
    assert!(resolve_lsb_op_for_account(Some(&st), "acc-2").is_none());
    assert!(resolve_lsb_op_for_account(Some(&st), "").is_none());
}

#[core::prelude::v1::test]
fn lsb_tls_toggle_and_credential_helpers_preserve_privacy_and_zeroize() {
    let lsb_masked = sample_account(
        "Account 2",
        "",
        ServerTarget::LandSandBoat {
            name: "Private Server".into(),
            host: "••••••••".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: false,
            fingerprint_sha256: None,
        },
    );
    let mut draft = AccountSheetDraft::from_account(&lsb_masked, true);
    assert!(draft.effective_tls());
    assert!(!draft.has_identity_edits(&lsb_masked));

    // Toggling TLS off in Privacy Mode updates `tls` without emitting `"••••••••"` for host/name.
    draft.tls_override = Some(false);
    assert!(!draft.effective_tls());
    assert!(draft.has_identity_edits(&lsb_masked));
    let upd = draft
        .build_identity_update(&lsb_masked, true)
        .expect("tls edit in privacy mode must build identity update");
    assert!(upd.name.is_empty());
    assert_eq!(
        upd.target,
        ServerTarget::LandSandBoat {
            name: String::new(),
            host: String::new(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: false,
            hairpin: false,
            fingerprint_sha256: None,
        }
    );

    // Untouched or bullet-masked username/password return empty strings for vault fallback.
    assert_eq!(draft.lsb_create_account_credentials(), (String::new(), String::new()));
    draft.username = "••••••••".into();
    draft.password = "••••••••••••".into();
    assert_eq!(draft.lsb_create_account_credentials(), (String::new(), String::new()));

    // Password-change helper rejects blank/masked new passwords and zeroizes drafts on submit.
    draft.lsb_change_pw_open = true;
    draft.active_field = Some(SheetField::LsbNewPassword);
    draft.lsb_new_password = "••••••••".into();
    assert!(draft.take_lsb_password_change().is_none());

    draft.username = "  hero  ".into();
    draft.password = "old_secret".into();
    draft.lsb_new_password = "new_secret_pw!".into();
    let taken = draft
        .take_lsb_password_change()
        .expect("valid new password must succeed");
    assert_eq!(
        taken,
        ("hero".to_string(), "old_secret".to_string(), "new_secret_pw!".to_string())
    );
    assert!(!draft.lsb_change_pw_open);
    assert_eq!(draft.active_field, None);
    assert!(draft.lsb_new_password.is_empty() && draft.lsb_new_password.capacity() == 0);
    assert!(draft.password.is_empty() && draft.password.capacity() == 0);
}

#[core::prelude::v1::test]
fn lsb_auth_port_resets_to_default_when_port_omitted_and_preserves_in_privacy_mode() {
    let custom_target = ServerTarget::LandSandBoat {
        name: "Alpha".into(),
        host: "play.alpha.org".into(),
        auth_port: 54331,
        data_port: 54330,
        view_port: 54002,
        tls: true,
        hairpin: false,
        fingerprint_sha256: Some("bb".repeat(32)),
    };
    let acc = sample_account("PrivateAcc", "", custom_target.clone());
    let mut draft = AccountSheetDraft::from_account(&acc, false);
    assert_eq!(draft.server_host, "play.alpha.org:54331");
    assert!(!draft.has_identity_edits(&acc));

    // Stripping `:54331` on the same host resets auth_port to default 54231.
    draft.server_host = "play.alpha.org".into();
    assert!(draft.has_identity_edits(&acc));
    assert_eq!(
        draft.build_target(),
        ServerTarget::LandSandBoat {
            name: "Alpha".into(),
            host: "play.alpha.org".into(),
            auth_port: 54231,
            data_port: 54330,
            view_port: 54002,
            tls: true,
            hairpin: false,
            fingerprint_sha256: Some("bb".repeat(32)),
        }
    );

    // Switching to another default-port server without explicit :port uses 54231.
    draft.server_host = "play.beta.org".into();
    assert_eq!(
        draft.build_target(),
        ServerTarget::LandSandBoat {
            name: "play.beta.org".into(),
            host: "play.beta.org".into(),
            auth_port: 54231,
            data_port: 54330,
            view_port: 54002,
            tls: true,
            hairpin: false,
            fingerprint_sha256: None,
        }
    );

    // In Privacy Mode, untouched blank host preserves custom auth_port 54331,
    // while explicitly entering a host without :port resets auth_port to 54231.
    let mut priv_draft = AccountSheetDraft::from_account(&acc, true);
    priv_draft.hairpin = true;
    assert_eq!(
        priv_draft.build_target(),
        ServerTarget::LandSandBoat {
            name: String::new(),
            host: String::new(),
            auth_port: 54331,
            data_port: 54330,
            view_port: 54002,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        }
    );
    priv_draft.server_host = "play.beta.org".into();
    assert_eq!(
        priv_draft.build_target(),
        ServerTarget::LandSandBoat {
            name: "play.beta.org".into(),
            host: "play.beta.org".into(),
            auth_port: 54231,
            data_port: 54330,
            view_port: 54002,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        }
    );
}

#[core::prelude::v1::test]
fn sheet_show_toggles_noop_in_privacy_and_gate_pol_pass_focus_on_saved_creds() {
    let mut draft = empty_draft();
    // Privacy mode suppresses Show toggles without mutating hidden state.
    assert!(!draft.toggle_show_pol_id(true));
    assert!(!draft.show_pol_id);
    assert!(!draft.toggle_show_totp(true));
    assert!(!draft.show_totp);
    assert_eq!(draft.handle_pol_pass_button(false, true), None);
    assert!(!draft.show_pol_pass);

    // With saved credentials and empty draft, button says "Change" and focuses even in privacy.
    assert_eq!(draft.handle_pol_pass_button(true, true), Some(true));
    assert!(!draft.show_pol_pass);
    assert_eq!(draft.handle_pol_pass_button(true, false), Some(true));
    assert!(!draft.show_pol_pass);

    // Without saved credentials, empty POL password button says "Show" and toggles visibility.
    assert_eq!(draft.handle_pol_pass_button(false, false), Some(false));
    assert!(draft.show_pol_pass);
    assert_eq!(draft.handle_pol_pass_button(false, false), Some(false));
    assert!(!draft.show_pol_pass);

    // Non-empty POL password still no-ops under Privacy Mode and toggles when unmasked.
    draft.pol_password = "secret".into();
    assert_eq!(draft.handle_pol_pass_button(true, true), None);
    assert!(!draft.show_pol_pass);
    assert_eq!(draft.handle_pol_pass_button(true, false), Some(false));
    assert!(draft.show_pol_pass);

    // Outside privacy mode, POL ID and TOTP toggles work normally.
    assert!(draft.toggle_show_pol_id(false));
    assert!(draft.show_pol_id);
    assert!(draft.toggle_show_totp(false));
    assert!(draft.show_totp);
}

#[core::prelude::v1::test]
fn sheet_privacy_mode_masks_focused_name_and_custom_profile_dropdown_labels() {
    // Focused Display Name remains bullet-masked when secret=true (Privacy Mode ON).
    assert_eq!(format_input_display("MainChar", "placeholder", true, true), "••••••••|");
    assert_eq!(format_input_display("MainChar", "placeholder", true, false), "••••••••");
    assert_eq!(format_input_display("MainChar", "placeholder", false, true), "MainChar|");

    // Windower profile dropdown keeps stock "Default" readable while masking custom names & missing current.
    let w_items = vec!["Default".to_string(), "SecretChar".to_string()];
    let w_masked = build_profile_dropdown_options(
        "Default (Windower's default profile)",
        &w_items,
        Some("DeletedAlt"),
        true,
        display_profile_name,
    );
    assert_eq!(
        w_masked,
        vec![
            (None, "Default (Windower's default profile)".to_string()),
            (Some("Default".to_string()), "Default".to_string()),
            (Some("SecretChar".to_string()), "Profile (hidden)".to_string()),
            (Some("DeletedAlt".to_string()), "Profile (hidden)".to_string()),
        ]
    );

    // Ashita boot config dropdown keeps stock INIs readable and masks custom server/char INIs.
    let a_items = vec![
        "default.ini".to_string(),
        "example-retail.ini".to_string(),
        "horizon-main.ini".to_string(),
    ];
    let a_masked = build_profile_dropdown_options(
        "Auto (default boot config)",
        &a_items,
        Some("custom-alt.ini"),
        true,
        display_ashita_ini_name,
    );
    assert_eq!(
        a_masked,
        vec![
            (None, "Auto (default boot config)".to_string()),
            (Some("default.ini".to_string()), "default.ini".to_string()),
            (
                Some("example-retail.ini".to_string()),
                "example-retail.ini".to_string(),
            ),
            (
                Some("horizon-main.ini".to_string()),
                "Custom config (hidden)".to_string(),
            ),
            (
                Some("custom-alt.ini".to_string()),
                "Custom config (hidden)".to_string(),
            ),
        ]
    );

    // Outside Privacy Mode, real labels are preserved.
    let a_plain = build_profile_dropdown_options(
        "Auto (default boot config)",
        &a_items,
        None,
        false,
        display_ashita_ini_name,
    );
    assert_eq!(a_plain[3], (Some("horizon-main.ini".to_string()), "horizon-main.ini".to_string()));
}
