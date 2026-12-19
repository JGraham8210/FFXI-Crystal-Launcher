use super::*;

#[core::prelude::v1::test]
fn resolution_conflict_prioritizes_saved_window_size_over_windower() {
    let mut diag = AccountOverrideDiagnostics {
        windower_overrides_res: Some((1280, 720, "Main".into())),
        saved_window_size_override: Some((1600, 900)),
        ..Default::default()
    };
    let (msg, sync_btn) = resolution_conflict_badge(&diag, false).expect("conflict");
    assert!(msg.contains("1600×900"));
    assert!(msg.contains("Start at saved size"));
    assert!(!sync_btn);

    diag.saved_window_size_override = None;
    let (msg2, sync_btn2) = resolution_conflict_badge(&diag, false).expect("windower conflict");
    assert!(msg2.contains("Main"));
    assert!(msg2.contains("1280×720"));
    assert!(sync_btn2);
}

#[core::prelude::v1::test]
fn windower_mode_menu_scale_dgvoodoo_and_fg_clamp_helpers_format_cleanly() {
    let diag = AccountOverrideDiagnostics {
        windower_overrides_mode: Some(("Windowed".into(), "Alt".into())),
        windower_controls_menu_scale: Some((1.5, "Alt".into())),
        dgvoodoo_forced_resolution: Some("2560x1440".into()),
        ..Default::default()
    };
    assert_eq!(
        window_mode_conflict_badge(&diag, false).as_deref(),
        Some("Overridden by Windower profile 'Alt' (Windowed)")
    );
    assert_eq!(
        menu_scale_conflict_badge(&diag, false).as_deref(),
        Some("Controlled by Windower UI Scale (1.5x in 'Alt') — 0037/0038 ignored")
    );
    assert_eq!(
        dgvoodoo_res_conflict_badge(&diag).as_deref(),
        Some("Internal render forced by dgVoodoo.conf (2560x1440)")
    );

    assert_eq!(
        fg_cap_clamp_label(NativeFpsMode::Fps30, Some(60)),
        Some("Capped at ~30 FPS by FFXI Game Tick")
    );
    assert_eq!(fg_cap_clamp_label(NativeFpsMode::Fps30, Some(30)), None);
    assert_eq!(
        fg_cap_clamp_label(NativeFpsMode::Fps60SafeCutscenes, Some(144)),
        Some("Capped at ~60 FPS by FFXI Game Tick")
    );
    assert_eq!(
        fg_cap_clamp_label(NativeFpsMode::Fps60All, Some(60)),
        None
    );
    assert_eq!(fg_cap_clamp_label(NativeFpsMode::Off, Some(240)), None);
}

#[core::prelude::v1::test]
fn conflict_badges_mask_custom_windower_profiles_in_privacy_mode_and_keep_default() {
    let custom = AccountOverrideDiagnostics {
        windower_overrides_res: Some((1920, 1080, "SecretChar".into())),
        windower_overrides_mode: Some(("Windowed".into(), "SecretChar".into())),
        windower_controls_menu_scale: Some((1.5, "SecretChar".into())),
        ..Default::default()
    };
    assert_eq!(
        resolution_conflict_badge(&custom, true),
        Some((
            "Overridden by Windower profile 'Profile (hidden)' (1920×1080)".into(),
            true,
        ))
    );
    assert_eq!(
        window_mode_conflict_badge(&custom, true).as_deref(),
        Some("Overridden by Windower profile 'Profile (hidden)' (Windowed)")
    );
    assert_eq!(
        menu_scale_conflict_badge(&custom, true).as_deref(),
        Some("Controlled by Windower UI Scale (1.5x in 'Profile (hidden)') — 0037/0038 ignored")
    );

    let stock = AccountOverrideDiagnostics {
        windower_overrides_res: Some((1920, 1080, "Default".into())),
        windower_overrides_mode: Some(("Borderless".into(), "Default".into())),
        windower_controls_menu_scale: Some((1.25, "Default".into())),
        ..Default::default()
    };
    assert_eq!(
        resolution_conflict_badge(&stock, true),
        Some((
            "Overridden by Windower profile 'Default' (1920×1080)".into(),
            true,
        ))
    );
    assert_eq!(
        window_mode_conflict_badge(&stock, true).as_deref(),
        Some("Overridden by Windower profile 'Default' (Borderless)")
    );
    assert_eq!(
        menu_scale_conflict_badge(&stock, true).as_deref(),
        Some("Controlled by Windower UI Scale (1.2x in 'Default') — 0037/0038 ignored")
    );
}

fn dummy_account() -> AccountView {
    AccountView {
        index: 0,
        id: "a1".into(),
        raw_name: "Main".into(),
        display_name: "Main".into(),
        pol_id: String::new(),
        checked: true,
        selected: true,
        is_private: false,
        server_label: String::new(),
        target: crystal_ipc::ServerTarget::Retail {
            region: crystal_ipc::Region::Us,
        },
        install_id: "i1".into(),
        hook: crystal_ipc::HookLayer::Windower4,
        windower_profile: None,
        ashita_ini: None,
        portrait: None,
        eco: crystal_ipc::EcoMode::Full,
        asset_pool: None,
        effective_asset_pool: AssetPoolSize::Stock,
        mute_in_background: false,
        auto_login_slot: None,
        pre_sign_in: None,
        effective_pre_sign_in: false,
        prevent_idle_priority: true,
        block_unfocused_pad: true,
        resolution: (1920, 1080),
        window_mode: 3,
        window_pos: None,
        window_size: None,
        sound_enabled: true,
        virtual_dwords: Default::default(),
        effective_dwords: Default::default(),
        overrides: AccountOverrideDiagnostics::default(),
        pad_flags: DEFAULT_PAD_FLAGS,
        padsin: FFXI_XINPUT_DEFAULT_PADSIN,
        playtime_secs: 0,
        sessions_count: 0,
        last_played: None,
        session_elapsed_label: None,
        session_started_clock: None,
        has_saved_credentials: false,
        has_totp: false,
        lsb_cert_fingerprint: None,
        lamp: crystal_core::AccountLamp::Ready,
        status_text: String::new(),
        shutting_down: false,
        pre_signing_in: false,
        needs_otp: false,
        telemetry: Default::default(),
    }
}

fn dummy_install(id: &str, wrapper: GraphicsWrapper) -> Installation {
    Installation {
        id: id.into(),
        name: id.into(),
        region: crystal_ipc::Region::Us,
        pol_dir: String::new(),
        ffxi_dir: String::new(),
        wrapper,
        patch_locked: false,
        wine_prefix: None,
        proton_path: None,
    }
}

#[core::prelude::v1::test]
fn asset_pool_matching_global_never_counts_as_custom_override_and_reset_disables_at_zero() {
    let mut acc = dummy_account();
    assert_eq!(
        account_custom_override_count(&acc, AssetPoolSize::Mb512, ScopeBarKind::Graphics),
        0
    );
    assert!(!can_reset_scope_to_global(0));
    assert!(can_reset_scope_to_global(1));

    // Stale explicit Some(global_pool) must NOT report "1 custom" or show a sheet override.
    acc.asset_pool = Some(AssetPoolSize::Mb512);
    assert_eq!(
        effective_asset_pool_override(acc.asset_pool, AssetPoolSize::Mb512),
        None
    );
    assert!(!is_asset_pool_overridden(&acc, AssetPoolSize::Mb512));
    assert_eq!(
        account_custom_override_count(&acc, AssetPoolSize::Mb512, ScopeBarKind::Graphics),
        0
    );

    // Divergent pool DOES count as 1 custom override.
    acc.asset_pool = Some(AssetPoolSize::Gb1);
    assert_eq!(
        effective_asset_pool_override(acc.asset_pool, AssetPoolSize::Mb512),
        Some(AssetPoolSize::Gb1)
    );
    assert!(is_asset_pool_overridden(&acc, AssetPoolSize::Mb512));
    assert_eq!(
        account_custom_override_count(&acc, AssetPoolSize::Mb512, ScopeBarKind::Graphics),
        1
    );
}

#[core::prelude::v1::test]
fn controller_override_predicate_includes_padsin_pad_flags_and_unfocused_block() {
    let base = dummy_account();
    assert!(!is_controller_customized(&base));
    assert_eq!(
        account_custom_override_count(&base, AssetPoolSize::Stock, ScopeBarKind::Controller),
        0
    );

    let mut mod_flags = dummy_account();
    mod_flags.pad_flags[1] = true; // Vibration toggled ON
    assert!(is_controller_customized(&mod_flags));
    assert_eq!(
        account_custom_override_count(
            &mod_flags,
            AssetPoolSize::Stock,
            ScopeBarKind::Controller
        ),
        1
    );

    let mut mod_block = dummy_account();
    mod_block.block_unfocused_pad = false;
    assert!(is_controller_customized(&mod_block));
    assert_eq!(
        account_custom_override_count(
            &mod_block,
            AssetPoolSize::Stock,
            ScopeBarKind::Controller
        ),
        1
    );

    let mut mod_all = dummy_account();
    mod_all.padsin[7] = 1;
    mod_all.pad_flags[5] = false;
    mod_all.block_unfocused_pad = false;
    assert!(is_controller_customized(&mod_all));
    assert_eq!(
        account_custom_override_count(
            &mod_all,
            AssetPoolSize::Stock,
            ScopeBarKind::Controller
        ),
        3
    );
}

#[core::prelude::v1::test]
fn xiris_bypasses_global_scope_requires_all_installs_while_account_scope_uses_account() {
    let mut xiris_acc = dummy_account();
    xiris_acc.overrides.xiris_bypasses_crystal_gfx = true;

    assert!(!resolve_xiris_bypasses(&[], Some(&xiris_acc), true));
    let mixed = [
        dummy_install("retail", GraphicsWrapper::XIris),
        dummy_install("priv", GraphicsWrapper::DgVoodoo2),
    ];
    // Global scope must NOT dim/bypass when a non-XIris installation exists, even if selected_account uses XIris!
    assert!(!all_installs_use_xiris(&mixed));
    assert!(any_install_uses_xiris(&mixed));
    assert!(!resolve_xiris_bypasses(&mixed, Some(&xiris_acc), true));
    // Account scope follows that specific account's installation.
    assert!(resolve_xiris_bypasses(&mixed, Some(&xiris_acc), false));

    let all_xiris = [
        dummy_install("retail", GraphicsWrapper::XIris),
        dummy_install("eu", GraphicsWrapper::XIris),
    ];
    assert!(all_installs_use_xiris(&all_xiris));
    assert!(resolve_xiris_bypasses(&all_xiris, None, true));
}
