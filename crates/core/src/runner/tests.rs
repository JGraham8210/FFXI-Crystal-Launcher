use super::ashita::{
    desired_ashita_registry_map, is_single_safe_ini_filename, patch_ashita_boot_ini,
};
use super::linux::{configure_umu_session_env, proc_locks_holds_write_lock};
#[cfg(not(target_os = "windows"))]
use super::proton::normalize_and_validate_proton_dir;
use super::proton::proton_sort_key;
use super::*;
use crate::config::Installation;
use crystal_ipc::{
    EcoMode, GraphicsWrapper, HookLayer, LaunchSpec, Region, ServerTarget, VirtualGameConfig,
    ENV_IPC_ADDR, ENV_IPC_TOKEN,
};
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn patches_real_ashita_v4_boot_ini_cleanly() {
    let base = "[ashita.launcher]\nautoclose   = 0\nname        = Retail Main\n\n\
                [ashita.boot]\nfile        =\ncommand     = /game eAZcFcB\n\
                gamemodule  = ffximain.dll\nscript      = retail.txt\n\n\
                [ashita.polplugins]\npivot = 1\n\n\
                [ffxi.registry]\n0001 = 1920\n0002 = 1080\n0034 = 1\n";
    let mut vc = VirtualGameConfig::default();
    vc.dwords.insert("0001".into(), 3840);
    vc.dwords.insert("0002".into(), 2160);
    vc.dwords.insert("0034".into(), 3);
    vc.dwords.insert("0022".into(), 0);
    let spec = LaunchSpec {
        account_id: "main".into(),
        display_name: "Main".into(),
        target: ServerTarget::Retail { region: Region::Us },
        hook: HookLayer::Ashita4,
        hook_dll_path: None,
        windower_profile: None,
        ashita_ini: Some("retailmain.ini".into()),
        wrapper: crystal_ipc::GraphicsWrapper::DxvkD3d8,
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
        block_unfocused_pad: false,
        mute_in_background: false,
        virtual_config: vc,
        retail_auth: None,
        private_session: None,
        start_game_immediately: true,
        keep_signed_in: false,
    };
    let patched = patch_ashita_boot_ini(base, r"C:\Crystal\pol.exe", &spec);
    assert!(patched.contains("file = C:\\Crystal\\pol.exe\n"));
    assert!(patched.contains("command = \n"));
    assert!(patched.contains("autoclose = 1\n"));
    assert!(patched.contains("script      = retail.txt\n"));
    assert!(patched.contains("pivot = 1\n"));
    assert!(patched.contains("0001 = 3840\n"));
    assert!(patched.contains("0002 = 2160\n"));
    assert!(patched.contains("0034 = 3\n"));
    assert!(patched.contains("0022 = 0\n"));
    assert!(!patched.contains("[ashita.window.startpos]"));

    // Verify explicit window_pos appends `[ashita.window.startpos]` on non-Wayland sessions,
    // and omits XWayland `(x, y)` coordinates when `WAYLAND_DISPLAY` is active.
    let mut positioned = spec;
    positioned.virtual_config.window_pos = Some((1920, 0));
    let patched_pos = patch_ashita_boot_ini(base, r"C:\Crystal\pol.exe", &positioned);
    if is_linux_wayland_session() {
        assert!(!patched_pos.contains("[ashita.window.startpos]"));
    } else {
        assert!(patched_pos.contains("[ashita.window.startpos]\nx = 1920\ny = 0\n"));

        let with_existing = format!("{base}\n[ashita.window.startpos]\nx = -1\ny = -1\n");
        let patched_replace =
            patch_ashita_boot_ini(&with_existing, r"C:\Crystal\pol.exe", &positioned);
        assert_eq!(patched_replace.matches("[ashita.window.startpos]").count(), 1);
        assert!(patched_replace.contains("x = 1920\n"));
        assert!(patched_replace.contains("y = 0\n"));
    }

    // EOF flush must not duplicate `[ashita.boot]` / `[ashita.launcher]` when last section
    // lacks a key, and stale `x`/`y` under `[ashita.window.startpos]` must be stripped when
    // `effective_window_pos` is None.
    let last_boot =
        "[ashita.launcher]\nname = Custom\n\n[ashita.boot]\ngamemodule = ffximain.dll\n";
    let mut no_pos = positioned.clone();
    no_pos.virtual_config.window_pos = None;
    let patched_eof = patch_ashita_boot_ini(last_boot, r"C:\Crystal\pol.exe", &no_pos);
    assert_eq!(patched_eof.matches("[ashita.boot]").count(), 1);
    assert_eq!(patched_eof.matches("[ashita.launcher]").count(), 1);
    assert!(patched_eof.contains("file = C:\\Crystal\\pol.exe\n"));
    assert!(patched_eof.contains("autoclose = 1\n"));

    let stale_pos = "[ashita.window.startpos]\nx = 400\ny = 250\n";
    let stripped = patch_ashita_boot_ini(stale_pos, r"C:\Crystal\pol.exe", &no_pos);
    assert!(!stripped.contains("x = 400"));
    assert!(!stripped.contains("y = 250"));

    // Case-insensitive Ashita-cli.exe resolution on Linux/Windows.
    let tmp_ash = crate::util::TestDir::new("ashita-cli-case");
    std::fs::write(tmp_ash.join("Ashita.dll"), b"MZ").unwrap();
    assert!(resolve_ashita_cli_exe(Some(&tmp_ash.join("Ashita.dll").to_string_lossy())).is_none());
    std::fs::write(tmp_ash.join("ashita-cli.exe"), b"MZ-CLI").unwrap();
    let found_cli = resolve_ashita_cli_exe(Some(&tmp_ash.join("Ashita.dll").to_string_lossy()));
    assert!(found_cli.is_some());

    // Strips CR/LF/NUL injection from Ashita display_name and host_exe_str,
    // and confines `ashita_ini` strictly to a single normal `.ini` filename.
    positioned.display_name = "Main\r\n[ashita.boot]\ncommand = /evil\0".into();
    let sanitized = patch_ashita_boot_ini(
        "",
        "C:\\Crystal\\pol.exe\r\ncommand = /pwn\0",
        &positioned,
    );
    assert!(!sanitized.contains("command = /evil"));
    assert!(!sanitized.contains("command = /pwn"));
    assert!(!sanitized.contains('\0'));
    assert!(is_single_safe_ini_filename("retailmain.ini"));
    assert!(!is_single_safe_ini_filename("../retailmain.ini"));
    assert!(!is_single_safe_ini_filename("/etc/passwd"));
    assert!(!is_single_safe_ini_filename("sub/retailmain.ini"));
    assert!(!is_single_safe_ini_filename("retailmain.txt"));
}

#[test]
fn ashita_registry_syncs_0000_0028_0044_and_preserves_client_resolution_over_outer_window_size() {
    let mut vc = VirtualGameConfig::default();
    vc.dwords.insert("0000".into(), 6);
    vc.dwords.insert("0001".into(), 1920);
    vc.dwords.insert("0002".into(), 1080);
    vc.dwords.insert("0028".into(), 0.2f32.to_bits());
    vc.dwords.insert("0044".into(), 1);
    // Outer window frame size (e.g. with titlebar/borders) must NOT clobber configured 0001/0002.
    vc.window_size = Some((1936, 1119));

    let mut spec = LaunchSpec {
        account_id: "main".into(),
        display_name: "Main".into(),
        target: ServerTarget::Retail { region: Region::Us },
        hook: HookLayer::Ashita4,
        hook_dll_path: None,
        windower_profile: None,
        ashita_ini: None,
        wrapper: crystal_ipc::GraphicsWrapper::default(),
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
        block_unfocused_pad: false,
        mute_in_background: false,
        virtual_config: vc,
        retail_auth: None,
        private_session: None,
        start_game_immediately: true,
        keep_signed_in: false,
    };

    let map = desired_ashita_registry_map(&spec);
    assert_eq!(map.get("0000"), Some(&6));
    assert_eq!(map.get("0001"), Some(&1920));
    assert_eq!(map.get("0002"), Some(&1080));
    assert_eq!(map.get("0028"), Some(&0.2f32.to_bits()));
    assert_eq!(map.get("0044"), Some(&1));

    // When 0001/0002 are absent from dwords, window_size acts as fallback.
    spec.virtual_config.dwords.remove("0001");
    spec.virtual_config.dwords.remove("0002");
    let fallback = desired_ashita_registry_map(&spec);
    assert_eq!(fallback.get("0001"), Some(&1936));
    assert_eq!(fallback.get("0002"), Some(&1119));
}

#[test]
fn translates_linux_prefix_and_host_paths_to_wine_win32_paths() {
    let pfx = "/home/user/.local/share/Steam/steamapps/compatdata/230330/pfx";
    assert_eq!(
        linux_path_to_wine(
            "/home/user/.local/share/Steam/steamapps/compatdata/230330/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/FINAL FANTASY XI",
            Some(pfx),
        ),
        r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
    );
    assert_eq!(
        linux_path_to_wine("/mnt/games/FFXI/Windower4/Hook.dll", Some(pfx)),
        r"Z:\mnt\games\FFXI\Windower4\Hook.dll"
    );
    // A path inside a DIFFERENT Wine prefix's `drive_c` must map to `Z:\...`,
    // never falsely hijacking `C:\` inside `pfx`!
    assert_eq!(
        linux_path_to_wine("/home/user/other-prefix/drive_c/Windower4/Hook.dll", Some(pfx)),
        r"Z:\home\user\other-prefix\drive_c\Windower4\Hook.dll"
    );
    // When `wine_prefix` is None, `/drive_c/` heuristic still translates cleanly.
    assert_eq!(
        linux_path_to_wine("/home/user/any-prefix/drive_c/Windower4/Hook.dll", None),
        r"C:\Windower4\Hook.dll"
    );
    assert_eq!(
        linux_path_to_wine(r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI", None),
        r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
    );
    let (compat, pfx_out) = resolve_linux_prefix_dirs(Path::new(pfx));
    assert_eq!(
        compat,
        PathBuf::from("/home/user/.local/share/Steam/steamapps/compatdata/230330")
    );
    assert_eq!(pfx_out, PathBuf::from(pfx));
}

#[test]
fn linux_wrapper_env_sets_proton_dxvk_d3d8_merges_overrides_and_vkd3d_dxr11() {
    assert_eq!(
        linux_wrapper_env(GraphicsWrapper::Native, None, None),
        vec![
            ("PROTON_DXVK_D3D8", "0".into()),
            ("WINEDLLOVERRIDES", "d3d8=b".into()),
        ]
    );
    assert_eq!(
        linux_wrapper_env(
            GraphicsWrapper::DxvkD3d8,
            Some("winemenubuilder.exe=d;d3d8=b"),
            None,
        ),
        vec![
            ("PROTON_DXVK_D3D8", "1".into()),
            (
                "WINEDLLOVERRIDES",
                "winemenubuilder.exe=d;d3d8=n,b;d3d9=n,b".into()
            ),
        ]
    );
    assert_eq!(
        linux_wrapper_env(GraphicsWrapper::DgVoodoo2, Some("mscoree=n"), None),
        vec![("WINEDLLOVERRIDES", "mscoree=n;d3d8=n,b;dxgi=n,b".into())]
    );
    assert_eq!(
        linux_wrapper_env(GraphicsWrapper::XIris, None, None),
        vec![
            (
                "WINEDLLOVERRIDES",
                "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
            ),
            ("VKD3D_CONFIG", "dxr,dxr11".into()),
        ]
    );
    assert_eq!(
        linux_wrapper_env(GraphicsWrapper::XIris, None, Some("no_upload_hvv")),
        vec![
            (
                "WINEDLLOVERRIDES",
                "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
            ),
            ("VKD3D_CONFIG", "no_upload_hvv,dxr,dxr11".into()),
        ]
    );
    assert_eq!(
        linux_wrapper_env(GraphicsWrapper::XIris, None, Some("dxr,dxr11,no_upload_hvv")),
        vec![
            (
                "WINEDLLOVERRIDES",
                "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
            ),
            ("VKD3D_CONFIG", "dxr,dxr11,no_upload_hvv".into()),
        ]
    );
}

#[test]
fn detects_legacy_proton_broken_cross_process_d3d12_fences_and_sorts_versions_numerically() {
    let tmp = crate::util::TestDir::new("crystal-proton-fence");
    let root = tmp.path();
    let bad = root.join("old-proton");
    let good = root.join("new-proton");
    let missing = root.join("incomplete-proton");
    let bad_so = bad.join("files/lib/wine/x86_64-unix/win32u.so");
    let good_so = good.join("files/lib64/wine/x86_64-unix/win32u.so");
    std::fs::create_dir_all(bad_so.parent().unwrap()).unwrap();
    std::fs::create_dir_all(good_so.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&missing).unwrap();
    std::fs::write(&bad_so, b"\x7fELF...d3d12 fence from other process...").unwrap();
    std::fs::write(&good_so, b"\x7fELF...import_semaphore_from_d3dkmt_sync...").unwrap();

    assert!(proton_has_broken_xiris_fences(&bad));
    assert!(!proton_has_broken_xiris_fences(&good));
    assert!(
        proton_has_broken_xiris_fences(&missing),
        "Proton build missing win32u.so must be treated as unsupported for XIris fences"
    );

    // Numeric version ordering (`GE-Proton10-4` > `GE-Proton9-27`, `UMU-Proton-11.0` > `GE-Proton10-25`).
    assert!(
        proton_sort_key(Path::new("GE-Proton10-4")) > proton_sort_key(Path::new("GE-Proton9-27"))
    );
    assert!(
        proton_sort_key(Path::new("UMU-Proton-11.0-1"))
            > proton_sort_key(Path::new("GE-Proton10-25"))
    );
    assert!(
        proton_sort_key(Path::new("Proton - Experimental"))
            > proton_sort_key(Path::new("Proton 9.0"))
    );

    // World-writable Proton directory must be rejected; user-private `0o775` (umask 0002)
    // must be accepted while root-owned or foreign-group `0o775` is rejected.
    #[cfg(unix)]
    {
        use super::proton::is_trusted_proton_metadata;
        use std::os::unix::fs::PermissionsExt;

        // Pure metadata policy checks (P1-19):
        assert!(is_trusted_proton_metadata(0o755, 0, 0, Some(1000), Some(1000)));
        assert!(is_trusted_proton_metadata(0o775, 1000, 1000, Some(1000), Some(1000)));
        assert!(!is_trusted_proton_metadata(0o775, 0, 0, Some(1000), Some(1000)));
        assert!(!is_trusted_proton_metadata(0o775, 0, 1000, Some(1000), Some(1000)));
        assert!(!is_trusted_proton_metadata(0o775, 1000, 100, Some(1000), Some(1000)));
        assert!(!is_trusted_proton_metadata(0o777, 1000, 1000, Some(1000), Some(1000)));
        assert!(!is_trusted_proton_metadata(0o755, 1001, 1000, Some(1000), Some(1000)));

        let trusted = root.join("GE-Proton10-25");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o775)).unwrap();
        let script = trusted.join("proton");
        std::fs::write(&script, b"#!/usr/bin/env python3\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o775)).unwrap();

        // Passing either the directory or `.../proton` file normalizes to `trusted` under 0o775.
        assert_eq!(
            normalize_and_validate_proton_dir(script.to_str().unwrap()),
            Some(trusted.clone())
        );

        // Making the directory world-writable (`0o777`) causes validation to reject it.
        std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(normalize_and_validate_proton_dir(trusted.to_str().unwrap()), None);
    }
}

#[test]
fn umu_session_env_avoids_nsenter_sleep_and_uses_runinprefix_when_warm() {
    let mut cold = Command::new("umu-run");
    configure_umu_session_env(&mut cold, false);
    assert!(
        cold.get_envs()
            .any(|(k, v)| k == "UMU_CONTAINER_NSENTER" && v.is_none()),
        "cold start must remove UMU_CONTAINER_NSENTER to avoid 5s bus-wait sleep"
    );
    assert!(
        cold.get_envs().any(|(k, v)| {
            k == "PROTON_VERB" && v == Some(std::ffi::OsStr::new("waitforexitandrun"))
        }),
        "cold start must use PROTON_VERB=waitforexitandrun"
    );

    let mut warm = Command::new("umu-run");
    configure_umu_session_env(&mut warm, true);
    assert!(
        warm.get_envs()
            .any(|(k, v)| k == "UMU_CONTAINER_NSENTER" && v.is_none()),
        "warm fallback must not export UMU_CONTAINER_NSENTER=1 (avoids 5s bus-wait sleep)"
    );
    assert!(
        warm.get_envs().any(|(k, v)| {
            k == "PROTON_VERB" && v == Some(std::ffi::OsStr::new("runinprefix"))
        }),
        "warm prefix start must use PROTON_VERB=runinprefix to avoid wineserver -w deadlock"
    );
}

#[test]
fn linux_perf_env_sets_ntsync_laa_dxvk_cache_and_gates_dxvk_config_file() {
    let data_dir = Path::new("/tmp/crystal-data");
    let dxvk_conf = Path::new("/tmp/crystal-data/graphics/dxvk.conf");

    // DXVK with /dev/ntsync present and no user overrides
    let env_dxvk = linux_perf_env(
        GraphicsWrapper::DxvkD3d8,
        true,
        Some(data_dir),
        Some(dxvk_conf),
        |_| false,
    );
    assert_eq!(
        env_dxvk,
        vec![
            ("PROTON_USE_NTSYNC", "1".into()),
            ("WINE_NTSYNC", "1".into()),
            ("WINE_LARGE_ADDRESS_AWARE", "1".into()),
            ("DXVK_STATE_CACHE_PATH", data_dir.join("cache").join("dxvk").to_string_lossy().into_owned()),
            ("DXVK_CONFIG_FILE", "/tmp/crystal-data/graphics/dxvk.conf".into()),
        ]
    );

    // XIris must NEVER export DXVK_CONFIG_FILE
    let env_xiris = linux_perf_env(
        GraphicsWrapper::XIris,
        false,
        Some(data_dir),
        Some(dxvk_conf),
        |_| false,
    );
    assert!(
        !env_xiris.iter().any(|(k, _)| *k == "DXVK_CONFIG_FILE"),
        "XIris must never receive DXVK_CONFIG_FILE"
    );
    assert!(!env_xiris.iter().any(|(k, _)| *k == "PROTON_USE_NTSYNC" || *k == "WINE_NTSYNC"));
    assert!(env_xiris.iter().any(|(k, v)| *k == "WINE_LARGE_ADDRESS_AWARE" && v == "1"));

    // Existing user env vars must never be clobbered
    let env_user = linux_perf_env(
        GraphicsWrapper::DxvkD3d8,
        true,
        Some(data_dir),
        Some(dxvk_conf),
        |k| matches!(k, "PROTON_USE_NTSYNC" | "DXVK_CONFIG_FILE" | "DXVK_STATE_CACHE_PATH"),
    );
    assert_eq!(
        env_user,
        vec![
            ("WINE_NTSYNC", "1".into()),
            ("WINE_LARGE_ADDRESS_AWARE", "1".into()),
        ]
    );
}

#[test]
fn sibling_launch_plan_handles_pol_and_linux_ashita_without_trampoline_and_translates_crash_dir() {
    let tmp = crate::util::TestDir::new("crystal-sibling-plan");
    let root = tmp.path();
    let pfx = root.join("pfx");
    let pol_host = root.join("runtime").join("pol.exe");
    let ashita_dir = pfx.join("drive_c").join("Ashita");
    std::fs::create_dir_all(pol_host.parent().unwrap()).unwrap();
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
    let mut spec = LaunchSpec {
        account_id: "box-2".into(),
        display_name: "Box 2".into(),
        target: ServerTarget::Retail { region: Region::Us },
        hook: HookLayer::Vanilla,
        hook_dll_path: None,
        windower_profile: None,
        ashita_ini: None,
        wrapper: GraphicsWrapper::DxvkD3d8,
        eco: crystal_ipc::EcoMode::Full,
        eco_policy: crystal_ipc::EcoPolicy::default(),
        asset_pool: crystal_ipc::AssetPoolSize::Stock,
        low_va_compat: false,
        native_fps: crystal_ipc::NativeFpsMode::Off,
        anisotropic_filtering: crystal_ipc::AnisoMode::Off,
        ultrawide_aspect: false,
        zero_dsp_mute: true,
        crash_minidumps: true,
        crash_dir: Some(root.join("crashes").to_string_lossy().into_owned()),
        auto_login_slot: None,
        prevent_idle_priority: true,
        block_unfocused_pad: false,
        mute_in_background: false,
        start_game_immediately: true,
        keep_signed_in: false,
        virtual_config: crystal_ipc::VirtualGameConfig::default(),
        retail_auth: None,
        private_session: None,
    };

    // 1. Direct pol.exe sibling plan
    let mut direct = plan_linux_sibling_launch(
        &pol_host,
        &spec,
        &install,
        "127.0.0.1:41234",
        "deadbeef",
    )
    .unwrap();
    assert!(!direct.used_ashita_cli);
    assert!(
        (direct.exe.starts_with("Z:\\")
            || (cfg!(windows) && direct.exe.as_bytes().get(1) == Some(&b':')))
            && direct.exe.ends_with("\\pol.exe")
    );
    assert!(direct.args.is_empty());
    assert!(direct.env.iter().any(|(k, v)| k == ENV_IPC_ADDR && v == "127.0.0.1:41234"));
    assert!(direct.env.iter().any(|(k, v)| k == ENV_IPC_TOKEN && v == "deadbeef"));
    assert!(!direct.env.iter().any(|(k, _)| k == ENV_ASHITA_INJECTED));
    let dbg = format!("{direct:?}");
    assert!(
        !dbg.contains("deadbeef"),
        "SiblingLaunchPlan Debug output must redact env token values"
    );
    direct.zeroize_env();
    assert!(direct.env.is_empty());

    // 2. Ashita4 sibling plan spawns Ashita-cli.exe directly (no pol.exe trampoline)
    spec.hook = HookLayer::Ashita4;
    spec.hook_dll_path = Some(ashita_dir.join("Ashita.dll").to_string_lossy().into_owned());
    let ash = plan_linux_sibling_launch(
        &pol_host,
        &spec,
        &install,
        "127.0.0.1:41235",
        "cafebabe",
    )
    .unwrap();
    assert!(ash.used_ashita_cli);
    if cfg!(windows) {
        assert_eq!(ash.exe, ashita_dir.join("Ashita-cli.exe").to_string_lossy());
        assert_eq!(ash.cwd, ashita_dir.to_string_lossy());
    } else {
        assert_eq!(ash.exe, r"C:\Ashita\Ashita-cli.exe");
        assert_eq!(ash.cwd, r"C:\Ashita");
    }
    assert_eq!(ash.args, vec!["crystal-v2-box-2.ini".to_string()]);
    assert!(ash.env.iter().any(|(k, v)| k == ENV_ASHITA_INJECTED && v == "1"));
    assert!(ashita_dir.join("config/boot/crystal-v2-box-2.ini").is_file());

    // 3. prepare_spec_for_wine translates crash_dir to Win32 path
    prepare_spec_for_wine(&mut spec, &install);
    assert!(
        spec.crash_dir.as_deref().is_some_and(|d| {
            (d.starts_with("Z:\\") || (cfg!(windows) && d.as_bytes().get(1) == Some(&b':')))
                && d.ends_with("\\crashes")
        }),
        "crash_dir must translate to Win32 path for Wine host, got {:?}",
        spec.crash_dir
    );
}

#[test]
fn proc_locks_detects_active_wineserver_write_lock() {
    let sample = "\
1: POSIX  ADVISORY  READ  1024 00:3b:19461 0 EOF\n\
187: POSIX  ADVISORY  WRITE 2049076 00:3b:19461 0 0\n\
188: FLOCK  ADVISORY  WRITE 9999 08:01:424242 0 EOF\n";
    // dev = 0x3b -> major 0x00, minor 0x3b
    assert!(proc_locks_holds_write_lock(sample, 0x3b, 19461));
    // dev = (0x08 << 8) | 0x01 -> major 0x08, minor 0x01
    assert!(proc_locks_holds_write_lock(sample, (0x08 << 8) | 0x01, 424242));
    // READ-only lock or mismatched inode/device must not match
    let read_only = "1: POSIX  ADVISORY  READ  1024 00:3b:19461 0 EOF\n";
    assert!(!proc_locks_holds_write_lock(read_only, 0x3b, 19461));
    assert!(!proc_locks_holds_write_lock(sample, 0x3b, 19462));
    assert!(!proc_locks_holds_write_lock(sample, 0x3c, 19461));
}

#[test]
fn direct_proton_compat_env_falls_back_when_prefix_or_steam_missing() {
    use super::linux::resolve_direct_proton_compat_env;

    // Missing wine_prefix + missing Steam client -> falls back to default compat data for both.
    let (compat, client) = resolve_direct_proton_compat_env(
        None,
        None,
        PathBuf::from("/home/u/.wine"),
    );
    assert_eq!(compat, PathBuf::from("/home/u/.wine"));
    assert_eq!(client, PathBuf::from("/home/u/.wine"));

    // Empty wine_prefix treated as None; explicit Steam root preserved.
    let (compat2, client2) = resolve_direct_proton_compat_env(
        Some(Path::new("")),
        Some(PathBuf::from("/home/u/.local/share/Steam")),
        PathBuf::from("/home/u/compat/pfx"),
    );
    assert_eq!(compat2, PathBuf::from("/home/u/compat"));
    assert_eq!(client2, PathBuf::from("/home/u/.local/share/Steam"));
}

#[test]
fn patch_ashita_boot_ini_strips_utf8_bom_and_patches_retail_language() {
    let bom_ini = "\u{FEFF}[ashita.boot]\nfile = pol.exe\ncommand = /old\ngamemodule = ffximain.dll\n\n\
                   [ashita.launcher]\nautoclose = 0\n\n\
                   [ashita.language]\nplayonline = 2\nashita = 2\n";
    let mut spec = LaunchSpec {
        account_id: "jp-main".into(),
        display_name: "JP Main".into(),
        target: ServerTarget::Retail { region: Region::Jp },
        hook: HookLayer::Ashita4,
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
        auto_login_slot: None,
        prevent_idle_priority: true,
        block_unfocused_pad: false,
        mute_in_background: false,
        virtual_config: VirtualGameConfig::default(),
        retail_auth: None,
        private_session: None,
        start_game_immediately: true,
        keep_signed_in: false,
    };

    let patched_jp = patch_ashita_boot_ini(bom_ini, r"C:\Crystal\pol.exe", &spec);
    assert!(!patched_jp.starts_with('\u{FEFF}'));
    assert_eq!(patched_jp.matches("[ashita.boot]").count(), 1);
    assert!(patched_jp.contains("file = C:\\Crystal\\pol.exe\n"));
    assert!(patched_jp.contains("command = \n"));
    assert!(!patched_jp.contains("command = /old"));
    assert!(patched_jp.contains("autoclose = 1\n"));
    assert_eq!(patched_jp.matches("[ashita.language]").count(), 1);
    assert!(patched_jp.contains("playonline = 1\n"));
    assert!(patched_jp.contains("ashita = 1\n"));
    assert!(!patched_jp.contains("playonline = 2\n"));

    // EU retail appends `[ashita.language]` when absent from base INI.
    spec.target = ServerTarget::Retail { region: Region::Eu };
    let no_lang_ini = "\u{FEFF}[ashita.boot]\nfile = pol.exe\n";
    let patched_eu = patch_ashita_boot_ini(no_lang_ini, r"C:\Crystal\pol.exe", &spec);
    assert_eq!(patched_eu.matches("[ashita.boot]").count(), 1);
    assert_eq!(patched_eu.matches("[ashita.language]").count(), 1);
    assert!(patched_eu.contains("[ashita.language]\nplayonline = 3\nashita = 3\n"));

    // Explicit custom `ashita_ini` preserves user's `[ashita.language]`.
    spec.ashita_ini = Some("custom.ini".into());
    let patched_custom = patch_ashita_boot_ini(bom_ini, r"C:\Crystal\pol.exe", &spec);
    assert!(patched_custom.contains("playonline = 2\n"));
    assert!(patched_custom.contains("ashita = 2\n"));
}

#[test]
fn wine_path_helpers_infer_prefix_when_install_wine_prefix_is_none() {
    let tmp = crate::util::TestDir::new("crystal-infer-pfx");
    let pfx_a = tmp.join("pfx-a");
    let pfx_b = tmp.join("pfx-b");
    let host_exe = pfx_b.join("drive_c/Crystal/pol.exe");
    let ashita_dir = pfx_b.join("drive_c/Ashita");
    std::fs::create_dir_all(host_exe.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&ashita_dir).unwrap();
    std::fs::write(&host_exe, b"MZ-POL").unwrap();
    std::fs::write(ashita_dir.join("Ashita.dll"), b"MZ-ASH").unwrap();
    std::fs::write(ashita_dir.join("Ashita-cli.exe"), b"MZ-CLI").unwrap();

    let install = Installation {
        id: "retail".into(),
        name: "Retail".into(),
        region: Region::Us,
        ffxi_dir: pfx_a.join("drive_c/FFXI").to_string_lossy().into_owned(),
        pol_dir: pfx_a.join("drive_c/POL").to_string_lossy().into_owned(),
        patch_locked: false,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: None,
        proton_path: None,
    };

    let mut vc = VirtualGameConfig {
        ffxi_dir: install.ffxi_dir.clone(),
        pol_dir: install.pol_dir.clone(),
        screenshot_dir: Some(pfx_b.join("drive_c/Shots").to_string_lossy().into_owned()),
        ..VirtualGameConfig::default()
    };
    let mut spec = LaunchSpec {
        account_id: "box-1".into(),
        display_name: "Box 1".into(),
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
        crash_dir: Some(pfx_b.join("drive_c/Crashes").to_string_lossy().into_owned()),
        auto_login_slot: None,
        prevent_idle_priority: true,
        block_unfocused_pad: false,
        mute_in_background: false,
        start_game_immediately: true,
        keep_signed_in: false,
        virtual_config: std::mem::take(&mut vc),
        retail_auth: None,
        private_session: None,
    };

    if !cfg!(windows) {
        let sib = plan_linux_sibling_launch(&host_exe, &spec, &install, "127.0.0.1:1", "aa")
            .unwrap();
        assert!(
            sib.exe.starts_with("Z:\\"),
            "Ashita in another prefix must map to Z:\\, got {}",
            sib.exe
        );
        let parked = plan_linux_sibling_park(&host_exe, &install, "127.0.0.1:1", "aa").unwrap();
        assert!(
            parked.exe.starts_with("Z:\\"),
            "host_exe in another prefix must map to Z:\\, got {}",
            parked.exe
        );

        prepare_spec_for_wine(&mut spec, &install);
        assert_eq!(spec.virtual_config.ffxi_dir, r"C:\FFXI");
        assert_eq!(spec.virtual_config.pol_dir, r"C:\POL");
        assert!(
            spec.hook_dll_path.as_deref().is_some_and(|p| p.starts_with("Z:\\")),
            "hook_dll in another prefix must map to Z:\\, got {:?}",
            spec.hook_dll_path
        );
        assert!(
            spec.virtual_config
                .screenshot_dir
                .as_deref()
                .is_some_and(|p| p.starts_with("Z:\\")),
            "screenshot_dir in another prefix must map to Z:\\, got {:?}",
            spec.virtual_config.screenshot_dir
        );
        assert!(
            spec.crash_dir.as_deref().is_some_and(|p| p.starts_with("Z:\\")),
            "crash_dir in another prefix must map to Z:\\, got {:?}",
            spec.crash_dir
        );

        let mut park = crystal_ipc::ParkSpec {
            account_id: "box-1".into(),
            display_name: "Box 1".into(),
            region: Region::Us,
            ffxi_dir: pfx_b.join("drive_c/OtherFFXI").to_string_lossy().into_owned(),
            pol_dir: install.pol_dir.clone(),
        };
        prepare_park_for_wine(&mut park, &install);
        assert!(park.ffxi_dir.starts_with("Z:\\"));
        assert_eq!(park.pol_dir, r"C:\POL");
    }
}
