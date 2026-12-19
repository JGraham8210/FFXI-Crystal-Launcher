use super::tools::*;
use super::wine_tools::*;
#[cfg(not(target_os = "windows"))]
use super::*;

    
    use crate::util::TestDir;

    #[test]
    fn ashita_url_allowlist_and_non_destructive_merge_work_cleanly() {
        assert!(is_allowed_ashita_url(ASHITA_ARCHIVE_URL));
        assert!(is_allowed_ashita_url(
            "https://codeload.github.com/AshitaXI/Ashita-v4beta/zip/refs/heads/main"
        ));
        assert!(!is_allowed_ashita_url(
            "http://github.com/AshitaXI/Ashita-v4beta/archive/refs/heads/main.zip"
        ));
        assert!(!is_allowed_ashita_url(
            "https://evil.example/AshitaXI/Ashita-v4beta/main.zip"
        ));
        assert!(!is_allowed_ashita_url(
            "https://github.com/OtherUser/Ashita-v4beta/main.zip"
        ));

        let root = TestDir::new("ashita-merge");
        let src = root.join("src");
        let dst = root.join("dst");
        std::fs::create_dir_all(src.join("config/boot")).unwrap();
        std::fs::create_dir_all(dst.join("config/boot")).unwrap();
        std::fs::write(src.join("Ashita.dll"), b"new-dll").unwrap();
        std::fs::write(src.join("config/boot/retail.ini"), b"stock-ini").unwrap();
        std::fs::write(src.join("config/boot/new.ini"), b"added-ini").unwrap();
        std::fs::write(dst.join("Ashita.dll"), b"old-dll").unwrap();
        std::fs::write(dst.join("config/boot/retail.ini"), b"user-custom-ini").unwrap();

        merge_tool_tree_preserving_config(&src, &dst).unwrap();
        assert_eq!(std::fs::read(dst.join("Ashita.dll")).unwrap(), b"new-dll");
        assert_eq!(
            std::fs::read(dst.join("config/boot/retail.ini")).unwrap(),
            b"user-custom-ini"
        );
        assert_eq!(
            std::fs::read(dst.join("config/boot/new.ini")).unwrap(),
            b"added-ini"
        );
    }

    #[test]
    fn windower_url_allowlist_and_html_parser_enforce_official_domain() {
        assert!(is_allowed_windower_url(
            "https://www.windower.net/downloads/Windower.exe"
        ));
        assert!(is_allowed_windower_url(
            "https://files.windower.net/4/live/Windower.exe"
        ));
        assert!(!is_allowed_windower_url(
            "http://www.windower.net/downloads/Windower.exe"
        ));
        assert!(!is_allowed_windower_url(
            "https://fake-windower.net/Windower.exe"
        ));

        let html = r#"<a class="btn" href="/downloads/Windower.exe">Download Windower 4</a>"#;
        assert_eq!(
            parse_windower_download_url(html).as_deref(),
            Some("https://www.windower.net/downloads/Windower.exe")
        );

        let evil_html = r#"<a href="https://evil.example/Windower.exe">Bad</a>"#;
        assert_eq!(parse_windower_download_url(evil_html), None);
    }

    #[test]
    fn windower_linux_prefix_verb_and_dotnet48_detection_works_cleanly() {
        let root = TestDir::new("windower-deps");
        let drive_c = root.join("drive_c");
        std::fs::create_dir_all(&drive_c).unwrap();

        #[cfg(not(target_os = "windows"))]
        {
            assert_eq!(
                prefix_missing_windower_linux_verbs(&root),
                vec!["dotnet48", "gdiplus", "corefonts"]
            );
            assert!(!prefix_has_dotnet48(root.to_str()));
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                prefix_missing_windower_linux_verbs(&root),
                vec!["gdiplus", "corefonts"]
            );
            assert!(prefix_has_dotnet48(root.to_str()));
        }

        std::fs::write(root.join("winetricks.log"), "gdiplus\ncorefonts\n").unwrap();
        #[cfg(not(target_os = "windows"))]
        assert_eq!(prefix_missing_windower_linux_verbs(&root), vec!["dotnet48"]);
        #[cfg(target_os = "windows")]
        assert!(prefix_missing_windower_linux_verbs(&root).is_empty());

        let net_dir = drive_c.join("windows/Microsoft.NET/Framework/v4.0.30319");
        std::fs::create_dir_all(&net_dir).unwrap();
        std::fs::write(net_dir.join("System.Net.Http.dll"), b"MZ").unwrap();
        assert!(prefix_has_dotnet48(root.to_str()));
        assert!(prefix_missing_windower_linux_verbs(&root).is_empty());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn l_p2_2_proton_winetricks_sets_wine64_path_and_pfx_subdir() {
        let tmp = TestDir::new("proton-wt");
        let proton_bin = tmp.join("Proton/files/bin");
        std::fs::create_dir_all(&proton_bin).unwrap();
        std::fs::write(proton_bin.join("wine"), b"").unwrap();
        std::fs::write(proton_bin.join("wine64"), b"").unwrap();
        std::fs::write(proton_bin.join("wineserver"), b"").unwrap();

        let compat = tmp.join("compatdata/230330");
        std::fs::create_dir_all(compat.join("pfx")).unwrap();
        let resolved_pfx = resolve_winetricks_prefix_dir(&compat, false);
        assert_eq!(resolved_pfx, compat.join("pfx"));

        let fresh_proton_pfx = resolve_winetricks_prefix_dir(&tmp.join("fresh-compat"), true);
        assert_eq!(fresh_proton_pfx, tmp.join("fresh-compat/pfx"));

        let cmd = build_direct_proton_winetricks_cmd(
            Path::new("/usr/bin/winetricks"),
            &resolved_pfx,
            &tmp.join("Proton"),
            "dotnet48",
        );
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(
            envs.get("WINEPREFIX").unwrap(),
            &resolved_pfx.to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("WINE").unwrap(),
            &proton_bin.join("wine").to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("WINE64").unwrap(),
            &proton_bin.join("wine64").to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("WINESERVER").unwrap(),
            &proton_bin.join("wineserver").to_string_lossy().into_owned()
        );
        assert!(
            envs.get("PATH")
                .unwrap()
                .starts_with(&format!("{}:", proton_bin.display()))
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn b5_umu_winetricks_passes_outer_compat_data_and_configures_session_env() {
        let tmp = TestDir::new("b5-umu-wt");
        let compat = tmp.join("compatdata/230330");
        let inner_pfx = compat.join("pfx");
        std::fs::create_dir_all(inner_pfx.join("drive_c")).unwrap();

        // Outer `compatdata/winetricks.log` must be recognized even when caller passes `.../pfx`.
        std::fs::write(compat.join("winetricks.log"), "gdiplus\ncorefonts\n").unwrap();
        assert_eq!(prefix_missing_windower_linux_verbs(&inner_pfx), vec!["dotnet48"]);

        // Cold prefix: outer compat_data as WINEPREFIX, PROTON_VERB=waitforexitandrun,
        // and UMU_CONTAINER_NSENTER stripped.
        let cold = build_umu_winetricks_cmd(
            Path::new("/usr/bin/umu-run"),
            &inner_pfx,
            Some(Path::new("/opt/GE-Proton")),
            false,
            "dotnet48",
        );
        let cold_envs: std::collections::HashMap<_, _> = cold
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            cold_envs.get("WINEPREFIX").and_then(|v| v.as_deref()),
            Some(compat.to_string_lossy().as_ref())
        );
        assert_eq!(
            cold_envs.get("PROTON_VERB").and_then(|v| v.as_deref()),
            Some("waitforexitandrun")
        );
        assert_eq!(cold_envs.get("UMU_CONTAINER_NSENTER"), Some(&None));

        // Active initialized prefix: PROTON_VERB=runinprefix.
        let warm = build_umu_winetricks_cmd(
            Path::new("/usr/bin/umu-run"),
            &inner_pfx,
            Some(Path::new("/opt/GE-Proton")),
            true,
            "dotnet48",
        );
        let warm_verb = warm
            .get_envs()
            .find(|(k, _)| *k == "PROTON_VERB")
            .and_then(|(_, v)| v.map(|s| s.to_string_lossy().into_owned()));
        assert_eq!(warm_verb.as_deref(), Some("runinprefix"));
    }

    #[test]
    fn commit_staged_tool_binary_replaces_readonly_and_cleans_staging_on_error() {
        let tmp = TestDir::new("windower-commit");
        let final_exe = tmp.join("Windower.exe");
        let staging = tmp.join(".crystal-windower.part");

        // Replaces an existing read-only Windower.exe atomically.
        std::fs::write(&final_exe, b"old-windower").unwrap();
        let mut perms = std::fs::metadata(&final_exe).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&final_exe, perms).unwrap();
        std::fs::write(&staging, b"new-windower").unwrap();
        commit_staged_tool_binary(&staging, &final_exe).unwrap();
        assert_eq!(std::fs::read(&final_exe).unwrap(), b"new-windower");
        assert!(!staging.exists());

        // On rename failure (target is a directory), existing target is never deleted and staging is cleaned up.
        let dir_target = tmp.join("existing-dir");
        std::fs::create_dir(&dir_target).unwrap();
        let staging2 = tmp.join(".crystal-windower2.part");
        std::fs::write(&staging2, b"candidate").unwrap();
        assert!(commit_staged_tool_binary(&staging2, &dir_target).is_err());
        assert!(dir_target.is_dir(), "existing target must not be deleted prematurely");
        assert!(!staging2.exists(), "staging .part file must be removed on error");
    }

    #[test]
    fn expand_archive_powershell_script_encodes_unicode_smart_quotes_safely() {
        let zip = std::path::Path::new(r"C:\Users\Alice’s Archive; calc.exe\ashita.zip");
        let dst = std::path::Path::new(r"C:\Games\‘Ashita’\out");
        let script = build_expand_archive_ps_script(zip, dst);
        assert!(
            !script.contains('\u{2019}')
                && !script.contains('\u{2018}')
                && !script.contains("calc.exe"),
            "Expand-Archive PowerShell script must never interpolate raw path characters"
        );
        let zip_b64 = crate::prereqs::encode_base64(zip.to_string_lossy().as_bytes());
        let dst_b64 = crate::prereqs::encode_base64(dst.to_string_lossy().as_bytes());
        assert!(script.contains(&format!("FromBase64String('{zip_b64}')")));
        assert!(script.contains(&format!("FromBase64String('{dst_b64}')")));
        assert!(script.contains("Expand-Archive -Force -LiteralPath $zip -DestinationPath $dst"));

        let encoded = crate::prereqs::encode_powershell_encoded_command(&script);
        let raw = crate::import::decode_base64(&encoded).unwrap();
        let utf16: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        assert_eq!(String::from_utf16(&utf16).unwrap(), script);
    }
