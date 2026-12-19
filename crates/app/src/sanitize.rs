//! Text sanitization and privacy-mode redaction for untrusted external strings and OS user paths.

/// Returns `true` for Unicode Bidirectional override/isolate controls that can visually spoof
/// filenames, URLs, or PlayOnline handles (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E/F`, `U+061C`).
#[inline]
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Strips Unicode BiDi override/isolate codepoints and C0/C1 control characters from untrusted
/// remote or external strings (RSS headlines, FFXIAH item names, PlayOnline mail, errors) and
/// bounds length to `max_chars`.
pub fn sanitize_ui_text(raw: &str, max_chars: usize, allow_newlines: bool) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut prev_cr = false;
    for ch in raw.chars() {
        if ch == '\r' {
            prev_cr = true;
            let mapped = if allow_newlines { '\n' } else { ' ' };
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(mapped);
            count += 1;
            continue;
        }
        if ch == '\n' {
            if prev_cr {
                prev_cr = false;
                continue;
            }
            let mapped = if allow_newlines { '\n' } else { ' ' };
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(mapped);
            count += 1;
            continue;
        }
        prev_cr = false;
        if ch == '\t' {
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(' ');
            count += 1;
            continue;
        }
        if is_bidi_control(ch) || ch.is_control() {
            continue;
        }
        if count >= max_chars {
            out.push('…');
            return out;
        }
        out.push(ch);
        count += 1;
    }
    out
}

fn replace_ascii_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_string();
    }
    if !needle.is_ascii() {
        return haystack.replace(needle, replacement);
    }
    let h_low = haystack.to_ascii_lowercase();
    let n_low = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = h_low[cursor..].find(&n_low) {
        let start = cursor + rel;
        let end = start + needle.len();
        if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
            out.push_str(&haystack[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            let step = haystack[cursor..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(1);
            out.push_str(&haystack[cursor..cursor + step]);
            cursor += step;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn mask_known_user_dir_prefix(s: &str, prefix: &str, sep: char) -> String {
    let p_low = prefix.to_ascii_lowercase();
    let mut current = s.to_string();
    loop {
        let c_low = current.to_ascii_lowercase();
        let mut replaced = false;
        let mut search_from = 0usize;
        while let Some(rel) = c_low[search_from..].find(&p_low) {
            let start = search_from + rel;
            let user_start = start + prefix.len();
            if !current.is_char_boundary(start) || !current.is_char_boundary(user_start) {
                search_from = user_start.min(current.len());
                continue;
            }
            let rest = &current[user_start..];
            let seg_len = rest
                .find([sep, '/', '\\', ' ', '"', '\'', ')'])
                .unwrap_or(rest.len());
            let seg = &rest[..seg_len];
            if !seg.is_empty() && seg != "<user>" && seg != "Public" && seg != "Default" {
                let mut next = String::with_capacity(current.len());
                next.push_str(&current[..user_start]);
                next.push_str("<user>");
                next.push_str(&rest[seg_len..]);
                current = next;
                replaced = true;
                break;
            }
            search_from = user_start + seg_len.max(1);
            if search_from >= current.len() {
                break;
            }
        }
        if !replaced {
            break;
        }
    }
    current
}

fn redact_user_path_inner(
    raw: &str,
    privacy_mode: bool,
    home: Option<&str>,
    userprofile: Option<&str>,
    username: Option<&str>,
) -> String {
    let mut out = sanitize_ui_text(raw, 512, false);
    if !privacy_mode || out.is_empty() {
        return out;
    }
    for base in [home, userprofile].into_iter().flatten() {
        let trimmed = base.trim().trim_end_matches(['/', '\\']);
        if trimmed.len() >= 3 {
            out = replace_ascii_ci(&out, trimmed, "~");
            let slash = trimmed.replace('\\', "/");
            if slash != trimmed {
                out = replace_ascii_ci(&out, &slash, "~");
            }
            let backslash = trimmed.replace('/', "\\");
            if backslash != trimmed {
                out = replace_ascii_ci(&out, &backslash, "~");
            }
        }
    }
    for (prefix, sep) in [
        ("/home/", '/'),
        ("/Users/", '/'),
        ("/run/media/", '/'),
        ("/media/", '/'),
        (":\\Users\\", '\\'),
        (":/Users/", '/'),
    ] {
        out = mask_known_user_dir_prefix(&out, prefix, sep);
    }
    if let Some(u) = username.map(str::trim).filter(|u| u.len() >= 2) {
        out = replace_ascii_ci(&out, &format!("/{u}/"), "/<user>/");
        out = replace_ascii_ci(&out, &format!("\\{u}\\"), "\\<user>\\");
    }
    out
}

/// Redacts OS user home directories (`$HOME`, `%USERPROFILE%`, `C:\Users\<Name>`, `/home/<user>`)
/// when `privacy_mode` is enabled, and strips BiDi/control characters unconditionally.
pub fn redact_user_path(raw: &str, privacy_mode: bool) -> String {
    if !privacy_mode {
        return sanitize_ui_text(raw, 512, false);
    }
    let home = std::env::var("HOME").ok();
    let userprofile = std::env::var("USERPROFILE").ok();
    let username = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("USERNAME").ok());
    redact_user_path_inner(
        raw,
        true,
        home.as_deref(),
        userprofile.as_deref(),
        username.as_deref(),
    )
}

fn redact_sensitive_accounts(
    raw: &str,
    privacy_mode: bool,
    accounts: &[crystal_core::AccountView],
) -> String {
    let mut out = sanitize_ui_text(raw, 1024, false);
    if !privacy_mode || out.is_empty() {
        return out;
    }
    for acc in accounts {
        let pol = acc.pol_id.trim();
        if !pol.is_empty() && pol != "••••••••" {
            out = replace_ascii_ci(&out, pol, "••••••••");
        }
        let raw_name = acc.raw_name.trim();
        if !raw_name.is_empty() && !raw_name.eq_ignore_ascii_case(&acc.display_name) {
            out = replace_ascii_ci(&out, raw_name, &acc.display_name);
        }
        let id = acc.id.trim();
        if id.len() >= 3 && !matches!(id, "main" | "alt-1" | "lsb-1") {
            out = replace_ascii_ci(&out, id, &acc.display_name);
        }
        match &acc.target {
            crystal_ipc::ServerTarget::LandSandBoat { host, .. } => {
                let h = host.trim();
                if h.len() >= 3
                    && h != "••••••••"
                    && h != "127.0.0.1"
                    && !h.eq_ignore_ascii_case("localhost")
                {
                    out = replace_ascii_ci(&out, h, "<private-host>");
                }
            }
            crystal_ipc::ServerTarget::ExternalBootloader { exe_path, .. } => {
                let p = exe_path.trim();
                if p.len() >= 3 && p != "••••••••" {
                    out = replace_ascii_ci(&out, p, "<bootloader>");
                }
            }
            crystal_ipc::ServerTarget::Retail { .. } => {}
        }
    }
    redact_user_path(&out, true)
}

/// Redacts account raw names, account IDs, PlayOnline IDs, private-server hosts, and OS user
/// paths from dynamic status/log/error strings when `snap.settings.privacy_mode` is enabled.
pub fn redact_sensitive_text(raw: &str, snap: &crystal_core::AppSnapshot) -> String {
    redact_sensitive_accounts(raw, snap.settings.privacy_mode, &snap.accounts)
}

fn is_stock_windower_profile(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default")
}

fn is_stock_ashita_ini(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("default")
        || trimmed.eq_ignore_ascii_case("default.ini")
        || trimmed.eq_ignore_ascii_case("example-retail.ini")
        || trimmed.eq_ignore_ascii_case("example-private.ini")
        || trimmed.eq_ignore_ascii_case("example-privateserver.ini")
}

/// Returns `true` when an Ashita v4 startup script filename is empty or the stock `"default.txt"`.
pub(crate) fn is_stock_ashita_script(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("default")
        || trimmed.eq_ignore_ascii_case("default.txt")
}

/// Formats a Windower 4 profile name for UI display, stripping BiDi/control chars and masking
/// custom user-named profiles when `privacy_mode` is enabled while keeping empty/`"Default"` readable.
pub(crate) fn display_profile_name(name: &str, privacy_mode: bool) -> String {
    let clean = sanitize_ui_text(name, 64, false);
    if !privacy_mode || is_stock_windower_profile(&clean) {
        clean
    } else {
        crystal_core::phrase("Profile (hidden)", "プロファイル (非表示)").to_string()
    }
}

/// Formats an Ashita v4 boot `.ini` filename for UI display, stripping BiDi/control chars and
/// masking custom user-named configs when `privacy_mode` is enabled while keeping stock/example names readable.
pub(crate) fn display_ashita_ini_name(name: &str, privacy_mode: bool) -> String {
    let clean = sanitize_ui_text(name, 64, false);
    if !privacy_mode || is_stock_ashita_ini(&clean) {
        clean
    } else {
        crystal_core::phrase("Custom config (hidden)", "カスタム設定 (非表示)").to_string()
    }
}

/// Formats an Ashita v4 startup script filename for UI display, stripping BiDi/control chars and
/// masking custom user-named scripts when `privacy_mode` is enabled while keeping empty/`"default.txt"` readable.
pub(crate) fn display_ashita_script_name(name: &str, privacy_mode: bool) -> String {
    let clean = sanitize_ui_text(name, 64, false);
    if !privacy_mode || is_stock_ashita_script(&clean) {
        clean
    } else {
        crystal_core::phrase("Custom script (hidden)", "カスタムスクリプト (非表示)").to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn sanitize_ui_text_strips_bidi_and_control_chars_and_bounds_length() {
        let spoof = "Update\u{202E}gpj.exe\u{202C}\x07\r\nLine2\u{2066}iso";
        assert_eq!(sanitize_ui_text(spoof, 100, false), "Updategpj.exe Line2iso");
        assert_eq!(sanitize_ui_text(spoof, 100, true), "Updategpj.exe\nLine2iso");
        assert_eq!(sanitize_ui_text("abcdefgh", 5, false), "abcde…");
    }

    #[core::prelude::v1::test]
    fn redact_user_path_masks_unix_and_windows_homes_when_privacy_enabled() {
        let linux_p = "/home/alice/Games/ffxi-retail-us/drive_c";
        assert_eq!(
            redact_user_path_inner(linux_p, false, Some("/home/alice"), None, Some("alice")),
            linux_p
        );
        assert_eq!(
            redact_user_path_inner(linux_p, true, Some("/home/alice"), None, Some("alice")),
            "~/Games/ffxi-retail-us/drive_c"
        );
        let win_p = r"C:\Users\RealName\AppData\Roaming\CrystalLauncher";
        assert_eq!(
            redact_user_path_inner(win_p, true, None, Some(r"C:\Users\RealName"), Some("RealName")),
            r"~\AppData\Roaming\CrystalLauncher"
        );
        let win_slash = "D:/Users/Streamer/Games/PlayOnline";
        assert_eq!(
            redact_user_path_inner(win_slash, true, None, None, None),
            "D:/Users/<user>/Games/PlayOnline"
        );
        let media = "/run/media/streamer/NVMe/FFXI";
        assert_eq!(
            redact_user_path_inner(media, true, None, None, None),
            "/run/media/<user>/NVMe/FFXI"
        );
        let jp_win = r"C:\Users\太郎\AppData\Roaming\CrystalLauncher";
        assert_eq!(
            redact_user_path_inner(jp_win, true, None, Some(r"C:\Users\太郎"), Some("太郎")),
            r"~\AppData\Roaming\CrystalLauncher"
        );
        let jp_drive = r"D:\Users\花子\Games\FINAL FANTASY XI";
        assert_eq!(
            redact_user_path_inner(jp_drive, true, None, None, None),
            r"D:\Users\<user>\Games\FINAL FANTASY XI"
        );
    }

    fn sample_redact_account(
        index: usize,
        pol_id: &str,
        target: crystal_ipc::ServerTarget,
    ) -> crystal_core::AccountView {
        let is_private = target.is_private();
        crystal_core::AccountView {
            index,
            id: format!("acc-{index}"),
            display_name: format!("Account {}", index + 1),
            raw_name: format!("Account {}", index + 1),
            pol_id: pol_id.into(),
            checked: true,
            selected: false,
            is_private,
            server_label: "Retail".into(),
            target,
            install_id: "retail-us".into(),
            hook: crystal_ipc::HookLayer::Windower4,
            windower_profile: None,
            ashita_ini: None,
            portrait: None,
            eco: crystal_ipc::EcoMode::Full,
            asset_pool: None,
            effective_asset_pool: crystal_ipc::AssetPoolSize::Stock,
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
            virtual_dwords: std::collections::BTreeMap::new(),
            effective_dwords: std::collections::BTreeMap::new(),
            overrides: crystal_core::AccountOverrideDiagnostics::default(),
            pad_flags: [false; 6],
            padsin: [0; 32],
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            session_elapsed_label: None,
            session_started_clock: None,
            has_saved_credentials: true,
            has_totp: false,
            lsb_cert_fingerprint: None,
            lamp: crystal_core::AccountLamp::Ready,
            status_text: "Ready".into(),
            shutting_down: false,
            pre_signing_in: false,
            needs_otp: false,
            telemetry: crystal_ipc::Telemetry::default(),
        }
    }

    #[core::prelude::v1::test]
    fn redact_sensitive_accounts_preserves_masked_bullets_when_private_accounts_exist() {
        let masked_accounts = vec![
            sample_redact_account(
                0,
                "••••••••",
                crystal_ipc::ServerTarget::Retail {
                    region: crystal_ipc::Region::Us,
                },
            ),
            sample_redact_account(
                1,
                "",
                crystal_ipc::ServerTarget::LandSandBoat {
                    name: "Private Server".into(),
                    host: "••••••••".into(),
                    auth_port: 54231,
                    data_port: 54230,
                    view_port: 54001,
                    tls: false,
                    hairpin: false,
                    fingerprint_sha256: None,
                },
            ),
            sample_redact_account(
                2,
                "",
                crystal_ipc::ServerTarget::ExternalBootloader {
                    name: "Private Server".into(),
                    exe_path: "••••••••".into(),
                    args: Vec::new(),
                },
            ),
        ];
        let msg = "Sign-in error for •••••••• (token ••••••••)";
        assert_eq!(redact_sensitive_accounts(msg, true, &masked_accounts), msg);

        let unmasked_accounts = vec![
            sample_redact_account(
                0,
                "ABCD1234",
                crystal_ipc::ServerTarget::Retail {
                    region: crystal_ipc::Region::Us,
                },
            ),
            sample_redact_account(
                1,
                "",
                crystal_ipc::ServerTarget::LandSandBoat {
                    name: "MyLSB".into(),
                    host: "play.secret-lsb.org".into(),
                    auth_port: 54231,
                    data_port: 54230,
                    view_port: 54001,
                    tls: false,
                    hairpin: false,
                    fingerprint_sha256: None,
                },
            ),
            sample_redact_account(
                2,
                "",
                crystal_ipc::ServerTarget::ExternalBootloader {
                    name: "Boot".into(),
                    exe_path: r"D:\Games\Boot\loader.exe".into(),
                    args: Vec::new(),
                },
            ),
        ];
        assert_eq!(
            redact_sensitive_accounts(
                r"Failed ABCD1234 on play.secret-lsb.org via D:\Games\Boot\loader.exe",
                true,
                &unmasked_accounts,
            ),
            "Failed •••••••• on <private-host> via <bootloader>"
        );
    }

    #[core::prelude::v1::test]
    fn display_hook_names_preserve_stock_and_mask_custom_in_privacy_mode() {
        // Off: custom names remain visible (while still stripping BiDi controls).
        assert_eq!(display_profile_name("MainChar", false), "MainChar");
        assert_eq!(
            display_profile_name("Main\u{202E}Char", false),
            "MainChar"
        );
        assert_eq!(display_ashita_ini_name("horizon-main.ini", false), "horizon-main.ini");
        assert_eq!(display_ashita_script_name("main_char.txt", false), "main_char.txt");

        // On: stock/generic names stay readable (case-insensitively).
        for stock_prof in ["", "Default", "default", "DEFAULT"] {
            assert_eq!(display_profile_name(stock_prof, true), stock_prof);
        }
        for stock_ini in [
            "",
            "Default",
            "default.ini",
            "DEFAULT.INI",
            "example-retail.ini",
            "EXAMPLE-RETAIL.INI",
            "example-private.ini",
            "example-privateserver.ini",
        ] {
            assert_eq!(display_ashita_ini_name(stock_ini, true), stock_ini);
        }
        for stock_script in ["", "Default", "default.txt", "DEFAULT.TXT"] {
            assert_eq!(display_ashita_script_name(stock_script, true), stock_script);
        }

        // On: custom character/server profiles, INIs, and scripts are masked.
        for custom_prof in ["MainChar", "Asura-WHM", "HorizonAlt", "default-alt"] {
            assert_eq!(display_profile_name(custom_prof, true), "Profile (hidden)");
        }
        for custom_ini in ["horizon.ini", "catseyexi-main.ini", "example-myserver.ini", "mychar.ini"] {
            assert_eq!(
                display_ashita_ini_name(custom_ini, true),
                "Custom config (hidden)"
            );
        }
        for custom_script in ["mainchar.txt", "horizon_boot.txt", "alt-default.txt"] {
            assert_eq!(
                display_ashita_script_name(custom_script, true),
                "Custom script (hidden)"
            );
        }
    }
}
