use super::scope_bar::{
    conflict_amber_row, domain_section_header, reg_key_tag, render_scope_bar, row_override_chip,
    ScopeBarKind,
};
use super::{
    dword_dropdown, dword_toggle, stepped_slider, DwordDropdown, DwordScope, DwordToggle,
    SettingsDropdown,
};
use crate::theme::SkylineTheme;
use crate::widgets::{bold_txt, card, card_heading, hbetween, hstack, mono_txt, pane_title, txt, vstack};
use crate::CrystalApp;
use crystal_core::{t, AccountView, AppSnapshot, EngineAction};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Resolves the amber conflict message for `[0035]` `"Play sound in the background"` when either
/// global `mute_bg_boxes` or per-account `mute_in_background` forces unfocused audio mute.
fn bg_sound_conflict_message(
    global_mute_bg_boxes: bool,
    accounts: &[AccountView],
    scoped_acc: Option<&AccountView>,
    bg_snd: bool,
) -> Option<String> {
    if !bg_snd {
        return None;
    }
    if global_mute_bg_boxes {
        return Some(t("Overridden by global 'Mute background boxes' in Features → Clients.").into());
    }
    if let Some(a) = scoped_acc {
        return a.mute_in_background.then(|| {
            t("Overridden by per-account 'Mute in background' in Features → Clients.").into()
        });
    }
    let muted_hits: Vec<&AccountView> = accounts
        .iter()
        .filter(|a| {
            a.mute_in_background && a.effective_dwords.get("0035").copied().unwrap_or(1) != 0
        })
        .collect();
    match muted_hits.as_slice() {
        [] => None,
        [only] => {
            let base = t("Overridden by per-account 'Mute in background' in Features → Clients.");
            if accounts.len() > 1 {
                Some(format!("{}: {base}", only.display_name))
            } else {
                Some(base.into())
            }
        }
        many => Some(format!(
            "Overridden by 'Mute in background' on {} accounts in Features → Clients.",
            many.len()
        )),
    }
}

/// Renders the `Settings -> Sound & interface` pane with top Scope Bar and `FFXI REGISTRY` badge.
pub(super) fn render_sound_pane(
    snap: &AppSnapshot,
    scope_global: bool,
    open_dd: Option<SettingsDropdown>,
    copy_menu_open: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let scope = match acc {
        Some(a) if !scope_global => DwordScope::Account(a),
        _ => DwordScope::Global(&snap.default_ffxi_dwords),
    };
    let font_presets = [
        (2u32, t("Uncompressed (best)")),
        (1, t("High")),
        (0, t("Compressed")),
    ];

    let sound_en = scope.read("0007", 1) != 0;
    let max_snd = scope.read("0029", 20).clamp(12, 20);
    let bg_snd = scope.read("0035", 1) != 0;
    let full_res_shot = scope.read("0043", 1) != 0;
    let hw_mouse = scope.read("0021", 1) != 0;
    let font_type = scope.read("0036", 2);
    let intro_movie = scope.read("0022", 0) != 0;
    let simple_char = scope.read("0023", 0) != 0;
    let max_snd_override = scope.override_info(&["0029"]);
    let max_snd_acc_idx = match scope {
        DwordScope::Account(a) => Some(a.index),
        DwordScope::Global(_) => None,
    };
    let scoped_acc = match scope {
        DwordScope::Account(a) => Some(a),
        DwordScope::Global(_) => None,
    };
    let bg_sound_conflict = bg_sound_conflict_message(
        snap.settings.mute_bg_boxes,
        &snap.accounts,
        scoped_acc,
        bg_snd,
    );

    vstack(16.0)
        .child(pane_title(t("Sound & interface"), theme))
        .child(render_scope_bar(
            snap,
            ScopeBarKind::Sound,
            scope_global,
            open_dd,
            copy_menu_open,
            theme,
            cx,
        ))
        .child(domain_section_header(
            "FFXI REGISTRY",
            theme.gold,
            "Virtualized HKLM\\…\\FinalFantasyXI audio & interface keys — zero Windows registry writes",
            theme,
        ))
        .child(
            card(0.0, 0.0, theme)
                .child(
                    div()
                        .px(px(16.0))
                        .pt(px(16.0))
                        .pb(px(6.0))
                        .child(card_heading(
                            t("Sound"),
                            t("Music, effects and when the game plays them."),
                            theme,
                        )),
                )
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-snd-en",
                        title: t("Sound"),
                        reg_code: "0007",
                        desc: t("All game music and sound effects."),
                        scope,
                        key: "0007",
                        on: sound_en,
                    },
                    theme,
                    cx,
                ))
                .child(
                    hbetween(16.0)
                        .px(px(16.0))
                        .py(px(14.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            vstack(2.0)
                                .flex_1()
                                .min_w_0()
                                .child(
                                    hstack(6.0)
                                        .flex_wrap()
                                        .child(bold_txt(14.0, theme.ink, t("Maximum sounds")))
                                        .child(reg_key_tag("0029", theme))
                                        .when_some(max_snd_override, |row, (i, is_custom)| {
                                            row.child(row_override_chip(
                                                is_custom,
                                                "0029",
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.dispatch(
                                                        EngineAction::ClearAccountDwordOverride {
                                                            idx: i,
                                                            keys: vec!["0029".into()],
                                                        },
                                                        cx,
                                                    );
                                                }),
                                            ))
                                        }),
                                )
                                .child(txt(
                                    12.0,
                                    theme.sub,
                                    t("How many effects can play at once, from 12 to 20."),
                                )),
                        )
                        .child(
                            hstack(12.0)
                                .flex_shrink_0()
                                .child(stepped_slider(
                                    "snd-step",
                                    12..=20,
                                    max_snd,
                                    18.0,
                                    theme,
                                    move |v, this, cx| {
                                        let action = match max_snd_acc_idx {
                                            Some(idx) => EngineAction::SetAccountDword {
                                                idx,
                                                key: "0029".into(),
                                                value: v,
                                            },
                                            None => EngineAction::SetGlobalDword {
                                                key: "0029".into(),
                                                value: v,
                                            },
                                        };
                                        this.dispatch(action, cx);
                                    },
                                    cx,
                                ))
                                .child(
                                    mono_txt(13.0, theme.ink, max_snd.to_string())
                                        .w(px(24.0))
                                        .font_weight(FontWeight::SEMIBOLD),
                                ),
                        ),
                )
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-snd-bg",
                        title: t("Play sound in the background"),
                        reg_code: "0035",
                        desc: t("Keep the audio on while another window is in front."),
                        scope,
                        key: "0035",
                        on: bg_snd,
                    },
                    theme,
                    cx,
                ))
                .when_some(bg_sound_conflict, |c, msg| {
                    c.child(div().px(px(16.0)).pb(px(12.0)).pt(px(4.0)).child(
                        conflict_amber_row(msg, None, theme),
                    ))
                }),
        )
        .child(
            card(0.0, 0.0, theme)
                .child(
                    div()
                        .px(px(16.0))
                        .pt(px(16.0))
                        .pb(px(6.0))
                        .child(card_heading(
                            t("Screenshots"),
                            t("Screenshot capture resolution."),
                            theme,
                        )),
                )
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-shot-fullres",
                        title: t("Save at display resolution"),
                        reg_code: "0043",
                        desc: t("Capture at the window's full size rather than the game's base size."),
                        scope,
                        key: "0043",
                        on: full_res_shot,
                    },
                    theme,
                    cx,
                )),
        )
        .child(
            card(0.0, 0.0, theme)
                .child(
                    div()
                        .px(px(16.0))
                        .pt(px(16.0))
                        .pb(px(6.0))
                        .child(card_heading(
                            t("Interface"),
                            t("The cursor, text and what you see as the game starts."),
                            theme,
                        )),
                )
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-hw-mouse",
                        title: t("Hardware mouse cursor"),
                        reg_code: "0021",
                        desc: t("Use the Windows cursor, which stays smooth at any frame rate."),
                        scope,
                        key: "0021",
                        on: hw_mouse,
                    },
                    theme,
                    cx,
                ))
                .child(
                    div()
                        .px(px(16.0))
                        .py(px(14.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(dword_dropdown(
                            DwordDropdown {
                                title: t("Font type"),
                                reg_code: "0036",
                                desc: t("How on-screen text is drawn. Uncompressed is the sharpest."),
                                key: "0036",
                                reset_keys: &["0036"],
                                cur_val: font_type,
                                options: &font_presets,
                                dd: SettingsDropdown::FontType,
                                open_dd,
                                scope,
                            },
                            theme,
                            cx,
                        )),
                )
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-opening-movie",
                        title: t("Opening movie"),
                        reg_code: "0022",
                        desc: t("Play the introduction movie when the game starts."),
                        scope,
                        key: "0022",
                        on: intro_movie,
                    },
                    theme,
                    cx,
                ))
                .child(dword_toggle(
                    DwordToggle {
                        id: "set-simple-char",
                        title: t("Simplified character creation"),
                        reg_code: "0023",
                        desc: t("Lighter visuals on the character creation screen."),
                        scope,
                        key: "0023",
                        on: simple_char,
                    },
                    theme,
                    cx,
                )),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_page::scope_bar::DEFAULT_PAD_FLAGS;
    use crystal_core::{AccountLamp, AccountOverrideDiagnostics, FFXI_XINPUT_DEFAULT_PADSIN};
    use crystal_ipc::{AssetPoolSize, EcoMode, HookLayer, Region, ServerTarget};

    fn mk_acc(name: &str, mute_bg: bool, dword_0035: Option<u32>) -> AccountView {
        let mut effective_dwords = std::collections::BTreeMap::new();
        if let Some(v) = dword_0035 {
            effective_dwords.insert("0035".into(), v);
        }
        AccountView {
            index: 0,
            id: name.to_ascii_lowercase(),
            raw_name: name.into(),
            display_name: name.into(),
            pol_id: String::new(),
            checked: true,
            selected: true,
            is_private: false,
            server_label: String::new(),
            target: ServerTarget::Retail { region: Region::Us },
            install_id: "i1".into(),
            hook: HookLayer::Windower4,
            windower_profile: None,
            ashita_ini: None,
            portrait: None,
            eco: EcoMode::Full,
            asset_pool: None,
            effective_asset_pool: AssetPoolSize::Stock,
            mute_in_background: mute_bg,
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
            effective_dwords,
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
            lamp: AccountLamp::Ready,
            status_text: String::new(),
            shutting_down: false,
            pre_signing_in: false,
            needs_otp: false,
            telemetry: Default::default(),
        }
    }

    #[core::prelude::v1::test]
    fn bg_sound_conflict_reports_per_account_mute_in_background_and_global_mute() {
        let main = mk_acc("Main", false, Some(1));
        let alt1 = mk_acc("Alt1", true, Some(1));
        let alt2 = mk_acc("Alt2", true, Some(1));
        let alt_0035_off = mk_acc("AltOff", true, Some(0));

        // When [0035] is OFF, no conflict banner is shown.
        assert_eq!(
            bg_sound_conflict_message(true, std::slice::from_ref(&alt1), Some(&alt1), false),
            None
        );

        // Global mute takes precedence.
        let global_msg =
            bg_sound_conflict_message(true, std::slice::from_ref(&main), Some(&main), true)
                .expect("global conflict");
        assert!(global_msg.contains("global 'Mute background boxes'"));

        // Account scope: per-account mute_in_background shows conflict even when global mute is OFF.
        assert_eq!(
            bg_sound_conflict_message(false, std::slice::from_ref(&main), Some(&main), true),
            None
        );
        let acc_msg =
            bg_sound_conflict_message(false, std::slice::from_ref(&alt1), Some(&alt1), true)
                .expect("per-account conflict");
        assert!(acc_msg.contains("per-account 'Mute in background'"));

        // Global scope: summarizes accounts whose mute_in_background overrides active [0035].
        let one_of_two =
            bg_sound_conflict_message(false, &[main.clone(), alt1.clone(), alt_0035_off], None, true)
                .expect("single muted account conflict");
        assert!(one_of_two.contains("Alt1"));
        assert!(one_of_two.contains("Mute in background"));

        let multi = bg_sound_conflict_message(false, &[main, alt1, alt2], None, true)
            .expect("multi account conflict");
        assert!(multi.contains("2 accounts"));
    }
}
