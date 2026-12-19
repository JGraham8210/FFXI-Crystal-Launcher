use super::draft::{
    commit_sheet_draft, format_totp_preview_code, resolve_sheet_idx, AccountSheetDraft,
    SheetDropdown, SheetField,
};
use crate::sanitize::{display_ashita_ini_name, display_profile_name};
use crate::settings_page::scope_bar::effective_asset_pool_override;
use crate::settings_page::SettingsTab;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, asset_pool_badge, bold_txt, dropdown_trigger, eco_mode_options,
    format_live_telemetry_parts, hbetween, hstack, icon, inline_menu, labeled_checkbox,
    menu_check_item, mono_txt, pill_badge, redact_sensitive_text, redact_user_path, seg_options,
    text_input_box, txt, vstack, TextInput, WindowerLaunchState,
};
use crate::{CrystalApp, Page};
use crystal_core::locale::fmt;
use crystal_core::{
    is_japanese, t, AccountLamp, AccountView, AppSnapshot, EngineAction, HookManagerTool,
    Installation,
};
use crystal_ipc::{AssetPoolSize, HookLayer};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn render_launch_and_status_sections(
    acc: &AccountView,
    snap: &AppSnapshot,
    draft: &AccountSheetDraft,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let privacy_on = snap.settings.privacy_mode;
    let is_live = acc.lamp == AccountLamp::Game || (acc.lamp == AccountLamp::Working && !acc.pre_signing_in);
    let auto_login_on = acc.auto_login_slot.is_some();
    let hooks = [
        (HookLayer::Windower4, "Windower"),
        (HookLayer::Ashita4, "Ashita"),
        (HookLayer::Vanilla, t("Vanilla")),
    ];
    let hook_help = match acc.hook {
        HookLayer::Windower4 => t("Signs in without PlayOnline and starts the game through Windower."),
        HookLayer::Ashita4 => t("Signs in without PlayOnline and starts the game through Ashita v4."),
        HookLayer::Vanilla => t("Starts FINAL FANTASY XI directly with no external hook layer."),
    };
    let cur_bg_fps = acc.eco.target_fps();
    let bg_fps_presets: [(u8, &'static str); 6] = [
        (10, "10"),
        (12, "12"),
        (15, "15"),
        (20, "20"),
        (30, "30"),
        (60, "60"),
    ];
    let cur_windower_label = acc
        .windower_profile
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|p| display_profile_name(p, privacy_on))
        .unwrap_or_else(|| t("Default (Windower's default profile)").into());
    let cur_windower_path_label = acc
        .windower_path
        .as_deref()
        .map(|path| redact_user_path(path, privacy_on))
        .unwrap_or_else(|| t("Default (launcher setting)").into());
    let cur_ashita_label = acc
        .ashita_ini
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|ini| display_ashita_ini_name(ini, privacy_on))
        .unwrap_or_else(|| t("Auto (default boot config)").into());
    let cur_slot_label = fmt::slot_label(acc.auto_login_slot.unwrap_or(1));
    let status_dot = match acc.lamp {
        AccountLamp::Game | AccountLamp::Working => theme.ice,
        AccountLamp::SignedIn | AccountLamp::Ready => theme.ok,
        AccountLamp::Code => theme.warn,
        AccountLamp::Error => theme.danger,
        AccountLamp::Off => theme.faint,
    };
    let is_signed_in = acc.lamp == AccountLamp::SignedIn;
    let draft_has_retail_creds = acc.has_saved_credentials
        || (!draft.pol_password.trim().is_empty() && !draft.password.trim().is_empty());
    let has_pol_id = !draft.pol_id.trim().is_empty()
        || (draft.opened_in_privacy && !acc.pol_id.trim().is_empty());
    let can_presign = !draft.is_private
        && !is_live
        && !is_signed_in
        && !acc.pre_signing_in
        && draft_has_retail_creds
        && has_pol_id;

    vstack(16.0)
                        .child(div().pt(px(8.0)).child(eyebrow(t("LAUNCH"), theme)))
                        .child(
                            vstack(5.0)
                                .child(field_label(t("Launch with"), theme))
                                .child(seg_options(
                                    "sheet-hook",
                                    36.0,
                                    hooks.into_iter().map(|(h, lbl)| (h, lbl, acc.hook == h)),
                                    theme,
                                    |hook, this, cx| {
                                        this.sheet_draft.open_dropdown = None;
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            this.dispatch(EngineAction::UpdateAccountHook { idx: live_idx, hook }, cx);
                                        }
                                    },
                                    cx,
                                ))
                                .child(txt(11.5, theme.faint, hook_help)),
                        )
                        .when(acc.hook == HookLayer::Windower4, |el| {
                            el.child(
                                vstack(6.0)
                                    .child(render_windower_path_dropdown(
                                        &cur_windower_path_label,
                                        &snap.settings.windower_paths,
                                        acc.windower_path_index,
                                        draft.open_dropdown == Some(SheetDropdown::WindowerPath),
                                        privacy_on,
                                        theme,
                                        cx,
                                    ))
                                    .child(optional_profile_dropdown(
                                        ProfileDropdownSpec {
                                            slug: "wprof",
                                            label: t("Windower profile"),
                                            default_opt: t("Default (Windower's default profile)"),
                                            cur_label: &cur_windower_label,
                                            items: &snap.windower_profiles,
                                            current: acc.windower_profile.as_deref(),
                                            dd: SheetDropdown::WindowerProfile,
                                            open: draft.open_dropdown == Some(SheetDropdown::WindowerProfile),
                                            privacy_on,
                                            format_item: display_profile_name,
                                        },
                                        theme,
                                        |live_idx, val| EngineAction::SetAccountWindowerProfile { idx: live_idx, profile: val },
                                        cx,
                                    ))
                                    .child(
                                        hstack(5.0)
                                            .id("sheet-manage-windower-addons")
                                            .cursor_pointer()
                                            .hover(|s| s.opacity(0.82))
                                            .active(|s| s.opacity(0.70))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.open_addons_manager(Some(HookManagerTool::Windower4), None, cx);
                                            }))
                                            .child(icon("icons/sliders.svg", 12.0, 12.0, theme.ice))
                                            .child(bold_txt(11.5, theme.ice, t("Manage addons & plugins")).whitespace_nowrap())
                                            .child(icon("icons/chevron-right.svg", 11.0, 11.0, theme.ice)),
                                    ),
                            )
                            .when(snap.windower_exe_available, |col| {
                                let win_state = WindowerLaunchState::from_snapshot(snap);
                                col.child(
                                    hstack(8.0)
                                        .child(
                                            action_btn(
                                                "sheet-edit-windower-profiles",
                                                win_state.button_label(),
                                                win_state.needs_dotnet && !win_state.is_busy(),
                                                theme,
                                                cx.listener(move |this, _, _, cx| win_state.dispatch(this, true, cx)),
                                            )
                                            .flex_shrink_0()
                                            .whitespace_nowrap(),
                                        )
                                        .child(
                                            txt(
                                                11.5,
                                                if win_state.needs_dotnet { theme.warn } else { theme.faint },
                                                if win_state.needs_dotnet {
                                                    t("Windower.exe requires .NET 4.8 in the Wine prefix (not Wine Mono).")
                                                } else {
                                                    t("Manage plugins, addons, settings, and profiles.")
                                                },
                                            )
                                            .flex_1()
                                            .min_w_0(),
                                        ),
                                )
                            })
                        })
                        .when(acc.hook == HookLayer::Ashita4, |el| {
                            let acc_ini = acc.ashita_ini.clone();
                            el.child(
                                vstack(6.0)
                                    .child(optional_profile_dropdown(
                                        ProfileDropdownSpec {
                                            slug: "aini",
                                            label: t("Ashita boot config"),
                                            default_opt: t("Auto (default boot config)"),
                                            cur_label: &cur_ashita_label,
                                            items: &snap.ashita_inis,
                                            current: acc.ashita_ini.as_deref(),
                                            dd: SheetDropdown::AshitaIni,
                                            open: draft.open_dropdown == Some(SheetDropdown::AshitaIni),
                                            privacy_on,
                                            format_item: display_ashita_ini_name,
                                        },
                                        theme,
                                        |live_idx, val| EngineAction::SetAccountAshitaIni { idx: live_idx, ini: val },
                                        cx,
                                    ))
                                    .child(
                                        hstack(5.0)
                                            .id("sheet-manage-ashita-addons")
                                            .cursor_pointer()
                                            .hover(|s| s.opacity(0.82))
                                            .active(|s| s.opacity(0.70))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.open_addons_manager(
                                                    Some(HookManagerTool::Ashita4),
                                                    acc_ini.as_deref(),
                                                    cx,
                                                );
                                            }))
                                            .child(icon("icons/sliders.svg", 12.0, 12.0, theme.ice))
                                            .child(bold_txt(11.5, theme.ice, t("Manage addons & plugins")).whitespace_nowrap())
                                            .child(icon("icons/chevron-right.svg", 11.0, 11.0, theme.ice)),
                                    ),
                            )
                        })
                        .child(
                            vstack(8.0)
                                .child(labeled_checkbox(
                                    "sheet-autologin-check",
                                    t("Log in to a character automatically"),
                                    auto_login_on,
                                    false,
                                    theme,
                                    cx.listener(move |this, _, _, cx| {
                                        this.sheet_draft.open_dropdown = None;
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            this.dispatch(EngineAction::SetAccountAutoLogin { idx: live_idx, slot: (!auto_login_on).then_some(1) }, cx);
                                        }
                                    }),
                                ))
                                .when(acc.auto_login_slot.is_some(), |el| {
                                    let open = draft.open_dropdown == Some(SheetDropdown::CharSlot);
                                    el.child(
                                        vstack(5.0)
                                            .pl(px(28.0))
                                            .child(field_label(t("Character slot"), theme))
                                            .child(dropdown_trigger("sheet-slot-trigger", cur_slot_label, open, 38.0, theme, toggle_sheet_dd(SheetDropdown::CharSlot, cx)))
                                            .when(open, |list| {
                                                list.child(
                                                    inline_menu(theme)
                                                        .id("sheet-slot-list")
                                                        .max_h(px(180.0))
                                                        .overflow_y_scroll()
                                                        .children((1u8..=16u8).map(|slot| {
                                                            menu_check_item(SharedString::from(format!("sheet-slot-opt-{slot}")), fmt::slot_label(slot), acc.auto_login_slot == Some(slot), theme, cx.listener(move |this, _, _, cx| {
                                                                this.sheet_draft.open_dropdown = None;
                                                                if let Some(live_idx) = resolve_sheet_idx(this) {
                                                                    this.dispatch(EngineAction::SetAccountAutoLogin { idx: live_idx, slot: Some(slot) }, cx);
                                                                }
                                                            }))
                                                        })),
                                                )
                                            })
                                            .child(txt(11.5, theme.faint, t("Unavailable slots stay at character selection."))),
                                    )
                                }),
                        )
                        .when(!draft.is_private, |el| {
                            let pre_on = acc.effective_pre_sign_in;
                            let next_mode = if !pre_on == snap.settings.pre_sign_in { None } else { Some(!pre_on) };
                            el.child(
                                vstack(4.0)
                                    .child(labeled_checkbox(
                                        "sheet-presign-check",
                                        t("Pre-sign in when Crystal opens"),
                                        pre_on,
                                        false,
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            this.sheet_draft.open_dropdown = None;
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.dispatch(EngineAction::SetAccountPreSignIn { idx: live_idx, mode: next_mode }, cx);
                                            }
                                        }),
                                    ))
                                    .child(
                                        txt(
                                            11.5,
                                            theme.faint,
                                            t("Signs into PlayOnline in the background for instant Play. Turn off for shared accounts so opening Crystal won't kick anyone off."),
                                        )
                                        .pl(px(28.0)),
                                    ),
                            )
                        })
                        .child(render_install_dropdown(&snap.installations, &draft.install_id, privacy_on, draft.open_dropdown == Some(SheetDropdown::Installation), theme, cx))
                        .child(
                            vstack(5.0)
                                .child(
                                    hbetween(8.0)
                                        .flex_wrap()
                                        .child(field_label(t("Background power mode"), theme))
                                        .when(acc.overrides.xiris_bypasses_crystal_gfx, |row| {
                                            row.child(pill_badge(t("Bypassed on XIris"), theme.warn, false))
                                        }),
                                )
                                .child(seg_options(
                                    "sheet-eco",
                                    36.0,
                                    eco_mode_options(acc.eco).into_iter().map(|(lbl, mode, active)| (mode, lbl, active)),
                                    theme,
                                    |mode, this, cx| {
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            this.dispatch(EngineAction::SetAccountEco { idx: live_idx, mode }, cx);
                                        }
                                    },
                                    cx,
                                ))
                                .when_some(cur_bg_fps, |col, active_fps| {
                                    col.child(
                                        vstack(4.0)
                                            .pt(px(4.0))
                                            .child(txt(11.5, theme.sub, t("Background logic FPS")))
                                            .child(seg_options(
                                                "sheet-bgfps",
                                                36.0,
                                                bg_fps_presets.into_iter().map(|(fps, lbl)| (fps, lbl, active_fps == fps)),
                                                theme,
                                                |target_fps, this, cx| {
                                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                                        this.dispatch(EngineAction::SetAccountEcoFps { idx: live_idx, target_fps }, cx);
                                                    }
                                                },
                                                cx,
                                            )),
                                    )
                                }),
                        )
                        .child({
                            let global_pool = snap.settings.asset_pool;
                            let custom_pool = effective_asset_pool_override(acc.asset_pool, global_pool);
                            let pool_opts: [(Option<AssetPoolSize>, &'static str, bool); 5] = [
                                (None, t("Default"), custom_pool.is_none()),
                                (Some(AssetPoolSize::Stock), "192M", custom_pool == Some(AssetPoolSize::Stock)),
                                (Some(AssetPoolSize::Mb384), "384M", custom_pool == Some(AssetPoolSize::Mb384)),
                                (Some(AssetPoolSize::Mb512), "512M", custom_pool == Some(AssetPoolSize::Mb512)),
                                (Some(AssetPoolSize::Gb1), "1G", custom_pool == Some(AssetPoolSize::Gb1)),
                            ];
                            let pool_help = if custom_pool.is_none() {
                                format!(
                                    "Inheriting Global Default ({}). Raises FFXI's 192 MiB limit on next launch.",
                                    global_pool.short_label()
                                )
                            } else {
                                t("Custom override for this account. Raises FFXI's 192 MiB limit on next launch.").to_string()
                            };
                            vstack(5.0)
                                .child(
                                    hbetween(8.0)
                                        .flex_wrap()
                                        .child(field_label(t("Asset memory pool"), theme))
                                        .child(
                                            hstack(4.0)
                                                .id("sheet-edit-in-graphics")
                                                .px(px(6.0))
                                                .py(px(2.0))
                                                .rounded(px(5.0))
                                                .hover(move |s| s.bg(theme.fill2))
                                                .active(|s| s.opacity(0.78))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                                        this.dispatch(EngineAction::SelectAccount(live_idx), cx);
                                                    }
                                                    this.close_sheet(cx);
                                                    this.settings_scope_global = false;
                                                    this.page = Page::Settings;
                                                    this.settings_tab = SettingsTab::Graphics;
                                                    cx.notify();
                                                }))
                                                .child(bold_txt(11.5, theme.ice, t("Edit in Graphics")))
                                                .child(icon("icons/chevron-right.svg", 11.0, 11.0, theme.ice)),
                                        ),
                                )
                                .child(seg_options(
                                    "sheet-pool",
                                    36.0,
                                    pool_opts,
                                    theme,
                                    move |pool, this, cx| {
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            let effective_override =
                                                effective_asset_pool_override(pool, global_pool);
                                            this.dispatch(
                                                EngineAction::SetAccountAssetPool {
                                                    idx: live_idx,
                                                    pool: effective_override,
                                                },
                                                cx,
                                            );
                                        }
                                    },
                                    cx,
                                ))
                                .child(txt(11.5, theme.faint, pool_help))
                        })
                        .child(div().pt(px(8.0)).child(eyebrow(t("STATUS"), theme)))
                        .child(
                            vstack(8.0)
                                .px(px(14.0))
                                .py(px(12.0))
                                .rounded(px(10.0))
                                .border_1()
                                .border_color(theme.hairline)
                                .bg(theme.fill)
                                .child(
                                    hbetween(12.0)
                                        .flex_wrap()
                                        .child(
                                            hstack(8.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(div().w(px(7.0)).h(px(7.0)).flex_shrink_0().rounded(px(4.0)).bg(status_dot))
                                                .child(bold_txt(13.0, theme.ink, redact_sensitive_text(&acc.status_text, snap)).flex_1().min_w_0()),
                                        )
                                        .child(
                                            hstack(8.0)
                                                .flex_shrink_0()
                                                .when(is_signed_in, |el| el.child(action_btn("sheet-status-signout", t("Sign out"), false, theme, cx.listener(|this, _, _, cx| {
                                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                                        this.dispatch(EngineAction::SignOutOne(live_idx), cx);
                                                    }
                                                }))))
                                                .when(can_presign, |el| el.child(action_btn("sheet-status-signin", t("Sign in"), false, theme, cx.listener(|this, _, _, cx| {
                                                    if let Some(live_idx) = commit_sheet_draft(this, cx) {
                                                        this.dispatch(EngineAction::PreSignInOne(live_idx), cx);
                                                    }
                                                }))))
                                                .child(action_btn("sheet-status-act", if is_live { t("Shut down") } else { t("Play now") }, is_signed_in, theme, cx.listener(move |this, _, _, cx| {
                                                    if is_live {
                                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                                            this.dispatch(EngineAction::ShutdownOne(live_idx), cx);
                                                        }
                                                    } else if let Some(live_idx) = commit_sheet_draft(this, cx) {
                                                        this.dispatch(EngineAction::LaunchOne(live_idx), cx);
                                                    }
                                                }))),
                                        ),
                                )
                                .when(
                                    is_live && (acc.telemetry.fps > 0.05 || acc.telemetry.ram_mb > 0),
                                    |box_el| {
                                        let mut parts = format_live_telemetry_parts(&acc.telemetry, true);
                                        if let Some((pool_lbl, _)) = asset_pool_badge(acc, "pool", "pool fallback") {
                                            parts.push(pool_lbl);
                                        }
                                        if acc.telemetry.audio_muted {
                                            parts.push(t("Muted").into());
                                        }
                                        box_el.child(
                                            div()
                                                .pt(px(6.0))
                                                .border_t_1()
                                                .border_color(theme.hairline)
                                                .child(mono_txt(11.0, theme.sub, parts.join(" · "))),
                                        )
                                    },
                                ),
                        )
                        .child({
                            let total_mins = acc.playtime_secs / 60;
                            let playtime_label = if total_mins >= 60 {
                                fmt::playtime_hm(total_mins / 60, total_mins % 60)
                            } else if total_mins > 0 {
                                fmt::playtime_m(total_mins)
                            } else {
                                t("No recorded playtime").to_string()
                            };
                            let last_str = match acc.last_played.as_deref() {
                                Some(lp) if !lp.is_empty() => fmt::last_played(lp, &playtime_label),
                                _ => playtime_label,
                            };
                            let meta_el = if is_japanese() {
                                txt(11.5, theme.sub, last_str)
                            } else {
                                mono_txt(11.5, theme.sub, last_str)
                            };
                            hbetween(10.0)
                                .px(px(2.0))
                                .child(meta_el)
                                .child(action_btn("sheet-view-log", t("View log"), false, theme, cx.listener(|this, _, _, cx| {
                                    this.close_sheet(cx);
                                    this.page = Page::Logs;
                                    cx.notify();
                                })))
                        })
}

pub(super) fn focus_field(field: SheetField, cx: &mut Context<CrystalApp>) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.clear_transient_inputs();
        this.sheet_draft.active_field = Some(field);
        this.sheet_draft.open_dropdown = None;
        cx.notify();
    })
}

fn toggle_sheet_dd(dd: SheetDropdown, cx: &mut Context<CrystalApp>) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.sheet_draft.open_dropdown = (this.sheet_draft.open_dropdown != Some(dd)).then_some(dd);
        cx.notify();
    })
}

struct ProfileDropdownSpec<'a> {
    slug: &'static str,
    pub(super) label: &'static str,
    default_opt: &'static str,
    cur_label: &'a str,
    items: &'a [String],
    current: Option<&'a str>,
    dd: SheetDropdown,
    open: bool,
    privacy_on: bool,
    format_item: fn(&str, bool) -> String,
}

pub(super) fn build_profile_dropdown_options(
    default_opt: &'static str,
    items: &[String],
    current: Option<&str>,
    privacy_on: bool,
    format_item: fn(&str, bool) -> String,
) -> Vec<(Option<String>, String)> {
    let mut opts: Vec<(Option<String>, String)> = vec![(None, default_opt.into())];
    for it in items {
        opts.push((Some(it.clone()), format_item(it, privacy_on)));
    }
    if let Some(cur) = current
        && !opts.iter().any(|(v, _)| v.as_deref() == Some(cur))
    {
        opts.push((Some(cur.to_string()), format_item(cur, privacy_on)));
    }
    opts
}

fn render_windower_path_dropdown(
    current_label: &str,
    paths: &[String],
    current_index: Option<usize>,
    open: bool,
    privacy_on: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    vstack(5.0)
        .child(field_label(t("Windower path"), theme))
        .child(dropdown_trigger(
            "sheet-wpath-trigger",
            current_label.to_string(),
            open,
            38.0,
            theme,
            toggle_sheet_dd(SheetDropdown::WindowerPath, cx),
        ))
        .when(open, |box_el| {
            box_el.child(inline_menu(theme)
                .child(menu_check_item(
                    "sheet-wpath-opt-default",
                    t("Default (launcher setting)"),
                    current_index.is_none(),
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.sheet_draft.open_dropdown = None;
                        if let Some(live_idx) = resolve_sheet_idx(this) {
                            this.dispatch(EngineAction::SetAccountWindowerPath { idx: live_idx, path_index: None }, cx);
                        }
                    }),
                ))
                .children(paths.iter().enumerate().map(|(index, path)| {
                    menu_check_item(
                        SharedString::from(format!("sheet-wpath-opt-{index}")),
                        redact_user_path(path, privacy_on),
                        current_index == Some(index),
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.sheet_draft.open_dropdown = None;
                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                this.dispatch(EngineAction::SetAccountWindowerPath { idx: live_idx, path_index: Some(index) }, cx);
                            }
                        }),
                    )
                })))
        })
}

fn optional_profile_dropdown(
    p: ProfileDropdownSpec<'_>,
    theme: SkylineTheme,
    make_action: impl Fn(usize, Option<String>) -> EngineAction + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let opts = build_profile_dropdown_options(
        p.default_opt,
        p.items,
        p.current,
        p.privacy_on,
        p.format_item,
    );
    vstack(5.0)
        .child(field_label(p.label, theme))
        .child(dropdown_trigger(SharedString::from(format!("sheet-{}-trigger", p.slug)), p.cur_label.to_string(), p.open, 38.0, theme, toggle_sheet_dd(p.dd, cx)))
        .when(p.open, |box_el| {
            box_el.child(inline_menu(theme).children(opts.into_iter().enumerate().map(|(i, (val, lbl))| {
                let active = p.current == val.as_deref();
                menu_check_item(SharedString::from(format!("sheet-{}-opt-{i}", p.slug)), lbl, active, theme, cx.listener(move |this, _, _, cx| {
                    this.sheet_draft.open_dropdown = None;
                    if let Some(live_idx) = resolve_sheet_idx(this) {
                        this.dispatch(make_action(live_idx, val.clone()), cx);
                    }
                }))
            })))
        })
}

fn render_install_dropdown(
    installations: &[Installation],
    selected_id: &str,
    privacy_on: bool,
    open: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let cur_install = installations.iter().find(|i| i.id == selected_id);
    let cur_label = cur_install
        .map(|i| {
            if i.patch_locked {
                fmt::patch_locked_name(&i.name)
            } else {
                i.name.clone()
            }
        })
        .unwrap_or_else(|| t("Use the launcher's default game folder").into());
    let helper = match cur_install.map(|i| redact_user_path(&i.ffxi_dir, privacy_on)) {
        Some(dir) if !dir.is_empty() => fmt::path_label(&dir),
        _ => t("Pick a Retail or Patch-Locked Private Server installation.").into(),
    };
    vstack(5.0)
        .child(field_label(t("Game folder for this account"), theme))
        .child(dropdown_trigger("sheet-inst-trigger", cur_label, open, 38.0, theme, toggle_sheet_dd(SheetDropdown::Installation, cx)))
        .when(open, |el| {
            el.child(inline_menu(theme).children(installations.iter().enumerate().map(|(i, inst)| {
                let iid = inst.id.clone();
                let active = selected_id == inst.id;
                let safe_dir = redact_user_path(&inst.ffxi_dir, privacy_on);
                let title = if inst.patch_locked {
                    fmt::patch_locked_name(&inst.name)
                } else {
                    inst.name.clone()
                };
                hbetween(8.0)
                    .id(SharedString::from(format!("sheet-inst-opt-{i}")))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(6.0))
                    .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                    .hover(move |s| s.bg(theme.fill2))
                    .active(|s| s.opacity(0.82))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sheet_draft.install_id = iid.clone();
                        this.sheet_draft.open_dropdown = None;
                        cx.notify();
                    }))
                    .child(
                        vstack(2.0)
                            .flex_1()
                            .min_w_0()
                            .child(
                                txt(12.5, if active { theme.ice_hi } else { theme.ink }, title)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
                            )
                            .child(txt(11.0, theme.faint, safe_dir).overflow_hidden().whitespace_nowrap().text_ellipsis()),
                    )
                    .when(active, |r| r.child(txt(11.5, theme.ice, "✓").flex_shrink_0()))
            })))
        })
        .child(txt(11.5, theme.faint, helper))
}

pub(super) fn eyebrow(text: &'static str, theme: SkylineTheme) -> Div {
    bold_txt(10.5, theme.faint, t(text))
}

pub(super) fn field_label(text: &'static str, theme: SkylineTheme) -> Div {
    txt(12.5, theme.ink2, t(text)).font_weight(FontWeight::MEDIUM)
}

pub(super) struct SheetInput<'a> {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) placeholder: &'static str,
    pub(super) value: &'a str,
    pub(super) secret: bool,
    pub(super) focused: bool,
}

pub(super) fn input_field(
    p: SheetInput<'_>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(5.0)
        .child(field_label(p.label, theme))
        .child(text_input_box(p.id, TextInput { placeholder: p.placeholder, value: p.value, secret: p.secret, focused: p.focused, height: 38.0 }, theme, on_click))
}

pub(super) fn input_with_btn(
    p: SheetInput<'_>,
    btn: (&'static str, &'static str),
    theme: SkylineTheme,
    on_focus: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_btn: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(5.0)
        .child(field_label(p.label, theme))
        .child(
            hstack(8.0)
                .child(text_input_box(p.id, TextInput { placeholder: p.placeholder, value: p.value, secret: p.secret, focused: p.focused, height: 38.0 }, theme, on_focus).flex_1().min_w_0())
                .child(
                    bold_txt(12.5, theme.ink, t(btn.1))
                        .id(btn.0)
                        .w(px(74.0))
                        .h(px(38.0))
                        .flex_shrink_0()
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.fill)
                        .hover(move |s| s.bg(theme.fill2))
                        .active(move |s| s.bg(theme.field).opacity(0.82))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_click(on_btn),
                ),
        )
}

pub(super) fn render_totp_section(
    acc: &AccountView,
    draft: &AccountSheetDraft,
    privacy_on: bool,
    label: &'static str,
    hint: &'static str,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let totp_placeholder = if draft.clear_totp_requested {
        t("Will be removed on Save")
    } else if acc.has_totp {
        t("Saved in vault (enter new key or URI)")
    } else {
        t("Base32 key or otpauth://totp/... URI")
    };
    let totp_preview =
        (!draft.totp_secret.is_empty()).then(|| crystal_core::preview_totp(&draft.totp_secret));

    vstack(4.0)
        .child(input_with_btn(
            SheetInput {
                id: "field-totp",
                label,
                placeholder: totp_placeholder,
                value: &draft.totp_secret,
                secret: !draft.show_totp || privacy_on,
                focused: draft.active_field == Some(SheetField::TotpSecret),
            },
            ("sheet-toggle-totp", if draft.show_totp && !privacy_on { t("Hide") } else { t("Show") }),
            theme,
            focus_field(SheetField::TotpSecret, cx),
            cx.listener(move |this, _, _, cx| {
                if this.sheet_draft.toggle_show_totp(privacy_on) {
                    cx.notify();
                }
            }),
        ))
        .child(
            hbetween(8.0)
                .items_start()
                .child(txt(11.5, theme.faint, t(hint)).flex_1().min_w_0())
                .when(acc.has_totp || draft.clear_totp_requested, |row| {
                    let removing = draft.clear_totp_requested;
                    row.child(
                        bold_txt(11.5, if removing { theme.ice } else { theme.warn }, if removing { t("Undo remove TOTP") } else { t("Remove TOTP") })
                            .id("sheet-remove-totp")
                            .flex_shrink_0()
                            .hover(|s| s.opacity(0.85))
                            .active(|s| s.opacity(0.75))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                crystal_core::util::zeroize_string(&mut this.sheet_draft.totp_secret);
                                this.sheet_draft.clear_totp_requested = !removing;
                                cx.notify();
                            })),
                    )
                }),
        )
        .when_some(totp_preview, |col, preview| match preview {
            Some((mut code, secs_left)) => {
                let display_code = format_totp_preview_code(&code, privacy_on);
                crystal_core::util::zeroize_string(&mut code);
                let timer_col = if secs_left <= 5 { theme.warn } else { theme.sub };
                col.child(
                    hstack(0.0).child(
                        hstack(7.0)
                            .px(px(9.0))
                            .py(px(3.5))
                            .rounded(px(7.0))
                            .border_1()
                            .border_color(theme.ok.opacity(0.4))
                            .bg(theme.ok.opacity(0.10))
                            .child(icon("icons/check.svg", 12.0, 12.0, theme.ok))
                            .child(txt(11.5, theme.sub, t("Live code")))
                            .child(mono_txt(12.5, theme.ink, display_code).font_weight(FontWeight::SEMIBOLD))
                            .child(mono_txt(11.0, timer_col, fmt::secs_short(secs_left))),
                    ),
                )
            }
            None => col.child(alert_banner(theme.warn, "icons/alert.svg", t("Invalid Base32 secret or otpauth:// URI"))),
        })
}

