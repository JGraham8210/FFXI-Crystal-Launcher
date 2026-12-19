mod eco_pill;
mod menus;
mod row;

use crate::theme::SkylineTheme;
use crate::widgets::{
    attach_window_drag, bold_txt, hbetween, hstack, icon, icon_btn, mono_txt, sanitize_ui_text,
    txt, vstack, WindowerLaunchState,
};
use crate::{CrystalApp, Page, RailMenu};
use crystal_core::{
    i18n_fmt as fmt, phrase, t, AccountLamp, AccountView, AppSnapshot, EngineAction,
    ReleaseUpdateState,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use menus::{render_group_strip, render_more_menu, render_select_menu};
use row::{render_rail_row, RailRowCtx};

/// Transient UI-only rail state passed into `render_account_rail`.
pub struct RailUiState<'a> {
    pub otp_draft: &'a str,
    pub menu: RailMenu,
    pub group_draft: &'a str,
    pub group_input_active: bool,
    pub group_rename_edit: Option<(&'a str, &'a str)>,
    pub confirm_delete_group_id: Option<&'a str>,
    /// Active drag-to-reorder gesture `(from_index, hover_target_index)`.
    pub drag_reorder: Option<(usize, usize)>,
    /// Continuous `0.0..1.0` phase (1400 ms cycle) for the indeterminate sign-in/launch sweep bar;
    /// `None` while the window is unfocused to keep idle GPU use at zero.
    pub anim_phase: Option<f32>,
}

/// Resolves which account currently owns inline 6-digit OTP entry on the Account Rail:
/// prefers the currently selected account when it is requesting an OTP, otherwise falls
/// back to the first account requesting an OTP.
pub(crate) fn resolve_active_otp_account(
    accounts: &[AccountView],
    selected_account: usize,
) -> Option<(usize, &str)> {
    accounts
        .get(selected_account)
        .filter(|a| a.needs_otp)
        .or_else(|| accounts.iter().find(|a| a.needs_otp))
        .map(|a| (a.index, a.id.as_str()))
}

/// Keeps the inline rail OTP draft aligned with the active `needs_otp` account, zeroizing
/// stale partial digits whenever OTP prompting ends or focus switches to a different account.
pub(crate) fn sync_otp_draft(
    otp_draft: &mut String,
    otp_target_id: &mut Option<String>,
    active_otp_id: Option<&str>,
) -> bool {
    match active_otp_id {
        None => {
            let had_state = !otp_draft.is_empty() || otp_target_id.is_some();
            if !otp_draft.is_empty() {
                crystal_core::util::zeroize_string(otp_draft);
            }
            *otp_target_id = None;
            had_state
        }
        Some(active_id) => {
            if otp_target_id.as_deref() != Some(active_id) {
                let had_draft = !otp_draft.is_empty();
                if had_draft {
                    crystal_core::util::zeroize_string(otp_draft);
                }
                *otp_target_id = Some(active_id.to_string());
                had_draft
            } else {
                false
            }
        }
    }
}

/// Persistent left Account Rail (356 px wide, 300 px small).
/// Pure function of `&AppSnapshot` — dispatches only `EngineAction` intents.
pub fn render_account_rail(
    snap: &AppSnapshot,
    ui: RailUiState<'_>,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let rail_w = if small { px(300.0) } else { px(356.0) };
    let picked_count = snap.picked_count;
    let total_count = snap.accounts.len();
    let running_count = snap.running_count;
    let all_picked = total_count > 0 && picked_count == total_count;
    let some_picked = picked_count > 0 && !all_picked;
    let active_update = snap.update_job.as_ref().filter(|j| j.active);
    let active_update_pct = active_update.map(|j| j.percent);
    let needs_update = snap.picked_needs_update;
    let play_enabled = picked_count > 0 && !snap.all_picked_running && active_update_pct.is_none();

    let any_picked_in_game = snap.accounts.iter().any(|a| a.checked && a.lamp == AccountLamp::Game);
    let play_label = if let Some(pct) = active_update_pct {
        fmt::updating_pct(pct)
    } else if snap.all_picked_running {
        if any_picked_in_game { t("Playing").to_string() } else { t("Starting…").to_string() }
    } else if total_count == 0 {
        t("Play").to_string()
    } else if needs_update {
        match picked_count {
            0 => t("Pick an account").to_string(),
            1 => t("Update & Play").to_string(),
            n => fmt::update_and_play_count(n),
        }
    } else {
        match picked_count {
            0 => t("Pick an account").to_string(),
            1 => t("Play").to_string(),
            n => fmt::play_count(n),
        }
    };

    let status_line = if let Some(uj) = active_update {
        format!("{} · {}%", uj.step, uj.percent)
    } else if total_count == 0 {
        t("Add an account to play").to_string()
    } else if running_count > 0 {
        let in_game = snap.accounts.iter().any(|a| a.lamp == AccountLamp::Game);
        let single_name = (running_count == 1)
            .then(|| {
                snap.accounts
                    .iter()
                    .find(|a| a.lamp == AccountLamp::Game || (a.lamp == AccountLamp::Working && !a.pre_signing_in))
                    .map(|a| a.display_name.as_str())
            })
            .flatten();
        fmt::running_live_status(in_game, running_count, snap.zero_gpu_count, single_name)
    } else if needs_update {
        t("Update required · PlayOnline & FFXI").to_string()
    } else if snap.signing_in_count > 0 {
        if snap.signing_in_count == 1 {
            let name = snap.accounts.iter().find(|a| a.pre_signing_in).map(|a| a.display_name.as_str()).unwrap_or(phrase("1 account", "1件"));
            fmt::signing_in_account(name)
        } else {
            fmt::signing_in_accounts(snap.signing_in_count)
        }
    } else if snap.signed_in_count > 0 {
        fmt::signed_in_instant_play(snap.signed_in_count)
    } else {
        t("Ready to play").to_string()
    };

    let mode_tag = if theme.light { "light" } else { "dark" };
    let brand_mark = SharedString::from(format!("crystal-cell/mark/{mode_tag}"));
    let empty_crystal = SharedString::from(if theme.light { "crystal/gauge-dim-light.png" } else { "crystal/gauge-dim.png" });
    let play_facet = SharedString::from(if theme.light { "ui/play-facet-light.png" } else { "ui/play-facet-dark.png" });

    let active_otp_idx =
        resolve_active_otp_account(&snap.accounts, snap.selected_account).map(|(i, _)| i);
    let rows: Vec<AnyElement> = snap
        .accounts
        .iter()
        .map(|acc| {
            render_rail_row(
                acc,
                snap,
                RailRowCtx {
                    selected: acc.index == snap.selected_account,
                    can_reorder: total_count > 1,
                    small,
                    active_otp_idx,
                    ui: &ui,
                },
                theme,
                cx,
            )
            .into_any_element()
        })
        .collect();

    let missing_runtime = snap.system_health.summary_warning();
    let brand_update_pill: Option<(&'static str, bool, bool)> = match &snap.release_update {
        ReleaseUpdateState::Available(_) => Some((t("Update"), false, false)),
        ReleaseUpdateState::Downloading { .. } => Some((t("Updating…"), false, true)),
        ReleaseUpdateState::Downloaded { .. } => Some((t("Restart"), true, false)),
        ReleaseUpdateState::Applying { .. } => Some((t("Applying…"), true, true)),
        _ => None,
    };
    let pol_import_detected = snap.playonline_import_detected;
    let legacy_import_detected = snap.forest_detected;
    let first_crash = snap.crashed.first().cloned();
    let win_state = WindowerLaunchState::from_snapshot(snap);

    vstack(0.0)
        .relative()
        .w(rail_w)
        .h_full()
        .flex_shrink_0()
        .bg(theme.rail)
        .border_r_1()
        .border_color(theme.hairline)
        .child(
            attach_window_drag(
                hstack(10.0)
                    .id("rail-title-drag")
                    .h(px(44.0))
                    .pl(px(20.0))
                    .pr(px(12.0))
                    .border_b_1()
                    .border_color(theme.hairline),
            )
            .child(img(brand_mark).w(px(12.0)).h(px(24.0)).object_fit(ObjectFit::Contain))
            .child(bold_txt(14.5, theme.ink, "Crystal Launcher").flex_1())
            .when_some(brand_update_pill, |hdr, (label, is_restart, is_busy)| {
                hdr.child(
                    bold_txt(11.0, if is_restart { theme.ice_ink } else { theme.ice_hi }, label)
                        .id("rail-brand-update-pill")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(999.0))
                        .border_1()
                        .border_color(if is_restart { theme.ice } else { theme.ice.opacity(0.45) })
                        .bg(if is_restart { theme.ice } else { theme.badge })
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .when(!is_busy, |pill| {
                            pill.cursor_pointer().hover(|s| s.opacity(0.88)).on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                if is_restart {
                                    this.dispatch(EngineAction::ApplyLauncherUpdate, cx);
                                } else {
                                    this.clear_transient_inputs();
                                    this.page = Page::Settings;
                                    this.settings_tab = crate::settings_page::SettingsTab::System;
                                    cx.notify();
                                }
                            }))
                        }),
                )
            }),
        )
        .child(
            hstack(8.0)
                .h(px(42.0))
                .pt(px(10.0))
                .pl(px(20.0))
                .pr(px(12.0))
                .child(bold_txt(13.0, theme.ink2, t("Accounts")))
                .when(total_count > 0, |hdr| {
                    hdr.child(
                        div()
                            .id("pick-all-box")
                            .w(px(16.0))
                            .h(px(16.0))
                            .rounded(px(4.0))
                            .border_1()
                            .border_color(if all_picked || some_picked { theme.ice } else { theme.line })
                            .bg(if all_picked || some_picked { theme.ice } else { theme.field })
                            .flex().items_center().justify_center()
                            .hover(move |s| s.border_color(theme.ice)).active(|s| s.opacity(0.82))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rail_menu = RailMenu::None;
                                this.dispatch(EngineAction::TogglePickAll, cx);
                            }))
                            .when(all_picked, |el| el.child(icon("icons/check.svg", 11.0, 11.0, theme.ice_ink)))
                            .when(some_picked, |el| el.child(icon("icons/minus.svg", 11.0, 11.0, theme.ice_ink))),
                    )
                    .child(icon_btn(
                        "rail-select-menu-btn",
                        "icons/chevron-down.svg",
                        (12.0, 12.0),
                        (20.0, 20.0),
                        theme.sub,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            let next = if this.rail_menu == RailMenu::Select { RailMenu::None } else { RailMenu::Select };
                            this.clear_transient_inputs();
                            this.rail_menu = next;
                            cx.notify();
                        }),
                    ))
                    .child(
                        txt(12.5, theme.faint, fmt::picked_of_total(picked_count, total_count))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis(),
                    )
                })
                .when(total_count == 0, |hdr| hdr.child(div().flex_1()))
                .child(
                    hstack(0.0)
                        .child(icon_btn("add-account-top", "icons/plus.svg", (16.0, 16.0), (28.0, 28.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                            this.clear_transient_inputs();
                            this.rail_menu = RailMenu::None;
                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                            this.open_selected_sheet(cx);
                        })))
                        .child(icon_btn("rail-more-btn", "icons/more.svg", (16.0, 16.0), (28.0, 28.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                            let next = if this.rail_menu == RailMenu::More { RailMenu::None } else { RailMenu::More };
                            this.clear_transient_inputs();
                            this.rail_menu = next;
                            cx.notify();
                        }))),
                ),
        )
        .when(
            total_count > 0 && (!snap.groups.is_empty() || picked_count >= 2),
            |el| el.child(render_group_strip(snap, theme, small, cx)),
        )
        .child(if total_count == 0 {
            vstack(14.0)
                .id("rail-empty-state")
                .flex_1()
                .px(px(24.0))
                .pb(px(24.0))
                .items_center()
                .justify_center()
                .child(img(empty_crystal).w(px(52.0)).h(px(110.0)).object_fit(ObjectFit::Contain))
                .child(
                    vstack(6.0)
                        .items_center()
                        .child(bold_txt(15.5, theme.ink, t("No accounts yet")))
                        .child(txt(12.5, theme.sub, t("Add the PlayOnline account you play on. Its password stays encrypted on this PC.")).text_center()),
                )
                .child(
                    hstack(8.0)
                        .id("rail-empty-add-btn")
                        .w_full()
                        .h(px(40.0))
                        .mt(px(4.0))
                        .rounded(px(9.0))
                        .bg(theme.ice)
                        .hover(|s| s.opacity(0.92)).active(|s| s.opacity(0.80))
                        .cursor_pointer().justify_center()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rail_menu = RailMenu::None;
                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                            this.open_selected_sheet(cx);
                        }))
                        .child(icon("icons/plus.svg", 14.0, 14.0, theme.ice_ink))
                        .child(bold_txt(13.5, theme.ice_ink, t("Add account"))),
                )
                .child(
                    hstack(7.0)
                        .id("rail-empty-import-pol-btn")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(7.0))
                        .hover(|s| s.bg(theme.fill))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if pol_import_detected {
                                this.dispatch(EngineAction::ImportFromPlayOnline { path: None, region: None }, cx);
                            } else {
                                this.prompt_import_playonline(cx);
                            }
                        }))
                        .child(icon("icons/archive.svg", 13.0, 13.0, theme.ice))
                        .child(bold_txt(12.5, theme.ice, t("Import from PlayOnline"))),
                )
                .when(legacy_import_detected, |col| {
                    col.child(
                        txt(11.5, theme.sub, t("More import options…"))
                            .id("rail-empty-more-imports")
                            .px(px(8.0))
                            .py(px(2.0))
                            .rounded(px(5.0))
                            .hover(|s| s.text_color(theme.ink2))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.page = Page::Settings;
                                this.settings_tab = crate::settings_page::SettingsTab::System;
                                cx.notify();
                            })),
                    )
                })
                .into_any_element()
        } else {
            vstack(2.0)
                .id("rail-scroll")
                .flex_1()
                .overflow_y_scroll()
                .px(if small { px(6.0) } else { px(8.0) })
                .py(px(2.0))
                .children(rows)
                .child(
                    hstack(if small { 15.0 } else { 17.0 })
                        .id("rail-add-row")
                        .h(if small { px(36.0) } else { px(40.0) })
                        .pl(if small { px(29.0) } else { px(35.0) })
                        .pr(px(12.0))
                        .rounded(px(10.0))
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.sub)
                        .hover(|s| s.bg(theme.fill).text_color(theme.ink2)).active(|s| s.opacity(0.82))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rail_menu = RailMenu::None;
                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                            this.open_selected_sheet(cx);
                        }))
                        .child(icon("icons/plus.svg", 16.0, 16.0, theme.sub))
                        .child(t("Add account")),
                )
                .into_any_element()
        })
        .when(ui.menu == RailMenu::Select, |el| el.child(render_select_menu(snap, &ui, theme, cx)))
        .when(ui.menu == RailMenu::More, |el| el.child(render_more_menu(snap, win_state, theme, cx)))
        .child(
            vstack(10.0)
                .bg(theme.rail)
                .border_t_1()
                .border_color(theme.hairline)
                .px(if small { px(16.0) } else { px(20.0) })
                .pt(if small { px(10.0) } else { px(14.0) })
                .pb(if small { px(12.0) } else { px(16.0) })
                .when_some(first_crash, |el, crash| {
                    let (id_re, id_dis, scheduled) = (crash.account_id.clone(), crash.account_id.clone(), crash.relaunch_in_secs);
                    let safe_crash_name = if snap.settings.privacy_mode {
                        snap.accounts.iter().find(|a| a.id == crash.account_id).map(|a| a.display_name.clone()).unwrap_or_else(|| t("Account").into())
                    } else {
                        sanitize_ui_text(&crash.display_name, 64, false)
                    };
                    let label_text = match scheduled {
                        Some(secs) => fmt::relaunching_in(&safe_crash_name, secs),
                        None => fmt::account_crashed(&safe_crash_name),
                    };
                    el.child(
                        hbetween(8.0)
                            .px(px(10.0))
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .border_1()
                            .border_color(theme.warn.opacity(0.45))
                            .bg(theme.warn.opacity(0.10))
                            .child(txt(11.5, theme.warn, label_text).flex_1().min_w_0().overflow_hidden())
                            .child(
                                bold_txt(11.0, theme.ink, if scheduled.is_some() { t("Cancel") } else { t("Relaunch") })
                                    .id("rail-relaunch-crash")
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(theme.fill2)
                                    .border_1()
                                    .border_color(theme.warn)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let act = if scheduled.is_some() { EngineAction::CancelScheduledRelaunch(id_re.clone()) } else { EngineAction::RelaunchCrashed(id_re.clone()) };
                                        this.dispatch(act, cx);
                                    })),
                            )
                            .child(
                                txt(11.5, theme.sub, "×")
                                    .id("rail-dismiss-crash")
                                    .px(px(4.0))
                                    .hover(|s| s.text_color(theme.ink))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::DismissCrash(id_dis.clone()), cx))),
                            ),
                    )
                })
                .child(
                    hbetween(8.0)
                        .h(px(24.0))
                        .child(
                            hstack(10.0)
                                .id("rail-connection-status")
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .hover(|s| s.opacity(0.88))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.rail_menu = RailMenu::None;
                                    this.connection_modal_open = true;
                                    cx.notify();
                                }))
                                .child(if total_count == 0 {
                                    icon("icons/alert.svg", 13.0, 13.0, theme.sub).flex_shrink_0().into_any_element()
                                } else {
                                    div()
                                        .w(px(8.0))
                                        .h(px(8.0))
                                        .flex_shrink_0()
                                        .rounded(px(4.0))
                                        .bg(if active_update_pct.is_some() { theme.ice } else if needs_update { theme.warn } else { theme.ok })
                                        .into_any_element()
                                })
                                .child(
                                    bold_txt(13.0, if total_count == 0 { theme.sub } else { theme.ink }, status_line)
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis(),
                                ),
                        )
                        .when(running_count > 0, |el| {
                            let stop_picked_only = snap.picked_running_count > 0 && snap.picked_running_count < running_count;
                            let stop_count = if stop_picked_only { snap.picked_running_count } else { running_count };
                            el.child(
                                hstack(6.0)
                                    .flex_shrink_0()
                                    .when(running_count >= 2, |row| {
                                        row.child(
                                            bold_txt(12.0, theme.ice, t("Tile"))
                                                .id("rail-tile-btn")
                                                .h(px(26.0))
                                                .px(px(8.0))
                                                .rounded(px(7.0))
                                                .border_1()
                                                .border_color(theme.line)
                                                .flex()
                                                .items_center()
                                                .whitespace_nowrap()
                                                .hover(|s| s.bg(theme.fill).text_color(theme.ice_hi)).active(|s| s.opacity(0.80))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::AutoTileRunning, cx))),
                                        )
                                    })
                                    .child(
                                        hstack(5.0)
                                            .id("rail-shutdown-btn")
                                            .h(px(26.0))
                                            .px(px(9.0))
                                            .rounded(px(7.0))
                                            .border_1()
                                            .border_color(theme.line)
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.ink2)
                                            .whitespace_nowrap()
                                            .hover(|s| s.bg(theme.fill).text_color(theme.ink)).active(|s| s.opacity(0.80))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.dispatch(if stop_picked_only { EngineAction::ShutdownPicked } else { EngineAction::ShutdownRunning }, cx);
                                            }))
                                            .child(icon("icons/power.svg", 13.0, 13.0, theme.sub))
                                            .child(fmt::shut_down_count(stop_count)),
                                    ),
                            )
                        }),
                )
                .when_some(missing_runtime, |el, msg| {
                    el.child(
                        div()
                            .id("rail-runtime-warn")
                            .flex()
                            .items_start()
                            .gap(px(7.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.page = Page::Settings;
                                this.settings_tab = crate::settings_page::SettingsTab::System;
                                cx.notify();
                            }))
                            .child(icon("icons/alert.svg", 14.0, 14.0, theme.warn).flex_shrink_0())
                            .child(txt(11.5, theme.warn, msg).flex_1().min_w_0()),
                    )
                })
                .child(
                    div()
                        .id("skyline-play-btn")
                        .relative()
                        .h(if small { px(50.0) } else { px(56.0) })
                        .rounded(px(12.0))
                        .overflow_hidden()
                        .border_1()
                        .border_color(if play_enabled { theme.play_edge } else { theme.hairline })
                        .when(!play_enabled, |el| el.bg(theme.fill))
                        .when(play_enabled, |el| {
                            el.cursor_pointer().hover(|s| s.opacity(0.93)).active(|s| s.opacity(0.82)).child(
                                img(play_facet).absolute().inset_0().w_full().h_full().rounded(px(11.0)).object_fit(ObjectFit::Fill),
                            )
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if play_enabled {
                                this.dispatch(EngineAction::LaunchPicked, cx);
                            }
                        }))
                        .child(
                            hstack(12.0)
                                .relative()
                                .w_full()
                                .h_full()
                                .pl(px(20.0))
                                .pr(px(16.0))
                                .child(icon(
                                    if active_update_pct.is_some() || needs_update { "icons/refresh.svg" } else if snap.all_picked_running { "icons/check.svg" } else { "icons/play-tri.svg" },
                                    14.0,
                                    16.0,
                                    if play_enabled { theme.ice_ink } else if active_update_pct.is_some() { theme.ice } else { theme.faint },
                                ))
                                .child(
                                    txt(if small { 18.0 } else { 19.0 }, if play_enabled { theme.ice_ink } else { theme.faint }, play_label)
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .font_weight(FontWeight::BOLD),
                                )
                                .when(play_enabled, |el| {
                                    el.child(
                                        mono_txt(11.0, theme.ice_ink.opacity(0.82), "Enter")
                                            .h(px(22.0))
                                            .px(px(7.0))
                                            .rounded(px(5.0))
                                            .border_1()
                                            .border_color(theme.play_key)
                                            .flex()
                                            .items_center(),
                                    )
                                }),
                        ),
                )
                .child({
                    let show_open_windower = snap.windower_exe_available && snap.picked_hook_label == "Windower 4";
                    hbetween(8.0)
                        .h(px(24.0))
                        .child(
                            txt(12.5, theme.faint, if snap.picked_names.is_empty() { t("Nothing picked").to_string() } else { snap.picked_names.clone() })
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis(),
                        )
                        .child(
                            hstack(4.0)
                                .flex_shrink_0()
                                .child(
                                    hstack(4.0)
                                        .id("cycle-hook-btn")
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(6.0))
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.sub)
                                        .hover(|s| s.bg(theme.fill).text_color(theme.ink2)).active(|s| s.opacity(0.82))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CyclePickedHook, cx)))
                                        .child(t(snap.picked_hook_label))
                                        .child(icon("icons/chevron-down.svg", 13.0, 13.0, theme.faint)),
                                )
                                .when(show_open_windower, |row| {
                                    row.child(
                                        hstack(4.0)
                                            .id("rail-open-windower-btn")
                                            .h(px(22.0))
                                            .px(px(7.0))
                                            .rounded(px(6.0))
                                            .border_1()
                                            .border_color(if win_state.is_busy() { theme.ice.opacity(0.55) } else if win_state.needs_dotnet { theme.warn.opacity(0.55) } else { theme.line })
                                            .bg(if win_state.is_busy() { theme.badge } else if win_state.needs_dotnet { theme.warn.opacity(0.10) } else { theme.field })
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(if win_state.is_busy() { theme.ice_hi } else if win_state.needs_dotnet { theme.warn } else { theme.ink2 })
                                            .hover(|s| s.bg(theme.fill2).text_color(theme.ink)).active(|s| s.opacity(0.82))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| win_state.dispatch(this, false, cx)))
                                            .child(if win_state.is_busy() { t("Running") } else if win_state.needs_dotnet { t("Needs .NET") } else { t("Open") })
                                            .child(icon(
                                                if win_state.needs_dotnet { "icons/alert.svg" } else { "icons/external-link.svg" },
                                                10.5,
                                                10.5,
                                                if win_state.is_busy() { theme.ice } else if win_state.needs_dotnet { theme.warn } else { theme.sub },
                                            )),
                                    )
                                }),
                        )
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::{AssetPoolSize, EcoMode, HookLayer, Region, ServerTarget, Telemetry};
    use std::collections::BTreeMap;

    fn sample_rail_account(index: usize, id: &str, needs_otp: bool) -> AccountView {
        AccountView {
            index,
            id: id.into(),
            display_name: format!("Acc {index}"),
            raw_name: format!("Acc {index}"),
            pol_id: "ABCD1234".into(),
            checked: true,
            selected: false,
            is_private: false,
            server_label: "Retail".into(),
            target: ServerTarget::Retail { region: Region::Us },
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
            has_totp: false,
            lsb_cert_fingerprint: None,
            lamp: if needs_otp {
                AccountLamp::Code
            } else {
                AccountLamp::Ready
            },
            status_text: "Ready".into(),
            shutting_down: false,
            pre_signing_in: false,
            needs_otp,
            telemetry: Telemetry::default(),
        }
    }

    #[core::prelude::v1::test]
    fn rail_otp_prefers_selected_account_and_falls_back_to_first() {
        let accounts = vec![
            sample_rail_account(0, "acc-0", true),
            sample_rail_account(1, "acc-1", false),
            sample_rail_account(2, "acc-2", true),
        ];
        // Selected account needing OTP takes precedence over earlier `needs_otp` rows.
        assert_eq!(resolve_active_otp_account(&accounts, 2), Some((2, "acc-2")));
        // Selected account NOT needing OTP falls back to first account needing OTP.
        assert_eq!(resolve_active_otp_account(&accounts, 1), Some((0, "acc-0")));
        // Out-of-range selected index falls back to first `needs_otp` account.
        assert_eq!(resolve_active_otp_account(&accounts, 99), Some((0, "acc-0")));
        // No accounts needing OTP returns None.
        let idle = vec![sample_rail_account(0, "acc-0", false)];
        assert_eq!(resolve_active_otp_account(&idle, 0), None);
    }

    #[core::prelude::v1::test]
    fn rail_otp_sync_zeroizes_draft_on_clear_and_account_switch() {
        let mut draft = String::new();
        let mut target = None;

        // First prompt activates target without unnecessary redraw.
        assert!(!sync_otp_draft(&mut draft, &mut target, Some("acc-0")));
        assert_eq!(target.as_deref(), Some("acc-0"));

        draft.push_str("123");
        // Staying on the same account preserves typed digits.
        assert!(!sync_otp_draft(&mut draft, &mut target, Some("acc-0")));
        assert_eq!(draft, "123");

        // Switching to another OTP-requesting account clears partial digits.
        assert!(sync_otp_draft(&mut draft, &mut target, Some("acc-2")));
        assert!(draft.is_empty());
        assert_eq!(target.as_deref(), Some("acc-2"));

        draft.push_str("456");
        // Ending OTP prompts (timeout/error/sign-out) clears both draft and target.
        assert!(sync_otp_draft(&mut draft, &mut target, None));
        assert!(draft.is_empty());
        assert!(target.is_none());
        // Calling again once already clean is a no-op.
        assert!(!sync_otp_draft(&mut draft, &mut target, None));
    }
}

