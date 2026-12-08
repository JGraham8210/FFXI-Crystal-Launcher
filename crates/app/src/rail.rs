use crate::theme::SkylineTheme;
use crate::widgets::{
    bold_txt, checkbox, hbetween, hstack, icon, icon_btn, mono_txt, portrait_badge,
    redact_sensitive_text, sanitize_ui_text, txt, vstack,
};
use crate::{CrystalApp, Page, RailMenu};
use crystal_core::{
    AccountLamp, AccountSelectionFilter, AccountView, AppSnapshot, EngineAction,
    ReleaseUpdateState,
};
use crystal_ipc::EcoMode;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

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

/// Persistent left Account Rail (356 px wide, 300 px small).
/// Pure function of `&AppSnapshot` — dispatches only `EngineAction` intents.
pub fn render_account_rail(
    snap: &AppSnapshot,
    ui: RailUiState<'_>,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let otp_draft = ui.otp_draft;
    let rail_menu = ui.menu;
    let group_name_draft = ui.group_draft;
    let group_input_active = ui.group_input_active;
    let group_rename_edit = ui.group_rename_edit;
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

    let any_picked_in_game = snap
        .accounts
        .iter()
        .any(|a| a.checked && a.lamp == AccountLamp::Game);
    let play_label = if let Some(pct) = active_update_pct {
        format!("Updating · {pct}%")
    } else if snap.all_picked_running {
        if any_picked_in_game {
            "Playing".to_string()
        } else {
            "Starting…".to_string()
        }
    } else if total_count == 0 {
        "Play".to_string()
    } else if needs_update {
        match picked_count {
            0 => "Pick an account".to_string(),
            1 => "Update & Play".to_string(),
            n => format!("Update & Play {n}"),
        }
    } else {
        match picked_count {
            0 => "Pick an account".to_string(),
            1 => "Play".to_string(),
            n => format!("Play {n}"),
        }
    };

    let status_line = if let Some(uj) = active_update {
        format!("{} · {}%", uj.step, uj.percent)
    } else if total_count == 0 {
        "Add an account to play".to_string()
    } else if running_count > 0 {
        let any_in_game = snap.accounts.iter().any(|a| a.lamp == AccountLamp::Game);
        let verb = if any_in_game { "Playing" } else { "Starting" };
        if snap.zero_gpu_count > 0 {
            format!("{verb} · {running_count} live ({} 0-GPU)", snap.zero_gpu_count)
        } else if running_count == 1 {
            let name = snap
                .accounts
                .iter()
                .find(|a| a.lamp == AccountLamp::Game || (a.lamp == AccountLamp::Working && !a.pre_signing_in))
                .map(|a| a.display_name.as_str())
                .unwrap_or("1 box");
            format!("{verb} · {name}")
        } else {
            format!("{verb} · {running_count} live")
        }
    } else if needs_update {
        "Update required · PlayOnline & FFXI".to_string()
    } else if snap.signing_in_count > 0 {
        if snap.signing_in_count == 1 {
            let name = snap
                .accounts
                .iter()
                .find(|a| a.pre_signing_in)
                .map(|a| a.display_name.as_str())
                .unwrap_or("1 account");
            format!("Signing in · {name}…")
        } else {
            format!("Signing in · {} accounts…", snap.signing_in_count)
        }
    } else if snap.signed_in_count > 0 {
        format!("{} signed in · instant play", snap.signed_in_count)
    } else {
        "Ready to play".to_string()
    };

    let mode_tag = if theme.light { "light" } else { "dark" };
    let brand_mark = SharedString::from(format!("crystal-cell/mark/{mode_tag}"));
    let empty_crystal = SharedString::from(if theme.light {
        "crystal/gauge-dim-light.png"
    } else {
        "crystal/gauge-dim.png"
    });
    let play_facet = SharedString::from(if theme.light {
        "ui/play-facet-light.png"
    } else {
        "ui/play-facet-dark.png"
    });

    let mut rows: Vec<AnyElement> = Vec::with_capacity(snap.accounts.len());
    for acc in &snap.accounts {
        rows.push(
            render_rail_row(
                acc,
                snap,
                acc.index == snap.selected_account,
                total_count > 1,
                ui.drag_reorder,
                otp_draft,
                snap.settings.privacy_mode,
                ui.anim_phase,
                theme,
                small,
                cx,
            )
            .into_any_element(),
        );
    }

    let missing_runtime = snap.system_health.summary_warning();
    let brand_update_pill: Option<(&'static str, bool, bool)> = match &snap.release_update {
        ReleaseUpdateState::Available(_) => Some(("Update", false, false)),
        ReleaseUpdateState::Downloading { .. } => Some(("Updating…", false, true)),
        ReleaseUpdateState::Downloaded { .. } => Some(("Restart", true, false)),
        ReleaseUpdateState::Applying { .. } => Some(("Applying…", true, true)),
        _ => None,
    };
    let pol_import_detected = snap.playonline_import_detected;
    let legacy_import_detected = snap.forest_detected;
    let first_crash = snap.crashed.first().cloned();

    vstack(0.0)
        .relative()
        .w(rail_w)
        .h_full()
        .flex_shrink_0()
        .bg(theme.rail)
        .border_r_1()
        .border_color(theme.hairline)
        .child(
            hstack(10.0)
                .id("rail-title-drag")
                .h(px(44.0))
                .pl(px(20.0))
                .pr(px(12.0))
                .border_b_1()
                .border_color(theme.hairline)
                .window_control_area(WindowControlArea::Drag)
                .on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
                    #[cfg(not(target_os = "windows"))]
                    if ev.click_count >= 2 {
                        window.zoom_window();
                    } else {
                        window.start_window_move();
                    }
                    #[cfg(target_os = "windows")]
                    let _ = (ev, window);
                })
                .on_mouse_down(MouseButton::Right, |ev: &MouseDownEvent, window, _| {
                    #[cfg(not(target_os = "windows"))]
                    if window.window_controls().window_menu {
                        window.show_window_menu(ev.position);
                    }
                    #[cfg(target_os = "windows")]
                    let _ = (ev, window);
                })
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
                .child(bold_txt(13.0, theme.ink2, "Accounts"))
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
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rail_menu = RailMenu::None;
                                this.dispatch(EngineAction::TogglePickAll, cx);
                            }))
                            .when(all_picked, |el| el.child(icon("icons/check.svg", 11.0, 11.0, theme.ice_ink)))
                            .when(some_picked, |el| el.child(icon("icons/minus.svg", 11.0, 11.0, theme.ice_ink))),
                    )
                    .child(
                        div()
                            .id("rail-select-menu-btn")
                            .w(px(20.0))
                            .h(px(20.0))
                            .rounded(px(5.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(|s| s.bg(theme.fill))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let next = if this.rail_menu == RailMenu::Select { RailMenu::None } else { RailMenu::Select };
                                this.clear_transient_inputs();
                                this.rail_menu = next;
                                cx.notify();
                            }))
                            .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.sub)),
                    )
                    .child(txt(12.5, theme.faint, format!("{picked_count} of {total_count} picked")).flex_1())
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
                        .child(bold_txt(15.5, theme.ink, "No accounts yet"))
                        .child(txt(12.5, theme.sub, "Add the PlayOnline account you play on. Its password stays encrypted on this PC.").text_center()),
                )
                .child(
                    hstack(8.0)
                        .id("rail-empty-add-btn")
                        .w_full()
                        .h(px(40.0))
                        .mt(px(4.0))
                        .rounded(px(9.0))
                        .bg(theme.ice)
                        .hover(|s| s.opacity(0.92))
                        .cursor_pointer()
                        .justify_center()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rail_menu = RailMenu::None;
                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                            this.open_selected_sheet(cx);
                        }))
                        .child(icon("icons/plus.svg", 14.0, 14.0, theme.ice_ink))
                        .child(bold_txt(13.5, theme.ice_ink, "Add account")),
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
                        .child(bold_txt(12.5, theme.ice, "Import from PlayOnline")),
                )
                .when(legacy_import_detected, |col| {
                    col.child(
                        txt(11.5, theme.sub, "More import options…")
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
                        .hover(|s| s.bg(theme.fill).text_color(theme.ink2))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rail_menu = RailMenu::None;
                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                            this.open_selected_sheet(cx);
                        }))
                        .child(icon("icons/plus.svg", 16.0, 16.0, theme.sub))
                        .child("Add account"),
                )
                .into_any_element()
        })
        .when(rail_menu == RailMenu::Select, |el| {
            el.child(render_select_menu(
                snap,
                group_name_draft,
                group_input_active,
                group_rename_edit,
                ui.confirm_delete_group_id,
                theme,
                cx,
            ))
        })
        .when(rail_menu == RailMenu::More, |el| el.child(render_more_menu(snap, theme, cx)))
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
                        snap.accounts
                            .iter()
                            .find(|a| a.id == crash.account_id)
                            .map(|a| a.display_name.clone())
                            .unwrap_or_else(|| "Account".into())
                    } else {
                        sanitize_ui_text(&crash.display_name, 64, false)
                    };
                    let label_text = match scheduled {
                        Some(secs) => format!("Relaunching {safe_crash_name} in {secs}s…"),
                        None => format!("{safe_crash_name} crashed"),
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
                                bold_txt(11.0, theme.ink, if scheduled.is_some() { "Cancel" } else { "Relaunch" })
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
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .hover(|s| s.opacity(0.88))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.rail_menu = RailMenu::None;
                                    this.connection_modal_open = true;
                                    cx.notify();
                                }))
                                .child(if total_count == 0 {
                                    icon("icons/alert.svg", 13.0, 13.0, theme.sub).into_any_element()
                                } else {
                                    div()
                                        .w(px(8.0))
                                        .h(px(8.0))
                                        .flex_shrink_0()
                                        .rounded(px(4.0))
                                        .bg(if active_update_pct.is_some() { theme.ice } else if needs_update { theme.warn } else { theme.ok })
                                        .into_any_element()
                                })
                                .child(bold_txt(13.0, if total_count == 0 { theme.sub } else { theme.ink }, status_line).overflow_hidden()),
                        )
                        .when(running_count > 0, |el| {
                            let stop_picked_only = snap.picked_running_count > 0 && snap.picked_running_count < running_count;
                            let stop_count = if stop_picked_only { snap.picked_running_count } else { running_count };
                            el.child(
                                hstack(6.0)
                                    .when(running_count >= 2, |row| {
                                        row.child(
                                            bold_txt(12.0, theme.ice, "Tile")
                                                .id("rail-tile-btn")
                                                .h(px(26.0))
                                                .px(px(8.0))
                                                .rounded(px(7.0))
                                                .border_1()
                                                .border_color(theme.line)
                                                .flex()
                                                .items_center()
                                                .hover(|s| s.bg(theme.fill).text_color(theme.ice_hi))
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
                                            .hover(|s| s.bg(theme.fill).text_color(theme.ink))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.dispatch(if stop_picked_only { EngineAction::ShutdownPicked } else { EngineAction::ShutdownRunning }, cx);
                                            }))
                                            .child(icon("icons/power.svg", 13.0, 13.0, theme.sub))
                                            .child(format!("Shut down {stop_count}")),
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
                            .child(icon("icons/alert.svg", 14.0, 14.0, theme.warn))
                            .child(txt(11.5, theme.warn, msg).flex_1()),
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
                            el.cursor_pointer().child(img(play_facet).absolute().inset_0().w_full().h_full().object_fit(ObjectFit::Fill))
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if play_enabled { this.dispatch(EngineAction::LaunchPicked, cx); }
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
                                    14.0, 16.0,
                                    if play_enabled { theme.ice_ink } else if active_update_pct.is_some() { theme.ice } else { theme.faint },
                                ))
                                .child(txt(if small { 18.0 } else { 19.0 }, if play_enabled { theme.ice_ink } else { theme.faint }, play_label).flex_1().font_weight(FontWeight::BOLD))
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
                    let windower_open = snap
                        .tool_install_job
                        .as_ref()
                        .is_some_and(|j| j.active && j.tool_name == "Windower 4");
                    let show_open_windower =
                        snap.windower_exe_available && snap.picked_hook_label == "Windower 4";
                    hbetween(8.0)
                        .h(px(24.0))
                        .child(txt(12.5, theme.faint, if snap.picked_names.is_empty() { "Nothing picked".to_string() } else { snap.picked_names.clone() }).flex_1().min_w_0().overflow_hidden())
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
                                        .hover(|s| s.bg(theme.fill).text_color(theme.ink2))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CyclePickedHook, cx)))
                                        .child(snap.picked_hook_label)
                                        .child(icon("icons/chevron-down.svg", 13.0, 13.0, theme.faint)),
                                )
                                .when(show_open_windower, |row| {
                                    let needs_dotnet = cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready;
                                    row.child(
                                        hstack(4.0)
                                            .id("rail-open-windower-btn")
                                            .h(px(22.0))
                                            .px(px(7.0))
                                            .rounded(px(6.0))
                                            .border_1()
                                            .border_color(if windower_open { theme.ice.opacity(0.55) } else if needs_dotnet { theme.warn.opacity(0.55) } else { theme.line })
                                            .bg(if windower_open { theme.badge } else if needs_dotnet { theme.warn.opacity(0.10) } else { theme.field })
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(if windower_open { theme.ice_hi } else if needs_dotnet { theme.warn } else { theme.ink2 })
                                            .hover(|s| s.bg(theme.fill2).text_color(theme.ink))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if windower_open {
                                                    return;
                                                }
                                                if needs_dotnet {
                                                    this.page = Page::Settings;
                                                    this.settings_tab = crate::settings_page::SettingsTab::System;
                                                    cx.notify();
                                                } else {
                                                    this.dispatch(EngineAction::RunWindowerSetup, cx);
                                                }
                                            }))
                                            .child(if windower_open { "Running" } else if needs_dotnet { "Needs .NET" } else { "Open" })
                                            .child(icon(if needs_dotnet { "icons/alert.svg" } else { "icons/external-link.svg" }, 10.5, 10.5, if windower_open { theme.ice } else if needs_dotnet { theme.warn } else { theme.sub })),
                                    )
                                }),
                        )
                }),
        )
}

fn render_select_menu(
    snap: &AppSnapshot,
    group_name_draft: &str,
    group_input_active: bool,
    group_rename_edit: Option<(&str, &str)>,
    confirm_delete_group_id: Option<&str>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let quick_filters = [
        ("All", AccountSelectionFilter::All),
        ("None", AccountSelectionFilter::None),
        ("Invert", AccountSelectionFilter::Invert),
    ];
    let state_filters = [
        ("In game", AccountSelectionFilter::InGame),
        ("Signed in", AccountSelectionFilter::SignedIn),
        ("Not signed in", AccountSelectionFilter::NotSignedIn),
        ("Ready", AccountSelectionFilter::Ready),
    ];

    vstack(2.0)
        .id("rail-select-popover")
        .absolute()
        .top(px(86.0))
        .left(px(12.0))
        .right(px(12.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.bg)
        .p(px(6.0))
        .children(quick_filters.into_iter().map(|(label, f)| {
            menu_item(SharedString::from(format!("sel-f-{label}")), label, theme, cx.listener(move |this, _, _, cx| {
                this.rail_menu = RailMenu::None;
                this.dispatch(EngineAction::SelectAccountsFilter(f), cx);
            }))
        }))
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(theme.hairline))
        .children(state_filters.into_iter().map(|(label, f)| {
            menu_item(SharedString::from(format!("sel-s-{label}")), label, theme, cx.listener(move |this, ev: &ClickEvent, _, cx| {
                this.rail_menu = RailMenu::None;
                let additive = ev.modifiers().control || ev.modifiers().platform;
                this.dispatch(if additive { EngineAction::SelectAccountsFilterAdd(f) } else { EngineAction::SelectAccountsFilter(f) }, cx);
            }))
        }))
        .when(!snap.groups.is_empty(), |el| {
            el.child(div().my(px(4.0)).h(px(1.0)).w_full().bg(theme.hairline))
                .children(snap.groups.iter().enumerate().map(|(grp_idx, grp)| {
                    if let Some((edit_id, draft)) = group_rename_edit
                        && edit_id == grp.id
                    {
                        return hstack(6.0)
                            .px(px(6.0))
                            .py(px(4.0))
                            .child(
                                hstack(0.0)
                                    .flex_1()
                                    .h(px(28.0))
                                    .px(px(8.0))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(theme.ice)
                                    .bg(theme.field)
                                    .text_size(px(12.5))
                                    .text_color(if draft.is_empty() { theme.faint } else { theme.ink })
                                    .child(if draft.is_empty() { "Group name|".to_string() } else { format!("{draft}|") }),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("rename-grp-ok-{}", grp.id)))
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .bg(theme.ice)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| this.commit_group_rename(cx)))
                                    .child(icon("icons/check.svg", 12.0, 12.0, theme.ice_ink)),
                            )
                            .into_any_element();
                    }
                    let (id_apply, id_ren, name_ren, id_del, id_ask) = (
                        grp.id.clone(),
                        grp.id.clone(),
                        grp.name.clone(),
                        grp.id.clone(),
                        grp.id.clone(),
                    );
                    let grp_display = if snap.settings.privacy_mode {
                        format!("Group {}", grp_idx + 1)
                    } else {
                        sanitize_ui_text(&grp.name, 48, false)
                    };
                    let confirming_del = confirm_delete_group_id == Some(grp.id.as_str());
                    hbetween(6.0)
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .hover(|s| s.bg(theme.fill))
                        .child(
                            bold_txt(13.0, theme.ice, format!("{grp_display} ({})", grp.account_ids.len()))
                                .id(SharedString::from(format!("apply-grp-{}", grp.id)))
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                                    this.rail_menu = RailMenu::None;
                                    this.group_rename_edit = None;
                                    this.confirm_delete_group_id = None;
                                    let additive = ev.modifiers().control || ev.modifiers().platform;
                                    this.dispatch(if additive { EngineAction::ApplyAccountGroupAdd(id_apply.clone()) } else { EngineAction::ApplyAccountGroup(id_apply.clone()) }, cx);
                                })),
                        )
                        .when(!confirming_del, |row| {
                            row.child(
                                div()
                                    .id(SharedString::from(format!("rename-grp-{}", grp.id)))
                                    .w(px(22.0))
                                    .h(px(22.0))
                                    .rounded(px(4.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(|s| s.bg(theme.fill2))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.clear_transient_inputs();
                                        this.rail_menu = RailMenu::Select;
                                        this.group_rename_edit = Some((id_ren.clone(), name_ren.clone()));
                                        cx.notify();
                                    }))
                                    .child(icon("icons/edit.svg", 11.5, 11.5, theme.sub)),
                            )
                            .child(
                                txt(12.0, theme.faint, "×")
                                    .id(SharedString::from(format!("del-grp-{}", grp.id)))
                                    .px(px(4.0))
                                    .hover(|s| s.text_color(theme.danger))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.confirm_delete_group_id = Some(id_ask.clone());
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(confirming_del, |row| {
                            row.child(
                                bold_txt(11.0, theme.danger, "Delete")
                                    .id(SharedString::from(format!("del-grp-confirm-{}", grp.id)))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .border_1()
                                    .border_color(theme.danger)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.confirm_delete_group_id = None;
                                        this.dispatch(EngineAction::DeleteAccountGroup(id_del.clone()), cx);
                                    })),
                            )
                            .child(
                                txt(11.5, theme.sub, "Cancel")
                                    .id(SharedString::from(format!("del-grp-cancel-{}", grp.id)))
                                    .px(px(4.0))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_delete_group_id = None;
                                        cx.notify();
                                    })),
                            )
                        })
                        .into_any_element()
                }))
        })
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(theme.hairline))
        .child(if group_input_active {
            hstack(6.0)
                .px(px(6.0))
                .py(px(4.0))
                .child(
                    hstack(0.0)
                        .flex_1()
                        .h(px(30.0))
                        .px(px(10.0))
                        .rounded(px(6.0))
                        .border_1()
                        .border_color(theme.ice)
                        .bg(theme.field)
                        .text_size(px(12.5))
                        .text_color(if group_name_draft.is_empty() { theme.faint } else { theme.ink })
                        .child(if group_name_draft.is_empty() { "Group name|".to_string() } else { format!("{group_name_draft}|") }),
                )
                .child(
                    div()
                        .id("rail-save-grp-confirm")
                        .w(px(28.0))
                        .h(px(28.0))
                        .rounded(px(6.0))
                        .bg(theme.ice)
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.commit_group_draft(cx)))
                        .child(icon("icons/check.svg", 13.0, 13.0, theme.ice_ink)),
                )
                .into_any_element()
        } else {
            menu_item("sel-save-group-start", "Save selection as...", theme, cx.listener(|this, _, _, cx| {
                this.clear_transient_inputs();
                this.rail_menu = RailMenu::Select;
                this.group_input_active = true;
                cx.notify();
            }))
            .into_any_element()
        })
        .child(txt(10.5, theme.faint, "Ctrl+click filters or groups to add").px(px(10.0)).pt(px(2.0)).pb(px(3.0)))
}

fn render_more_menu(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    let windower_open = snap
        .tool_install_job
        .as_ref()
        .is_some_and(|j| j.active && j.tool_name == "Windower 4");
    let needs_dotnet = cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready;
    let windower_label = if windower_open {
        "Windower 4 (running…)"
    } else if needs_dotnet {
        "Windower 4 (Needs .NET)"
    } else {
        "Open Windower 4"
    };
    vstack(2.0)
        .id("rail-more-popover")
        .absolute()
        .top(px(86.0))
        .right(px(12.0))
        .w(px(210.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.bg)
        .p(px(6.0))
        .child(menu_item("more-play-all", "Play all", theme, cx.listener(|this, _, _, cx| { this.rail_menu = RailMenu::None; this.dispatch(EngineAction::LaunchAll, cx); })))
        .when(snap.running_count > 0, |el| el.child(menu_item("more-shutdown-all", "Shut down all", theme, cx.listener(|this, _, _, cx| { this.rail_menu = RailMenu::None; this.dispatch(EngineAction::ShutdownRunning, cx); }))))
        .when(snap.signed_in_count > 0, |el| el.child(menu_item("more-sign-out-all", "Sign out all", theme, cx.listener(|this, _, _, cx| { this.rail_menu = RailMenu::None; this.dispatch(EngineAction::SignOutAllSignedIn, cx); }))))
        .when(snap.windower_exe_available, |el| {
            el.child(menu_item("more-open-windower", windower_label, theme, cx.listener(move |this, _, _, cx| {
                this.rail_menu = RailMenu::None;
                if windower_open {
                    cx.notify();
                } else if needs_dotnet {
                    this.clear_transient_inputs();
                    this.page = Page::Settings;
                    this.settings_tab = crate::settings_page::SettingsTab::System;
                    cx.notify();
                } else {
                    this.dispatch(EngineAction::RunWindowerSetup, cx);
                }
            })))
        })
        .child(menu_item("more-import", "Import accounts", theme, cx.listener(|this, _, _, cx| { this.clear_transient_inputs(); this.rail_menu = RailMenu::None; this.page = Page::Settings; this.settings_tab = crate::settings_page::SettingsTab::System; cx.notify(); })))
        .child(menu_item("more-install-repair", "Install & repair", theme, cx.listener(|this, _, _, cx| { this.clear_transient_inputs(); this.rail_menu = RailMenu::None; this.page = Page::Downloads; cx.notify(); })))
        .child(menu_item("more-open-logs", "Open Logs", theme, cx.listener(|this, _, _, cx| { this.clear_transient_inputs(); this.rail_menu = RailMenu::None; this.page = Page::Logs; cx.notify(); })))
}

fn menu_item(
    id: impl Into<ElementId>,
    label: &'static str,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    txt(13.0, theme.ink, label)
        .id(id)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(6.0))
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
}

fn row_action_btn(
    id: SharedString,
    label: &'static str,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    bold_txt(12.0, theme.ink2, label)
        .id(id)
        .flex_shrink_0()
        .h(px(26.0))
        .px(px(10.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.field)
        .flex()
        .items_center()
        .whitespace_nowrap()
        .hover(move |s| s.bg(theme.fill2).text_color(theme.ink))
        .cursor_pointer()
        .on_click(on_click)
}

#[allow(clippy::too_many_arguments)]
fn render_rail_row(
    acc: &AccountView,
    snap: &AppSnapshot,
    selected: bool,
    can_reorder: bool,
    drag_reorder: Option<(usize, usize)>,
    otp_draft: &str,
    privacy_mode: bool,
    anim_phase: Option<f32>,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let idx = acc.index;
    let is_drag_source = drag_reorder.is_some_and(|(from, _)| from == idx);
    let drop_top = drag_reorder.is_some_and(|(from, to)| to == idx && from > idx);
    let drop_bottom = drag_reorder.is_some_and(|(from, to)| to == idx && from < idx);
    let row_h = if small { px(68.0) } else { px(80.0) };
    let lamp_color = match acc.lamp {
        AccountLamp::Off => theme.faint,
        AccountLamp::Ready => theme.sub,
        AccountLamp::SignedIn => theme.ok,
        AccountLamp::Working => theme.sub,
        AccountLamp::Game => theme.ink2,
        AccountLamp::Code => theme.warn,
        AccountLamp::Error => theme.danger,
    };
    let accent_bar: Option<Hsla> = match acc.lamp {
        AccountLamp::Game => Some(theme.ice),
        AccountLamp::SignedIn => Some(theme.ok),
        AccountLamp::Working => Some(theme.ice.opacity(0.65)),
        AccountLamp::Code => Some(theme.warn),
        AccountLamp::Error => Some(theme.danger),
        _ => None,
    };

    let ghost_col: Hsla = if theme.light {
        rgb(0x6E42C1).into()
    } else {
        rgb(0xC5A6FA).into()
    };
    let (eco_text, eco_border, eco_bg): (Hsla, Hsla, Hsla) = match acc.eco {
        EcoMode::Full => (theme.sub, theme.hairline, theme.field),
        EcoMode::EcoFps { .. } => (theme.warn, theme.warn.opacity(0.45), theme.warn.opacity(0.10)),
        EcoMode::ZeroGpu { .. } => (theme.ice_hi, theme.ice.opacity(0.55), theme.badge),
        EcoMode::Ghost { .. } => (ghost_col, ghost_col.opacity(0.50), ghost_col.opacity(0.12)),
    };

    let is_live_game = acc.lamp == AccountLamp::Game || acc.telemetry.frame_count > 0;
    let is_starting = acc.lamp == AccountLamp::Working;
    let is_ghost = is_live_game && acc.telemetry.window_hidden;
    let fps = acc.telemetry.fps.round() as u32;

    let status_sub: Option<String> = if acc.lamp == AccountLamp::Game {
        acc.session_started_clock
            .as_ref()
            .map(|clock| format!("since {clock}"))
    } else if acc.pre_signing_in {
        Some("pre-sign-in".to_string())
    } else if acc.lamp == AccountLamp::SignedIn {
        Some("instant play".to_string())
    } else if acc.is_private {
        Some(format!("{} · WIP", acc.server_label))
    } else {
        None
    };

    let mode_tag = if theme.light { "light" } else { "dark" };
    let state_tag = match acc.lamp {
        AccountLamp::Off => "off",
        AccountLamp::Ready | AccountLamp::SignedIn => "ready",
        AccountLamp::Working if acc.pre_signing_in => "ready",
        AccountLamp::Working | AccountLamp::Game => "game",
        AccountLamp::Code => "code",
        AccountLamp::Error => "error",
    };
    let lamp_asset = SharedString::from(format!("crystal-cell/lamp/{mode_tag}/{state_tag}"));

    hstack(if small { 8.0 } else { 10.0 })
        .id(SharedString::from(format!("rail-row-{idx}")))
        .relative()
        .h(row_h)
        .px(if small { px(10.0) } else { px(12.0) })
        .rounded(px(10.0))
        .when(selected, |el| el.bg(theme.fill.opacity(0.62)))
        .when(is_drag_source, |el| el.opacity(0.5))
        .hover(|s| s.bg(theme.fill))
        .cursor_pointer()
        .on_mouse_move(cx.listener(move |this, _, _, cx| {
            if let Some((from, cur_to)) = this.rail_drag && cur_to != idx {
                this.rail_drag = Some((from, idx));
                cx.notify();
            } else if let Some((target, last_idx)) = this.rail_pick_paint && last_idx != idx {
                this.rail_pick_paint = Some((target, idx));
                this.last_pick_idx = Some(idx);
                this.dispatch(EngineAction::SetAccountCheckedRange { from: last_idx, to: idx, checked: target }, cx);
            }
        }))
        .on_click(cx.listener(move |this, _, _, cx| {
            if this.rail_drag.is_some() || this.rail_pick_paint.is_some() { return; }
            this.clear_transient_inputs();
            this.rail_menu = RailMenu::None;
            this.dispatch(EngineAction::SelectAccount(idx), cx);
            this.open_selected_sheet(cx);
        }))
        .when(drop_top, |el| el.child(div().absolute().top_0().left(px(10.0)).right(px(10.0)).h(px(2.0)).rounded(px(1.0)).bg(theme.ice)))
        .when(drop_bottom, |el| el.child(div().absolute().bottom_0().left(px(10.0)).right(px(10.0)).h(px(2.0)).rounded(px(1.0)).bg(theme.ice)))
        .when_some(accent_bar, |el, col| el.child(div().absolute().left(px(1.5)).top(px(13.0)).bottom(px(13.0)).w(px(2.5)).rounded(px(2.0)).bg(col)))
        .child(
            mono_txt(11.0, if is_drag_source { theme.ice } else { theme.faint }, if is_drag_source { "⋮⋮".into() } else { format!("{}", idx + 1) })
                .id(SharedString::from(format!("rail-grip-{idx}")))
                .w(px(14.0))
                .h(px(36.0))
                .rounded(px(4.0))
                .flex()
                .items_center()
                .justify_center()
                .font_weight(FontWeight::MEDIUM)
                .when(can_reorder, |el| {
                    el.cursor_grab()
                        .hover(|s| s.bg(theme.fill2).text_color(theme.ink2))
                        .on_mouse_down(MouseButton::Left, cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.rail_menu = RailMenu::None;
                            this.rail_drag = Some((idx, idx));
                            cx.notify();
                        }))
                        .on_click(|_, _, cx| cx.stop_propagation())
                }),
        )
        .child(
            div()
                .relative()
                .w(if small { px(22.0) } else { px(26.0) })
                .h(if small { px(55.0) } else { px(66.0) })
                .flex()
                .items_center()
                .justify_center()
                .when(acc.lamp == AccountLamp::Game, |el| {
                    el.child(div().absolute().w(px(54.0)).h(px(54.0)).rounded(px(27.0)).bg(theme.ice.opacity(if theme.light { 0.16 } else { 0.10 })))
                        .child(div().absolute().w(px(36.0)).h(px(36.0)).rounded(px(18.0)).bg(theme.ice.opacity(if theme.light { 0.18 } else { 0.14 })))
                })
                .child(img(lamp_asset).relative().w(if small { px(18.0) } else { px(22.0) }).h(if small { px(55.0) } else { px(66.0) }).object_fit(ObjectFit::Contain)),
        )
        .child(
            vstack(4.0)
                .flex_1()
                .min_w_0()
                .pl(px(4.0))
                .justify_center()
                .child(
                    hstack(7.0)
                        .h(if small { px(22.0) } else { px(24.0) })
                        .child(bold_txt(if small { 14.5 } else { 15.0 }, if acc.lamp == AccountLamp::Off { theme.ink2 } else { theme.ink }, acc.display_name.clone()).flex_1().min_w_0().overflow_hidden())
                        .when_some(acc.session_elapsed_label.clone(), |el, dur| el.child(mono_txt(11.5, theme.faint, dur)))
                        .when_some(acc.portrait.as_deref(), |el, code| el.child(portrait_badge(code, 20.0, theme)))
                        .child({
                            let is_checked = acc.checked;
                            checkbox(SharedString::from(format!("pick-box-{idx}")), 18.0, 5.0, is_checked, theme, |_, _, cx| cx.stop_propagation())
                                .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    this.rail_menu = RailMenu::None;
                                    let (from, target) = if ev.modifiers.shift && let Some(anchor) = this.last_pick_idx {
                                        (anchor, true)
                                    } else {
                                        (idx, !is_checked)
                                    };
                                    this.rail_pick_paint = Some((target, idx));
                                    this.last_pick_idx = Some(idx);
                                    this.dispatch(EngineAction::SetAccountCheckedRange { from, to: idx, checked: target }, cx);
                                }))
                        }),
                )
                .child(
                    hstack(6.0)
                        .h(px(28.0))
                        .child(
                            txt(13.0, lamp_color, redact_sensitive_text(&acc.status_text, snap))
                                .whitespace_nowrap()
                                .font_weight(if matches!(acc.lamp, AccountLamp::Game | AccountLamp::SignedIn) { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
                        )
                        .child(txt(11.5, theme.faint, status_sub.unwrap_or_default()).flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
                        .when(is_ghost && !acc.needs_otp, |el| {
                            el.child(
                                bold_txt(11.0, ghost_col, "Summon")
                                    .id(SharedString::from(format!("focus-acc-{idx}")))
                                    .flex_shrink_0()
                                    .h(px(26.0))
                                    .px(px(7.0))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(ghost_col.opacity(0.65))
                                    .bg(ghost_col.opacity(0.12))
                                    .flex()
                                    .items_center()
                                    .hover(|s| s.text_color(theme.ink))
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.dispatch(EngineAction::FocusAccount(idx), cx);
                                    })),
                            )
                        })
                        .when(!acc.needs_otp, |el| {
                            el.child(
                                mono_txt(
                                    10.5,
                                    eco_text,
                                    if is_ghost { "Ghost".into() } else if is_live_game && acc.telemetry.gpu_draw_skipped { format!("{fps}·0G") } else { acc.eco.label().into() },
                                )
                                .id(SharedString::from(format!("eco-pill-{idx}")))
                                .flex_shrink_0()
                                .h(px(26.0))
                                .min_w(px(48.0))
                                .px(px(7.0))
                                .rounded(px(6.0))
                                .bg(eco_bg)
                                .border_1()
                                .border_color(eco_border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_weight(FontWeight::SEMIBOLD)
                                .hover(|s| s.border_color(theme.line).bg(theme.fill2).text_color(theme.ink))
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.dispatch(EngineAction::CycleAccountEco(idx), cx);
                                })),
                            )
                        })
                        .child(if acc.needs_otp {
                            let digits: Vec<char> = otp_draft.chars().take(6).collect();
                            hstack(3.0)
                                .children((0..6usize).map(|pos| {
                                    let cell = digits
                                        .get(pos)
                                        .map(|c| if privacy_mode { "•".to_string() } else { c.to_string() })
                                        .unwrap_or_default();
                                    mono_txt(12.5, theme.ink, cell)
                                        .w(px(21.0))
                                        .h(px(26.0))
                                        .rounded(px(5.0))
                                        .border_1()
                                        .border_color(if pos == digits.len() { theme.warn } else { theme.line })
                                        .bg(theme.field)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .font_weight(FontWeight::BOLD)
                                }))
                                .into_any_element()
                        } else if is_starting {
                            let (track_w, thumb_w) = (88.0_f32, 32.0_f32);
                            let thumb_x = match anim_phase {
                                Some(p) => -thumb_w + (track_w + thumb_w) * p.clamp(0.0, 1.0),
                                None => (track_w - thumb_w) * 0.5,
                            };
                            div()
                                .relative()
                                .w(px(track_w))
                                .h(px(3.5))
                                .rounded(px(2.0))
                                .bg(theme.field)
                                .overflow_hidden()
                                .child(div().absolute().top_0().bottom_0().left(px(thumb_x)).w(px(thumb_w)).rounded(px(2.0)).bg(theme.ice))
                                .into_any_element()
                        } else if is_live_game {
                            let stop_label = if acc.status_text == "Shutting down…" {
                                "Force stop"
                            } else {
                                "Shut down"
                            };
                            row_action_btn(SharedString::from(format!("stop-acc-{idx}")), stop_label, theme, cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.dispatch(EngineAction::ShutdownOne(idx), cx);
                            })).into_any_element()
                        } else if acc.lamp == AccountLamp::Error {
                            row_action_btn(SharedString::from(format!("log-acc-{idx}")), "View log", theme, cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.page = Page::Logs;
                                cx.notify();
                            })).into_any_element()
                        } else {
                            row_action_btn(SharedString::from(format!("play-acc-{idx}")), "Play now", theme, cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.dispatch(EngineAction::LaunchOne(idx), cx);
                            })).into_any_element()
                        }),
                ),
        )
}
