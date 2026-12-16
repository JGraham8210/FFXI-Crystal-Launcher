use super::RailUiState;
use crate::theme::SkylineTheme;
use crate::widgets::{
    bold_txt, hairline, hbetween, hstack, icon, icon_btn, popover_menu, sanitize_ui_text,
    text_input_box, txt, TextInput, WindowerLaunchState,
};
use crate::{CrystalApp, Page, RailMenu};
use crystal_core::{
    is_japanese, t, AccountLamp, AccountSelectionFilter, AppSnapshot, EngineAction,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn render_select_menu(
    snap: &AppSnapshot,
    ui: &RailUiState<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let quick_filters = [
        ("All", t("All"), AccountSelectionFilter::All),
        ("None", t("None"), AccountSelectionFilter::None),
        ("Invert", t("Invert"), AccountSelectionFilter::Invert),
    ];
    let state_filters = [
        ("In game", t("In game"), AccountSelectionFilter::InGame),
        ("Signed in", t("Signed in"), AccountSelectionFilter::SignedIn),
        ("Not signed in", t("Not signed in"), AccountSelectionFilter::NotSignedIn),
        ("Ready", t("Ready"), AccountSelectionFilter::Ready),
    ];

    let privacy_mode = snap.settings.privacy_mode;
    let update_active = snap.update_job.as_ref().is_some_and(|j| j.active);

    popover_menu("rail-select-popover", theme)
        .top(px(86.0))
        .left(px(12.0))
        .right(px(12.0))
        .bg(theme.bg)
        .children(quick_filters.into_iter().map(|(id_key, label, f)| {
            menu_item(SharedString::from(format!("sel-f-{id_key}")), label, theme, cx.listener(move |this, _, _, cx| {
                this.rail_menu = RailMenu::None;
                this.dispatch(EngineAction::SelectAccountsFilter(f), cx);
            }))
        }))
        .child(hairline(theme).my(px(4.0)))
        .children(state_filters.into_iter().map(|(id_key, label, f)| {
            menu_item(SharedString::from(format!("sel-s-{id_key}")), label, theme, cx.listener(move |this, ev: &ClickEvent, _, cx| {
                this.rail_menu = RailMenu::None;
                let additive = ev.modifiers().control || ev.modifiers().platform;
                this.dispatch(if additive { EngineAction::SelectAccountsFilterAdd(f) } else { EngineAction::SelectAccountsFilter(f) }, cx);
            }))
        }))
        .when(!snap.groups.is_empty(), |el| {
            el.child(hairline(theme).my(px(4.0)))
                .children(snap.groups.iter().enumerate().map(|(grp_idx, grp)| {
                    if let Some((edit_id, draft)) = ui.group_rename_edit
                        && edit_id == grp.id
                    {
                        let rename_placeholder = if privacy_mode {
                            t("•••••••• (enter new name)")
                        } else {
                            t("Group name")
                        };
                        return hstack(6.0)
                            .px(px(6.0))
                            .py(px(4.0))
                            .child(text_input_box(SharedString::from(format!("rename-grp-in-{}", grp.id)), TextInput { placeholder: rename_placeholder, value: draft, secret: privacy_mode, focused: true, height: 28.0 }, theme, |_, _, _| {}).flex_1().min_w_0())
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
                    let (id_apply, id_launch, id_ren, init_ren_draft, id_del, id_ask) = (
                        grp.id.clone(),
                        grp.id.clone(),
                        grp.id.clone(),
                        if privacy_mode {
                            String::new()
                        } else {
                            grp.name.clone()
                        },
                        grp.id.clone(),
                        grp.id.clone(),
                    );
                    let grp_display = format_group_display(&grp.name, grp_idx, privacy_mode, 48);
                    let member_count = snap
                        .accounts
                        .iter()
                        .filter(|a| grp.account_ids.iter().any(|id| id == &a.id))
                        .count();
                    let can_launch = !update_active && member_count > 0;
                    let confirming_del = ui.confirm_delete_group_id == Some(grp.id.as_str());
                    hbetween(6.0)
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .hover(|s| s.bg(theme.fill))
                        .child(
                            bold_txt(13.0, theme.ice, format!("{grp_display} ({member_count})"))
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
                            row.when(can_launch, |r| {
                                r.child(
                                    icon_btn(
                                        SharedString::from(format!("launch-grp-{}", grp.id)),
                                        "icons/play-tri.svg",
                                        (9.0, 9.0),
                                        (22.0, 22.0),
                                        theme.ice,
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            this.rail_menu = RailMenu::None;
                                            this.group_rename_edit = None;
                                            this.confirm_delete_group_id = None;
                                            this.dispatch(
                                                EngineAction::LaunchAccountGroup(id_launch.clone()),
                                                cx,
                                            );
                                        }),
                                    )
                                    .hover(move |s| s.bg(theme.fill2)),
                                )
                            })
                            .child(
                                icon_btn(
                                    SharedString::from(format!("rename-grp-{}", grp.id)),
                                    "icons/edit.svg",
                                    (11.5, 11.5),
                                    (22.0, 22.0),
                                    theme.sub,
                                    theme,
                                    cx.listener(move |this, _, _, cx| {
                                        this.clear_transient_inputs();
                                        this.rail_menu = RailMenu::Select;
                                        this.group_rename_edit = Some((id_ren.clone(), init_ren_draft.clone()));
                                        cx.notify();
                                    }),
                                )
                                .hover(move |s| s.bg(theme.fill2)),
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
                                bold_txt(11.0, theme.danger, t("Delete"))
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
                                txt(11.5, theme.sub, t("Cancel"))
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
        .child(hairline(theme).my(px(4.0)))
        .child(if ui.group_input_active {
            hstack(6.0)
                .px(px(6.0))
                .py(px(4.0))
                .child(text_input_box("rail-save-grp-in", TextInput { placeholder: t("Group name"), value: ui.group_draft, secret: privacy_mode, focused: true, height: 30.0 }, theme, |_, _, _| {}).flex_1().min_w_0())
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
            menu_item("sel-save-group-start", t("Save selection as..."), theme, cx.listener(|this, _, _, cx| {
                this.clear_transient_inputs();
                this.rail_menu = RailMenu::Select;
                this.group_input_active = true;
                cx.notify();
            }))
            .into_any_element()
        })
        .child(txt(10.5, theme.faint, t("Ctrl+click filters or groups to add")).px(px(10.0)).pt(px(2.0)).pb(px(3.0)))
}

pub(super) fn render_more_menu(
    snap: &AppSnapshot,
    win_state: WindowerLaunchState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let windower_label = if win_state.is_busy() {
        t("Windower 4 (running…)")
    } else if win_state.needs_dotnet {
        t("Windower 4 (Needs .NET)")
    } else {
        t("Open Windower 4")
    };
    popover_menu("rail-more-popover", theme)
        .top(px(86.0))
        .right(px(12.0))
        .w(px(248.0))
        .bg(theme.bg)
        .child(menu_item("more-play-all", t("Play all"), theme, cx.listener(|this, _, _, cx| {
            this.rail_menu = RailMenu::None;
            this.dispatch(EngineAction::LaunchAll, cx);
        })))
        .when(snap.running_count > 0, |el| el.child(menu_item("more-shutdown-all", t("Shut down all"), theme, cx.listener(|this, _, _, cx| {
            this.rail_menu = RailMenu::None;
            this.dispatch(EngineAction::ShutdownRunning, cx);
        }))))
        .when(snap.signed_in_count > 0, |el| el.child(menu_item("more-sign-out-all", t("Sign out all"), theme, cx.listener(|this, _, _, cx| {
            this.rail_menu = RailMenu::None;
            this.dispatch(EngineAction::SignOutAllSignedIn, cx);
        }))))
        .when(snap.windower_exe_available, |el| {
            el.child(menu_item("more-open-windower", windower_label, theme, cx.listener(move |this, _, _, cx| {
                this.rail_menu = RailMenu::None;
                win_state.dispatch(this, false, cx);
                cx.notify();
            })))
        })
        .child(menu_item("more-import", t("Import accounts"), theme, cx.listener(|this, _, _, cx| {
            this.clear_transient_inputs();
            this.rail_menu = RailMenu::None;
            this.page = Page::Settings;
            this.settings_tab = crate::settings_page::SettingsTab::System;
            cx.notify();
        })))
        .child(menu_item("more-install-repair", t("Install & repair"), theme, cx.listener(|this, _, _, cx| {
            this.clear_transient_inputs();
            this.rail_menu = RailMenu::None;
            this.page = Page::Downloads;
            cx.notify();
        })))
        .child(menu_item("more-open-logs", t("Open Logs"), theme, cx.listener(|this, _, _, cx| {
            this.clear_transient_inputs();
            this.rail_menu = RailMenu::None;
            this.page = Page::Logs;
            cx.notify();
        })))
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

fn format_group_display(name: &str, grp_idx: usize, privacy_mode: bool, max_chars: usize) -> String {
    if privacy_mode {
        if is_japanese() {
            format!("グループ {}", grp_idx + 1)
        } else {
            format!("Group {}", grp_idx + 1)
        }
    } else {
        sanitize_ui_text(name, max_chars, false)
    }
}

/// Compact 1-click Account Groups pill bar shown below the Accounts header when saved groups
/// exist or 2+ accounts are checked. Click selects the group, Ctrl+click adds, and the play
/// badge launches the group immediately.
pub(super) fn render_group_strip(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let privacy_mode = snap.settings.privacy_mode;
    let update_active = snap.update_job.as_ref().is_some_and(|j| j.active);
    let show_save_pill =
        snap.picked_count >= 2 || (!snap.groups.is_empty() && snap.picked_count >= 1);
    let compact_save = snap.groups.len() >= 2;

    div()
        .id("rail-group-strip")
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(5.0))
        .px(if small { px(12.0) } else { px(16.0) })
        .pt(px(2.0))
        .pb(px(6.0))
        .children(snap.groups.iter().enumerate().map(|(grp_idx, grp)| {
            let member_count = snap
                .accounts
                .iter()
                .filter(|a| grp.account_ids.iter().any(|id| id == &a.id))
                .count();
            let is_exact_pick = member_count > 0
                && snap.picked_count == member_count
                && snap
                    .accounts
                    .iter()
                    .filter(|a| grp.account_ids.iter().any(|id| id == &a.id))
                    .all(|a| a.checked);
            let can_launch = !update_active
                && snap.accounts.iter().any(|a| {
                    grp.account_ids.iter().any(|id| id == &a.id)
                        && a.lamp != AccountLamp::Game
                        && !(a.lamp == AccountLamp::Working && !a.pre_signing_in)
                });
            let grp_display = format_group_display(&grp.name, grp_idx, privacy_mode, 20);
            let id_apply = grp.id.clone();
            let id_launch = grp.id.clone();

            hstack(3.0)
                .id(SharedString::from(format!("rail-grp-pill-{}", grp.id)))
                .h(px(24.0))
                .pl(px(9.0))
                .pr(if can_launch { px(3.0) } else { px(8.0) })
                .rounded(px(999.0))
                .border_1()
                .border_color(if is_exact_pick {
                    theme.ice.opacity(0.6)
                } else {
                    theme.hairline
                })
                .bg(if is_exact_pick {
                    theme.badge
                } else {
                    theme.fill
                })
                .hover(move |s| {
                    s.border_color(theme.ice.opacity(0.55))
                        .bg(if is_exact_pick {
                            theme.badge
                        } else {
                            theme.fill2
                        })
                })
                .cursor_pointer()
                .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                    this.rail_menu = RailMenu::None;
                    let additive = ev.modifiers().control || ev.modifiers().platform;
                    this.dispatch(
                        if additive {
                            EngineAction::ApplyAccountGroupAdd(id_apply.clone())
                        } else {
                            EngineAction::ApplyAccountGroup(id_apply.clone())
                        },
                        cx,
                    );
                }))
                .child(
                    bold_txt(
                        11.5,
                        if is_exact_pick { theme.ice_hi } else { theme.ink2 },
                        grp_display,
                    )
                    .whitespace_nowrap(),
                )
                .child(txt(10.5, theme.faint, format!("{member_count}")).whitespace_nowrap())
                .when(can_launch, |pill| {
                    pill.child(
                        div()
                            .id(SharedString::from(format!("rail-grp-play-{}", grp.id)))
                            .w(px(18.0))
                            .h(px(18.0))
                            .ml(px(2.0))
                            .rounded(px(999.0))
                            .bg(theme.ice.opacity(0.16))
                            .hover(move |s| s.bg(theme.ice.opacity(0.32)))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.rail_menu = RailMenu::None;
                                this.dispatch(
                                    EngineAction::LaunchAccountGroup(id_launch.clone()),
                                    cx,
                                );
                            }))
                            .child(icon("icons/play-tri.svg", 7.5, 7.5, theme.ice_hi)),
                    )
                })
        }))
        .when(show_save_pill, |strip| {
            strip.child(
                hstack(4.0)
                    .id("rail-grp-save-btn")
                    .h(px(24.0))
                    .px(if compact_save { px(7.0) } else { px(9.0) })
                    .rounded(px(999.0))
                    .border_1()
                    .border_color(theme.hairline)
                    .hover(move |s| s.bg(theme.fill).border_color(theme.line))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.clear_transient_inputs();
                        this.rail_menu = RailMenu::Select;
                        this.group_input_active = true;
                        cx.notify();
                    }))
                    .child(icon("icons/plus.svg", 10.5, 10.5, theme.sub))
                    .when(!compact_save, |btn| {
                        btn.child(txt(11.0, theme.sub, t("Save group")).whitespace_nowrap())
                    }),
            )
        })
}

