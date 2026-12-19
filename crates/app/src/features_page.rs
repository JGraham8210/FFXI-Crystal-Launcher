mod addons;
mod addons_github;
mod addons_order;
mod addons_profiles;
mod clients;
mod windows;
pub use addons::{AddonsInputField, AddonsUiState};
pub use windows::{CanvasDrag, DragMode};

use addons::render_addons_pane;
use clients::{render_activity_pane, render_backups_pane, render_clients_pane};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, flat_toggle_row, hairline, hbetween, hstack, icon, mono_txt, pane_title,
    pill_toggle, redact_sensitive_text, sanitize_ui_text, subnav_item, toggle_switch, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::gamepad::{
    PAD_BACK, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_LB, PAD_LT, PAD_RB,
};
use crystal_core::locale::fmt;
use crystal_core::{
    format_pad_mask_for_family, is_japanese, phrase, t, AppSnapshot, BindingStatus, EngineAction,
    HotkeyAction, PadBinding,
};
use crystal_ipc::{EcoMode, EcoPolicy};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use windows::render_windows_pane;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeaturesTab {
    #[default]
    Windows,
    Hotkeys,
    Recovery,
    Backups,
    Clients,
    Addons,
    Activity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureTarget {
    Keyboard(HotkeyAction),
    Controller(HotkeyAction),
}

/// Borrowed UI state for `render_features_page` (zero per-frame heap clones).
pub struct FeaturesUiState<'a> {
    pub active_tab: FeaturesTab,
    pub hotkey_capture: Option<&'a CaptureTarget>,
    pub pad_capture_peak: u32,
    pub is_playstation: bool,
    pub canvas_drag: Option<&'a CanvasDrag>,
    pub monitor_menu_open: bool,
    pub confirm_reset_windows: bool,
    pub backup_confirm_id: Option<&'a str>,
    pub addons_ui: &'a AddonsUiState,
    pub small: bool,
    pub window_width: f32,
}

/// Two-column Features workspace: left sub-nav with summaries and right content pane.
pub fn render_features_page(
    snap: &AppSnapshot,
    ui: FeaturesUiState<'_>,
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let active_tab = ui.active_tab;
    let remembered_count = snap.accounts.iter().filter(|a| a.window_pos.is_some()).count();
    let win_sub = if remembered_count > 0 {
        fmt::remembered_count(remembered_count)
    } else {
        match snap.settings.layout_preset.as_str() {
            "main_large" => t("Main large").into(),
            "fullscreen" => t("Full screen").into(),
            _ => t("Grid layout").into(),
        }
    };
    let hk_count = if cfg!(target_os = "windows") {
        snap.settings.hotkeys.configured_count()
    } else {
        let hk = &snap.settings.hotkeys;
        [
            hk.pad_cycle_next.is_some(),
            hk.pad_cycle_prev.is_some(),
            hk.pad_toggle_eco.is_some(),
            hk.pad_auto_tile.is_some(),
        ]
        .into_iter()
        .filter(|&b| b)
        .count()
            + hk.pad_per_account.len()
    };
    let hk_sub = if !snap.settings.global_hotkeys {
        t("Off").into()
    } else if hk_count == 0 {
        t("None set").into()
    } else {
        fmt::hotkeys_set_count(hk_count)
    };
    let rec_sub = if snap.settings.auto_relaunch_crashes {
        t("Relaunches automatically").into()
    } else if snap.settings.offer_relaunch {
        t("Offers relaunch").into()
    } else {
        t("Off").into()
    };
    let bak_sub = snap
        .backups
        .first()
        .map(|b| fmt::last_backup(&b.timestamp))
        .unwrap_or_else(|| t("No backups yet").into());
    let eco_count = snap.accounts.iter().filter(|a| !matches!(a.eco, EcoMode::Full)).count();
    let clients_sub = fmt::clients_eco_summary(
        eco_count,
        snap.settings.eco_policy.foreground_fps_cap,
        EcoPolicy::peek_label(snap.settings.eco_policy.zero_gpu_peek_x10),
    );
    let hm = &snap.hook_manager;
    let w_enabled = addons_order::count_active_hook_items(&hm.windower_items);
    let a_enabled = addons_order::count_active_hook_items(&hm.ashita_items);
    let addons_sub = fmt::hook_manager_nav_summary(
        w_enabled,
        a_enabled,
        hm.windower_detected,
        hm.ashita_detected,
    );
    let act_sub = fmt::activity_nav_summary(snap.settings.record_playtime, snap.settings.discord_rpc);

    let nav_items: [(FeaturesTab, &'static str, &'static str, String); 7] = [
        (FeaturesTab::Windows, "icons/window.svg", "Windows", win_sub),
        (FeaturesTab::Hotkeys, "icons/keyboard.svg", "Hotkeys", hk_sub),
        (FeaturesTab::Recovery, "icons/shield.svg", "Crash recovery", rec_sub),
        (FeaturesTab::Backups, "icons/archive.svg", "Backups", bak_sub),
        (FeaturesTab::Clients, "icons/chip.svg", "Clients", clients_sub),
        (FeaturesTab::Addons, "icons/sliders.svg", "Addons & Plugins", addons_sub),
        (FeaturesTab::Activity, "icons/clock.svg", "Activity", act_sub),
    ];

    vstack(20.0)
        .id("features-page-root")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .pt(px(28.0))
        .pb(px(24.0))
        .child(bold_txt(24.0, theme.ink, t("Features")))
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .gap(px(28.0))
                .child(
                    vstack(6.0).w(px(248.0)).flex_shrink_0().children(nav_items.into_iter().map(|(tab, ico, title, sub)| {
                        subnav_item(
                            SharedString::from(format!("feat-nav-{title}")),
                            ico,
                            t(title),
                            Some(sub),
                            active_tab == tab,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.features_tab = tab;
                                cx.notify();
                            }),
                        )
                    })),
                )
                .child(
                    div()
                        .id("features-content-scroll")
                        .flex_1()
                        .min_w_0()
                        .overflow_y_scroll()
                        .pr(px(8.0))
                        .child(match active_tab {
                            FeaturesTab::Windows => render_windows_pane(snap, &ui, theme, cx).into_any_element(),
                            FeaturesTab::Hotkeys => render_hotkeys_pane(snap, &ui, theme, cx).into_any_element(),
                            FeaturesTab::Recovery => render_recovery_pane(snap, theme, cx).into_any_element(),
                            FeaturesTab::Backups => render_backups_pane(snap, ui.backup_confirm_id, theme, cx).into_any_element(),
                            FeaturesTab::Clients => render_clients_pane(snap, theme, cx).into_any_element(),
                            FeaturesTab::Addons => render_addons_pane(snap, ui.addons_ui, theme, cx).into_any_element(),
                            FeaturesTab::Activity => render_activity_pane(snap, theme, cx).into_any_element(),
                        }),
                ),
        )
}


fn render_hotkeys_pane(
    snap: &AppSnapshot,
    ui: &FeaturesUiState<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let on = snap.settings.global_hotkeys;
    let global_rows: [(&'static str, HotkeyAction); 4] = [
        (t("Next window"), HotkeyAction::CycleNext),
        (t("Previous window"), HotkeyAction::CyclePrev),
        (t("Toggle Zero-GPU / Full"), HotkeyAction::ToggleEco),
        (t("Auto-tile running windows"), HotkeyAction::AutoTile),
    ];

    let global_els: Vec<AnyElement> = global_rows
        .into_iter()
        .enumerate()
        .map(|(i, (label, act))| {
            render_hotkey_row(&format!("hk-glob-{i}"), label, act, snap, ui, theme, cx).into_any_element()
        })
        .collect();

    let account_els: Vec<AnyElement> = snap
        .accounts
        .iter()
        .map(|acc| {
            render_hotkey_row(&format!("hk-acc-{}", acc.id), &acc.display_name, HotkeyAction::FocusAccount(acc.id.clone()), snap, ui, theme, cx).into_any_element()
        })
        .collect();

    let swap_presets: [(&'static str, u32, u32); 3] = if ui.is_playstation {
        [
            (phrase("L1 + D-Pad", "L1 + 十字キー"), PAD_LB | PAD_DPAD_RIGHT, PAD_LB | PAD_DPAD_LEFT),
            ("L2 + L1/R1", PAD_LT | PAD_RB, PAD_LT | PAD_LB),
            (phrase("Create + D-Pad", "Create + 十字キー"), PAD_BACK | PAD_DPAD_RIGHT, PAD_BACK | PAD_DPAD_LEFT),
        ]
    } else {
        [
            (phrase("LB + D-Pad", "LB + 十字キー"), PAD_LB | PAD_DPAD_RIGHT, PAD_LB | PAD_DPAD_LEFT),
            ("LT + LB/RB", PAD_LT | PAD_RB, PAD_LT | PAD_LB),
            (phrase("View + D-Pad", "View + 十字キー"), PAD_BACK | PAD_DPAD_RIGHT, PAD_BACK | PAD_DPAD_LEFT),
        ]
    };
    let cur_pad_next = snap.settings.hotkeys.pad_cycle_next.as_ref().map(|b| b.mask);
    let cur_pad_prev = snap.settings.hotkeys.pad_cycle_prev.as_ref().map(|b| b.mask);
    let any_pad_swap = cur_pad_next.is_some() || cur_pad_prev.is_some();
    let conflict_count = snap.hotkey_statuses.values().filter(|&&s| s == BindingStatus::Conflict).count();

    vstack(18.0)
        .child(
            hbetween(12.0)
                .child(
                    hstack(10.0)
                        .child(pane_title(t("Hotkeys"), theme))
                        .when(conflict_count > 0, |row| {
                            let badge_label = fmt::conflicts_badge(conflict_count);
                            let badge_txt = if is_japanese() {
                                bold_txt(11.0, theme.warn, badge_label)
                            } else {
                                mono_txt(11.0, theme.warn, badge_label).font_weight(FontWeight::SEMIBOLD)
                            };
                            row.child(
                                hstack(5.0)
                                    .px(px(8.0))
                                    .py(px(2.5))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(theme.warn.opacity(0.45))
                                    .bg(theme.warn.opacity(0.14))
                                    .child(icon("icons/alert.svg", 12.0, 12.0, theme.warn))
                                    .child(badge_txt),
                            )
                        }),
                )
                .child(
                    hstack(8.0)
                        .id("feat-global-hotkeys")
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleGlobalHotkeys, cx)))
                        .child(txt(12.5, theme.sub, if on { t("Active") } else { t("Paused") }))
                        .child(toggle_switch(on, theme)),
                ),
        )
        .child(
            vstack(0.0)
                .child(hotkey_table_header(t("Switch windows"), theme))
                .child(hairline(theme).mt(px(8.0)))
                .children(global_els)
                .child(
                    txt(
                        12.0,
                        theme.faint,
                        if cfg!(target_os = "windows") {
                            t("Click a slot, then press keys or controller buttons. Esc cancels; Backspace clears.")
                        } else {
                            t("Click a slot, then press controller buttons. Esc cancels; Backspace clears.")
                        },
                    )
                    .pt(px(12.0)),
                )
                .child(
                    hstack(8.0)
                        .pt(px(12.0))
                        .flex_wrap()
                        .child(bold_txt(11.5, theme.sub, t("Controller swap preset:")))
                        .children(swap_presets.into_iter().enumerate().map(|(pi, (label, next_mask, prev_mask))| {
                            let active = cur_pad_next == Some(next_mask) && cur_pad_prev == Some(prev_mask);
                            pill_toggle(SharedString::from(format!("hk-pad-preset-{pi}")), label, active, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::SetPadSwapBindings { next: Some(PadBinding::new(next_mask)), prev: Some(PadBinding::new(prev_mask)) }, cx);
                            }))
                        }))
                        .when(any_pad_swap, |row| {
                            row.child(
                                txt(11.5, theme.sub, t("Clear"))
                                    .id("hk-pad-preset-clear")
                                    .px(px(9.0))
                                    .py(px(4.5))
                                    .rounded(px(999.0))
                                    .border_1()
                                    .border_color(theme.hairline)
                                    .hover(|s| s.bg(theme.fill).text_color(theme.ink))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::SetPadSwapBindings { next: None, prev: None }, cx);
                                    })),
                            )
                        }),
                )
                .child(txt(11.5, theme.faint, t("Hold the modifier and tap repeatedly to cycle boxes. Consumed controller buttons are suppressed in-game until released.")).pt(px(5.0))),
        )
        .child(
            vstack(0.0)
                .pt(px(6.0))
                .child(hotkey_table_header(t("Per account"), theme))
                .child(hairline(theme).mt(px(8.0)))
                .children(account_els),
        )
}

fn hotkey_table_header(section: &'static str, theme: SkylineTheme) -> Div {
    div()
        .flex()
        .items_end()
        .gap(px(12.0))
        .child(bold_txt(12.5, theme.sub, section).flex_1().min_w_0())
        .when(cfg!(target_os = "windows"), |row| row.child(txt(12.0, theme.faint, t("Keyboard")).w(px(180.0))))
        .child(txt(12.0, theme.faint, if cfg!(target_os = "windows") { t("Controller") } else { t("Controller (evdev)") }).w(px(180.0)))
        .child(div().w(px(22.0)))
}

fn hotkey_capture_cell(
    id: SharedString,
    recording: bool,
    conflict: bool,
    display_text: String,
    is_unset: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let fg = if recording { theme.ice_hi } else if is_unset { theme.faint } else { theme.ink };
    let label_el = if is_japanese() && (is_unset || (recording && !display_text.is_ascii())) {
        txt(12.0, fg, display_text)
    } else {
        mono_txt(12.0, fg, display_text)
    };
    hbetween(6.0)
        .id(id)
        .w(px(180.0))
        .h(px(32.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(if recording { theme.ice } else if conflict { theme.warn } else { theme.line })
        .bg(if recording { theme.fill2 } else { theme.field })
        .hover(move |s| s.bg(theme.fill2).border_color(theme.ice))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(label_el.min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
        .when(recording, |el| {
            el.child(mono_txt(10.0, theme.sub, "Esc").flex_shrink_0().px(px(4.0)).py(px(1.0)).rounded(px(4.0)).border_1().border_color(theme.line))
        })
}

fn render_hotkey_row(
    id_prefix: &str,
    label: &str,
    action: HotkeyAction,
    snap: &AppSnapshot,
    ui: &FeaturesUiState<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let kb_rec = ui.hotkey_capture == Some(&CaptureTarget::Keyboard(action.clone()));
    let pad_rec = ui.hotkey_capture == Some(&CaptureTarget::Controller(action.clone()));
    let kb_raw = snap.settings.hotkeys.key_for(&action).map(|b| b.label.clone());
    let pad_raw = snap.settings.hotkeys.pad_for(&action).map(|b| format_pad_mask_for_family(b.mask, ui.is_playstation));
    let status = snap.hotkey_statuses.get(&action).copied().unwrap_or(BindingStatus::Unset);
    let conflict = status == BindingStatus::Conflict;
    let (act_kb, act_pad) = (action.clone(), action);

    let kb_text = if kb_rec { t("Press a key...").into() } else { kb_raw.clone().unwrap_or_else(|| t("Not set").into()) };
    let pad_text = if pad_rec {
        if ui.pad_capture_peak != 0 {
            format!("{}…", format_pad_mask_for_family(ui.pad_capture_peak, ui.is_playstation))
        } else {
            t("Press button...").into()
        }
    } else {
        pad_raw.clone().unwrap_or_else(|| t("Not set").into())
    };
    let effective_status = if cfg!(target_os = "windows") {
        status
    } else if !snap.settings.global_hotkeys {
        BindingStatus::Disabled
    } else if pad_raw.is_some() {
        BindingStatus::Active
    } else {
        BindingStatus::Unset
    };
    let show_conflict = cfg!(target_os = "windows") && conflict;

    vstack(4.0)
        .py(px(11.0))
        .border_b_1()
        .border_color(theme.hairline)
        .child(
            hstack(12.0)
                .child(bold_txt(13.5, theme.ink, sanitize_ui_text(label, 64, false)).flex_1().min_w_0())
                .when(cfg!(target_os = "windows"), |row| {
                    row.child(hotkey_capture_cell(
                        SharedString::from(format!("{id_prefix}-kb")),
                        kb_rec,
                        conflict,
                        kb_text,
                        kb_raw.is_none(),
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.clear_transient_inputs();
                            this.features_tab = FeaturesTab::Hotkeys;
                            this.set_hotkey_capture(Some(CaptureTarget::Keyboard(act_kb.clone())), cx);
                        }),
                    ))
                })
                .child(hotkey_capture_cell(
                    SharedString::from(format!("{id_prefix}-pad")),
                    pad_rec,
                    show_conflict && pad_raw.is_some(),
                    pad_text,
                    pad_raw.is_none(),
                    theme,
                    cx.listener(move |this, _, _, cx| {
                        this.clear_transient_inputs();
                        this.features_tab = FeaturesTab::Hotkeys;
                        this.set_hotkey_capture(Some(CaptureTarget::Controller(act_pad.clone())), cx);
                    }),
                ))
                .child(
                    div().w(px(22.0)).flex().items_center().justify_center().child(match effective_status {
                        BindingStatus::Active => icon("icons/check.svg", 14.0, 14.0, theme.ok).into_any_element(),
                        BindingStatus::Conflict => icon("icons/alert.svg", 14.0, 14.0, theme.warn).into_any_element(),
                        BindingStatus::Unset | BindingStatus::Disabled => div().into_any_element(),
                    }),
                ),
        )
        .when(show_conflict, |el| el.child(txt(11.5, theme.warn, t("Another program already uses this hotkey."))))
}

fn render_recovery_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    vstack(18.0)
        .child(pane_title(t("Crash recovery"), theme))
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-offer-relaunch", t("Offer Relaunch after a crash or disconnect"), t("Shown above the play bar."), snap.settings.offer_relaunch, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleOfferRelaunch, cx))))
                .child(flat_toggle_row("feat-auto-relaunch", phrase("Relaunch automatically", "クラッシュ時に自動で再起動する"), t("Up to 3 tries in 30 minutes. Never during maintenance."), snap.settings.auto_relaunch_crashes, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleAutoRelaunchCrashes, cx))))
                .child(flat_toggle_row("feat-crash-minidumps", t("Save crash minidumps"), t("Saves up to 5 crash dump files for troubleshooting when FFXI crashes."), snap.settings.crash_minidumps, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleCrashMinidumps, cx)))),
        )
        .child(
            vstack(8.0)
                .pt(px(4.0))
                .child(bold_txt(12.5, theme.sub, t("Waiting")))
                .child(if snap.crashed.is_empty() {
                    txt(13.0, theme.faint, t("No crashed or disconnected accounts waiting.")).py(px(10.0)).into_any_element()
                } else {
                    vstack(0.0)
                        .children(snap.crashed.iter().map(|c| {
                            let (id_re, id_cancel, id_dis) = (c.account_id.clone(), c.account_id.clone(), c.account_id.clone());
                            let safe_name = if snap.settings.privacy_mode {
                                snap.accounts.iter().find(|a| a.id == c.account_id).map(|a| a.display_name.clone()).unwrap_or_else(|| t("Account").into())
                            } else {
                                sanitize_ui_text(&c.display_name, 64, false)
                            };
                            let headline = match c.relaunch_in_secs {
                                Some(secs) => fmt::account_crashed_relaunching(&safe_name, secs),
                                None => fmt::account_crashed_period(&safe_name),
                            };
                            let safe_reason = redact_sensitive_text(&c.reason, snap);
                            hbetween(12.0)
                                .py(px(12.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    hstack(10.0)
                                        .child(div().w(px(7.0)).h(px(7.0)).flex_shrink_0().rounded(px(4.0)).bg(theme.warn))
                                        .child(vstack(2.0).child(txt(13.5, theme.ink, headline).font_weight(FontWeight::MEDIUM)).child(txt(11.5, theme.faint, safe_reason))),
                                )
                                .child(
                                    hstack(8.0)
                                        .when(c.relaunch_in_secs.is_some(), |r| {
                                            r.child(action_btn(SharedString::from(format!("cancel-relaunch-{}", c.account_id)), t("Cancel"), false, theme, cx.listener(move |this, _, _, cx| {
                                                this.dispatch(EngineAction::CancelScheduledRelaunch(id_cancel.clone()), cx);
                                            })))
                                        })
                                        .child(action_btn(SharedString::from(format!("relaunch-{}", c.account_id)), if c.relaunch_in_secs.is_some() { t("Relaunch now") } else { t("▶ Relaunch") }, c.relaunch_in_secs.is_none(), theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::RelaunchCrashed(id_re.clone()), cx);
                                        })))
                                        .child(action_btn(SharedString::from(format!("dismiss-{}", c.account_id)), t("Dismiss"), false, theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::DismissCrash(id_dis.clone()), cx);
                                        }))),
                                )
                        }))
                        .into_any_element()
                }),
        )
}

