use super::eco_pill::{
    eco_pill_colors, eco_pill_tooltip_text, resolve_eco_pill, should_show_eco_pill, EcoPillTooltip,
};
use super::RailUiState;
use crate::theme::SkylineTheme;
use crate::widgets::{
    bold_txt, checkbox, hstack, mono_txt, portrait_badge, redact_sensitive_text, txt, vstack,
};
use crate::{CrystalApp, Page, RailMenu};
use crystal_core::{
    i18n_fmt as fmt, is_japanese, t, AccountLamp, AccountView, AppSnapshot, EngineAction,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use std::time::Duration;

struct ErrorStatusTooltip {
    message: String,
    theme: SkylineTheme,
}

impl Render for ErrorStatusTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        hstack(6.0)
            .items_start()
            .max_w(px(340.0))
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .bg(self.theme.rail)
            .border_1()
            .border_color(self.theme.danger.opacity(0.55))
            .shadow_md()
            .font_family(SkylineTheme::FONT_SANS)
            .child(
                div()
                    .mt(px(5.0))
                    .w(px(6.0))
                    .h(px(6.0))
                    .rounded(px(3.0))
                    .bg(self.theme.danger)
                    .flex_shrink_0(),
            )
            .child(txt(12.0, self.theme.ink, self.message.clone()).flex_1().min_w_0())
    }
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
        .active(move |s| s.bg(theme.field).opacity(0.82))
        .cursor_pointer()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(on_click)
}

pub(super) struct RailRowCtx<'a> {
    pub(super) selected: bool,
    pub(super) can_reorder: bool,
    pub(super) small: bool,
    pub(super) active_otp_idx: Option<usize>,
    pub(super) ui: &'a RailUiState<'a>,
}

pub(super) fn render_rail_row(
    acc: &AccountView,
    snap: &AppSnapshot,
    ctx: RailRowCtx<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let RailRowCtx { selected, can_reorder, small, active_otp_idx, ui } = ctx;
    let idx = acc.index;
    let privacy_mode = snap.settings.privacy_mode;
    let is_drag_source = ui.drag_reorder.is_some_and(|(from, _)| from == idx);
    let drop_top = ui.drag_reorder.is_some_and(|(from, to)| to == idx && from > idx);
    let drop_bottom = ui.drag_reorder.is_some_and(|(from, to)| to == idx && from < idx);
    let row_h = if small { px(68.0) } else { px(80.0) };
    let lamp_color = match acc.lamp {
        AccountLamp::Off => theme.faint,
        AccountLamp::Ready | AccountLamp::Working => theme.sub,
        AccountLamp::SignedIn => theme.ok,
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

    let ghost_col: Hsla = if theme.light { rgb(0x6E42C1).into() } else { rgb(0xC5A6FA).into() };
    let is_live_game = acc.lamp == AccountLamp::Game || acc.telemetry.frame_count > 0;
    let is_starting = acc.lamp == AccountLamp::Working;
    let window_hidden = acc.telemetry.window_hidden;
    let is_ghost = is_live_game && window_hidden;
    let fps = acc.telemetry.fps.round() as u32;
    let draw_fps_x10 = (acc.telemetry.draw_fps.max(0.0) * 10.0).round() as u32;
    let acc_eco = acc.eco;
    let acc_eco_state = acc.telemetry.eco_state;
    let acc_focused = acc.telemetry.focused;

    let eco_pill = resolve_eco_pill(
        is_live_game,
        small,
        acc_eco,
        acc_eco_state,
        window_hidden,
        fps,
    );
    let (eco_text, eco_border, eco_bg, eco_hover_border) =
        eco_pill_colors(eco_pill.tone, theme, ghost_col);
    let show_eco_pill = should_show_eco_pill(acc.needs_otp, small, is_ghost, eco_pill.tone);
    let eco_pill_label = eco_pill.label;

    let status_sub: Option<String> = if acc.lamp == AccountLamp::Game {
        match (acc.session_started_clock.as_ref(), acc.telemetry.audio_muted) {
            (Some(clock), true) => Some(fmt::since_clock_muted(clock)),
            (Some(clock), false) => Some(fmt::since_clock(clock)),
            (None, true) => Some(t("muted").to_string()),
            (None, false) => None,
        }
    } else if acc.pre_signing_in {
        Some(t("pre-sign-in").to_string())
    } else if acc.lamp == AccountLamp::SignedIn {
        Some(t("instant play").to_string())
    } else if acc.lamp == AccountLamp::Error {
        None
    } else if acc.is_private {
        (!acc.server_label.is_empty()).then(|| redact_sensitive_text(&acc.server_label, snap))
    } else {
        None
    };
    let status_display = redact_sensitive_text(&acc.status_text, snap);
    let error_tooltip = (acc.lamp == AccountLamp::Error && !status_display.is_empty())
        .then(|| status_display.clone());
    let has_status_sub = status_sub.is_some();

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
        .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
            if !ev.dragging() {
                let cleared_drag = this.rail_drag.take().is_some();
                let cleared_paint = this.rail_pick_paint.take().is_some();
                if cleared_drag || cleared_paint {
                    cx.notify();
                }
                return;
            }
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
                        .child(
                            bold_txt(if small { 14.5 } else { 15.0 }, if acc.lamp == AccountLamp::Off { theme.ink2 } else { theme.ink }, acc.display_name.clone())
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis(),
                        )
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
                        .overflow_hidden()
                        .child(
                            hstack(5.0)
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .child(
                                    txt(13.0, lamp_color, status_display)
                                        .id(SharedString::from(format!("rail-status-{idx}")))
                                        .when(!has_status_sub, |el| el.flex_1())
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .font_weight(if matches!(acc.lamp, AccountLamp::Game | AccountLamp::SignedIn) { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                        .when_some(error_tooltip, |el, err_msg| {
                                            el.tooltip_show_delay(Duration::from_millis(250))
                                                .tooltip(move |_, cx| {
                                                    cx.new(|_| ErrorStatusTooltip {
                                                        message: err_msg.clone(),
                                                        theme,
                                                    })
                                                    .into()
                                                })
                                        }),
                                )
                                .when_some(status_sub, |row, sub| {
                                    row.child(
                                        txt(11.5, theme.faint, sub)
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_ellipsis(),
                                    )
                                }),
                        )
                        .when(is_ghost && !acc.needs_otp, |el| {
                            el.child(
                                bold_txt(11.0, ghost_col, t("Summon"))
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
                                    .hover(move |s| s.bg(ghost_col.opacity(0.22)).text_color(theme.ink))
                                    .active(|s| s.opacity(0.80))
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.dispatch(EngineAction::FocusAccount(idx), cx);
                                    })),
                            )
                        })
                        .when(show_eco_pill, |el| {
                            let pill_el = if is_japanese() && !eco_pill_label.bytes().any(|b| b.is_ascii_digit()) {
                                txt(10.5, eco_text, eco_pill_label)
                            } else {
                                mono_txt(10.5, eco_text, eco_pill_label)
                            };
                            el.child(
                                pill_el
                                    .id(SharedString::from(format!("eco-pill-{idx}")))
                                    .flex_shrink_0()
                                    .h(px(26.0))
                                    .min_w(px(if small { 42.0 } else { 48.0 }))
                                    .px(px(if small { 5.0 } else { 7.0 }))
                                    .rounded(px(6.0))
                                    .bg(eco_bg)
                                    .border_1()
                                    .border_color(eco_border)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .hover(move |s| {
                                        s.border_color(eco_hover_border)
                                            .bg(theme.fill2)
                                            .text_color(theme.ink)
                                    })
                                    .active(|s| s.opacity(0.80))
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .tooltip_show_delay(Duration::from_millis(250))
                                    .tooltip(move |_, cx| {
                                        let (title, hint) = eco_pill_tooltip_text(
                                            is_live_game,
                                            acc_eco,
                                            acc_eco_state,
                                            window_hidden,
                                            acc_focused,
                                            fps,
                                            draw_fps_x10,
                                        );
                                        cx.new(|_| EcoPillTooltip {
                                            title,
                                            hint,
                                            accent: eco_text,
                                            theme,
                                        })
                                        .into()
                                    })
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.rail_menu = RailMenu::None;
                                        this.dispatch(EngineAction::CycleAccountEco(idx), cx);
                                    })),
                            )
                        })
                        .child(if acc.needs_otp {
                            let is_active_otp = active_otp_idx == Some(idx);
                            let digits: Vec<char> = if is_active_otp {
                                ui.otp_draft.chars().take(6).collect()
                            } else {
                                Vec::new()
                            };
                            let otp_acc_id = acc.id.clone();
                            hstack(3.0)
                                .id(SharedString::from(format!("otp-box-{idx}")))
                                .flex_shrink_0()
                                .cursor_text()
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.clear_transient_inputs();
                                    this.rail_menu = RailMenu::None;
                                    super::sync_otp_draft(
                                        &mut this.otp_draft,
                                        &mut this.otp_target_account_id,
                                        Some(otp_acc_id.as_str()),
                                    );
                                    this.dispatch(EngineAction::SelectAccount(idx), cx);
                                }))
                                .children((0..6usize).map(|pos| {
                                    let cell = digits
                                        .get(pos)
                                        .map(|c| if privacy_mode { "•".to_string() } else { c.to_string() })
                                        .unwrap_or_default();
                                    let highlight = is_active_otp && pos == digits.len();
                                    mono_txt(12.5, theme.ink, cell)
                                        .w(px(21.0))
                                        .h(px(26.0))
                                        .rounded(px(5.0))
                                        .border_1()
                                        .border_color(if highlight { theme.warn } else { theme.line })
                                        .bg(theme.field)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .font_weight(FontWeight::BOLD)
                                }))
                                .into_any_element()
                        } else if is_starting {
                            let (track_w, thumb_w) = (88.0_f32, 32.0_f32);
                            let thumb_x = match ui.anim_phase {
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
                            let stop_label = if acc.shutting_down { t("Force stop") } else { t("Shut down") };
                            row_action_btn(SharedString::from(format!("stop-acc-{idx}")), stop_label, theme, cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.dispatch(EngineAction::ShutdownOne(idx), cx);
                            }))
                            .into_any_element()
                        } else if acc.lamp == AccountLamp::Error {
                            row_action_btn(SharedString::from(format!("log-acc-{idx}")), t("View log"), theme, cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.page = Page::Logs;
                                cx.notify();
                            }))
                            .into_any_element()
                        } else {
                            row_action_btn(SharedString::from(format!("play-acc-{idx}")), t("Play now"), theme, cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.dispatch(EngineAction::LaunchOne(idx), cx);
                            }))
                            .into_any_element()
                        }),
                ),
        )
}
