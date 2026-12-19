use crate::controller_rig::{
    is_ffxi_code_lit, render_analog_trigger_row, render_pad_binding_row, render_photo_rig_stage,
    PadBindRow, RigStageState,
};
use crate::settings_page::scope_bar::{
    is_controller_customized, render_scope_bar, ScopeBarKind, DEFAULT_PAD_FLAGS,
};
use crate::settings_page::SettingsDropdown;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, hbetween, hstack, left_toggle_row, mono_txt, pane_title,
    pill_badge, pill_toggle, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::gamepad::{
    PAD_DPAD_DOWN, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_LT, PAD_RT,
};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    ffxi_slot_label, is_japanese, phrase, pulse_gamepad_vibration, t, AppSnapshot, EngineAction,
    GamepadSnapshot, PadPreset, FFXI_XINPUT_DEFAULT_PADSIN,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControllerFamily {
    #[default]
    DualSense,
    Xbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickDragKind {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy)]
pub struct StickDrag {
    pub kind: StickDragKind,
    pub origin_x: f32,
    pub origin_y: f32,
    pub moved: bool,
}

#[derive(Debug, Clone)]
pub struct PadBenchState {
    pub family: ControllerFamily,
    pub sim_mask: u32,
    pub sim_ls: (f32, f32),
    pub sim_rs: (f32, f32),
    pub sim_lt: f32,
    pub sim_rt: f32,
    pub stick_drag: Option<StickDrag>,
    pub mash_count: u32,
    pub last_event: String,
    /// Active FFXI `padsin000` action slot waiting for a physical button press or stage click.
    pub remap_slot: Option<usize>,
    /// Selected controller slot when 2+ gamepads are connected simultaneously.
    pub selected_pad_slot: Option<u32>,
    /// Live connected controllers `(slot, label, is_playstation)` (only shown when >= 2 connected).
    pub connected_pads: Vec<(u32, &'static str, bool)>,
}

impl Default for PadBenchState {
    fn default() -> Self {
        Self {
            family: ControllerFamily::DualSense,
            sim_mask: 0,
            sim_ls: (0.0, 0.0),
            sim_rs: (0.0, 0.0),
            sim_lt: 0.0,
            sim_rt: 0.0,
            stick_drag: None,
            mash_count: 0,
            last_event: t("Click a button, drag a stick, or plug in a controller.").into(),
            remap_slot: None,
            selected_pad_slot: None,
            connected_pads: Vec::new(),
        }
    }
}

pub struct ControllerPaneState<'a> {
    pub open_dd: Option<SettingsDropdown>,
    pub copy_menu_open: bool,
    pub gp: GamepadSnapshot,
    pub bench: &'a PadBenchState,
    pub window_width: f32,
}

pub fn render_controller_pane(
    snap: &AppSnapshot,
    state: ControllerPaneState<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let ControllerPaneState {
        open_dd,
        copy_menu_open,
        gp,
        bench,
        window_width,
    } = state;
    let compact_stage = window_width < 1420.0;
    let stack_columns = window_width < if is_japanese() { 1180.0 } else { 1080.0 };
    let acc = snap.accounts.get(snap.selected_account);
    let is_ds = bench.family == ControllerFamily::DualSense;
    let studio_bg: Hsla = if is_ds { rgb(0x17212D).into() } else { rgb(0x141A26).into() };

    // Combine physical XInput/evdev state with simulated mouse bench state.
    let live_mask = gp.buttons_mask | bench.sim_mask;
    let has = |bit: u32| (live_mask & bit) != 0;
    let (ls_x, ls_y) = if gp.connected && (gp.lx.abs() > 0.04 || gp.ly.abs() > 0.04) {
        (gp.lx.clamp(-1.0, 1.0), gp.ly.clamp(-1.0, 1.0))
    } else {
        bench.sim_ls
    };
    let (rs_x, rs_y) = if gp.connected && (gp.rx.abs() > 0.04 || gp.ry.abs() > 0.04) {
        (gp.rx.clamp(-1.0, 1.0), gp.ry.clamp(-1.0, 1.0))
    } else {
        bench.sim_rs
    };
    let lt_val = gp.lt.max(bench.sim_lt).max(if has(PAD_LT) { 1.0 } else { 0.0 }).clamp(0.0, 1.0);
    let rt_val = gp.rt.max(bench.sim_rt).max(if has(PAD_RT) { 1.0 } else { 0.0 }).clamp(0.0, 1.0);
    let ls_moved = ls_x.abs() > 0.08 || ls_y.abs() > 0.08;
    let rs_moved = rs_x.abs() > 0.08 || rs_y.abs() > 0.08;
    let dpad_lit = has(PAD_DPAD_UP | PAD_DPAD_DOWN | PAD_DPAD_LEFT | PAD_DPAD_RIGHT);

    let telemetry_w = if compact_stage { px(214.0) } else { px(236.0) };
    let (slot_rumble, hw_connected, active_pad_slot) = (gp.slot, gp.connected, gp.slot);
    let remap_slot = bench.remap_slot;
    let running_sessions = snap.running_count;
    let last_event_display = if bench.last_event.is_empty()
        || bench.last_event == "Click a button, drag a stick, or plug in a controller."
        || bench.last_event == "ボタンやスティックを操作するか、コントローラーを接続してください。"
    {
        t("Click a button, drag a stick, or plug in a controller.").to_string()
    } else {
        bench.last_event.clone()
    };

    vstack(16.0)
        .child(
            hbetween(12.0)
                .flex_wrap()
                .child(
                    vstack(2.0)
                        .child(pane_title(t("Controller test"), theme))
                        .child(txt(12.5, theme.sub, t("Click buttons, drag the sticks, or plug in a controller to test inputs."))),
                )
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(action_btn("ctrl-reconnect-pad", t("Reconnect controller"), false, theme, cx.listener(move |this, _, _, cx| {
                            this.pad_bench.last_event = t(if running_sessions > 0 {
                                "Requested controller rescan in active FFXI session(s)"
                            } else {
                                "Requested controller rescan (applies to running FFXI sessions)"
                            })
                            .into();
                            this.dispatch(EngineAction::ReconnectController, cx);
                        })))
                        .child(pill_toggle("ctrl-fam-dualsense", t("Sony DualSense"), is_ds, theme, cx.listener(|this, _, _, cx| {
                            this.pad_bench.family = ControllerFamily::DualSense;
                            this.pad_bench.last_event = t("Switched to Sony DualSense").into();
                            cx.notify();
                        })))
                        .child(pill_toggle("ctrl-fam-xbox", t("Xbox Series X"), !is_ds, theme, cx.listener(|this, _, _, cx| {
                            this.pad_bench.family = ControllerFamily::Xbox;
                            this.pad_bench.last_event = t("Switched to Xbox Series X").into();
                            cx.notify();
                        }))),
                ),
        )
        .when(acc.is_some(), |el| {
            el.child(render_scope_bar(
                snap,
                ScopeBarKind::Controller,
                false,
                open_dd,
                copy_menu_open,
                theme,
                cx,
            ))
        })
        .child(
            vstack(0.0)
                .rounded(px(12.0))
                .overflow_hidden()
                .bg(studio_bg)
                .border_1()
                .border_color(theme.line)
                .child(
                    hbetween(12.0)
                        .px(px(16.0))
                        .py(px(10.0))
                        .bg(rgba(0x070A107A))
                        .border_b_1()
                        .border_color(rgba(0xFFFFFF14))
                        .child(
                            hstack(10.0)
                                .min_w_0()
                                .flex_wrap()
                                .child(div().w(px(8.0)).h(px(8.0)).flex_shrink_0().rounded(px(4.0)).bg(if hw_connected { rgb(0x5ED49A) } else { rgb(0xDFC184) }))
                                .child(bold_txt(
                                    12.5,
                                    rgb(0xF2EDE4).into(),
                                    if hw_connected {
                                        fmt::controller_slot_title(gp.kind_label.unwrap_or("Controller"), gp.slot + 1)
                                    } else if is_ds {
                                        t("Sony DualSense").to_string()
                                    } else {
                                        t("Xbox Series X").to_string()
                                    },
                                ))
                                .child({
                                    let cnt = fmt::inputs_count(bench.mash_count);
                                    if is_japanese() {
                                        txt(11.5, rgb(0xB7C2D0).into(), cnt)
                                    } else {
                                        mono_txt(11.5, rgb(0xB7C2D0).into(), cnt)
                                    }
                                })
                                .when(bench.connected_pads.len() >= 2, |el| {
                                    el.child(hstack(4.0).ml(px(4.0)).children(
                                        bench.connected_pads.iter().map(|&(slot, label, is_ps)| {
                                            let active = slot == active_pad_slot;
                                            let fg: Hsla = if active { rgb(0xE8F6FF).into() } else { rgb(0xB7C2D0).into() };
                                            let pill_txt = fmt::pad_number(slot + 1);
                                            let base = if is_japanese() { txt(10.5, fg, pill_txt) } else { mono_txt(10.5, fg, pill_txt) };
                                            base.id(SharedString::from(format!("ctrl-pad-slot-{slot}")))
                                                .px(px(8.0))
                                                .py(px(2.5))
                                                .rounded(px(999.0))
                                                .border_1()
                                                .border_color(if active { rgb(0x62C2FA) } else { rgba(0xFFFFFF24) })
                                                .bg(if active { rgba(0x62C2FA28) } else { rgba(0xFFFFFF0A) })
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .whitespace_nowrap()
                                                .hover(|s| s.opacity(0.9))
                                                .active(|s| s.opacity(0.78))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.pad_bench.selected_pad_slot = Some(slot);
                                                    this.pad_bench.family = if is_ps { ControllerFamily::DualSense } else { ControllerFamily::Xbox };
                                                    this.pad_bench.last_event = fmt::switched_to_pad_slot(label, slot + 1);
                                                    cx.notify();
                                                }))
                                        }),
                                    ))
                                }),
                        )
                        .child(
                            bold_txt(11.5, rgb(0xF2EDE4).into(), t("Test Rumble"))
                                .id("ctrl-live-rumble")
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .px(px(11.0))
                                .py(px(4.5))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(rgba(0xFFFFFF2E))
                                .bg(rgba(0xFFFFFF0D))
                                .hover(|s| s.bg(rgba(0xFFFFFF1F)))
                                .active(|s| s.opacity(0.78))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if hw_connected {
                                        pulse_gamepad_vibration(slot_rumble);
                                        this.pad_bench.last_event = t("Rumble test sent.").into();
                                    } else {
                                        this.pad_bench.last_event = t("Connect a controller to test rumble.").into();
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_stretch()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .py(px(12.0))
                                .px(if compact_stage { px(8.0) } else { px(16.0) })
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(render_photo_rig_stage(
                                    RigStageState {
                                        is_ds,
                                        compact_stage,
                                        live_mask,
                                        ls: (ls_x, ls_y),
                                        rs: (rs_x, rs_y),
                                        lt_val,
                                        rt_val,
                                    },
                                    cx,
                                )),
                        )
                        .child(
                            vstack(14.0)
                                .w(telemetry_w)
                                .flex_shrink_0()
                                .p(if compact_stage { px(12.0) } else { px(16.0) })
                                .bg(rgba(0x070A1060))
                                .border_l_1()
                                .border_color(rgba(0xFFFFFF14))
                                .justify_center()
                                .child(bold_txt(10.5, rgb(0xDFC184).into(), t("ANALOG INPUTS")))
                                .child(render_analog_trigger_row("lt", if is_ds { "L2 Trigger" } else { "LT Trigger" }, lt_val, cx))
                                .child(render_analog_trigger_row("rt", if is_ds { "R2 Trigger" } else { "RT Trigger" }, rt_val, cx))
                                .child(
                                    div().flex().gap(px(8.0)).children(
                                        [(t("Left Stick"), ls_x, ls_y, rgb(0x62C2FA)), (t("Right Stick"), rs_x, rs_y, rgb(0x5ED49A))]
                                            .into_iter()
                                            .map(|(lbl, x, y, col)| {
                                                vstack(2.0)
                                                    .flex_1()
                                                    .min_w_0()
                                                    .p(px(8.0))
                                                    .rounded(px(7.0))
                                                    .bg(rgba(0xFFFFFF0D))
                                                    .border_1()
                                                    .border_color(rgba(0xFFFFFF14))
                                                    .child(txt(10.0, rgb(0x9BA8BA).into(), lbl).overflow_hidden().whitespace_nowrap().text_ellipsis())
                                                    .child(mono_txt(11.0, col.into(), format!("{x:+.2}, {y:+.2}")).font_weight(FontWeight::SEMIBOLD))
                                            }),
                                    ),
                                )
                                .child(
                                    txt(11.5, rgb(0xD4DEE9).into(), last_event_display)
                                        .pt(px(8.0))
                                        .border_t_1()
                                        .border_color(rgba(0xFFFFFF14))
                                        .line_height(px(16.0)),
                                ),
                        ),
                ),
        )
        // Per-account FFXI XInput button bindings (`padsin000`).
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let padsin = acc.padsin;
            let pad_flags = acc.pad_flags;
            let block_unfocused_pad = acc.block_unfocused_pad;
            let bindings_custom = padsin != FFXI_XINPUT_DEFAULT_PADSIN;
            let options_custom = pad_flags != DEFAULT_PAD_FLAGS || !block_unfocused_pad;
            let controller_custom = is_controller_customized(acc);
            let swap_label = t(if is_ds { "Swap ×/○" } else { "Swap A/B" });
            let subtitle = if let Some(slot) = remap_slot {
                fmt::listening_for_slot(ffxi_slot_label(slot))
            } else {
                t("Click any action to remap it. Saved per account.").to_string()
            };
            let left_slots: [usize; 8] = [7, 5, 6, 8, 4, 28, 30, 31];
            let right_slots: [usize; 7] = [1, 3, 2, 9, 0, 25, 12];

            el.child(
                    card(18.0, 12.0, theme)
                        .border_color(if remap_slot.is_some() { theme.ice.opacity(0.55) } else { theme.hairline })
                        .child(
                            vstack(4.0)
                                .child(
                                    hbetween(10.0)
                                        .flex_wrap()
                                        .child(
                                            hstack(8.0)
                                                .child(bold_txt(14.5, theme.ink, t("Button bindings")).whitespace_nowrap())
                                                .when(bindings_custom, |r| {
                                                    r.child(
                                                        pill_badge(t("Custom"), theme.ice_hi, false)
                                                            .rounded(px(999.0))
                                                            .bg(theme.badge)
                                                            .border_1()
                                                            .border_color(theme.ice.opacity(0.45)),
                                                    )
                                                }),
                                        )
                                        .child(
                                            hstack(12.0)
                                                .flex_wrap()
                                                .child(
                                                    bold_txt(12.0, theme.sub, swap_label)
                                                        .id("ctrl-swap-confirm-cancel")
                                                        .hover(|s| s.text_color(theme.ice_hi))
                                                        .active(|s| s.opacity(0.78))
                                                        .whitespace_nowrap()
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.pad_bench.remap_slot = None;
                                                            this.pad_bench.last_event = t("Swapped Confirm & Cancel").into();
                                                            this.dispatch(EngineAction::SwapAccountPadConfirmCancel(idx), cx);
                                                        })),
                                                )
                                                .child(
                                                    bold_txt(12.0, theme.sub, status::pad_preset_label(PadPreset::SteamDeck))
                                                        .id("ctrl-preset-deck")
                                                        .hover(|s| s.text_color(theme.gold))
                                                        .active(|s| s.opacity(0.78))
                                                        .whitespace_nowrap()
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.pad_bench.remap_slot = None;
                                                            this.dispatch(EngineAction::ApplyPadPreset { idx, preset: PadPreset::SteamDeck }, cx);
                                                        })),
                                                )
                                                .child(
                                                    bold_txt(12.0, if controller_custom { theme.gold } else { theme.sub }, t("Reset defaults"))
                                                        .id("ctrl-reset-default")
                                                        .hover(|s| s.text_color(theme.ink))
                                                        .active(|s| s.opacity(0.78))
                                                        .whitespace_nowrap()
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.pad_bench.remap_slot = None;
                                                            this.pad_bench.last_event = t("Restored default XInput bindings").into();
                                                            for (bit, (&cur, &def)) in
                                                                pad_flags.iter().zip(DEFAULT_PAD_FLAGS.iter()).enumerate()
                                                            {
                                                                if cur != def {
                                                                    this.dispatch(
                                                                        EngineAction::TogglePadModeBit { idx, bit },
                                                                        cx,
                                                                    );
                                                                }
                                                            }
                                                            if !block_unfocused_pad {
                                                                this.dispatch(
                                                                    EngineAction::ToggleAccountPadBlock(idx),
                                                                    cx,
                                                                );
                                                            }
                                                            this.dispatch(EngineAction::ResetAccountPadBindings(idx), cx);
                                                        })),
                                                ),
                                        ),
                                )
                                .child(txt(12.0, if remap_slot.is_some() { theme.ice_hi } else { theme.sub }, subtitle)),
                        )
                        .child(
                            div()
                                .flex()
                                .when(stack_columns, |d| d.flex_col().gap(px(4.0)))
                                .when(!stack_columns, |d| d.gap(px(18.0)))
                                .child(vstack(4.0).flex_1().min_w_0().children(left_slots.into_iter().map(|slot| {
                                    let code = padsin[slot];
                                    render_pad_binding_row(
                                        PadBindRow { idx, slot, code, is_ds, active: is_ffxi_code_lit(code, live_mask, lt_val, rt_val), listening: remap_slot == Some(slot) },
                                        theme,
                                        cx,
                                    )
                                })))
                                .child(
                                    vstack(4.0)
                                        .flex_1()
                                        .min_w_0()
                                        .children(right_slots.into_iter().map(|slot| {
                                            let code = padsin[slot];
                                            render_pad_binding_row(
                                                PadBindRow { idx, slot, code, is_ds, active: is_ffxi_code_lit(code, live_mask, lt_val, rt_val), listening: remap_slot == Some(slot) },
                                                theme,
                                                cx,
                                            )
                                        }))
                                        .child(
                                            hbetween(8.0)
                                                .h(px(34.0))
                                                .px(px(10.0))
                                                .rounded(px(7.0))
                                                .child(txt(12.5, theme.sub, t("Sticks & D-pad")).flex_1().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
                                                .child(
                                                    hstack(6.0)
                                                        .flex_shrink_0()
                                                        .when(!is_japanese(), |r| r.font_family(SkylineTheme::FONT_MONO))
                                                        .text_size(px(11.0))
                                                        .whitespace_nowrap()
                                                        .child(div().text_color(if ls_moved { theme.ice_hi } else { theme.sub }).child(phrase("L-Stick", "左スティック")))
                                                        .child(div().text_color(theme.faint).child("·"))
                                                        .child(div().text_color(if rs_moved { theme.ice_hi } else { theme.sub }).child(phrase("R-Stick", "右スティック")))
                                                        .child(div().text_color(theme.faint).child("·"))
                                                        .child(div().text_color(if dpad_lit { theme.ice_hi } else { theme.sub }).child(phrase("D-Pad", "十字キー"))),
                                                ),
                                        ),
                                ),
                        ),
                )
                .child({
                    let pad_col = |bits: &[(usize, &'static str)], cx: &mut Context<CrystalApp>| {
                        vstack(12.0).flex_1().min_w_0().children(bits.iter().map(|&(bit, label)| {
                            left_toggle_row(
                                SharedString::from(format!("set-pad-bit-{bit}")),
                                t(label),
                                "",
                                acc.pad_flags[bit],
                                theme,
                                cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::TogglePadModeBit { idx, bit }, cx)),
                            )
                        }))
                    };
                    card(18.0, 14.0, theme)
                        .child(
                            hstack(8.0)
                                .child(bold_txt(14.5, theme.ink, t("Game options")))
                                .when(options_custom, |r| {
                                    r.child(
                                        pill_badge(t("Custom"), theme.ice_hi, false)
                                            .rounded(px(999.0))
                                            .bg(theme.badge)
                                            .border_1()
                                            .border_color(theme.ice.opacity(0.45)),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .when(stack_columns, |d| d.flex_col().gap(px(12.0)))
                                .when(!stack_columns, |d| d.gap(px(24.0)))
                                .child(pad_col(&[(0, "Use a controller in FFXI"), (2, "Slider / triggers"), (5, "XInput mode")], cx))
                                .child(
                                    pad_col(&[(1, "Vibration (force feedback)"), (3, "POV hat (D-pad)")], cx).child(left_toggle_row(
                                        "set-pad-unfocused-block",
                                        t("Block unfocused input"),
                                        t("Isolates controller input and vibration to the focused FFXI window only (default ON · updates live)."),
                                        acc.block_unfocused_pad,
                                        theme,
                                        cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountPadBlock(idx), cx)),
                                    )),
                                ),
                        )
                })
        })
}
