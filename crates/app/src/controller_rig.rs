use crate::controller_bench::{StickDrag, StickDragKind};
use crate::theme::SkylineTheme;
use crate::widgets::{bold_txt, hbetween, hstack, mono_txt, txt, vstack};
use crate::CrystalApp;
use crystal_core::gamepad::{
    PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_GUIDE,
    PAD_LB, PAD_LT, PAD_LTHUMB, PAD_RB, PAD_RT, PAD_RTHUMB, PAD_START, PAD_X, PAD_Y,
};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    ffxi_code_to_pad_bit, ffxi_slot_label, format_ffxi_code_for_family, is_japanese, phrase, t,
    EngineAction,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Synthetic bit for DualSense Touchpad / Xbox Share mashing inside the interactive bench.
pub const PAD_TOUCH: u32 = 1 << 30;

pub(crate) struct PadPartSpec {
    pub id: &'static str,
    pub file: &'static str,
    pub lit_file: &'static str,
    pub label_ds: &'static str,
    pub label_xb: &'static str,
    pub bit: u32,
    pub cx: f32,
    pub cy: f32,
    pub w: f32,
    pub h: f32,
}

pub(crate) const DS_BUTTON_PARTS: &[PadPartSpec] = &[
    PadPartSpec { id: "y", file: "y.png", lit_file: "y_lit.png", label_ds: "Triangle (△)", label_xb: "Y", bit: PAD_Y, cx: 76.212, cy: 24.262, w: 5.278, h: 7.661 },
    PadPartSpec { id: "b", file: "b.png", lit_file: "b_lit.png", label_ds: "Circle (○)", label_xb: "B", bit: PAD_B, cx: 82.576, cy: 33.279, w: 5.278, h: 7.661 },
    PadPartSpec { id: "a", file: "a.png", lit_file: "a_lit.png", label_ds: "Cross (×)", label_xb: "A", bit: PAD_A, cx: 76.212, cy: 42.295, w: 5.278, h: 7.661 },
    PadPartSpec { id: "x", file: "x.png", lit_file: "x_lit.png", label_ds: "Square (□)", label_xb: "X", bit: PAD_X, cx: 70.000, cy: 33.279, w: 5.278, h: 7.661 },
    PadPartSpec { id: "touch", file: "touch.png", lit_file: "touch_lit.png", label_ds: "Touchpad", label_xb: "Share", bit: PAD_TOUCH, cx: 50.000, cy: 24.918, w: 21.944, h: 18.145 },
    PadPartSpec { id: "create", file: "create.png", lit_file: "create_lit.png", label_ds: "Create", label_xb: "View", bit: PAD_BACK, cx: 30.303, cy: 19.344, w: 2.222, h: 5.645 },
    PadPartSpec { id: "options", file: "options.png", lit_file: "options_lit.png", label_ds: "Options", label_xb: "Menu", bit: PAD_START, cx: 69.697, cy: 19.344, w: 2.222, h: 5.645 },
    PadPartSpec { id: "guide", file: "guide.png", lit_file: "guide_lit.png", label_ds: "PS Button", label_xb: "Xbox Guide", bit: PAD_GUIDE, cx: 50.000, cy: 50.820, w: 3.889, h: 5.645 },
    PadPartSpec { id: "l1", file: "l1.png", lit_file: "l1_lit.png", label_ds: "L1", label_xb: "LB", bit: PAD_LB, cx: 23.030, cy: 13.934, w: 8.889, h: 2.419 },
    PadPartSpec { id: "r1", file: "r1.png", lit_file: "r1_lit.png", label_ds: "R1", label_xb: "RB", bit: PAD_RB, cx: 76.970, cy: 13.934, w: 8.889, h: 2.419 },
];

pub(crate) const XB_BUTTON_PARTS: &[PadPartSpec] = &[
    PadPartSpec { id: "y", file: "y.png", lit_file: "y_lit.png", label_ds: "Triangle (△)", label_xb: "Y", bit: PAD_Y, cx: 73.478, cy: 24.848, w: 5.833, h: 8.140 },
    PadPartSpec { id: "b", file: "b.png", lit_file: "b_lit.png", label_ds: "Circle (○)", label_xb: "B", bit: PAD_B, cx: 79.674, cy: 33.333, w: 5.833, h: 8.140 },
    PadPartSpec { id: "a", file: "a.png", lit_file: "a_lit.png", label_ds: "Cross (×)", label_xb: "A", bit: PAD_A, cx: 73.478, cy: 41.970, w: 5.833, h: 8.140 },
    PadPartSpec { id: "x", file: "x.png", lit_file: "x_lit.png", label_ds: "Square (□)", label_xb: "X", bit: PAD_X, cx: 67.391, cy: 33.333, w: 5.833, h: 8.140 },
    PadPartSpec { id: "guide", file: "guide.png", lit_file: "guide_lit.png", label_ds: "PS Button", label_xb: "Xbox Guide", bit: PAD_GUIDE, cx: 50.000, cy: 20.606, w: 6.944, h: 9.690 },
    PadPartSpec { id: "create", file: "create.png", lit_file: "create_lit.png", label_ds: "Create", label_xb: "View", bit: PAD_BACK, cx: 43.261, cy: 32.879, w: 3.889, h: 5.426 },
    PadPartSpec { id: "options", file: "options.png", lit_file: "options_lit.png", label_ds: "Options", label_xb: "Menu", bit: PAD_START, cx: 56.739, cy: 32.879, w: 3.889, h: 5.426 },
    PadPartSpec { id: "touch", file: "touch.png", lit_file: "touch_lit.png", label_ds: "Touchpad", label_xb: "Share", bit: PAD_TOUCH, cx: 50.000, cy: 40.303, w: 4.722, h: 4.264 },
    PadPartSpec { id: "l1", file: "l1.png", lit_file: "l1_lit.png", label_ds: "L1", label_xb: "LB", bit: PAD_LB, cx: 28.043, cy: 15.000, w: 10.278, h: 2.713 },
    PadPartSpec { id: "r1", file: "r1.png", lit_file: "r1_lit.png", label_ds: "R1", label_xb: "RB", bit: PAD_RB, cx: 71.957, cy: 15.000, w: 10.278, h: 2.713 },
];

pub(crate) fn pad_mash_listener(
    bit: u32,
    lbl: &'static str,
    cx: &mut Context<CrystalApp>,
) -> impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.pad_bench.sim_mask |= bit;
        this.pad_bench.mash_count = this.pad_bench.mash_count.saturating_add(1);
        if !this.commit_pad_remap_bit(bit, cx) {
            let localized_btn = match lbl {
                "View" => phrase("View", "ビューボタン"),
                "D-Up" => phrase("D-Up", "十字キー上"),
                "D-Down" => phrase("D-Down", "十字キー下"),
                "D-Left" => phrase("D-Left", "十字キー左"),
                "D-Right" => phrase("D-Right", "十字キー右"),
                other => other,
            };
            this.pad_bench.last_event = fmt::pressed_button(localized_btn);
            cx.notify();
        }
    })
}

pub(crate) struct RigStageState {
    pub is_ds: bool,
    pub compact_stage: bool,
    pub live_mask: u32,
    pub ls: (f32, f32),
    pub rs: (f32, f32),
    pub lt_val: f32,
    pub rt_val: f32,
}

pub(crate) fn render_photo_rig_stage(
    st: RigStageState,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    let RigStageState { is_ds, compact_stage, live_mask, ls: (ls_x, ls_y), rs: (rs_x, rs_y), lt_val, rt_val } = st;
    let fam_dir = if is_ds { "dualsense" } else { "xbox" };
    let has = |bit: u32| (live_mask & bit) != 0;

    let (stage_w, stage_h, base_w, base_h) = match (is_ds, compact_stage) {
        (true, true) => (320.0_f32, 220.44_f32, 720.0_f32, 496.0_f32),
        (true, false) => (468.0_f32, 322.4_f32, 720.0_f32, 496.0_f32),
        (false, true) => (312.0_f32, 223.6_f32, 720.0_f32, 516.0_f32),
        (false, false) => (456.0_f32, 326.8_f32, 720.0_f32, 516.0_f32),
    };
    let halo_pad_x = stage_w * (20.0 / base_w);
    let halo_pad_y = stage_h * (20.0 / base_h);
    let (lt_cx, lt_cy, lt_w_pct, lt_h_pct, rt_cx) = if is_ds {
        (22.5_f32, 10.8_f32, 14.5_f32, 6.8_f32, 77.5_f32)
    } else {
        (29.0_f32, 11.2_f32, 15.5_f32, 6.8_f32, 71.0_f32)
    };
    let (dpad_cx, dpad_cy, dpad_w_pct, dpad_h_pct) = if is_ds {
        (23.485_f32, 33.279_f32, 13.333_f32, 19.355_f32)
    } else {
        (37.826_f32, 53.788_f32, 13.889_f32, 19.380_f32)
    };
    let (ls_cx, ls_cy, ls_w_pct, ls_h_pct) = if is_ds {
        (36.212_f32, 50.492_f32, 10.000_f32, 14.516_f32)
    } else {
        (26.413_f32, 32.576_f32, 10.556_f32, 14.729_f32)
    };
    let (rs_cx, rs_cy, rs_w_pct, rs_h_pct) = if is_ds {
        (63.485_f32, 50.492_f32, 10.000_f32, 14.516_f32)
    } else {
        (62.174_f32, 52.576_f32, 10.556_f32, 14.729_f32)
    };
    let parts = if is_ds { DS_BUTTON_PARTS } else { XB_BUTTON_PARTS };

    let (dpad_up, dpad_dn, dpad_lf, dpad_rt) = (
        has(PAD_DPAD_UP),
        has(PAD_DPAD_DOWN),
        has(PAD_DPAD_LEFT),
        has(PAD_DPAD_RIGHT),
    );
    let dpad_pw = stage_w * dpad_w_pct / 100.0;
    let dpad_ph = stage_h * dpad_h_pct / 100.0;
    let dpad_left = stage_w * dpad_cx / 100.0 - dpad_pw * 0.5;
    let dpad_top = stage_h * dpad_cy / 100.0 - dpad_ph * 0.5;

    let stick_max_px = 13.0_f32;
    let ls_pw = stage_w * ls_w_pct / 100.0;
    let ls_ph = stage_h * ls_h_pct / 100.0;
    let ls_base_left = stage_w * ls_cx / 100.0 - ls_pw * 0.5;
    let ls_base_top = stage_h * ls_cy / 100.0 - ls_ph * 0.5;
    let ls_clicked = has(PAD_LTHUMB);
    let ls_moved = ls_x.abs() > 0.08 || ls_y.abs() > 0.08;

    let rs_pw = stage_w * rs_w_pct / 100.0;
    let rs_ph = stage_h * rs_h_pct / 100.0;
    let rs_base_left = stage_w * rs_cx / 100.0 - rs_pw * 0.5;
    let rs_base_top = stage_h * rs_cy / 100.0 - rs_ph * 0.5;
    let rs_clicked = has(PAD_RTHUMB);
    let rs_moved = rs_x.abs() > 0.08 || rs_y.abs() > 0.08;

    div()
        .id("photo-pad-rig")
        .relative()
        .w(px(stage_w))
        .h(px(stage_h))
        .child(
            img(SharedString::from(format!("controller/{fam_dir}/base.jpg")))
                .w(px(stage_w))
                .h(px(stage_h))
                .object_fit(ObjectFit::Fill),
        )
        .children(
            [
                ("pad-trig-zone-lt", lt_cx, PAD_LT, if is_ds { "L2" } else { "LT" }, lt_val, "lt_lit.png"),
                ("pad-trig-zone-rt", rt_cx, PAD_RT, if is_ds { "R2" } else { "RT" }, rt_val, "rt_lit.png"),
            ]
            .into_iter()
            .map(|(id, cx_pct, bit, lbl, val, lit)| {
                let tw = stage_w * lt_w_pct / 100.0;
                let th = stage_h * lt_h_pct / 100.0;
                div()
                    .id(id)
                    .absolute()
                    .left(px(stage_w * cx_pct / 100.0 - tw * 0.5))
                    .top(px(stage_h * lt_cy / 100.0 - th * 0.5))
                    .w(px(tw))
                    .h(px(th))
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, pad_mash_listener(bit, lbl, cx))
                    .when(val > 0.02, |el| {
                        el.child(
                            img(SharedString::from(format!("controller/{fam_dir}/{lit}")))
                                .w_full()
                                .h_full()
                                .opacity(val.clamp(0.15, 1.0))
                                .object_fit(ObjectFit::Fill),
                        )
                    })
            }),
        )
        .child(
            div()
                .absolute()
                .left(px(dpad_left))
                .top(px(dpad_top))
                .w(px(dpad_pw))
                .h(px(dpad_ph))
                .child(
                    img(SharedString::from(format!("controller/{fam_dir}/dpad.png")))
                        .w_full()
                        .h_full()
                        .object_fit(ObjectFit::Fill),
                )
                .children(
                    [(dpad_up, "dpad_up.png"), (dpad_dn, "dpad_down.png"), (dpad_lf, "dpad_left.png"), (dpad_rt, "dpad_right.png")]
                        .into_iter()
                        .filter(|(lit, _)| *lit)
                        .map(|(_, file)| {
                            img(SharedString::from(format!("controller/{fam_dir}/{file}")))
                                .absolute()
                                .left(px(-halo_pad_x))
                                .top(px(-halo_pad_y))
                                .w(px(dpad_pw + halo_pad_x * 2.0))
                                .h(px(dpad_ph + halo_pad_y * 2.0))
                                .object_fit(ObjectFit::Fill)
                        }),
                )
                .children(
                    [
                        ("pad-dpad-up", dpad_pw * 0.28, 0.0, dpad_pw * 0.44, dpad_ph * 0.36, PAD_DPAD_UP, "D-Up"),
                        ("pad-dpad-down", dpad_pw * 0.28, dpad_ph * 0.64, dpad_pw * 0.44, dpad_ph * 0.36, PAD_DPAD_DOWN, "D-Down"),
                        ("pad-dpad-left", 0.0, dpad_ph * 0.28, dpad_pw * 0.36, dpad_ph * 0.44, PAD_DPAD_LEFT, "D-Left"),
                        ("pad-dpad-right", dpad_pw * 0.64, dpad_ph * 0.28, dpad_pw * 0.36, dpad_ph * 0.44, PAD_DPAD_RIGHT, "D-Right"),
                    ]
                    .into_iter()
                    .map(|(id, x, y, w, h, bit, lbl)| {
                        div()
                            .id(id)
                            .absolute()
                            .left(px(x))
                            .top(px(y))
                            .w(px(w))
                            .h(px(h))
                            .cursor_pointer()
                            .on_mouse_down(MouseButton::Left, pad_mash_listener(bit, lbl, cx))
                    }),
                ),
        )
        .children(parts.iter().map(|spec| {
            let pressed = has(spec.bit);
            let pw = stage_w * spec.w / 100.0;
            let ph = stage_h * spec.h / 100.0;
            let lbl = if is_ds { spec.label_ds } else { spec.label_xb };
            div()
                .id(SharedString::from(format!("pad-btn-{fam_dir}-{}", spec.id)))
                .absolute()
                .left(px(stage_w * spec.cx / 100.0 - pw * 0.5))
                .top(px(stage_h * spec.cy / 100.0 - ph * 0.5))
                .w(px(pw))
                .h(px(ph))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, pad_mash_listener(spec.bit, lbl, cx))
                .child(img(SharedString::from(format!("controller/{fam_dir}/{}", spec.file))).w_full().h_full().object_fit(ObjectFit::Fill))
                .when(pressed, |el| {
                    el.child(
                        img(SharedString::from(format!("controller/{fam_dir}/{}", spec.lit_file)))
                            .absolute()
                            .left(px(-halo_pad_x))
                            .top(px(-halo_pad_y + 0.6))
                            .w(px(pw + halo_pad_x * 2.0))
                            .h(px(ph + halo_pad_y * 2.0))
                            .object_fit(ObjectFit::Fill),
                    )
                })
        }))
        .children(
            [
                ("pad-stick-left", StickDragKind::Left, "ls.png", ls_base_left, ls_base_top, ls_pw, ls_ph, ls_x, ls_y, ls_moved, ls_clicked),
                ("pad-stick-right", StickDragKind::Right, "rs.png", rs_base_left, rs_base_top, rs_pw, rs_ph, rs_x, rs_y, rs_moved, rs_clicked),
            ]
            .into_iter()
            .map(|(id, kind, file, bx, by, pw, ph, sx, sy, moved, clicked)| {
                let halo = if clicked { Some("stick_click.png") } else if moved { Some("stick_ring.png") } else { None };
                div()
                    .id(id)
                    .absolute()
                    .left(px(bx + sx * stick_max_px))
                    .top(px(by - sy * stick_max_px))
                    .w(px(pw))
                    .h(px(ph))
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                        this.pad_bench.stick_drag = Some(StickDrag {
                            kind,
                            origin_x: ev.position.x.into(),
                            origin_y: ev.position.y.into(),
                            moved: false,
                        });
                        cx.notify();
                    }))
                    .child(img(SharedString::from(format!("controller/{fam_dir}/{file}"))).w_full().h_full().object_fit(ObjectFit::Fill))
                    .when_some(halo, |el, hfile| {
                        el.child(
                            img(SharedString::from(format!("controller/{fam_dir}/{hfile}")))
                                .absolute()
                                .left(px(-halo_pad_x))
                                .top(px(-halo_pad_y))
                                .w(px(pw + halo_pad_x * 2.0))
                                .h(px(ph + halo_pad_y * 2.0))
                                .object_fit(ObjectFit::Fill),
                        )
                    })
            }),
        )
}

pub(crate) fn render_analog_trigger_row(
    id_prefix: &'static str,
    label: &'static str,
    val: f32,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let pct = (val.clamp(0.0, 1.0) * 100.0).round() as u32;
    let is_lt = id_prefix == "lt";
    let fg: Hsla = rgb(0xC5D0DF).into();
    let lbl_el = if is_japanese() { txt(11.5, fg, t(label)) } else { mono_txt(11.5, fg, label) };
    vstack(5.0)
        .child(
            hbetween(4.0)
                .child(lbl_el.min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
                .child(mono_txt(11.5, fg, format!("{pct}%")).flex_shrink_0()),
        )
        .child(
            div()
                .relative()
                .w_full()
                .h(px(10.0))
                .rounded(px(5.0))
                .bg(rgba(0xFFFFFF18))
                .border_1()
                .border_color(rgba(0xFFFFFF1C))
                .overflow_hidden()
                .child(div().h_full().w(relative(val.clamp(0.0, 1.0))).bg(rgb(0x62C2FA)))
                .child(
                    div().absolute().inset_0().flex().children([0.0_f32, 0.25, 0.50, 0.75, 1.0].into_iter().enumerate().map(|(i, target)| {
                        div()
                            .id(SharedString::from(format!("pad-trig-{id_prefix}-{i}")))
                            .flex_1()
                            .h_full()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.pad_bench.remap_slot.is_some() {
                                    this.commit_pad_remap_bit(if is_lt { PAD_LT } else { PAD_RT }, cx);
                                    return;
                                }
                                if is_lt { this.pad_bench.sim_lt = target; } else { this.pad_bench.sim_rt = target; }
                                this.pad_bench.last_event = fmt::trigger_pct(label, (target * 100.0).round() as u32);
                                cx.notify();
                            }))
                    })),
                ),
        )
}

pub(crate) fn is_ffxi_code_lit(code: i32, live_mask: u32, lt_val: f32, rt_val: f32) -> bool {
    match code {
        9 => (live_mask & PAD_LT) != 0 || lt_val > 0.12,
        12 => (live_mask & PAD_RT) != 0 || rt_val > 0.12,
        _ => ffxi_code_to_pad_bit(code).is_some_and(|bit| (live_mask & bit) != 0),
    }
}

pub(crate) struct PadBindRow {
    pub idx: usize,
    pub slot: usize,
    pub code: i32,
    pub is_ds: bool,
    pub active: bool,
    pub listening: bool,
}

pub(crate) fn render_pad_binding_row(
    row: PadBindRow,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    let PadBindRow { idx, slot, code, is_ds, active, listening } = row;
    let raw_action = ffxi_slot_label(slot);
    let display_action = status::slot_action_label(slot);
    let (badge_label, color_hex) = format_ffxi_code_for_family(code, is_ds);
    let unbound = code < 0;

    hbetween(8.0)
        .id(SharedString::from(format!("ctrl-bind-slot-{slot}")))
        .h(px(34.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(if listening { theme.ice } else if active { theme.ice.opacity(0.45) } else { transparent_black() })
        .bg(if listening { theme.badge } else if active { theme.ice.opacity(0.08) } else { transparent_black() })
        .hover(move |s| if listening { s } else { s.bg(theme.field).border_color(theme.hairline) })
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            if this.pad_bench.remap_slot == Some(slot) {
                this.pad_bench.remap_slot = None;
                this.pad_bench.last_event = t("Cancelled button remapping").into();
            } else {
                this.pad_bench.remap_slot = Some(slot);
                this.pad_bench.last_event = fmt::press_to_bind(raw_action);
            }
            cx.notify();
        }))
        .child(
            txt(13.0, if listening || active { theme.ice_hi } else if unbound { theme.sub } else { theme.ink }, display_action)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .font_weight(if listening || active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
        )
        .child(if listening {
            let wait_el = if is_japanese() {
                bold_txt(11.0, theme.ice_hi, t("Press button…")).whitespace_nowrap()
            } else {
                mono_txt(11.0, theme.ice_hi, t("Press button…")).font_weight(FontWeight::SEMIBOLD).whitespace_nowrap()
            };
            hstack(6.0)
                .flex_shrink_0()
                .child(wait_el)
                .when(!unbound, |r| {
                    r.child(
                        bold_txt(10.5, theme.sub, t("Unbind"))
                            .id(SharedString::from(format!("ctrl-unbind-slot-{slot}")))
                            .px(px(6.5))
                            .py(px(2.0))
                            .rounded(px(4.5))
                            .border_1()
                            .border_color(theme.line)
                            .bg(theme.field)
                            .hover(|s| s.border_color(theme.danger).text_color(theme.danger))
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.pad_bench.remap_slot = None;
                                this.pad_bench.last_event = fmt::unbound_action(raw_action);
                                this.dispatch(EngineAction::SetAccountPadButton { idx, slot, code: -1 }, cx);
                            })),
                    )
                })
        } else if let Some(hex) = color_hex {
            face_btn(badge_label, active, rgb(hex).into(), theme).flex_shrink_0()
        } else {
            mono_txt(11.0, if active { theme.ice_hi } else if unbound { theme.faint } else { theme.ink2 }, if unbound { "—" } else { badge_label })
                .flex_shrink_0()
                .px(px(8.0))
                .py(px(2.5))
                .rounded(px(5.0))
                .border_1()
                .border_color(if active { theme.ice } else if unbound { theme.hairline } else { theme.line })
                .bg(if active { theme.badge } else if unbound { transparent_black() } else { theme.field })
                .font_weight(if unbound { FontWeight::NORMAL } else { FontWeight::SEMIBOLD })
                .whitespace_nowrap()
        })
}

fn face_btn(label: &'static str, active: bool, accent: Hsla, theme: SkylineTheme) -> Div {
    let idle_fg: Hsla = if theme.light {
        match label {
            "Y" => rgb(0x946200).into(),
            "A" => rgb(0x2A7A1F).into(),
            "B" => rgb(0xB82E24).into(),
            "X" => rgb(0x1E5EB8).into(),
            "△" => rgb(0x197A60).into(),
            "×" => rgb(0x285CA6).into(),
            "□" => rgb(0x9E387E).into(),
            "○" => rgb(0xB83B26).into(),
            _ => accent,
        }
    } else {
        accent
    };
    div()
        .w(px(24.0))
        .h(px(24.0))
        .rounded(px(12.0))
        .border_1()
        .border_color(if active { accent } else { theme.line })
        .bg(if active { accent } else { theme.bg })
        .flex()
        .items_center()
        .justify_center()
        .font_family(SkylineTheme::FONT_MONO)
        .text_size(px(11.0))
        .font_weight(FontWeight::BOLD)
        .text_color(if active { rgb(0x0D1318).into() } else { idle_fg })
        .child(label)
}
