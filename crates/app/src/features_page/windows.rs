use super::FeaturesUiState;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, dropdown_trigger, flat_toggle_row, hbetween, hstack, icon, icon_btn,
    inline_confirm_bar, menu_check_item, mono_txt, pane_title, popover_menu,
    resolve_account_window_logical_size, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::locale::fmt;
use crystal_core::{
    compute_multi_monitor_layout_rects, is_japanese, monitor_for_point, t, AccountLamp,
    AppSnapshot, EngineAction, LinuxCompositor, ResizeEdge, WindowControlMode,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragMode {
    Move,
    Resize(ResizeEdge),
}

#[derive(Debug, Clone)]
pub struct CanvasDrag {
    pub account_idx: usize,
    pub mode: DragMode,
    pub start_mouse: (f32, f32),
    pub orig_rect: (i32, i32, i32, i32),
    pub live_rect: (i32, i32, i32, i32),
    pub snap_guides: (Option<i32>, Option<i32>),
    pub snap_free_alt: bool,
    pub scale: f32,
    pub moved: bool,
}

fn make_canvas_drag_listener(
    account_idx: usize,
    rect: (i32, i32, i32, i32),
    scale: f32,
    mode: DragMode,
    cx: &mut Context<CrystalApp>,
) -> impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
        cx.stop_propagation();
        this.monitor_menu_open = false;
        let mx: f32 = ev.position.x.into();
        let my: f32 = ev.position.y.into();
        this.dispatch(EngineAction::SelectAccount(account_idx), cx);
        this.canvas_drag = Some(CanvasDrag {
            account_idx,
            mode,
            start_mouse: (mx, my),
            orig_rect: rect,
            live_rect: rect,
            snap_guides: (None, None),
            snap_free_alt: ev.modifiers.alt,
            scale,
            moved: false,
        });
        cx.notify();
    })
}

pub(super) fn render_windows_pane(
    snap: &AppSnapshot,
    ui: &FeaturesUiState<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let active_drag = ui.canvas_drag;
    let monitor_menu_open = ui.monitor_menu_open;
    let confirm_reset_windows = ui.confirm_reset_windows;
    let presets = [
        ("grid", t("Grid"), "icons/grid.svg"),
        ("main_large", t("Main large"), "icons/window.svg"),
        ("fullscreen", t("Full screen"), "icons/monitor.svg"),
    ];
    let cur_preset = snap.settings.layout_preset.as_str();
    let selected_mon = snap.settings.layout_monitor;

    let min_x = snap.monitors.iter().map(|m| m.x).min().unwrap_or(0);
    let min_y = snap.monitors.iter().map(|m| m.y).min().unwrap_or(0);
    let max_x = snap.monitors.iter().map(|m| m.x + m.width).max().unwrap_or(1920);
    let max_y = snap.monitors.iter().map(|m| m.y + m.height).max().unwrap_or(1080);
    let span_w = (max_x - min_x).max(1) as f32;
    let span_h = (max_y - min_y).max(1) as f32;
    let rail_w = if ui.small { 300.0_f32 } else { 356.0_f32 };
    let pad_x = if ui.small { 64.0_f32 } else { 80.0_f32 };
    let subnav_w = 248.0_f32 + 28.0_f32 + 12.0_f32;
    let canvas_w = (ui.window_width - rail_w - pad_x - subnav_w).floor().clamp(360.0, 620.0);
    let canvas_h = if canvas_w < 500.0 { 220.0_f32 } else { 260.0_f32 };
    let pad = 16.0_f32;
    let scale = ((canvas_w - pad * 2.0) / span_w).min((canvas_h - pad * 2.0) / span_h);
    let ox = (canvas_w - span_w * scale) * 0.5;
    let oy = (canvas_h - span_h * scale) * 0.5;

    let preview_rects = compute_multi_monitor_layout_rects(cur_preset, snap.accounts.len(), &snap.monitors, selected_mon);

    let mut render_order: Vec<usize> = (0..snap.accounts.len()).collect();
    let top_idx = active_drag.map(|d| d.account_idx).unwrap_or(snap.selected_account);
    if let Some(pos) = render_order.iter().position(|&idx| idx == top_idx) {
        let idx = render_order.remove(pos);
        render_order.push(idx);
    }

    let remembered: Vec<_> = snap.accounts.iter().filter(|a| a.window_pos.is_some()).collect();
    let arrange_label: SharedString = if snap.running_count > 0 {
        fmt::arrange_count(snap.running_count).into()
    } else {
        t("Arrange all").into()
    };
    let monitor_btn_label = match selected_mon.and_then(|i| snap.monitors.get(i)) {
        Some(m) => match m.output_name.as_deref() {
            Some(out) => fmt::display_with_output(m.index + 1, out),
            None => fmt::display_label(m.index + 1),
        },
        None => t("All monitors").into(),
    };
    let display_meta: Option<String> = snap
        .linux_compositor
        .map(|comp| fmt::compositor_displays(comp.label(), snap.monitors.len()));
    let drag_hud: Option<String> = active_drag.and_then(|d| {
        let acc = snap.accounts.get(d.account_idx)?;
        let (dx, dy, dw, dh) = d.live_rect;
        let target_mon = monitor_for_point(&snap.monitors, dx + dw / 2, dy + dh / 2);
        let (pw, ph) = target_mon
            .map(|m| m.scale_to_physical(dw, dh))
            .unwrap_or((dw.max(1) as u32, dh.max(1) as u32));
        let mon_tag = target_mon
            .map(|m| match m.output_name.as_deref() {
                Some(out) => fmt::display_paren_output(m.index + 1, out),
                None => fmt::display_label(m.index + 1),
            })
            .unwrap_or_else(|| t("Desktop").into());
        let snap_tag = if d.snap_free_alt {
            t("Free (Alt)")
        } else if d.snap_guides.0.is_some() || d.snap_guides.1.is_some() {
            t("Snapped")
        } else {
            t("Drag")
        };
        Some(format!("{}  ·  {pw}×{ph}  ·  {mon_tag}  ·  {snap_tag}", acc.display_name))
    });

    vstack(18.0)
        .relative()
        .child(
            hbetween(12.0)
                .w(px(canvas_w))
                .child(pane_title(t("Windows"), theme))
                .child(
                    hstack(8.0)
                        .when_some(display_meta, |row, meta| {
                            row.child(if is_japanese() { txt(11.5, theme.faint, meta) } else { mono_txt(11.5, theme.faint, meta) })
                        })
                        .child(icon_btn("windows-refresh-monitors", "icons/refresh.svg", (13.0, 13.0), (28.0, 28.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                            this.monitor_menu_open = false;
                            this.dispatch(EngineAction::RefreshMonitors, cx);
                        }))),
                ),
        )
        .child(
            hbetween(10.0)
                .w(px(canvas_w))
                .flex_wrap()
                .child(
                    hstack(8.0).children(presets.into_iter().map(|(key, label, ico)| {
                        let active = cur_preset == key;
                        let k = key.to_string();
                        hstack(7.0)
                            .id(SharedString::from(format!("layout-preset-{key}")))
                            .px(px(12.0))
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .border_1()
                            .border_color(if active { theme.ice } else { theme.hairline })
                            .bg(if active { theme.fill2 } else { theme.fill })
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if active { theme.ink } else { theme.ink2 })
                            .hover(|s| s.bg(theme.fill2))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.monitor_menu_open = false;
                                this.dispatch(EngineAction::SetLayoutPreset(k.clone()), cx);
                            }))
                            .child(icon(ico, 13.0, 13.0, if active { theme.ice } else { theme.sub }))
                            .child(label)
                    })),
                )
                .child(
                    hstack(8.0)
                        .child(
                            dropdown_trigger(
                                "layout-monitor-picker",
                                monitor_btn_label,
                                monitor_menu_open,
                                34.0,
                                theme,
                                cx.listener(|this, _, _, cx| {
                                    this.monitor_menu_open = !this.monitor_menu_open;
                                    cx.notify();
                                }),
                            )
                            .min_w(px(176.0)),
                        )
                        .when(snap.running_count > 0, |bar| {
                            bar.child(action_btn("windows-arrange-all", arrange_label, false, theme, cx.listener(|this, _, _, cx| {
                                this.monitor_menu_open = false;
                                this.dispatch(EngineAction::ApplyLayoutNow, cx);
                            })))
                        }),
                ),
        )
        .child(
            div()
                .relative()
                .w(px(canvas_w))
                .h(px(canvas_h))
                .rounded(px(12.0))
                .border_1()
                .border_color(if active_drag.is_some() { theme.ice.opacity(0.6) } else { theme.hairline })
                .bg(theme.field)
                .overflow_hidden()
                .children(snap.monitors.iter().map(|m| {
                    let left = ox + (m.x - min_x) as f32 * scale;
                    let top = oy + (m.y - min_y) as f32 * scale;
                    let w = (m.width as f32 * scale).max(36.0);
                    let h = (m.height as f32 * scale).max(24.0);
                    let idx = m.index;
                    let highlighted = selected_mon == Some(idx) || selected_mon.is_none();
                    div()
                        .id(SharedString::from(format!("canvas-mon-{idx}")))
                        .absolute()
                        .left(px(left))
                        .top(px(top))
                        .w(px(w))
                        .h(px(h))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(if highlighted && (selected_mon == Some(idx) || m.primary) { theme.ice.opacity(0.50) } else { theme.line })
                        .bg(theme.bg.opacity(0.85))
                        .child(
                            mono_txt(10.5, theme.faint, match m.output_name.as_deref() {
                                Some(out) => format!("{} · {out}", idx + 1),
                                None => format!("{}", idx + 1),
                            })
                            .absolute()
                            .right(px(6.0))
                            .bottom(px(4.0)),
                        )
                }))
                .children(render_order.into_iter().filter_map(|i| {
                    let acc = snap.accounts.get(i)?;
                    let is_dragging = active_drag.is_some_and(|d| d.account_idx == i);
                    let (wx, wy, ww, wh) = if let Some(d) = active_drag.filter(|d| d.account_idx == i) {
                        d.live_rect
                    } else if let Some((px_x, px_y)) = acc.window_pos {
                        let (sw, sh) = resolve_account_window_logical_size(acc, &snap.monitors, px_x, px_y);
                        (px_x, px_y, sw as i32, sh as i32)
                    } else {
                        preview_rects.get(i).copied().unwrap_or((0, 0, acc.resolution.0 as i32, acc.resolution.1 as i32))
                    };
                    let left = ox + (wx - min_x) as f32 * scale;
                    let top = oy + (wy - min_y) as f32 * scale;
                    let w = (ww as f32 * scale).max(48.0);
                    let h = (wh as f32 * scale).max(32.0);
                    let (disp_w, disp_h) = monitor_for_point(&snap.monitors, wx + ww / 2, wy + wh / 2)
                        .map(|m| m.scale_to_physical(ww, wh))
                        .unwrap_or((ww.max(1) as u32, wh.max(1) as u32));
                    let is_sel = acc.selected || is_dragging;
                    let rect = (wx, wy, ww, wh);
                    let snapped_now = is_dragging && active_drag.is_some_and(|d| d.snap_guides.0.is_some() || d.snap_guides.1.is_some());
                    let control_mode = snap.linux_compositor.map(LinuxCompositor::window_control_mode).unwrap_or(WindowControlMode::DirectWin32);
                    let can_move_window = control_mode != WindowControlMode::WaylandSizeOnly;
                    let is_unsynced = !is_dragging
                        && (acc.lamp == AccountLamp::Game || acc.telemetry.frame_count > 0)
                        && acc.telemetry.window_rect.is_some_and(|(lx, ly, lw, lh)| {
                            let pos_ok = (lx - wx).abs() <= 16 && (ly - wy).abs() <= 16;
                            let size_ok = ((lw as i32 - ww).abs() <= 16 && (lh as i32 - wh).abs() <= 16)
                                || ((lw as i32 - disp_w as i32).abs() <= 16 && (lh as i32 - disp_h as i32).abs() <= 16);
                            match control_mode {
                                WindowControlMode::WaylandSizeOnly => !size_ok,
                                WindowControlMode::CompositorIpc(_) => {
                                    let check_pos = lx != 0 || ly != 0 || (wx == 0 && wy == 0);
                                    (check_pos && !pos_ok) || !size_ok
                                }
                                WindowControlMode::DirectWin32 => !pos_ok || !size_ok,
                            }
                        });

                    Some(
                        div()
                            .id(SharedString::from(format!("canvas-acc-{i}")))
                            .absolute()
                            .left(px(left))
                            .top(px(top))
                            .w(px(w))
                            .h(px(h))
                            .px(px(7.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(if snapped_now { theme.ice_hi } else if is_dragging { theme.ice } else if is_sel { theme.ice.opacity(0.85) } else if is_unsynced { theme.warn.opacity(0.75) } else { theme.line })
                            .bg(if is_dragging { theme.ice.opacity(0.30) } else if is_sel { theme.ice.opacity(0.18) } else { theme.fill2.opacity(0.82) })
                            .overflow_hidden()
                            .when(can_move_window && is_dragging, |s| s.cursor_grabbing())
                            .when(can_move_window && !is_dragging, |s| s.cursor_grab())
                            .when(!can_move_window, |s| s.cursor_pointer())
                            .when(can_move_window, |s| s.on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Move, cx)))
                            .when(!can_move_window, |s| {
                                s.on_mouse_down(MouseButton::Left, cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.monitor_menu_open = false;
                                    this.dispatch(EngineAction::SelectAccount(i), cx);
                                }))
                            })
                            .child(
                                hstack(5.0)
                                    .child(bold_txt(10.5, theme.ink, format!("{} {}", i + 1, acc.display_name)).overflow_hidden())
                                    .when(is_unsynced, |r| r.child(div().w(px(6.0)).h(px(6.0)).rounded(px(3.0)).flex_shrink_0().bg(theme.warn))),
                            )
                            .child(
                                hstack(5.0)
                                    .child(mono_txt(9.5, if is_dragging { theme.ice_hi } else { theme.sub }, format!("{disp_w} × {disp_h}")))
                                    .when(is_unsynced && w >= 115.0, |r| r.child(txt(9.5, theme.warn, t("unsynced")))),
                            )
                            .child(div().id(SharedString::from(format!("canvas-res-n-{i}"))).absolute().top_0().left(px(5.0)).right(px(5.0)).h(px(5.0)).cursor_ns_resize().on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Resize(ResizeEdge::North), cx)))
                            .child(div().id(SharedString::from(format!("canvas-res-s-{i}"))).absolute().bottom_0().left(px(5.0)).right(px(12.0)).h(px(5.0)).cursor_ns_resize().on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Resize(ResizeEdge::South), cx)))
                            .child(div().id(SharedString::from(format!("canvas-res-w-{i}"))).absolute().left_0().top(px(5.0)).bottom(px(5.0)).w(px(5.0)).cursor_ew_resize().on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Resize(ResizeEdge::West), cx)))
                            .child(div().id(SharedString::from(format!("canvas-res-e-{i}"))).absolute().right_0().top(px(5.0)).bottom(px(12.0)).w(px(5.0)).cursor_ew_resize().on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Resize(ResizeEdge::East), cx)))
                            .child(
                                div()
                                    .id(SharedString::from(format!("canvas-res-se-{i}")))
                                    .absolute()
                                    .right_0()
                                    .bottom_0()
                                    .w(px(12.0))
                                    .h(px(12.0))
                                    .rounded_tl(px(3.0))
                                    .bg(if is_sel { theme.ice.opacity(0.60) } else { theme.line.opacity(0.65) })
                                    .cursor_nwse_resize()
                                    .on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Resize(ResizeEdge::SouthEast), cx)),
                            ),
                    )
                }))
                .when_some(active_drag.and_then(|d| d.snap_guides.0), |el, gx| {
                    let x_px = ox + (gx - min_x) as f32 * scale;
                    el.child(div().absolute().left(px(x_px - 2.0)).top_0().bottom_0().w(px(5.0)).bg(theme.ice.opacity(0.22)))
                        .child(div().absolute().left(px(x_px)).top_0().bottom_0().w(px(1.5)).bg(theme.ice_hi.opacity(0.95)))
                })
                .when_some(active_drag.and_then(|d| d.snap_guides.1), |el, gy| {
                    let y_px = oy + (gy - min_y) as f32 * scale;
                    el.child(div().absolute().top(px(y_px - 2.0)).left_0().right_0().h(px(5.0)).bg(theme.ice.opacity(0.22)))
                        .child(div().absolute().top(px(y_px)).left_0().right_0().h(px(1.5)).bg(theme.ice_hi.opacity(0.95)))
                })
                .when_some(drag_hud, |el, text| {
                    let hud_el = if is_japanese() { txt(10.5, theme.ice_hi, text) } else { mono_txt(10.5, theme.ice_hi, text) };
                    el.child(
                        hud_el
                            .absolute()
                            .left(px(10.0))
                            .bottom(px(8.0))
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(theme.ice.opacity(0.45))
                            .bg(theme.rail.opacity(0.94)),
                    )
                }),
        )
        .child(
            txt(
                12.0,
                theme.sub,
                match snap.linux_compositor.map(LinuxCompositor::window_control_mode).unwrap_or(WindowControlMode::DirectWin32) {
                    WindowControlMode::CompositorIpc(comp) => fmt::wayland_compositor_hint(comp.label()),
                    WindowControlMode::WaylandSizeOnly => fmt::wayland_size_only_hint(snap.linux_compositor.map(LinuxCompositor::label).unwrap_or("Wayland")),
                    WindowControlMode::DirectWin32 => t("Drag a window to move it, an edge to resize it. Alt turns snapping off. The arrow keys move it one pixel.").into(),
                },
            )
            .w(px(canvas_w)),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-remember-win", t("Remember each game window"), "", snap.settings.remember_windows, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRememberWindows, cx))))
                .child(flat_toggle_row("feat-restore-launch", t("Put windows back at launch"), t("Per account, and per character slot with automatic login."), snap.settings.restore_windows_on_launch, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRestoreWindowsOnLaunch, cx))))
                .child(flat_toggle_row("feat-restore-size", t("Start at the saved size"), "", snap.settings.restore_window_size, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRestoreWindowSize, cx)))),
        )
        .when(!remembered.is_empty(), |el| {
            el.child(
                vstack(4.0)
                    .pt(px(4.0))
                    .child(
                        hbetween(12.0)
                            .pb(px(6.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .child(bold_txt(12.5, theme.sub, t("Remembered windows")))
                            .child(
                                hstack(10.0)
                                    .when(snap.can_undo_layout && !confirm_reset_windows, |row| {
                                        row.child(bold_txt(12.0, theme.ice, t("Undo layout")).id("windows-undo-layout").hover(|s| s.text_color(theme.ice_hi)).cursor_pointer().on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RestorePreviousLayout, cx))))
                                    })
                                    .when(!confirm_reset_windows, |row| {
                                        row.child(bold_txt(12.0, theme.sub, t("Reset all")).id("windows-reset-all").hover(|s| s.text_color(theme.danger)).cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                            this.confirm_reset_windows = true;
                                            cx.notify();
                                        })))
                                    })
                                    .when(confirm_reset_windows, |row| {
                                        row.child(inline_confirm_bar(
                                            "windows-reset",
                                            t("Reset all saved positions?"),
                                            t("Reset"),
                                            theme,
                                            cx.listener(|this, _, _, cx| {
                                                this.confirm_reset_windows = false;
                                                this.dispatch(EngineAction::ResetAllWindowLayouts, cx);
                                            }),
                                            cx.listener(|this, _, _, cx| {
                                                this.confirm_reset_windows = false;
                                                cx.notify();
                                            }),
                                        ))
                                    }),
                            ),
                    )
                    .children(remembered.into_iter().map(|acc| {
                        let idx = acc.index;
                        let (x, y) = acc.window_pos.unwrap_or((0, 0));
                        let (lw, lh) = resolve_account_window_logical_size(acc, &snap.monitors, x, y);
                        let mon = monitor_for_point(&snap.monitors, x + (lw as i32) / 2, y + (lh as i32) / 2);
                        let (disp_w, disp_h) = if acc.window_size.is_some() {
                            mon.map(|m| m.scale_to_physical(lw as i32, lh as i32)).unwrap_or((lw, lh))
                        } else {
                            acc.resolution
                        };
                        let mon_badge = mon
                            .map(|m| match m.output_name.as_deref() {
                                Some(out) if is_japanese() => fmt::display_with_output(m.index + 1, out),
                                Some(out) => format!("DISPLAY{} · {out}", m.index + 1),
                                None if is_japanese() => fmt::display_label(m.index + 1),
                                None => format!("DISPLAY{}", m.index + 1),
                            })
                            .unwrap_or_else(|| t("DESKTOP").into());
                        let title = match acc.auto_login_slot {
                            Some(slot) => fmt::account_with_slot(&acc.display_name, slot),
                            None => acc.display_name.clone(),
                        };
                        let badge_el = if is_japanese() { txt(12.0, theme.faint, mon_badge) } else { mono_txt(12.0, theme.faint, mon_badge) };
                        hstack(16.0)
                            .py(px(11.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .child(txt(13.5, theme.ink, title).w(px(210.0)).flex_shrink_0().overflow_hidden().whitespace_nowrap().text_ellipsis().font_weight(FontWeight::MEDIUM))
                            .child(mono_txt(12.5, theme.sub, format!("{disp_w} × {disp_h}")).w(px(120.0)).flex_shrink_0())
                            .child(badge_el.flex_1().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
                            .child(action_btn(SharedString::from(format!("forget-win-{idx}")), t("Forget"), false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::ForgetAccountWindow(idx), cx);
                            })).flex_shrink_0().whitespace_nowrap())
                    })),
            )
        })
        .when(monitor_menu_open, |el| {
            let mon_count = snap.monitors.len();
            let count_lbl = fmt::monitors_attached(mon_count);
            el.child(
                popover_menu("layout-monitor-dropdown", theme)
                    .top(px(86.0))
                    .left(px((canvas_w - 316.0).max(0.0)))
                    .w(px(316.0))
                    .child(
                        hbetween(8.0)
                            .id("mon-pick-all")
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(7.0))
                            .bg(if selected_mon.is_none() { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                            .hover(|s| s.bg(theme.fill2))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.monitor_menu_open = false;
                                this.dispatch(EngineAction::SetLayoutMonitor(None), cx);
                            }))
                            .child(bold_txt(13.0, if selected_mon.is_none() { theme.ice_hi } else { theme.ink }, t("All monitors")))
                            .child(if is_japanese() { txt(11.0, theme.faint, count_lbl) } else { mono_txt(11.0, theme.faint, count_lbl) }),
                    )
                    .children(snap.monitors.iter().map(|m| {
                        let idx = m.index;
                        let (pw, ph) = m.physical_size();
                        let label = fmt::display_menu_item(idx + 1, m.output_name.as_deref(), pw, ph, m.scale_percent, m.primary);
                        menu_check_item(
                            SharedString::from(format!("mon-pick-{idx}")),
                            label,
                            selected_mon == Some(idx),
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                this.monitor_menu_open = false;
                                this.dispatch(EngineAction::SetLayoutMonitor(Some(idx)), cx);
                            }),
                        )
                    })),
            )
        })
}
