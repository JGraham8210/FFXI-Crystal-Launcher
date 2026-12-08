use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, danger_btn, flat_toggle_row, hbetween, hstack, icon, icon_btn,
    mono_txt, redact_sensitive_text, sanitize_ui_text, subnav_item, toggle_switch, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::gamepad::{
    PAD_BACK, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_LB, PAD_LT, PAD_RB,
};
use crystal_core::{
    compute_multi_monitor_layout_rects, format_pad_mask_for_family, monitor_for_point,
    AccountLamp, AppSnapshot, BindingStatus, DiscordStatus, EngineAction, HotkeyAction,
    LinuxCompositor, PadBinding, ResizeEdge, WindowControlMode,
};
use crystal_ipc::{EcoMode, HookLayer};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeaturesTab {
    #[default]
    Windows,
    Hotkeys,
    Recovery,
    Backups,
    Clients,
    Activity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureTarget {
    Keyboard(HotkeyAction),
    Controller(HotkeyAction),
}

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

pub struct FeaturesUiState {
    pub active_tab: FeaturesTab,
    pub hotkey_capture: Option<CaptureTarget>,
    pub pad_capture_peak: u32,
    pub is_playstation: bool,
    pub canvas_drag: Option<CanvasDrag>,
    pub monitor_menu_open: bool,
    pub confirm_reset_windows: bool,
    pub backup_confirm_id: Option<String>,
    pub small: bool,
    pub window_width: f32,
}

/// Two-column Features workspace: left sub-nav with summaries and right content pane.
pub fn render_features_page(
    snap: &AppSnapshot,
    ui: FeaturesUiState,
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let active_tab = ui.active_tab;
    let remembered_count = snap
        .accounts
        .iter()
        .filter(|a| a.window_pos.is_some())
        .count();
    let win_sub = if remembered_count > 0 {
        format!("{remembered_count} remembered")
    } else {
        match snap.settings.layout_preset.as_str() {
            "main_large" => "Main large".into(),
            "fullscreen" => "Full screen".into(),
            _ => "Grid layout".into(),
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
        "Off".into()
    } else if hk_count == 0 {
        "None set".into()
    } else {
        format!("{hk_count} set")
    };
    let rec_sub = if snap.settings.auto_relaunch_crashes {
        "Relaunches automatically".into()
    } else if snap.settings.offer_relaunch {
        "Offers relaunch".into()
    } else {
        "Off".into()
    };
    let bak_sub = snap
        .backups
        .first()
        .map(|b| format!("Last {}", b.timestamp))
        .unwrap_or_else(|| "No backups yet".into());
    let eco_count = snap
        .accounts
        .iter()
        .filter(|a| !matches!(a.eco, EcoMode::Full))
        .count();
    let clients_sub = if eco_count > 0 {
        format!("{eco_count} in Eco / 0-GPU · Atomic Guard")
    } else {
        "Full power · Atomic Guard".into()
    };
    let act_sub = format!(
        "Play time {}, Discord {}",
        if snap.settings.record_playtime { "on" } else { "off" },
        if snap.settings.discord_rpc { "on" } else { "off" }
    );

    let nav_items: [(FeaturesTab, &'static str, &'static str, String); 6] = [
        (FeaturesTab::Windows, "icons/window.svg", "Windows", win_sub),
        (FeaturesTab::Hotkeys, "icons/keyboard.svg", "Hotkeys", hk_sub),
        (FeaturesTab::Recovery, "icons/shield.svg", "Crash recovery", rec_sub),
        (FeaturesTab::Backups, "icons/archive.svg", "Backups", bak_sub),
        (FeaturesTab::Clients, "icons/chip.svg", "Clients", clients_sub),
        (FeaturesTab::Activity, "icons/clock.svg", "Activity", act_sub),
    ];

    vstack(20.0)
        .id("features-page-root")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .pt(px(28.0))
        .pb(px(24.0))
        .child(bold_txt(24.0, theme.ink, "Features"))
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .gap(px(28.0))
                .child(
                    vstack(6.0).w(px(236.0)).flex_shrink_0().children(nav_items.into_iter().map(|(tab, ico, title, sub)| {
                        subnav_item(
                            SharedString::from(format!("feat-nav-{title}")),
                            ico,
                            title,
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
                            FeaturesTab::Windows => render_windows_pane(snap, ui.canvas_drag.as_ref(), ui.monitor_menu_open, ui.confirm_reset_windows, ui.small, ui.window_width, theme, cx).into_any_element(),
                            FeaturesTab::Hotkeys => render_hotkeys_pane(snap, ui.hotkey_capture.as_ref(), ui.pad_capture_peak, ui.is_playstation, theme, cx).into_any_element(),
                            FeaturesTab::Recovery => render_recovery_pane(snap, theme, cx).into_any_element(),
                            FeaturesTab::Backups => render_backups_pane(snap, ui.backup_confirm_id.as_deref(), theme, cx).into_any_element(),
                            FeaturesTab::Clients => render_clients_pane(snap, theme, cx).into_any_element(),
                            FeaturesTab::Activity => render_activity_pane(snap, theme, cx).into_any_element(),
                        }),
                ),
        )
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

#[allow(clippy::too_many_arguments)]
fn render_windows_pane(
    snap: &AppSnapshot,
    active_drag: Option<&CanvasDrag>,
    monitor_menu_open: bool,
    confirm_reset_windows: bool,
    small: bool,
    window_width: f32,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let presets = [
        ("grid", "Grid", "icons/grid.svg"),
        ("main_large", "Main large", "icons/window.svg"),
        ("fullscreen", "Full screen", "icons/monitor.svg"),
    ];
    let cur_preset = snap.settings.layout_preset.as_str();
    let selected_mon = snap.settings.layout_monitor;

    // Scale monitor bounding box to the current pane width so narrow tiled columns do not clip.
    let min_x = snap.monitors.iter().map(|m| m.x).min().unwrap_or(0);
    let min_y = snap.monitors.iter().map(|m| m.y).min().unwrap_or(0);
    let max_x = snap
        .monitors
        .iter()
        .map(|m| m.x + m.width)
        .max()
        .unwrap_or(1920);
    let max_y = snap
        .monitors
        .iter()
        .map(|m| m.y + m.height)
        .max()
        .unwrap_or(1080);
    let span_w = (max_x - min_x).max(1) as f32;
    let span_h = (max_y - min_y).max(1) as f32;
    let rail_w = if small { 300.0_f32 } else { 356.0_f32 };
    let pad_x = if small { 64.0_f32 } else { 80.0_f32 };
    let subnav_w = 236.0_f32 + 28.0_f32 + 12.0_f32;
    let canvas_w = (window_width - rail_w - pad_x - subnav_w)
        .floor()
        .clamp(360.0, 620.0);
    let canvas_h = if canvas_w < 500.0 { 220.0_f32 } else { 260.0_f32 };
    let pad = 16.0_f32;
    let scale = ((canvas_w - pad * 2.0) / span_w).min((canvas_h - pad * 2.0) / span_h);
    let ox = (canvas_w - span_w * scale) * 0.5;
    let oy = (canvas_h - span_h * scale) * 0.5;

    let preview_rects = compute_multi_monitor_layout_rects(
        cur_preset,
        snap.accounts.len(),
        &snap.monitors,
        selected_mon,
    );

    // Render the actively dragged or selected box last so it stays on top.
    let mut render_order: Vec<usize> = (0..snap.accounts.len()).collect();
    let top_idx = active_drag
        .map(|d| d.account_idx)
        .unwrap_or(snap.selected_account);
    if let Some(pos) = render_order.iter().position(|&idx| idx == top_idx) {
        let idx = render_order.remove(pos);
        render_order.push(idx);
    }

    let remembered: Vec<_> = snap
        .accounts
        .iter()
        .filter(|a| a.window_pos.is_some())
        .collect();

    let arrange_label: SharedString = if snap.running_count > 0 {
        format!("Arrange {}", snap.running_count).into()
    } else {
        "Arrange all".into()
    };

    let monitor_btn_label = match selected_mon.and_then(|i| snap.monitors.get(i)) {
        Some(m) => match m.output_name.as_deref() {
            Some(out) => format!("Display {} · {out}", m.index + 1),
            None => format!("Display {}", m.index + 1),
        },
        None => "All monitors".into(),
    };

    let display_meta: Option<String> = snap.linux_compositor.map(|comp| {
        let count = snap.monitors.len();
        format!(
            "{} · {} display{}",
            comp.label(),
            count,
            if count == 1 { "" } else { "s" }
        )
    });

    let drag_hud: Option<String> = active_drag.and_then(|d| {
        let acc = snap.accounts.get(d.account_idx)?;
        let (dx, dy, dw, dh) = d.live_rect;
        let target_mon = monitor_for_point(&snap.monitors, dx + dw / 2, dy + dh / 2);
        let (pw, ph) = target_mon
            .map(|m| m.scale_to_physical(dw, dh))
            .unwrap_or((dw.max(1) as u32, dh.max(1) as u32));
        let mon_tag = target_mon
            .map(|m| match m.output_name.as_deref() {
                Some(out) => format!("Display {} ({out})", m.index + 1),
                None => format!("Display {}", m.index + 1),
            })
            .unwrap_or_else(|| "Desktop".into());
        let snap_tag = if d.snap_free_alt {
            "Free (Alt)"
        } else if d.snap_guides.0.is_some() || d.snap_guides.1.is_some() {
            "Snapped"
        } else {
            "Drag"
        };
        Some(format!(
            "{}  ·  {pw}×{ph}  ·  {mon_tag}  ·  {snap_tag}",
            acc.display_name
        ))
    });

    vstack(18.0)
        .relative()
        .child(
            hbetween(12.0)
                .w(px(canvas_w))
                .child(pane_title("Windows", theme))
                .child(
                    hstack(8.0)
                        .when_some(display_meta, |row, meta| row.child(mono_txt(11.5, theme.faint, meta)))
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
                            hbetween(8.0)
                                .id("layout-monitor-picker")
                                .min_w(px(176.0))
                                .px(px(12.0))
                                .py(px(7.0))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(if monitor_menu_open { theme.ice } else { theme.line })
                                .bg(if monitor_menu_open { theme.fill2 } else { theme.field })
                                .text_size(px(12.5))
                                .text_color(theme.ink)
                                .hover(|s| s.bg(theme.fill))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.monitor_menu_open = !this.monitor_menu_open;
                                    cx.notify();
                                }))
                                .child(monitor_btn_label)
                                .child(icon("icons/chevron-down.svg", 13.0, 13.0, theme.sub)),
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
                        let (sw, sh) = match acc.window_size {
                            Some(sz) => sz,
                            None => {
                                let (rw, rh) = acc.resolution;
                                if let Some(m) = monitor_for_point(&snap.monitors, px_x + 64, px_y + 64) {
                                    let (lw, lh) = m.physical_to_logical(rw, rh);
                                    (lw.min(m.width as u32), lh.min(m.height as u32))
                                } else {
                                    (rw, rh)
                                }
                            }
                        };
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
                    let control_mode = snap
                        .linux_compositor
                        .map(LinuxCompositor::window_control_mode)
                        .unwrap_or(WindowControlMode::DirectWin32);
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
                                    // Ignore initial synthetic (0, 0) XWayland position before the
                                    // compositor's first geometry query populates `window_rect`.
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
                            .when(can_move_window, |s| {
                                s.on_mouse_down(MouseButton::Left, make_canvas_drag_listener(i, rect, scale, DragMode::Move, cx))
                            })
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
                                    .when(is_unsynced, |r| {
                                        r.child(div().w(px(6.0)).h(px(6.0)).rounded(px(3.0)).flex_shrink_0().bg(theme.warn))
                                    }),
                            )
                            .child(
                                hstack(5.0)
                                    .child(mono_txt(9.5, if is_dragging { theme.ice_hi } else { theme.sub }, format!("{disp_w} × {disp_h}")))
                                    .when(is_unsynced && w >= 115.0, |r| r.child(txt(9.5, theme.warn, "unsynced"))),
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
                    el.child(
                        mono_txt(10.5, theme.ice_hi, text)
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
                    WindowControlMode::CompositorIpc(comp) => format!("Drag a window onto any monitor to move it, or drag an edge to float & resize. Alt turns snapping off. Uses native {} placement.", comp.label()),
                    WindowControlMode::WaylandSizeOnly => format!("Drag an edge to resize. {} restricts apps from moving windows across monitors — drag the game window directly to place it.", snap.linux_compositor.map(LinuxCompositor::label).unwrap_or("Wayland")),
                    WindowControlMode::DirectWin32 => "Drag a window to move it, an edge to resize it. Alt turns snapping off. The arrow keys move it one pixel.".into(),
                },
            )
            .w(px(canvas_w)),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-remember-win", "Remember each game window", "", snap.settings.remember_windows, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRememberWindows, cx))))
                .child(flat_toggle_row("feat-restore-launch", "Put windows back at launch", "Per account, and per character slot with automatic login.", snap.settings.restore_windows_on_launch, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRestoreWindowsOnLaunch, cx))))
                .child(flat_toggle_row("feat-restore-size", "Start at the saved size", "", snap.settings.restore_window_size, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRestoreWindowSize, cx)))),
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
                            .child(bold_txt(12.5, theme.sub, "Remembered windows"))
                            .child(
                                hstack(10.0)
                                    .when(snap.can_undo_layout && !confirm_reset_windows, |row| {
                                        row.child(bold_txt(12.0, theme.ice, "Undo layout").id("windows-undo-layout").hover(|s| s.text_color(theme.ice_hi)).cursor_pointer().on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RestorePreviousLayout, cx))))
                                    })
                                    .when(!confirm_reset_windows, |row| {
                                        row.child(bold_txt(12.0, theme.sub, "Reset all").id("windows-reset-all").hover(|s| s.text_color(theme.danger)).cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                            this.confirm_reset_windows = true;
                                            cx.notify();
                                        })))
                                    })
                                    .when(confirm_reset_windows, |row| {
                                        row.child(txt(12.0, theme.danger, "Reset all saved positions?"))
                                            .child(danger_btn("windows-reset-confirm", "Reset", theme, cx.listener(|this, _, _, cx| {
                                                this.confirm_reset_windows = false;
                                                this.dispatch(EngineAction::ResetAllWindowLayouts, cx);
                                            })))
                                            .child(action_btn("windows-reset-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                                this.confirm_reset_windows = false;
                                                cx.notify();
                                            })))
                                    }),
                            ),
                    )
                    .children(remembered.into_iter().map(|acc| {
                        let idx = acc.index;
                        let (x, y) = acc.window_pos.unwrap_or((0, 0));
                        let (rw, rh) = acc.window_size.unwrap_or(acc.resolution);
                        let (center_dx, center_dy) = if acc.window_size.is_some() {
                            ((rw as i32) / 2, (rh as i32) / 2)
                        } else if let Some(m0) = monitor_for_point(&snap.monitors, x + 64, y + 64) {
                            let (lw, lh) = m0.physical_to_logical(rw, rh);
                            ((lw as i32) / 2, (lh as i32) / 2)
                        } else {
                            ((rw as i32) / 2, (rh as i32) / 2)
                        };
                        let mon = monitor_for_point(&snap.monitors, x + center_dx, y + center_dy);
                        let (disp_w, disp_h) = if acc.window_size.is_some() {
                            mon.map(|m| m.scale_to_physical(rw as i32, rh as i32)).unwrap_or((rw, rh))
                        } else {
                            (rw, rh)
                        };
                        let mon_badge = mon
                            .map(|m| match m.output_name.as_deref() {
                                Some(out) => format!("DISPLAY{} · {out}", m.index + 1),
                                None => format!("DISPLAY{}", m.index + 1),
                            })
                            .unwrap_or_else(|| "DESKTOP".into());
                        let title = match acc.auto_login_slot {
                            Some(slot) => format!("{} · slot {slot}", acc.display_name),
                            None => acc.display_name.clone(),
                        };
                        hstack(16.0)
                            .py(px(11.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .child(txt(13.5, theme.ink, title).w(px(210.0)).overflow_hidden().font_weight(FontWeight::MEDIUM))
                            .child(mono_txt(12.5, theme.sub, format!("{disp_w} × {disp_h}")).w(px(120.0)))
                            .child(mono_txt(12.0, theme.faint, mon_badge).flex_1())
                            .child(action_btn(SharedString::from(format!("forget-win-{idx}")), "Forget", false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::ForgetAccountWindow(idx), cx);
                            })))
                    })),
            )
        })
        .when(monitor_menu_open, |el| {
            let mon_count = snap.monitors.len();
            el.child(
                vstack(2.0)
                    .id("layout-monitor-dropdown")
                    .absolute()
                    .top(px(86.0))
                    .left(px((canvas_w - 316.0).max(0.0)))
                    .w(px(316.0))
                    .p(px(6.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.line)
                    .bg(theme.rail)
                    .shadow_lg()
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
                            .child(bold_txt(13.0, if selected_mon.is_none() { theme.ice_hi } else { theme.ink }, "All monitors"))
                            .child(mono_txt(11.0, theme.faint, format!("{mon_count} attached"))),
                    )
                    .children(snap.monitors.iter().map(|m| {
                        let idx = m.index;
                        let active = selected_mon == Some(idx);
                        let out_part = m.output_name.as_deref().map(|o| format!(" ({o})")).unwrap_or_default();
                        let (pw, ph) = m.physical_size();
                        let scale_part = if m.scale_percent != 100 { format!(" ({}%)", m.scale_percent) } else { String::new() };
                        let suffix = if m.primary { " · primary" } else { "" };
                        let label = format!("Display {}{out_part} · {pw}×{ph}{scale_part}{suffix}", idx + 1);
                        hbetween(8.0)
                            .id(SharedString::from(format!("mon-pick-{idx}")))
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(px(7.0))
                            .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                            .hover(|s| s.bg(theme.fill2))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.monitor_menu_open = false;
                                this.dispatch(EngineAction::SetLayoutMonitor(Some(idx)), cx);
                            }))
                            .child(txt(12.5, if active { theme.ice_hi } else { theme.ink2 }, label).font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }))
                            .when(active, |r| r.child(txt(12.0, theme.ice, "✓")))
                    })),
            )
        })
}

fn render_hotkeys_pane(
    snap: &AppSnapshot,
    capture: Option<&CaptureTarget>,
    pad_capture_peak: u32,
    is_playstation: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let on = snap.settings.global_hotkeys;
    let global_rows: [(&'static str, HotkeyAction); 4] = [
        ("Next window", HotkeyAction::CycleNext),
        ("Previous window", HotkeyAction::CyclePrev),
        ("Toggle Zero-GPU / Full", HotkeyAction::ToggleEco),
        ("Auto-tile running windows", HotkeyAction::AutoTile),
    ];

    let mut global_els: Vec<AnyElement> = Vec::with_capacity(global_rows.len());
    for (i, (label, act)) in global_rows.into_iter().enumerate() {
        global_els.push(
            render_hotkey_row(
                &format!("hk-glob-{i}"),
                label,
                act,
                snap,
                capture,
                pad_capture_peak,
                is_playstation,
                theme,
                cx,
            )
            .into_any_element(),
        );
    }

    let mut account_els: Vec<AnyElement> = Vec::with_capacity(snap.accounts.len());
    for acc in &snap.accounts {
        account_els.push(
            render_hotkey_row(
                &format!("hk-acc-{}", acc.id),
                &acc.display_name,
                HotkeyAction::FocusAccount(acc.id.clone()),
                snap,
                capture,
                pad_capture_peak,
                is_playstation,
                theme,
                cx,
            )
            .into_any_element(),
        );
    }

    let swap_presets: [(&'static str, u32, u32); 3] = if is_playstation {
        [
            ("L1 + D-Pad", PAD_LB | PAD_DPAD_RIGHT, PAD_LB | PAD_DPAD_LEFT),
            ("L2 + L1/R1", PAD_LT | PAD_RB, PAD_LT | PAD_LB),
            (
                "Create + D-Pad",
                PAD_BACK | PAD_DPAD_RIGHT,
                PAD_BACK | PAD_DPAD_LEFT,
            ),
        ]
    } else {
        [
            ("LB + D-Pad", PAD_LB | PAD_DPAD_RIGHT, PAD_LB | PAD_DPAD_LEFT),
            ("LT + LB/RB", PAD_LT | PAD_RB, PAD_LT | PAD_LB),
            (
                "View + D-Pad",
                PAD_BACK | PAD_DPAD_RIGHT,
                PAD_BACK | PAD_DPAD_LEFT,
            ),
        ]
    };
    let cur_pad_next = snap.settings.hotkeys.pad_cycle_next.as_ref().map(|b| b.mask);
    let cur_pad_prev = snap.settings.hotkeys.pad_cycle_prev.as_ref().map(|b| b.mask);
    let any_pad_swap = cur_pad_next.is_some() || cur_pad_prev.is_some();

    let conflict_count = snap
        .hotkey_statuses
        .values()
        .filter(|&&s| s == BindingStatus::Conflict)
        .count();

    vstack(18.0)
        .child(
            hbetween(12.0)
                .child(
                    hstack(10.0)
                        .child(pane_title("Hotkeys", theme))
                        .when(conflict_count > 0, |row| {
                            row.child(
                                hstack(5.0)
                                    .px(px(8.0))
                                    .py(px(2.5))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(theme.warn.opacity(0.45))
                                    .bg(theme.warn.opacity(0.14))
                                    .child(icon("icons/alert.svg", 12.0, 12.0, theme.warn))
                                    .child(
                                        mono_txt(11.0, theme.warn, if conflict_count == 1 { "1 conflict".to_string() } else { format!("{conflict_count} conflicts") })
                                            .font_weight(FontWeight::SEMIBOLD),
                                    ),
                            )
                        }),
                )
                .child(
                    hstack(8.0)
                        .id("feat-global-hotkeys")
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleGlobalHotkeys, cx)))
                        .child(txt(12.5, theme.sub, if on { "Active" } else { "Paused" }))
                        .child(toggle_switch(on, theme)),
                ),
        )
        .child(
            vstack(0.0)
                .child(hotkey_table_header("Switch windows", theme))
                .child(div().mt(px(8.0)).h(px(1.0)).w_full().bg(theme.hairline))
                .children(global_els)
                .child(
                    txt(
                        12.0,
                        theme.faint,
                        if cfg!(target_os = "windows") {
                            "Click a hotkey, then press keys or controller buttons (multi-button chords & Guide/PS supported). Esc cancels; Backspace clears."
                        } else {
                            "Click a controller slot, then press controller buttons (multi-button chords & Guide/PS supported via Linux evdev; global keyboard hotkeys require Windows). Esc cancels; Backspace clears."
                        },
                    )
                    .pt(px(12.0)),
                )
                .child(
                    hstack(8.0)
                        .pt(px(12.0))
                        .flex_wrap()
                        .child(bold_txt(11.5, theme.sub, "Controller swap preset:"))
                        .children(swap_presets.into_iter().enumerate().map(|(pi, (label, next_mask, prev_mask))| {
                            let active = cur_pad_next == Some(next_mask) && cur_pad_prev == Some(prev_mask);
                            bold_txt(11.5, if active { theme.ice_hi } else { theme.ink2 }, label)
                                .id(SharedString::from(format!("hk-pad-preset-{pi}")))
                                .px(px(10.0))
                                .py(px(4.5))
                                .rounded(px(999.0))
                                .border_1()
                                .border_color(if active { theme.ice } else { theme.line })
                                .bg(if active { theme.badge } else { theme.fill })
                                .hover(|s| s.border_color(theme.ice).text_color(theme.ink))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.dispatch(EngineAction::SetPadSwapBindings { next: Some(PadBinding::new(next_mask)), prev: Some(PadBinding::new(prev_mask)) }, cx);
                                }))
                        }))
                        .when(any_pad_swap, |row| {
                            row.child(
                                txt(11.5, theme.sub, "Clear")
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
                .child(txt(11.5, theme.faint, "Hold the modifier and tap repeatedly to cycle boxes. Consumed controller buttons are suppressed in-game until released.").pt(px(5.0))),
        )
        .child(
            vstack(0.0)
                .pt(px(6.0))
                .child(hotkey_table_header("Per account", theme))
                .child(div().mt(px(8.0)).h(px(1.0)).w_full().bg(theme.hairline))
                .children(account_els),
        )
}

fn hotkey_table_header(section: &'static str, theme: SkylineTheme) -> Div {
    div()
        .flex()
        .items_end()
        .gap(px(12.0))
        .child(bold_txt(12.5, theme.sub, section).flex_1())
        .when(cfg!(target_os = "windows"), |row| {
            row.child(txt(12.0, theme.faint, "Keyboard").w(px(164.0)))
        })
        .child(txt(12.0, theme.faint, if cfg!(target_os = "windows") { "Controller" } else { "Controller (evdev)" }).w(px(164.0)))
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
    hbetween(6.0)
        .id(id)
        .w(px(164.0))
        .h(px(32.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(if recording { theme.ice } else if conflict { theme.warn } else { theme.line })
        .bg(if recording { theme.fill2 } else { theme.field })
        .cursor_pointer()
        .on_click(on_click)
        .child(mono_txt(12.0, if recording { theme.ice_hi } else if is_unset { theme.faint } else { theme.ink }, display_text))
        .when(recording, |el| {
            el.child(mono_txt(10.0, theme.sub, "Esc").px(px(4.0)).py(px(1.0)).rounded(px(4.0)).border_1().border_color(theme.line))
        })
}

#[allow(clippy::too_many_arguments)]
fn render_hotkey_row(
    id_prefix: &str,
    label: &str,
    action: HotkeyAction,
    snap: &AppSnapshot,
    capture: Option<&CaptureTarget>,
    pad_capture_peak: u32,
    is_playstation: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let kb_rec = capture == Some(&CaptureTarget::Keyboard(action.clone()));
    let pad_rec = capture == Some(&CaptureTarget::Controller(action.clone()));
    let kb_raw = snap.settings.hotkeys.key_for(&action).map(|b| b.label.clone());
    let pad_raw = snap.settings.hotkeys.pad_for(&action).map(|b| format_pad_mask_for_family(b.mask, is_playstation));
    let status = snap.hotkey_statuses.get(&action).copied().unwrap_or(BindingStatus::Unset);
    let conflict = status == BindingStatus::Conflict;
    let (act_kb, act_pad) = (action.clone(), action);

    let kb_text = if kb_rec { "Press a key...".into() } else { kb_raw.clone().unwrap_or_else(|| "Not set".into()) };
    let pad_text = if pad_rec {
        if pad_capture_peak != 0 { format!("{}...", format_pad_mask_for_family(pad_capture_peak, is_playstation)) } else { "Press button...".into() }
    } else {
        pad_raw.clone().unwrap_or_else(|| "Not set".into())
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
                            this.hotkey_capture = Some(CaptureTarget::Keyboard(act_kb.clone()));
                            cx.notify();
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
                        this.hotkey_capture = Some(CaptureTarget::Controller(act_pad.clone()));
                        cx.notify();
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
        .when(show_conflict, |el| el.child(txt(11.5, theme.warn, "Another program already uses this hotkey.")))
}

fn render_recovery_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    vstack(18.0)
        .child(pane_title("Crash recovery", theme))
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-offer-relaunch", "Offer Relaunch after a crash or disconnect", "Shown above the play bar.", snap.settings.offer_relaunch, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleOfferRelaunch, cx))))
                .child(flat_toggle_row("feat-auto-relaunch", "Relaunch automatically", "Up to 3 tries in 30 minutes. Never during maintenance.", snap.settings.auto_relaunch_crashes, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleAutoRelaunchCrashes, cx)))),
        )
        .child(
            vstack(8.0)
                .pt(px(4.0))
                .child(bold_txt(12.5, theme.sub, "Waiting"))
                .child(if snap.crashed.is_empty() {
                    txt(13.0, theme.faint, "No crashed or disconnected accounts waiting.").py(px(10.0)).into_any_element()
                } else {
                    vstack(0.0)
                        .children(snap.crashed.iter().map(|c| {
                            let (id_re, id_cancel, id_dis) = (c.account_id.clone(), c.account_id.clone(), c.account_id.clone());
                            let safe_name = if snap.settings.privacy_mode {
                                snap.accounts
                                    .iter()
                                    .find(|a| a.id == c.account_id)
                                    .map(|a| a.display_name.clone())
                                    .unwrap_or_else(|| "Account".into())
                            } else {
                                sanitize_ui_text(&c.display_name, 64, false)
                            };
                            let headline = match c.relaunch_in_secs {
                                Some(secs) => format!("{safe_name} crashed · relaunching in {secs}s…"),
                                None => format!("{safe_name} crashed."),
                            };
                            let safe_reason = redact_sensitive_text(&c.reason, snap);
                            hbetween(12.0)
                                .py(px(12.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    hstack(10.0)
                                        .child(div().w(px(7.0)).h(px(7.0)).flex_shrink_0().rounded(px(4.0)).bg(theme.warn))
                                        .child(
                                            vstack(2.0)
                                                .child(txt(13.5, theme.ink, headline).font_weight(FontWeight::MEDIUM))
                                                .child(txt(11.5, theme.faint, safe_reason)),
                                        ),
                                )
                                .child(
                                    hstack(8.0)
                                        .when(c.relaunch_in_secs.is_some(), |r| {
                                            r.child(action_btn(SharedString::from(format!("cancel-relaunch-{}", c.account_id)), "Cancel", false, theme, cx.listener(move |this, _, _, cx| {
                                                this.dispatch(EngineAction::CancelScheduledRelaunch(id_cancel.clone()), cx);
                                            })))
                                        })
                                        .child(action_btn(SharedString::from(format!("relaunch-{}", c.account_id)), if c.relaunch_in_secs.is_some() { "Relaunch now" } else { "▶ Relaunch" }, c.relaunch_in_secs.is_none(), theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::RelaunchCrashed(id_re.clone()), cx);
                                        })))
                                        .child(action_btn(SharedString::from(format!("dismiss-{}", c.account_id)), "Dismiss", false, theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::DismissCrash(id_dis.clone()), cx);
                                        }))),
                                )
                        }))
                        .into_any_element()
                }),
        )
}

fn render_backups_pane(
    snap: &AppSnapshot,
    confirm_restore_id: Option<&str>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    vstack(16.0)
        .child(pane_title("Backups", theme))
        .child(
            hstack(0.0)
                .child(
                    hstack(7.0)
                        .id("feat-backup-now")
                        .px(px(14.0))
                        .py(px(8.0))
                        .rounded(px(8.0))
                        .bg(theme.ice)
                        .hover(|s| s.bg(theme.ice_hi))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.backup_confirm_id = None;
                            this.dispatch(EngineAction::CreateBackupNow, cx);
                        }))
                        .child(icon("icons/download.svg", 13.0, 13.0, theme.ice_ink))
                        .child(bold_txt(13.0, theme.ice_ink, "Back up now")),
                )
                .when(!snap.accounts.is_empty(), |row| {
                    let sel = snap.selected_account;
                    row.gap(px(10.0)).child(action_btn("feat-save-game-settings", "Snapshot graphics settings", false, theme, cx.listener(move |this, _, _, cx| {
                        this.dispatch(EngineAction::SaveGameSettingsBackup(sel), cx);
                    })))
                }),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-backup-before-upd", "Back up before Update and Repair", "", snap.settings.backup_before_update, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleBackupBeforeUpdate, cx))))
                .child(
                    hbetween(12.0)
                        .py(px(14.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(txt(14.0, theme.ink, "Keep").font_weight(FontWeight::MEDIUM))
                        .child(
                            hbetween(8.0)
                                .id("feat-backup-keep")
                                .w(px(164.0))
                                .h(px(36.0))
                                .px(px(12.0))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(theme.line)
                                .bg(theme.field)
                                .hover(|s| s.bg(theme.fill))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CycleBackupKeepCount, cx)))
                                .child(txt(13.0, theme.ink, format!("{} backups", snap.settings.backup_keep_count)))
                                .child(icon("icons/chevron-down.svg", 13.0, 13.0, theme.sub)),
                        ),
                ),
        )
        .child(
            vstack(0.0)
                .pt(px(4.0))
                .child(bold_txt(12.5, theme.sub, "Saved backups").pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(if snap.backups.is_empty() {
                    txt(13.0, theme.faint, "No backups created yet.").py(px(14.0)).into_any_element()
                } else {
                    vstack(0.0)
                        .children(snap.backups.iter().map(|b| {
                            let (id_open, id_go) = (b.id.clone(), b.id.clone());
                            let confirming = confirm_restore_id == Some(b.id.as_str());
                            vstack(10.0)
                                .py(px(13.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    hbetween(12.0)
                                        .child(
                                            vstack(2.0)
                                                .child(mono_txt(13.5, theme.ink, b.timestamp.clone()).font_weight(FontWeight::SEMIBOLD))
                                                .child(txt(12.0, theme.sub, format!("{} · FFXI · {} file(s) · {}", b.kind, b.file_count, b.size_label()))),
                                        )
                                        .when(!confirming, |r| {
                                            r.child(action_btn(SharedString::from(format!("restore-ask-{}", b.id)), "Restore files", false, theme, cx.listener(move |this, _, _, cx| {
                                                this.backup_confirm_id = Some(id_open.clone());
                                                cx.notify();
                                            })))
                                        }),
                                )
                                .when(confirming, |r| {
                                    r.child(
                                        hbetween(12.0)
                                            .child(txt(12.5, theme.sub, "Replace the current files with this backup? They are backed up first."))
                                            .child(
                                                hstack(8.0)
                                                    .child(action_btn(SharedString::from(format!("restore-cancel-{}", b.id)), "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                                        this.backup_confirm_id = None;
                                                        cx.notify();
                                                    })))
                                                    .child(
                                                        bold_txt(12.5, theme.danger, "Restore files")
                                                            .id(SharedString::from(format!("restore-confirm-{}", b.id)))
                                                            .px(px(12.0))
                                                            .py(px(6.0))
                                                            .rounded(px(8.0))
                                                            .border_1()
                                                            .border_color(theme.danger)
                                                            .bg(theme.danger.opacity(0.14))
                                                            .hover(|s| s.bg(theme.danger.opacity(0.24)))
                                                            .cursor_pointer()
                                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                                this.backup_confirm_id = None;
                                                                this.dispatch(EngineAction::RestoreBackup(id_go.clone()), cx);
                                                            })),
                                                    ),
                                            ),
                                    )
                                })
                        }))
                        .into_any_element()
                }),
        )
        .when(!snap.game_settings_backups.is_empty(), |el| {
            let sel = snap.selected_account;
            el.child(
                vstack(0.0)
                    .pt(px(8.0))
                    .child(bold_txt(12.5, theme.sub, "Graphics & sound snapshots").pb(px(8.0)).border_b_1().border_color(theme.hairline))
                    .children(snap.game_settings_backups.iter().take(6).map(|gs| {
                        let bid = gs.id.clone();
                        let acc_label = snap
                            .accounts
                            .iter()
                            .find(|a| a.id == gs.account_id)
                            .map(|a| a.display_name.clone())
                            .unwrap_or_else(|| {
                                if snap.settings.privacy_mode {
                                    "Account".into()
                                } else {
                                    sanitize_ui_text(&gs.account_id, 64, false)
                                }
                            });
                        hbetween(12.0)
                            .py(px(10.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .child(
                                vstack(2.0)
                                    .child(txt(13.0, theme.ink, format!("{} · {} keys", gs.timestamp, gs.dwords.len())))
                                    .child(txt(11.5, theme.faint, format!("Account: {acc_label}"))),
                            )
                            .child(action_btn(SharedString::from(format!("gs-restore-{}", gs.id)), "Apply to selected", false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::RestoreGameSettingsBackup { account_idx: sel, backup_id: bid.clone() }, cx);
                            })))
                    })),
            )
        })
}

fn render_clients_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    let windower_open = snap
        .tool_install_job
        .as_ref()
        .is_some_and(|j| j.active && j.tool_name == "Windower 4");
    vstack(18.0)
        .child(
            hbetween(12.0)
                .child(pane_title("Clients", theme))
                .when(snap.windower_exe_available, |row| {
                    let needs_dotnet = cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready;
                    row.child(action_btn(
                        "feat-open-windower",
                        if windower_open { "Windower running…" } else if needs_dotnet { "Install .NET 4.8" } else { "Open Windower 4" },
                        needs_dotnet && !windower_open,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            if windower_open {
                                return;
                            }
                            if needs_dotnet {
                                this.page = crate::Page::Settings;
                                this.settings_tab = crate::settings_page::SettingsTab::System;
                                cx.notify();
                            } else {
                                this.dispatch(EngineAction::RunWindowerSetup, cx);
                            }
                        }),
                    ))
                }),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-mute-bg-all", "Mute background boxes", "Applies at the next launch.", snap.settings.mute_bg_boxes, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleMuteBgBoxes, cx))))
                .child(
                    hbetween(12.0)
                        .py(px(13.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            vstack(2.0)
                                .child(txt(13.5, theme.ink, "Atomic Config Guard").font_weight(FontWeight::MEDIUM))
                                .child(txt(12.0, theme.sub, "Zero-stagger simultaneous multi-launch with serialized Windower & Ashita writes.")),
                        )
                        .child(mono_txt(11.0, theme.ok, "Active").px(px(8.0)).py(px(3.0)).rounded(px(6.0)).bg(theme.ok.opacity(0.16)).font_weight(FontWeight::SEMIBOLD)),
                ),
        )
        .child(bold_txt(12.5, theme.sub, "Per account"))
        .child(
            vstack(12.0).children(snap.accounts.iter().map(|acc| {
                let idx = acc.index;
                let modes = [
                    ("Full", EcoMode::Full, matches!(acc.eco, EcoMode::Full)),
                    ("Eco 15", EcoMode::default_eco(), matches!(acc.eco, EcoMode::EcoFps { .. })),
                    ("Zero-GPU", EcoMode::default_zero_gpu(), matches!(acc.eco, EcoMode::ZeroGpu { .. })),
                    ("Ghost", EcoMode::default_ghost(), matches!(acc.eco, EcoMode::Ghost { .. })),
                ];
                let hook_detail = match (&acc.windower_profile, &acc.ashita_ini) {
                    (Some(p), _) => format!("{} · {p}", acc.hook.label()),
                    (_, Some(ini)) => format!("{} · {ini}", acc.hook.label()),
                    _ => format!("{} · default profile", acc.hook.label()),
                };
                let hook_warning: Option<String> = match acc.hook {
                    HookLayer::Windower4 => if !snap.windower_detected {
                        Some("Windower 4 not found on disk".into())
                    } else if let Some(ref prof) = acc.windower_profile
                        && !snap.windower_profiles.is_empty()
                        && !snap.windower_profiles.iter().any(|p| p.eq_ignore_ascii_case(prof))
                    {
                        Some(format!("Windower profile '{prof}' missing"))
                    } else { None },
                    HookLayer::Ashita4 => if !snap.ashita_detected {
                        Some("Ashita v4 not found on disk".into())
                    } else if let Some(ref ini) = acc.ashita_ini
                        && !snap.ashita_inis.is_empty()
                        && !snap.ashita_inis.iter().any(|a| a.eq_ignore_ascii_case(ini))
                    {
                        Some(format!("Ashita boot file '{ini}' missing"))
                    } else { None },
                    HookLayer::Vanilla => None,
                };
                card(16.0, 12.0, theme)
                    .border_color(if hook_warning.is_some() { theme.warn.opacity(0.45) } else { theme.hairline })
                    .child(bold_txt(14.5, theme.ink, acc.display_name.clone()))
                    .child(
                        hstack(0.0)
                            .h(px(34.0))
                            .p(px(3.0))
                            .rounded(px(8.0))
                            .bg(theme.field)
                            .border_1()
                            .border_color(theme.hairline)
                            .children(modes.into_iter().enumerate().map(|(mi, (label, mode, active))| {
                                bold_txt(12.0, if active { theme.ink } else { theme.sub }, label)
                                    .id(SharedString::from(format!("client-eco-{idx}-{mi}")))
                                    .flex_1()
                                    .h_full()
                                    .rounded(px(6.0))
                                    .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(|s| s.text_color(theme.ink))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::SetAccountEco { idx, mode }, cx)))
                            })),
                    )
                    .child(
                        hstack(16.0)
                            .flex_wrap()
                            .child(mini_check(SharedString::from(format!("client-mute-{idx}")), "Mute in background", acc.mute_in_background, theme, cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountMuteBg(idx), cx))))
                            .child(mini_check(SharedString::from(format!("client-pad-{idx}")), "Block unfocused pad", acc.block_unfocused_pad, theme, cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountPadBlock(idx), cx))))
                            .child(mini_check(SharedString::from(format!("client-idle-{idx}")), "Anti-IDLE guard", acc.prevent_idle_priority, theme, cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountIdleGuard(idx), cx)))),
                    )
                    .child(
                        hbetween(12.0)
                            .pt(px(10.0))
                            .border_t_1()
                            .border_color(theme.hairline)
                            .child(if let Some(warn_msg) = hook_warning {
                                hstack(6.0).child(icon("icons/alert.svg", 13.0, 13.0, theme.warn)).child(txt(12.0, theme.warn, warn_msg).font_weight(FontWeight::MEDIUM)).into_any_element()
                            } else {
                                txt(12.0, theme.sub, hook_detail).into_any_element()
                            })
                            .child(action_btn(SharedString::from(format!("client-edit-{idx}")), "Edit account", false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::SelectAccount(idx), cx);
                                this.open_selected_sheet(cx);
                            }))),
                    )
            })),
        )
}

fn render_activity_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    let (dot_color, text_color) = match snap.discord_status {
        DiscordStatus::Connected => (theme.ok, theme.ok),
        DiscordStatus::Waiting => (theme.warn, theme.sub),
        DiscordStatus::Disabled => (theme.faint, theme.faint),
    };
    vstack(22.0)
        .child(pane_title("Activity", theme))
        .child(
            vstack(0.0)
                .child(bold_txt(12.5, theme.sub, "Discord").pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(flat_toggle_row(
                    "feat-act-discord",
                    "Show play status in Discord",
                    if snap.settings.discord_rpc && snap.settings.privacy_mode {
                        "Privacy mode hides character & account names."
                    } else {
                        "Publishes active session count over native Discord IPC."
                    },
                    snap.settings.discord_rpc,
                    false,
                    theme,
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleDiscordRpc, cx)),
                ))
                .child(
                    hstack(8.0)
                        .py(px(9.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(dot_color))
                        .child(txt(12.0, text_color, snap.discord_status.label()).font_weight(FontWeight::MEDIUM)),
                ),
        )
        .child(
            vstack(0.0)
                .child(bold_txt(12.5, theme.sub, "Play time").pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(flat_toggle_row("feat-act-playtime", "Record play time", "", snap.settings.record_playtime, false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRecordPlaytime, cx))))
                .children(snap.accounts.iter().map(|acc| {
                    let (hrs, mins) = (acc.playtime_secs / 3600, (acc.playtime_secs % 3600) / 60);
                    let dur = if hrs > 0 { format!("{hrs} hr {mins} min") } else { format!("{mins} min") };
                    let meta = match &acc.last_played {
                        Some(last) => format!("{} session(s) · last {last}", acc.sessions_count),
                        None => format!("{} session(s)", acc.sessions_count),
                    };
                    hbetween(12.0)
                        .py(px(13.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(vstack(2.0).child(txt(14.0, theme.ink, acc.display_name.clone()).font_weight(FontWeight::MEDIUM)).child(txt(12.0, theme.faint, meta)))
                        .child(mono_txt(13.0, theme.ink2, dur))
                })),
        )
}

fn pane_title(title: &'static str, theme: SkylineTheme) -> Div {
    bold_txt(18.0, theme.ink, title)
}

fn mini_check(
    id: impl Into<ElementId>,
    label: &'static str,
    checked: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hstack(7.0)
        .id(id)
        .cursor_pointer()
        .on_click(on_click)
        .child(
            div()
                .w(px(16.0))
                .h(px(16.0))
                .rounded(px(4.0))
                .border_1()
                .border_color(if checked { theme.ice } else { theme.line })
                .bg(if checked { theme.ice } else { theme.field })
                .flex()
                .items_center()
                .justify_center()
                .when(checked, |el| el.child(icon("icons/check.svg", 11.0, 11.0, theme.ice_ink))),
        )
        .child(txt(12.5, theme.ink2, label))
}
