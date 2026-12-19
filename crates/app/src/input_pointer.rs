use crate::features_page::DragMode;
use crate::settings_page::StickDragKind;
use crate::widgets::resolve_account_window_logical_size;
use crate::CrystalApp;
use crystal_core::gamepad::{
    PAD_A, PAD_DPAD_DOWN, PAD_DPAD_UP, PAD_LB, PAD_LTHUMB, PAD_RB, PAD_RTHUMB, PAD_X,
};
use crystal_core::{
    compute_multi_monitor_layout_rects, monitor_for_point, snap_resize_edge, snap_window_rect,
    AppSnapshot, EngineAction, LinuxCompositor, WindowControlMode,
};
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrowKeyAction {
    Nudge(i32, i32),
    StepAccount(isize),
}

pub(crate) fn window_control_mode_supports_move(
    linux_compositor: Option<LinuxCompositor>,
) -> bool {
    let mode = linux_compositor
        .map(LinuxCompositor::window_control_mode)
        .unwrap_or(WindowControlMode::DirectWin32);
    mode != WindowControlMode::WaylandSizeOnly
}

pub(crate) fn resolve_arrow_key_action(
    key: &str,
    shift: bool,
    on_windows_tab: bool,
    linux_compositor: Option<LinuxCompositor>,
) -> Option<ArrowKeyAction> {
    if on_windows_tab && window_control_mode_supports_move(linux_compositor) {
        let step = if shift { 10 } else { 1 };
        return match key {
            "left" => Some(ArrowKeyAction::Nudge(-step, 0)),
            "right" => Some(ArrowKeyAction::Nudge(step, 0)),
            "up" => Some(ArrowKeyAction::Nudge(0, -step)),
            "down" => Some(ArrowKeyAction::Nudge(0, step)),
            _ => None,
        };
    }
    match key {
        "up" => Some(ArrowKeyAction::StepAccount(-1)),
        "down" => Some(ArrowKeyAction::StepAccount(1)),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PadNavEvent {
    PrevPage,
    NextPage,
    PrevAccount,
    NextAccount,
    TogglePick,
    PrimaryAction,
}

pub(crate) fn controller_nav_edge(prev_mask: u32, curr_mask: u32) -> Option<PadNavEvent> {
    let pressed = curr_mask & !prev_mask;
    if pressed & PAD_LB != 0 {
        Some(PadNavEvent::PrevPage)
    } else if pressed & PAD_RB != 0 {
        Some(PadNavEvent::NextPage)
    } else if pressed & PAD_DPAD_UP != 0 {
        Some(PadNavEvent::PrevAccount)
    } else if pressed & PAD_DPAD_DOWN != 0 {
        Some(PadNavEvent::NextAccount)
    } else if pressed & PAD_X != 0 {
        Some(PadNavEvent::TogglePick)
    } else if pressed & PAD_A != 0 {
        Some(PadNavEvent::PrimaryAction)
    } else {
        None
    }
}

impl CrystalApp {
    pub(crate) fn apply_controller_nav(&mut self, nav: PadNavEvent, snap: &AppSnapshot) {
        match nav {
            PadNavEvent::PrevPage => {
                self.clear_transient_inputs();
                self.canvas_drag = None;
                self.page = self.page.step(-1);
            }
            PadNavEvent::NextPage => {
                self.clear_transient_inputs();
                self.canvas_drag = None;
                self.page = self.page.step(1);
            }
            PadNavEvent::PrevAccount => self.engine.dispatch(EngineAction::StepSelectedAccount(-1)),
            PadNavEvent::NextAccount => self.engine.dispatch(EngineAction::StepSelectedAccount(1)),
            PadNavEvent::TogglePick => {
                if snap.selected_account < snap.accounts.len() {
                    self.engine
                        .dispatch(EngineAction::ToggleAccountPick(snap.selected_account));
                }
            }
            PadNavEvent::PrimaryAction => {
                if let Some(acc) = snap.accounts.get(snap.selected_account) {
                    let action = if acc.lamp == crystal_core::AccountLamp::Game {
                        EngineAction::FocusAccount(acc.index)
                    } else {
                        EngineAction::LaunchOne(acc.index)
                    };
                    self.engine.dispatch(action);
                }
            }
        }
    }

    pub(crate) fn handle_canvas_mouse_move(
        &mut self,
        ev: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !ev.dragging() {
            let cleared_drag = self.rail_drag.take().is_some();
            let cleared_paint = self.rail_pick_paint.take().is_some();
            if cleared_drag || cleared_paint {
                cx.notify();
            }
        }
        // Interactive 360-degree thumbstick drag inside Settings -> Controller bench
        if let Some(ref mut sdrag) = self.pad_bench.stick_drag {
            if !ev.dragging() {
                self.pad_bench.stick_drag = None;
                self.pad_bench.sim_ls = (0.0, 0.0);
                self.pad_bench.sim_rs = (0.0, 0.0);
                cx.notify();
                return;
            }
            let mx: f32 = ev.position.x.into();
            let my: f32 = ev.position.y.into();
            let max_r = 22.0_f32;
            let mut dx = mx - sdrag.origin_x;
            let mut dy = my - sdrag.origin_y;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > 3.5 {
                sdrag.moved = true;
            }
            if dist > max_r {
                dx = (dx / dist) * max_r;
                dy = (dy / dist) * max_r;
            }
            let nx = (dx / max_r).clamp(-1.0, 1.0);
            let ny = (-dy / max_r).clamp(-1.0, 1.0); // +Y up matches XInput convention
            match sdrag.kind {
                StickDragKind::Left => {
                    self.pad_bench.sim_ls = (nx, ny);
                    self.pad_bench.last_event = format!("Left Stick ({nx:+.2}, {ny:+.2})");
                }
                StickDragKind::Right => {
                    self.pad_bench.sim_rs = (nx, ny);
                    self.pad_bench.last_event = format!("Right Stick ({nx:+.2}, {ny:+.2})");
                }
            }
            cx.notify();
            return;
        }
        if self.canvas_drag.is_none() {
            return;
        }
        // Commit and end the drag if the left button was released outside the window.
        if !ev.dragging() {
            self.commit_canvas_drag(cx);
            return;
        }
        let Some(ref mut drag) = self.canvas_drag else {
            return;
        };
        let mx: f32 = ev.position.x.into();
        let my: f32 = ev.position.y.into();
        let dx = ((mx - drag.start_mouse.0) / drag.scale).round() as i32;
        let dy = ((my - drag.start_mouse.1) / drag.scale).round() as i32;
        if dx != 0 || dy != 0 {
            drag.moved = true;
        }
        let (ox, oy, ow, oh) = drag.orig_rect;
        let snap = self.engine.snapshot();
        let preview_rects = compute_multi_monitor_layout_rects(
            snap.settings.layout_preset.as_str(),
            snap.accounts.len(),
            &snap.monitors,
            snap.settings.layout_monitor,
        );
        // Include BOTH saved windows and visible preview boxes as magnetic snap siblings.
        let siblings: Vec<(i32, i32, i32, i32)> = snap
            .accounts
            .iter()
            .filter(|a| a.index != drag.account_idx)
            .filter_map(|a| {
                if let Some((x, y)) = a.window_pos {
                    let (sw, sh) =
                        resolve_account_window_logical_size(a, &snap.monitors, x, y);
                    Some((x, y, sw as i32, sh as i32))
                } else {
                    preview_rects.get(a.index).copied()
                }
            })
            .collect();
        let snap_on = !ev.modifiers.alt;
        // Scale snap threshold to ~9 visual canvas pixels across monitor resolutions.
        let thresh = (9.0 / drag.scale.max(0.02)).round().clamp(16.0, 120.0) as i32;

        let snapped = match drag.mode {
            DragMode::Move => {
                // Auto-fit full-monitor windows when dragged onto a different monitor with snapping enabled.
                let (mut cand_x, mut cand_y, mut cand_w, mut cand_h) = (ox + dx, oy + dy, ow, oh);
                let mut auto_fitted_mon: Option<(i32, i32, i32, i32)> = None;
                if snap_on
                    && let (Some(orig_m), Some(cur_m)) = (
                        monitor_for_point(&snap.monitors, ox + ow / 2, oy + oh / 2),
                        monitor_for_point(&snap.monitors, cand_x + ow / 2, cand_y + oh / 2),
                    )
                    && orig_m.index != cur_m.index
                {
                    let was_full_mon = ow >= orig_m.width.saturating_sub(24)
                        && oh >= orig_m.height.saturating_sub(24);
                    if was_full_mon {
                        auto_fitted_mon = Some((cur_m.x, cur_m.y, cur_m.width, cur_m.height));
                    } else {
                        cand_w = ow.min(cur_m.width.max(640));
                        cand_h = oh.min(cur_m.height.max(480));
                        cand_x = (ox + dx + (ow - cand_w) / 2)
                            .clamp(cur_m.x, (cur_m.x + cur_m.width - cand_w).max(cur_m.x));
                        cand_y = (oy + dy + (oh - cand_h) / 2)
                            .clamp(cur_m.y, (cur_m.y + cur_m.height - cand_h).max(cur_m.y));
                    }
                }
                if let Some((mx, my, mw, mh)) = auto_fitted_mon {
                    crystal_core::SnapResult {
                        rect: (mx, my, mw, mh),
                        guide_x: Some(mx),
                        guide_y: Some(my),
                    }
                } else {
                    snap_window_rect(
                        (cand_x, cand_y, cand_w, cand_h),
                        &snap.monitors,
                        &siblings,
                        thresh,
                        snap_on,
                    )
                }
            }
            DragMode::Resize(edge) => snap_resize_edge(
                (ox, oy, ow, oh),
                edge,
                (dx, dy),
                &snap.monitors,
                &siblings,
                thresh,
                snap_on,
            ),
        };
        drag.live_rect = snapped.rect;
        drag.snap_guides = (snapped.guide_x, snapped.guide_y);
        drag.snap_free_alt = ev.modifiers.alt;
        cx.notify();
    }

    pub(crate) fn handle_canvas_mouse_up(
        &mut self,
        ev: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if ev.button == MouseButton::Left {
            let mut changed = false;
            if let Some((from, to)) = self.rail_drag.take() {
                if from != to {
                    self.dispatch(EngineAction::MoveAccount { from, to }, cx);
                }
                changed = true;
            }
            if self.rail_pick_paint.take().is_some() {
                changed = true;
            }
            if self.pad_bench.sim_mask != 0 {
                self.pad_bench.sim_mask = 0;
                changed = true;
            }
            if let Some(sdrag) = self.pad_bench.stick_drag.take() {
                if !sdrag.moved {
                    self.pad_bench.mash_count = self.pad_bench.mash_count.saturating_add(1);
                    let click_bit = match sdrag.kind {
                        StickDragKind::Left => PAD_LTHUMB,
                        StickDragKind::Right => PAD_RTHUMB,
                    };
                    if !self.commit_pad_remap_bit(click_bit, cx) {
                        self.pad_bench.last_event = match sdrag.kind {
                            StickDragKind::Left => "Clicked L3 / LS".into(),
                            StickDragKind::Right => "Clicked R3 / RS".into(),
                        };
                    }
                }
                self.pad_bench.sim_ls = (0.0, 0.0);
                self.pad_bench.sim_rs = (0.0, 0.0);
                changed = true;
            }
            if changed {
                cx.notify();
            }
            if self.canvas_drag.is_some() {
                self.commit_canvas_drag(cx);
            }
        }
    }

    fn commit_canvas_drag(&mut self, cx: &mut Context<Self>) {
        if let Some(drag) = self.canvas_drag.take() {
            if drag.moved {
                let (x, y, w, h) = drag.live_rect;
                let resize_live = matches!(drag.mode, DragMode::Resize(_))
                    || w != drag.orig_rect.2
                    || h != drag.orig_rect.3;
                self.dispatch(
                    EngineAction::SetAccountWindowRect {
                        idx: drag.account_idx,
                        x,
                        y,
                        width: w.max(640) as u32,
                        height: h.max(480) as u32,
                        resize_live,
                    },
                    cx,
                );
            } else {
                cx.notify();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;

    #[core::prelude::v1::test]
    fn controller_nav_triggers_only_on_rising_edge() {
        assert_eq!(controller_nav_edge(0, PAD_RB), Some(PadNavEvent::NextPage));
        assert_eq!(controller_nav_edge(PAD_RB, PAD_RB), None);
        assert_eq!(controller_nav_edge(PAD_RB, 0), None);
        assert_eq!(
            controller_nav_edge(0, PAD_DPAD_DOWN),
            Some(PadNavEvent::NextAccount)
        );
        assert_eq!(controller_nav_edge(0, PAD_A), Some(PadNavEvent::PrimaryAction));
        assert_eq!(Page::Home.step(1), Page::Friends);
        assert_eq!(Page::Home.step(-1), Page::Settings);
    }

    #[core::prelude::v1::test]
    fn arrow_nudge_is_gated_on_window_move_support_and_falls_through_on_wayland_size_only() {
        assert!(window_control_mode_supports_move(None));
        assert!(window_control_mode_supports_move(Some(LinuxCompositor::Niri)));
        assert!(window_control_mode_supports_move(Some(LinuxCompositor::Hyprland)));
        assert!(window_control_mode_supports_move(Some(LinuxCompositor::Sway)));
        assert!(window_control_mode_supports_move(Some(LinuxCompositor::I3)));
        assert!(!window_control_mode_supports_move(Some(LinuxCompositor::KdePlasma)));
        assert!(!window_control_mode_supports_move(Some(LinuxCompositor::Gnome)));
        assert!(!window_control_mode_supports_move(Some(LinuxCompositor::Cosmic)));
        assert!(!window_control_mode_supports_move(Some(LinuxCompositor::WaylandOther)));

        assert_eq!(
            resolve_arrow_key_action("up", false, true, Some(LinuxCompositor::Niri)),
            Some(ArrowKeyAction::Nudge(0, -1))
        );
        assert_eq!(
            resolve_arrow_key_action("right", true, true, None),
            Some(ArrowKeyAction::Nudge(10, 0))
        );
        assert_eq!(
            resolve_arrow_key_action("up", false, true, Some(LinuxCompositor::KdePlasma)),
            Some(ArrowKeyAction::StepAccount(-1))
        );
        assert_eq!(
            resolve_arrow_key_action("down", false, true, Some(LinuxCompositor::Gnome)),
            Some(ArrowKeyAction::StepAccount(1))
        );
        assert_eq!(
            resolve_arrow_key_action("left", false, true, Some(LinuxCompositor::KdePlasma)),
            None
        );
        assert_eq!(
            resolve_arrow_key_action("right", true, true, Some(LinuxCompositor::WaylandOther)),
            None
        );
    }
}
