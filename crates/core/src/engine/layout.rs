use super::types::{LiveSession, WindowRectRequest};
use super::Engine;
use crate::config::{AppSettings, LauncherConfig};
use crate::discovery::{
    apply_linux_compositor_window_rect, compute_multi_monitor_layout_rects,
    detect_linux_compositor, discover_monitors, monitor_for_point,
    query_linux_compositor_window_rect, LinuxCompositor, MonitorInfo, WaylandPlacement,
    WindowControlMode,
};
use crystal_ipc::{HostCommand, Telemetry};
use std::time::{Duration, Instant};


impl Engine {
    /// Build the combined list of configured account labels AND live telemetry window titles
    /// (deduplicated case-insensitively) for Wayland compositor queries so `umu-run`
    /// (`steam_app_default`) Windower/Ashita windows whose character title differs from the
    /// account label are never filtered out.
    pub(super) fn compositor_query_window_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .config
            .accounts
            .iter()
            .map(|a| a.name.clone())
            .collect();
        for sess in self.sessions.values() {
            if let Some(title) = sess
                .telemetry
                .window_title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                && !names.iter().any(|n| n.eq_ignore_ascii_case(title))
            {
                names.push(title.to_string());
            }
        }
        names
    }

    pub(super) fn running_account_indices(&self) -> Vec<usize> {
        self.config
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| self.sessions.get(&a.id).is_some_and(LiveSession::is_live_game))
            .map(|(i, _)| i)
            .collect()
    }

    pub(super) fn apply_preset_to_accounts(&mut self) {
        let count = self.config.accounts.len();
        if count == 0 {
            return;
        }
        let monitors = self.effective_monitors();
        let rects = compute_multi_monitor_layout_rects(
            self.config.settings.layout_preset.as_str(),
            count,
            &monitors,
            self.config.settings.layout_monitor,
        );
        for (acc, (x, y, w, h)) in self.config.accounts.iter_mut().zip(rects) {
            acc.virtual_config.window_pos = Some((x, y));
            acc.virtual_config.window_size =
                Some((w.clamp(640, 7680) as u32, h.clamp(480, 4320) as u32));
        }
    }

    /// Move/resize a live game window across Windows, Linux X11, and Wayland compositors:
    /// - `CompositorIpc(Niri/Hyprland/Sway)`: sync physical size via Win32 `SWP_NOMOVE` first so
    ///   Wine updates `WM_NORMAL_HINTS` (preventing compositor max-size clamps on Reset/expand),
    ///   then apply native compositor placement on a lightweight background thread.
    /// - `WaylandSizeOnly` (KDE/GNOME/COSMIC/generic Wayland): sync physical size via `SWP_NOMOVE`
    ///   without sending XWayland `(x, y)` moves that can unmap borderless Wine windows.
    /// - `DirectWin32` (Windows + Linux X11): send Win32 `MoveWindow` directly.
    pub(super) fn apply_window_rect_live(&self, req: WindowRectRequest) {
        let Some(acc) = self.config.accounts.get(req.idx) else {
            return;
        };
        if !self.supervisor.has_host(&acc.id) {
            return;
        }
        let mode = self
            .linux_compositor
            .map(LinuxCompositor::window_control_mode)
            .unwrap_or(WindowControlMode::DirectWin32);
        match mode {
            WindowControlMode::DirectWin32 => {
                let _ = self.supervisor.send(
                    &acc.id,
                    HostCommand::MoveWindow {
                        x: req.x,
                        y: req.y,
                        width: req.apply_size.then_some(req.width),
                        height: req.apply_size.then_some(req.height),
                    },
                );
            }
            WindowControlMode::CompositorIpc(_) | WindowControlMode::WaylandSizeOnly => {
                let monitors = self.effective_monitors();
                let target_mon = monitor_for_point(
                    &monitors,
                    req.x + (req.width as i32) / 2,
                    req.y + (req.height as i32) / 2,
                );
                let fills_monitor = req.fullscreen_preset
                    || target_mon.is_some_and(|m| {
                        (req.width as i32) >= m.width.saturating_sub(40)
                            && (req.height as i32) >= m.height.saturating_sub(40)
                    });
                let sync_hwnd_size = req.apply_size || fills_monitor;
                if sync_hwnd_size {
                    let (phys_w, phys_h) = target_mon
                        .map(|m| m.scale_to_physical(req.width as i32, req.height as i32))
                        .unwrap_or((req.width, req.height));
                    let _ = self.supervisor.send(
                        &acc.id,
                        HostCommand::ResizeWindow {
                            width: phys_w,
                            height: phys_h,
                        },
                    );
                }
                if let WindowControlMode::CompositorIpc(comp) = mode {
                    let acc_name = acc.name.clone();
                    let live_title = self
                        .sessions
                        .get(&acc.id)
                        .and_then(|s| s.telemetry.window_title.clone());
                    let acc_names = self.compositor_query_window_names();
                    let slot = self.visible_live_wayland_slot(req.idx);
                    let logs = self.logs.clone();
                    std::thread::Builder::new()
                        .name("crystal-wayland-layout".into())
                        .spawn(move || {
                            if sync_hwnd_size {
                                // Give Wine's winex11.drv + xwayland-satellite a beat to commit updated
                                // WM_NORMAL_HINTS before the compositor tiles/expands the window.
                                std::thread::sleep(Duration::from_millis(75));
                            }
                            let refs: Vec<&str> = acc_names.iter().map(String::as_str).collect();
                            let attempts = if req.retry_for_map { 4 } else { 1 };
                            for attempt in 0..attempts {
                                match apply_linux_compositor_window_rect(WaylandPlacement {
                                    compositor: comp,
                                    monitors: &monitors,
                                    account_name: &acc_name,
                                    live_title: live_title.as_deref(),
                                    account_names: &refs,
                                    slot_index: slot,
                                    rect: (req.x, req.y, req.width, req.height),
                                    apply_size: req.apply_size,
                                    fullscreen_preset: req.fullscreen_preset,
                                }) {
                                    Ok(msg) => {
                                        logs.info("layout", msg);
                                        return;
                                    }
                                    Err(err) => {
                                        if attempt + 1 < attempts {
                                            std::thread::sleep(Duration::from_millis(350));
                                        } else {
                                            logs.warn(
                                                "layout",
                                                format!("Native placement skipped: {err}"),
                                            );
                                        }
                                    }
                                }
                            }
                        })
                        .ok();
                }
            }
        }
    }

    pub(super) fn apply_saved_or_preset_rect_live(
        &self,
        idx: usize,
        retry_for_map: bool,
        force_restore_size: bool,
    ) {
        let Some(acc) = self.config.accounts.get(idx) else {
            return;
        };
        let eff_dwords = acc.effective_dwords(&self.config.settings);
        let win_mode = eff_dwords.get("0034").copied().unwrap_or(3);
        if win_mode == 0 {
            return;
        }
        let monitors = self.effective_monitors();
        let preset = self.config.settings.layout_preset.as_str();
        let rects = compute_multi_monitor_layout_rects(
            preset,
            self.config.accounts.len().max(1),
            &monitors,
            self.config.settings.layout_monitor,
        );
        let fallback = rects.get(idx).copied().unwrap_or((0, 0, 1920, 1080));
        let is_wayland = self
            .linux_compositor
            .is_some_and(LinuxCompositor::is_wayland);
        let (x, y, width, height) = if let Some((rx, ry)) = acc.virtual_config.window_pos {
            let (sw, sh) = acc
                .virtual_config
                .window_size
                .unwrap_or((fallback.2.max(640) as u32, fallback.3.max(480) as u32));
            (rx, ry, sw, sh)
        } else if let Some((sw, sh)) = acc.virtual_config.window_size {
            (fallback.0, fallback.1, sw, sh)
        } else if force_restore_size && !is_wayland {
            let rw = eff_dwords
                .get("0001")
                .copied()
                .unwrap_or(fallback.2.max(640) as u32);
            let rh = eff_dwords
                .get("0002")
                .copied()
                .unwrap_or(fallback.3.max(480) as u32);
            (fallback.0, fallback.1, rw, rh)
        } else {
            (
                fallback.0,
                fallback.1,
                fallback.2.max(640) as u32,
                fallback.3.max(480) as u32,
            )
        };
        let apply_size =
            force_restore_size || self.config.settings.restore_window_size || preset == "main_large";
        let fullscreen_preset =
            preset == "fullscreen" && (force_restore_size || !self.config.settings.restore_window_size);
        self.apply_window_rect_live(WindowRectRequest {
            idx,
            x,
            y,
            width,
            height,
            apply_size,
            fullscreen_preset,
            retry_for_map,
        });
    }

    pub(super) fn capture_layout_undo(&mut self) {
        self.layout_undo_saved = self
            .config
            .accounts
            .iter()
            .map(|a| {
                (
                    a.id.clone(),
                    a.virtual_config.window_pos,
                    a.virtual_config.window_size,
                )
            })
            .collect();
        for idx in self.running_account_indices() {
            if let Some(acc) = self.config.accounts.get(idx) {
                let _ = self
                    .supervisor
                    .send(&acc.id, HostCommand::CaptureWindowPlacement);
            }
        }
    }

    pub(super) fn auto_tile_running(&mut self) {
        self.auto_tile_running_inner(true);
    }

    fn auto_tile_running_inner(&mut self, capture_undo: bool) {
        let running = self.running_account_indices();
        if running.is_empty() {
            self.logs.info(
                "layout",
                "No running FFXI windows to arrange — layout is saved for launch",
            );
            return;
        }
        if capture_undo {
            self.capture_layout_undo();
        }
        let monitors = self.effective_monitors();
        let preset = self.config.settings.layout_preset.as_str();
        let rects = compute_multi_monitor_layout_rects(
            preset,
            self.config.accounts.len().max(running.len()),
            &monitors,
            self.config.settings.layout_monitor,
        );
        let apply_size = self.config.settings.restore_window_size || preset == "main_large";
        let fullscreen_preset = preset == "fullscreen" && !self.config.settings.restore_window_size;
        let mut arranged = 0usize;
        let mut skipped_fs = 0usize;
        for (slot_i, idx) in running.into_iter().enumerate() {
            if let Some(acc) = self.config.accounts.get(idx) {
                let win_mode = acc
                    .effective_dwords(&self.config.settings)
                    .get("0034")
                    .copied()
                    .unwrap_or(3);
                if win_mode == 0 {
                    skipped_fs += 1;
                    continue;
                }
                let fallback = rects
                    .get(idx)
                    .or_else(|| rects.get(slot_i))
                    .copied()
                    .unwrap_or((0, 0, 1920, 1080));
                let (x, y, width, height) = if self.config.settings.remember_windows
                    && let Some((rx, ry)) = acc.virtual_config.window_pos
                {
                    let (sw, sh) = acc
                        .virtual_config
                        .window_size
                        .unwrap_or((fallback.2.max(640) as u32, fallback.3.max(480) as u32));
                    (rx, ry, sw, sh)
                } else {
                    (
                        fallback.0,
                        fallback.1,
                        fallback.2.max(640) as u32,
                        fallback.3.max(480) as u32,
                    )
                };
                self.apply_window_rect_live(WindowRectRequest {
                    idx,
                    x,
                    y,
                    width,
                    height,
                    apply_size,
                    fullscreen_preset,
                    retry_for_map: false,
                });
                arranged += 1;
            }
        }
        let target_label = self
            .config
            .settings
            .layout_monitor
            .and_then(|i| monitors.get(i))
            .map(|m| m.label.as_str())
            .unwrap_or("All monitors");
        if skipped_fs > 0 {
            self.logs.info(
                "layout",
                format!(
                    "Arranged {arranged} running window(s) ({preset}) on {target_label} ({skipped_fs} fullscreen left alone)"
                ),
            );
        } else {
            self.logs.info(
                "layout",
                format!("Arranged {arranged} running window(s) ({preset}) on {target_label}"),
            );
        }
    }


    pub(super) fn clear_pending_window_rects(&mut self) {
        let now = Instant::now();
        for s in self.sessions.values_mut() {
            s.pending_window_rect = None;
            s.last_wayland_remember_poll = Some(now);
        }
    }

    pub(super) fn apply_layout_change(&mut self, update: impl FnOnce(&mut AppSettings)) {
        self.capture_layout_undo();
        update(&mut self.config.settings);
        self.apply_preset_to_accounts();
        self.clear_pending_window_rects();
        self.save_config();
        if !self.running_account_indices().is_empty() {
            self.auto_tile_running_inner(false);
        }
    }

    pub(super) fn set_account_window_rect(
        &mut self,
        idx: usize,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        resize_live: bool,
    ) {
        let settings = &self.config.settings;
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let acc_id = acc.id.clone();
            let w = width.clamp(640, 7680);
            let h = height.clamp(480, 4320);
            acc.virtual_config.window_pos = Some((x, y));
            acc.virtual_config.window_size = Some((w, h));
            let win_mode = acc.effective_dwords(settings).get("0034").copied().unwrap_or(3);
            if let Some(s) = self.sessions.get_mut(&acc_id) {
                s.pending_window_rect = None;
                s.last_wayland_remember_poll = Some(Instant::now());
            }
            self.save_config();
            if win_mode != 0 {
                let apply_size = resize_live || self.config.settings.restore_window_size;
                self.apply_window_rect_live(WindowRectRequest {
                    idx,
                    x,
                    y,
                    width: w,
                    height: h,
                    apply_size,
                    fullscreen_preset: false,
                    retry_for_map: false,
                });
            }
        }
    }

    pub(super) fn nudge_account_window(&mut self, idx: usize, dx: i32, dy: i32) {
        if idx >= self.config.accounts.len() {
            return;
        }
        let fallback_rect = compute_multi_monitor_layout_rects(
            self.config.settings.layout_preset.as_str(),
            self.config.accounts.len(),
            &self.monitors,
            self.config.settings.layout_monitor,
        )
        .get(idx)
        .copied();
        let settings = &self.config.settings;
        let acc = &mut self.config.accounts[idx];
        let acc_id = acc.id.clone();
        let (cx, cy) = acc
            .virtual_config
            .window_pos
            .or_else(|| fallback_rect.map(|(fx, fy, _, _)| (fx, fy)))
            .unwrap_or((0, 0));
        if acc.virtual_config.window_pos.is_none()
            && acc.virtual_config.window_size.is_none()
            && let Some((_, _, fw, fh)) = fallback_rect
        {
            acc.virtual_config.window_size =
                Some((fw.clamp(640, 7680) as u32, fh.clamp(480, 4320) as u32));
        }
        let (nx, ny) = (cx + dx, cy + dy);
        acc.virtual_config.window_pos = Some((nx, ny));
        let (rw, rh) = acc.virtual_config.window_size.unwrap_or((1920, 1080));
        let win_mode = acc.effective_dwords(settings).get("0034").copied().unwrap_or(3);
        if let Some(s) = self.sessions.get_mut(&acc_id) {
            s.pending_window_rect = None;
            s.last_wayland_remember_poll = Some(Instant::now());
        }
        self.save_config();
        if win_mode != 0 {
            self.apply_window_rect_live(WindowRectRequest {
                idx,
                x: nx,
                y: ny,
                width: rw,
                height: rh,
                apply_size: false,
                fullscreen_preset: false,
                retry_for_map: false,
            });
        }
    }

    pub(super) fn forget_account_window(&mut self, idx: usize) {
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let acc_id = acc.id.clone();
            acc.virtual_config.window_pos = None;
            acc.virtual_config.window_size = None;
            if let Some(s) = self.sessions.get_mut(&acc_id) {
                s.pending_window_rect = None;
                s.last_wayland_remember_poll = Some(Instant::now());
            }
            self.save_config();
            self.apply_saved_or_preset_rect_live(idx, false, true);
        }
    }

    pub(super) fn reset_all_window_layouts(&mut self) {
        self.config.settings.layout_monitor = None;
        for acc in &mut self.config.accounts {
            acc.virtual_config.window_pos = None;
            acc.virtual_config.window_size = None;
        }
        self.clear_pending_window_rects();
        self.save_config();
        for idx in self.running_account_indices() {
            self.apply_saved_or_preset_rect_live(idx, false, true);
        }
        self.logs.info("layout", "Cleared all remembered window layouts");
    }


    pub(super) fn restore_previous_layout(&mut self) {
        if self.layout_undo_saved.is_empty() {
            return;
        }
        let saved = std::mem::take(&mut self.layout_undo_saved);
        let is_wayland = self
            .linux_compositor
            .is_some_and(LinuxCompositor::is_wayland);
        let mut wayland_restore_indices = Vec::new();
        for (acc_id, pos, size) in saved {
            if let Some((idx, acc)) = self
                .config
                .accounts
                .iter_mut()
                .enumerate()
                .find(|(_, a)| a.id == acc_id)
            {
                acc.virtual_config.window_pos = pos;
                acc.virtual_config.window_size = size;
                if is_wayland && self.supervisor.has_host(&acc_id) {
                    wayland_restore_indices.push(idx);
                }
            }
            if !is_wayland {
                let _ = self
                    .supervisor
                    .send(&acc_id, HostCommand::RestoreWindowPlacement);
            }
        }
        self.clear_pending_window_rects();
        self.save_config();
        for idx in wayland_restore_indices {
            self.apply_saved_or_preset_rect_live(idx, false, true);
        }
        self.logs.info("layout", "Restored previous window layout");
    }

    pub(super) fn sync_platform_displays(&mut self, displays: Vec<MonitorInfo>) {
        if displays.is_empty() {
            return;
        }
        #[cfg(target_os = "windows")]
        let is_synthetic_fallback = self.monitors.is_empty();
        #[cfg(not(target_os = "windows"))]
        let is_synthetic_fallback = self.monitors.is_empty()
            || (self.monitors.len() == 1 && self.monitors[0].output_name.is_none());
        if is_synthetic_fallback || displays.len() > self.monitors.len() {
            self.monitors = displays;
            self.logs.info(
                "display",
                format!(
                    "Synced {} display(s) from windowing platform",
                    self.monitors.len()
                ),
            );
        }
    }

    pub(super) fn refresh_monitors(&mut self) {
        self.linux_compositor = detect_linux_compositor();
        self.monitors = discover_monitors();
        self.logs.info(
            "display",
            format!(
                "Refreshed monitor topology ({} display(s))",
                self.monitors.len()
            ),
        );
    }

    /// Automatically remember live FFXI window moves/resizes once settled.
    pub(super) fn remember_live_window_rect_from_telemetry(
        &mut self,
        account_id: &str,
        t: &Telemetry,
    ) {
        let win_ctrl = self
            .linux_compositor
            .map(LinuxCompositor::window_control_mode)
            .unwrap_or(WindowControlMode::DirectWin32);
        match win_ctrl {
            WindowControlMode::CompositorIpc(comp) => {
                let poll_due = self
                    .sessions
                    .get(account_id)
                    .and_then(|s| s.last_wayland_remember_poll)
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
                if !t.window_hidden
                    && t.frame_count >= 120
                    && self.pending_wayland_arranges.is_empty()
                    && poll_due
                    && let Some(acc_idx) = self
                        .config
                        .accounts
                        .iter()
                        .position(|a| a.id == account_id)
                {
                    if let Some(sess) = self.sessions.get_mut(account_id) {
                        sess.last_wayland_remember_poll = Some(Instant::now());
                    }
                    let acc_names_owned = self.compositor_query_window_names();
                    let acc_names: Vec<&str> = acc_names_owned.iter().map(String::as_str).collect();
                    let slot = self.visible_live_wayland_slot(acc_idx);
                    let acc_name = self.config.accounts[acc_idx].name.as_str();
                    if let Some((rx, ry, rw, rh)) = query_linux_compositor_window_rect(
                        comp,
                        &self.monitors,
                        acc_name,
                        t.window_title.as_deref(),
                        &acc_names,
                        slot,
                    ) {
                        if let Some(sess) = self.sessions.get_mut(account_id) {
                            sess.telemetry.window_rect = Some((rx, ry, rw, rh));
                        }
                        if self.config.settings.remember_windows
                            && remember_window_rect_in_memory(
                                &mut self.config,
                                acc_idx,
                                rx,
                                ry,
                                rw,
                                rh,
                            )
                        {
                            self.pending_layout_save_due =
                                Some(Instant::now() + Duration::from_secs(2));
                        }
                    }
                }
            }
            WindowControlMode::WaylandSizeOnly => {}
            WindowControlMode::DirectWin32 => {
                if self.config.settings.remember_windows
                    && !t.window_hidden
                    && t.frame_count >= 60
                    && let Some(rect @ (rx, ry, rw, rh)) = t.window_rect
                    && rw >= 320
                    && rh >= 240
                    && rx > -16_000
                    && ry > -16_000
                {
                    let matched = self
                        .sessions
                        .get(account_id)
                        .is_some_and(|s| s.pending_window_rect == Some(rect));
                    if matched {
                        if let Some(acc_idx) = self
                            .config
                            .accounts
                            .iter()
                            .position(|a| a.id == account_id)
                            && remember_window_rect_in_memory(
                                &mut self.config,
                                acc_idx,
                                rx,
                                ry,
                                rw,
                                rh,
                            )
                        {
                            self.pending_layout_save_due =
                                Some(Instant::now() + Duration::from_secs(2));
                        }
                    } else if let Some(sess) = self.sessions.get_mut(account_id) {
                        sess.pending_window_rect = Some(rect);
                    }
                }
            }
        }
    }
}


pub(super) fn remember_window_rect_in_memory(
    config: &mut LauncherConfig,
    acc_idx: usize,
    rx: i32,
    ry: i32,
    rw: u32,
    rh: u32,
) -> bool {
    let settings = &config.settings;
    let acc = &mut config.accounts[acc_idx];
    let win_mode = acc.effective_dwords(settings).get("0034").copied().unwrap_or(3);
    if win_mode != 0
        && (acc.virtual_config.window_pos != Some((rx, ry))
            || acc.virtual_config.window_size != Some((rw, rh)))
    {
        acc.virtual_config.window_pos = Some((rx, ry));
        acc.virtual_config.window_size = Some((rw, rh));
        true
    } else {
        false
    }
}
