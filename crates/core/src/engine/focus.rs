use super::types::{AccountLamp, EngineAction};
use super::{allow_foreground_handoff, CompositorFocusProbe, CompositorFocusReq, Engine};
use crate::discovery::{
    discover_monitors, focus_linux_compositor_window,
    query_linux_compositor_ffxi_windows, resolve_account_focus_states_with_titles,
    query_x11_root_active_window, LinuxCompositor, MonitorInfo,
    WindowControlMode,
};
use crate::hotkeys::{FiredHotkey, HotkeyAction, HotkeyEvent};
use crystal_ipc::{EcoMode, HostCommand};
use std::time::{Duration, Instant};


impl Engine {
    pub(super) fn visible_live_wayland_slot(&self, target_idx: usize) -> usize {
        self.config
            .accounts
            .iter()
            .take(target_idx)
            .filter(|a| {
                self.sessions
                    .get(&a.id)
                    .is_some_and(|s| s.is_live_game() && !s.telemetry.window_hidden)
            })
            .count()
    }

    pub(super) fn effective_monitors(&self) -> Vec<MonitorInfo> {
        if self.monitors.is_empty() {
            discover_monitors()
        } else {
            self.monitors.clone()
        }
    }

    fn push_external_focus(&mut self, acc_id: &str, target: Option<bool>, force: bool) {
        let should_send = force
            || self
                .sessions
                .get(acc_id)
                .is_some_and(|s| s.last_pushed_focus != Some(target));
        if should_send {
            let _ = self
                .supervisor
                .send(acc_id, HostCommand::SetExternalFocus { focused: target });
            if let Some(sess) = self.sessions.get_mut(acc_id) {
                sess.last_pushed_focus = Some(target);
            }
        }
    }

    /// Push authoritative Linux Wayland compositor window focus (`is_focused`) into live
    /// Wine/Proton game hosts without blocking the UI thread on Unix/X11 socket IPC.
    pub(super) fn sync_compositor_focus(&mut self, force: bool) {
        let Some(ctrl_mode) = self
            .linux_compositor
            .map(LinuxCompositor::window_control_mode)
        else {
            return;
        };
        if matches!(ctrl_mode, WindowControlMode::DirectWin32) {
            return;
        }
        if force {
            self.compositor_focus_force_pending = true;
        }

        let live: Vec<(String, String, Option<String>, bool)> = self
            .config
            .accounts
            .iter()
            .filter_map(|acc| {
                if !self.supervisor.has_host(&acc.id) {
                    return None;
                }
                let sess = self.sessions.get(&acc.id)?;
                let has_d3d_window = sess.lamp == AccountLamp::Game
                    || sess.logged_d3d_milestone
                    || sess.telemetry.frame_count > 0;
                has_d3d_window.then(|| {
                    (
                        acc.id.clone(),
                        acc.name.clone(),
                        sess.telemetry.window_title.clone(),
                        sess.telemetry.window_hidden,
                    )
                })
            })
            .collect();

        // Apply any completed background compositor/X11 focus probe without blocking.
        while let Ok(probe) = self.compositor_focus_rx.try_recv() {
            self.compositor_focus_in_flight = false;
            let force_apply = std::mem::take(&mut self.compositor_focus_force_pending);
            if live.is_empty() {
                continue;
            }
            match probe {
                CompositorFocusProbe::Compositor(Some(windows)) => {
                    let live_meta: Vec<(&str, Option<&str>, bool)> = live
                        .iter()
                        .map(|(_, name, title, hidden)| (name.as_str(), title.as_deref(), *hidden))
                        .collect();
                    let focus_states = resolve_account_focus_states_with_titles(&windows, &live_meta);
                    for ((acc_id, _, _, _), focused) in live.iter().zip(focus_states) {
                        self.push_external_focus(acc_id, Some(focused), force_apply);
                    }
                }
                CompositorFocusProbe::X11Active(Some(active_xid)) => {
                    let target = (active_xid == 0).then_some(false);
                    for (acc_id, _, _, _) in &live {
                        self.push_external_focus(acc_id, target, force_apply);
                    }
                }
                CompositorFocusProbe::Compositor(None) | CompositorFocusProbe::X11Active(None) => {}
            }
        }

        if live.is_empty() || self.compositor_focus_in_flight {
            return;
        }
        if !force && self.last_compositor_focus_poll.elapsed() < Duration::from_millis(180) {
            return;
        }
        self.last_compositor_focus_poll = Instant::now();
        let req = match ctrl_mode {
            WindowControlMode::CompositorIpc(comp) => CompositorFocusReq::Compositor {
                comp,
                monitors: self.monitors.clone(),
                all_names: self.config.accounts.iter().map(|a| a.name.clone()).collect(),
            },
            WindowControlMode::WaylandSizeOnly => CompositorFocusReq::X11Active,
            WindowControlMode::DirectWin32 => return,
        };

        // Lazily start one persistent background probe worker (zero per-poll thread churn) and
        // respawn automatically if a channel ever drops.
        if self.compositor_focus_req_tx.is_none() {
            let (req_tx, req_rx) = std::sync::mpsc::channel::<CompositorFocusReq>();
            let resp_tx = self.compositor_focus_tx.clone();
            if std::thread::Builder::new()
                .name("crystal-focus-probe".into())
                .spawn(move || {
                    while let Ok(job) = req_rx.recv() {
                        let res = match job {
                            CompositorFocusReq::Compositor {
                                comp,
                                monitors,
                                all_names,
                            } => {
                                let name_refs: Vec<&str> =
                                    all_names.iter().map(String::as_str).collect();
                                CompositorFocusProbe::Compositor(
                                    query_linux_compositor_ffxi_windows(comp, &monitors, &name_refs),
                                )
                            }
                            CompositorFocusReq::X11Active => {
                                CompositorFocusProbe::X11Active(query_x11_root_active_window())
                            }
                        };
                        if resp_tx.send(res).is_err() {
                            break;
                        }
                    }
                })
                .is_ok()
            {
                self.compositor_focus_req_tx = Some(req_tx);
            }
        }
        if let Some(ref req_tx) = self.compositor_focus_req_tx {
            if req_tx.send(req).is_ok() {
                self.compositor_focus_in_flight = true;
            } else {
                self.compositor_focus_req_tx = None;
                self.compositor_focus_in_flight = false;
            }
        }
    }


    pub(super) fn current_focused_running_index(&self, running: &[usize]) -> Option<usize> {
        // On Linux tiling Wayland compositors, query authoritative compositor focus first so
        // manual Alt+Tab / mouse focus changes are respected when cycling via controller.
        if let Some(comp) = self
            .linux_compositor
            .filter(|c| c.is_tiling_wayland())
        {
            let all_names: Vec<&str> = self.config.accounts.iter().map(|a| a.name.as_str()).collect();
            if let Some(windows) =
                query_linux_compositor_ffxi_windows(comp, &self.monitors, &all_names)
                && !windows.is_empty()
            {
                let live_meta: Vec<(&str, Option<&str>, bool)> = running
                    .iter()
                    .filter_map(|&idx| {
                        self.config.accounts.get(idx).map(|a| {
                            let sess = self.sessions.get(&a.id);
                            let hidden = sess.is_some_and(|s| s.telemetry.window_hidden);
                            let title = sess.and_then(|s| s.telemetry.window_title.as_deref());
                            (a.name.as_str(), title, hidden)
                        })
                    })
                    .collect();
                let focus_states = resolve_account_focus_states_with_titles(&windows, &live_meta);
                if let Some((&idx, _)) = running
                    .iter()
                    .zip(focus_states)
                    .find(|&(_, focused)| focused)
                {
                    return Some(idx);
                }
            }
        }
        // Fallback: check live host telemetry (authoritative on Windows via GetForegroundWindow).
        running.iter().copied().find(|&idx| {
            self.config
                .accounts
                .get(idx)
                .and_then(|a| self.sessions.get(&a.id))
                .is_some_and(|s| s.telemetry.focused)
        })
    }

    pub(super) fn handle_hotkey(&mut self, fired: FiredHotkey) {
        if fired.pad_mask != 0 {
            let running = self.running_account_indices();
            for idx in running {
                if let Some(acc) = self.config.accounts.get(idx) {
                    let _ = self.supervisor.send(
                        &acc.id,
                        HostCommand::ConsumePadButtons {
                            mask: fired.pad_mask,
                        },
                    );
                }
            }
        }
        match fired.event {
            HotkeyEvent::CycleNext | HotkeyEvent::CyclePrev => {
                let running = self.running_account_indices();
                if running.is_empty() {
                    return;
                }
                let step: isize = if matches!(fired.event, HotkeyEvent::CycleNext) {
                    1
                } else {
                    -1
                };
                let target_idx = if let Some(active_idx) = self.current_focused_running_index(&running)
                {
                    let cur_pos = running
                        .iter()
                        .position(|&i| i == active_idx)
                        .unwrap_or(0) as isize;
                    let next_pos = (cur_pos + step).rem_euclid(running.len() as isize) as usize;
                    running[next_pos]
                } else if running.contains(&self.last_focused_running) {
                    // No FFXI box is currently in front — bring the last active box straight to front.
                    self.last_focused_running
                } else if step > 0 {
                    running[0]
                } else {
                    running[running.len() - 1]
                };
                self.last_focused_running = target_idx;
                self.dispatch(EngineAction::FocusAccount(target_idx));
            }
            HotkeyEvent::FocusAccount(account_id) => {
                if let Some(idx) = self.config.accounts.iter().position(|a| a.id == account_id) {
                    self.last_focused_running = idx;
                    self.dispatch(EngineAction::FocusAccount(idx));
                }
            }
            HotkeyEvent::ToggleBackgroundEco => {
                let running = self.running_account_indices();
                if running.is_empty() {
                    return;
                }
                let any_throttled = running.iter().any(|&idx| {
                    self.config
                        .accounts
                        .get(idx)
                        .is_some_and(|a| !matches!(a.eco, EcoMode::Full))
                });
                let next_mode = if any_throttled {
                    EcoMode::Full
                } else {
                    EcoMode::default_zero_gpu()
                };
                for idx in running {
                    self.dispatch(EngineAction::SetAccountEco {
                        idx,
                        mode: next_mode,
                    });
                }
            }
            HotkeyEvent::AutoTile => {
                self.auto_tile_running();
            }
        }
    }

    pub(super) fn apply_hotkey_binding(&mut self, kind: &str, action: &HotkeyAction, label: &str) {
        self.hotkeys.apply(
            self.config.settings.global_hotkeys,
            &self.config.settings.hotkeys,
        );
        self.logs
            .info("hotkeys", format!("{kind} binding {action:?} -> {label}"));
        self.save_config();
    }


    pub(super) fn focus_account(&mut self, idx: usize) {
        let Some(acc) = self.config.accounts.get(idx) else {
            return;
        };
        allow_foreground_handoff();
        let was_hidden = self
            .sessions
            .get(&acc.id)
            .is_some_and(|s| s.telemetry.window_hidden)
            || matches!(acc.eco, EcoMode::Ghost { .. });
        let live_title = self
            .sessions
            .get(&acc.id)
            .and_then(|s| s.telemetry.window_title.clone());
        if let Some(s) = self.sessions.get_mut(&acc.id) {
            s.last_pushed_focus = None;
        }
        let _ = self.supervisor.send(&acc.id, HostCommand::FocusWindow);
        if let Some(comp) = self
            .linux_compositor
            .filter(|c| c.is_tiling_wayland())
        {
            let acc_name = acc.name.clone();
            let acc_names: Vec<String> =
                self.config.accounts.iter().map(|a| a.name.clone()).collect();
            let slot = self.visible_live_wayland_slot(idx);
            if was_hidden && self.config.settings.restore_windows_on_launch {
                self.pending_wayland_arranges.retain(|&(i, _)| i != idx);
                self.pending_wayland_arranges
                    .push((idx, Instant::now() + Duration::from_millis(180)));
            }
            std::thread::spawn(move || {
                let refs: Vec<&str> = acc_names.iter().map(String::as_str).collect();
                // When summoning a hidden Ghost window on Wayland, wait briefly for
                // Wine/XWayland to finish re-mapping the X11 surface before focusing.
                if was_hidden {
                    std::thread::sleep(Duration::from_millis(60));
                }
                let attempts = if was_hidden { 10 } else { 2 };
                for attempt in 0..attempts {
                    if focus_linux_compositor_window(
                        comp,
                        &acc_name,
                        live_title.as_deref(),
                        &refs,
                        slot,
                    ) {
                        break;
                    }
                    if attempt + 1 < attempts {
                        std::thread::sleep(Duration::from_millis(80));
                    }
                }
            });
        }
        self.selected_account = idx;
    }

}
