//! Wayland compositor window placement, focus switching, and geometry queries.

#[cfg(target_os = "linux")]
use super::monitors::linux_ipc;
#[cfg(target_os = "linux")]
use super::wayland_wm::{
    match_ffxi_wayland_window_with_title, parse_hyprland_clients_json, parse_sway_tree_windows,
};
#[cfg(target_os = "linux")]
use super::monitor_for_point;
use super::{LinuxCompositor, MonitorInfo};

#[derive(Debug, Clone, Copy)]
pub struct WaylandPlacement<'a> {
    pub compositor: LinuxCompositor,
    pub monitors: &'a [MonitorInfo],
    pub account_name: &'a str,
    pub live_title: Option<&'a str>,
    pub account_names: &'a [&'a str],
    pub slot_index: usize,
    pub rect: (i32, i32, u32, u32),
    pub apply_size: bool,
    pub fullscreen_preset: bool,
}

/// Place and optionally resize a running FFXI window natively on Niri / Hyprland / Sway Wayland
/// without triggering broken XWayland client-side `SetWindowPos` moves.
pub fn apply_linux_compositor_window_rect(req: WaylandPlacement<'_>) -> Result<String, String> {
    let WaylandPlacement {
        compositor,
        monitors,
        account_name,
        live_title,
        account_names,
        slot_index,
        rect,
        apply_size,
        fullscreen_preset,
    } = req;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            compositor,
            monitors,
            account_name,
            live_title,
            account_names,
            slot_index,
            rect,
            apply_size,
            fullscreen_preset,
        );
        Err("not running on Linux".into())
    }

    #[cfg(target_os = "linux")]
    {
        let (x, y, w, h) = rect;
        let target_mon = monitor_for_point(monitors, x + (w as i32) / 2, y + (h as i32) / 2);
        let target_output = target_mon.and_then(|m| m.output_name.as_deref());

        match compositor {
            LinuxCompositor::Niri => {
                let windows = linux_ipc::query_niri_windows_and_workspaces(account_names);
                let Some(win) = match_ffxi_wayland_window_with_title(
                    &windows,
                    account_name,
                    live_title,
                    slot_index,
                ) else {
                    return Err(format!("no live FFXI window found in Niri for '{account_name}'"));
                };
                let id_str = win.id.to_string();

                if let Some(out) = target_output
                    && win.output.as_deref() != Some(out)
                {
                    linux_ipc::run_niri_action(&["move-window-to-monitor", "--id", &id_str, out])?;
                }

                let (mon_x, mon_y, mon_w, mon_h) = target_mon
                    .map(|m| (m.x, m.y, m.width, m.height))
                    .unwrap_or((0, 0, 1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));

                if fills_monitor {
                    if win.is_floating {
                        linux_ipc::run_niri_action(&["move-window-to-tiling", "--id", &id_str])?;
                    }
                    linux_ipc::run_niri_action(&["set-window-width", "--id", &id_str, "100%"])?;
                    linux_ipc::run_niri_action(&["reset-window-height", "--id", &id_str])?;
                } else if apply_size || win.is_floating {
                    let cw = (w as i32).clamp(640, mon_w.max(640));
                    let ch = (h as i32).clamp(480, mon_h.max(480));
                    let local_x = (x - mon_x).clamp(0, (mon_w - cw).max(0));
                    let local_y = (y - mon_y).clamp(0, (mon_h - ch).max(0));
                    if !win.is_floating {
                        linux_ipc::run_niri_action(&["move-window-to-floating", "--id", &id_str])?;
                    }
                    if apply_size {
                        let cw_s = cw.to_string();
                        let ch_s = ch.to_string();
                        linux_ipc::run_niri_action(&["set-window-width", "--id", &id_str, &cw_s])?;
                        linux_ipc::run_niri_action(&["set-window-height", "--id", &id_str, &ch_s])?;
                    }
                    let lx_s = local_x.to_string();
                    let ly_s = local_y.to_string();
                    linux_ipc::run_niri_action(&[
                        "move-floating-window",
                        "--id",
                        &id_str,
                        "-x",
                        &lx_s,
                        "-y",
                        &ly_s,
                    ])?;
                }

                let out_label = target_output.unwrap_or("active monitor");
                let mode_note = if fills_monitor {
                    "tiled full".to_string()
                } else {
                    format!("{w}x{h} floating")
                };
                Ok(format!(
                    "Placed '{}' (Niri #{}) on {out_label} ({mode_note})",
                    account_name, win.id
                ))
            }
            LinuxCompositor::Hyprland => {
                let Some(raw) = linux_ipc::query_hyprland_clients_json() else {
                    return Err("hyprctl clients query failed".into());
                };
                let windows = parse_hyprland_clients_json(&raw, monitors, account_names);
                let Some(win) = match_ffxi_wayland_window_with_title(
                    &windows,
                    account_name,
                    live_title,
                    slot_index,
                ) else {
                    return Err(format!(
                        "no live FFXI window found in Hyprland for '{account_name}'"
                    ));
                };
                let Some(addr) = win.address.as_deref() else {
                    return Err("Hyprland client missing address".into());
                };
                let target = format!("address:{addr}");
                let (mon_w, mon_h) = target_mon
                    .map(|m| (m.width, m.height))
                    .unwrap_or((1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));

                if fills_monitor {
                    if win.is_floating {
                        let _ = linux_ipc::run_cmd_ok(
                            "hyprctl",
                            &["dispatch".into(), "settiled".into(), target.clone()],
                        );
                    }
                    if let Some(out) = target_output
                        && win.output.as_deref() != Some(out)
                    {
                        let mons_json = linux_ipc::query_hyprland_monitors_json();
                        let args = build_hyprland_move_to_output_dispatch(
                            mons_json.as_deref(),
                            out,
                            &target,
                        )?;
                        if !linux_ipc::run_cmd_ok("hyprctl", &args) {
                            return Err(format!(
                                "hyprctl movetoworkspacesilent failed for '{account_name}' -> {out}"
                            ));
                        }
                    }
                    Ok(format!(
                        "Placed '{account_name}' via Hyprland on {} (tiled full)",
                        target_output.unwrap_or("active monitor")
                    ))
                } else {
                    if !win.is_floating {
                        let _ = linux_ipc::run_cmd_ok(
                            "hyprctl",
                            &["dispatch".into(), "setfloating".into(), target.clone()],
                        );
                    }
                    if apply_size {
                        let _ = linux_ipc::run_cmd_ok(
                            "hyprctl",
                            &[
                                "dispatch".into(),
                                "resizewindowpixel".into(),
                                format!("exact {w} {h},{target}"),
                            ],
                        );
                    }
                    let _ = linux_ipc::run_cmd_ok(
                        "hyprctl",
                        &[
                            "dispatch".into(),
                            "movewindowpixel".into(),
                            format!("exact {x} {y},{target}"),
                        ],
                    );
                    Ok(format!(
                        "Placed '{account_name}' via Hyprland ({w}x{h} at {x},{y})"
                    ))
                }
            }
            LinuxCompositor::Sway => {
                let Some(raw) = linux_ipc::query_sway_tree_json() else {
                    return Err("swaymsg get_tree query failed".into());
                };
                let windows = parse_sway_tree_windows(&raw, account_names);
                let Some(win) = match_ffxi_wayland_window_with_title(
                    &windows,
                    account_name,
                    live_title,
                    slot_index,
                ) else {
                    return Err(format!("no live FFXI window found in Sway for '{account_name}'"));
                };
                let (mon_x, mon_y, mon_w, mon_h) = target_mon
                    .map(|m| (m.x, m.y, m.width, m.height))
                    .unwrap_or((0, 0, 1920, 1080));
                let fills_monitor = fullscreen_preset
                    || ((w as i32) >= mon_w.saturating_sub(40)
                        && (h as i32) >= mon_h.saturating_sub(40));
                let sel = format!("[con_id={}]", win.id);
                if let Some(out) = target_output
                    && win.output.as_deref() != Some(out)
                {
                    let _ = linux_ipc::run_cmd_ok("swaymsg", &[format!("{sel} move to output {out}")]);
                }
                if fills_monitor {
                    if win.is_floating {
                        let _ = linux_ipc::run_cmd_ok("swaymsg", &[format!("{sel} floating disable")]);
                    }
                    Ok(format!(
                        "Placed '{account_name}' (Sway #{}) on {} (tiled full)",
                        win.id,
                        target_output.unwrap_or("active output")
                    ))
                } else if apply_size || win.is_floating {
                    let cw = (w as i32).clamp(640, mon_w.max(640));
                    let ch = (h as i32).clamp(480, mon_h.max(480));
                    let local_x = (x - mon_x).clamp(0, (mon_w - cw).max(0));
                    let local_y = (y - mon_y).clamp(0, (mon_h - ch).max(0));
                    let cmd = if apply_size {
                        format!(
                            "{sel} floating enable, resize set {cw} px {ch} px, move position {local_x} px {local_y} px"
                        )
                    } else {
                        format!("{sel} floating enable, move position {local_x} px {local_y} px")
                    };
                    let _ = linux_ipc::run_cmd_ok("swaymsg", &[cmd]);
                    Ok(format!(
                        "Placed '{account_name}' (Sway #{}) ({cw}x{ch} floating)",
                        win.id
                    ))
                } else {
                    Ok(format!("Placed '{account_name}' (Sway #{})", win.id))
                }
            }
            _ => Err("compositor does not use tiling Wayland IPC".into()),
        }
    }
}

/// Focus an FFXI window natively via Wayland compositor IPC (Niri / Hyprland / Sway).
pub fn focus_linux_compositor_window(
    compositor: LinuxCompositor,
    account_name: &str,
    live_title: Option<&str>,
    account_names: &[&str],
    slot_index: usize,
) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (compositor, account_name, live_title, account_names, slot_index);
        false
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => {
            let windows = linux_ipc::query_niri_windows_and_workspaces(account_names);
            let Some(win) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
            else {
                return false;
            };
            linux_ipc::run_cmd_ok(
                "niri",
                &[
                    "msg".into(),
                    "action".into(),
                    "focus-window".into(),
                    "--id".into(),
                    win.id.to_string(),
                ],
            )
        }
        LinuxCompositor::Hyprland => {
            let Some(raw) = linux_ipc::query_hyprland_clients_json() else {
                return false;
            };
            let windows = parse_hyprland_clients_json(&raw, &[], account_names);
            let Some(addr) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
                    .and_then(|w| w.address.as_deref())
            else {
                return false;
            };
            linux_ipc::run_cmd_ok(
                "hyprctl",
                &[
                    "dispatch".into(),
                    "focuswindow".into(),
                    format!("address:{addr}"),
                ],
            )
        }
        LinuxCompositor::Sway => {
            let Some(raw) = linux_ipc::query_sway_tree_json() else {
                return false;
            };
            let windows = parse_sway_tree_windows(&raw, account_names);
            let Some(win) =
                match_ffxi_wayland_window_with_title(&windows, account_name, live_title, slot_index)
            else {
                return false;
            };
            linux_ipc::run_cmd_ok("swaymsg", &[format!("[con_id={}] focus", win.id)])
        }
        _ => false,
    }
}

/// Query a live FFXI window's logical desktop `(x, y, width, height)` natively from compositor IPC
/// (Niri / Hyprland / Sway), used by "Remember each game window".
pub fn query_linux_compositor_window_rect(
    compositor: LinuxCompositor,
    monitors: &[MonitorInfo],
    account_name: &str,
    live_title: Option<&str>,
    account_names: &[&str],
    slot_index: usize,
) -> Option<(i32, i32, u32, u32)> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            compositor,
            monitors,
            account_name,
            live_title,
            account_names,
            slot_index,
        );
        None
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => {
            let windows = linux_ipc::query_niri_windows_and_workspaces(account_names);
            let win = match_ffxi_wayland_window_with_title(
                &windows,
                account_name,
                live_title,
                slot_index,
            )?;
            let out = win.output.as_deref()?;
            let mon = monitors
                .iter()
                .find(|m| m.output_name.as_deref() == Some(out))?;
            if win.is_floating {
                let (w, h) = win.size.unwrap_or((mon.width as u32, mon.height as u32));
                let (fx, fy) = win.floating_pos.unwrap_or((0, 0));
                Some((
                    mon.x + fx.clamp(0, (mon.width - w as i32).max(0)),
                    mon.y + fy.clamp(0, (mon.height - h as i32).max(0)),
                    w.clamp(640, mon.width.max(640) as u32),
                    h.clamp(480, mon.height.max(480) as u32),
                ))
            } else {
                Some((mon.x, mon.y, mon.width.max(640) as u32, mon.height.max(480) as u32))
            }
        }
        LinuxCompositor::Hyprland => {
            let raw = linux_ipc::query_hyprland_clients_json()?;
            let windows = parse_hyprland_clients_json(&raw, monitors, account_names);
            let win = match_ffxi_wayland_window_with_title(
                &windows,
                account_name,
                live_title,
                slot_index,
            )?;
            let (px, py) = win.floating_pos?;
            let (w, h) = win.size?;
            Some((px, py, w.max(640), h.max(480)))
        }
        LinuxCompositor::Sway => {
            let raw = linux_ipc::query_sway_tree_json()?;
            let windows = parse_sway_tree_windows(&raw, account_names);
            let win = match_ffxi_wayland_window_with_title(
                &windows,
                account_name,
                live_title,
                slot_index,
            )?;
            if win.is_floating {
                let (px, py) = win.floating_pos?;
                let (w, h) = win.size?;
                Some((px, py, w.max(640), h.max(480)))
            } else {
                let out = win.output.as_deref()?;
                let mon = monitors
                    .iter()
                    .find(|m| m.output_name.as_deref() == Some(out))?;
                Some((mon.x, mon.y, mon.width.max(640) as u32, mon.height.max(480) as u32))
            }
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn hyprland_monitor_active_workspace_spec(monitors_json: &str, output_name: &str) -> Option<String> {
    let arr = serde_json::from_str::<Vec<serde_json::Value>>(monitors_json).ok()?;
    for mon in arr {
        if mon.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        if mon.get("name").and_then(|v| v.as_str()) != Some(output_name) {
            continue;
        }
        let ws = mon.get("activeWorkspace")?;
        if let Some(id) = ws.get("id").and_then(|v| v.as_i64()) {
            if id > 0 {
                return Some(id.to_string());
            }
            if id < 0
                && let Some(name) = ws
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|n| !n.is_empty() && !n.contains(','))
            {
                return Some(format!("name:{name}"));
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn build_hyprland_move_to_output_dispatch(
    monitors_json: Option<&str>,
    output_name: &str,
    target: &str,
) -> Result<Vec<String>, String> {
    let ws_spec = monitors_json
        .and_then(|raw| hyprland_monitor_active_workspace_spec(raw, output_name))
        .ok_or_else(|| {
            format!("could not resolve active Hyprland workspace for monitor '{output_name}'")
        })?;
    Ok(vec![
        "dispatch".into(),
        "movetoworkspacesilent".into(),
        format!("{ws_spec},{target}"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyprland_cross_monitor_dispatch_uses_movetoworkspacesilent_for_active_workspace() {
        let monitors_json = r#"[
            { "name": "DP-1", "disabled": false, "activeWorkspace": { "id": 1, "name": "1" } },
            { "name": "HDMI-A-1", "disabled": true, "activeWorkspace": { "id": 99, "name": "99" } },
            { "name": "HDMI-A-1", "disabled": false, "activeWorkspace": { "id": 4, "name": "4" } },
            { "name": "DP-2", "disabled": false, "activeWorkspace": { "id": -1337, "name": "ffxi" } }
        ]"#;

        assert_eq!(
            build_hyprland_move_to_output_dispatch(Some(monitors_json), "HDMI-A-1", "address:0xdeadbeef"),
            Ok(vec![
                "dispatch".to_string(),
                "movetoworkspacesilent".to_string(),
                "4,address:0xdeadbeef".to_string(),
            ])
        );
        assert_eq!(
            build_hyprland_move_to_output_dispatch(Some(monitors_json), "DP-2", "address:0x1234"),
            Ok(vec![
                "dispatch".to_string(),
                "movetoworkspacesilent".to_string(),
                "name:ffxi,address:0x1234".to_string(),
            ])
        );
        assert!(build_hyprland_move_to_output_dispatch(Some(monitors_json), "DP-9", "address:0x1").is_err());
        assert!(build_hyprland_move_to_output_dispatch(None, "DP-1", "address:0x1").is_err());
    }
}

