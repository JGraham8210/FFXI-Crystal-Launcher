//! Wayland compositor window control (Niri / Hyprland / Sway), X11 focus probing,
//! and cross-platform live FFXI window detection/closing.

#[cfg(target_os = "linux")]
use super::monitors::linux_ipc;
#[cfg(any(target_os = "linux", test))]
use super::monitor_for_point;
use super::{LinuxCompositor, MonitorInfo};

/// Live game window descriptor discovered via native Wayland compositor IPC (Niri / Hyprland / Sway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandWindowTarget {
    pub id: u64,
    pub pid: Option<u32>,
    pub address: Option<String>,
    pub title: String,
    pub app_id: String,
    pub output: Option<String>,
    pub is_focused: bool,
    pub is_floating: bool,
    pub size: Option<(u32, u32)>,
    pub floating_pos: Option<(i32, i32)>,
}

pub(super) fn title_matches_needle(title: &str, needle_lower: &str) -> bool {
    let t = title.trim().to_ascii_lowercase();
    t == needle_lower
        || t.starts_with(&format!("{needle_lower} "))
        || t.starts_with(&format!("{needle_lower}-"))
}

/// Return true if `(app_id, title)` identifies a FINAL FANTASY XI / PlayOnline / Windower / Ashita
/// game window (and NEVER Crystal Launcher, IDEs, browsers, or terminals whose titles mention FFXI).
pub fn is_ffxi_wayland_window(app_id: &str, title: &str, account_names: &[&str]) -> bool {
    let app = app_id.trim().to_ascii_lowercase();
    let tit = title.trim().to_ascii_lowercase();
    if app.is_empty() || app.contains("crystal") || tit.contains("crystal launcher") {
        return false;
    }
    // 1. Direct FFXI / PlayOnline / Windower / Ashita process classes & official FFXI Steam AppIDs
    // (230330 = Ultimate Collection Seekers US, 230350 = EU, 39250 = Legacy FFXI).
    if app == "pol.exe"
        || app.ends_with("\\pol.exe")
        || app.ends_with("/pol.exe")
        || app == "xiloader.exe"
        || app.ends_with("\\xiloader.exe")
        || app.ends_with("/xiloader.exe")
        || app == "ashita.exe"
        || app == "ashita-cli.exe"
        || app == "windower.exe"
        || app == "ffximain.dll"
        || app.starts_with("playonline")
        || app == "steam_app_230330"
        || app == "steam_app_230350"
        || app == "steam_app_39250"
    {
        return true;
    }
    // 2. Generic Wine / Proton wrapper classes (`steam_app_default` from umu-run, `wine`, `*.exe`):
    // require a strict FFXI / PlayOnline / Ashita or configured account/telemetry title so unrelated
    // apps cannot match.
    let is_wine_or_proton =
        app.starts_with("steam_app_") || app == "wine" || app.ends_with(".exe");
    if !is_wine_or_proton {
        return false;
    }
    if tit == "final fantasy xi"
        || tit.starts_with("final fantasy xi")
        || tit == "playonline"
        || tit.starts_with("playonline ")
        || tit.starts_with("ashita")
    {
        return true;
    }
    !tit.is_empty()
        && account_names.iter().any(|name| {
            let n = name.trim().to_ascii_lowercase();
            n.len() >= 2 && title_matches_needle(&tit, &n)
        })
}

/// Parse Niri `"Windows"` + `"Workspaces"` JSON (either raw `$NIRI_SOCKET` envelope or `niri msg -j`)
/// into sorted FFXI game window targets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_niri_windows_and_workspaces(
    windows_json: &str,
    workspaces_json: &str,
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    let mut ws_output: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    let mut focused_ws_active_win: Option<u64> = None;
    if let Ok(ws_root) = serde_json::from_str::<serde_json::Value>(workspaces_json) {
        let ws_arr = ws_root
            .get("Ok")
            .and_then(|ok| ok.get("Workspaces"))
            .and_then(|w| w.as_array())
            .or_else(|| ws_root.as_array());
        if let Some(arr) = ws_arr {
            for ws in arr {
                if let (Some(id), Some(out)) = (
                    ws.get("id").and_then(|v| v.as_u64()),
                    ws.get("output").and_then(|v| v.as_str()),
                ) {
                    ws_output.insert(id, out.to_string());
                }
                if ws.get("is_focused").and_then(|v| v.as_bool()).unwrap_or(false)
                    && let Some(active_id) = ws.get("active_window_id").and_then(|v| v.as_u64())
                {
                    focused_ws_active_win = Some(active_id);
                }
            }
        }
    }

    let Ok(win_root) = serde_json::from_str::<serde_json::Value>(windows_json) else {
        return Vec::new();
    };
    let win_arr = win_root
        .get("Ok")
        .and_then(|ok| ok.get("Windows"))
        .and_then(|w| w.as_array())
        .or_else(|| win_root.as_array());
    let Some(arr) = win_arr else {
        return Vec::new();
    };

    let self_pid = std::process::id() as u64;
    let mut out = Vec::new();
    for w in arr {
        let Some(id) = w.get("id").and_then(|v| v.as_u64()) else {
            continue;
        };
        let pid = w.get("pid").and_then(|v| v.as_u64());
        if pid == Some(self_pid) {
            continue;
        }
        let pid = pid.and_then(|p| u32::try_from(p).ok()).filter(|&p| p > 1);
        let title = w
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let app_id = w
            .get("app_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !is_ffxi_wayland_window(&app_id, &title, account_names) {
            continue;
        }
        let output = w
            .get("workspace_id")
            .and_then(|v| v.as_u64())
            .and_then(|ws_id| ws_output.get(&ws_id).cloned());
        let is_focused = w
            .get("is_focused")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| focused_ws_active_win == Some(id));
        let is_floating = w
            .get("is_floating")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let size = w
            .get("layout")
            .and_then(|l| l.get("window_size"))
            .and_then(|s| s.as_array())
            .and_then(|a| {
                let rw = a.first()?.as_u64()? as u32;
                let rh = a.get(1)?.as_u64()? as u32;
                (rw >= 320 && rh >= 240).then_some((rw, rh))
            });
        let floating_pos = if is_floating {
            w.get("layout")
                .and_then(|l| l.get("tile_pos_in_workspace_view"))
                .and_then(|p| p.as_array())
                .and_then(|a| {
                    let fx = a.first()?.as_f64()?.round() as i32;
                    let fy = a.get(1)?.as_f64()?.round() as i32;
                    Some((fx, fy))
                })
        } else {
            None
        };
        out.push(WaylandWindowTarget {
            id,
            pid,
            address: None,
            title,
            app_id,
            output,
            is_focused,
            is_floating,
            size,
            floating_pos,
        });
    }
    out.sort_by_key(|w| w.id);
    out
}

/// Parse `hyprctl -j clients` JSON into sorted FFXI game window targets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hyprland_clients_json(
    clients_json: &str,
    monitors: &[MonitorInfo],
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(clients_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, c) in arr.into_iter().enumerate() {
        if c.get("mapped").and_then(|v| v.as_bool()) == Some(false)
            || c.get("hidden").and_then(|v| v.as_bool()).unwrap_or(false)
        {
            continue;
        }
        let class = c.get("class").and_then(|v| v.as_str()).unwrap_or("");
        let title = c.get("title").and_then(|v| v.as_str()).unwrap_or("");
        if !is_ffxi_wayland_window(class, title, account_names) {
            continue;
        }
        let Some(addr) = c.get("address").and_then(|v| v.as_str()) else {
            continue;
        };
        let is_focused = c
            .get("focusHistoryID")
            .and_then(|v| v.as_i64())
            .is_some_and(|h| h == 0);
        let is_floating = c.get("floating").and_then(|v| v.as_bool()).unwrap_or(false);
        let pos = c.get("at").and_then(|v| v.as_array()).and_then(|a| {
            Some((a.first()?.as_i64()? as i32, a.get(1)?.as_i64()? as i32))
        });
        let size = c.get("size").and_then(|v| v.as_array()).and_then(|a| {
            let rw = a.first()?.as_u64()? as u32;
            let rh = a.get(1)?.as_u64()? as u32;
            (rw >= 320 && rh >= 240).then_some((rw, rh))
        });
        let output = pos
            .and_then(|(px, py)| {
                let (w, h) = size.unwrap_or((640, 480));
                monitor_for_point(monitors, px + (w as i32) / 2, py + (h as i32) / 2)
            })
            .and_then(|m| m.output_name.clone());
        let pid = c
            .get("pid")
            .and_then(|v| v.as_u64())
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 1 && p != std::process::id());
        out.push(WaylandWindowTarget {
            id: u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap_or(idx as u64),
            pid,
            address: Some(addr.to_string()),
            title: title.to_string(),
            app_id: class.to_string(),
            output,
            is_focused,
            is_floating,
            size,
            floating_pos: pos,
        });
    }
    out.sort_by_key(|w| w.id);
    out
}

/// Recursively walk `swaymsg -t get_tree` JSON and extract matching FFXI window nodes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sway_tree_windows(
    tree_json: &str,
    account_names: &[&str],
) -> Vec<WaylandWindowTarget> {
    fn walk(
        node: &serde_json::Value,
        current_output: Option<&str>,
        in_floating_branch: bool,
        account_names: &[&str],
        out: &mut Vec<WaylandWindowTarget>,
    ) {
        let node_type = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let output = if node_type == "output" {
            node.get("name").and_then(|v| v.as_str()).or(current_output)
        } else {
            current_output
        };
        let is_floating = in_floating_branch || node_type == "floating_con";
        if let Some(pid) = node.get("pid").and_then(|v| v.as_u64())
            && pid > 0
            && pid != std::process::id() as u64
            && let Some(id) = node.get("id").and_then(|v| v.as_u64())
        {
            let title = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let app_id = node
                .get("app_id")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    node.get("window_properties")
                        .and_then(|wp| wp.get("class"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("");
            if is_ffxi_wayland_window(app_id, title, account_names) {
                let rect = node.get("rect");
                let rx = rect.and_then(|r| r.get("x")).and_then(|v| v.as_i64()).map(|v| v as i32);
                let ry = rect.and_then(|r| r.get("y")).and_then(|v| v.as_i64()).map(|v| v as i32);
                let rw = rect.and_then(|r| r.get("width")).and_then(|v| v.as_u64()).map(|v| v as u32);
                let rh = rect.and_then(|r| r.get("height")).and_then(|v| v.as_u64()).map(|v| v as u32);
                let size = match (rw, rh) {
                    (Some(w), Some(h)) if w >= 320 && h >= 240 => Some((w, h)),
                    _ => None,
                };
                let is_focused = node
                    .get("focused")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                out.push(WaylandWindowTarget {
                    id,
                    pid: u32::try_from(pid).ok().filter(|&p| p > 1),
                    address: None,
                    title: title.to_string(),
                    app_id: app_id.to_string(),
                    output: output.map(str::to_string),
                    is_focused,
                    is_floating,
                    size,
                    floating_pos: rx.zip(ry),
                });
            }
        }
        if let Some(children) = node.get("nodes").and_then(|v| v.as_array()) {
            for child in children {
                walk(child, output, is_floating, account_names, out);
            }
        }
        if let Some(children) = node.get("floating_nodes").and_then(|v| v.as_array()) {
            for child in children {
                walk(child, output, true, account_names, out);
            }
        }
    }

    let Ok(root) = serde_json::from_str::<serde_json::Value>(tree_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk(&root, None, false, account_names, &mut out);
    out.sort_by_key(|w| w.id);
    out
}

/// Parse `hyprctl -j activewindow` JSON:
/// - `None`: IPC / malformed JSON error (caller keeps `focusHistoryID == 0` fallback).
/// - `Some(None)`: valid empty object `{}` (empty workspace or layer-shell overlay -> no client focused).
/// - `Some(Some(addr))`: active client address to match.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hyprland_active_address(raw: &str) -> Option<Option<String>> {
    let val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let obj = val.as_object()?;
    let addr = obj
        .get("address")
        .and_then(|a| a.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(addr)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn apply_hyprland_active_address(
    wins: &mut [WaylandWindowTarget],
    active_addr: Option<&str>,
) {
    for w in wins {
        w.is_focused = active_addr.is_some_and(|addr| w.address.as_deref() == Some(addr));
    }
}

/// Query all live FFXI windows (including native `is_focused` state) via direct Wayland
/// compositor IPC (Niri / Hyprland / Sway). Returns `None` if compositor IPC is unavailable.
pub fn query_linux_compositor_ffxi_windows(
    compositor: LinuxCompositor,
    monitors: &[MonitorInfo],
    account_names: &[&str],
) -> Option<Vec<WaylandWindowTarget>> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (compositor, monitors, account_names);
        None
    }

    #[cfg(target_os = "linux")]
    match compositor {
        LinuxCompositor::Niri => linux_ipc::query_niri_windows_and_workspaces_opt(account_names),
        LinuxCompositor::Hyprland => {
            let raw = linux_ipc::query_hyprland_clients_json()?;
            let mut wins = parse_hyprland_clients_json(&raw, monitors, account_names);
            if let Some(active_opt) = linux_ipc::query_hyprland_active_address() {
                apply_hyprland_active_address(&mut wins, active_opt.as_deref());
            }
            Some(wins)
        }
        LinuxCompositor::Sway => {
            let raw = linux_ipc::query_sway_tree_json()?;
            Some(parse_sway_tree_windows(&raw, account_names))
        }
        _ => None,
    }
}

/// Resolve per-account compositor focus from live `WaylandWindowTarget`s in two strict passes:
/// 1. Live host `window_title` (`Telemetry.window_title`) or exact character/account title matches
///    claim their compositor window first.
/// 2. Remaining unclaimed windows (e.g. generic `"FINAL FANTASY XI"`) map in order ONLY to
///    visible (`!window_hidden`) accounts so a hidden Ghost account never steals a visible alt's focus.
pub fn resolve_account_focus_states_with_titles(
    windows: &[WaylandWindowTarget],
    live_accounts: &[(&str, Option<&str>, bool)],
) -> Vec<bool> {
    let mut focused = vec![false; live_accounts.len()];
    let mut claimed_win = vec![false; windows.len()];
    let mut matched_acc = vec![false; live_accounts.len()];

    // Pass 1a: exact live Win32 HWND title match (`Telemetry.window_title`) when distinct from generic title
    for (ai, &(_acc_name, live_title, _hidden)) in live_accounts.iter().enumerate() {
        let Some(lt) = live_title.map(str::trim).filter(|s| {
            s.len() >= 2
                && !s.eq_ignore_ascii_case("final fantasy xi")
                && !s.eq_ignore_ascii_case("playonline")
        }) else {
            continue;
        };
        let lt_low = lt.to_ascii_lowercase();
        if let Some((wi, w)) = windows
            .iter()
            .enumerate()
            .find(|(wi, w)| !claimed_win[*wi] && w.title.trim().to_ascii_lowercase() == lt_low)
        {
            claimed_win[wi] = true;
            matched_acc[ai] = true;
            focused[ai] = w.is_focused;
        }
    }

    // Pass 1b: account/character name prefix match
    for (ai, &(acc_name, _live_title, _hidden)) in live_accounts.iter().enumerate() {
        if matched_acc[ai] {
            continue;
        }
        let needle = acc_name.trim().to_ascii_lowercase();
        if needle.len() < 2 {
            continue;
        }
        if let Some((wi, w)) = windows
            .iter()
            .enumerate()
            .find(|(wi, w)| !claimed_win[*wi] && title_matches_needle(&w.title, &needle))
        {
            claimed_win[wi] = true;
            matched_acc[ai] = true;
            focused[ai] = w.is_focused;
        }
    }

    // Pass 2: unclaimed windows -> remaining non-hidden live accounts in spawn order
    let mut unclaimed_iter = windows
        .iter()
        .enumerate()
        .filter(|(wi, _)| !claimed_win[*wi])
        .map(|(_, w)| w);
    for (ai, &(_acc_name, _live_title, hidden)) in live_accounts.iter().enumerate() {
        if matched_acc[ai] || hidden {
            continue;
        }
        if let Some(w) = unclaimed_iter.next() {
            focused[ai] = w.is_focused;
        }
    }

    focused
}

fn is_generic_ffxi_window_title(title: &str) -> bool {
    let t = title.trim();
    t.len() < 2
        || t.eq_ignore_ascii_case("final fantasy xi")
        || t.eq_ignore_ascii_case("playonline")
}

fn is_claimed_by_other_known_title(
    win_title: &str,
    own_account_lower: &str,
    own_live_title_lower: Option<&str>,
    known_titles: &[&str],
) -> bool {
    if is_generic_ffxi_window_title(win_title) {
        return false;
    }
    let wt_lower = win_title.trim().to_ascii_lowercase();
    known_titles.iter().any(|raw| {
        let other = raw.trim();
        if is_generic_ffxi_window_title(other) {
            return false;
        }
        let other_lower = other.to_ascii_lowercase();
        if (!own_account_lower.is_empty() && other_lower == own_account_lower)
            || own_live_title_lower == Some(other_lower.as_str())
        {
            return false;
        }
        wt_lower == other_lower || title_matches_needle(win_title, &other_lower)
    })
}

/// Match a running account to its Wayland game window (by live/account title match first,
/// then visible spawn-order `slot_index` — never falling back to `windows[0]` when `slot_index > 0`).
pub fn match_ffxi_wayland_window_with_title<'a>(
    windows: &'a [WaylandWindowTarget],
    account_name: &str,
    live_title: Option<&str>,
    slot_index: usize,
) -> Option<&'a WaylandWindowTarget> {
    match_ffxi_wayland_window_with_known_titles(windows, account_name, live_title, &[], slot_index)
}

/// Like [`match_ffxi_wayland_window_with_title`], additionally excluding windows whose title
/// matches another known account or live character title before positional `slot_index` fallback.
pub fn match_ffxi_wayland_window_with_known_titles<'a>(
    windows: &'a [WaylandWindowTarget],
    account_name: &str,
    live_title: Option<&str>,
    known_titles: &[&str],
    slot_index: usize,
) -> Option<&'a WaylandWindowTarget> {
    let own_live_lower = live_title
        .map(str::trim)
        .filter(|s| !is_generic_ffxi_window_title(s))
        .map(str::to_ascii_lowercase);
    if let Some(ref lt_low) = own_live_lower
        && let Some(hit) = windows
            .iter()
            .find(|w| w.title.trim().to_ascii_lowercase() == *lt_low)
    {
        return Some(hit);
    }
    let needle = account_name.trim().to_ascii_lowercase();
    if needle.len() >= 2
        && let Some(hit) = windows.iter().find(|w| title_matches_needle(&w.title, &needle))
    {
        return Some(hit);
    }

    if let Some(w) = windows.get(slot_index)
        && !is_claimed_by_other_known_title(&w.title, &needle, own_live_lower.as_deref(), known_titles)
    {
        return Some(w);
    }

    let unclaimed: Vec<&WaylandWindowTarget> = windows
        .iter()
        .filter(|w| {
            !is_claimed_by_other_known_title(
                &w.title,
                &needle,
                own_live_lower.as_deref(),
                known_titles,
            )
        })
        .collect();
    if let Some(w) = unclaimed.get(slot_index).copied() {
        return Some(w);
    }
    let other_claimed = windows.len().saturating_sub(unclaimed.len());
    slot_index
        .checked_sub(other_claimed)
        .and_then(|idx| unclaimed.get(idx).copied())
}

