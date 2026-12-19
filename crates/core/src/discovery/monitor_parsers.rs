//! Display geometry JSON/text parsers for Linux Wayland compositors and X11 (`xrandr`).

#[cfg(any(target_os = "linux", test))]
use super::monitors::RawMonitor;
#[cfg(test)]
use super::monitors::finalize_monitors;

/// Parse Niri IPC `"Outputs"` JSON (both socket `{"Ok":{"Outputs":{...}}}` and `niri msg --json outputs`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_niri_outputs_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let map = root
        .get("Ok")
        .and_then(|ok| ok.get("Outputs"))
        .and_then(|o| o.as_object())
        .or_else(|| root.as_object());
    let Some(map) = map else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, val) in map {
        let Some(logical) = val.get("logical").and_then(|l| l.as_object()) else {
            continue;
        };
        let Some(w) = logical.get("width").and_then(|v| v.as_i64()) else {
            continue;
        };
        let Some(h) = logical.get("height").and_then(|v| v.as_i64()) else {
            continue;
        };
        let x = logical.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = logical.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let scale = logical
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let scale_percent = (scale * 100.0).round().clamp(50.0, 400.0) as u16;
        let name = val
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(key.as_str())
            .to_string();
        let focused = val
            .get("is_focused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(RawMonitor {
            output_name: Some(name),
            x,
            y,
            width: w as i32,
            height: h as i32,
            scale_percent,
            primary: focused,
        });
    }
    out
}

/// Parse Hyprland `j/monitors` JSON (applies Wayland logical scaling + 90°/270° transform swap).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hyprland_monitors_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if val.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let Some(pw) = val.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = val.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let transform = val.get("transform").and_then(|v| v.as_i64()).unwrap_or(0);
        let (rw, rh) = if transform.rem_euclid(2) == 1 {
            (ph, pw)
        } else {
            (pw, ph)
        };
        let width = (rw / scale).round() as i32;
        let height = (rh / scale).round() as i32;
        let x = val.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = val.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let focused = val
            .get("focused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width,
            height,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary: focused,
        });
    }
    out
}

/// Parse Sway / i3 `GET_OUTPUTS` IPC JSON array.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sway_outputs_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val.get("active").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let Some(rect) = val.get("rect").and_then(|r| r.as_object()) else {
            continue;
        };
        let Some(w) = rect.get("width").and_then(|v| v.as_i64()) else {
            continue;
        };
        let Some(h) = rect.get("height").and_then(|v| v.as_i64()) else {
            continue;
        };
        let x = rect.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = rect.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let primary = val
            .get("primary")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || val
                .get("focused")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: w as i32,
            height: h as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary,
        });
    }
    out
}

/// Parse KDE Plasma 6 `kscreen-doctor --json` output.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_kscreen_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = root.get("outputs").and_then(|o| o.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let Some(sz) = val.get("size").and_then(|s| s.as_object()) else {
            continue;
        };
        let Some(pw) = sz.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = sz.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let pos = val.get("pos").and_then(|p| p.as_object());
        let x = pos
            .and_then(|p| p.get("x"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let y = pos
            .and_then(|p| p.get("y"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        let primary = val
            .get("primary")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || val.get("priority").and_then(|v| v.as_i64()) == Some(1);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: (pw / scale).round() as i32,
            height: (ph / scale).round() as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary,
        });
    }
    out
}

/// Parse generic wlroots `wlr-randr --json` output.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_wlr_randr_json(raw: &str) -> Vec<RawMonitor> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for val in arr {
        if !val
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let mode = val
            .get("modes")
            .and_then(|m| m.as_array())
            .and_then(|modes| {
                modes
                    .iter()
                    .find(|m| m.get("current").and_then(|v| v.as_bool()).unwrap_or(false))
            });
        let Some(mode) = mode else {
            continue;
        };
        let Some(pw) = mode.get("width").and_then(|v| v.as_f64()) else {
            continue;
        };
        let Some(ph) = mode.get("height").and_then(|v| v.as_f64()) else {
            continue;
        };
        let scale = val
            .get("scale")
            .and_then(|v| v.as_f64())
            .filter(|&s| s > 0.05)
            .unwrap_or(1.0);
        let transform = val
            .get("transform")
            .and_then(|v| v.as_str())
            .unwrap_or("normal");
        let rotated = transform.contains("90") || transform.contains("270");
        let (rw, rh) = if rotated { (ph, pw) } else { (pw, ph) };
        let pos = val.get("position").and_then(|p| p.as_object());
        let x = pos
            .and_then(|p| p.get("x"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let y = pos
            .and_then(|p| p.get("y"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let name = val.get("name").and_then(|v| v.as_str()).map(str::to_string);
        out.push(RawMonitor {
            output_name: name,
            x,
            y,
            width: (rw / scale).round() as i32,
            height: (rh / scale).round() as i32,
            scale_percent: (scale * 100.0).round().clamp(50.0, 400.0) as u16,
            primary: false,
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn skip_gvariant_str(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i < bytes.len() {
                    i += s[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
            b'\'' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

#[cfg(any(target_os = "linux", test))]
fn find_matching_gvariant_delim(s: &str, open_pos: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = open_pos;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            i = skip_gvariant_str(s, i);
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_mode_wh_from_str(mode_id: &str) -> Option<(f64, f64)> {
    let (wh, _hz) = mode_id.split_once('@')?;
    let (ws, hs) = wh.split_once('x')?;
    let w = ws.parse::<u32>().ok()?;
    let h = hs.parse::<u32>().ok()?;
    (w >= 320 && h >= 240).then_some((w as f64, h as f64))
}

#[cfg(any(target_os = "linux", test))]
fn parse_gvariant_is_current_prop(dict_inner: &str) -> Option<bool> {
    let bytes = dict_inner.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' | b'<' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' | b'>' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'\'' => {
                let end = skip_gvariant_str(dict_inner, i);
                if depth == 0 && &dict_inner[i..end] == "'is-current'" {
                    let mut j = end;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b':') {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        let has_angle = bytes.get(j) == Some(&b'<');
                        if has_angle {
                            j += 1;
                        }
                        let val_start = j;
                        while j < bytes.len()
                            && !matches!(bytes[j], b'>' | b',' | b'}' | b')' | b']')
                        {
                            j += 1;
                        }
                        let val = dict_inner[val_start..j].trim();
                        return match val {
                            "true" | "boolean true" => Some(true),
                            "false" | "boolean false" => Some(false),
                            _ => None,
                        };
                    }
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_mutter_mode_tuple_if_current(mode_inner: &str) -> Option<(f64, f64)> {
    let bytes = mode_inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    let str_end = skip_gvariant_str(mode_inner, i);
    let mode_id = &mode_inner[i + 1..str_end.saturating_sub(1)];
    let mut mode_wh = parse_mode_wh_from_str(mode_id);

    // Fallback to the 2nd/3rd numeric fields `(id, width, height, ...)` when mode_id omits `WxH@fps`.
    if mode_wh.is_none() {
        let mut rest = mode_inner[str_end..].split(',');
        let _ = rest.next();
        if let (Some(ws), Some(hs)) = (rest.next(), rest.next())
            && let (Ok(w), Ok(h)) = (
                ws.trim().trim_start_matches("int32 ").parse::<u32>(),
                hs.trim().trim_start_matches("int32 ").parse::<u32>(),
            )
            && w >= 320
            && h >= 240
        {
            mode_wh = Some((w as f64, h as f64));
        }
    }

    // Locate the mode properties `{...}` dictionary at top level of the mode tuple.
    let mut scan = str_end;
    let mut depth = 0usize;
    while scan < bytes.len() {
        match bytes[scan] {
            b'\'' => scan = skip_gvariant_str(mode_inner, scan),
            b'(' | b'[' => {
                depth += 1;
                scan += 1;
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                scan += 1;
            }
            b'{' if depth == 0 => {
                let dict_end = find_matching_gvariant_delim(mode_inner, scan, b'{', b'}')?;
                if parse_gvariant_is_current_prop(&mode_inner[scan + 1..dict_end]) == Some(true) {
                    return mode_wh;
                }
                scan = dict_end + 1;
            }
            _ => scan += 1,
        }
    }
    None
}

/// Parse GNOME Mutter `gdctl show` output or `org.gnome.Mutter.DisplayConfig.GetCurrentState`
/// GVariant text logical-monitor tuples `(x, y, scale, transform, primary, [('DP-1', ...)])`
/// combined with current physical modes `'WxH@fps'`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_mutter_display_config_text(text: &str) -> Vec<RawMonitor> {
    use std::collections::HashMap;
    let mut current_modes: HashMap<String, (f64, f64)> = HashMap::new();
    let bytes = text.as_bytes();

    // 1. Scan structured physical monitor entries `(('<connector>', ...), [ (<mode>), ... ], { ... })`
    // without arbitrary fixed byte lookbacks.
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            i = skip_gvariant_str(text, i);
            continue;
        }
        if bytes[i] == b'(' {
            let mut inner_start = i + 1;
            while inner_start < bytes.len() && bytes[inner_start].is_ascii_whitespace() {
                inner_start += 1;
            }
            if bytes.get(inner_start) == Some(&b'(') {
                let mut quote_pos = inner_start + 1;
                while quote_pos < bytes.len() && bytes[quote_pos].is_ascii_whitespace() {
                    quote_pos += 1;
                }
                if bytes.get(quote_pos) == Some(&b'\'')
                    && let Some(mon_end) = find_matching_gvariant_delim(text, i, b'(', b')')
                    && let Some(conn_end) =
                        find_matching_gvariant_delim(text, inner_start, b'(', b')')
                    && conn_end < mon_end
                {
                    let conn_str_end = skip_gvariant_str(text, quote_pos);
                    let conn_name = &text[quote_pos + 1..conn_str_end.saturating_sub(1)];
                    if !conn_name.is_empty() && !conn_name.contains('@') {
                        let mut m = conn_end + 1;
                        while m < mon_end
                            && (bytes[m].is_ascii_whitespace() || bytes[m] == b',')
                        {
                            m += 1;
                        }
                        if bytes.get(m) == Some(&b'[')
                            && let Some(modes_end) =
                                find_matching_gvariant_delim(text, m, b'[', b']')
                            && modes_end < mon_end
                        {
                            let mut cur = m + 1;
                            while cur < modes_end {
                                match bytes[cur] {
                                    b'\'' => cur = skip_gvariant_str(text, cur),
                                    b'(' => {
                                        let Some(mode_end) =
                                            find_matching_gvariant_delim(text, cur, b'(', b')')
                                        else {
                                            break;
                                        };
                                        if mode_end > modes_end {
                                            break;
                                        }
                                        if let Some(wh) = parse_mutter_mode_tuple_if_current(
                                            &text[cur + 1..mode_end],
                                        ) {
                                            current_modes.insert(conn_name.to_string(), wh);
                                        }
                                        cur = mode_end + 1;
                                    }
                                    _ => cur += 1,
                                }
                            }
                            i = mon_end + 1;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    // 2. Scan logical monitor tuples `(x, y, scale, transform, primary, [('DP-1', ...)])`.
    let mut out = Vec::new();
    let mut cur = 0usize;
    while let Some(rel) = text[cur..].find("[('") {
        let list_pos = cur + rel;
        let after = &text[list_pos + 3..];
        let Some(q_end) = after.find('\'') else {
            break;
        };
        let connector = &after[..q_end];
        if let Some(lp) = text[..list_pos].rfind('(') {
            let fields: Vec<&str> = text[lp + 1..list_pos]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if fields.len() >= 5
                && let (Ok(x), Ok(y), Ok(scale)) = (
                    fields[0].parse::<i32>(),
                    fields[1].parse::<i32>(),
                    fields[2].parse::<f64>(),
                )
            {
                let transform = fields[3]
                    .trim_start_matches("uint32 ")
                    .parse::<i64>()
                    .unwrap_or(0);
                let primary = fields[4] == "true";
                if let Some(&(pw, ph)) = current_modes.get(connector) {
                    let s = if scale > 0.05 { scale } else { 1.0 };
                    let (rw, rh) = if transform.rem_euclid(2) == 1 {
                        (ph, pw)
                    } else {
                        (pw, ph)
                    };
                    out.push(RawMonitor {
                        output_name: Some(connector.to_string()),
                        x,
                        y,
                        width: (rw / s).round() as i32,
                        height: (rh / s).round() as i32,
                        scale_percent: (s * 100.0).round().clamp(50.0, 400.0) as u16,
                        primary,
                    });
                }
            }
        }
        cur = (list_pos + 3 + q_end).min(bytes.len());
    }
    out
}

/// Parse standard `xrandr --query` connected display geometry lines (`DP-1 connected primary 2560x1440+0+0`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_xrandr_output(text: &str) -> Vec<RawMonitor> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if tokens.next() != Some("connected") {
            continue;
        }
        let mut primary = false;
        let mut geom: Option<(i32, i32, i32, i32)> = None;
        for tok in tokens {
            if tok == "primary" {
                primary = true;
                continue;
            }
            if let Some(parsed) = parse_xrandr_geom(tok) {
                geom = Some(parsed);
                break;
            }
        }
        if let Some((width, height, x, y)) = geom {
            out.push(RawMonitor {
                output_name: Some(name.to_string()),
                x,
                y,
                width,
                height,
                scale_percent: 100,
                primary,
            });
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_xrandr_geom(tok: &str) -> Option<(i32, i32, i32, i32)> {
    let (size_part, rest) = tok.split_once('+')?;
    let (w_str, h_str) = size_part.split_once('x')?;
    let (x_str, y_str) = rest.split_once('+')?;
    let w = w_str.parse::<i32>().ok()?;
    let h = h_str.parse::<i32>().ok()?;
    let x = x_str.parse::<i32>().ok()?;
    let y = y_str.parse::<i32>().ok()?;
    (w > 0 && h > 0).then_some((w, h, x, y))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_niri_hyprland_sway_kscreen_wlr_mutter_and_xrandr_monitors() {
        let niri = r#"{
            "Ok": {
                "Outputs": {
                    "DP-2": { "name": "DP-2", "logical": { "x": 2560, "y": -200, "width": 1440, "height": 2560, "scale": 1.0 }, "is_focused": false },
                    "DP-1": { "name": "DP-1", "logical": { "x": 0, "y": 0, "width": 2560, "height": 1440, "scale": 1.5 }, "is_focused": true }
                }
            }
        }"#;
        let niri_mons = finalize_monitors(parse_niri_outputs_json(niri));
        assert_eq!(niri_mons.len(), 2);
        assert_eq!(niri_mons[0].output_name.as_deref(), Some("DP-1"));
        assert!(niri_mons[0].primary);
        assert_eq!((niri_mons[0].width, niri_mons[0].height), (2560, 1440));
        assert_eq!(niri_mons[0].scale_percent, 150);
        assert_eq!(niri_mons[0].physical_size(), (3840, 2160));
        assert_eq!(niri_mons[0].physical_to_logical(3840, 2160), (2560, 1440));
        assert_eq!(niri_mons[0].physical_to_logical(1920, 1080), (1280, 720));
        assert_eq!(niri_mons[0].scale_to_physical(1280, 720), (1920, 1080));
        assert_eq!(niri_mons[1].output_name.as_deref(), Some("DP-2"));
        assert_eq!(
            (niri_mons[1].x, niri_mons[1].y, niri_mons[1].width, niri_mons[1].height),
            (2560, -200, 1440, 2560)
        );

        let hypr = r#"[
            { "name": "DP-1", "x": 0, "y": 0, "width": 3840, "height": 2160, "scale": 1.5, "transform": 0, "focused": true, "disabled": false },
            { "name": "HDMI-A-1", "x": 2560, "y": 0, "width": 2560, "height": 1440, "scale": 1.0, "transform": 1, "focused": false, "disabled": false },
            { "name": "DP-3", "x": 0, "y": 0, "width": 1920, "height": 1080, "scale": 1.0, "transform": 0, "focused": false, "disabled": true }
        ]"#;
        let hypr_mons = finalize_monitors(parse_hyprland_monitors_json(hypr));
        assert_eq!(hypr_mons.len(), 2);
        assert_eq!((hypr_mons[0].width, hypr_mons[0].height), (2560, 1440));
        assert_eq!((hypr_mons[1].width, hypr_mons[1].height), (1440, 2560));

        let sway = r#"[
            { "name": "DP-1", "active": true, "primary": true, "rect": { "x": 0, "y": 0, "width": 3440, "height": 1440 } },
            { "name": "DP-2", "active": false, "primary": false, "rect": { "x": 0, "y": 0, "width": 1920, "height": 1080 } }
        ]"#;
        let sway_mons = finalize_monitors(parse_sway_outputs_json(sway));
        assert_eq!(sway_mons.len(), 1);
        assert_eq!((sway_mons[0].width, sway_mons[0].height), (3440, 1440));

        let kde = r#"{
            "outputs": [
                { "name": "DP-1", "enabled": true, "priority": 1, "pos": { "x": 0, "y": 0 }, "size": { "width": 3840, "height": 2160 }, "scale": 2.0 },
                { "name": "HDMI-1", "enabled": true, "priority": 2, "pos": { "x": 1920, "y": 0 }, "size": { "width": 1920, "height": 1080 }, "scale": 1.0 }
            ]
        }"#;
        let kde_mons = finalize_monitors(parse_kscreen_json(kde));
        assert_eq!(kde_mons.len(), 2);
        assert_eq!((kde_mons[0].width, kde_mons[0].height), (1920, 1080));
        assert!(kde_mons[0].primary);

        let wlr = r#"[
            { "name": "eDP-1", "enabled": true, "position": { "x": 0, "y": 0 }, "scale": 1.25, "transform": "normal", "modes": [{ "width": 2560, "height": 1600, "current": true }] }
        ]"#;
        let wlr_mons = finalize_monitors(parse_wlr_randr_json(wlr));
        assert_eq!(wlr_mons.len(), 1);
        assert_eq!((wlr_mons[0].width, wlr_mons[0].height), (2048, 1280));

        let xr = "Screen 0: minimum 320 x 200, current 4480 x 1440\n\
                  DP-1 connected primary 2560x1440+0+0 (normal left) 597mm x 336mm\n\
                  HDMI-A-1 connected 1920x1080+2560+180 (normal)\n\
                  DP-2 disconnected (normal)\n";
        let xr_mons = finalize_monitors(parse_xrandr_output(xr));
        assert_eq!(xr_mons.len(), 2);
        assert_eq!(
            (xr_mons[0].x, xr_mons[0].y, xr_mons[0].width, xr_mons[0].height),
            (0, 0, 2560, 1440)
        );
        assert_eq!(
            (xr_mons[1].x, xr_mons[1].y, xr_mons[1].width, xr_mons[1].height),
            (2560, 180, 1920, 1080)
        );

        let mutter = "(uint32 1, [(('DP-1', 'ENC', 'MOD', 'SN'), [('3840x2160@120.000', 3840, 2160, 120.0, 1.5, [1.0, 1.5], {'is-current': <true>})], {})], [(0, 0, 1.5, uint32 0, true, [('DP-1', 'ENC', 'MOD', 'SN')])], {})";
        let mutter_mons = finalize_monitors(parse_mutter_display_config_text(mutter));
        assert_eq!(mutter_mons.len(), 1);
        assert_eq!(
            (mutter_mons[0].width, mutter_mons[0].height, mutter_mons[0].scale_percent),
            (2560, 1440, 150)
        );
    }

    #[test]
    fn parse_mutter_display_config_handles_multibyte_edid_names_on_every_window_boundary() {
        // Place multi-byte UTF-8 glyphs (`″` 3B, `®` 2B, `日` 3B) across every offset (-4096, -240,
        // +64, -128) with varying byte alignments so straddling a char boundary never panics.
        for pad in 0..8usize {
            let lead = " ".repeat(pad);
            let long_pad = "日".repeat(1400);
            let edid_pad = "LG UltraGear™ 27″® ".repeat(14);
            let tail_pad = "″".repeat(25);
            let logical_pad = "日本語ディスプレイ″ ".repeat(8);
            let text = format!(
                "{lead}{long_pad}(uint32 1, [(('DP-1', 'LGD', '{edid_pad}', 'SN'), \
                 [('2560x1440@144.000', 2560, 1440, 144.0, 1.0, [1.0], {{'is-current': <true>}}){tail_pad}], {{}})], \
                 [{logical_pad}(0, 0, 1.0, uint32 0, true, [('DP-1', 'LGD', '27″', 'SN')])], {{}})"
            );
            let mons = finalize_monitors(parse_mutter_display_config_text(&text));
            assert_eq!(mons.len(), 1, "pad={pad}");
            assert_eq!(mons[0].output_name.as_deref(), Some("DP-1"));
            assert_eq!((mons[0].width, mons[0].height), (2560, 1440));
        }
    }

    #[test]
    fn parse_mutter_display_config_handles_long_mode_lists_and_strict_is_current() {
        // Build 60 dummy modes (> 6 KB) before the active mode, plus a non-current mode with
        // `'is-current': <false>, 'is-preferred': <true>` and a wide > 300-byte scales array.
        let mut modes = String::new();
        for idx in 0..60u32 {
            let hz = 30 + idx;
            modes.push_str(&format!(
                "('1920x1080@{hz}.000', 1920, 1080, {hz}.0, 1.0, [1.0, 1.25, 1.5], \
                 {{'is-current': <false>, 'is-preferred': <true>}}), "
            ));
        }
        let long_scales = (0..50)
            .map(|k| format!("{:.2}", 1.0 + (k as f64) * 0.05))
            .collect::<Vec<_>>()
            .join(", ");
        modes.push_str(&format!(
            "('3840x2160@144.000', 3840, 2160, 144.0, 1.5, [{long_scales}], \
             {{'is-preferred': <false>, 'is-current': <true>}})"
        ));
        // Followed by another non-current mode with `'is-preferred': <true>` that must NOT overwrite.
        modes.push_str(
            ", ('1280x720@60.000', 1280, 720, 60.0, 1.0, [1.0], \
             {'is-current': <false>, 'is-preferred': <true>})",
        );

        let text = format!(
            "(uint32 1, [(('HDMI-A-1', 'SAM', 'Odyssey G9', 'SN'), [{modes}], {{}})], \
             [(0, 0, 1.5, uint32 0, true, [('HDMI-A-1', 'SAM', 'Odyssey G9', 'SN')])], {{}})"
        );
        assert!(text.len() > 6000);
        let mons = finalize_monitors(parse_mutter_display_config_text(&text));
        assert_eq!(mons.len(), 1);
        assert_eq!(mons[0].output_name.as_deref(), Some("HDMI-A-1"));
        assert_eq!((mons[0].width, mons[0].height, mons[0].scale_percent), (2560, 1440, 150));
    }
}
