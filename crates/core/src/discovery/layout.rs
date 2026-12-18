//! Multi-monitor layout preset math and magnetic window snapping for the Layout Canvas.

use super::MonitorInfo;

/// Compute `(x, y, width, height)` rectangles for `"grid"`, `"main_large"`, or `"fullscreen"`
/// across a single monitor work area.
pub fn compute_layout_rects(
    preset: &str,
    count: usize,
    monitor: &MonitorInfo,
) -> Vec<(i32, i32, i32, i32)> {
    if count == 0 {
        return Vec::new();
    }
    if preset == "fullscreen" || count == 1 {
        return (0..count)
            .map(|_| (monitor.x, monitor.y, monitor.width, monitor.height))
            .collect();
    }
    if preset == "main_large" {
        let main_w = (monitor.width * 65) / 100;
        let side_w = monitor.width - main_w;
        let side_n = (count - 1) as i32;
        let side_h = (monitor.height / side_n.max(1)).max(240);
        let mut rects = Vec::with_capacity(count);
        rects.push((monitor.x, monitor.y, main_w, monitor.height));
        for i in 0..(count - 1) {
            let y = monitor.y + (i as i32) * side_h;
            let h = if i + 1 == count - 1 {
                (monitor.y + monitor.height - y).max(240)
            } else {
                side_h
            };
            rects.push((monitor.x + main_w, y, side_w, h));
        }
        return rects;
    }
    // Default grid (portrait monitors prefer stacked rows over narrow columns).
    let portrait = monitor.height > monitor.width;
    let cols = if portrait {
        match count {
            1..=3 => 1,
            _ => 2,
        }
    } else {
        match count {
            1 => 1,
            2..=4 => 2,
            _ => 3,
        }
    };
    let rows = count.div_ceil(cols);
    let cell_w = monitor.width / (cols as i32);
    let cell_h = monitor.height / (rows as i32);
    (0..count)
        .map(|i| {
            let c = (i % cols) as i32;
            let r = (i / cols) as i32;
            let x = monitor.x + c * cell_w;
            let y = monitor.y + r * cell_h;
            let w = if c + 1 == cols as i32 {
                monitor.x + monitor.width - x
            } else {
                cell_w
            };
            let h = if r + 1 == rows as i32 {
                monitor.y + monitor.height - y
            } else {
                cell_h
            };
            (x, y, w.max(320), h.max(240))
        })
        .collect()
}

/// Compute layout rects across either a chosen monitor (`Some(idx)`) or ALL attached monitors (`None`).
pub fn compute_multi_monitor_layout_rects(
    preset: &str,
    count: usize,
    monitors: &[MonitorInfo],
    selected_monitor: Option<usize>,
) -> Vec<(i32, i32, i32, i32)> {
    if count == 0 || monitors.is_empty() {
        return Vec::new();
    }
    if let Some(m) = selected_monitor.and_then(|i| monitors.get(i)) {
        return compute_layout_rects(preset, count, m);
    }
    if monitors.len() == 1 {
        return compute_layout_rects(preset, count, &monitors[0]);
    }

    match preset {
        "fullscreen" => (0..count)
            .map(|i| {
                let m = &monitors[i % monitors.len()];
                (m.x, m.y, m.width, m.height)
            })
            .collect(),
        "main_large" => {
            let mut out = Vec::with_capacity(count);
            let primary = &monitors[0];
            out.push((primary.x, primary.y, primary.width, primary.height));
            let remaining = count - 1;
            if remaining == 0 {
                return out;
            }
            let secondaries = &monitors[1..];
            let base = remaining / secondaries.len();
            let extra = remaining % secondaries.len();
            for (si, m) in secondaries.iter().enumerate() {
                let n = base + usize::from(si < extra);
                if n > 0 {
                    out.extend(compute_layout_rects("grid", n, m));
                }
            }
            out
        }
        _ => {
            // Grid across all monitors: distribute accounts evenly across every display.
            let base = count / monitors.len();
            let extra = count % monitors.len();
            let mut out = Vec::with_capacity(count);
            for (mi, m) in monitors.iter().enumerate() {
                let n = base + usize::from(mi < extra);
                if n > 0 {
                    out.extend(compute_layout_rects("grid", n, m));
                }
            }
            out
        }
    }
}

/// Return the monitor containing `(x, y)` (or the nearest monitor by center distance).
pub fn monitor_for_point(monitors: &[MonitorInfo], x: i32, y: i32) -> Option<&MonitorInfo> {
    monitors
        .iter()
        .find(|m| x >= m.x && x < m.x + m.width && y >= m.y && y < m.y + m.height)
        .or_else(|| {
            monitors.iter().min_by_key(|m| {
                let cx = m.x + m.width / 2;
                let cy = m.y + m.height / 2;
                let dx = (x - cx) as i64;
                let dy = (y - cy) as i64;
                dx * dx + dy * dy
            })
        })
}

/// Active resize handle edge on the Multi-Monitor Layout Canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeEdge {
    East,
    South,
    West,
    North,
    SouthEast,
}

/// Result of a magnetic canvas snap calculation, including optional alignment guide coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapResult {
    pub rect: (i32, i32, i32, i32),
    pub guide_x: Option<i32>,
    pub guide_y: Option<i32>,
}

fn desktop_bounds(monitors: &[MonitorInfo]) -> (i32, i32, i32, i32) {
    if monitors.is_empty() {
        return (0, 0, 1920, 1080);
    }
    let min_x = monitors.iter().map(|m| m.x).min().unwrap_or(0);
    let min_y = monitors.iter().map(|m| m.y).min().unwrap_or(0);
    let max_x = monitors.iter().map(|m| m.x + m.width).max().unwrap_or(1920);
    let max_y = monitors.iter().map(|m| m.y + m.height).max().unwrap_or(1080);
    (min_x, min_y, max_x, max_y)
}

fn monitor_overlap_area(rect: (i32, i32, i32, i32), m: &MonitorInfo) -> i64 {
    let (rx, ry, rw, rh) = rect;
    let ox = (rx + rw).min(m.x + m.width) - rx.max(m.x);
    let oy = (ry + rh).min(m.y + m.height) - ry.max(m.y);
    if ox > 0 && oy > 0 {
        (ox as i64) * (oy as i64)
    } else {
        0
    }
}

/// Collect snap guides for `raw`:
/// - Outer edges of every monitor (for cross-monitor snapping),
/// - Center/half lines only for monitors `raw` overlaps (avoiding distant snap traps),
/// - Outer edges of sibling account windows.
fn collect_smart_snap_guides(
    raw: (i32, i32, i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
) -> (Vec<i32>, Vec<i32>) {
    let mut x_lines: Vec<i32> = Vec::with_capacity(monitors.len() * 3 + siblings.len() * 2);
    let mut y_lines: Vec<i32> = Vec::with_capacity(monitors.len() * 3 + siblings.len() * 2);

    let mut any_overlap = false;
    for m in monitors {
        x_lines.push(m.x);
        x_lines.push(m.x + m.width);
        y_lines.push(m.y);
        y_lines.push(m.y + m.height);
        if monitor_overlap_area(raw, m) > 0 {
            any_overlap = true;
            x_lines.push(m.x + m.width / 2);
            y_lines.push(m.y + m.height / 2);
        }
    }
    if !any_overlap
        && let Some(nearest) = monitor_for_point(monitors, raw.0 + raw.2 / 2, raw.1 + raw.3 / 2)
    {
        x_lines.push(nearest.x + nearest.width / 2);
        y_lines.push(nearest.y + nearest.height / 2);
    }

    for &(sx, sy, sw, sh) in siblings {
        x_lines.push(sx);
        x_lines.push(sx + sw);
        y_lines.push(sy);
        y_lines.push(sy + sh);
    }

    x_lines.sort_unstable();
    x_lines.dedup();
    y_lines.sort_unstable();
    y_lines.dedup();
    (x_lines, y_lines)
}

fn clamp_origin_to_desktop(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    monitors: &[MonitorInfo],
) -> (i32, i32) {
    let (min_x, min_y, max_x, max_y) = desktop_bounds(monitors);
    let keep_w = w.min(200);
    let keep_h = h.min(160);
    let cx = x.clamp(min_x, (max_x - keep_w).max(min_x));
    let cy = y.clamp(min_y, (max_y - keep_h).max(min_y));
    (cx, cy)
}

fn snap_axis_move(
    pos: i32,
    span: i32,
    lines: &[i32],
    thresh: i32,
    active_origin_span: Option<(i32, i32)>,
) -> Option<(i32, i32)> {
    let mut best: Option<(i32, i32, bool)> = None; // (delta, guide, is_leading)
    for &line in lines {
        for (cand, is_leading) in [(line - pos, true), (line - (pos + span), false)] {
            if cand.abs() > thresh {
                continue;
            }
            if !is_leading
                && let Some((mon_origin, mon_span)) = active_origin_span
                && span >= mon_span
                && pos + cand < mon_origin
                && (mon_origin - pos).abs() <= thresh
            {
                continue;
            }
            let better = match best {
                None => true,
                Some((b, _, b_lead)) => {
                    cand.abs() < b.abs() || (cand.abs() == b.abs() && is_leading && !b_lead)
                }
            };
            if better {
                best = Some((cand, line, is_leading));
            }
        }
    }
    best.map(|(delta, line, _)| (delta, line))
}

fn snap_axis_edge(edge_pos: i32, lines: &[i32], thresh: i32) -> Option<(i32, i32)> {
    let mut best: Option<(i32, i32)> = None;
    for &line in lines {
        let cand = line - edge_pos;
        if cand.abs() <= thresh && best.is_none_or(|(b, _)| cand.abs() < b.abs()) {
            best = Some((cand, line));
        }
    }
    best
}

/// Magnetic window move-snapping for the interactive Multi-Monitor Layout Canvas.
///
/// Clamps the window inside the virtual desktop union and snaps left/right/top/bottom edges
/// to monitor borders, overlapping monitor midpoints, and sibling account window edges within
/// `threshold` desktop pixels (disabled when holding `Alt`).
pub fn snap_window_rect(
    raw: (i32, i32, i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
    threshold: i32,
    snap_enabled: bool,
) -> SnapResult {
    let (raw_x, raw_y, w, h) = raw;
    let (mut x, mut y) = clamp_origin_to_desktop(raw_x, raw_y, w, h, monitors);
    if !snap_enabled {
        return SnapResult {
            rect: (x, y, w, h),
            guide_x: None,
            guide_y: None,
        };
    }

    let thresh = threshold.max(12);
    let (x_lines, y_lines) = collect_smart_snap_guides((x, y, w, h), monitors, siblings);
    let active_mon = monitors
        .iter()
        .max_by_key(|m| monitor_overlap_area((x, y, w, h), m));

    let guide_x = snap_axis_move(x, w, &x_lines, thresh, active_mon.map(|m| (m.x, m.width)))
        .map(|(dx, line)| {
            x += dx;
            line
        });
    let guide_y = snap_axis_move(y, h, &y_lines, thresh, active_mon.map(|m| (m.y, m.height)))
        .map(|(dy, line)| {
            y += dy;
            line
        });

    let (fx, fy) = clamp_origin_to_desktop(x, y, w, h, monitors);
    SnapResult {
        rect: (fx, fy, w, h),
        guide_x: (fx == x).then_some(guide_x).flatten(),
        guide_y: (fy == y).then_some(guide_y).flatten(),
    }
}

/// Magnetic edge/corner resize snapping for the interactive Multi-Monitor Layout Canvas.
pub fn snap_resize_edge(
    orig: (i32, i32, i32, i32),
    edge: ResizeEdge,
    delta: (i32, i32),
    monitors: &[MonitorInfo],
    siblings: &[(i32, i32, i32, i32)],
    threshold: i32,
    snap_enabled: bool,
) -> SnapResult {
    const MIN_W: i32 = 640;
    const MAX_W: i32 = 7680;
    const MIN_H: i32 = 480;
    const MAX_H: i32 = 4320;

    let (ox, oy, ow, oh) = orig;
    let (dx, dy) = delta;
    let orig_right = ox + ow;
    let orig_bottom = oy + oh;
    let (min_x, min_y, max_x, max_y) = desktop_bounds(monitors);

    let (mut x, mut y, mut w, mut h) = (ox, oy, ow, oh);

    match edge {
        ResizeEdge::East => {
            w = (ow + dx).clamp(MIN_W, MAX_W);
        }
        ResizeEdge::South => {
            h = (oh + dy).clamp(MIN_H, MAX_H);
        }
        ResizeEdge::West => {
            let max_left = orig_right - MIN_W;
            let min_left = (orig_right - MAX_W).max(min_x).min(max_left);
            x = (ox + dx).clamp(min_left, max_left);
            w = orig_right - x;
        }
        ResizeEdge::North => {
            let max_top = orig_bottom - MIN_H;
            let min_top = (orig_bottom - MAX_H).max(min_y).min(max_top);
            y = (oy + dy).clamp(min_top, max_top);
            h = orig_bottom - y;
        }
        ResizeEdge::SouthEast => {
            w = (ow + dx).clamp(MIN_W, MAX_W);
            h = (oh + dy).clamp(MIN_H, MAX_H);
        }
    }

    // Clamp East/South edges softly to desktop union if desktop is large enough.
    if matches!(edge, ResizeEdge::East | ResizeEdge::SouthEast)
        && x + w > max_x
        && max_x - x >= MIN_W
    {
        w = (max_x - x).clamp(MIN_W, MAX_W);
    }
    if matches!(edge, ResizeEdge::South | ResizeEdge::SouthEast)
        && y + h > max_y
        && max_y - y >= MIN_H
    {
        h = (max_y - y).clamp(MIN_H, MAX_H);
    }

    if !snap_enabled {
        return SnapResult {
            rect: (x, y, w, h),
            guide_x: None,
            guide_y: None,
        };
    }

    let thresh = threshold.max(12);
    let (x_lines, y_lines) = collect_smart_snap_guides((x, y, w, h), monitors, siblings);

    let guide_x = match edge {
        ResizeEdge::East | ResizeEdge::SouthEast => snap_axis_edge(x + w, &x_lines, thresh)
            .and_then(|(d, line)| {
                let nw = w + d;
                (MIN_W..=MAX_W).contains(&nw).then(|| {
                    w = nw;
                    line
                })
            }),
        ResizeEdge::West => snap_axis_edge(x, &x_lines, thresh).and_then(|(d, line)| {
            let nx = x + d;
            let nw = orig_right - nx;
            ((MIN_W..=MAX_W).contains(&nw) && nx >= min_x).then(|| {
                x = nx;
                w = nw;
                line
            })
        }),
        ResizeEdge::North | ResizeEdge::South => None,
    };

    let guide_y = match edge {
        ResizeEdge::South | ResizeEdge::SouthEast => snap_axis_edge(y + h, &y_lines, thresh)
            .and_then(|(d, line)| {
                let nh = h + d;
                (MIN_H..=MAX_H).contains(&nh).then(|| {
                    h = nh;
                    line
                })
            }),
        ResizeEdge::North => snap_axis_edge(y, &y_lines, thresh).and_then(|(d, line)| {
            let ny = y + d;
            let nh = orig_bottom - ny;
            ((MIN_H..=MAX_H).contains(&nh) && ny >= min_y).then(|| {
                y = ny;
                h = nh;
                line
            })
        }),
        ResizeEdge::East | ResizeEdge::West => None,
    };

    SnapResult {
        rect: (x, y, w, h),
        guide_x,
        guide_y,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_clean_grid_tile_origins_with_monitor_offset() {
        let mon = MonitorInfo {
            index: 0,
            output_name: Some("DP-1".into()),
            label: "Display 1 (Primary)".into(),
            x: 0,
            y: 0,
            width: 3840,
            height: 2112,
            scale_percent: 100,
            primary: true,
        };
        let origins = |n, m: &MonitorInfo| -> Vec<(i32, i32)> {
            compute_layout_rects("grid", n, m)
                .into_iter()
                .map(|(x, y, _, _)| (x, y))
                .collect()
        };
        assert_eq!(origins(0, &mon), Vec::<(i32, i32)>::new());
        assert_eq!(origins(1, &mon), vec![(0, 0)]);
        assert_eq!(origins(2, &mon), vec![(0, 0), (1920, 0)]);
        assert_eq!(
            origins(4, &mon),
            vec![(0, 0), (1920, 0), (0, 1056), (1920, 1056)]
        );
        assert_eq!(
            origins(6, &mon),
            vec![
                (0, 0),
                (1280, 0),
                (2560, 0),
                (0, 1056),
                (1280, 1056),
                (2560, 1056)
            ]
        );

        let secondary = MonitorInfo {
            index: 1,
            output_name: Some("HDMI-A-1".into()),
            label: "Display 2".into(),
            x: -1920,
            y: 120,
            width: 1920,
            height: 1080,
            scale_percent: 100,
            primary: false,
        };
        assert_eq!(origins(2, &secondary), vec![(-1920, 120), (-960, 120)]);

        let main_large = compute_layout_rects("main_large", 3, &mon);
        assert_eq!(main_large.len(), 3);
        assert_eq!(main_large[0], (0, 0, 2496, 2112));
        assert_eq!(main_large[1], (2496, 0, 1344, 1056));
        assert_eq!(main_large[2], (2496, 1056, 1344, 1056));

        let snapped_edge =
            snap_window_rect((12, 14, 1920, 1080), std::slice::from_ref(&mon), &[], 60, true);
        assert_eq!(snapped_edge.rect, (0, 0, 1920, 1080));
        assert_eq!((snapped_edge.guide_x, snapped_edge.guide_y), (Some(0), Some(0)));

        let snapped_half =
            snap_window_rect((1955, 1020, 1920, 1056), std::slice::from_ref(&mon), &[], 60, true);
        assert_eq!(snapped_half.rect, (1920, 1056, 1920, 1056));

        let snapped_sibling = snap_window_rect(
            (1310, 12, 1280, 720),
            std::slice::from_ref(&mon),
            &[(0, 0, 1280, 720)],
            60,
            true,
        );
        assert_eq!(snapped_sibling.rect, (1280, 0, 1280, 720));

        let snapped_resize = snap_resize_edge(
            (0, 0, 1890, 1090),
            ResizeEdge::SouthEast,
            (0, 0),
            std::slice::from_ref(&mon),
            &[],
            60,
            true,
        );
        assert_eq!(snapped_resize.rect, (0, 0, 1920, 1056));

        let unsnapped =
            snap_window_rect((12, 14, 1920, 1080), std::slice::from_ref(&mon), &[], 60, false);
        assert_eq!(unsnapped.rect, (12, 14, 1920, 1080));
        assert_eq!((unsnapped.guide_x, unsnapped.guide_y), (None, None));
    }

    #[test]
    fn multi_monitor_layout_smart_snapping_clamping_and_four_edge_resize() {
        let monitors = vec![
            MonitorInfo {
                index: 0,
                output_name: Some("DP-1".into()),
                label: "Display 1 (Primary)".into(),
                x: 0,
                y: 0,
                width: 3840,
                height: 2112,
                scale_percent: 100,
                primary: true,
            },
            MonitorInfo {
                index: 1,
                output_name: Some("DP-2".into()),
                label: "Display 2".into(),
                x: 3840,
                y: -200,
                width: 1440,
                height: 2512,
                scale_percent: 100,
                primary: false,
            },
            MonitorInfo {
                index: 2,
                output_name: Some("HDMI-A-1".into()),
                label: "Display 3".into(),
                x: 640,
                y: -1392,
                width: 2560,
                height: 1392,
                scale_percent: 100,
                primary: false,
            },
        ];

        let fs_all = compute_multi_monitor_layout_rects("fullscreen", 3, &monitors, None);
        assert_eq!(
            fs_all,
            vec![
                (0, 0, 3840, 2112),
                (3840, -200, 1440, 2512),
                (640, -1392, 2560, 1392),
            ]
        );
        let main_all = compute_multi_monitor_layout_rects("main_large", 3, &monitors, None);
        assert_eq!(main_all[0], (0, 0, 3840, 2112));
        assert_eq!(main_all[1], (3840, -200, 1440, 2512));
        assert_eq!(main_all[2], (640, -1392, 2560, 1392));

        let portrait_grid = compute_multi_monitor_layout_rects("grid", 2, &monitors, Some(1));
        assert_eq!(portrait_grid[0], (3840, -200, 1440, 1256));
        assert_eq!(portrait_grid[1], (3840, 1056, 1440, 1256));

        let tall = snap_window_rect((10, 15, 3840, 2160), &monitors[..1], &[], 80, true);
        assert_eq!(tall.rect, (0, 0, 3840, 2160));
        assert_eq!(tall.guide_y, Some(0));

        let free_quarter = snap_window_rect((960, 250, 1280, 720), &monitors[..1], &[], 80, true);
        assert_eq!(free_quarter.rect, (960, 250, 1280, 720));
        assert_eq!((free_quarter.guide_x, free_quarter.guide_y), (None, None));

        let clamped_neg = snap_window_rect((-9999, -9999, 1280, 720), &monitors, &[], 60, false);
        assert_eq!(clamped_neg.rect.0, 0);
        assert_eq!(clamped_neg.rect.1, -1392);
        let clamped_pos = snap_window_rect((99999, 99999, 1280, 720), &monitors, &[], 60, false);
        assert!(clamped_pos.rect.0 < 5280 && clamped_pos.rect.1 < 2312);

        let res_w = snap_resize_edge(
            (1920, 0, 1920, 1056),
            ResizeEdge::West,
            (-1900, 0),
            &monitors[..1],
            &[],
            60,
            true,
        );
        assert_eq!(res_w.rect, (0, 0, 3840, 1056));
        assert_eq!(res_w.guide_x, Some(0));

        let res_n = snap_resize_edge(
            (0, 1056, 1920, 1056),
            ResizeEdge::North,
            (0, -1035),
            &monitors[..1],
            &[],
            60,
            true,
        );
        assert_eq!(res_n.rect, (0, 0, 1920, 2112));
        assert_eq!(res_n.guide_y, Some(0));

        let res_min = snap_resize_edge(
            (0, 0, 1000, 800),
            ResizeEdge::West,
            (900, 0),
            &monitors[..1],
            &[],
            60,
            false,
        );
        assert_eq!(res_min.rect, (360, 0, 640, 800));

        assert_eq!(monitor_for_point(&monitors, 4000, 100).map(|m| m.index), Some(1));
        assert_eq!(monitor_for_point(&monitors, 1000, -500).map(|m| m.index), Some(2));
    }

    #[test]
    fn west_and_north_resize_never_panics_on_narrow_dwm_or_offscreen_windows() {
        let mon = MonitorInfo {
            index: 0,
            output_name: Some("DP-1".into()),
            label: "Display 1 (Primary)".into(),
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            scale_percent: 150,
            primary: true,
        };
        let mons = std::slice::from_ref(&mon);

        // Windows DWM -7/-8 invisible border on a 640x480 remembered window.
        for snap in [false, true] {
            let dwm_w = snap_resize_edge((-7, -8, 640, 480), ResizeEdge::West, (-20, 0), mons, &[], 40, snap);
            assert_eq!(dwm_w.rect.2, 640);
            assert_eq!(dwm_w.rect.0 + dwm_w.rect.2, 633);

            let dwm_n = snap_resize_edge((-7, -8, 640, 480), ResizeEdge::North, (0, -20), mons, &[], 40, snap);
            assert_eq!(dwm_n.rect.3, 480);
            assert_eq!(dwm_n.rect.1 + dwm_n.rect.3, 472);

            // Narrow HiDPI logical window (< MIN_W x MIN_H).
            let hidpi_w = snap_resize_edge((0, 0, 533, 400), ResizeEdge::West, (-50, 0), mons, &[], 40, snap);
            assert_eq!(hidpi_w.rect.2, 640);
            assert_eq!(hidpi_w.rect.0, 533 - 640);

            let hidpi_n = snap_resize_edge((0, 0, 533, 400), ResizeEdge::North, (0, -50), mons, &[], 40, snap);
            assert_eq!(hidpi_n.rect.3, 480);
            assert_eq!(hidpi_n.rect.1, 400 - 480);

            // Window left behind on an unplugged left/top monitor.
            let off_w = snap_resize_edge((-1280, -720, 800, 600), ResizeEdge::West, (100, 0), mons, &[], 40, snap);
            assert_eq!(off_w.rect.2, 640);
            assert_eq!(off_w.rect.0 + off_w.rect.2, -480);

            let off_n = snap_resize_edge((-1280, -720, 800, 600), ResizeEdge::North, (0, 100), mons, &[], 40, snap);
            assert_eq!(off_n.rect.3, 480);
            assert_eq!(off_n.rect.1 + off_n.rect.3, -120);
        }
    }
}
