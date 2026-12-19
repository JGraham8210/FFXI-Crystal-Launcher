use crate::assets::CrystalAssets;
use crate::widgets::{is_bidi_control, spawn_path_picker};
use crate::{CrystalApp, RailMenu};
use crystal_core::{
    ffxiah_server_id, i18n_fmt as fmt, is_japanese, t, windows_desktop, AppSnapshot, Engine,
    EngineAction, HookUpdateState, LogEntry, MonitorInfo, ReleaseUpdateState, VanaClock,
};
use crystal_ipc::LogLevel;
use gpui_kit::*;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, Default)]
struct CloseWorkInputs<'a> {
    running_count: usize,
    update_job_active: bool,
    install_job_active: bool,
    prereq_job_active: bool,
    tool_install_job_active: bool,
    dg_job_active: bool,
    xiris_job_active: bool,
    windower_update: Option<&'a HookUpdateState>,
    ashita_update: Option<&'a HookUpdateState>,
    hook_busy_item: bool,
    hook_github_batch_busy: bool,
    release_update: Option<&'a ReleaseUpdateState>,
}

impl CloseWorkInputs<'_> {
    fn from_snapshot(snap: &AppSnapshot) -> CloseWorkInputs<'_> {
        CloseWorkInputs {
            running_count: snap.running_count,
            update_job_active: snap.update_job.as_ref().is_some_and(|j| j.active),
            install_job_active: snap.install_job.as_ref().is_some_and(|j| j.active),
            prereq_job_active: snap.prereq_job.as_ref().is_some_and(|j| j.active),
            tool_install_job_active: snap.tool_install_job.as_ref().is_some_and(|j| j.active),
            dg_job_active: snap.dg_job.as_ref().is_some_and(|j| j.active),
            xiris_job_active: snap.xiris_job.as_ref().is_some_and(|j| j.active),
            windower_update: Some(&snap.windower_update),
            ashita_update: Some(&snap.ashita_update),
            hook_busy_item: snap.hook_manager.busy_item.is_some(),
            hook_github_batch_busy: snap.hook_manager.github_batch_busy,
            release_update: Some(&snap.release_update),
        }
    }

    fn has_active_tool_or_update_task(&self) -> bool {
        self.prereq_job_active
            || self.tool_install_job_active
            || self.dg_job_active
            || self.xiris_job_active
            || matches!(self.windower_update, Some(HookUpdateState::Updating { .. }))
            || matches!(self.ashita_update, Some(HookUpdateState::Updating { .. }))
            || self.hook_busy_item
            || self.hook_github_batch_busy
            || matches!(
                self.release_update,
                Some(ReleaseUpdateState::Downloading { .. } | ReleaseUpdateState::Applying { .. })
            )
    }

    fn has_active_background_work(&self) -> bool {
        self.running_count > 0
            || self.update_job_active
            || self.install_job_active
            || self.has_active_tool_or_update_task()
    }
}

pub(crate) fn has_active_tool_or_update_task(snap: &AppSnapshot) -> bool {
    CloseWorkInputs::from_snapshot(snap).has_active_tool_or_update_task()
}

impl CrystalApp {
    fn has_active_background_work(snap: &AppSnapshot) -> bool {
        CloseWorkInputs::from_snapshot(snap).has_active_background_work()
    }

    pub(crate) fn quit_launcher(&mut self, shutdown_games: bool, cx: &mut Context<Self>) {
        self.force_quit = true;
        windows_desktop::clear_tray();
        if shutdown_games {
            self.engine.shutdown_running_hosts_and_wait();
        }
        self.engine.shutdown_idle_hosts();
        cx.quit();
    }

    pub(crate) fn handle_should_close(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.force_quit {
            self.clear_hotkey_capture_silent();
            windows_desktop::clear_tray();
            self.engine.shutdown_idle_hosts();
            return true;
        }
        self.clear_hotkey_capture_silent();
        let snap = self.engine.snapshot();
        if snap.settings.close_to_tray && windows_desktop::close_to_tray() {
            return false;
        }
        if Self::has_active_background_work(&snap) {
            windows_desktop::activate_existing_instance();
            window.activate_window();
            self.close_confirm_open = true;
            cx.notify();
            return false;
        }
        windows_desktop::clear_tray();
        self.engine.shutdown_idle_hosts();
        true
    }

    pub(crate) fn probe_primary_dirs_installed(&mut self, snap: &AppSnapshot) -> (bool, bool) {
        let primary = snap
            .installations
            .iter()
            .find(|i| !i.patch_locked)
            .or_else(|| snap.installations.first());
        let Some(inst) = primary else {
            return (false, false);
        };
        let now = Instant::now();
        if let Some((ref f_dir, ref p_dir, checked_at, f_ok, p_ok)) = self.install_dir_probe_cache
            && f_dir == &inst.ffxi_dir
            && p_dir == &inst.pol_dir
            && now.duration_since(checked_at) < Duration::from_secs(2)
        {
            return (f_ok, p_ok);
        }
        let f_ok = !inst.ffxi_dir.is_empty() && std::path::Path::new(&inst.ffxi_dir).is_dir();
        let p_ok = !inst.pol_dir.is_empty() && std::path::Path::new(&inst.pol_dir).is_dir();
        self.install_dir_probe_cache =
            Some((inst.ffxi_dir.clone(), inst.pol_dir.clone(), now, f_ok, p_ok));
        (f_ok, p_ok)
    }

    pub fn submit_lookbar_search(&mut self, cx: &mut Context<Self>) {
        let q = self.look_query.trim();
        let encoded = url_encode(q);
        let snap = self.engine.snapshot();
        let sid = ffxiah_server_id(&snap.settings.ah_server);
        let url = if self.look_scope == 0 {
            if encoded.is_empty() {
                "https://www.bg-wiki.com/ffxi/Main_Page".to_string()
            } else {
                format!("https://www.bg-wiki.com/ffxi/Special:Search?search={encoded}")
            }
        } else if encoded.is_empty() {
            format!("https://www.ffxiah.com/?sid={sid}")
        } else {
            format!("https://www.ffxiah.com/search/item?q={encoded}&sid={sid}")
        };
        if self.look_scope == 1 && !q.is_empty() {
            self.ah_modal_open = true;
            self.engine.dispatch(EngineAction::LookupMarketQuote {
                query: q.to_string(),
                stack: self.ah_stack,
            });
            self.look_focused = false;
            self.ah_server_menu_open = false;
            cx.notify();
            return;
        }
        open_url_in_browser(&url, cx);
        self.look_focused = false;
        self.ah_server_menu_open = false;
        cx.notify();
    }

    pub fn prompt_import_playonline(&mut self, cx: &mut Context<Self>) {
        spawn_path_picker(
            true,
            false,
            t("Select PlayOnline Viewer login_w.bin"),
            cx,
            |app, path, cx| {
                app.dispatch(
                    EngineAction::ImportFromPlayOnline {
                        path: Some(path),
                        region: None,
                    },
                    cx,
                );
            },
        );
    }

    pub fn commit_companion_arg_edit(&mut self, cx: &mut Context<Self>) {
        let Some((path, draft)) = self.companion_arg_edit.take() else {
            return;
        };
        let privacy_mode = self.engine.snapshot().settings.privacy_mode;
        if let Some(arguments) =
            crate::system_pane::resolve_companion_arg_commit(privacy_mode, &draft)
        {
            self.dispatch(EngineAction::SaveCompanionArguments { path, arguments }, cx);
        } else {
            cx.notify();
        }
    }

    pub fn commit_group_draft(&mut self, cx: &mut Context<Self>) {
        let name = self.group_name_draft.trim().to_string();
        self.group_name_draft.clear();
        self.group_input_active = false;
        self.rail_menu = RailMenu::None;
        if !name.is_empty() && name != "••••••••" {
            self.dispatch(EngineAction::SaveAccountGroup(name), cx);
        } else {
            cx.notify();
        }
    }

    pub fn commit_group_rename(&mut self, cx: &mut Context<Self>) {
        let Some((group_id, draft)) = self.group_rename_edit.take() else {
            return;
        };
        let new_name = draft.trim().to_string();
        if !new_name.is_empty() && new_name != "••••••••" {
            self.dispatch(EngineAction::RenameAccountGroup { group_id, new_name }, cx);
        } else {
            cx.notify();
        }
    }

    pub fn push_ui_warn(&mut self, target: &str, message: impl Into<String>) {
        let secs = current_unix_secs();
        let (hh, mm, ss) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
        if self.ui_logs.len() >= 128 {
            self.ui_logs.remove(0);
        }
        self.ui_logs.push(LogEntry {
            timestamp: format!("{hh:02}:{mm:02}:{ss:02}"),
            level: LogLevel::Warn,
            target: target.to_string(),
            message: message.into(),
        });
    }
}

pub(crate) fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(crate) fn validate_safe_browser_url(raw_url: &str) -> Option<&str> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let rest = if bytes
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        &trimmed[8..]
    } else if bytes
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        &trimmed[7..]
    } else {
        return None;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(trimmed)
}

pub fn open_url_in_browser(url: &str, cx: &App) {
    let Some(clean) = validate_safe_browser_url(url) else {
        return;
    };
    #[cfg(windows)]
    {
        let _ = cx;
        let url_owned = clean.to_owned();
        // Run ShellExecuteW on a dedicated STA worker thread so Windows never re-enters GPUI's
        // WndProc (e.g. WM_ACTIVATE/WM_KILLFOCUS) while the UI thread holds an AppCell borrow.
        let _ = std::thread::Builder::new()
            .name("crystal-open-url".into())
            .spawn(move || {
                #[link(name = "ole32")]
                unsafe extern "system" {
                    fn CoInitializeEx(pv_reserved: *const core::ffi::c_void, dw_co_init: u32)
                        -> i32;
                    fn CoUninitialize();
                }
                #[link(name = "shell32")]
                unsafe extern "system" {
                    fn ShellExecuteW(
                        hwnd: *mut core::ffi::c_void,
                        lp_operation: *const u16,
                        lp_file: *const u16,
                        lp_parameters: *const u16,
                        lp_directory: *const u16,
                        n_show_cmd: i32,
                    ) -> isize;
                }
                const COINIT_APARTMENTTHREADED: u32 = 0x2;
                const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
                const SW_SHOWNORMAL: i32 = 1;
                let op: [u16; 5] = [b'o' as u16, b'p' as u16, b'e' as u16, b'n' as u16, 0];
                let mut wide: Vec<u16> = url_owned.encode_utf16().collect();
                wide.push(0);
                // SAFETY: `op` and `wide` are NUL-terminated UTF-16 buffers valid for this
                // off-UI-thread COM-initialized ShellExecuteW call; zero `cmd.exe` shell
                // metacharacter interpretation occurs.
                unsafe {
                    let hr = CoInitializeEx(
                        core::ptr::null(),
                        COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                    );
                    let _ = ShellExecuteW(
                        core::ptr::null_mut(),
                        op.as_ptr(),
                        wide.as_ptr(),
                        core::ptr::null(),
                        core::ptr::null(),
                        SW_SHOWNORMAL,
                    );
                    if hr >= 0 {
                        CoUninitialize();
                    }
                }
            });
    }
    #[cfg(not(windows))]
    {
        cx.open_url(clean);
    }
}

pub fn open_folder_in_system(dir: &std::path::Path, cx: &App) {
    if dir.as_os_str().is_empty()
        || dir
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return;
    }
    #[cfg(windows)]
    {
        let _ = cx;
        let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
    }
    #[cfg(not(windows))]
    {
        cx.open_with_system(dir);
    }
}

pub(crate) fn parse_data_dir() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--data-dir" {
            if let Some(val) = args.next() {
                return PathBuf::from(val);
            }
        } else if let Some(val) = arg.strip_prefix("--data-dir=") {
            return PathBuf::from(val);
        }
    }
    Engine::default_data_dir()
}

pub(crate) fn collect_platform_monitors(cx: &App) -> Vec<MonitorInfo> {
    let mut raw: Vec<(i32, i32, i32, i32)> = cx
        .displays()
        .into_iter()
        .map(|d| {
            let b = d.visible_bounds();
            let x = f32::from(b.origin.x).round() as i32;
            let y = f32::from(b.origin.y).round() as i32;
            let width = f32::from(b.size.width).round().max(1.0) as i32;
            let height = f32::from(b.size.height).round().max(1.0) as i32;
            (x, y, width, height)
        })
        .collect();
    raw.sort_by_key(|&(x, y, _, _)| (x, y));
    raw.into_iter()
        .enumerate()
        .map(|(index, (x, y, width, height))| {
            let primary = index == 0;
            MonitorInfo {
                index,
                output_name: None,
                label: if primary {
                    if is_japanese() {
                        format!("ディスプレイ {} (メイン)", index + 1)
                    } else {
                        format!("Display {} (Primary)", index + 1)
                    }
                } else {
                    fmt::display_label(index + 1)
                },
                x,
                y,
                width,
                height,
                scale_percent: 100,
                primary,
            }
        })
        .collect()
}

static EMBEDDED_HOST_EXE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_pol.exe"));

fn is_dev_cargo_exe(exe: &std::path::Path) -> bool {
    let mut cur = exe.parent();
    for _ in 0..4 {
        let Some(dir) = cur else { break };
        if dir.join("Cargo.toml").is_file() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn extract_embedded_host(data_dir: &std::path::Path, bytes: &[u8]) -> Option<PathBuf> {
    let hash = crystal_core::util::sha256_hex(bytes);
    let runtime_dir = data_dir.join("runtime");
    let _ = std::fs::create_dir_all(&runtime_dir);
    let standard = runtime_dir.join("pol.exe");
    let matches_hash = |p: &std::path::Path| {
        crystal_core::util::sha256_file_hex(p)
            .map(|h| h == hash)
            .unwrap_or(false)
    };
    let chosen = if matches_hash(&standard)
        || crystal_core::util::write_private_atomic(&standard, bytes).is_ok()
        || matches_hash(&standard)
    {
        standard
    } else {
        // An active FFXI process holds `runtime/pol.exe` open on Windows: stage beside it by hash.
        let versioned = runtime_dir.join(&hash[..8.min(hash.len())]).join("pol.exe");
        if !matches_hash(&versioned) {
            crystal_core::util::write_private_atomic(&versioned, bytes).ok()?;
        }
        versioned
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o700));
    }
    // Best-effort cleanup of older versioned host folders no longer held open.
    if let Ok(rd) = std::fs::read_dir(&runtime_dir) {
        let keep_dir = chosen.parent();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && Some(p.as_path()) != keep_dir {
                let _ = std::fs::remove_dir_all(&p);
            }
        }
    }
    Some(chosen)
}

pub(crate) fn discover_host_exe(data_dir: &std::path::Path) -> PathBuf {
    let running_in_dev = std::env::current_exe()
        .ok()
        .is_some_and(|exe| is_dev_cargo_exe(&exe));
    // Packaged release binaries embed the exact matching 32-bit `pol.exe` so single-exe
    // installs and 1.2.9 in-place updates always run the matching host build.
    if !running_in_dev
        && !EMBEDDED_HOST_EXE.is_empty()
        && let Some(extracted) = extract_embedded_host(data_dir, EMBEDDED_HOST_EXE)
    {
        return extracted;
    }

    let rel_candidates = [
        "pol.exe",
        "dist/CrystalLauncher/pol.exe",
        "target/i686-pc-windows-msvc/release/pol.exe",
        "target/i686-pc-windows-msvc/debug/pol.exe",
        "target/i686-pc-windows-gnu/release/pol.exe",
        "target/i686-pc-windows-gnu/debug/pol.exe",
    ];
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent();
        for _ in 0..4 {
            let Some(cur) = dir else { break };
            for rel in rel_candidates {
                let cand = cur.join(rel);
                if cand.is_file() {
                    return cand;
                }
            }
            dir = cur.parent();
        }
    }
    for rel in rel_candidates {
        let cand = PathBuf::from(rel);
        if cand.is_file() {
            return cand;
        }
    }
    if !EMBEDDED_HOST_EXE.is_empty()
        && let Some(extracted) = extract_embedded_host(data_dir, EMBEDDED_HOST_EXE)
    {
        return extracted;
    }
    if cfg!(target_os = "windows") {
        PathBuf::from("target/i686-pc-windows-msvc/debug/pol.exe")
    } else {
        PathBuf::from("target/i686-pc-windows-gnu/release/pol.exe")
    }
}

pub(crate) fn load_window_icon(assets: &CrystalAssets) -> Option<std::sync::Arc<image::RgbaImage>> {
    let bytes = AssetSource::load(assets, "crystal.png").ok()??;
    let img = image::load_from_memory_with_format(bytes.as_ref(), image::ImageFormat::Png).ok()?;
    Some(std::sync::Arc::new(img.into_rgba8()))
}

pub(crate) fn compute_initial_window_dims(avail_w: f32, avail_h: f32) -> ((f32, f32), (f32, f32)) {
    let safe_w = (avail_w - 32.0).max(640.0);
    let safe_h = (avail_h - 48.0).max(480.0);
    let min_w = 900.0_f32.min(safe_w);
    let min_h = 650.0_f32.min(safe_h);
    let init_w = 1440.0_f32.min(safe_w).max(min_w);
    let init_h = 900.0_f32.min(safe_h).max(min_h);
    ((init_w, init_h), (min_w, min_h))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PollCadenceInputs {
    pub(crate) hotkey_capturing: bool,
    pub(crate) controller_bench: bool,
    pub(crate) working_anim: bool,
    pub(crate) active_pad_hotkeys_running: bool,
    pub(crate) window_active: bool,
    pub(crate) hidden_or_min: bool,
}

pub(crate) fn choose_poll_interval_ms(input: PollCadenceInputs) -> u64 {
    if input.hotkey_capturing || input.controller_bench || input.working_anim {
        16
    } else if input.active_pad_hotkeys_running {
        33
    } else if input.hidden_or_min {
        400
    } else if input.window_active {
        50
    } else {
        200
    }
}

fn clock_key_from_unix_secs(unix_secs: i64) -> (u8, u8, u8) {
    let vana = VanaClock::from_unix_secs(unix_secs);
    let earth_min = unix_secs.div_euclid(60).rem_euclid(60) as u8;
    (vana.hour as u8, vana.minute as u8, earth_min)
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn current_clock_key() -> (u8, u8, u8) {
    clock_key_from_unix_secs(current_unix_secs() as i64)
}

pub(crate) fn japanese_font_fallbacks() -> FontFallbacks {
    static FALLBACKS: std::sync::OnceLock<FontFallbacks> = std::sync::OnceLock::new();
    FALLBACKS
        .get_or_init(|| {
            #[cfg(target_os = "windows")]
            let fonts = vec![
                "Yu Gothic UI".into(),
                "Meiryo".into(),
                "MS UI Gothic".into(),
                "Noto Sans CJK JP".into(),
            ];
            #[cfg(not(target_os = "windows"))]
            let fonts = vec![
                "Noto Sans CJK JP".into(),
                "Noto Sans JP".into(),
                "IPAexGothic".into(),
                "IPAGothic".into(),
                "VL Gothic".into(),
                "TakaoPGothic".into(),
                "Source Han Sans JP".into(),
            ];
            FontFallbacks::from_fonts(fonts)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn poll_interval_adapts_by_foreground_and_activity() {
        let base = PollCadenceInputs {
            hotkey_capturing: false,
            controller_bench: false,
            working_anim: false,
            active_pad_hotkeys_running: false,
            window_active: false,
            hidden_or_min: false,
        };
        assert_eq!(choose_poll_interval_ms(base), 200);
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                window_active: true,
                ..base
            }),
            50
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                hidden_or_min: true,
                ..base
            }),
            400
        );
        // Hidden/minimized takes priority over stale window_active.
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                window_active: true,
                hidden_or_min: true,
                ..base
            }),
            400
        );
        // Global pad hotkeys while games run stay at 33 ms even in background/tray.
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                active_pad_hotkeys_running: true,
                hidden_or_min: true,
                ..base
            }),
            33
        );
        // 16 ms only when capturing, on active controller bench, or animating Working bar.
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                hotkey_capturing: true,
                ..base
            }),
            16
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                controller_bench: true,
                ..base
            }),
            16
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs {
                working_anim: true,
                ..base
            }),
            16
        );
    }

    #[core::prelude::v1::test]
    fn clock_key_only_changes_on_displayed_minute_boundaries() {
        // 1_009_810_800 is exact Vana'diel epoch (00:00 Vana'diel, :00 Earth second).
        let t0 = 1_009_810_800;
        let k0 = clock_key_from_unix_secs(t0);
        assert_eq!(k0.0, 0);
        assert_eq!(k0.1, 0);
        // 10 Earth seconds later: still 00:00 Vana'diel (250 Vana secs < 10 Vana mins) and same Earth min.
        assert_eq!(clock_key_from_unix_secs(t0 + 10), k0);
        // 24 Earth seconds later: Vana'diel advances 10 minutes (00:10).
        let k24 = clock_key_from_unix_secs(t0 + 24);
        assert_ne!(k24, k0);
        assert_eq!(k24.1, 10);
        assert_eq!(k24.2, k0.2);
        // 60 Earth seconds later: Earth minute advances by 1.
        let k60 = clock_key_from_unix_secs(t0 + 60);
        assert_eq!(k60.2, (k0.2 + 1) % 60);
    }

    #[core::prelude::v1::test]
    fn browser_url_validator_blocks_command_injection_and_non_http_schemes() {
        assert_eq!(
            validate_safe_browser_url("  https://www.playonline.com/ff11us/index.shtml  "),
            Some("https://www.playonline.com/ff11us/index.shtml")
        );
        assert_eq!(
            validate_safe_browser_url("HTTP://www.ffxiah.com/item/4378/?sid=28"),
            Some("HTTP://www.ffxiah.com/item/4378/?sid=28")
        );
        assert_eq!(validate_safe_browser_url("https://"), None);
        assert_eq!(
            validate_safe_browser_url("file:///C:/Windows/System32/calc.exe"),
            None
        );
        assert_eq!(validate_safe_browser_url("javascript:alert(1)"), None);
        assert_eq!(
            validate_safe_browser_url("https://example.com/a\nb"),
            None
        );
        assert_eq!(
            validate_safe_browser_url("https://example.com/\u{202E}exe.txt"),
            None
        );
        assert_eq!(
            validate_safe_browser_url("https://example.com/path with spaces"),
            None
        );
    }

    #[core::prelude::v1::test]
    fn browser_url_validator_handles_multibyte_utf8_without_panicking() {
        assert_eq!(
            validate_safe_browser_url("http://éxample.com"),
            Some("http://éxample.com")
        );
        assert_eq!(
            validate_safe_browser_url("http://日本語.jp/news?page=1"),
            Some("http://日本語.jp/news?page=1")
        );
        assert_eq!(
            validate_safe_browser_url("https://日本語.jp/path"),
            Some("https://日本語.jp/path")
        );
        assert_eq!(validate_safe_browser_url("日本語テストURL"), None);
        assert_eq!(validate_safe_browser_url("éééééééé"), None);
    }

    #[core::prelude::v1::test]
    fn initial_window_dims_clamp_cleanly_on_small_or_hidpi_displays() {
        let ((w, h), (mw, mh)) = compute_initial_window_dims(2560.0, 1440.0);
        assert_eq!((w, h), (1440.0, 900.0));
        assert_eq!((mw, mh), (900.0, 650.0));

        // 1920x1080 at 150% fractional Wayland scaling = 1280x720 logical
        let ((w2, h2), (mw2, mh2)) = compute_initial_window_dims(1280.0, 720.0);
        assert_eq!((w2, h2), (1248.0, 672.0));
        assert_eq!((mw2, mh2), (900.0, 650.0));
    }

    #[core::prelude::v1::test]
    fn close_confirmation_includes_wrapper_hook_addon_and_release_jobs() {
        let idle = CloseWorkInputs::default();
        assert!(!idle.has_active_background_work());
        assert!(!idle.has_active_tool_or_update_task());

        assert!(CloseWorkInputs { dg_job_active: true, ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { xiris_job_active: true, ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { hook_busy_item: true, ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { hook_github_batch_busy: true, ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { hook_github_batch_busy: true, ..idle }.has_active_tool_or_update_task());

        let updating = HookUpdateState::Updating { percent: 40, step: "Downloading".into() };
        let checking = HookUpdateState::Checking;
        assert!(CloseWorkInputs { windower_update: Some(&updating), ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { ashita_update: Some(&updating), ..idle }.has_active_background_work());
        assert!(!CloseWorkInputs { windower_update: Some(&checking), ..idle }.has_active_background_work());

        let downloading = ReleaseUpdateState::Downloading { version: "1.3.0".into() };
        let applying = ReleaseUpdateState::Applying { version: "1.3.0".into() };
        let rel_checking = ReleaseUpdateState::Checking;
        assert!(CloseWorkInputs { release_update: Some(&downloading), ..idle }.has_active_background_work());
        assert!(CloseWorkInputs { release_update: Some(&applying), ..idle }.has_active_background_work());
        assert!(!CloseWorkInputs { release_update: Some(&rel_checking), ..idle }.has_active_background_work());
    }
}
