#![cfg_attr(
    all(windows, not(debug_assertions), not(test)),
    windows_subsystem = "windows"
)]

mod assets;
mod features_page;
mod friends_page;
mod pages;
mod rail;
mod settings_page;
mod sheet;
mod sky;
mod theme;
mod widgets;

use assets::{CrystalAssets, PolPortraitSource};
use crystal_core::gamepad::{
    PAD_A, PAD_DPAD_DOWN, PAD_DPAD_UP, PAD_LB, PAD_LTHUMB, PAD_RB, PAD_RTHUMB, PAD_X,
};
use crystal_core::discovery::discover_monitors;
use crystal_core::util::zeroize_string;
use crystal_core::{
    compute_multi_monitor_layout_rects, ffxi_slot_label, ffxiah_server_id,
    format_ffxi_code_for_family, format_pad_mask_for_family, key_name_to_vk, monitor_for_point,
    pad_mask_to_ffxi_code, poll_all_gamepads, poll_any_gamepad_mask, poll_primary_gamepad,
    run_apply_helper_if_requested, snap_resize_edge, snap_window_rect, t, windows_desktop,
    AppSnapshot, Engine, EngineAction, GamepadSnapshot, InstallUpdateStatus, KeyBinding, LogEntry,
    MonitorInfo, PadBinding, PrereqComponent, VanaClock, MOD_MASK_ALT, MOD_MASK_CTRL,
    MOD_MASK_SHIFT, MOD_MASK_WIN,
};
use crystal_ipc::{GraphicsWrapper, LogLevel};
use features_page::{CanvasDrag, CaptureTarget, DragMode, FeaturesTab};
use friends_page::{resolve_selected_friend, FriendsInputField, FriendsPane, FriendsUiState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use pages::{render_home_page, render_subpage, HomeUiState, SubpageState};
use rail::{render_account_rail, RailUiState};
use settings_page::{
    ControllerFamily, PadBenchState, SettingsDropdown, SettingsTab, StickDragKind,
};
use sheet::{render_account_sheet, AccountSheetDraft};
use sky::render_sky_backdrop;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use theme::SkylineTheme;
use widgets::{
    action_btn, bold_txt, card, danger_btn, hbetween, hstack, icon, icon_btn, is_bidi_control,
    modal_shell, mono_txt, portrait_badge, redact_sensitive_text, sanitize_ui_text,
    spawn_path_picker, txt, vstack, PORTRAIT_EMBLEMS,
};

/// Pure UI-only navigation tab (never persisted in engine).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Friends,
    Downloads,
    Features,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RailMenu {
    #[default]
    None,
    Select,
    More,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Errors,
    Warnings,
    Info,
}

impl Page {
    const ALL: [Self; 6] = [
        Self::Home,
        Self::Friends,
        Self::Downloads,
        Self::Features,
        Self::Logs,
        Self::Settings,
    ];

    fn step(self, delta: isize) -> Self {
        let cur = Self::ALL.iter().position(|&p| p == self).unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(Self::ALL.len() as isize) as usize;
        Self::ALL[next]
    }
}

/// Thin, disposable GPUI shell over `crystal_core::Engine`.
///
/// All state, config, host supervision, and actions live in `crystal-core`.
/// Revamping or replacing the entire UI never touches engine, IPC, or host code.
pub struct CrystalApp {
    engine: Engine,
    focus_handle: FocusHandle,
    pub page: Page,
    pub features_tab: FeaturesTab,
    pub settings_tab: SettingsTab,
    pub settings_dropdown: Option<SettingsDropdown>,
    pub prereq_confirm: Option<PrereqComponent>,
    pub confirm_remove_wrapper: Option<GraphicsWrapper>,
    pub confirm_reset_windows: bool,
    pub confirm_delete_group_id: Option<String>,
    pub companion_arg_edit: Option<(PathBuf, String)>,
    pub log_filter: LogFilter,
    pub rail_menu: RailMenu,
    pub group_name_draft: String,
    pub group_input_active: bool,
    pub group_rename_edit: Option<(String, String)>,
    pub last_pick_idx: Option<usize>,
    pub rail_drag: Option<(usize, usize)>,
    pub rail_pick_paint: Option<(bool, usize)>,
    pub downloads_troubleshoot: bool,
    pub hotkey_capture: Option<CaptureTarget>,
    pub pad_capture_peak: u32,
    pub canvas_drag: Option<CanvasDrag>,
    pub monitor_menu_open: bool,
    pub backup_confirm_id: Option<String>,
    pub friends_ui: FriendsUiState,
    pub live_gamepad: GamepadSnapshot,
    pub pad_bench: PadBenchState,
    pub pad_family_auto_set: bool,
    pub anim_epoch: Instant,
    pub prev_pad_nav_mask: u32,
    pub window_active: bool,
    pub pending_redraw: bool,
    pub last_clock_key: (u8, u8, u8),
    pub look_scope: usize,
    pub look_query: String,
    pub look_focused: bool,
    pub ah_server_menu_open: bool,
    pub ah_modal_open: bool,
    pub ah_stack: bool,
    pub close_confirm_open: bool,
    pub connection_modal_open: bool,
    pub delete_confirm_idx: Option<usize>,
    pub portrait_picker_idx: Option<usize>,
    pub portrait_picker_tab: u8,
    pub portrait_picker_page: usize,
    pol_portraits: PolPortraitSource,
    pub sheet_open: bool,
    pub sheet_draft: AccountSheetDraft,
    pub otp_draft: String,
    pub force_quit: bool,
    pub ui_logs: Vec<LogEntry>,
    install_dir_probe_cache: Option<(String, String, Instant, bool, bool)>,
    _poll_task: Task<()>,
}

impl CrystalApp {
    fn new(
        data_dir: PathBuf,
        pol_portraits: PolPortraitSource,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        crystal_core::release::acknowledge_v1_update_started();
        let host_exe = discover_host_exe(&data_dir);
        let mut engine = Engine::new(data_dir, host_exe);
        let init_snap = engine.snapshot();
        pol_portraits.set_dir(init_snap.pol_portrait_dir);
        if init_snap.monitors.is_empty() {
            let platform_displays = collect_platform_monitors(cx);
            if !platform_displays.is_empty() {
                engine.dispatch(EngineAction::SyncPlatformDisplays(platform_displays));
            }
        }
        let focus_handle = cx.focus_handle();
        let initial_window_active = window.is_window_active();

        #[cfg(not(target_os = "windows"))]
        {
            windows_desktop::set_linux_window_visible(window.is_visible());
            cx.observe_window_visibility(window, |app, visibility, _window, cx| {
                let visible = visibility.is_visible();
                windows_desktop::set_linux_window_visible(visible);
                if visible && app.pending_redraw {
                    app.pending_redraw = false;
                    cx.notify();
                }
            })
            .detach();
        }

        let weak_self = cx.weak_entity();
        window.on_window_should_close(cx, move |window, cx| {
            weak_self
                .update(cx, |app, cx| app.handle_should_close(window, cx))
                .unwrap_or(true)
        });

        // Keep `window_active` live immediately on OS focus transitions without waiting for a
        // repaint, and flush any deferred redraw when returning focus to the launcher.
        cx.observe_window_activation(window, |app, window, cx| {
            let active = window.is_window_active();
            let was_active = app.window_active;
            app.window_active = active;
            if !active {
                app.prev_pad_nav_mask = 0;
            } else if app.pending_redraw || (!was_active && app.engine.any_working()) {
                app.pending_redraw = false;
                cx.notify();
            }
        })
        .detach();

        // Drain 32-bit host events & global hotkeys with adaptive cadence so the background
        // launcher never hammers disk, allocator, or GPUI D3D11 SwapChain presents while FFXI runs.
        let _poll_task = cx.spawn(async move |this, cx| {
            let mut poll_ms: u64 = 50;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(poll_ms))
                    .await;
                let mut next_poll_ms: u64 = 50;
                let keep_going = this
                    .update(cx, |app, cx| {
                        let hidden_or_min = windows_desktop::is_window_hidden_or_minimized();
                        let ui_visible = !hidden_or_min && app.window_active;

                        let mut dirty = app.engine.poll_events_with_visibility(ui_visible);
                        if let Some(cmd) = windows_desktop::take_tray_command() {
                            match cmd {
                                windows_desktop::TrayCommand::PlayAll => {
                                    app.engine.dispatch(EngineAction::LaunchAll);
                                }
                                windows_desktop::TrayCommand::ShutdownAll => {
                                    app.engine.dispatch(EngineAction::ShutdownRunning);
                                }
                            }
                            dirty = true;
                        }
                        if app.engine.restart_requested() {
                            app.force_quit = true;
                            windows_desktop::clear_tray();
                            cx.quit();
                            return;
                        }

                        let running_count = app.engine.running_count();
                        let any_working = app.engine.any_working();

                        // Only redraw for Vana'diel / Earth clock when the displayed minute
                        // actually changes and the Home clock is visible (or idle).
                        if app.page == Page::Home
                            && !hidden_or_min
                            && (app.window_active || running_count == 0)
                        {
                            let clock_key = current_clock_key();
                            if clock_key != app.last_clock_key {
                                app.last_clock_key = clock_key;
                                dirty = true;
                            }
                        }

                        let on_hotkeys_tab = app.page == Page::Features
                            && app.features_tab == FeaturesTab::Hotkeys;
                        if (!on_hotkeys_tab || app.sheet_open || app.any_modal_open())
                            && app.hotkey_capture.is_some()
                        {
                            app.hotkey_capture = None;
                            app.pad_capture_peak = 0;
                        }
                        if ui_visible
                            && on_hotkeys_tab
                            && !app.sheet_open
                            && !app.any_modal_open()
                            && let Some(CaptureTarget::Controller(ref action)) = app.hotkey_capture
                        {
                            let mask = poll_any_gamepad_mask();
                            if mask != 0 {
                                let next = app.pad_capture_peak | mask;
                                if next != app.pad_capture_peak {
                                    app.pad_capture_peak = next;
                                    dirty = true;
                                }
                            } else if app.pad_capture_peak != 0 {
                                let action = action.clone();
                                let committed = app.pad_capture_peak;
                                app.pad_capture_peak = 0;
                                app.hotkey_capture = None;
                                app.engine.dispatch(EngineAction::SetPadBinding {
                                    action,
                                    binding: Some(PadBinding::new(committed)),
                                });
                                dirty = true;
                            }
                        }

                        let on_controller_bench = app.page == Page::Settings
                            && app.settings_tab == SettingsTab::Controller;
                        let active_controller_bench =
                            on_controller_bench && ui_visible && !app.sheet_open && !app.any_modal_open();
                        if ui_visible
                            && (on_controller_bench || on_hotkeys_tab)
                            && !app.pad_family_auto_set
                        {
                            let gp = poll_primary_gamepad();
                            if gp.connected {
                                app.pad_bench.family = if gp.is_playstation {
                                    ControllerFamily::DualSense
                                } else {
                                    ControllerFamily::Xbox
                                };
                                app.live_gamepad = gp;
                                app.pad_family_auto_set = true;
                                dirty = true;
                            }
                        }
                        if !on_controller_bench && app.pad_bench.remap_slot.is_some() {
                            app.pad_bench.remap_slot = None;
                        }
                        if active_controller_bench {
                            let all_pads = poll_all_gamepads();
                            let pad_meta: Vec<(u32, &'static str, bool)> = all_pads
                                .iter()
                                .map(|p| {
                                    (
                                        p.slot,
                                        p.kind_label.unwrap_or("Controller"),
                                        p.is_playstation,
                                    )
                                })
                                .collect();
                            if pad_meta != app.pad_bench.connected_pads {
                                app.pad_bench.connected_pads = pad_meta;
                                if let Some(sel) = app.pad_bench.selected_pad_slot
                                    && !all_pads.iter().any(|p| p.slot == sel)
                                {
                                    app.pad_bench.selected_pad_slot = None;
                                }
                                dirty = true;
                            }
                            let gp = app
                                .pad_bench
                                .selected_pad_slot
                                .and_then(|sel| all_pads.iter().find(|p| p.slot == sel).copied())
                                .or_else(|| all_pads.first().copied())
                                .unwrap_or_default();
                            if gp != app.live_gamepad {
                                let prev_mask = if gp.connected
                                    && app.live_gamepad.connected
                                    && gp.slot == app.live_gamepad.slot
                                {
                                    app.live_gamepad.buttons_mask
                                } else {
                                    gp.buttons_mask
                                };
                                let rising = gp.buttons_mask & !prev_mask;
                                if rising != 0 {
                                    app.pad_bench.mash_count =
                                        app.pad_bench.mash_count.saturating_add(1);
                                    let is_ps =
                                        app.pad_bench.family == ControllerFamily::DualSense;
                                    if let Some(slot) = app.pad_bench.remap_slot {
                                        if let Some(code) = pad_mask_to_ffxi_code(rising) {
                                            app.pad_bench.remap_slot = None;
                                            let idx = app.engine.snapshot().selected_account;
                                            let (btn_lbl, _) =
                                                format_ffxi_code_for_family(code, is_ps);
                                            app.pad_bench.last_event = format!(
                                                "Mapped {} → {btn_lbl}",
                                                ffxi_slot_label(slot)
                                            );
                                            app.engine.dispatch(
                                                EngineAction::SetAccountPadButton {
                                                    idx,
                                                    slot,
                                                    code,
                                                },
                                            );
                                        } else {
                                            app.pad_bench.last_event =
                                                "Guide / PS button cannot be bound in FFXI — press another button"
                                                    .into();
                                        }
                                    } else {
                                        app.pad_bench.last_event = format!(
                                            "Hardware: {}",
                                            format_pad_mask_for_family(rising, is_ps)
                                        );
                                    }
                                }
                                app.live_gamepad = gp;
                                dirty = true;
                            }
                        }

                        // Drive smooth 60 FPS sweep animation on the Account Rail working bar
                        // only while the launcher is focused and visible.
                        if ui_visible && any_working {
                            dirty = true;
                        }

                        // Gate controller navigation strictly on true foreground focus so in-game
                        // FFXI gamepad inputs never trigger launcher actions.
                        if app.hotkey_capture.is_none()
                            && app.window_active
                            && !hidden_or_min
                            && windows_desktop::is_launcher_foreground()
                            && !app.sheet_open
                            && !app.any_modal_open()
                            && !app.look_focused
                            && app.companion_arg_edit.is_none()
                            && !app.group_input_active
                            && app.group_rename_edit.is_none()
                            && app.friends_ui.active_input.is_none()
                            && !on_controller_bench
                        {
                            if app.engine.controller_navigation_enabled() {
                                let mask = poll_any_gamepad_mask();
                                let edge = controller_nav_edge(app.prev_pad_nav_mask, mask);
                                app.prev_pad_nav_mask = mask;
                                if let Some(nav) = edge {
                                    let snap = app.engine.snapshot();
                                    app.apply_controller_nav(nav, &snap);
                                    dirty = true;
                                }
                            } else {
                                app.prev_pad_nav_mask = 0;
                            }
                        } else {
                            app.prev_pad_nav_mask = 0;
                        }

                        next_poll_ms = choose_poll_interval_ms(PollCadenceInputs {
                            hotkey_capturing: ui_visible && app.hotkey_capture.is_some(),
                            controller_bench: active_controller_bench,
                            working_anim: ui_visible && any_working,
                            active_pad_hotkeys_running: app.engine.has_active_pad_hotkeys()
                                && running_count > 0,
                            window_active: app.window_active,
                            hidden_or_min,
                        });

                        // Suppress background GPUI D3D11 SwapChain presents while hidden/minimized;
                        // defer redraw until the window is restored.
                        if hidden_or_min {
                            if dirty {
                                app.pending_redraw = true;
                            }
                        } else {
                            if app.pending_redraw {
                                app.pending_redraw = false;
                                dirty = true;
                            }
                            if dirty {
                                cx.notify();
                            }
                        }
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
                poll_ms = next_poll_ms;
            }
        });

        Self {
            engine,
            focus_handle,
            page: Page::Home,
            features_tab: FeaturesTab::default(),
            settings_tab: SettingsTab::default(),
            settings_dropdown: None,
            prereq_confirm: None,
            confirm_remove_wrapper: None,
            confirm_reset_windows: false,
            confirm_delete_group_id: None,
            companion_arg_edit: None,
            log_filter: LogFilter::default(),
            rail_menu: RailMenu::None,
            group_name_draft: String::new(),
            group_input_active: false,
            group_rename_edit: None,
            last_pick_idx: None,
            rail_drag: None,
            rail_pick_paint: None,
            downloads_troubleshoot: false,
            hotkey_capture: None,
            pad_capture_peak: 0,
            canvas_drag: None,
            monitor_menu_open: false,
            backup_confirm_id: None,
            friends_ui: FriendsUiState::default(),
            live_gamepad: GamepadSnapshot::default(),
            pad_bench: PadBenchState::default(),
            pad_family_auto_set: false,
            anim_epoch: Instant::now(),
            prev_pad_nav_mask: 0,
            window_active: initial_window_active,
            pending_redraw: false,
            last_clock_key: current_clock_key(),
            look_scope: 0,
            look_query: String::new(),
            look_focused: false,
            ah_server_menu_open: false,
            ah_modal_open: false,
            ah_stack: false,
            close_confirm_open: false,
            connection_modal_open: false,
            delete_confirm_idx: None,
            portrait_picker_idx: None,
            portrait_picker_tab: 0,
            portrait_picker_page: 0,
            pol_portraits,
            sheet_open: false,
            sheet_draft: AccountSheetDraft::default(),
            otp_draft: String::new(),
            force_quit: false,
            ui_logs: Vec::new(),
            install_dir_probe_cache: None,
            _poll_task,
        }
    }

    pub fn prompt_import_playonline(&mut self, cx: &mut Context<Self>) {
        spawn_path_picker(true, false, "Select PlayOnline Viewer login_w.bin", cx, |app, path, cx| {
            app.dispatch(EngineAction::ImportFromPlayOnline { path: Some(path), region: None }, cx);
        });
    }

    pub fn commit_group_draft(&mut self, cx: &mut Context<Self>) {
        let name = self.group_name_draft.trim().to_string();
        self.group_name_draft.clear();
        self.group_input_active = false;
        self.rail_menu = RailMenu::None;
        if !name.is_empty() {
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
        if !new_name.is_empty() {
            self.dispatch(
                EngineAction::RenameAccountGroup { group_id, new_name },
                cx,
            );
        } else {
            cx.notify();
        }
    }

    /// If Settings -> Controller is actively listening for a button remap, bind `bit` to that FFXI
    /// action slot and return `true` (consuming the click event).
    pub fn commit_pad_remap_bit(&mut self, bit: u32, cx: &mut Context<Self>) -> bool {
        let Some(slot) = self.pad_bench.remap_slot else {
            return false;
        };
        let Some(code) = pad_mask_to_ffxi_code(bit) else {
            self.pad_bench.last_event =
                "That button cannot be bound in FFXI — pick another button".into();
            cx.notify();
            return true;
        };
        self.pad_bench.remap_slot = None;
        let idx = self.engine.snapshot().selected_account;
        let is_ps = self.pad_bench.family == ControllerFamily::DualSense;
        let (btn_lbl, _) = format_ffxi_code_for_family(code, is_ps);
        self.pad_bench.last_event = format!("Mapped {} → {btn_lbl}", ffxi_slot_label(slot));
        self.dispatch(EngineAction::SetAccountPadButton { idx, slot, code }, cx);
        true
    }

    pub fn any_modal_open(&self) -> bool {
        self.close_confirm_open
            || self.ah_modal_open
            || self.connection_modal_open
            || self.delete_confirm_idx.is_some()
            || self.portrait_picker_idx.is_some()
    }

    pub fn clear_transient_inputs(&mut self) {
        self.hotkey_capture = None;
        self.pad_capture_peak = 0;
        self.companion_arg_edit = None;
        self.group_rename_edit = None;
        self.group_input_active = false;
        self.group_name_draft.clear();
        self.confirm_delete_group_id = None;
        self.confirm_remove_wrapper = None;
        self.confirm_reset_windows = false;
        self.prereq_confirm = None;
        self.backup_confirm_id = None;
        self.settings_dropdown = None;
        self.monitor_menu_open = false;
        self.ah_server_menu_open = false;
        self.look_focused = false;
        self.pad_bench.remap_slot = None;
        self.friends_ui.close_popovers();
        self.friends_ui.clear_confirmations();
        self.friends_ui.active_input = None;
    }

    pub fn push_ui_warn(&mut self, target: &str, message: impl Into<String>) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hh = (secs / 3600) % 24;
        let mm = (secs / 60) % 60;
        let ss = secs % 60;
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

    fn has_active_background_work(snap: &AppSnapshot) -> bool {
        snap.running_count > 0
            || snap.update_job.as_ref().is_some_and(|j| j.active)
            || snap.install_job.as_ref().is_some_and(|j| j.active)
            || snap.prereq_job.as_ref().is_some_and(|j| j.active)
            || snap.tool_install_job.as_ref().is_some_and(|j| j.active)
    }

    fn handle_should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.force_quit {
            windows_desktop::clear_tray();
            self.engine.shutdown_idle_hosts();
            return true;
        }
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

    fn probe_primary_dirs_installed(&mut self, snap: &AppSnapshot) -> (bool, bool) {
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

    /// Single funnel from any UI interaction into the UI-agnostic `Engine`.
    pub fn dispatch(&mut self, action: EngineAction, cx: &mut Context<Self>) {
        let refreshed_monitors = matches!(action, EngineAction::RefreshMonitors);
        let refreshed_installs = matches!(
            action,
            EngineAction::DiscoverInstalls | EngineAction::SetCustomGameDir(_)
        );
        self.engine.dispatch(action);
        if refreshed_monitors && self.engine.snapshot().monitors.is_empty() {
            let platform_displays = collect_platform_monitors(cx);
            if !platform_displays.is_empty() {
                self.engine
                    .dispatch(EngineAction::SyncPlatformDisplays(platform_displays));
            }
        }
        if refreshed_installs {
            self.install_dir_probe_cache = None;
            self.pol_portraits
                .set_dir(self.engine.snapshot().pol_portrait_dir);
        }
        cx.notify();
    }

    pub fn open_selected_sheet(&mut self, cx: &mut Context<Self>) {
        let snap = self.engine.snapshot();
        if let Some(acc) = snap.accounts.get(snap.selected_account) {
            self.clear_transient_inputs();
            self.sheet_draft = AccountSheetDraft::from_account(acc, snap.settings.privacy_mode);
            self.sheet_open = true;
            cx.notify();
        }
    }

    pub fn close_sheet(&mut self, cx: &mut Context<Self>) {
        self.sheet_draft.scrub();
        self.sheet_open = false;
        cx.notify();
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

    fn apply_controller_nav(&mut self, nav: PadNavEvent, snap: &AppSnapshot) {
        match nav {
            PadNavEvent::PrevPage => self.page = self.page.step(-1),
            PadNavEvent::NextPage => self.page = self.page.step(1),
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

    fn handle_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = ev.keystroke.key.as_str();
        let modal_open = self.any_modal_open();

        // Hotkey / controller binding recorder
        if !self.sheet_open
            && !modal_open
            && self.page == Page::Features
            && self.features_tab == FeaturesTab::Hotkeys
            && let Some(target) = self.hotkey_capture.clone()
        {
            match key {
                "escape" => {
                    self.hotkey_capture = None;
                    self.pad_capture_peak = 0;
                    cx.notify();
                }
                "backspace" | "delete" => {
                    self.hotkey_capture = None;
                    self.pad_capture_peak = 0;
                    match target {
                        CaptureTarget::Keyboard(action) => {
                            self.dispatch(
                                EngineAction::SetKeyBinding {
                                    action,
                                    binding: None,
                                },
                                cx,
                            );
                        }
                        CaptureTarget::Controller(action) => {
                            self.dispatch(
                                EngineAction::SetPadBinding {
                                    action,
                                    binding: None,
                                },
                                cx,
                            );
                        }
                    }
                }
                _ => {
                    if let CaptureTarget::Keyboard(action) = target
                        && let Some(vk) = key_name_to_vk(key)
                    {
                        let m = &ev.keystroke.modifiers;
                        let mut mods = 0u32;
                        if m.control {
                            mods |= MOD_MASK_CTRL;
                        }
                        if m.alt {
                            mods |= MOD_MASK_ALT;
                        }
                        if m.shift {
                            mods |= MOD_MASK_SHIFT;
                        }
                        if m.platform {
                            mods |= MOD_MASK_WIN;
                        }
                        self.hotkey_capture = None;
                        self.dispatch(
                            EngineAction::SetKeyBinding {
                                action,
                                binding: Some(KeyBinding::new(mods, vk)),
                            },
                            cx,
                        );
                    }
                }
            }
            return;
        }

        // Click-to-map FFXI controller binding listener
        if !self.sheet_open
            && !modal_open
            && let Some(slot) = self.pad_bench.remap_slot
            && self.page == Page::Settings
            && self.settings_tab == SettingsTab::Controller
        {
            match key {
                "escape" => {
                    self.pad_bench.remap_slot = None;
                    self.pad_bench.last_event = "Cancelled button remapping".into();
                    cx.notify();
                    return;
                }
                "backspace" | "delete" => {
                    self.pad_bench.remap_slot = None;
                    let idx = self.engine.snapshot().selected_account;
                    self.pad_bench.last_event = format!("Unbound {}", ffxi_slot_label(slot));
                    self.dispatch(
                        EngineAction::SetAccountPadButton {
                            idx,
                            slot,
                            code: -1,
                        },
                        cx,
                    );
                    return;
                }
                _ => {}
            }
        }

        // Companion program arguments input
        if !self.sheet_open
            && !modal_open
            && self.page == Page::Settings
            && self.settings_tab == SettingsTab::System
            && let Some((ref path, ref mut buf)) = self.companion_arg_edit
        {
            match key {
                "escape" => {
                    self.companion_arg_edit = None;
                    cx.notify();
                }
                "enter" => {
                    let (p, arguments) = (path.clone(), buf.clone());
                    self.companion_arg_edit = None;
                    self.dispatch(EngineAction::SaveCompanionArguments { path: p, arguments }, cx);
                }
                _ => {
                    if edit_text_key(buf, ev, cx, false) {
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Account rail selection group rename input
        if !self.sheet_open
            && !modal_open
            && self.rail_menu == RailMenu::Select
            && let Some((_, ref mut draft)) = self.group_rename_edit
        {
            match key {
                "escape" => {
                    self.group_rename_edit = None;
                    cx.notify();
                }
                "enter" => self.commit_group_rename(cx),
                _ => {
                    if edit_text_key(draft, ev, cx, false) {
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Account rail selection group input
        if !self.sheet_open && !modal_open && self.rail_menu == RailMenu::Select && self.group_input_active {
            match key {
                "escape" => {
                    self.group_input_active = false;
                    self.group_name_draft.clear();
                    cx.notify();
                }
                "enter" => self.commit_group_draft(cx),
                _ => {
                    if edit_text_key(&mut self.group_name_draft, ev, cx, false) {
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Account/vault sheet input
        if self.sheet_open && !modal_open && self.sheet_draft.active_field.is_some() {
            match key {
                "escape" | "enter" => {
                    self.sheet_draft.active_field = None;
                    cx.notify();
                }
                "tab" => {
                    use sheet::SheetField;
                    let order: &[SheetField] = if self.sheet_draft.is_private {
                        &[SheetField::Name, SheetField::ServerHost, SheetField::Username, SheetField::Password]
                    } else {
                        &[
                            SheetField::Name,
                            SheetField::PolId,
                            SheetField::PolPassword,
                            SheetField::Username,
                            SheetField::Password,
                            SheetField::TotpSecret,
                        ]
                    };
                    if let Some(cur) = self.sheet_draft.active_field {
                        let pos = order.iter().position(|&f| f == cur).unwrap_or(0);
                        let step = if ev.keystroke.modifiers.shift { order.len() - 1 } else { 1 };
                        self.sheet_draft.active_field = Some(order[(pos + step) % order.len()]);
                        cx.notify();
                    }
                }
                _ => {
                    let editing_totp =
                        self.sheet_draft.active_field == Some(sheet::SheetField::TotpSecret);
                    if let Some(buf) = self.sheet_draft.active_buf_mut()
                        && edit_text_key(buf, ev, cx, false)
                    {
                        if editing_totp {
                            self.sheet_draft.clear_totp_requested = false;
                        }
                        cx.notify();
                    }
                }
            }
            return;
        }

        // LookBar / FFXIAH modal search input
        if self.look_focused && !self.sheet_open && (!modal_open || self.ah_modal_open) {
            match key {
                "escape" => {
                    self.look_focused = false;
                    if !self.ah_modal_open {
                        self.look_query.clear();
                    }
                    cx.notify();
                }
                "enter" => self.submit_lookbar_search(cx),
                _ => {
                    if edit_text_key(&mut self.look_query, ev, cx, false) {
                        cx.notify();
                    }
                }
            }
            return;
        }

        let snap = self.engine.snapshot();

        // Friends page inputs
        if self.page == Page::Friends
            && !self.sheet_open
            && !modal_open
            && let Some(field) = self.friends_ui.active_input
        {
            match key {
                "escape" => {
                    self.friends_ui.active_input = None;
                    if field == FriendsInputField::AddFriend {
                        self.friends_ui.add_friend_open = false;
                        self.friends_ui.add_friend_draft.clear();
                    } else if field == FriendsInputField::Otp {
                        zeroize_string(&mut self.friends_ui.otp_draft);
                    }
                    cx.notify();
                }
                "enter" => match field {
                    FriendsInputField::Otp => {
                        let acc_id = snap
                            .social
                            .selected_account_id
                            .clone()
                            .or_else(|| snap.accounts.iter().find(|a| !a.is_private).map(|a| a.id.clone()));
                        if let Some(account_id) = acc_id {
                            let mut raw = std::mem::take(&mut self.friends_ui.otp_draft);
                            let otp = (!raw.trim().is_empty()).then(|| raw.trim().to_string());
                            zeroize_string(&mut raw);
                            zeroize_string(&mut self.friends_ui.otp_draft);
                            self.friends_ui.active_input = None;
                            self.dispatch(EngineAction::SocialSignIn { account_id, otp }, cx);
                        }
                    }
                    FriendsInputField::Search => {
                        self.friends_ui.active_input = None;
                        cx.notify();
                    }
                    FriendsInputField::AddFriend => {
                        let handle = self.friends_ui.add_friend_draft.trim().to_string();
                        if !handle.is_empty() {
                            self.friends_ui.add_friend_draft.clear();
                            self.friends_ui.add_friend_open = false;
                            self.friends_ui.active_input = None;
                            self.friends_ui.selected_friend_id = Some(handle.to_ascii_lowercase());
                            self.friends_ui.pane = FriendsPane::Thread;
                            self.dispatch(EngineAction::SocialAddFriend(handle), cx);
                        }
                    }
                    FriendsInputField::Subject => {
                        self.friends_ui.active_input = Some(FriendsInputField::Composer);
                        cx.notify();
                    }
                    FriendsInputField::Composer => {
                        if ev.keystroke.modifiers.shift {
                            self.friends_ui.composer_draft.push('\n');
                            cx.notify();
                        } else if !snap.social.state.is_in_game_locked() {
                            let body = self.friends_ui.composer_draft.trim().to_string();
                            let peer = resolve_selected_friend(
                                &snap.social,
                                self.friends_ui.selected_friend_id.as_deref(),
                            )
                            .map(|f| f.handle.clone());
                            if !body.is_empty()
                                && crystal_core::pol_wire_byte_len(&body) <= crystal_core::POL_MAX_BODY_BYTES
                                && (!self.friends_ui.show_subject
                                    || crystal_core::pol_wire_byte_len(self.friends_ui.subject_draft.trim())
                                        <= crystal_core::POL_MAX_SUBJECT_BYTES)
                                && let Some(peer_handle) = peer
                            {
                                let subject = self.friends_ui.subject_draft.trim().to_string();
                                self.friends_ui.composer_draft.clear();
                                self.friends_ui.subject_draft.clear();
                                self.friends_ui.show_subject = false;
                                self.dispatch(EngineAction::SocialSendMessage { peer_handle, subject, body }, cx);
                            }
                        }
                    }
                },
                _ if field == FriendsInputField::Otp => {
                    let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
                    let alt = ev.keystroke.modifiers.alt;
                    if key == "backspace" {
                        self.friends_ui.otp_draft.pop();
                        cx.notify();
                    } else if ctrl && key.eq_ignore_ascii_case("v") {
                        if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
                            for c in clip.chars().filter(char::is_ascii_digit) {
                                if self.friends_ui.otp_draft.len() < 6 {
                                    self.friends_ui.otp_draft.push(c);
                                }
                            }
                            cx.notify();
                        }
                    } else if !ctrl
                        && !alt
                        && let Some(ref ch) = ev.keystroke.key_char
                    {
                        for c in ch.chars().filter(char::is_ascii_digit) {
                            if self.friends_ui.otp_draft.len() < 6 {
                                self.friends_ui.otp_draft.push(c);
                            }
                        }
                        cx.notify();
                    }
                }
                _ => {
                    let allow_nl = field == FriendsInputField::Composer;
                    if let Some(buf) = self.friends_ui.active_buf_mut()
                        && edit_text_key(buf, ev, cx, allow_nl)
                    {
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Inline 6-digit OTP entry (placed after focused search/friends inputs so digits aren't stolen)
        if !self.sheet_open
            && !modal_open
            && let Some(otp_acc) = snap.accounts.iter().find(|a| a.needs_otp)
        {
            let idx = otp_acc.index;
            let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
            let alt = ev.keystroke.modifiers.alt;
            if key == "backspace" {
                self.otp_draft.pop();
                cx.notify();
                return;
            }
            if key == "escape" && !self.otp_draft.is_empty() {
                zeroize_string(&mut self.otp_draft);
                cx.notify();
                return;
            }
            if ctrl && key.eq_ignore_ascii_case("v") {
                if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    for c in clip.chars().filter(char::is_ascii_digit) {
                        if self.otp_draft.len() < 6 {
                            self.otp_draft.push(c);
                        }
                    }
                    if self.otp_draft.len() >= 6 {
                        let code: String = self.otp_draft.chars().take(6).collect();
                        zeroize_string(&mut self.otp_draft);
                        self.dispatch(EngineAction::SubmitOtp { idx, code }, cx);
                    } else {
                        cx.notify();
                    }
                    return;
                }
            } else if !ctrl
                && !alt
                && let Some(ref ch) = ev.keystroke.key_char
                && ch.len() == 1
                && ch.chars().all(|c| c.is_ascii_digit())
            {
                self.otp_draft.push_str(ch);
                if self.otp_draft.len() >= 6 {
                    let code: String = self.otp_draft.chars().take(6).collect();
                    zeroize_string(&mut self.otp_draft);
                    self.dispatch(EngineAction::SubmitOtp { idx, code }, cx);
                } else {
                    cx.notify();
                }
                return;
            }
        }

        // Global keyboard shortcuts
        let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
        if ctrl && !self.sheet_open && !modal_open {
            if key.eq_ignore_ascii_case("a") {
                let filter = if ev.keystroke.modifiers.shift {
                    crystal_core::AccountSelectionFilter::None
                } else {
                    crystal_core::AccountSelectionFilter::All
                };
                self.dispatch(EngineAction::SelectAccountsFilter(filter), cx);
                return;
            }
            if key.eq_ignore_ascii_case("i") {
                self.dispatch(
                    EngineAction::SelectAccountsFilter(
                        crystal_core::AccountSelectionFilter::Invert,
                    ),
                    cx,
                );
                return;
            }
        }
        match key {
            "escape" if self.close_confirm_open => {
                self.close_confirm_open = false;
                cx.notify();
            }
            "escape" if self.ah_modal_open => {
                self.ah_modal_open = false;
                self.look_focused = false;
                cx.notify();
            }
            "escape" if self.connection_modal_open => {
                self.connection_modal_open = false;
                cx.notify();
            }
            "escape" if self.delete_confirm_idx.is_some() => {
                self.delete_confirm_idx = None;
                cx.notify();
            }
            "escape" if self.portrait_picker_idx.is_some() => {
                self.portrait_picker_idx = None;
                cx.notify();
            }
            "escape" if self.sheet_open => {
                if self.sheet_draft.open_dropdown.is_some() {
                    self.sheet_draft.open_dropdown = None;
                    cx.notify();
                } else if self.sheet_draft.confirm_clear_vault {
                    self.sheet_draft.confirm_clear_vault = false;
                    cx.notify();
                } else {
                    self.close_sheet(cx);
                }
            }
            "escape" if self.settings_dropdown.is_some() => {
                self.settings_dropdown = None;
                cx.notify();
            }
            "escape"
                if self.confirm_remove_wrapper.is_some()
                    || self.confirm_reset_windows
                    || self.confirm_delete_group_id.is_some()
                    || self.prereq_confirm.is_some()
                    || self.backup_confirm_id.is_some() =>
            {
                self.confirm_remove_wrapper = None;
                self.confirm_reset_windows = false;
                self.confirm_delete_group_id = None;
                self.prereq_confirm = None;
                self.backup_confirm_id = None;
                cx.notify();
            }
            "escape" if self.ah_server_menu_open => {
                self.ah_server_menu_open = false;
                cx.notify();
            }
            "escape" if self.canvas_drag.is_some() => {
                self.canvas_drag = None;
                cx.notify();
            }
            "escape"
                if self.friends_ui.status_menu_open
                    || self.friends_ui.account_menu_open
                    || self.friends_ui.confirm_remove_id.is_some()
                    || self.friends_ui.confirm_block_id.is_some()
                    || self.friends_ui.confirm_delete_mail_id.is_some() =>
            {
                self.friends_ui.close_popovers();
                self.friends_ui.clear_confirmations();
                cx.notify();
            }
            "escape" if self.monitor_menu_open => {
                self.monitor_menu_open = false;
                cx.notify();
            }
            "escape" if self.rail_menu != RailMenu::None => {
                self.rail_menu = RailMenu::None;
                self.confirm_delete_group_id = None;
                cx.notify();
            }
            "enter" if !self.sheet_open && !modal_open => {
                self.dispatch(EngineAction::LaunchPicked, cx);
            }
            "left" | "right" | "up" | "down"
                if self.page == Page::Features
                    && self.features_tab == FeaturesTab::Windows
                    && !self.sheet_open
                    && !modal_open =>
            {
                let step = if ev.keystroke.modifiers.shift { 10 } else { 1 };
                let (dx, dy) = match key {
                    "left" => (-step, 0),
                    "right" => (step, 0),
                    "up" => (0, -step),
                    "down" => (0, step),
                    _ => (0, 0),
                };
                self.dispatch(
                    EngineAction::NudgeAccountWindow {
                        idx: snap.selected_account,
                        dx,
                        dy,
                    },
                    cx,
                );
            }
            "up" if !self.sheet_open && !modal_open => {
                self.dispatch(EngineAction::StepSelectedAccount(-1), cx);
            }
            "down" if !self.sheet_open && !modal_open => {
                self.dispatch(EngineAction::StepSelectedAccount(1), cx);
            }
            "[" if !self.sheet_open && !modal_open => {
                self.clear_transient_inputs();
                self.page = self.page.step(-1);
                cx.notify();
            }
            "]" if !self.sheet_open && !modal_open => {
                self.clear_transient_inputs();
                self.page = self.page.step(1);
                cx.notify();
            }
            "e" if !modal_open && !ctrl && !ev.keystroke.modifiers.alt => {
                if self.sheet_open {
                    self.close_sheet(cx);
                } else {
                    self.open_selected_sheet(cx);
                }
            }
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
                if !self.sheet_open && !modal_open && !ctrl && !ev.keystroke.modifiers.alt =>
            {
                if let Ok(n) = key.parse::<usize>() {
                    let idx = n - 1;
                    self.dispatch(EngineAction::SelectAccount(idx), cx);
                    self.dispatch(EngineAction::ToggleAccountPick(idx), cx);
                }
            }
            _ => {}
        }
    }
}

impl Render for CrystalApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.window_active = window.is_window_active();
        self.pending_redraw = false;
        if !self.focus_handle.is_focused(window) {
            self.focus_handle.focus(window, cx);
        }

        let snap = self.engine.snapshot();
        let theme = SkylineTheme::for_mode(snap.settings.light_theme);
        let window_width: f32 = window.bounds().size.width.into();
        let small = window_width < 1180.0;
        let on_home = self.page == Page::Home;
        if on_home {
            self.last_clock_key = current_clock_key();
        }
        let primary_dirs_installed = if self.page == Page::Downloads {
            self.probe_primary_dirs_installed(&snap)
        } else {
            (false, false)
        };
        let sheet_acc = if self.sheet_open {
            let found = snap
                .accounts
                .iter()
                .find(|a| a.id == self.sheet_draft.account_id);
            if found.is_none() {
                self.sheet_draft.scrub();
                self.sheet_open = false;
            }
            found
        } else {
            None
        };
        let decorations = window.window_decorations();
        let controls = window.window_controls();
        let show_csd_controls =
            cfg!(target_os = "windows") || matches!(decorations, Decorations::Client { .. });
        let can_minimize = cfg!(target_os = "windows") || controls.minimize;
        let can_maximize = cfg!(target_os = "windows") || controls.maximize;

        div()
            .id("crystal-root")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_mouse_move(cx.listener(Self::handle_canvas_mouse_move))
            .capture_any_mouse_up(cx.listener(Self::handle_canvas_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::handle_canvas_mouse_up))
            .relative()
            .w_full()
            .h_full()
            .bg(theme.bg)
            .text_color(theme.ink)
            .font_family(SkylineTheme::FONT_SANS)
            .flex()
            .child(render_account_rail(
                &snap,
                RailUiState {
                    otp_draft: &self.otp_draft,
                    menu: self.rail_menu,
                    group_draft: &self.group_name_draft,
                    group_input_active: self.group_input_active,
                    group_rename_edit: self
                        .group_rename_edit
                        .as_ref()
                        .map(|(id, name)| (id.as_str(), name.as_str())),
                    confirm_delete_group_id: self.confirm_delete_group_id.as_deref(),
                    drag_reorder: self.rail_drag,
                    anim_phase: self.window_active.then(|| {
                        ((self.anim_epoch.elapsed().as_millis() % 1400) as f32) / 1400.0
                    }),
                },
                theme,
                small,
                cx,
            ))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .when(on_home, |el| {
                        el.child(render_sky_backdrop(theme, &snap.clock, small))
                    })
                    .child(self.render_top_bar(
                        &snap,
                        theme,
                        small,
                        on_home,
                        (show_csd_controls, can_minimize, can_maximize),
                        cx,
                    ))
                    .child(if on_home {
                        render_home_page(
                            &snap,
                            HomeUiState {
                                look_scope: self.look_scope,
                                look_query: &self.look_query,
                                look_focused: self.look_focused,
                                ah_menu_open: self.ah_server_menu_open,
                                window_width,
                            },
                            theme,
                            small,
                            cx,
                        )
                        .into_any_element()
                    } else {
                        render_subpage(
                            &snap,
                            SubpageState {
                                page: self.page,
                                features_tab: self.features_tab,
                                settings_tab: self.settings_tab,
                                settings_dropdown: self.settings_dropdown,
                                prereq_confirm: self.prereq_confirm,
                                confirm_remove_wrapper: self.confirm_remove_wrapper,
                                companion_arg_edit: self.companion_arg_edit.clone(),
                                log_filter: self.log_filter,
                                downloads_troubleshoot: self.downloads_troubleshoot,
                                hotkey_capture: self.hotkey_capture.clone(),
                                pad_capture_peak: self.pad_capture_peak,
                                canvas_drag: self.canvas_drag.clone(),
                                monitor_menu_open: self.monitor_menu_open,
                                confirm_reset_windows: self.confirm_reset_windows,
                                backup_confirm_id: self.backup_confirm_id.clone(),
                                friends_ui: self.friends_ui.clone(),
                                live_gamepad: self.live_gamepad,
                                pad_bench: self.pad_bench.clone(),
                                primary_dirs_installed,
                                ui_logs: self.ui_logs.clone(),
                                window_width,
                            },
                            theme,
                            small,
                            cx,
                        )
                    }),
            )
            .when_some(sheet_acc, |el, acc| {
                el.child(render_account_sheet(
                    acc,
                    &snap,
                    &self.sheet_draft,
                    theme,
                    cx,
                ))
            })
            .when_some(self.portrait_picker_idx, |el, idx| {
                self.pol_portraits.set_dir(snap.pol_portrait_dir.clone());
                if let Some(acc) = snap.accounts.get(idx) {
                    el.child(render_portrait_picker_modal(
                        acc,
                        &snap.pol_portrait_sheets,
                        &self.pol_portraits,
                        self.portrait_picker_tab,
                        self.portrait_picker_page,
                        theme,
                        cx,
                    ))
                } else {
                    el
                }
            })
            .when_some(self.delete_confirm_idx, |el, idx| {
                if let Some(acc) = snap.accounts.get(idx) {
                    el.child(render_delete_confirm_modal(acc, theme, cx))
                } else {
                    el
                }
            })
            .when(self.connection_modal_open, |el| {
                el.child(render_connection_activity_modal(&snap, theme, cx))
            })
            .when(self.ah_modal_open, |el| {
                el.child(render_ah_lookup_modal(
                    &snap,
                    &self.look_query,
                    self.look_focused,
                    self.ah_stack,
                    theme,
                    cx,
                ))
            })
            .when(self.close_confirm_open, |el| {
                el.child(render_close_confirm_modal(&snap, theme, cx))
            })
            .when(cfg!(not(target_os = "windows")), |el| {
                if let Decorations::Client { tiling } = decorations {
                    render_linux_csd_resize_grips(el, tiling)
                } else {
                    el
                }
            })
    }
}

impl CrystalApp {
    fn handle_canvas_mouse_move(
        &mut self,
        ev: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
                    let (sw, sh) = a.window_size.unwrap_or_else(|| {
                        let (rw, rh) = a.resolution;
                        if let Some(m) = monitor_for_point(&snap.monitors, x + 64, y + 64) {
                            let (lw, lh) = m.physical_to_logical(rw, rh);
                            (lw.min(m.width as u32), lh.min(m.height as u32))
                        } else {
                            (rw, rh)
                        }
                    });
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
                    let was_full_mon =
                        ow >= orig_m.width.saturating_sub(24) && oh >= orig_m.height.saturating_sub(24);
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

    fn handle_canvas_mouse_up(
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

    fn render_top_bar(
        &self,
        snap: &AppSnapshot,
        theme: SkylineTheme,
        small: bool,
        on_home: bool,
        csd_caps: (bool, bool, bool),
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (show_csd_controls, can_minimize, can_maximize) = csd_caps;
        let friends_badge = if snap.social.unread_count > 0 {
            Some(snap.social.unread_count.to_string())
        } else if snap.social.state.is_authenticated() && snap.social.online_count > 0 {
            Some(snap.social.online_count.to_string())
        } else {
            None
        };
        let tabs = [
            (Page::Home, "Home", t("Home"), None),
            (Page::Friends, "Friends", t("Friends"), friends_badge),
            (Page::Downloads, "Downloads", t("Downloads"), None),
            (Page::Features, "Features", t("Features"), None),
            (Page::Logs, "Logs", t("Logs"), None),
            (Page::Settings, "Settings", t("Settings"), None),
        ];

        let privacy_on = snap.settings.privacy_mode;
        let discord_on = snap.settings.discord_rpc;

        div()
            .relative()
            .h(px(44.0))
            .pr(px(0.0))
            .when(!on_home, |el| {
                el.bg(theme.bg).border_b_1().border_color(theme.hairline)
            })
            .flex()
            .items_center()
            // Left gutter drags the window without intercepting tab clicks.
            .child(
                div()
                    .id("top-drag-left")
                    .w(if small { px(32.0) } else { px(40.0) })
                    .h_full()
                    .window_control_area(WindowControlArea::Drag)
                    .when(cfg!(not(target_os = "windows")), |d| {
                        d.on_mouse_down(MouseButton::Left, |ev, window, _| {
                            if ev.click_count >= 2 {
                                window.zoom_window();
                            } else {
                                window.start_window_move();
                            }
                        })
                        .on_mouse_down(MouseButton::Right, |ev, window, _| {
                            window.show_window_menu(ev.position);
                        })
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(if small { px(14.0) } else { px(26.0) })
                    .children(tabs.into_iter().map(|(page, id_key, label, badge)| {
                        let active = self.page == page;
                        div()
                            .id(SharedString::from(format!("tab-{id_key}")))
                            .relative()
                            .h(px(44.0))
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.canvas_drag = None;
                                this.page = page;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if active { theme.ink } else { theme.ink2 })
                                    .hover(|s| s.text_color(theme.ink))
                                    .child(label),
                            )
                            .when_some(badge, |el, count| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(9.0))
                                        .bg(theme.badge)
                                        .text_size(px(11.0))
                                        .font_family(SkylineTheme::FONT_MONO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.ice_hi)
                                        .child(count),
                                )
                            })
                            .when(active, |el| {
                                el.child(
                                    div()
                                        .absolute()
                                        .left_0()
                                        .right_0()
                                        .bottom(px(0.0))
                                        .h(px(2.5))
                                        .rounded(px(1.5))
                                        .bg(theme.gold),
                                )
                            })
                    })),
            )
            .child(
                div()
                    .id("top-drag-spacer")
                    .flex_1()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag)
                    .when(cfg!(not(target_os = "windows")), |d| {
                        d.on_mouse_down(MouseButton::Left, |ev, window, _| {
                            if ev.click_count >= 2 {
                                window.zoom_window();
                            } else {
                                window.start_window_move();
                            }
                        })
                        .on_mouse_down(MouseButton::Right, |ev, window, _| {
                            window.show_window_menu(ev.position);
                        })
                    }),
            )
            .child(
                div()
                    .px(px(4.0))
                    .py(px(3.0))
                    .rounded(px(10.0))
                    .bg(theme.look)
                    .border_1()
                    .border_color(theme.hairline)
                    .shadow_sm()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child({
                        let on_ctrl = self.page == Page::Settings
                            && self.settings_tab == SettingsTab::Controller;
                        div()
                            .id("top-controller-btn")
                            .h(px(28.0))
                            .px(px(10.0))
                            .rounded(px(6.5))
                            .border_1()
                            .border_color(if on_ctrl {
                                theme.ice
                            } else {
                                theme.ice.opacity(0.32)
                            })
                            .bg(theme.badge)
                            .hover(move |s| s.bg(theme.ice.opacity(0.28)).border_color(theme.ice))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.page = Page::Settings;
                                this.settings_tab = SettingsTab::Controller;
                                cx.notify();
                            }))
                            .child(icon("icons/gamepad.svg", 14.0, 14.0, theme.ice_hi))
                            .when(!small, |el| {
                                el.child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.ice_hi)
                                        .child("Controller"),
                                )
                            })
                    })
                    .child(icon_btn(
                        "top-discord-btn",
                        "icons/discord.svg",
                        (15.0, 12.0),
                        (30.0, 28.0),
                        if discord_on { theme.ice } else { theme.ink2 },
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::ToggleDiscordRpc, cx);
                        }),
                    ))
                    .child(icon_btn(
                        "top-privacy-btn",
                        if privacy_on {
                            "icons/eye-off.svg"
                        } else {
                            "icons/eye.svg"
                        },
                        (16.0, 16.0),
                        (30.0, 28.0),
                        if privacy_on { theme.ice } else { theme.ink2 },
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::TogglePrivacy, cx);
                        }),
                    ))
                    .child(
                        div()
                            .id("top-theme-btn")
                            .h(px(28.0))
                            .px(px(9.0))
                            .rounded(px(6.5))
                            .hover(move |s| s.bg(theme.fill))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::ToggleTheme, cx);
                            }))
                            .child(icon(
                                if theme.light {
                                    "icons/moon.svg"
                                } else {
                                    "icons/sun.svg"
                                },
                                14.0,
                                14.0,
                                theme.ink2,
                            ))
                            .when(!small, |el| {
                                el.child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.ink)
                                        .child(if theme.light {
                                            "Obsidian Dark"
                                        } else {
                                            "Vellum Light"
                                        }),
                                )
                            }),
                    ),
            )
            .when(!show_csd_controls, |bar| bar.pr(px(12.0)))
            .when(show_csd_controls, |bar| {
                bar.child(div().mx(px(6.0)).w(px(1.0)).h(px(16.0)).bg(theme.line))
                    .child(
                        hstack(0.0)
                            .when(can_minimize, |row| {
                                row.child(caption_btn(
                                    "win-min",
                                    "icons/win-min.svg",
                                    14.0,
                                    theme.fill,
                                    theme.ink2,
                                    None,
                                    |_, window, _| window.minimize_window(),
                                ))
                            })
                            .when(can_maximize, |row| {
                                row.child(caption_btn(
                                    "win-max",
                                    "icons/win-max.svg",
                                    13.0,
                                    theme.fill,
                                    theme.ink2,
                                    Some(WindowControlArea::Max),
                                    |_, window, _| window.zoom_window(),
                                ))
                            })
                            .child(caption_btn(
                                "win-close",
                                "icons/win-close.svg",
                                14.0,
                                theme.close_hot,
                                theme.ink2,
                                None,
                                cx.listener(|this, _, window, cx| {
                                    if this.handle_should_close(window, cx) {
                                        this.force_quit = true;
                                        cx.quit();
                                    }
                                }),
                            )),
                    )
            })
    }
}

fn render_linux_csd_resize_grips(root: Stateful<Div>, tiling: Tiling) -> Stateful<Div> {
    let edge = |id: &'static str, edge: ResizeEdge, cursor: CursorStyle| {
        div()
            .id(id)
            .absolute()
            .cursor(cursor)
            .on_mouse_down(MouseButton::Left, move |_, window, _| {
                window.start_window_resize(edge);
            })
    };
    root.when(!tiling.top, |el| {
        el.child(
            edge("csd-resize-n", ResizeEdge::Top, CursorStyle::ResizeUp)
                .top_0()
                .left(px(10.0))
                .right(px(10.0))
                .h(px(5.0)),
        )
    })
    .when(!tiling.bottom, |el| {
        el.child(
            edge("csd-resize-s", ResizeEdge::Bottom, CursorStyle::ResizeDown)
                .bottom_0()
                .left(px(10.0))
                .right(px(10.0))
                .h(px(5.0)),
        )
    })
    .when(!tiling.left, |el| {
        el.child(
            edge("csd-resize-w", ResizeEdge::Left, CursorStyle::ResizeLeft)
                .left_0()
                .top(px(10.0))
                .bottom(px(10.0))
                .w(px(5.0)),
        )
    })
    .when(!tiling.right, |el| {
        el.child(
            edge("csd-resize-e", ResizeEdge::Right, CursorStyle::ResizeRight)
                .right_0()
                .top(px(10.0))
                .bottom(px(10.0))
                .w(px(5.0)),
        )
    })
    .when(!tiling.top && !tiling.left, |el| {
        el.child(
            edge(
                "csd-resize-nw",
                ResizeEdge::TopLeft,
                CursorStyle::ResizeUpRightDownLeft,
            )
            .top_0()
            .left_0()
            .w(px(10.0))
            .h(px(10.0)),
        )
    })
    .when(!tiling.top && !tiling.right, |el| {
        el.child(
            edge(
                "csd-resize-ne",
                ResizeEdge::TopRight,
                CursorStyle::ResizeUpLeftDownRight,
            )
            .top_0()
            .right_0()
            .w(px(10.0))
            .h(px(10.0)),
        )
    })
    .when(!tiling.bottom && !tiling.left, |el| {
        el.child(
            edge(
                "csd-resize-sw",
                ResizeEdge::BottomLeft,
                CursorStyle::ResizeUpLeftDownRight,
            )
            .bottom_0()
            .left_0()
            .w(px(10.0))
            .h(px(10.0)),
        )
    })
    .when(!tiling.bottom && !tiling.right, |el| {
        el.child(
            edge(
                "csd-resize-se",
                ResizeEdge::BottomRight,
                CursorStyle::ResizeUpRightDownLeft,
            )
            .bottom_0()
            .right_0()
            .w(px(10.0))
            .h(px(10.0)),
        )
    })
}

fn edit_text_key(
    buf: &mut String,
    ev: &KeyDownEvent,
    cx: &Context<CrystalApp>,
    allow_newline: bool,
) -> bool {
    let key = ev.keystroke.key.as_str();
    let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
    let alt = ev.keystroke.modifiers.alt;
    if ctrl && key.eq_ignore_ascii_case("v") {
        if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
            let norm = clip.replace("\r\n", "\n").replace('\r', "\n");
            let clean: String = norm
                .chars()
                .filter(|&c| ((allow_newline && c == '\n') || !c.is_control()) && !is_bidi_control(c))
                .collect();
            buf.push_str(&clean);
            return true;
        }
        return false;
    }
    if ctrl && (key == "backspace" || key.eq_ignore_ascii_case("u")) {
        buf.clear();
        return true;
    }
    match key {
        "backspace" if !ctrl && !alt => {
            buf.pop();
            true
        }
        "space" if !ctrl && !alt => {
            buf.push(' ');
            true
        }
        _ if !ctrl && !alt => {
            if let Some(ref ch) = ev.keystroke.key_char
                && !ch.chars().any(|c| c.is_control() || is_bidi_control(c))
            {
                buf.push_str(ch);
                return true;
            }
            false
        }
        _ => false,
    }
}

fn caption_btn(
    id: &'static str,
    svg: &'static str,
    sz: f32,
    hover_bg: Hsla,
    ink: Hsla,
    area: Option<WindowControlArea>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(46.0))
        .h(px(44.0))
        .flex()
        .items_center()
        .justify_center()
        .hover(move |s| s.bg(hover_bg))
        .cursor_pointer()
        .when_some(area, |el, a| el.window_control_area(a))
        .on_click(on_click)
        .child(icon(svg, sz, sz, ink))
}

fn render_connection_activity_modal(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let primary_retail = snap.installations.iter().find(|i| !i.patch_locked);
    let primary_region = primary_retail.map(|i| i.region).unwrap_or(crystal_ipc::Region::Us);
    let (world_status_url, notices_url) = match primary_region {
        crystal_ipc::Region::Eu => (
            "https://www.playonline.com/ff11eu/index.shtml",
            "https://www.playonline.com/ff11eu/polnews/news.shtml",
        ),
        crystal_ipc::Region::Jp => (
            "https://www.playonline.com/ff11/index.shtml",
            "https://www.playonline.com/ff11/polnews/news.shtml",
        ),
        crystal_ipc::Region::Us => (
            "https://www.playonline.com/ff11us/index.shtml",
            "https://www.playonline.com/ff11us/polnews/news.shtml",
        ),
    };
    let installed_ver = match primary_retail.and_then(|i| snap.install_versions.get(&i.id)) {
        Some((Some(fv), Some(pv))) => format!("FFXI {fv} · POL {pv}"),
        Some((Some(fv), None)) => format!("FFXI {fv}"),
        Some((None, Some(pv))) => format!("POL {pv}"),
        _ => "Not installed".into(),
    };
    let (latest_ver, latest_is_warn, version_title, version_is_ok) =
        match primary_retail.and_then(|i| snap.install_update_status.get(&i.id)) {
            Some(InstallUpdateStatus::UpToDate { pol_ver, ffxi_ver }) => {
                (format!("FFXI {ffxi_ver} · POL {pol_ver}"), false, "Up to date".into(), true)
            }
            Some(InstallUpdateStatus::UpdateAvailable { pol_server, ffxi_server, .. }) => {
                (format!("FFXI {ffxi_server} · POL {pol_server}"), true, "Update available".into(), false)
            }
            Some(InstallUpdateStatus::Checking) => {
                ("Checking patch server…".into(), false, "Checking…".into(), true)
            }
            Some(InstallUpdateStatus::Error(err)) => {
                (redact_sensitive_text(err, snap), true, "Check unavailable".into(), false)
            }
            Some(InstallUpdateStatus::Unknown) | None => {
                let title = match snap.update_job.as_ref() {
                    Some(j) if j.active => format!("Checking files · {}%", j.percent),
                    Some(j) if j.missing_count == 0 && j.mismatch_count == 0 => "Version current".into(),
                    Some(j) => format!("{} files need attention", j.missing_count + j.mismatch_count),
                    None => "Not checked yet".into(),
                };
                ("Click Check now to query server".into(), false, title, true)
            }
        };
    let latest_activity = snap
        .logs
        .last()
        .map(|l| redact_sensitive_text(&l.message, snap))
        .unwrap_or_else(|| "Crystal Launcher ready — zero HKLM writes, isolated vault.".into());
    let service_title = if snap.running_count > 0 {
        format!("Playing · {} active", snap.running_count)
    } else if snap.signed_in_count > 0 {
        format!("{} account(s) signed in", snap.signed_in_count)
    } else if snap.social.state.is_authenticated() {
        "PlayOnline connected".into()
    } else {
        "Ready to connect".into()
    };
    let service_sub = if snap.installations.is_empty() {
        "No FFXI installation detected yet.".to_string()
    } else {
        format!("{} installation(s) configured · {} account(s)", snap.installations.len(), snap.accounts.len())
    };
    let close = cx.listener(|this, _, _, cx| {
        this.connection_modal_open = false;
        cx.notify();
    });

    modal_shell(
        "conn-modal",
        560.0,
        theme,
        close,
        vstack(18.0)
            .p(px(4.0))
            .child(
                hbetween(12.0)
                    .items_start()
                    .pb(px(14.0))
                    .border_b_1()
                    .border_color(theme.hairline)
                    .child(
                        vstack(3.0)
                            .child(bold_txt(18.5, theme.ink, "Connection & activity"))
                            .child(txt(12.5, theme.sub, "Service status, your game version and the launcher's latest message.")),
                    )
                    .child(icon_btn(
                        "conn-modal-close-x",
                        "icons/win-close.svg",
                        (12.0, 12.0),
                        (28.0, 28.0),
                        theme.sub,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.connection_modal_open = false;
                            cx.notify();
                        }),
                    )),
            )
            .child(
                div()
                    .flex()
                    .gap(px(20.0))
                    .child(
                        vstack(6.0)
                            .flex_1()
                            .child(bold_txt(11.5, theme.faint, "Service"))
                            .child(
                                hstack(7.0)
                                    .child(div().w(px(8.0)).h(px(8.0)).rounded(px(4.0)).bg(theme.ok))
                                    .child(bold_txt(14.0, theme.ink, service_title)),
                            )
                            .child(txt(12.0, theme.sub, service_sub)),
                    )
                    .child(
                        vstack(6.0)
                            .flex_1()
                            .child(bold_txt(11.5, theme.faint, "Game version"))
                            .child(
                                hstack(7.0)
                                    .child(icon(
                                        if version_is_ok { "icons/check.svg" } else { "icons/alert.svg" },
                                        13.0,
                                        13.0,
                                        if version_is_ok { theme.ok } else { theme.warn },
                                    ))
                                    .child(bold_txt(
                                        14.0,
                                        if version_is_ok { theme.ink } else { theme.warn },
                                        version_title,
                                    )),
                            )
                            .child(txt(12.0, theme.sub, "The launcher compares your installation with the official patch service.")),
                    ),
            )
            .child(
                card(14.0, 0.0, theme)
                    .flex_row()
                    .gap(px(20.0))
                    .child(
                        vstack(3.0)
                            .flex_1()
                            .child(txt(11.5, theme.faint, "Installed"))
                            .child(mono_txt(12.5, theme.ink, installed_ver)),
                    )
                    .child(
                        vstack(3.0)
                            .flex_1()
                            .child(txt(11.5, theme.faint, "Latest (Square Enix)"))
                            .child(mono_txt(12.5, if latest_is_warn { theme.warn } else { theme.ink2 }, latest_ver)),
                    ),
            )
            .child(
                hstack(10.0)
                    .flex_wrap()
                    .child(action_btn("conn-check-now", "Check now", false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::CheckRetailUpdates, cx);
                    })))
                    .child(action_btn("conn-world-status", "World status ↗", false, theme, move |_, _, cx| {
                        open_url_in_browser(world_status_url, cx);
                    }))
                    .child(action_btn("conn-maint-notices", "Notices ↗", false, theme, move |_, _, cx| {
                        open_url_in_browser(notices_url, cx);
                    })),
            )
            .child(
                vstack(4.0)
                    .pt(px(10.0))
                    .border_t_1()
                    .border_color(theme.hairline)
                    .child(txt(11.5, theme.faint, "Latest activity"))
                    .child(txt(12.5, theme.ink2, latest_activity)),
            )
            .child(
                hstack(8.0)
                    .pt(px(4.0))
                    .justify_end()
                    .child(action_btn("conn-open-dl", "→ Open Downloads", false, theme, cx.listener(|this, _, _, cx| {
                        this.connection_modal_open = false;
                        this.page = Page::Downloads;
                        cx.notify();
                    })))
                    .child(action_btn("conn-done-btn", "Done", true, theme, cx.listener(|this, _, _, cx| {
                        this.connection_modal_open = false;
                        cx.notify();
                    }))),
            ),
    )
}

fn render_ah_lookup_modal(
    snap: &AppSnapshot,
    query: &str,
    focused: bool,
    stack: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let server = snap.settings.ah_server.clone();
    let sid = ffxiah_server_id(&server);
    let search_url = format!(
        "https://www.ffxiah.com/search/item?q={}&sid={sid}",
        url_encode(query.trim())
    );
    let (url_err, url_trunc) = (search_url.clone(), search_url.clone());

    let mode_btn = |id: &'static str, lbl: &'static str, target: bool, cx: &mut Context<CrystalApp>| {
        let on = stack == target;
        div()
            .id(id)
            .px(px(9.0))
            .py(px(3.0))
            .rounded(px(5.0))
            .bg(if on { theme.badge } else { transparent_black() })
            .text_size(px(11.5))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(if on { theme.ice_hi } else { theme.sub })
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.ah_stack != target {
                    this.ah_stack = target;
                    let q = this.look_query.trim().to_string();
                    if !q.is_empty() {
                        this.dispatch(EngineAction::LookupMarketQuote { query: q, stack: target }, cx);
                    } else {
                        cx.notify();
                    }
                }
            }))
            .child(lbl)
    };

    let body_el = if snap.market_searching {
        vstack(6.0)
            .py(px(28.0))
            .items_center()
            .child(bold_txt(13.5, theme.ice_hi, format!("Searching FFXIAH on {server}…")))
            .child(txt(12.0, theme.sub, "Fetching live prices and stock in parallel."))
            .into_any_element()
    } else if let Some(res) = snap.market_search.as_ref() {
        match res {
            Ok(sr) if !sr.items.is_empty() => vstack(6.0)
                .child(
                    vstack(4.0)
                        .id("ah-modal-results-scroll")
                        .max_h(px(360.0))
                        .overflow_y_scroll()
                        .children(sr.items.iter().enumerate().map(|(i, q)| {
                            let price_txt = q
                                .price
                                .map(|p| format!("{} gil", crystal_core::format_gil(p)))
                                .unwrap_or_else(|| "No recent price".into());
                            let stock_txt = match q.stock {
                                Some(0) => "0 in stock".into(),
                                Some(n) => format!("{n} in stock"),
                                None => "Stock n/a".into(),
                            };
                            let has_stock = q.stock.is_some_and(|n| n > 0);
                            let item_url = q.item_id.map(|id| {
                                let qs = if q.stack { format!("stack=1&sid={sid}") } else { format!("sid={sid}") };
                                format!("https://www.ffxiah.com/item/{id}/?{qs}")
                            });
                            hbetween(12.0)
                                .id(SharedString::from(format!("ah-hit-{i}")))
                                .px(px(12.0))
                                .py(px(9.0))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(theme.hairline)
                                .bg(theme.fill)
                                .hover(|s| s.bg(theme.fill2).border_color(theme.ice.opacity(0.55)))
                                .cursor_pointer()
                                .on_click(move |_, _, cx| {
                                    if let Some(ref url) = item_url {
                                        open_url_in_browser(url, cx);
                                    }
                                })
                                .child(
                                    vstack(1.5)
                                        .flex_1()
                                        .min_w_0()
                                        .child(
                                            hstack(6.0)
                                                .child(
                                                    bold_txt(
                                                        13.5,
                                                        theme.ink,
                                                        sanitize_ui_text(&q.item, 120, false),
                                                    )
                                                    .overflow_hidden()
                                                    .whitespace_nowrap(),
                                                )
                                                .when(q.stack, |r| {
                                                    r.child(
                                                        mono_txt(10.0, theme.sub, "Stack")
                                                            .px(px(5.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(theme.seg),
                                                    )
                                                }),
                                        )
                                        .when_some(q.item_id, |c, id| {
                                            let tag = if q.last_sale { "last sale" } else { "median" };
                                            c.child(mono_txt(10.5, theme.faint, format!("#{id} · {tag}")))
                                        }),
                                )
                                .child(
                                    vstack(2.0)
                                        .flex_shrink_0()
                                        .items_end()
                                        .child(
                                            mono_txt(13.0, if q.price.is_some() { theme.gold } else { theme.sub }, price_txt)
                                                .font_weight(FontWeight::BOLD),
                                        )
                                        .child(mono_txt(
                                            11.0,
                                            if has_stock { theme.ok } else { theme.faint },
                                            format!("{stock_txt}  ↗"),
                                        )),
                                )
                        })),
                )
                .when(sr.truncated, |col| {
                    col.child(
                        hbetween(8.0)
                            .pt(px(6.0))
                            .child(txt(11.5, theme.faint, format!("Showing top {} matches.", sr.items.len())))
                            .child(
                                bold_txt(11.5, theme.ice_hi, "All results on FFXIAH ↗")
                                    .id("ah-modal-full-search")
                                    .cursor_pointer()
                                    .on_click(move |_, _, cx| open_url_in_browser(&url_trunc, cx)),
                            ),
                    )
                })
                .into_any_element(),
            Ok(_) => txt(13.0, theme.sub, "No matching FFXIAH items found.").py(px(22.0)).into_any_element(),
            Err(err) => hbetween(10.0)
                .p(px(14.0))
                .rounded(px(9.0))
                .border_1()
                .border_color(theme.warn.opacity(0.45))
                .bg(theme.warn.opacity(0.08))
                .child(
                    txt(
                        12.5,
                        theme.warn,
                        redact_sensitive_text(&sanitize_ui_text(err, 240, false), snap),
                    )
                    .flex_1(),
                )
                .child(
                    bold_txt(12.0, theme.ice_hi, "Open FFXIAH ↗")
                        .id("ah-modal-fallback-link")
                        .flex_shrink_0()
                        .cursor_pointer()
                        .on_click(move |_, _, cx| open_url_in_browser(&url_err, cx)),
                )
                .into_any_element(),
        }
    } else {
        txt(12.5, theme.sub, "Enter an item name or ID above and press Enter.").py(px(18.0)).into_any_element()
    };

    modal_shell(
        "ah-modal",
        580.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.ah_modal_open = false;
            this.look_focused = false;
            cx.notify();
        }),
        vstack(14.0)
            .max_h(px(620.0))
            .child(
                hbetween(10.0)
                    .child(
                        hstack(10.0)
                            .child(bold_txt(16.0, theme.ink, "FFXIAH Lookup"))
                            .child(
                                bold_txt(11.5, theme.ink2, format!("{server} ↻"))
                                    .id("ah-modal-world")
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded(px(999.0))
                                    .border_1()
                                    .border_color(theme.line)
                                    .bg(theme.field)
                                    .hover(|s| s.border_color(theme.ice).text_color(theme.ice_hi))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::CycleAhServer, cx);
                                        let q = this.look_query.trim().to_string();
                                        if !q.is_empty() {
                                            let st = this.ah_stack;
                                            this.dispatch(EngineAction::LookupMarketQuote { query: q, stack: st }, cx);
                                        }
                                    })),
                            ),
                    )
                    .child(
                        hstack(8.0)
                            .child(
                                hstack(2.0)
                                    .p(px(2.0))
                                    .rounded(px(7.0))
                                    .bg(theme.seg)
                                    .border_1()
                                    .border_color(theme.hairline)
                                    .child(mode_btn("ah-mode-single", "Single", false, cx))
                                    .child(mode_btn("ah-mode-stack", "Stack", true, cx)),
                            )
                            .child(icon_btn(
                                "ah-modal-close",
                                "icons/win-close.svg",
                                (12.0, 12.0),
                                (28.0, 28.0),
                                theme.sub,
                                theme,
                                cx.listener(|this, _, _, cx| {
                                    this.ah_modal_open = false;
                                    this.look_focused = false;
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .child(
                hstack(8.0)
                    .id("ah-modal-input")
                    .h(px(38.0))
                    .px(px(12.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(if focused { theme.ice } else { theme.line })
                    .bg(theme.field)
                    .cursor_text()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.look_scope = 1;
                        this.look_focused = true;
                        cx.notify();
                    }))
                    .child(icon("icons/search.svg", 14.0, 14.0, if focused { theme.ice } else { theme.sub }))
                    .child(
                        txt(
                            13.0,
                            if query.is_empty() { theme.sub } else { theme.ink },
                            if query.is_empty() {
                                if focused { "|".into() } else { "Refine item name or ID…".into() }
                            } else if focused {
                                format!("{query}|")
                            } else {
                                query.to_string()
                            },
                        )
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap(),
                    )
                    .child(
                        bold_txt(11.5, theme.ice_hi, "Search")
                            .id("ah-modal-search-btn")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(theme.ice.opacity(0.45))
                            .bg(theme.badge)
                            .hover(|s| s.border_color(theme.ice))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.look_scope = 1;
                                this.submit_lookbar_search(cx);
                            })),
                    ),
            )
            .child(body_el)
            .child(
                hbetween(8.0)
                    .pt(px(8.0))
                    .border_t_1()
                    .border_color(theme.hairline)
                    .child(
                        bold_txt(12.0, theme.ice, "Open FFXIAH in browser ↗")
                            .id("ah-modal-open-web")
                            .hover(|s| s.text_color(theme.ice_hi))
                            .cursor_pointer()
                            .on_click(move |_, _, cx| open_url_in_browser(&search_url, cx)),
                    )
                    .child(action_btn("ah-modal-done", "Close", false, theme, cx.listener(|this, _, _, cx| {
                        this.ah_modal_open = false;
                        this.look_focused = false;
                        cx.notify();
                    }))),
            ),
    )
}

fn render_close_confirm_modal(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let running = snap.running_count;
    let verifying = snap.update_job.as_ref().is_some_and(|j| j.active);
    let installing = snap.install_job.as_ref().is_some_and(|j| j.active);
    let tool_or_prereq = snap.prereq_job.as_ref().is_some_and(|j| j.active)
        || snap.tool_install_job.as_ref().is_some_and(|j| j.active);
    let body = if running > 0 && (verifying || installing || tool_or_prereq) {
        format!("{running} FFXI session(s) are running and a background download or setup task is still in progress. Choose whether to close games or keep the launcher open.")
    } else if running > 0 {
        format!("{running} FFXI session(s) are currently running. Closing now leaves games unmanaged, or you can shut them down cleanly first.")
    } else if installing {
        "An official FFXI download or setup task is in progress. Downloads resume automatically if you close now.".into()
    } else if tool_or_prereq {
        "A prerequisite or launch-tool setup task is currently running. Wait for it to finish or cancel before closing.".into()
    } else {
        "File verification is currently in progress. Wait for it to finish or cancel before closing.".into()
    };

    modal_shell(
        "close-confirm",
        450.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.close_confirm_open = false;
            cx.notify();
        }),
        vstack(18.0)
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(14.0))
                    .child(
                        div()
                            .w(px(36.0))
                            .h(px(36.0))
                            .flex_shrink_0()
                            .rounded(px(18.0))
                            .border_1()
                            .border_color(theme.danger.opacity(0.45))
                            .bg(theme.danger.opacity(0.12))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("icons/alert.svg", 17.0, 17.0, theme.danger)),
                    )
                    .child(
                        vstack(4.0)
                            .flex_1()
                            .child(bold_txt(16.0, theme.ink, "Close the launcher?"))
                            .child(txt(13.0, theme.sub, body)),
                    ),
            )
            .child(
                hstack(8.0)
                    .justify_end()
                    .child(action_btn("close-keep-open", "Keep launcher open", false, theme, cx.listener(|this, _, _, cx| {
                        this.close_confirm_open = false;
                        cx.notify();
                    })))
                    .when(running > 0, |el| {
                        el.child(action_btn("close-games-quit", "Close games & quit", false, theme, cx.listener(|this, _, _, cx| {
                            this.force_quit = true;
                            windows_desktop::clear_tray();
                            this.dispatch(EngineAction::ShutdownRunning, cx);
                            this.engine.shutdown_idle_hosts();
                            cx.quit();
                        })))
                    })
                    .child(danger_btn("close-now-btn", "Close now", theme, cx.listener(|this, _, _, cx| {
                        this.force_quit = true;
                        windows_desktop::clear_tray();
                        this.engine.shutdown_idle_hosts();
                        cx.quit();
                    }))),
            ),
    )
}

fn render_delete_confirm_modal(
    acc: &crystal_core::AccountView,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let idx = acc.index;
    modal_shell(
        "delete-confirm",
        430.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.delete_confirm_idx = None;
            cx.notify();
        }),
        vstack(18.0)
            .child(
                vstack(6.0)
                    .child(bold_txt(16.5, theme.ink, format!("Delete {}?", acc.display_name)))
                    .child(txt(
                        13.0,
                        theme.sub,
                        "This removes its saved sign-in details and launcher choices. Game files and account data folders are kept.",
                    )),
            )
            .child(
                hstack(8.0)
                    .justify_end()
                    .child(action_btn("delete-acc-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                        this.delete_confirm_idx = None;
                        cx.notify();
                    })))
                    .child(danger_btn("delete-acc-confirm", "Delete account", theme, cx.listener(move |this, _, _, cx| {
                        this.delete_confirm_idx = None;
                        this.dispatch(EngineAction::RemoveAccount(idx), cx);
                        this.close_sheet(cx);
                    }))),
            ),
    )
}

fn render_portrait_picker_modal(
    acc: &crystal_core::AccountView,
    pol_sheets: &[String],
    pol_portraits: &PolPortraitSource,
    tab: u8,
    page: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let idx = acc.index;
    let current = acc.portrait.as_deref();
    let has_pol = !pol_sheets.is_empty();
    let active_tab = if has_pol { tab } else { 1 };
    const SHEETS_PER_PAGE: usize = 4;
    let total_pages = pol_sheets.len().div_ceil(SHEETS_PER_PAGE).max(1);
    let clamped_page = page.min(total_pages - 1);

    let tile = |id: SharedString, active: bool| {
        vstack(5.0)
            .id(id)
            .w(px(72.0))
            .py(px(8.0))
            .rounded(px(9.0))
            .border_1()
            .border_color(if active { theme.ice } else { theme.hairline })
            .bg(if active { theme.fill2 } else { theme.fill })
            .hover(|s| s.bg(theme.fill2))
            .cursor_pointer()
            .items_center()
    };

    modal_shell(
        "portrait-picker",
        560.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.portrait_picker_idx = None;
            cx.notify();
        }),
        vstack(14.0)
            .child(
                hbetween(8.0)
                    .child(
                        vstack(2.0)
                            .child(bold_txt(17.0, theme.ink, "Account portrait"))
                            .child(txt(12.5, theme.sub, acc.display_name.clone())),
                    )
                    .child(
                        hstack(8.0)
                            .when(current.is_some(), |r| {
                                r.child(action_btn("portrait-clear-btn", "Clear", false, theme, cx.listener(move |this, _, _, cx| {
                                    this.portrait_picker_idx = None;
                                    this.dispatch(EngineAction::SetAccountPortrait { idx, portrait: None }, cx);
                                })))
                            })
                            .child(icon_btn(
                                "portrait-picker-x",
                                "icons/win-close.svg",
                                (12.0, 12.0),
                                (28.0, 28.0),
                                theme.sub,
                                theme,
                                cx.listener(|this, _, _, cx| {
                                    this.portrait_picker_idx = None;
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .when(has_pol, |el| {
                let tab_btn = |id: &'static str, label: &'static str, t: u8, cx: &mut Context<CrystalApp>| {
                    let on = active_tab == t;
                    bold_txt(12.5, if on { theme.ink } else { theme.sub }, label)
                        .id(id)
                        .px(px(12.0))
                        .py(px(5.0))
                        .rounded(px(7.0))
                        .bg(if on { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                        .hover(|s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.portrait_picker_tab = t;
                            cx.notify();
                        }))
                };
                el.child(
                    hbetween(10.0)
                        .child(
                            hstack(4.0)
                                .p(px(3.0))
                                .rounded(px(9.0))
                                .border_1()
                                .border_color(theme.hairline)
                                .bg(theme.field)
                                .child(tab_btn("portrait-tab-pol", "PlayOnline", 0, cx))
                                .child(tab_btn("portrait-tab-job", "Job emblems", 1, cx)),
                        )
                        .when(active_tab == 0, |r| {
                            r.child(mono_txt(11.5, theme.faint, format!("Page {} / {}", clamped_page + 1, total_pages)))
                        }),
                )
            })
            .child(if active_tab == 0 && has_pol {
                let slice_start = clamped_page * SHEETS_PER_PAGE;
                let page_sheets = &pol_sheets[slice_start..(slice_start + SHEETS_PER_PAGE).min(pol_sheets.len())];
                let mut entries: Vec<(String, u8)> = Vec::new();
                for sheet in page_sheets {
                    for slot in pol_portraits.non_empty_slots(sheet) {
                        entries.push((sheet.clone(), slot));
                    }
                }
                div()
                    .id("portrait-pol-grid")
                    .flex()
                    .flex_wrap()
                    .gap(px(8.0))
                    .max_h(px(360.0))
                    .overflow_y_scroll()
                    .children(entries.into_iter().map(|(sheet, slot)| {
                        let code = format!("pol:{sheet}:{slot}");
                        let active = current == Some(code.as_str());
                        let asset_path = SharedString::from(format!("pol-portrait/{sheet}/{slot}"));
                        div()
                            .id(SharedString::from(format!("portrait-pol-{sheet}-{slot}")))
                            .w(px(56.0))
                            .h(px(82.0))
                            .p(px(2.0))
                            .rounded(px(7.0))
                            .border_1()
                            .border_color(if active { theme.ice } else { theme.hairline })
                            .bg(if active { theme.ice.opacity(0.22) } else { theme.fill })
                            .hover(|s| s.border_color(theme.ice))
                            .cursor_pointer()
                            .overflow_hidden()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.portrait_picker_idx = None;
                                this.dispatch(
                                    EngineAction::SetAccountPortrait { idx, portrait: Some(code.clone()) },
                                    cx,
                                );
                            }))
                            .child(
                                img(asset_path)
                                    .w_full()
                                    .h_full()
                                    .rounded(px(5.0))
                                    .object_fit(ObjectFit::Cover),
                            )
                    }))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(8.0))
                    .child(
                        tile("portrait-opt-none".into(), current.is_none())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.portrait_picker_idx = None;
                                this.dispatch(EngineAction::SetAccountPortrait { idx, portrait: None }, cx);
                            }))
                            .child(
                                div()
                                    .w(px(34.0))
                                    .h(px(34.0))
                                    .rounded(px(17.0))
                                    .border_1()
                                    .border_color(theme.line)
                                    .bg(theme.field)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(icon("icons/minus.svg", 14.0, 14.0, theme.faint)),
                            )
                            .child(txt(10.5, theme.sub, "None")),
                    )
                    .children(PORTRAIT_EMBLEMS.iter().map(|&(code, title, _)| {
                        let active = current.is_some_and(|c| c.eq_ignore_ascii_case(code));
                        let code_str = code.to_string();
                        tile(SharedString::from(format!("portrait-opt-{code}")), active)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.portrait_picker_idx = None;
                                this.dispatch(
                                    EngineAction::SetAccountPortrait { idx, portrait: Some(code_str.clone()) },
                                    cx,
                                );
                            }))
                            .child(portrait_badge(code, 34.0, theme))
                            .child(txt(
                                10.0,
                                if active { theme.ice_hi } else { theme.sub },
                                title.split_whitespace().next().unwrap_or(code),
                            ))
                    }))
                    .into_any_element()
            })
            .child(
                hbetween(8.0)
                    .child(if active_tab == 0 && has_pol {
                        let has_prev = clamped_page > 0;
                        let has_next = clamped_page + 1 < total_pages;
                        hstack(8.0)
                            .child(
                                action_btn("portrait-page-prev", "← Previous", false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_prev {
                                        this.portrait_picker_page = clamped_page - 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_prev, |b| b.opacity(0.42)),
                            )
                            .child(
                                action_btn("portrait-page-next", "Next →", false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_next {
                                        this.portrait_picker_page = clamped_page + 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_next, |b| b.opacity(0.42)),
                            )
                            .into_any_element()
                    } else {
                        txt(11.5, theme.faint, "Displayed beside this account in the rail, sheet & friends.").into_any_element()
                    })
                    .child(action_btn("portrait-picker-done", "Close", true, theme, cx.listener(|this, _, _, cx| {
                        this.portrait_picker_idx = None;
                        cx.notify();
                    }))),
            ),
    )
}

fn url_encode(raw: &str) -> String {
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

fn validate_safe_browser_url(raw_url: &str) -> Option<&str> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return None;
    }
    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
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
        const SW_SHOWNORMAL: i32 = 1;
        let op: [u16; 5] = [b'o' as u16, b'p' as u16, b'e' as u16, b'n' as u16, 0];
        let mut wide: Vec<u16> = clean.encode_utf16().collect();
        wide.push(0);
        // SAFETY: `op` and `wide` are NUL-terminated UTF-16 buffers valid for this synchronous
        // ShellExecuteW call; zero `cmd.exe` shell metacharacter interpretation occurs.
        unsafe {
            let _ = ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                wide.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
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

fn parse_data_dir() -> PathBuf {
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

fn collect_platform_monitors(cx: &App) -> Vec<MonitorInfo> {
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
                    format!("Display {} (Primary)", index + 1)
                } else {
                    format!("Display {}", index + 1)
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

fn discover_host_exe(data_dir: &std::path::Path) -> PathBuf {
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

fn load_window_icon(assets: &CrystalAssets) -> Option<std::sync::Arc<image::RgbaImage>> {
    let bytes = AssetSource::load(assets, "crystal.png").ok()??;
    let img = image::load_from_memory_with_format(bytes.as_ref(), image::ImageFormat::Png).ok()?;
    Some(std::sync::Arc::new(img.into_rgba8()))
}

fn compute_initial_window_dims(avail_w: f32, avail_h: f32) -> ((f32, f32), (f32, f32)) {
    let safe_w = (avail_w - 32.0).max(640.0);
    let safe_h = (avail_h - 48.0).max(480.0);
    let min_w = 900.0_f32.min(safe_w);
    let min_h = 650.0_f32.min(safe_h);
    let init_w = 1440.0_f32.min(safe_w).max(min_w);
    let init_h = 900.0_f32.min(safe_h).max(min_h);
    ((init_w, init_h), (min_w, min_h))
}

fn main() {
    if let Some(code) = run_apply_helper_if_requested() {
        std::process::exit(code);
    }
    let data_dir = parse_data_dir();
    let assets = CrystalAssets::discover();
    let window_icon = load_window_icon(&assets);
    let pol_portraits = assets.pol_portraits();
    let fonts = assets.load_bundled_fonts();

    gpui_kit::application().with_assets(assets).run(move |cx| {
        gpui_kit::init(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                windows_desktop::clear_tray();
                cx.quit();
            }
        })
        .detach();
        if !fonts.is_empty() {
            let _ = cx.text_system().add_fonts(fonts);
        }

        let discovered = discover_monitors();
        let (avail_w, avail_h) = discovered
            .iter()
            .find(|m| m.primary)
            .or_else(|| discovered.first())
            .map(|m| (m.width.max(640) as f32, m.height.max(480) as f32))
            .or_else(|| {
                cx.displays().into_iter().next().map(|d| {
                    let b = d.visible_bounds();
                    (
                        f32::from(b.size.width).max(640.0),
                        f32::from(b.size.height).max(480.0),
                    )
                })
            })
            .unwrap_or((1920.0, 1080.0));
        let ((init_w, init_h), (min_w, min_h)) = compute_initial_window_dims(avail_w, avail_h);
        let bounds = Bounds::centered(None, size(px(init_w), px(init_h)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: None,
            window_decorations: Some(WindowDecorations::Client),
            window_min_size: Some(size(px(min_w), px(min_h))),
            app_id: Some("crystal-launcher".to_string()),
            icon: window_icon.clone(),
            ..Default::default()
        };

        let start_in_background = std::env::args().any(|a| a == "--background");
        let portraits = pol_portraits.clone();
        gpui_kit::open_window(options, cx, move |window, cx| {
            window.set_window_title("Crystal Launcher");
            if start_in_background {
                let win_handle = window.window_handle();
                cx.spawn(async move |cx| {
                    cx.background_executor()
                        .timer(Duration::from_millis(80))
                        .await;
                    if !windows_desktop::close_to_tray() {
                        let _ = cx.update_window(win_handle, |_, window, _| {
                            window.minimize_window();
                        });
                    }
                })
                .detach();
            }
            let dir = data_dir.clone();
            let pp = portraits.clone();
            cx.new(|cx| CrystalApp::new(dir, pp, window, cx))
        })
        .expect("failed to open Crystal Launcher window");
    });
}

#[derive(Debug, Clone, Copy)]
struct PollCadenceInputs {
    hotkey_capturing: bool,
    controller_bench: bool,
    working_anim: bool,
    active_pad_hotkeys_running: bool,
    window_active: bool,
    hidden_or_min: bool,
}

fn choose_poll_interval_ms(input: PollCadenceInputs) -> u64 {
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

fn current_clock_key() -> (u8, u8, u8) {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    clock_key_from_unix_secs(unix_secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PadNavEvent {
    PrevPage,
    NextPage,
    PrevAccount,
    NextAccount,
    TogglePick,
    PrimaryAction,
}

fn controller_nav_edge(prev_mask: u32, curr_mask: u32) -> Option<PadNavEvent> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn controller_nav_triggers_only_on_rising_edge() {
        assert_eq!(controller_nav_edge(0, PAD_RB), Some(PadNavEvent::NextPage));
        assert_eq!(controller_nav_edge(PAD_RB, PAD_RB), None);
        assert_eq!(controller_nav_edge(PAD_RB, 0), None);
        assert_eq!(controller_nav_edge(0, PAD_DPAD_DOWN), Some(PadNavEvent::NextAccount));
        assert_eq!(controller_nav_edge(0, PAD_A), Some(PadNavEvent::PrimaryAction));
        assert_eq!(Page::Home.step(1), Page::Friends);
        assert_eq!(Page::Home.step(-1), Page::Settings);
    }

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
            choose_poll_interval_ms(PollCadenceInputs { window_active: true, ..base }),
            50
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs { hidden_or_min: true, ..base }),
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
            choose_poll_interval_ms(PollCadenceInputs { hotkey_capturing: true, ..base }),
            16
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs { controller_bench: true, ..base }),
            16
        );
        assert_eq!(
            choose_poll_interval_ms(PollCadenceInputs { working_anim: true, ..base }),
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
        assert_eq!(validate_safe_browser_url("file:///C:/Windows/System32/calc.exe"), None);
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
    fn initial_window_dims_clamp_cleanly_on_small_or_hidpi_displays() {
        let ((w, h), (mw, mh)) = compute_initial_window_dims(2560.0, 1440.0);
        assert_eq!((w, h), (1440.0, 900.0));
        assert_eq!((mw, mh), (900.0, 650.0));

        // 1920x1080 at 150% fractional Wayland scaling = 1280x720 logical
        let ((w2, h2), (mw2, mh2)) = compute_initial_window_dims(1280.0, 720.0);
        assert_eq!((w2, h2), (1248.0, 672.0));
        assert_eq!((mw2, mh2), (900.0, 650.0));
    }
}
