#![cfg_attr(
    all(windows, not(debug_assertions), not(test)),
    windows_subsystem = "windows"
)]

mod assets;
mod controller_bench;
mod controller_rig;
mod downloads_page;
mod features_page;
mod friends_page;
mod input;
mod input_pointer;
mod modals;
mod modals_lookup;
mod pages;
mod poll_loop;
mod rail;
mod runtime;
mod sanitize;
mod settings_page;
mod sheet;
mod sky;
mod system_pane;
mod system_tools;
mod theme;
mod top_bar;
mod widgets;

pub use runtime::{open_folder_in_system, open_url_in_browser};
pub(crate) use runtime::url_encode;

use assets::{CrystalAssets, PolPortraitSource};
use crystal_core::discovery::discover_monitors;
use crystal_core::{
    ffxi_slot_label, format_ffxi_code_for_family, i18n_fmt as fmt, is_japanese,
    pad_mask_to_ffxi_code, run_apply_helper_if_requested, t, windows_desktop, Engine,
    EngineAction, GamepadSnapshot, LogEntry, PrereqComponent,
};
use crystal_ipc::{GraphicsWrapper, LogLevel};
use features_page::{AddonsUiState, CanvasDrag, CaptureTarget, FeaturesTab};
use friends_page::FriendsUiState;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use modals::{
    render_ah_lookup_modal, render_close_confirm_modal, render_connection_activity_modal,
    render_delete_confirm_modal, render_portrait_picker_modal,
};
use pages::{render_home_page, render_subpage, HomeUiState, SubpageState};
use poll_loop::spawn_poll_task;
use rail::{render_account_rail, resolve_active_otp_account, sync_otp_draft, RailUiState};
use runtime::{
    collect_platform_monitors, compute_initial_window_dims, current_clock_key, discover_host_exe,
    load_window_icon, parse_data_dir,
};
use settings_page::{ControllerFamily, PadBenchState, SettingsDropdown, SettingsTab};
use sheet::{render_account_sheet, AccountSheetDraft};
use sky::render_sky_backdrop;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use theme::SkylineTheme;
use top_bar::{render_linux_csd_resize_grips, TopBarLayout};
use widgets::spawn_path_picker;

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

    pub(crate) fn step(self, delta: isize) -> Self {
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
    pub(crate) engine: Engine,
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
    pub addons_ui: AddonsUiState,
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
    pub otp_target_account_id: Option<String>,
    pub force_quit: bool,
    pub ui_logs: Vec<LogEntry>,
    pub(crate) install_dir_probe_cache: Option<(String, String, Instant, bool, bool)>,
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


        let _poll_task = spawn_poll_task(cx);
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
            addons_ui: AddonsUiState::default(),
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
            otp_target_account_id: None,
            force_quit: false,
            ui_logs: Vec::new(),
            install_dir_probe_cache: None,
            _poll_task,
        }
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
                t("That button cannot be bound in FFXI — pick another button").into();
            cx.notify();
            return true;
        };
        self.pad_bench.remap_slot = None;
        let idx = self.engine.snapshot().selected_account;
        let is_ps = self.pad_bench.family == ControllerFamily::DualSense;
        let (btn_lbl, _) = format_ffxi_code_for_family(code, is_ps);
        self.pad_bench.last_event = fmt::mapped_button(ffxi_slot_label(slot), btn_lbl);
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
        self.rail_menu = RailMenu::None;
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
        self.addons_ui.clear_transient();
        self.friends_ui.close_popovers();
        self.friends_ui.clear_confirmations();
        self.friends_ui.active_input = None;
        if !self.sheet_open {
            self.sheet_draft.scrub();
        }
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

    /// Single funnel from any UI interaction into the UI-agnostic `Engine`.
    pub fn dispatch(&mut self, action: EngineAction, cx: &mut Context<Self>) {
        let refreshed_monitors = matches!(action, EngineAction::RefreshMonitors);
        let toggled_privacy = matches!(action, EngineAction::TogglePrivacy);
        let refreshed_installs = matches!(
            action,
            EngineAction::DiscoverInstalls | EngineAction::SetCustomGameDir(_)
        );
        self.engine.dispatch(action);
        if toggled_privacy {
            self.companion_arg_edit = None;
        }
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
}

impl Render for CrystalApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.window_active = window.is_window_active();
        self.pending_redraw = false;
        if !self.focus_handle.is_focused(window) {
            self.focus_handle.focus(window, cx);
        }

        let snap = self.engine.snapshot();
        let active_otp_id =
            resolve_active_otp_account(&snap.accounts, snap.selected_account).map(|(_, id)| id);
        sync_otp_draft(
            &mut self.otp_draft,
            &mut self.otp_target_account_id,
            active_otp_id,
        );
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
            .when(is_japanese(), |mut el| {
                el.text_style().font_fallbacks = Some(japanese_font_fallbacks());
                el
            })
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
                        TopBarLayout {
                            window_width,
                            small,
                            on_home,
                            show_csd_controls,
                            can_minimize,
                            can_maximize,
                        },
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
                                companion_arg_edit: self.companion_arg_edit.as_ref(),
                                log_filter: self.log_filter,
                                downloads_troubleshoot: self.downloads_troubleshoot,
                                hotkey_capture: self.hotkey_capture.as_ref(),
                                pad_capture_peak: self.pad_capture_peak,
                                canvas_drag: self.canvas_drag.as_ref(),
                                monitor_menu_open: self.monitor_menu_open,
                                confirm_reset_windows: self.confirm_reset_windows,
                                backup_confirm_id: self.backup_confirm_id.as_deref(),
                                addons_ui: &self.addons_ui,
                                friends_ui: &self.friends_ui,
                                live_gamepad: self.live_gamepad,
                                pad_bench: &self.pad_bench,
                                primary_dirs_installed,
                                ui_logs: &self.ui_logs,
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


fn japanese_font_fallbacks() -> FontFallbacks {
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

fn main() {
    if let Some(code) = run_apply_helper_if_requested() {
        std::process::exit(code);
    }
    let data_dir = parse_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let Some(single_instance_guard) = windows_desktop::try_acquire_single_instance(&data_dir)
    else {
        return;
    };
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
    drop(single_instance_guard);
}
