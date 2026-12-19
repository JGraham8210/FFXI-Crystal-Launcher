mod home;
pub use home::{render_home_page, HomeUiState};

use crate::downloads_page::render_downloads_page;
use crate::features_page::{
    render_features_page, AddonsUiState, CanvasDrag, CaptureTarget, FeaturesTab, FeaturesUiState,
};
use crate::friends_page::{render_friends_page, FriendsUiState};
use crate::settings_page::{
    render_settings_page, ControllerFamily, PadBenchState, SettingsDropdown, SettingsTab,
    SettingsUiState,
};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, hbetween, hstack, redact_sensitive_text, sanitize_ui_text, txt, vstack,
};
use crate::{CrystalApp, LogFilter, Page};
use crystal_core::{
    i18n_fmt as fmt, t, AppSnapshot, EngineAction, GamepadSnapshot, LogEntry, PrereqComponent,
};
use crystal_ipc::{GraphicsWrapper, LogLevel};
use gpui_kit::*;

/// Transient UI-only subpage view state (borrows from `CrystalApp` — zero per-frame heap clones).
pub struct SubpageState<'a> {
    pub page: Page,
    pub features_tab: FeaturesTab,
    pub settings_tab: SettingsTab,
    pub settings_dropdown: Option<SettingsDropdown>,
    pub settings_scope_global: bool,
    pub settings_copy_menu_open: bool,
    pub prereq_confirm: Option<PrereqComponent>,
    pub confirm_remove_wrapper: Option<GraphicsWrapper>,
    pub companion_arg_edit: Option<&'a (std::path::PathBuf, String)>,
    pub log_filter: LogFilter,
    pub downloads_troubleshoot: bool,
    pub hotkey_capture: Option<&'a CaptureTarget>,
    pub pad_capture_peak: u32,
    pub canvas_drag: Option<&'a CanvasDrag>,
    pub monitor_menu_open: bool,
    pub confirm_reset_windows: bool,
    pub backup_confirm_id: Option<&'a str>,
    pub addons_ui: &'a AddonsUiState,
    pub friends_ui: &'a FriendsUiState,
    pub live_gamepad: GamepadSnapshot,
    pub pad_bench: &'a PadBenchState,
    pub primary_dirs_installed: (bool, bool),
    pub ui_logs: &'a [LogEntry],
    pub window_width: f32,
}

pub fn render_subpage(
    snap: &AppSnapshot,
    ui: SubpageState<'_>,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> AnyElement {
    let page_x = if small { px(32.0) } else { px(40.0) };
    match ui.page {
        Page::Home => div().into_any_element(),
        Page::Friends => render_friends_page(snap, ui.friends_ui, theme, page_x, cx).into_any_element(),
        Page::Downloads => render_downloads_page(
            snap,
            ui.downloads_troubleshoot,
            ui.primary_dirs_installed,
            theme,
            page_x,
            small,
            cx,
        )
        .into_any_element(),
        Page::Features => render_features_page(
            snap,
            FeaturesUiState {
                active_tab: ui.features_tab,
                hotkey_capture: ui.hotkey_capture,
                pad_capture_peak: ui.pad_capture_peak,
                is_playstation: ui.live_gamepad.is_playstation
                    || ui.pad_bench.family == ControllerFamily::DualSense,
                canvas_drag: ui.canvas_drag,
                monitor_menu_open: ui.monitor_menu_open,
                confirm_reset_windows: ui.confirm_reset_windows,
                backup_confirm_id: ui.backup_confirm_id,
                addons_ui: ui.addons_ui,
                small,
                window_width: ui.window_width,
            },
            theme,
            page_x,
            cx,
        )
        .into_any_element(),
        Page::Logs => render_logs_page(snap, ui.log_filter, ui.ui_logs, theme, page_x, cx).into_any_element(),
        Page::Settings => render_settings_page(
            snap,
            SettingsUiState {
                active_tab: ui.settings_tab,
                open_dropdown: ui.settings_dropdown,
                scope_global: ui.settings_scope_global,
                copy_menu_open: ui.settings_copy_menu_open,
                prereq_confirm: ui.prereq_confirm,
                confirm_remove_wrapper: ui.confirm_remove_wrapper,
                companion_arg_edit: ui.companion_arg_edit,
                live_gamepad: ui.live_gamepad,
                pad_bench: ui.pad_bench,
                window_width: ui.window_width,
            },
            theme,
            page_x,
            cx,
        )
        .into_any_element(),
    }
}

/// Top-level Logs console with level filters, log folder shortcut, and sanitized export.
fn render_logs_page(
    snap: &AppSnapshot,
    filter: LogFilter,
    ui_logs: &[LogEntry],
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let filter_pills = [
        (LogFilter::All, "All", t("All")),
        (LogFilter::Errors, "Errors", t("Errors")),
        (LogFilter::Warnings, "Warnings", t("Warnings")),
        (LogFilter::Info, "Info", t("Info")),
    ];
    let matches_filter = |e: &&LogEntry| match filter {
        LogFilter::All => true,
        LogFilter::Errors => e.level == LogLevel::Error,
        LogFilter::Warnings => matches!(e.level, LogLevel::Warn | LogLevel::Error),
        LogFilter::Info => e.level == LogLevel::Info,
    };
    let mut visible: Vec<&LogEntry> = ui_logs.iter().rev().filter(matches_filter).collect();
    visible.extend(snap.logs.iter().rev().filter(matches_filter));

    vstack(16.0)
        .flex_1()
        .min_h_0()
        .px(page_x)
        .py(px(28.0))
        .child(
            hbetween(12.0)
                .items_end()
                .pb(px(14.0))
                .border_b_1()
                .border_color(theme.hairline)
                .child(
                    vstack(4.0)
                        .child(bold_txt(24.0, theme.ink, t("Logs")))
                        .child(txt(13.0, theme.sub, fmt::live_entries_captured(visible.len()))),
                )
                .child(
                    hstack(8.0)
                        .child(action_btn("logs-open-folder-btn", t("Open logs folder"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::OpenLogsFolder, cx))))
                        .child(action_btn("export-logs-btn", t("Export sanitized logs"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ExportLogs, cx)))),
                ),
        )
        .child(
            hstack(6.0).children(filter_pills.into_iter().map(|(f, id_key, label)| {
                let active = filter == f;
                bold_txt(12.0, if active { theme.ice_hi } else { theme.sub }, label)
                    .id(SharedString::from(format!("log-filter-{id_key}")))
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(7.0))
                    .border_1()
                    .border_color(if active { theme.ice } else { theme.hairline })
                    .bg(if active { theme.fill2 } else { theme.fill })
                    .hover(|s| s.text_color(theme.ink))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.log_filter = f;
                        cx.notify();
                    }))
            })),
        )
        .child(
            vstack(4.0)
                .id("logs-stream-scroll")
                .flex_1()
                .overflow_y_scroll()
                .rounded(px(10.0))
                .border_1()
                .border_color(theme.hairline)
                .bg(theme.field)
                .p(px(14.0))
                .font_family(SkylineTheme::FONT_MONO)
                .text_size(px(12.0))
                .children(visible.into_iter().map(|e| {
                    let lvl_color = match e.level {
                        LogLevel::Error => theme.danger,
                        LogLevel::Warn => theme.warn,
                        LogLevel::Info => theme.ok,
                        LogLevel::Debug | LogLevel::Trace => theme.faint,
                    };
                    div()
                        .w_full()
                        .flex()
                        .items_start()
                        .gap(px(10.0))
                        .child(div().w(px(88.0)).flex_shrink_0().whitespace_nowrap().text_color(theme.faint).child(sanitize_ui_text(&e.timestamp, 24, false)))
                        .child(div().w(px(128.0)).flex_shrink_0().whitespace_nowrap().overflow_hidden().text_color(lvl_color).child(sanitize_ui_text(&e.target, 32, false)))
                        .child(div().flex_1().min_w_0().text_color(theme.ink2).child(redact_sensitive_text(&e.message, snap)))
                })),
        )
}

