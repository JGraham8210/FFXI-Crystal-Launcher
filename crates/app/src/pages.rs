use crate::features_page::{
    render_features_page, CanvasDrag, CaptureTarget, FeaturesTab, FeaturesUiState,
};
use crate::friends_page::{render_friends_page, FriendsUiState};
use crate::settings_page::{
    render_settings_page, PadBenchState, SettingsDropdown, SettingsTab, SettingsUiState,
};
use crate::sky::render_sky_hero;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, hbetween, hstack, icon, mono_txt, progress_bar,
    redact_sensitive_text, redact_user_path, sanitize_ui_text, spawn_path_picker, txt, vstack,
};
use crate::{open_folder_in_system, open_url_in_browser, CrystalApp, LogFilter, Page};
use crystal_core::{
    format_bytes, official_download_page_url, AppSnapshot, EngineAction, GamepadSnapshot,
    InstallStage, InstallUpdateStatus, LogEntry, NewsFilter, NewsKind, PrereqComponent,
    ReleaseUpdateState, FFXIAH_SERVERS,
};
use crystal_ipc::{GraphicsWrapper, LogLevel, Region};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Transient UI-only Home LookBar state passed into `render_home_page`.
pub struct HomeUiState<'a> {
    pub look_scope: usize,
    pub look_query: &'a str,
    pub look_focused: bool,
    pub ah_menu_open: bool,
    pub window_width: f32,
}

/// HomePage: SkyHero over SkyBackdrop, toggleable LookBar ([BG Wiki | FFXIAH]), and live PlayOnline News.
/// Pure function of `&AppSnapshot`.
pub fn render_home_page(
    snap: &AppSnapshot,
    ui: HomeUiState<'_>,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let HomeUiState {
        look_scope,
        look_query,
        look_focused,
        ah_menu_open,
        window_width,
    } = ui;
    let page_x = if small { px(32.0) } else { px(40.0) };
    let hero_top = if small { px(32.0) } else { px(48.0) };

    let ink_for_kind = |kind: NewsKind| -> Hsla {
        match kind {
            NewsKind::Update => theme.ice_hi,
            NewsKind::Event => theme.gold,
            NewsKind::Maintenance => theme.warn,
            NewsKind::Topic => theme.ok,
        }
    };

    let primary_install = snap
        .installations
        .iter()
        .find(|i| !i.patch_locked)
        .or_else(|| snap.installations.first());
    let version_stamp: Option<String> = primary_install
        .and_then(|i| snap.install_versions.get(&i.id))
        .and_then(|(ffxi_v, pol_v)| match (pol_v.as_deref(), ffxi_v.as_deref()) {
            (Some(p), Some(f)) => Some(format!("POL {p}  ·  FFXI {f}")),
            (None, Some(f)) => Some(format!("FFXI {f}")),
            (Some(p), None) => Some(format!("POL {p}")),
            (None, None) => None,
        });

    let featured_count = if small {
        2
    } else if window_width >= 1580.0 {
        4
    } else {
        3
    };
    let featured_cards: Vec<_> = snap.news.iter().take(featured_count).cloned().collect();
    let older_rows: Vec<_> = snap.news.iter().skip(featured_count).take(5).cloned().collect();
    let missing_runtime = snap.system_health.summary_warning();
    // Only show "Before you play" during initial setup.
    let show_before_play = snap.accounts.is_empty() || snap.installations.is_empty();
    let ready_components = [
        snap.system_health.directplay.installed,
        snap.system_health.directx9.installed,
        snap.system_health.vcredist_x86.installed,
    ]
    .into_iter()
    .filter(|&ok| ok)
    .count();
    let filter_tabs = [
        (NewsFilter::All, "Latest"),
        (NewsFilter::Updates, "Updates"),
        (NewsFilter::Events, "Events"),
        (NewsFilter::Maintenance, "Maintenance"),
    ];

    vstack(0.0)
        .id("home-scroll")
        .relative()
        .flex_1()
        .overflow_y_scroll()
        .px(page_x)
        .pt(hero_top)
        .pb(px(32.0))
        .child(render_sky_hero(theme, &snap.clock, snap.greeting, small))
        .when(snap.settings.show_lookbar, |el| {
            let bar_w = if small { px(440.0) } else { px(580.0) };
            el.child(div().h(if small { px(30.0) } else { px(44.0) }))
                .child(
                    hstack(10.0)
                        .id("lookbar-box")
                        .w(bar_w)
                        .h(if small { px(42.0) } else { px(46.0) })
                        .px(px(7.0))
                        .rounded(px(11.0))
                        .border_1()
                        .border_color(if look_focused { theme.ice } else { theme.line })
                        .bg(theme.look)
                        .shadow_md()
                        .cursor_text()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_transient_inputs();
                            this.look_focused = true;
                            cx.notify();
                        }))
                        .child(
                            hstack(0.0)
                                .h(if small { px(28.0) } else { px(32.0) })
                                .p(px(2.0))
                                .rounded(px(8.0))
                                .bg(theme.seg)
                                .child(look_seg_btn("BG Wiki", look_scope == 0, 0, theme, cx))
                                .child(look_seg_btn("FFXIAH", look_scope == 1, 1, theme, cx)),
                        )
                        .child(icon("icons/search.svg", 15.0, 15.0, if look_focused { theme.ice } else { theme.sub }))
                        .child(
                            txt(
                                13.5,
                                if look_query.is_empty() { theme.sub } else { theme.ink },
                                if look_query.is_empty() {
                                    if look_focused { "|".to_string() } else if look_scope == 0 { "Search BG Wiki (quests, gear, jobs)...".to_string() } else { "Find an item...".to_string() }
                                } else if look_focused {
                                    format!("{look_query}|")
                                } else {
                                    look_query.to_string()
                                },
                            )
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden(),
                        )
                        .when(look_scope == 1, |el| {
                            el.child(
                                hstack(5.0)
                                    .id("lookbar-ah-server")
                                    .px(px(9.0))
                                    .py(px(4.5))
                                    .rounded(px(6.0))
                                    .border_l_1()
                                    .border_color(theme.hairline)
                                    .bg(if ah_menu_open { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if ah_menu_open { theme.ice_hi } else { theme.ink2 })
                                    .hover(|s| s.text_color(theme.ice))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.ah_server_menu_open = !this.ah_server_menu_open;
                                        cx.notify();
                                    }))
                                    .child(snap.settings.ah_server.clone())
                                    .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.sub)),
                            )
                        })
                        .child(
                            bold_txt(12.5, theme.ice_hi, "Look up")
                                .id("lookbar-go-btn")
                                .h(if small { px(28.0) } else { px(32.0) })
                                .px(px(13.0))
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(theme.ice.opacity(0.45))
                                .bg(theme.badge)
                                .hover(|s| s.bg(theme.ice.opacity(0.28)).border_color(theme.ice))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.submit_lookbar_search(cx);
                                })),
                        ),
                )
                .when(look_scope == 1, |el| {
                    el.when_some(snap.market_search.as_ref(), |el, res| {
                        let (summary, count_label, is_err) = match res {
                            Ok(sr) => if let Some(top) = sr.items.first() {
                                let price = top.price.map(|p| format!("{} gil", crystal_core::format_gil(p))).unwrap_or_else(|| "No recent price".into());
                                let stock = top.stock.map(|s| format!(" · {s} in stock")).unwrap_or_default();
                                let extra = if sr.items.len() > 1 { format!("View {} matches", sr.items.len()) } else { "Details".into() };
                                let safe_item = sanitize_ui_text(&top.item, 80, false);
                                (format!("{safe_item} ({}): {price}{stock}", snap.settings.ah_server), extra, false)
                            } else {
                                let safe_q = sanitize_ui_text(&sr.query, 64, false);
                                (format!("No FFXIAH matches for '{safe_q}'"), "Retry".into(), true)
                            },
                            Err(err) => (sanitize_ui_text(err, 140, false), "Details".into(), true),
                        };
                        el.child(
                            hbetween(10.0)
                                .id("lookbar-quote-reopen")
                                .mt(px(8.0))
                                .w(bar_w)
                                .px(px(12.0))
                                .py(px(7.0))
                                .rounded(px(9.0))
                                .border_1()
                                .border_color(if is_err { theme.warn } else { theme.line })
                                .bg(theme.look)
                                .hover(|s| s.border_color(theme.ice))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.ah_modal_open = true;
                                    cx.notify();
                                }))
                                .child(txt(12.0, if is_err { theme.warn } else { theme.ink2 }, summary).flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
                                .child(bold_txt(11.5, theme.ice_hi, count_label).flex_shrink_0()),
                        )
                    })
                })
        })
        .when_some(snap.vault_error.as_ref(), |el, err| {
            el.child(
                hbetween(12.0)
                    .mt(px(14.0))
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.warn.opacity(0.5))
                    .bg(theme.fill)
                    .child(txt(12.5, theme.warn, format!("Keyring locked: {}", redact_sensitive_text(err, snap))))
                    .child(action_btn("home-unlock-vault", "Unlock keyring", false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::UnlockVault, cx);
                    }))),
            )
        })
        .when(
            matches!(snap.release_update, ReleaseUpdateState::Available(_) | ReleaseUpdateState::Downloading { .. } | ReleaseUpdateState::Downloaded { .. } | ReleaseUpdateState::Applying { .. }),
            |el| {
                let (msg, mode) = match &snap.release_update {
                    ReleaseUpdateState::Available(rel) => (format!("Crystal Launcher v{} is available (signed release).", rel.version), 1u8),
                    ReleaseUpdateState::Downloading { version } => (format!("Downloading and SHA-256 verifying Crystal Launcher v{version}…"), 2),
                    ReleaseUpdateState::Downloaded { version, .. } => (format!("Crystal Launcher v{version} verified and ready to install."), 3),
                    ReleaseUpdateState::Applying { version } => (format!("Applying Crystal Launcher v{version} and restarting…"), 4),
                    _ => (String::new(), 0),
                };
                el.child(
                    hbetween(12.0)
                        .mt(px(10.0))
                        .px(px(14.0))
                        .py(px(9.0))
                        .rounded(px(10.0))
                        .border_1()
                        .border_color(theme.ice.opacity(0.45))
                        .bg(theme.fill)
                        .child(txt(12.5, theme.ink, msg))
                        .child(
                            hstack(8.0)
                                .when(mode == 1, |r| {
                                    r.child(action_btn("home-dl-release", "Download update", true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::DownloadLauncherUpdate, cx);
                                    })))
                                })
                                .when(mode == 3, |r| {
                                    r.child(action_btn("home-apply-release", "Install & Restart", true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ApplyLauncherUpdate, cx);
                                    })))
                                    .child(action_btn("home-open-updates", "Updates folder", false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::OpenUpdatesFolder, cx);
                                    })))
                                }),
                        ),
                )
            },
        )
        .when(!show_before_play && snap.system_health.has_missing_critical(), |el| {
            let note = missing_runtime.clone().unwrap_or_else(|| "Required Windows components are missing.".into());
            el.child(
                hbetween(12.0)
                    .mt(px(10.0))
                    .px(px(14.0))
                    .py(px(9.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.warn.opacity(0.45))
                    .bg(theme.fill)
                    .child(hstack(8.0).child(icon("icons/alert.svg", 14.0, 14.0, theme.warn)).child(txt(12.5, theme.ink, note)))
                    .child(action_btn("home-fix-components", "Fix in System", false, theme, cx.listener(|this, _, _, cx| {
                        this.clear_transient_inputs();
                        this.page = Page::Settings;
                        this.settings_tab = SettingsTab::System;
                        cx.notify();
                    }))),
            )
        })
        .child(div().h(if small { px(42.0) } else { px(74.0) }))
        .when(show_before_play, |el| {
            let acc_status = if snap.accounts.is_empty() { "None added yet.".to_string() } else { format!("{} account(s) configured", snap.accounts.len()) };
            let ffxi_status = snap.installations.first().map(|i| i.name.clone()).unwrap_or_else(|| "Not selected".into());
            let win_status = missing_runtime.clone().unwrap_or_else(|| "All required Windows runtimes ready.".into());
            el.child(
                vstack(12.0)
                    .pb(px(22.0))
                    .child(bold_txt(15.5, theme.ink, "Before you play"))
                    .child(
                        div()
                            .border_t_1()
                            .border_b_1()
                            .border_color(theme.hairline)
                            .py(px(16.0))
                            .flex()
                            .gap(px(20.0))
                            .child(before_play_col(
                                if snap.accounts.is_empty() { "icons/users.svg" } else { "icons/check.svg" },
                                if snap.accounts.is_empty() { theme.sub } else { theme.ok },
                                "Account",
                                acc_status,
                                None,
                                true,
                                theme,
                                action_btn(
                                    "byp-import-acc",
                                    if snap.accounts.is_empty() { "+ Add account" } else { "Import accounts" },
                                    false,
                                    theme,
                                    cx.listener(|this, _, _, cx| {
                                        if this.engine.snapshot().accounts.is_empty() {
                                            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                                            this.open_selected_sheet(cx);
                                        } else {
                                            this.page = Page::Settings;
                                            this.settings_tab = SettingsTab::System;
                                            cx.notify();
                                        }
                                    }),
                                ),
                            ))
                            .child(before_play_col(
                                if snap.installations.is_empty() { "icons/alert.svg" } else { "icons/check.svg" },
                                if snap.installations.is_empty() { theme.warn } else { theme.ok },
                                "FINAL FANTASY XI",
                                ffxi_status,
                                None,
                                true,
                                theme,
                                action_btn("byp-open-dl", "Open Downloads", false, theme, cx.listener(|this, _, _, cx| {
                                    this.page = Page::Downloads;
                                    cx.notify();
                                })),
                            ))
                            .child(before_play_col(
                                if ready_components < 3 { "icons/alert.svg" } else { "icons/check.svg" },
                                if ready_components < 3 { theme.warn } else { theme.ok },
                                "Windows components",
                                win_status,
                                Some(format!("{ready_components} of 3 ready")),
                                false,
                                theme,
                                action_btn("byp-view-sys", "View", false, theme, cx.listener(|this, _, _, cx| {
                                    this.page = Page::Settings;
                                    this.settings_tab = SettingsTab::System;
                                    cx.notify();
                                })),
                            )),
                    ),
            )
        })
        .child(
            vstack(0.0)
                .w_full()
                .max_w(px(1920.0))
                .child(
                    hbetween(12.0)
                        .pb(px(12.0))
                        .mb(px(18.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            hstack(18.0)
                                .child(bold_txt(16.0, theme.ink, "PlayOnline news"))
                                .children(filter_tabs.into_iter().map(|(filter, label)| {
                                    let active = snap.news_filter == filter;
                                    txt(13.0, if active { theme.ink } else { theme.sub }, label)
                                        .id(SharedString::from(format!("news-filter-{label}")))
                                        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                        .hover(|s| s.text_color(theme.ink))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::SetNewsFilter(filter), cx);
                                        }))
                                })),
                        )
                        .child(
                            hstack(14.0)
                                .when(snap.news_loading, |row| {
                                    row.child(mono_txt(11.0, theme.faint, "Syncing…"))
                                })
                                .when(!snap.news_loading && !snap.news_is_live, |row| {
                                    row.child(
                                        hstack(5.0)
                                            .id("news-offline-pill")
                                            .px(px(8.0))
                                            .py(px(2.5))
                                            .rounded(px(999.0))
                                            .border_1()
                                            .border_color(theme.warn.opacity(0.4))
                                            .bg(theme.warn.opacity(0.08))
                                            .cursor_pointer()
                                            .hover(|s| s.border_color(theme.warn))
                                            .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RefreshNews, cx)))
                                            .child(icon("icons/alert.svg", 11.0, 11.0, theme.warn))
                                            .child(txt(11.0, theme.warn, "Offline · retry")),
                                    )
                                })
                                .when(!small, |row| {
                                    row.when_some(version_stamp, |r, stamp| r.child(mono_txt(11.5, theme.sub, stamp)))
                                })
                                .child(
                                    div()
                                        .id("news-refresh-btn")
                                        .w(px(26.0))
                                        .h(px(26.0))
                                        .rounded(px(6.0))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .hover(|s| s.bg(theme.fill))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RefreshNews, cx)))
                                        .child(icon("icons/refresh.svg", 14.0, 14.0, theme.sub)),
                                )
                                .child(
                                    hstack(6.0)
                                        .id("news-all-link")
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.gold)
                                        .hover(|s| s.text_color(theme.ink))
                                        .cursor_pointer()
                                        .on_click(|_, _, cx| open_url_in_browser("https://www.playonline.com/ff11us/index.shtml", cx))
                                        .when(!small, |el| el.child("All news"))
                                        .child(icon("icons/external-link.svg", 13.0, 13.0, theme.gold)),
                                ),
                        ),
                )
                .child(if featured_cards.is_empty() {
                    hbetween(12.0)
                        .p(px(16.0))
                        .rounded(px(12.0))
                        .border_1()
                        .border_color(theme.hairline)
                        .bg(theme.fill)
                        .child(txt(13.0, theme.sub, "Could not load PlayOnline news right now."))
                        .child(action_btn("news-empty-retry", "Retry", false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::RefreshNews, cx);
                        })))
                        .into_any_element()
                } else {
                    div()
                        .flex()
                        .gap(px(16.0))
                        .children(featured_cards.into_iter().enumerate().map(|(idx, item)| {
                            let kind_ink = ink_for_kind(item.kind);
                            let url = item.url.clone();
                            let teaser = sanitize_ui_text(&clean_rss_teaser(&item.teaser), 180, false);
                            let safe_date = sanitize_ui_text(&item.date, 24, false);
                            let safe_title = sanitize_ui_text(&item.title, 140, false);
                            vstack(0.0)
                                .id(SharedString::from(format!("news-card-{idx}")))
                                .flex_1()
                                .min_w_0()
                                .rounded(px(12.0))
                                .overflow_hidden()
                                .bg(theme.fill)
                                .border_1()
                                .border_color(theme.hairline)
                                .shadow_sm()
                                .hover(move |s| s.border_color(theme.gold_line).bg(theme.fill2))
                                .cursor_pointer()
                                .on_click(move |_, _, cx| open_url_in_browser(&url, cx))
                                .child(
                                    div()
                                        .h(px(2.5))
                                        .w_full()
                                        .bg(kind_ink.opacity(if theme.light { 0.72 } else { 0.65 })),
                                )
                                .child(
                                    vstack(14.0)
                                        .flex_1()
                                        .min_h(px(164.0))
                                        .p(px(18.0))
                                        .justify_between()
                                        .child(
                                            vstack(9.0)
                                                .child(
                                                    hbetween(8.0)
                                                        .child(
                                                            div()
                                                                .px(px(7.0))
                                                                .py(px(2.0))
                                                                .rounded(px(999.0))
                                                                .bg(kind_ink.opacity(0.12))
                                                                .border_1()
                                                                .border_color(kind_ink.opacity(0.28))
                                                                .child(
                                                                    txt(10.0, kind_ink, short_kind_label(item.kind).to_uppercase())
                                                                        .font_weight(FontWeight::BOLD),
                                                                ),
                                                        )
                                                        .child(mono_txt(11.0, theme.sub, safe_date)),
                                                )
                                                .child(bold_txt(14.5, theme.ink, safe_title).line_height(px(20.5)))
                                                .child(txt(12.5, theme.ink2, teaser).line_height(px(18.5))),
                                        )
                                        .child(
                                            hstack(5.0)
                                                .child(bold_txt(12.0, theme.gold, "Read notice"))
                                                .child(icon("icons/external-link.svg", 11.5, 11.5, theme.gold)),
                                        ),
                                )
                        }))
                        .into_any_element()
                })
                .when(!older_rows.is_empty(), |el| {
                    el.child(div().h(px(20.0)))
                        .child(div().h(px(1.0)).w_full().bg(theme.hairline))
                        .children(older_rows.into_iter().enumerate().map(|(i, item)| {
                            let url = item.url.clone();
                            let safe_title = sanitize_ui_text(&item.title, 140, false);
                            let safe_date = sanitize_ui_text(&item.date, 24, false);
                            hstack(16.0)
                                .id(SharedString::from(format!("news-row-{i}")))
                                .h(px(40.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .hover(|s| s.bg(theme.fill))
                                .cursor_pointer()
                                .on_click(move |_, _, cx| open_url_in_browser(&url, cx))
                                .child(bold_txt(12.0, ink_for_kind(item.kind), short_kind_label(item.kind)).w(px(90.0)))
                                .child(txt(13.5, theme.ink, safe_title).flex_1().overflow_hidden())
                                .child(mono_txt(12.0, theme.sub, safe_date))
                                .child(icon("icons/chevron-right.svg", 13.0, 13.0, theme.sub))
                        }))
                }),
        )
        .when(snap.settings.show_lookbar && look_scope == 1 && ah_menu_open, |el| {
            let menu_left = if small { 32.0 + 440.0 - 246.0 } else { 40.0 + 580.0 - 246.0 };
            let menu_top = if small { 226.0 } else { 276.0 };
            el.child(
                vstack(1.0)
                    .id("lookbar-ah-dropdown")
                    .absolute()
                    .left(px(menu_left))
                    .top(px(menu_top))
                    .w(px(168.0))
                    .max_h(px(280.0))
                    .overflow_y_scroll()
                    .p(px(5.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.line)
                    .bg(theme.rail)
                    .shadow_lg()
                    .children(FFXIAH_SERVERS.iter().map(|&(name, _)| {
                        let active = snap.settings.ah_server.eq_ignore_ascii_case(name);
                        let srv = name.to_string();
                        hbetween(6.0)
                            .id(SharedString::from(format!("ah-srv-{name}")))
                            .px(px(10.0))
                            .py(px(6.5))
                            .rounded(px(7.0))
                            .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                            .hover(|s| s.bg(theme.fill2))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ah_server_menu_open = false;
                                this.dispatch(EngineAction::SetAhServer(srv.clone()), cx);
                            }))
                            .child(txt(12.5, if active { theme.ice_hi } else { theme.ink }, name).font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }))
                            .when(active, |r| r.child(txt(11.5, theme.ice, "✓")))
                    })),
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn before_play_col(
    ico: &'static str,
    ico_color: Hsla,
    title: &'static str,
    status: String,
    mono_sub: Option<String>,
    right_border: bool,
    theme: SkylineTheme,
    btn: Stateful<Div>,
) -> Div {
    vstack(12.0)
        .flex_1()
        .min_w_0()
        .justify_between()
        .when(right_border, |d| d.pr(px(16.0)).border_r_1().border_color(theme.hairline))
        .child(
            vstack(4.0)
                .child(hstack(7.0).child(icon(ico, 14.0, 14.0, ico_color)).child(bold_txt(13.5, theme.ink, title)))
                .child(txt(12.5, theme.sub, status))
                .when_some(mono_sub, |c, s| c.child(mono_txt(11.0, theme.faint, s))),
        )
        .child(btn)
}

fn short_kind_label(kind: NewsKind) -> &'static str {
    match kind {
        NewsKind::Update => "Update",
        NewsKind::Event => "Event",
        NewsKind::Maintenance => "Maintenance",
        NewsKind::Topic => "Community",
    }
}

/// Inserts missing space after sentence-ending punctuation occasionally seen in PlayOnline RSS feeds
/// (e.g. `"time.*The FINAL"` -> `"time. The FINAL"`).
fn clean_rss_teaser(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if (c == '.' || c == '!' || c == '?')
            && let Some(&next) = chars.peek()
            && (next.is_ascii_uppercase() || next == '*')
        {
            out.push(' ');
        }
    }
    out
}

fn look_seg_btn(
    label: &'static str,
    active: bool,
    idx: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    div()
        .id(SharedString::from(format!("look-seg-{idx}")))
        .h_full()
        .px(px(11.0))
        .rounded(px(6.0))
        .bg(if active {
            theme.fill2
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .flex()
        .items_center()
        .text_size(px(13.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(if active { theme.ink } else { theme.sub })
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.look_scope = idx;
            this.ah_server_menu_open = false;
            cx.notify();
        }))
        .child(label)
}

/// Transient UI-only subpage view state.
pub struct SubpageState {
    pub page: Page,
    pub features_tab: FeaturesTab,
    pub settings_tab: SettingsTab,
    pub settings_dropdown: Option<SettingsDropdown>,
    pub prereq_confirm: Option<PrereqComponent>,
    pub confirm_remove_wrapper: Option<GraphicsWrapper>,
    pub companion_arg_edit: Option<(std::path::PathBuf, String)>,
    pub log_filter: LogFilter,
    pub downloads_troubleshoot: bool,
    pub hotkey_capture: Option<CaptureTarget>,
    pub pad_capture_peak: u32,
    pub canvas_drag: Option<CanvasDrag>,
    pub monitor_menu_open: bool,
    pub confirm_reset_windows: bool,
    pub backup_confirm_id: Option<String>,
    pub friends_ui: FriendsUiState,
    pub live_gamepad: GamepadSnapshot,
    pub pad_bench: PadBenchState,
    pub primary_dirs_installed: (bool, bool),
    pub ui_logs: Vec<LogEntry>,
    pub window_width: f32,
}

pub fn render_subpage(
    snap: &AppSnapshot,
    ui: SubpageState,
    theme: SkylineTheme,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> AnyElement {
    let page_x = if small { px(32.0) } else { px(40.0) };
    match ui.page {
        Page::Home => div().into_any_element(),
        Page::Friends => {
            render_friends_page(snap, &ui.friends_ui, theme, page_x, cx).into_any_element()
        }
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
                    || ui.pad_bench.family == crate::settings_page::ControllerFamily::DualSense,
                canvas_drag: ui.canvas_drag,
                monitor_menu_open: ui.monitor_menu_open,
                confirm_reset_windows: ui.confirm_reset_windows,
                backup_confirm_id: ui.backup_confirm_id,
                small,
                window_width: ui.window_width,
            },
            theme,
            page_x,
            cx,
        )
        .into_any_element(),
        Page::Logs => {
            render_logs_page(snap, ui.log_filter, &ui.ui_logs, theme, page_x, cx).into_any_element()
        }
        Page::Settings => render_settings_page(
            snap,
            SettingsUiState {
                active_tab: ui.settings_tab,
                open_dropdown: ui.settings_dropdown,
                prereq_confirm: ui.prereq_confirm,
                confirm_remove_wrapper: ui.confirm_remove_wrapper,
                companion_arg_edit: ui.companion_arg_edit.as_ref(),
                live_gamepad: ui.live_gamepad,
                pad_bench: &ui.pad_bench,
                window_width: ui.window_width,
            },
            theme,
            page_x,
            cx,
        )
        .into_any_element(),
    }
}

/// Two-column Downloads workspace with installer, updates, and verification controls.
fn render_downloads_page(
    snap: &AppSnapshot,
    troubleshoot_open: bool,
    primary_dirs_installed: (bool, bool),
    theme: SkylineTheme,
    page_x: Pixels,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let gauge_dim = if theme.light {
        "crystal/gauge-dim-light.png"
    } else {
        "crystal/gauge-dim.png"
    };
    let gauge_lit = if theme.light {
        "crystal/gauge-lit-light.png"
    } else {
        "crystal/gauge-lit.png"
    };
    let gauge_line = if theme.light {
        "crystal/gauge-line-light.png"
    } else {
        "crystal/gauge-line.png"
    };
    let missing_runtime = snap.system_health.summary_warning();
    let primary_retail = snap.installations.iter().find(|i| !i.patch_locked);
    let primary_any = primary_retail.or_else(|| snap.installations.first());
    let first_retail_id = primary_retail.map(|i| i.id.clone());
    let (ffxi_ver, pol_ver) = primary_any
        .and_then(|i| snap.install_versions.get(&i.id))
        .cloned()
        .unwrap_or((None, None));
    let primary_status = primary_retail
        .and_then(|i| snap.install_update_status.get(&i.id))
        .cloned()
        .unwrap_or(InstallUpdateStatus::Unknown);
    let privacy_on = snap.settings.privacy_mode;
    let (ffxi_installed, pol_installed) = primary_dirs_installed;
    let ffxi_ver_label = if primary_retail.is_some() && !ffxi_installed {
        "Not installed".into()
    } else {
        match &primary_status {
            InstallUpdateStatus::UpdateAvailable {
                ffxi_local,
                ffxi_server,
                ffxi_needs_update: true,
                ..
            } => format!(
                "{} → {}",
                ffxi_local.as_deref().unwrap_or("Unpatched"),
                ffxi_server
            ),
            InstallUpdateStatus::UpToDate { ffxi_ver, .. } => ffxi_ver.clone(),
            _ => ffxi_ver.clone().unwrap_or_else(|| "Unpatched".into()),
        }
    };
    let pol_ver_label = if primary_retail.is_some() && !pol_installed {
        "Not installed".into()
    } else {
        match &primary_status {
            InstallUpdateStatus::UpdateAvailable {
                pol_local,
                pol_server,
                pol_needs_update: true,
                ..
            } => format!(
                "{} → {}",
                pol_local.as_deref().unwrap_or("Unpatched"),
                pol_server
            ),
            InstallUpdateStatus::UpToDate { pol_ver, .. } => pol_ver.clone(),
            _ => pol_ver.clone().unwrap_or_else(|| "Unpatched".into()),
        }
    };
    let ffxi_needs_upd = ffxi_installed
        && matches!(
            primary_status,
            InstallUpdateStatus::UpdateAvailable {
                ffxi_needs_update: true,
                ..
            }
        );
    let pol_needs_upd = pol_installed
        && matches!(
            primary_status,
            InstallUpdateStatus::UpdateAvailable {
                pol_needs_update: true,
                ..
            }
        );
    let any_needs_upd = ffxi_installed
        && (primary_status.needs_update() || ffxi_ver.is_none() || (pol_installed && pol_ver.is_none()));
    let pol_dir_label = primary_any
        .map(|i| i.pol_dir.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| redact_user_path(s, privacy_on))
        .unwrap_or_else(|| "Not detected".into());
    let game_dir_label = primary_any
        .map(|i| i.ffxi_dir.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| redact_user_path(s, privacy_on))
        .unwrap_or_else(|| "Not selected".into());
    let extra_installs: Vec<_> = snap
        .installations
        .iter()
        .filter(|i| primary_any.is_none_or(|p| p.id != i.id))
        .collect();
    let install_job = snap.install_job.as_ref();
    let job = snap.update_job.as_ref();
    let fill_pct = if let Some(ij) = install_job.filter(|j| j.active) {
        ij.percent
    } else if let Some(uj) = job.filter(|j| j.active) {
        uj.percent
    } else if let Some(ij) = install_job {
        ij.percent
    } else {
        job.map(|j| j.percent).unwrap_or(0)
    };
    let crystal_h = 320.0_f32;
    let inst_status = &snap.installer_status;
    let inst_region = snap.installer_region;
    let official_page_url = official_download_page_url(inst_region);
    let inst_busy = install_job.is_some_and(|j| j.active);
    let installer_dir_open = inst_status.installer_dir.clone();
    let installer_dir = redact_user_path(&inst_status.installer_dir.to_string_lossy(), privacy_on);

    div()
        .id("downloads-root")
        .flex_1()
        .min_h_0()
        .flex()
        .child(
            vstack(22.0)
                .id("downloads-scroll")
                .flex_1()
                .min_w_0()
                .overflow_y_scroll()
                .px(page_x)
                .py(px(28.0))
                .child(
                    vstack(4.0)
                        .child(bold_txt(24.0, theme.ink, "Downloads"))
                        .child(txt(13.0, theme.sub, "Install FINAL FANTASY XI and PlayOnline, and check or repair their files.")),
                )
                .when_some(missing_runtime, |el, msg| {
                    el.child(
                        hbetween(12.0)
                            .px(px(14.0))
                            .py(px(10.0))
                            .rounded(px(10.0))
                            .border_1()
                            .border_color(theme.warn.opacity(0.45))
                            .bg(theme.warn.opacity(0.08))
                            .child(hstack(8.0).child(icon("icons/alert.svg", 15.0, 15.0, theme.warn)).child(txt(12.5, theme.warn, msg)))
                            .child(action_btn("dl-view-runtime", "View →", false, theme, cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.page = Page::Settings;
                                this.settings_tab = SettingsTab::System;
                                cx.notify();
                            }))),
                    )
                })
                .when_some(install_job.cloned(), |el, ij| {
                    let accent = match ij.stage {
                        InstallStage::Completed => theme.ok,
                        InstallStage::Error => theme.danger,
                        InstallStage::Cancelled => theme.warn,
                        _ => theme.ice,
                    };
                    let stats = if ij.bytes_total > 0 {
                        format!("{} / {}", format_bytes(ij.bytes_done), format_bytes(ij.bytes_total))
                    } else if ij.parts_total > 0 {
                        format!("{} / {} part(s)", ij.parts_done, ij.parts_total)
                    } else {
                        String::new()
                    };
                    let cancel = (ij.active && ij.stage != InstallStage::RunningSetup).then(|| {
                        action_btn("dl-cancel-install-job", "× Pause", false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CancelInstallJob, cx);
                        }))
                    });
                    el.child(dl_progress_card(
                        format!("Official {} Installer · {}", ij.region.label(), ij.step),
                        ij.percent,
                        ij.active,
                        ij.stage == InstallStage::Error,
                        accent,
                        redact_user_path(&ij.detail, privacy_on),
                        stats,
                        cancel,
                        theme,
                    ))
                })
                .when_some(
                    job.filter(|j| {
                        j.active
                            || j.step.to_ascii_lowercase().contains("failed")
                            || j.summary
                                .as_deref()
                                .is_some_and(|s| s.to_ascii_lowercase().contains("failed"))
                    })
                    .cloned(),
                    |el, j| {
                    let is_error = !j.active && (j.step.to_ascii_lowercase().contains("failed") || j.summary.as_deref().is_some_and(|s| s.to_ascii_lowercase().contains("failed")));
                    let accent = if j.active { theme.ice } else if is_error { theme.danger } else { theme.ok };
                    let stats = if j.bytes_total > 0 {
                        if j.speed_bps > 0 {
                            format!("{} / {} · {}/s", format_bytes(j.bytes_done), format_bytes(j.bytes_total), format_bytes(j.speed_bps))
                        } else {
                            format!("{} / {}", format_bytes(j.bytes_done), format_bytes(j.bytes_total))
                        }
                    } else if is_error && j.ok_count == 0 && j.missing_count == 0 && j.mismatch_count == 0 {
                        String::new()
                    } else {
                        format!("{} ok · {} missing · {} diff", j.ok_count, j.missing_count, j.mismatch_count)
                    };
                    let raw_detail = j.summary.clone().unwrap_or_else(|| if !j.current_file.is_empty() { j.current_file.clone() } else { "Scanning manifest...".into() });
                    let detail = redact_user_path(&raw_detail, privacy_on);
                    let cancel = j.active.then(|| {
                        action_btn("dl-cancel-job", "× Cancel", false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CancelUpdateJob, cx);
                        }))
                    });
                    el.child(dl_progress_card(
                        format!("{} · {}", j.install_name, j.step),
                        j.percent,
                        j.active,
                        is_error,
                        accent,
                        detail,
                        stats,
                        cancel,
                        theme,
                    ))
                })
                .child(
                    card(20.0, 16.0, theme)
                        .w_full()
                        .max_w(px(1120.0))
                        .rounded(px(12.0))
                        .shadow_sm()
                        .child(
                            hbetween(12.0)
                                .child(bold_txt(15.0, theme.ink, "Installation"))
                                .child(
                                    hstack(14.0)
                                        .when(primary_retail.is_some(), |r| {
                                            r.child(
                                                bold_txt(12.5, theme.ice, "Check updates")
                                                    .id("check-updates-btn")
                                                    .hover(|s| s.text_color(theme.ice_hi))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CheckRetailUpdates, cx))),
                                            )
                                        })
                                        .child(
                                            bold_txt(12.5, theme.sub, "Scan again")
                                                .id("scan-installs-btn")
                                                .hover(|s| s.text_color(theme.ice))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx))),
                                        ),
                                ),
                        )
                        .child({
                            let rid = first_retail_id.clone();
                            let ffxi_ok = ffxi_installed && primary_status.is_up_to_date() && !ffxi_needs_upd;
                            let status_badge = if primary_retail.is_none() {
                                if snap.installations.is_empty() { "Not installed" } else { "Patch-locked" }
                            } else if !ffxi_installed {
                                "Not installed"
                            } else if any_needs_upd {
                                "Update now"
                            } else {
                                match &primary_status {
                                    InstallUpdateStatus::Checking => "Checking…",
                                    InstallUpdateStatus::UpToDate { .. } => "Up to date",
                                    InstallUpdateStatus::Error(_) => "Retry update",
                                    _ => "Check now",
                                }
                            };
                            let status_sub = if primary_retail.is_some() && !ffxi_installed {
                                "Run Install PlayOnline and FFXI below, or click Browse… beside Game folder"
                            } else {
                                match &primary_status {
                                    InstallUpdateStatus::UpToDate { .. } => "Latest official version · Click Check files to verify",
                                    InstallUpdateStatus::Checking => "Contacting Square Enix patch server…",
                                    InstallUpdateStatus::UpdateAvailable { .. } => "Official patch ready · Click Update now or press Play",
                                    InstallUpdateStatus::Error(_) => "Patch server check failed · Click Retry update",
                                    InstallUpdateStatus::Unknown => if any_needs_upd { "Needs initial patch · Click Update now or press Play" } else { "Compares directly with Square Enix POLP servers" },
                                }
                            };
                            vstack(4.0)
                                .child(
                                    hstack(12.0)
                                        .child(
                                            hstack(10.0)
                                                .w(px(192.0))
                                                .flex_shrink_0()
                                                .child(icon(if ffxi_ok { "icons/check.svg" } else { "icons/alert.svg" }, 14.0, 14.0, if ffxi_ok { theme.ok } else { theme.warn }))
                                                .child(bold_txt(13.5, theme.ink, "FINAL FANTASY XI")),
                                        )
                                        .child(
                                            vstack(1.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(mono_txt(12.5, theme.ink2, ffxi_ver_label))
                                                .child(txt(11.5, theme.faint, status_sub)),
                                        )
                                        .child(
                                            bold_txt(
                                                13.0,
                                                if primary_retail.is_none() || !ffxi_installed { theme.warn } else if any_needs_upd { theme.ice_ink } else if ffxi_ok { theme.ok } else { theme.ice },
                                                status_badge,
                                            )
                                            .id("dl-update-primary")
                                            .px(if any_needs_upd { px(10.0) } else { px(0.0) })
                                            .py(if any_needs_upd { px(5.0) } else { px(0.0) })
                                            .rounded(px(7.0))
                                            .when(any_needs_upd, |b| b.bg(theme.ice))
                                            .when(ffxi_installed, |el| {
                                                el.hover(|s| s.opacity(0.88)).cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Some(ref id) = rid {
                                                        this.dispatch(EngineAction::UpdateInstall { install_id: id.clone(), launch_after: Vec::new() }, cx);
                                                    }
                                                }))
                                            }),
                                        ),
                                )
                                .child(txt(12.0, theme.faint, "16-connection striped native POLP patcher compares directly with Square Enix servers.").pl(px(24.0)))
                        })
                        .child({
                            let pol_ok = pol_installed && primary_status.is_up_to_date() && !pol_needs_upd;
                            let pol_warn = !pol_installed || pol_needs_upd || pol_ver.is_none();
                            hstack(12.0)
                                .child(
                                    hstack(10.0)
                                        .w(px(192.0))
                                        .flex_shrink_0()
                                        .child(icon(if pol_ok { "icons/check.svg" } else { "icons/alert.svg" }, 14.0, 14.0, if pol_ok { theme.ok } else if pol_warn { theme.warn } else { theme.sub }))
                                        .child(bold_txt(13.5, theme.ink, "PlayOnline")),
                                )
                                .child(
                                    vstack(1.0)
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .child(mono_txt(12.5, theme.ink2, pol_ver_label))
                                        .child(mono_txt(11.5, theme.faint, pol_dir_label)),
                                )
                                .child(bold_txt(
                                    13.0,
                                    if pol_ok { theme.ok } else if pol_warn { theme.warn } else { theme.ice },
                                    if pol_ok { "Up to date" } else if !pol_installed { "Not installed" } else if pol_needs_upd || pol_ver.is_none() { "Update needed" } else { "Checking…" },
                                ))
                        })
                        .child(
                            hstack(12.0)
                                .child(hstack(10.0).w(px(192.0)).child(icon("icons/folder.svg", 14.0, 14.0, theme.sub)).child(bold_txt(13.5, theme.ink, "Game folder")))
                                .child(mono_txt(12.0, theme.sub, game_dir_label).flex_1().min_w_0().overflow_hidden())
                                .child(action_btn("dl-change-settings", "Browse…", false, theme, cx.listener(|_, _, _, cx| {
                                    spawn_path_picker(false, true, "Select FINAL FANTASY XI or PlayOnline folder", cx, |app, dir, cx| {
                                        app.dispatch(EngineAction::SetCustomGameDir(dir), cx);
                                    });
                                }))),
                        )
                        .when(!extra_installs.is_empty(), |el| {
                            el.child(div().h(px(1.0)).w_full().bg(theme.hairline)).children(extra_installs.into_iter().enumerate().map(|(idx, inst)| {
                                let inst_id = inst.id.clone();
                                let locked = inst.patch_locked;
                                let safe_ffxi_dir = redact_user_path(&inst.ffxi_dir, privacy_on);
                                hstack(12.0)
                                    .child(hstack(10.0).w(px(192.0)).child(icon("icons/shield.svg", 14.0, 14.0, if locked { theme.warn } else { theme.ok })).child(bold_txt(13.5, theme.ink, sanitize_ui_text(&inst.name, 64, false))))
                                    .child(mono_txt(11.5, theme.sub, safe_ffxi_dir).flex_1().min_w_0().overflow_hidden())
                                    .child(bold_txt(12.0, if locked { theme.warn } else { theme.ok }, if locked { "Patch-locked (Private · WIP)" } else { "Retail" }))
                                        .when(!locked, |row| {
                                            row.child(action_btn(SharedString::from(format!("verify-inst-{idx}")), "Check files", false, theme, cx.listener(move |this, _, _, cx| {
                                                this.dispatch(EngineAction::VerifyInstall(inst_id.clone()), cx);
                                            })))
                                        })
                                }))
                        })
                        .when_some(
                            snap.last_update_result
                                .as_ref()
                                .filter(|_| !job.is_some_and(|j| j.active))
                                .cloned(),
                            |el, res| {
                                let col = if res.succeeded { theme.ok } else { theme.warn };
                                let counts = if res.files_checked > 0 {
                                    format!(
                                        "{} checked · {} missing · {} diff",
                                        res.files_checked, res.missing_count, res.mismatch_count
                                    )
                                } else {
                                    String::new()
                                };
                                el.child(div().h(px(1.0)).w_full().bg(theme.hairline)).child(
                                    hbetween(12.0)
                                        .child(
                                            hstack(8.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(icon(
                                                    if res.succeeded { "icons/check.svg" } else { "icons/alert.svg" },
                                                    13.0,
                                                    13.0,
                                                    col,
                                                ))
                                                .child(bold_txt(12.0, theme.ink2, format!("Last result ({})", res.completed_at)))
                                                .child(txt(12.0, theme.sub, res.summary).flex_1().min_w_0().overflow_hidden()),
                                        )
                                        .when(!counts.is_empty(), |row| {
                                            row.child(mono_txt(11.0, theme.faint, counts).flex_shrink_0())
                                        }),
                                )
                            },
                        ),
                )
                .child(
                    vstack(8.0)
                        .child(
                            hstack(8.0)
                                .id("dl-troubleshoot-toggle")
                                .text_size(px(15.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.ink)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.downloads_troubleshoot = !this.downloads_troubleshoot;
                                    cx.notify();
                                }))
                                .child("Troubleshooting")
                                .child(icon(if troubleshoot_open { "icons/chevron-down.svg" } else { "icons/chevron-right.svg" }, 14.0, 14.0, theme.sub)),
                        )
                        .when(troubleshoot_open, |el| {
                            let (rid, rid_repair) = (first_retail_id.clone(), first_retail_id.clone());
                            let game_dir = primary_any
                                .map(|i| i.ffxi_dir.clone())
                                .filter(|s| !s.is_empty());
                            el.child(
                                vstack(4.0)
                                    .pt(px(4.0))
                                    .child(troubleshoot_row("dl-ts-check", "icons/shield.svg", "Check files", theme, cx.listener(move |this, _, _, cx| {
                                        if let Some(ref id) = rid { this.dispatch(EngineAction::VerifyInstall(id.clone()), cx); }
                                    })))
                                    .child(troubleshoot_row("dl-ts-repair", "icons/refresh.svg", "Repair files (force verify & re-download)", theme, cx.listener(move |this, _, _, cx| {
                                        if let Some(ref id) = rid_repair { this.dispatch(EngineAction::RepairInstall(id.clone()), cx); }
                                    })))
                                    .child(troubleshoot_row("dl-ts-open-folder", "icons/folder.svg", "Open game folder", theme, move |_, _, cx| {
                                        if let Some(ref dir) = game_dir {
                                            open_folder_in_system(std::path::Path::new(dir), cx);
                                        }
                                    }))
                                    .child(hstack(7.0).px(px(12.0)).pt(px(4.0)).child(icon("icons/alert.svg", 13.0, 13.0, theme.faint)).child(txt(12.0, theme.faint, "Close all games before repairing."))),
                            )
                        }),
                )
                .child(
                    card(20.0, 14.0, theme)
                        .w_full()
                        .max_w(px(1120.0))
                        .rounded(px(12.0))
                        .shadow_sm()
                        .child(bold_txt(15.0, theme.ink, "Install PlayOnline and FFXI"))
                        .child(
                            vstack(6.0)
                                .child(txt(12.0, theme.sub, "Region"))
                                .child(
                                    hstack(16.0)
                                        .child(
                                            hstack(0.0)
                                                .w(px(210.0))
                                                .h(px(34.0))
                                                .p(px(3.0))
                                                .rounded(px(8.0))
                                                .bg(theme.fill)
                                                .border_1()
                                                .border_color(theme.hairline)
                                                .children([(Region::Us, "US"), (Region::Eu, "EU"), (Region::Jp, "JP")].into_iter().map(|(region, label)| {
                                                    let active = inst_region == region;
                                                    bold_txt(12.5, if active { theme.ink } else { theme.sub }, label)
                                                        .id(SharedString::from(format!("dl-region-{label}")))
                                                        .flex_1()
                                                        .h_full()
                                                        .rounded(px(6.0))
                                                        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                                        .hover(|s| s.bg(theme.fill2))
                                                        .cursor_pointer()
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .on_click(cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::SetInstallerRegion(region), cx)))
                                                })),
                                        )
                                        .child(
                                            hstack(6.0)
                                                .id("dl-official-page")
                                                .text_size(px(12.5))
                                                .text_color(theme.sub)
                                                .hover(|s| s.text_color(theme.ice))
                                                .cursor_pointer()
                                                .on_click(move |_, _, cx| open_url_in_browser(official_page_url, cx))
                                                .child("Official download page")
                                                .child(icon("icons/external-link.svg", 12.0, 12.0, theme.sub)),
                                        ),
                                ),
                        )
                        .child(dl_folder_row(
                            "inst",
                            "Installer folder",
                            installer_dir,
                            snap.settings.installer_dir.is_some(),
                            theme,
                            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetInstallerDir(None), cx)),
                            cx.listener(|_, _, _, cx| {
                                spawn_path_picker(false, true, "Choose installer download folder", cx, |app, dir, cx| {
                                    app.dispatch(EngineAction::SetInstallerDir(Some(dir.to_string_lossy().into_owned())), cx);
                                });
                            }),
                            move |_, _, cx| {
                                let _ = std::fs::create_dir_all(&installer_dir_open);
                                open_folder_in_system(&installer_dir_open, cx);
                            },
                        ))
                        .when_some(inst_status.linux_prefix.clone(), |el, pfx| {
                            let pfx_display = redact_user_path(&pfx.to_string_lossy(), privacy_on);
                            el.child(dl_folder_row(
                                "prefix",
                                "Install folder (DXVK prefix)",
                                pfx_display,
                                snap.settings.install_prefix_dir.is_some(),
                                theme,
                                cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetInstallPrefixDir(None), cx)),
                                cx.listener(|_, _, _, cx| {
                                    spawn_path_picker(false, true, "Choose FFXI install folder", cx, |app, dir, cx| {
                                        app.dispatch(EngineAction::SetInstallPrefixDir(Some(dir.to_string_lossy().into_owned())), cx);
                                    });
                                }),
                                move |_, _, cx| {
                                    let target = if pfx.exists() {
                                        pfx.clone()
                                    } else if let Some(parent) = pfx.parent() && parent.exists() {
                                        parent.to_path_buf()
                                    } else {
                                        let _ = std::fs::create_dir_all(&pfx);
                                        pfx.clone()
                                    };
                                    open_folder_in_system(&target, cx);
                                },
                            ))
                        })
                        .child({
                            let step1_desc = if inst_status.parts_downloaded >= 5 {
                                format!("All {} parts ready ({}).", inst_status.parts_downloaded, format_bytes(inst_status.downloaded_bytes))
                            } else if inst_status.parts_downloaded > 0 || inst_status.partial_files > 0 {
                                format!("{} part(s) saved ({}) — click Resume to continue.", inst_status.parts_downloaded, format_bytes(inst_status.downloaded_bytes))
                            } else {
                                "Five official Square Enix files (~7.7 GB) with automatic resume.".into()
                            };
                            let step1_btn = if inst_busy && install_job.is_some_and(|j| matches!(j.stage, InstallStage::Resolving | InstallStage::Downloading)) {
                                "Downloading…"
                            } else if inst_status.parts_downloaded >= 5 {
                                "✓ Verify parts"
                            } else if inst_status.parts_downloaded > 0 || inst_status.partial_files > 0 {
                                "↓ Resume"
                            } else {
                                "↓ Download"
                            };
                            install_step_row("1", "Download official installer", step1_desc, "dl-step-1", step1_btn, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::StartDownloadOfficialInstaller, cx);
                            }))
                        })
                        .when(
                            {
                                let active_parts = install_job
                                    .filter(|j| j.active && !j.part_percents.is_empty())
                                    .map(|j| j.part_percents.as_slice())
                                    .unwrap_or(inst_status.part_percents.as_slice());
                                active_parts.iter().any(|&p| p > 0)
                                    || (inst_busy
                                        && install_job.is_some_and(|j| {
                                            matches!(j.stage, InstallStage::Resolving | InstallStage::Downloading)
                                        }))
                            },
                            |el| {
                                let part_pcts: Vec<u8> = install_job
                                    .filter(|j| j.active && !j.part_percents.is_empty())
                                    .map(|j| j.part_percents.clone())
                                    .unwrap_or_else(|| {
                                        if inst_status.part_percents.len() == 5 {
                                            inst_status.part_percents.clone()
                                        } else {
                                            vec![0; 5]
                                        }
                                    });
                                el.child(
                                    hstack(8.0)
                                        .pl(px(36.0))
                                        .children(part_pcts.into_iter().take(5).enumerate().map(|(i, pct)| {
                                            let bar_col = if pct >= 100 { theme.ok } else { theme.ice };
                                            vstack(4.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    hbetween(4.0)
                                                        .child(mono_txt(10.5, theme.sub, format!("Part {}", i + 1)))
                                                        .child(mono_txt(10.5, if pct >= 100 { theme.ok } else { theme.faint }, format!("{pct}%"))),
                                                )
                                                .child(progress_bar(pct, 4.0, bar_col, theme.field))
                                        })),
                                )
                            },
                        )
                        .child({
                            let step2_desc = if let Some(ref exe) = inst_status.setup_exe {
                                format!("Ready: {} — proceed to Step 3.", exe.file_name().unwrap_or_default().to_string_lossy())
                            } else if inst_status.has_part1 {
                                "Archive detected — unpacks natively at full disk speed.".into()
                            } else {
                                "Unpack downloaded installer parts to the installer folder.".into()
                            };
                            let step2_btn = if inst_busy && install_job.is_some_and(|j| j.stage == InstallStage::Extracting) {
                                "Extracting…"
                            } else if inst_status.setup_exe.is_some() {
                                "Re-extract"
                            } else {
                                "Extract"
                            };
                            install_step_row("2", "Extract", step2_desc, "dl-step-2", step2_btn, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::StartExtractOfficialInstaller, cx);
                            }))
                        })
                        .child({
                            let step3_desc = if let Some(ref prefix) = inst_status.linux_prefix {
                                format!(
                                    "Runs FFXISetup.exe inside DXVK prefix {}.",
                                    redact_user_path(&prefix.to_string_lossy(), privacy_on)
                                )
                            } else {
                                "Select PlayOnline Viewer and FINAL FANTASY XI.".into()
                            };
                            let step3_btn = if inst_busy && install_job.is_some_and(|j| j.stage == InstallStage::RunningSetup) { "Running…" } else { "▶ Run setup" };
                            install_step_row("3", "Run official setup", step3_desc, "dl-step-3", step3_btn, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::StartRunOfficialSetup, cx);
                            }))
                        }),
                ),
        )
        .when(!small, |el| {
            let gauge_active = install_job.is_some_and(|j| j.active) || job.is_some_and(|j| j.active);
            let up_to_date = !gauge_active && primary_status.is_up_to_date() && ffxi_installed;
            let gauge_title = if gauge_active || fill_pct > 0 { format!("{fill_pct}%") } else if up_to_date { "Up to date".into() } else { "Ready".into() };
            let gauge_sub = if let Some(ij) = install_job.filter(|j| j.active) {
                ij.step.clone()
            } else if let Some(uj) = job.filter(|j| j.active) {
                uj.step.clone()
            } else if up_to_date {
                "Crystal Gauge · Verified".into()
            } else {
                "Crystal Gauge".into()
            };
            let display_fill_pct = if up_to_date && fill_pct == 0 { 100u8 } else { fill_pct };
            let display_fill_h = (crystal_h * (display_fill_pct as f32 / 100.0)).round();
            el.child(
                vstack(0.0)
                    .w(px(344.0))
                    .flex_shrink_0()
                    .px(px(24.0))
                    .py(px(28.0))
                    .items_center()
                    .justify_center()
                    .child(
                        card(0.0, 16.0, theme)
                            .w(px(292.0))
                            .py(px(28.0))
                            .px(px(20.0))
                            .rounded(px(14.0))
                            .shadow_sm()
                            .items_center()
                            .child(
                                div()
                                    .relative()
                                    .w(px(164.0))
                                    .h(px(crystal_h))
                                    .child(img(SharedString::from(gauge_dim)).absolute().inset_0().w(px(164.0)).h(px(crystal_h)).object_fit(ObjectFit::Contain))
                                    .when(display_fill_pct > 0, |c| {
                                        c.child(
                                            div().absolute().left_0().right_0().bottom_0().h(px(display_fill_h)).overflow_hidden().child(
                                                img(SharedString::from(gauge_lit)).absolute().left_0().bottom_0().w(px(164.0)).h(px(crystal_h)).object_fit(ObjectFit::Contain),
                                            ),
                                        )
                                        .when(display_fill_pct < 100, |c2| {
                                            c2.child(img(SharedString::from(gauge_line)).absolute().left_0().bottom(px((display_fill_h - 4.0).max(0.0))).w(px(164.0)).h(px(8.0)).object_fit(ObjectFit::Fill))
                                        })
                                    }),
                            )
                            .child(
                                vstack(3.0)
                                    .items_center()
                                    .child(mono_txt(17.0, if up_to_date { theme.ok } else { theme.ink }, gauge_title).font_weight(FontWeight::BOLD))
                                    .child(txt(12.0, theme.sub, gauge_sub)),
                            ),
                    ),
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn dl_progress_card(
    title: String,
    percent: u8,
    active: bool,
    is_error: bool,
    accent: Hsla,
    detail: String,
    stats: String,
    cancel_btn: Option<Stateful<Div>>,
    theme: SkylineTheme,
) -> Div {
    card(16.0, 10.0, theme)
        .border_color(if active { theme.ice } else if is_error { theme.danger.opacity(0.6) } else { theme.hairline })
        .child(
            hbetween(12.0)
                .child(bold_txt(14.5, theme.ink, title).flex_1().min_w_0().overflow_hidden())
                .child(
                    hstack(10.0)
                        .child(mono_txt(13.0, accent, format!("{percent}%")).font_weight(FontWeight::SEMIBOLD))
                        .when_some(cancel_btn, |r, b| r.child(b)),
                ),
        )
        .child(progress_bar(percent, 5.0, accent, theme.field))
        .child(
            hbetween(12.0)
                .child(mono_txt(11.5, if is_error { theme.danger } else { theme.sub }, detail).flex_1().min_w_0().overflow_hidden())
                .when(!stats.is_empty(), |r| r.child(mono_txt(11.5, theme.faint, stats).flex_shrink_0())),
        )
}

fn troubleshoot_row(
    id: &'static str,
    ico: &'static str,
    label: &'static str,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(10.0)
        .id(id)
        .px(px(12.0))
        .py(px(10.0))
        .rounded(px(8.0))
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
        .child(hstack(10.0).child(icon(ico, 14.0, 14.0, theme.sub)).child(txt(13.5, theme.ink, label)))
        .child(txt(13.0, theme.faint, "→"))
}

#[allow(clippy::too_many_arguments)]
fn dl_folder_row(
    slug: &'static str,
    label: &'static str,
    path_display: String,
    has_custom: bool,
    theme: SkylineTheme,
    on_reset: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_choose: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_open: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(6.0)
        .child(
            hbetween(8.0)
                .child(txt(12.0, theme.sub, label))
                .when(has_custom, |hdr| {
                    hdr.child(
                        txt(11.5, theme.sub, "Reset default")
                            .id(SharedString::from(format!("dl-reset-{slug}-folder")))
                            .hover(move |s| s.text_color(theme.ice))
                            .cursor_pointer()
                            .on_click(on_reset),
                    )
                }),
        )
        .child(
            hstack(8.0)
                .child(
                    hstack(0.0)
                        .flex_1()
                        .min_w_0()
                        .h(px(36.0))
                        .px(px(12.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.field)
                        .overflow_hidden()
                        .child(mono_txt(12.0, theme.ink2, path_display)),
                )
                .child(action_btn(SharedString::from(format!("dl-choose-{slug}-folder")), "Choose…", false, theme, on_choose))
                .child(
                    div()
                        .id(SharedString::from(format!("dl-open-{slug}-folder")))
                        .w(px(36.0))
                        .h(px(36.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.fill)
                        .hover(move |s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_click(on_open)
                        .child(icon("icons/folder.svg", 14.0, 14.0, theme.sub)),
                ),
        )
}

fn install_step_row(
    num: &'static str,
    title: &'static str,
    desc: impl Into<SharedString>,
    btn_id: &'static str,
    btn_label: impl Into<SharedString>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    hbetween(12.0)
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(14.0))
                .child(mono_txt(12.0, theme.faint, num).w(px(16.0)).pt(px(2.0)))
                .child(
                    vstack(1.0)
                        .child(txt(13.5, theme.ink, title).font_weight(FontWeight::MEDIUM))
                        .child(txt(12.0, theme.faint, desc.into())),
                ),
        )
        .child(action_btn(btn_id, btn_label.into(), false, theme, on_click))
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
        (LogFilter::All, "All"),
        (LogFilter::Errors, "Errors"),
        (LogFilter::Warnings, "Warnings"),
        (LogFilter::Info, "Info"),
    ];
    let matches_filter = |e: &&LogEntry| match filter {
        LogFilter::All => true,
        LogFilter::Errors => e.level == LogLevel::Error,
        LogFilter::Warnings => matches!(e.level, LogLevel::Warn | LogLevel::Error),
        LogFilter::Info => e.level == LogLevel::Info,
    };
    let mut visible: Vec<LogEntry> = ui_logs
        .iter()
        .rev()
        .filter(matches_filter)
        .cloned()
        .collect();
    visible.extend(snap.logs.iter().rev().filter(matches_filter).cloned());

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
                        .child(bold_txt(24.0, theme.ink, "Logs"))
                        .child(txt(13.0, theme.sub, format!("{} live entries captured from supervisor & 32-bit hosts", visible.len()))),
                )
                .child(
                    hstack(8.0)
                        .child(action_btn("logs-open-folder-btn", "Open logs folder", false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::OpenLogsFolder, cx))))
                        .child(action_btn("export-logs-btn", "Export sanitized logs", false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ExportLogs, cx)))),
                ),
        )
        .child(
            hstack(6.0).children(filter_pills.into_iter().map(|(f, label)| {
                let active = filter == f;
                bold_txt(12.0, if active { theme.ice_hi } else { theme.sub }, label)
                    .id(SharedString::from(format!("log-filter-{label}")))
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
