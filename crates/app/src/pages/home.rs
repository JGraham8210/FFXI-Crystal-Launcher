use crate::settings_page::SettingsTab;
use crate::sky::render_sky_hero;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, format_input_display, hairline, hbetween, hstack, icon,
    icon_btn, menu_check_item, mono_txt, pill_badge, popover_menu, redact_sensitive_text,
    sanitize_ui_text, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp, Page};
use crystal_core::{
    default_pol_news_url, i18n_fmt as fmt, is_japanese, t, AppSnapshot, EngineAction, NewsFilter,
    NewsKind, ReleaseUpdateState, FFXIAH_SERVERS,
};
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
    let show_before_play = snap.accounts.is_empty() || snap.installations.is_empty();
    let filter_tabs = [
        (NewsFilter::All, "Latest", t("Latest")),
        (NewsFilter::Updates, "Updates", t("Updates")),
        (NewsFilter::Events, "Events", t("Events")),
        (NewsFilter::Maintenance, "Maintenance", t("Maintenance")),
    ];
    let look_placeholder = if look_scope == 0 {
        t("Search BG Wiki (quests, gear, jobs)...")
    } else {
        t("Find an item...")
    };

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
                                .child(look_seg_btn(t("BG Wiki"), look_scope == 0, 0, theme, cx))
                                .child(look_seg_btn(t("FFXIAH"), look_scope == 1, 1, theme, cx)),
                        )
                        .child(icon("icons/search.svg", 15.0, 15.0, if look_focused { theme.ice } else { theme.sub }))
                        .child(
                            txt(
                                13.5,
                                if look_query.is_empty() { theme.sub } else { theme.ink },
                                format_input_display(look_query, look_placeholder, false, look_focused),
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
                            bold_txt(12.5, theme.ice_hi, t("Look up"))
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
                                .whitespace_nowrap()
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
                                let price = top.price.map(|p| fmt::gil_amount(&crystal_core::format_gil(p))).unwrap_or_else(|| t("No recent price").into());
                                let stock = top.stock.map(|s| format!(" · {}", fmt::in_stock(s))).unwrap_or_default();
                                let extra = if sr.items.len() > 1 { fmt::view_matches(sr.items.len()) } else { t("Details").into() };
                                let safe_item = sanitize_ui_text(&top.item, 80, false);
                                (format!("{safe_item} ({}): {price}{stock}", snap.settings.ah_server), extra, false)
                            } else {
                                let safe_q = sanitize_ui_text(&sr.query, 64, false);
                                (fmt::no_ffxiah_matches(&safe_q), t("Retry").into(), true)
                            },
                            Err(err) => (sanitize_ui_text(err, 140, false), t("Details").into(), true),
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
                alert_banner(theme.warn, "icons/alert.svg", fmt::keyring_locked(&redact_sensitive_text(err, snap)))
                    .mt(px(14.0))
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .bg(theme.fill)
                    .child(action_btn("home-unlock-vault", t("Unlock keyring"), false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::UnlockVault, cx);
                    }))),
            )
        })
        .when(
            matches!(snap.release_update, ReleaseUpdateState::Available(_) | ReleaseUpdateState::Downloading { .. } | ReleaseUpdateState::Downloaded { .. } | ReleaseUpdateState::Applying { .. }),
            |el| {
                let (msg, mode) = match &snap.release_update {
                    ReleaseUpdateState::Available(rel) => (fmt::release_available(&rel.version), 1u8),
                    ReleaseUpdateState::Downloading { version } => (fmt::release_downloading(version), 2),
                    ReleaseUpdateState::Downloaded { version, .. } => (fmt::release_verified(version), 3),
                    ReleaseUpdateState::Applying { version } => (fmt::release_applying(version), 4),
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
                                    r.child(action_btn("home-dl-release", t("Download update"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::DownloadLauncherUpdate, cx);
                                    })))
                                })
                                .when(mode == 3, |r| {
                                    r.child(action_btn("home-apply-release", t("Install & Restart"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ApplyLauncherUpdate, cx);
                                    })))
                                    .child(action_btn("home-open-updates", t("Updates folder"), false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::OpenUpdatesFolder, cx);
                                    })))
                                }),
                        ),
                )
            },
        )
        .when(!show_before_play && snap.system_health.has_missing_critical(), |el| {
            let note = missing_runtime.clone().unwrap_or_else(|| t("Required Windows components are missing.").into());
            el.child(
                alert_banner(theme.warn, "icons/alert.svg", note)
                    .mt(px(10.0))
                    .px(px(14.0))
                    .py(px(9.0))
                    .rounded(px(10.0))
                    .bg(theme.fill)
                    .child(action_btn("home-fix-components", t("Fix in System"), false, theme, cx.listener(|this, _, _, cx| {
                        this.clear_transient_inputs();
                        this.page = Page::Settings;
                        this.settings_tab = SettingsTab::System;
                        cx.notify();
                    }))),
            )
        })
        .child(div().h(if small { px(42.0) } else { px(74.0) }))
        .when(show_before_play, |el| {
            let acc_status = if snap.accounts.is_empty() {
                t("None added yet.").to_string()
            } else {
                fmt::accounts_configured(snap.accounts.len())
            };
            let ffxi_status = snap.installations.first().map(|i| i.name.clone()).unwrap_or_else(|| t("Not selected").into());
            #[cfg(target_os = "windows")]
            let (env_ico, env_col, env_title, env_status, env_sub) = {
                let ready_components = [
                    snap.system_health.directplay.installed,
                    snap.system_health.directx9.installed,
                    snap.system_health.vcredist_x86.installed,
                ]
                .into_iter()
                .filter(|&ok| ok)
                .count();
                let win_status = missing_runtime.clone().unwrap_or_else(|| t("All required Windows runtimes ready.").into());
                (
                    if ready_components < 3 { "icons/alert.svg" } else { "icons/check.svg" },
                    if ready_components < 3 { theme.warn } else { theme.ok },
                    t("Windows components"),
                    win_status,
                    Some(fmt::components_ready(ready_components, 3)),
                )
            };
            #[cfg(not(target_os = "windows"))]
            let (env_ico, env_col, env_title, env_status, env_sub) = {
                let (ready, status, sub) = linux_onboarding_readiness(
                    primary_install,
                    snap.installer_status.linux_prefix.as_deref(),
                    snap.linux_compositor,
                );
                (
                    if ready { "icons/check.svg" } else { "icons/alert.svg" },
                    if ready { theme.ok } else { theme.warn },
                    t("Linux runtime"),
                    status,
                    sub,
                )
            };
            el.child(
                vstack(12.0)
                    .pb(px(22.0))
                    .child(bold_txt(15.5, theme.ink, t("Before you play")))
                    .child(
                        div()
                            .border_t_1()
                            .border_b_1()
                            .border_color(theme.hairline)
                            .py(px(16.0))
                            .flex()
                            .gap(px(20.0))
                            .child(before_play_col(
                                BeforePlayCol {
                                    ico: if snap.accounts.is_empty() { "icons/users.svg" } else { "icons/check.svg" },
                                    ico_color: if snap.accounts.is_empty() { theme.sub } else { theme.ok },
                                    title: t("Account"),
                                    status: acc_status,
                                    mono_sub: None,
                                    right_border: true,
                                },
                                action_btn("byp-import-acc", if snap.accounts.is_empty() { t("+ Add account") } else { t("Import accounts") }, false, theme, cx.listener(|this, _, _, cx| {
                                    if this.engine.snapshot().accounts.is_empty() {
                                        this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                                        this.open_selected_sheet(cx);
                                    } else {
                                        this.page = Page::Settings;
                                        this.settings_tab = SettingsTab::System;
                                        cx.notify();
                                    }
                                })),
                                theme,
                            ))
                            .child(before_play_col(
                                BeforePlayCol {
                                    ico: if snap.installations.is_empty() { "icons/alert.svg" } else { "icons/check.svg" },
                                    ico_color: if snap.installations.is_empty() { theme.warn } else { theme.ok },
                                    title: "FINAL FANTASY XI",
                                    status: ffxi_status,
                                    mono_sub: None,
                                    right_border: true,
                                },
                                action_btn("byp-open-dl", t("Open Downloads"), false, theme, cx.listener(|this, _, _, cx| {
                                    this.page = Page::Downloads;
                                    cx.notify();
                                })),
                                theme,
                            ))
                            .child(before_play_col(
                                BeforePlayCol {
                                    ico: env_ico,
                                    ico_color: env_col,
                                    title: env_title,
                                    status: env_status,
                                    mono_sub: env_sub,
                                    right_border: false,
                                },
                                action_btn("byp-view-sys", t("View"), false, theme, cx.listener(|this, _, _, cx| {
                                    this.page = Page::Settings;
                                    this.settings_tab = SettingsTab::System;
                                    cx.notify();
                                })),
                                theme,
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
                        .flex_wrap()
                        .gap_y(px(8.0))
                        .pb(px(12.0))
                        .mb(px(18.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            hstack(16.0)
                                .flex_wrap()
                                .gap_y(px(6.0))
                                .child(bold_txt(16.0, theme.ink, t("PlayOnline news")).whitespace_nowrap())
                                .children(filter_tabs.into_iter().map(|(filter, id_key, label)| {
                                    let active = snap.news_filter == filter;
                                    txt(13.0, if active { theme.ink } else { theme.sub }, label)
                                        .id(SharedString::from(format!("news-filter-{id_key}")))
                                        .whitespace_nowrap()
                                        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                        .hover(|s| s.text_color(theme.ink))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::SetNewsFilter(filter), cx);
                                        }))
                                })),
                        )
                        .child(
                            hstack(12.0)
                                .flex_shrink_0()
                                .when(snap.news_loading, |row| {
                                    row.child(if is_japanese() {
                                        txt(11.0, theme.faint, t("Syncing…")).whitespace_nowrap()
                                    } else {
                                        mono_txt(11.0, theme.faint, t("Syncing…")).whitespace_nowrap()
                                    })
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
                                            .child(txt(11.0, theme.warn, t("Offline · retry")).whitespace_nowrap()),
                                    )
                                })
                                .when(!small && (!is_japanese() || window_width >= 1420.0), |row| {
                                    row.when_some(version_stamp, |r, stamp| r.child(mono_txt(11.5, theme.sub, stamp).whitespace_nowrap()))
                                })
                                .child(icon_btn(
                                    "news-refresh-btn",
                                    "icons/refresh.svg",
                                    (14.0, 14.0),
                                    (26.0, 26.0),
                                    theme.sub,
                                    theme,
                                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RefreshNews, cx)),
                                ))
                                .child(
                                    hstack(6.0)
                                        .id("news-all-link")
                                        .whitespace_nowrap()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.gold)
                                        .hover(|s| s.text_color(theme.ink))
                                        .cursor_pointer()
                                        .on_click(|_, _, cx| open_url_in_browser(default_pol_news_url(), cx))
                                        .when(!small, |el| el.child(t("All news")))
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
                        .child(txt(13.0, theme.sub, t("Could not load PlayOnline news right now.")).flex_1().min_w_0())
                        .child(action_btn("news-empty-retry", t("Retry"), false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::RefreshNews, cx);
                        })).flex_shrink_0())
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
                                .child(div().h(px(2.5)).w_full().bg(kind_ink.opacity(if theme.light { 0.72 } else { 0.65 })))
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
                                                            pill_badge(
                                                                if is_japanese() {
                                                                    SharedString::from(short_kind_label(item.kind))
                                                                } else {
                                                                    SharedString::from(short_kind_label(item.kind).to_uppercase())
                                                                },
                                                                kind_ink,
                                                                false,
                                                            )
                                                            .rounded(px(999.0))
                                                            .border_1()
                                                            .border_color(kind_ink.opacity(0.28)),
                                                        )
                                                        .child(mono_txt(11.0, theme.sub, safe_date)),
                                                )
                                                .child(bold_txt(14.5, theme.ink, safe_title).line_height(px(20.5)))
                                                .child(txt(12.5, theme.ink2, teaser).line_height(px(18.5))),
                                        )
                                        .child(
                                            hstack(5.0)
                                                .child(bold_txt(12.0, theme.gold, t("Read notice")))
                                                .child(icon("icons/external-link.svg", 11.5, 11.5, theme.gold)),
                                        ),
                                )
                        }))
                        .into_any_element()
                })
                .when(!older_rows.is_empty(), |el| {
                    el.child(div().h(px(20.0)))
                        .child(hairline(theme))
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
                                .child(bold_txt(12.0, ink_for_kind(item.kind), short_kind_label(item.kind)).w(px(106.0)).flex_shrink_0().whitespace_nowrap())
                                .child(txt(13.5, theme.ink, safe_title).flex_1().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
                                .child(mono_txt(12.0, theme.sub, safe_date).flex_shrink_0())
                                .child(icon("icons/chevron-right.svg", 13.0, 13.0, theme.sub).flex_shrink_0())
                        }))
                }),
        )
        .when(snap.settings.show_lookbar && look_scope == 1 && ah_menu_open, |el| {
            let menu_left = if small { 32.0 + 440.0 - 246.0 } else { 40.0 + 580.0 - 246.0 };
            let menu_top = if small { 226.0 } else { 276.0 };
            el.child(
                popover_menu("lookbar-ah-dropdown", theme)
                    .left(px(menu_left))
                    .top(px(menu_top))
                    .w(px(168.0))
                    .max_h(px(280.0))
                    .overflow_y_scroll()
                    .p(px(5.0))
                    .children(FFXIAH_SERVERS.iter().map(|&(name, _)| {
                        let active = snap.settings.ah_server.eq_ignore_ascii_case(name);
                        let srv = name.to_string();
                        menu_check_item(
                            SharedString::from(format!("ah-srv-{name}")),
                            name,
                            active,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                this.ah_server_menu_open = false;
                                this.dispatch(EngineAction::SetAhServer(srv.clone()), cx);
                            }),
                        )
                    })),
            )
        })
}

#[cfg(any(not(target_os = "windows"), test))]
fn linux_onboarding_readiness(
    primary_install: Option<&crystal_core::Installation>,
    installer_prefix: Option<&std::path::Path>,
    linux_compositor: Option<crystal_core::LinuxCompositor>,
) -> (bool, String, Option<String>) {
    let has_prefix = primary_install
        .and_then(|i| i.wine_prefix.as_deref())
        .is_some_and(|p| !p.trim().is_empty())
        || installer_prefix.is_some();
    let has_custom_runner = primary_install
        .and_then(|i| i.proton_path.as_deref())
        .is_some_and(|p| !p.trim().is_empty());
    let session_tag = linux_compositor.map(|comp| {
        let proto = if comp.is_wayland() { "Wayland" } else { "X11" };
        if comp.label() == proto {
            proto.to_string()
        } else {
            format!("{} ({proto})", comp.label())
        }
    });
    if has_prefix {
        let status = if has_custom_runner {
            t("Custom Proton / Wine runner & prefix ready.").to_string()
        } else {
            t("Proton / Wine runner & prefix ready.").to_string()
        };
        let sub = Some(match session_tag {
            Some(sess) => format!("{sess} · Wine / Proton"),
            None => t("Wine / Proton · DXVK").to_string(),
        });
        (true, status, sub)
    } else {
        (
            false,
            t("Configure a Wine / Proton prefix in System.").to_string(),
            session_tag,
        )
    }
}

struct BeforePlayCol {
    ico: &'static str,
    ico_color: Hsla,
    title: &'static str,
    status: String,
    mono_sub: Option<String>,
    right_border: bool,
}

fn before_play_col(p: BeforePlayCol, btn: Stateful<Div>, theme: SkylineTheme) -> Div {
    vstack(12.0)
        .flex_1()
        .min_w_0()
        .justify_between()
        .when(p.right_border, |d| d.pr(px(16.0)).border_r_1().border_color(theme.hairline))
        .child(
            vstack(4.0)
                .child(hstack(7.0).child(icon(p.ico, 14.0, 14.0, p.ico_color)).child(bold_txt(13.5, theme.ink, p.title)))
                .child(txt(12.5, theme.sub, p.status))
                .when_some(p.mono_sub, |c, s| c.child(mono_txt(11.0, theme.faint, s))),
        )
        .child(btn)
}

fn short_kind_label(kind: NewsKind) -> &'static str {
    if is_japanese() {
        kind.label()
    } else {
        match kind {
            NewsKind::Update => "Update",
            NewsKind::Event => "Event",
            NewsKind::Maintenance => "Maintenance",
            NewsKind::Topic => "Community",
        }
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
    bold_txt(13.0, if active { theme.ink } else { theme.sub }, label)
        .id(SharedString::from(format!("look-seg-{idx}")))
        .h_full()
        .px(px(11.0))
        .rounded(px(6.0))
        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .flex()
        .items_center()
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.look_scope = idx;
            this.ah_server_menu_open = false;
            cx.notify();
        }))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn linux_onboarding_readiness_uses_linux_wording_without_windows_components() {
        let prefix = std::path::Path::new("/tmp/crystal-prefix");
        let (ready, status, sub) = linux_onboarding_readiness(
            None,
            Some(prefix),
            Some(crystal_core::LinuxCompositor::Niri),
        );
        assert!(ready);
        assert!(status.contains("Proton / Wine"));
        assert!(!status.contains("Windows"));
        assert!(!status.contains("DirectPlay"));
        let sub_text = sub.expect("linux onboarding subtitle should be populated");
        assert!(sub_text.contains("Niri (Wayland)"));
        assert!(!sub_text.contains("of 3"));

        let (ready_no_pfx, status_no_pfx, sub_no_pfx) =
            linux_onboarding_readiness(None, None, Some(crystal_core::LinuxCompositor::X11Other));
        assert!(!ready_no_pfx);
        assert!(status_no_pfx.contains("Wine / Proton prefix"));
        assert_eq!(sub_no_pfx.as_deref(), Some("X11"));
    }
}
