use crate::assets::PolPortraitSource;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, format_input_display, hbetween, hstack, icon, icon_btn,
    modal_shell, mono_txt, pill_badge, portrait_badge, redact_sensitive_text, sanitize_ui_text,
    seg_options, txt, vstack, PORTRAIT_EMBLEMS,
};
use crate::{open_url_in_browser, url_encode, CrystalApp};
use crystal_core::{
    ffxiah_server_id, i18n_fmt as fmt, is_japanese, t, AppSnapshot, EngineAction,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub fn render_ah_lookup_modal(
    snap: &AppSnapshot,
    query: &str,
    focused: bool,
    stack: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let server = snap.settings.ah_server.clone();
    let sid = ffxiah_server_id(&server);
    let search_url = format!("https://www.ffxiah.com/search/item?q={}&sid={sid}", url_encode(query.trim()));
    let (url_err, url_trunc) = (search_url.clone(), search_url.clone());

    let body_el = if snap.market_searching {
        vstack(6.0)
            .py(px(28.0))
            .items_center()
            .child(bold_txt(13.5, theme.ice_hi, fmt::searching_ffxiah(&server)))
            .child(txt(12.0, theme.sub, t("Fetching live prices and stock in parallel.")))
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
                            let price_txt = q.price.map(|p| fmt::gil_amount(&crystal_core::format_gil(p))).unwrap_or_else(|| t("No recent price").into());
                            let stock_txt = match q.stock {
                                Some(0) => t("0 in stock").into(),
                                Some(n) => fmt::in_stock(n),
                                None => t("Stock n/a").into(),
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
                                                .child(bold_txt(13.5, theme.ink, sanitize_ui_text(&q.item, 120, false)).overflow_hidden().whitespace_nowrap())
                                                .when(q.stack, |r| r.child(pill_badge(t("Stack"), theme.sub, !is_japanese()))),
                                        )
                                        .when_some(q.item_id, |c, id| {
                                            let tag = if q.last_sale { t("last sale") } else { t("median") };
                                            let sub_str = format!("#{id} · {tag}");
                                            c.child(if is_japanese() {
                                                txt(10.5, theme.faint, sub_str)
                                            } else {
                                                mono_txt(10.5, theme.faint, sub_str)
                                            })
                                        }),
                                )
                                .child(
                                    vstack(2.0)
                                        .flex_shrink_0()
                                        .items_end()
                                        .child({
                                            let col = if q.price.is_some() { theme.gold } else { theme.sub };
                                            let el = if is_japanese() {
                                                txt(13.0, col, price_txt)
                                            } else {
                                                mono_txt(13.0, col, price_txt)
                                            };
                                            el.font_weight(FontWeight::BOLD)
                                        })
                                        .child({
                                            let col = if has_stock { theme.ok } else { theme.faint };
                                            let s = format!("{stock_txt}  ↗");
                                            if is_japanese() {
                                                txt(11.0, col, s)
                                            } else {
                                                mono_txt(11.0, col, s)
                                            }
                                        }),
                                )
                        })),
                )
                .when(sr.truncated, |col| {
                    col.child(
                        hbetween(8.0)
                            .pt(px(6.0))
                            .child(txt(11.5, theme.faint, fmt::showing_top_matches(sr.items.len())))
                            .child(
                                bold_txt(11.5, theme.ice_hi, t("All results on FFXIAH ↗"))
                                    .id("ah-modal-full-search")
                                    .cursor_pointer()
                                    .on_click(move |_, _, cx| open_url_in_browser(&url_trunc, cx)),
                            ),
                    )
                })
                .into_any_element(),
            Ok(_) => txt(13.0, theme.sub, t("No matching FFXIAH items found.")).py(px(22.0)).into_any_element(),
            Err(err) => alert_banner(theme.warn, "icons/alert.svg", redact_sensitive_text(&sanitize_ui_text(err, 240, false), snap))
                .p(px(14.0))
                .child(
                    bold_txt(12.0, theme.ice_hi, t("Open FFXIAH ↗"))
                        .id("ah-modal-fallback-link")
                        .flex_shrink_0()
                        .cursor_pointer()
                        .on_click(move |_, _, cx| open_url_in_browser(&url_err, cx)),
                )
                .into_any_element(),
        }
    } else {
        txt(12.5, theme.sub, t("Enter an item name or ID above and press Enter.")).py(px(18.0)).into_any_element()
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
                            .child(bold_txt(16.0, theme.ink, t("FFXIAH Lookup")))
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
                                seg_options(
                                    "ah-mode",
                                    28.0,
                                    [(false, t("Single"), !stack), (true, t("Stack"), stack)],
                                    theme,
                                    |target, this, cx| {
                                        if this.ah_stack != target {
                                            this.ah_stack = target;
                                            let q = this.look_query.trim().to_string();
                                            if !q.is_empty() {
                                                this.dispatch(EngineAction::LookupMarketQuote { query: q, stack: target }, cx);
                                            } else {
                                                cx.notify();
                                            }
                                        }
                                    },
                                    cx,
                                )
                                .w(px(156.0)),
                            )
                            .child(icon_btn("ah-modal-close", "icons/win-close.svg", (12.0, 12.0), (28.0, 28.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                                this.ah_modal_open = false;
                                this.look_focused = false;
                                cx.notify();
                            }))),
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
                        txt(13.0, if query.is_empty() { theme.sub } else { theme.ink }, format_input_display(query, t("Refine item name or ID…"), false, focused))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap(),
                    )
                    .child(
                        bold_txt(11.5, theme.ice_hi, t("Search"))
                            .id("ah-modal-search-btn")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(theme.ice.opacity(0.45))
                            .bg(theme.badge)
                            .hover(|s| s.border_color(theme.ice))
                            .whitespace_nowrap()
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
                        bold_txt(12.0, theme.ice, t("Open FFXIAH in browser ↗"))
                            .id("ah-modal-open-web")
                            .hover(|s| s.text_color(theme.ice_hi))
                            .cursor_pointer()
                            .on_click(move |_, _, cx| open_url_in_browser(&search_url, cx)),
                    )
                    .child(action_btn("ah-modal-done", t("Close"), false, theme, cx.listener(|this, _, _, cx| {
                        this.ah_modal_open = false;
                        this.look_focused = false;
                        cx.notify();
                    }))),
            ),
    )
}

pub fn render_portrait_picker_modal(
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
                            .child(bold_txt(17.0, theme.ink, t("Account portrait")))
                            .child(txt(12.5, theme.sub, acc.display_name.clone())),
                    )
                    .child(
                        hstack(8.0)
                            .when(current.is_some(), |r| {
                                r.child(action_btn("portrait-clear-btn", t("Clear"), false, theme, cx.listener(move |this, _, _, cx| {
                                    this.portrait_picker_idx = None;
                                    this.dispatch(EngineAction::SetAccountPortrait { idx, portrait: None }, cx);
                                })))
                            })
                            .child(icon_btn("portrait-picker-x", "icons/win-close.svg", (12.0, 12.0), (28.0, 28.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                                this.portrait_picker_idx = None;
                                cx.notify();
                            }))),
                    ),
            )
            .when(has_pol, |el| {
                el.child(
                    hbetween(10.0)
                        .child(
                            seg_options(
                                "portrait-tab",
                                32.0,
                                [(0u8, t("PlayOnline"), active_tab == 0), (1u8, t("Job emblems"), active_tab == 1)],
                                theme,
                                |tab_idx, this, cx| {
                                    this.portrait_picker_tab = tab_idx;
                                    cx.notify();
                                },
                                cx,
                            )
                            .w(px(248.0)),
                        )
                        .when(active_tab == 0, |r| {
                            let page_lbl = fmt::page_slash(clamped_page + 1, total_pages);
                            r.child(if is_japanese() {
                                txt(11.5, theme.faint, page_lbl)
                            } else {
                                mono_txt(11.5, theme.faint, page_lbl)
                            })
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
                                this.dispatch(EngineAction::SetAccountPortrait { idx, portrait: Some(code.clone()) }, cx);
                            }))
                            .child(img(asset_path).w_full().h_full().rounded(px(5.0)).object_fit(ObjectFit::Cover))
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
                            .child(txt(10.5, theme.sub, t("None"))),
                    )
                    .children(PORTRAIT_EMBLEMS.iter().map(|&(code, _, _)| {
                        let active = current.is_some_and(|c| c.eq_ignore_ascii_case(code));
                        let code_str = code.to_string();
                        tile(SharedString::from(format!("portrait-opt-{code}")), active)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.portrait_picker_idx = None;
                                this.dispatch(EngineAction::SetAccountPortrait { idx, portrait: Some(code_str.clone()) }, cx);
                            }))
                            .child(portrait_badge(code, 34.0, theme))
                            .child(txt(10.0, if active { theme.ice_hi } else { theme.sub }, fmt::job_emblem_label(code)))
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
                                action_btn("portrait-page-prev", t("← Previous"), false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_prev {
                                        this.portrait_picker_page = clamped_page - 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_prev, |b| b.opacity(0.42)),
                            )
                            .child(
                                action_btn("portrait-page-next", t("Next →"), false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_next {
                                        this.portrait_picker_page = clamped_page + 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_next, |b| b.opacity(0.42)),
                            )
                            .into_any_element()
                    } else {
                        txt(11.5, theme.faint, t("Displayed beside this account in the rail, sheet & friends.")).into_any_element()
                    })
                    .child(action_btn("portrait-picker-done", t("Close"), true, theme, cx.listener(|this, _, _, cx| {
                        this.portrait_picker_idx = None;
                        cx.notify();
                    }))),
            ),
    )
}
