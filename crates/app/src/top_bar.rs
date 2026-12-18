use crate::settings_page::SettingsTab;
use crate::theme::SkylineTheme;
use crate::widgets::{attach_window_drag, hstack, icon, icon_btn};
use crate::{open_url_in_browser, CrystalApp, Page};
use crystal_core::{is_japanese, t, AppSnapshot, EngineAction};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

fn top_bar_show_pill_labels(window_width: f32, japanese: bool, show_csd_controls: bool) -> bool {
    let min_width = match (show_csd_controls, japanese) {
        (true, true) => 1400.0,
        (true, false) => 1340.0,
        (false, true) => 1260.0,
        (false, false) => 1220.0,
    };
    window_width >= min_width
}

pub(crate) struct TopBarLayout {
    pub(crate) window_width: f32,
    pub(crate) small: bool,
    pub(crate) on_home: bool,
    pub(crate) show_csd_controls: bool,
    pub(crate) can_minimize: bool,
    pub(crate) can_maximize: bool,
}

impl CrystalApp {
    pub(crate) fn render_top_bar(
        &self,
        snap: &AppSnapshot,
        theme: SkylineTheme,
        layout: TopBarLayout,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let TopBarLayout {
            window_width,
            small,
            on_home,
            show_csd_controls,
            can_minimize,
            can_maximize,
        } = layout;
        let show_pill_labels =
            !small && top_bar_show_pill_labels(window_width, is_japanese(), show_csd_controls);
        let left_gutter = if small {
            16.0
        } else if show_pill_labels {
            40.0
        } else {
            28.0
        };
        let tab_gap = if small {
            10.0
        } else if show_pill_labels {
            26.0
        } else {
            20.0
        };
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
            .child(attach_window_drag(
                div()
                    .id("top-drag-left")
                    .flex_shrink_0()
                    .w(px(left_gutter))
                    .h_full(),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_hidden()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(tab_gap))
                            .children(tabs.into_iter().map(|(page, id_key, label, badge)| {
                                let active = self.page == page;
                                div()
                                    .id(SharedString::from(format!("tab-{id_key}")))
                                    .relative()
                                    .h(px(44.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(7.0))
                                    .whitespace_nowrap()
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
                                            .whitespace_nowrap()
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
                    .child(attach_window_drag(
                        div().id("top-drag-spacer").flex_1().min_w_0().h_full(),
                    )),
            )
            .child(
                div()
                    .flex_shrink_0()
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
                            .px(if show_pill_labels { px(10.0) } else { px(8.0) })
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
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.page = Page::Settings;
                                this.settings_tab = SettingsTab::Controller;
                                cx.notify();
                            }))
                            .child(icon("icons/gamepad.svg", 14.0, 14.0, theme.ice_hi))
                            .when(show_pill_labels, |el| {
                                el.child(
                                    div()
                                        .text_size(px(12.0))
                                        .whitespace_nowrap()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.ice_hi)
                                        .child(t("Controller")),
                                )
                            })
                    })
                    .child(icon_btn(
                        "top-discord-btn",
                        "icons/discord.svg",
                        (15.0, 12.0),
                        (30.0, 28.0),
                        theme.ink2,
                        theme,
                        |_, _, cx| open_url_in_browser("https://discord.gg/b344cmuy7y", cx),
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
                            .px(if show_pill_labels { px(9.0) } else { px(8.0) })
                            .rounded(px(6.5))
                            .hover(move |s| s.bg(theme.fill))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .whitespace_nowrap()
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
                            .when(show_pill_labels, |el| {
                                el.child(
                                    div()
                                        .text_size(px(12.0))
                                        .whitespace_nowrap()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.ink)
                                        .child(if theme.light {
                                            t("Obsidian Dark")
                                        } else {
                                            t("Vellum Light")
                                        }),
                                )
                            }),
                    ),
            )
            .when(!show_csd_controls, |bar| bar.pr(px(12.0)))
            .when(show_csd_controls, |bar| {
                bar.child(div().flex_shrink_0().mx(px(6.0)).w(px(1.0)).h(px(16.0)).bg(theme.line))
                    .child(
                        hstack(0.0)
                            .flex_shrink_0()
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

pub(crate) fn render_linux_csd_resize_grips(root: Stateful<Div>, tiling: Tiling) -> Stateful<Div> {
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
                .right(px(4.0))
                .h(px(4.0)),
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
                .top(px(4.0))
                .bottom(px(10.0))
                .w(px(4.0)),
        )
    })
    .when(!tiling.top && !tiling.left, |el| {
        el.child(
            edge(
                "csd-resize-nw",
                ResizeEdge::TopLeft,
                CursorStyle::ResizeUpLeftDownRight,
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
                CursorStyle::ResizeUpRightDownLeft,
            )
            .top_0()
            .right_0()
            .w(px(4.0))
            .h(px(4.0)),
        )
    })
    .when(!tiling.bottom && !tiling.left, |el| {
        el.child(
            edge(
                "csd-resize-sw",
                ResizeEdge::BottomLeft,
                CursorStyle::ResizeUpRightDownLeft,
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
                CursorStyle::ResizeUpLeftDownRight,
            )
            .bottom_0()
            .right_0()
            .w(px(10.0))
            .h(px(10.0)),
        )
    })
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
        .flex_shrink_0()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn top_bar_pill_label_breakpoints_prevent_csd_overflow_in_en_and_ja() {
        // 900 px minimum & 1180 px small-breakpoint transition never expand labels.
        for width in [900.0, 990.0, 1180.0] {
            assert!(!top_bar_show_pill_labels(width, false, true));
            assert!(!top_bar_show_pill_labels(width, true, true));
            assert!(!top_bar_show_pill_labels(width, false, false));
            assert!(!top_bar_show_pill_labels(width, true, false));
        }
        // 1080p @ 150% DPI (1248 px) and 1366x768 (1334 px) with Windows CSD keep labels compact.
        assert!(!top_bar_show_pill_labels(1248.0, false, true));
        assert!(!top_bar_show_pill_labels(1248.0, true, true));
        assert!(!top_bar_show_pill_labels(1334.0, false, true));
        assert!(!top_bar_show_pill_labels(1334.0, true, true));
        // Standard 1440 px desktop shows full pill labels in both EN and JA.
        assert!(top_bar_show_pill_labels(1440.0, false, true));
        assert!(top_bar_show_pill_labels(1440.0, true, true));
        // Non-CSD (Linux) can show EN labels at 1248 px while keeping JA compact until 1260 px.
        assert!(top_bar_show_pill_labels(1248.0, false, false));
        assert!(!top_bar_show_pill_labels(1248.0, true, false));
        assert!(top_bar_show_pill_labels(1260.0, true, false));
    }
}

