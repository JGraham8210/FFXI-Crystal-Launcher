use crate::theme::SkylineTheme;
use crystal_core::{i18n_fmt as fmt, is_japanese, t, VanaClock};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Renders the Home atmospheric wash, FFXI crowd silhouette, and bottom dissolve.
pub fn render_sky_backdrop(theme: SkylineTheme, _clock: &VanaClock, small: bool) -> impl IntoElement {
    let sky_h = if small { px(324.0) } else { px(424.0) };
    let crowd_w = if small { px(760.0) } else { px(1060.0) };
    let crowd_h = if small { px(296.0) } else { px(412.0) };
    let mode = if theme.light { "light" } else { "dark" };

    let wash_img = SharedString::from(format!("ui/chronicle-wash-{mode}.png"));
    let crowd_img = SharedString::from(format!("sky-tinted/chronicle-{mode}/crowd"));

    div()
        .absolute()
        .top_0()
        .left_0()
        .right_0()
        .h(sky_h)
        .overflow_hidden()
        .bg(theme.bg)
        .child(
            img(wash_img)
                .absolute()
                .inset_0()
                .w_full()
                .h_full()
                .object_fit(ObjectFit::Fill),
        )
        .child(
            img(crowd_img)
                .absolute()
                .right(px(-14.0))
                .bottom(px(22.0))
                .w(crowd_w)
                .h(crowd_h)
                .opacity(if theme.light { 0.22 } else { 0.38 })
                .object_fit(ObjectFit::Contain),
        )
        .child(
            div()
                .absolute()
                .right(if small { px(28.0) } else { px(40.0) })
                .bottom(px(26.0))
                .text_size(px(9.5))
                .text_color(theme.faint.opacity(0.65))
                .child("FINAL FANTASY XI © SQUARE ENIX"),
        )
}

/// Renders the Home hero: FFXI wordmark, greeting, rule, and Vana'diel/Earth clock.
pub fn render_sky_hero(
    theme: SkylineTheme,
    clock: &VanaClock,
    greeting: &str,
    small: bool,
) -> impl IntoElement {
    let wordmark = if theme.light {
        if small {
            "sky/wordmark-light-408.png"
        } else {
            "sky/wordmark-light-504.png"
        }
    } else if small {
        "sky/wordmark-dark-408.png"
    } else {
        "sky/wordmark-dark-504.png"
    };
    let rule_img = if theme.light {
        "ui/gold-rule-light.png"
    } else {
        "ui/gold-rule-dark.png"
    };
    let earth_time = clock.earth_time_string();
    let hero_greeting = if greeting == "Welcome back to Vana'diel." {
        fmt::local_greeting()
    } else {
        greeting
    };

    div()
        .flex()
        .flex_col()
        .items_start()
        .child(
            img(SharedString::from(wordmark))
                .w(if small { px(204.0) } else { px(252.0) })
                .h(if small { px(42.0) } else { px(52.0) })
                .object_fit(ObjectFit::Fill),
        )
        .child(div().h(if small { px(12.0) } else { px(16.0) }))
        .child(
            div()
                .font_family(SkylineTheme::FONT_SERIF)
                .when(!is_japanese(), |el| el.italic())
                .text_size(if small { px(28.0) } else { px(36.0) })
                .line_height(if small { px(32.0) } else { px(41.0) })
                .text_color(theme.ink)
                .child(hero_greeting.to_string()),
        )
        .child(
            div()
                .mt(px(11.0))
                .mb(px(10.0))
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .text_size(px(9.0))
                        .line_height(px(10.0))
                        .text_color(theme.gold)
                        .child("◆"),
                )
                .child(
                    img(SharedString::from(rule_img))
                        .w(if small { px(220.0) } else { px(320.0) })
                        .h(px(1.5))
                        .object_fit(ObjectFit::Fill),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .h(px(22.0))
                .gap(px(8.0))
                .whitespace_nowrap()
                .child(
                    div()
                        .w(px(7.5))
                        .h(px(7.5))
                        .rounded(px(4.0))
                        .bg(theme.weekday_element(clock.weekday)),
                )
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(theme.sub)
                        .child(t("Vana'diel")),
                )
                .child(
                    div()
                        .font_family(SkylineTheme::FONT_MONO)
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.ink)
                        .child(clock.time_string()),
                )
                .child(div().text_size(px(12.0)).text_color(theme.gold).child("·"))
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.ink2)
                        .child(fmt::vana_weekday(clock.weekday)),
                )
                .child(div().text_size(px(12.0)).text_color(theme.gold).child("·"))
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(theme.ink2)
                        .child(fmt::vana_moon_phase(clock.moon_name, clock.moon_percent)),
                )
                .child(div().text_size(px(12.0)).text_color(theme.gold).child("·"))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.sub)
                                .child(t("Earth")),
                        )
                        .child(
                            div()
                                .font_family(SkylineTheme::FONT_MONO)
                                .text_size(px(12.5))
                                .text_color(theme.ink2)
                                .child(earth_time),
                        ),
                ),
        )
}
