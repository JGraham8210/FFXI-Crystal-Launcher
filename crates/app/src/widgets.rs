mod domain;
pub use domain::*;
pub use crate::sanitize::{
    is_bidi_control, redact_sensitive_text, redact_user_path, sanitize_ui_text,
};
use crate::theme::SkylineTheme;
use crate::CrystalApp;
use crystal_core::t;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[inline]
pub fn vstack(gap: f32) -> Div {
    div().flex().flex_col().gap(px(gap))
}

#[inline]
pub fn hstack(gap: f32) -> Div {
    div().flex().items_center().gap(px(gap))
}

#[inline]
pub fn hbetween(gap: f32) -> Div {
    div().flex().items_center().justify_between().gap(px(gap))
}

#[inline]
pub fn hairline(theme: SkylineTheme) -> Div {
    div().h(px(1.0)).w_full().bg(theme.hairline)
}

#[inline]
pub fn pane_title(title: &'static str, theme: SkylineTheme) -> Div {
    bold_txt(18.0, theme.ink, t(title))
}

#[inline]
pub fn card(pad: f32, gap: f32, theme: SkylineTheme) -> Div {
    vstack(gap)
        .p(px(pad))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.fill)
}

pub fn card_heading(title: &'static str, desc: impl Into<SharedString>, theme: SkylineTheme) -> Div {
    vstack(2.0)
        .flex_1()
        .min_w_0()
        .child(bold_txt(14.5, theme.ink, t(title)))
        .child(txt(12.0, theme.sub, desc.into()))
}

#[inline]
pub fn txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div().text_size(px(size)).text_color(color).child(content.into())
}

#[inline]
pub fn bold_txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(size))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(content.into())
}

#[inline]
pub fn mono_txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div()
        .font_family(SkylineTheme::FONT_MONO)
        .text_size(px(size))
        .text_color(color)
        .child(content.into())
}

#[inline]
pub fn progress_bar(percent: u8, height: f32, fill: Hsla, track: Hsla) -> Div {
    div()
        .w_full()
        .h(px(height))
        .rounded(px(height * 0.5))
        .bg(track)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative((percent.min(100) as f32) / 100.0))
                .bg(fill),
        )
}

/// Attaches client-side window drag, double-click zoom, and right-click system menu behavior.
pub fn attach_window_drag(el: Stateful<Div>) -> Stateful<Div> {
    let el = el.window_control_area(WindowControlArea::Drag);
    #[cfg(not(target_os = "windows"))]
    {
        el.on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
            if ev.click_count >= 2 {
                window.zoom_window();
            } else {
                window.start_window_move();
            }
        })
        .on_mouse_down(MouseButton::Right, |ev: &MouseDownEvent, window, _| {
            if window.window_controls().window_menu {
                window.show_window_menu(ev.position);
            }
        })
    }
    #[cfg(target_os = "windows")]
    {
        el
    }
}

/// Dimmed backdrop and centered modal dialog with outside-click dismissal.
pub fn modal_shell(
    id_prefix: &'static str,
    width: f32,
    theme: SkylineTheme,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    body: Div,
) -> Stateful<Div> {
    div()
        .id(SharedString::from(format!("{id_prefix}-backdrop")))
        .absolute()
        .inset_0()
        .occlude()
        .bg(hsla(0.0, 0.0, 0.0, 0.62))
        .flex()
        .items_center()
        .justify_center()
        .on_click(on_close)
        .child(
            body.id(SharedString::from(format!("{id_prefix}-dialog")))
                .w(px(width))
                .p(px(20.0))
                .rounded(px(14.0))
                .border_1()
                .border_color(theme.line)
                .bg(theme.rail)
                .shadow_lg()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation()),
        )
}

/// Monochrome SVG icon with explicit color (required by GPUI `svg()`).
pub fn icon(path: &'static str, w: f32, h: f32, color: Hsla) -> Svg {
    svg().path(path).w(px(w)).h(px(h)).text_color(color)
}

pub fn icon_btn(
    id: impl Into<ElementId>,
    path: &'static str,
    icon_size: (f32, f32),
    btn_size: (f32, f32),
    color: Hsla,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(btn_size.0))
        .h(px(btn_size.1))
        .rounded(px(7.0))
        .flex()
        .items_center()
        .justify_center()
        .hover(move |s| s.bg(theme.fill))
        .active(move |s| s.bg(theme.fill2).opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(icon(path, icon_size.0, icon_size.1, color))
}

/// Non-interactive checkbox square visual.
pub fn checkbox_visual(size_px: f32, radius_px: f32, checked: bool, theme: SkylineTheme) -> Div {
    let check_sz = (size_px - 5.0).clamp(10.0, 12.0);
    div()
        .w(px(size_px))
        .h(px(size_px))
        .flex_shrink_0()
        .rounded(px(radius_px))
        .border_1()
        .border_color(if checked { theme.ice } else { theme.line })
        .bg(if checked { theme.ice } else { theme.field })
        .flex()
        .items_center()
        .justify_center()
        .when(checked, |el| {
            el.child(icon("icons/check.svg", check_sz, check_sz, theme.ice_ink))
        })
}

pub fn checkbox(
    id: impl Into<ElementId>,
    size_px: f32,
    radius_px: f32,
    checked: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    checkbox_visual(size_px, radius_px, checked, theme)
        .id(id)
        .hover(move |s| s.bg(if checked { theme.ice_hi } else { theme.fill2 }).border_color(theme.ice))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
}

/// Interactive checkbox paired with a text label.
pub fn labeled_checkbox(
    id: impl Into<ElementId>,
    label: &'static str,
    checked: bool,
    compact: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let (gap, box_sz, radius, font_sz, color) = if compact {
        (7.0, 16.0, 4.0, 12.5, theme.ink2)
    } else {
        (10.0, 18.0, 5.0, 13.5, theme.ink)
    };
    hstack(gap)
        .id(id)
        .px(px(4.0))
        .py(px(2.0))
        .rounded(px(6.0))
        .hover(move |s| s.bg(theme.fill2))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(checkbox_visual(box_sz, radius, checked, theme))
        .child(txt(font_sz, color, t(label)).min_w_0())
}

pub fn flat_toggle_row(
    id: impl Into<ElementId>,
    title: &'static str,
    desc: &'static str,
    on: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let desc = t(desc);
    hbetween(16.0)
        .id(id)
        .py(px(14.0))
        .border_b_1()
        .border_color(theme.hairline)
        .hover(move |s| s.bg(theme.fill2))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(txt(14.0, theme.ink, t(title)).font_weight(FontWeight::MEDIUM))
                .when(!desc.is_empty(), |el| el.child(txt(12.5, theme.sub, desc))),
        )
        .child(toggle_switch(on, theme))
}

pub fn left_toggle_row(
    id: impl Into<ElementId>,
    title: &'static str,
    desc: &'static str,
    on: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let desc = t(desc);
    div()
        .id(id)
        .flex()
        .items_start()
        .gap(px(14.0))
        .px(px(6.0))
        .py(px(4.0))
        .rounded(px(7.0))
        .hover(move |s| s.bg(theme.fill2))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(div().pt(px(1.0)).child(toggle_switch(on, theme)))
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(txt(13.5, theme.ink, t(title)).font_weight(FontWeight::MEDIUM))
                .when(!desc.is_empty(), |el| el.child(txt(12.0, theme.sub, desc))),
        )
}

pub fn toggle_switch(on: bool, theme: SkylineTheme) -> Div {
    let off_track = if theme.light {
        theme.line
    } else {
        rgb(0x282E3B).into()
    };
    let off_knob = if theme.light {
        rgb(0xFFFFFF).into()
    } else {
        rgb(0xB8B2A6).into()
    };
    div()
        .w(px(38.0))
        .h(px(22.0))
        .flex_shrink_0()
        .rounded(px(11.0))
        .p(px(2.5))
        .bg(if on { theme.ice } else { off_track })
        .flex()
        .items_center()
        .when(on, |el| el.justify_end())
        .child(
            div()
                .w(px(17.0))
                .h(px(17.0))
                .rounded(px(8.5))
                .bg(if on { theme.ice_ink } else { off_knob }),
        )
}

pub fn subnav_item(
    id: impl Into<ElementId>,
    icon_path: &'static str,
    title: &'static str,
    subtitle: Option<String>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hstack(12.0)
        .id(id)
        .w_full()
        .px(px(14.0))
        .py(if subtitle.is_some() { px(12.0) } else { px(11.0) })
        .rounded(px(10.0))
        .bg(if active {
            theme.fill
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .hover(move |s| s.bg(theme.fill))
        .active(move |s| s.bg(theme.fill2).opacity(0.86))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            icon(
                icon_path,
                16.0,
                16.0,
                if active { theme.ice } else { theme.sub },
            )
            .flex_shrink_0(),
        )
        .child(
            vstack(1.5)
                .flex_1()
                .min_w_0()
                .child(bold_txt(
                    13.5,
                    if active { theme.ink } else { theme.ink2 },
                    t(title),
                ))
                .when_some(subtitle, |el, sub| el.child(txt(12.0, theme.sub, sub))),
        )
}

pub fn action_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    primary: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(12.0))
        .py(px(6.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if primary { theme.ice } else { theme.line })
        .bg(if primary { theme.ice } else { theme.fill })
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(if primary { theme.ice_ink } else { theme.ink })
        .hover(move |s| s.bg(if primary { theme.ice_hi } else { theme.fill2 }))
        .active(move |s| s.bg(if primary { theme.ice } else { theme.field }).opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
}

pub fn danger_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(14.0))
        .py(px(7.0))
        .rounded(px(8.0))
        .bg(theme.danger)
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ice_ink)
        .hover(|s| s.opacity(0.9))
        .active(|s| s.opacity(0.76))
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
}

/// Segmented control shell.
pub fn seg_bar(height: f32, theme: SkylineTheme) -> Div {
    hstack(0.0)
        .h(px(height))
        .p(px(3.0))
        .rounded(px(if height >= 36.0 { 9.0 } else { 8.0 }))
        .bg(theme.field)
        .border_1()
        .border_color(theme.hairline)
}

/// Individual segment button inside `seg_bar`.
pub fn seg_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    bold_txt(12.0, if active { theme.ink } else { theme.sub }, label)
        .id(id)
        .flex_1()
        .min_w_0()
        .h_full()
        .px(px(4.0))
        .overflow_hidden()
        .rounded(px(6.0))
        .bg(if active {
            theme.fill2
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .flex()
        .items_center()
        .justify_center()
        .whitespace_nowrap()
        .text_ellipsis()
        .hover(move |s| s.text_color(theme.ink))
        .active(move |s| s.bg(theme.fill2).opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
}

/// Builds a complete segmented control from `(value, label, active)` tuples.
pub fn seg_options<T, L>(
    id_prefix: &str,
    height: f32,
    items: impl IntoIterator<Item = (T, L, bool)>,
    theme: SkylineTheme,
    on_select: impl Fn(T, &mut CrystalApp, &mut Context<CrystalApp>) + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div
where
    T: Clone + 'static,
    L: Into<SharedString>,
{
    seg_bar(height, theme).children(items.into_iter().enumerate().map(|(i, (val, label, active))| {
        seg_item(
            SharedString::from(format!("{id_prefix}-{i}")),
            label,
            active,
            theme,
            cx.listener(move |this, _, _, cx| on_select(val.clone(), this, cx)),
        )
    }))
}

/// Shared dropdown trigger field with trailing chevron.
pub fn dropdown_trigger(
    id: impl Into<ElementId>,
    value: impl Into<SharedString>,
    open: bool,
    height: f32,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(8.0)
        .id(id)
        .h(px(height))
        .px(px(12.0))
        .overflow_hidden()
        .rounded(px(8.0))
        .border_1()
        .border_color(if open { theme.ice } else { theme.line })
        .bg(theme.field)
        .hover(move |s| s.bg(theme.fill))
        .active(move |s| s.bg(theme.fill2).opacity(0.85))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            txt(12.5, theme.ink, value)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis(),
        )
        .child(icon("icons/chevron-down.svg", 12.5, 12.5, theme.sub).flex_shrink_0())
}

/// Floating popover menu surface (positioned by caller via `.top(...)`, `.left(...)`, `.right(...)`, `.w(...)`).
pub fn popover_menu(id: impl Into<ElementId>, theme: SkylineTheme) -> Stateful<Div> {
    vstack(2.0)
        .id(id)
        .absolute()
        .occlude()
        .p(px(6.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.rail)
        .shadow_lg()
}

/// Inline expanded dropdown menu box.
pub fn inline_menu(theme: SkylineTheme) -> Div {
    vstack(1.0)
        .p(px(5.0))
        .rounded(px(9.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.bg)
}

/// Selectable menu option with active checkmark.
pub fn menu_check_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(8.0)
        .id(id)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(6.0))
        .bg(if active {
            theme.fill2
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .hover(move |s| s.bg(theme.fill2))
        .active(move |s| s.bg(theme.fill).opacity(0.84))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            txt(12.5, if active { theme.ice_hi } else { theme.ink }, label)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                }),
        )
        .when(active, |r| r.child(txt(11.5, theme.ice, "✓").flex_shrink_0()))
}

/// Formats single-line input text with optional secret masking and focus caret.
pub fn format_input_display(value: &str, placeholder: &str, secret: bool, focused: bool) -> String {
    if value.is_empty() {
        if focused { "|".into() } else { placeholder.into() }
    } else if secret {
        let dots = "•".repeat(value.chars().count());
        if focused { format!("{dots}|") } else { dots }
    } else if focused {
        format!("{value}|")
    } else {
        value.into()
    }
}

/// Visual and value properties for `text_input_box`.
#[derive(Clone, Copy)]
pub struct TextInput<'a> {
    pub placeholder: &'a str,
    pub value: &'a str,
    pub secret: bool,
    pub focused: bool,
    pub height: f32,
}

/// Shared single-line editable text box.
pub fn text_input_box(
    id: impl Into<ElementId>,
    input: TextInput<'_>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let font_sz = if input.height <= 30.0 { 12.0 } else { 13.0 };
    hstack(6.0)
        .id(id)
        .h(px(input.height))
        .px(px(if input.height <= 30.0 { 9.0 } else { 12.0 }))
        .rounded(px(if input.height <= 30.0 { 6.0 } else { 8.0 }))
        .border_1()
        .border_color(if input.focused { theme.ice } else { theme.line })
        .bg(theme.field)
        .cursor_text()
        .on_click(on_click)
        .child(
            txt(
                font_sz,
                if input.value.is_empty() { theme.faint } else { theme.ink },
                format_input_display(input.value, input.placeholder, input.secret, input.focused),
            )
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap(),
        )
}

/// Compact tinted status/count badge.
pub fn pill_badge(label: impl Into<SharedString>, tone: Hsla, mono: bool) -> Div {
    let inner = if mono {
        mono_txt(10.5, tone, label)
    } else {
        txt(10.5, tone, label)
    };
    inner
        .flex_shrink_0()
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(6.0))
        .bg(tone.opacity(0.14))
        .font_weight(FontWeight::SEMIBOLD)
        .whitespace_nowrap()
}

/// Interactive pill toggle button.
pub fn pill_toggle(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    bold_txt(11.5, if active { theme.ice_hi } else { theme.ink2 }, label)
        .id(id)
        .px(px(11.0))
        .py(px(5.0))
        .rounded(px(999.0))
        .border_1()
        .border_color(if active { theme.ice } else { theme.line })
        .bg(if active { theme.badge } else { theme.fill })
        .hover(move |s| s.border_color(theme.ice).text_color(theme.ink))
        .active(move |s| s.bg(theme.fill2).opacity(0.82))
        .cursor_pointer()
        .on_click(on_click)
}

/// Inline confirmation row with prompt, Confirm (danger), and Cancel buttons.
pub fn inline_confirm_bar(
    id_prefix: &str,
    prompt: impl Into<SharedString>,
    confirm_label: &'static str,
    theme: SkylineTheme,
    on_confirm: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_cancel: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let prompt_str: SharedString = prompt.into();
    hstack(8.0)
        .flex_wrap()
        .when(!prompt_str.is_empty(), |row| {
            row.child(txt(12.0, theme.danger, prompt_str).min_w_0())
        })
        .child(
            danger_btn(
                SharedString::from(format!("{id_prefix}-confirm")),
                t(confirm_label),
                theme,
                on_confirm,
            )
            .flex_shrink_0()
            .whitespace_nowrap(),
        )
        .child(
            action_btn(
                SharedString::from(format!("{id_prefix}-cancel")),
                t("Cancel"),
                false,
                theme,
                on_cancel,
            )
            .flex_shrink_0()
            .whitespace_nowrap(),
        )
}

/// Tinted alert banner with icon and message.
pub fn alert_banner(tone: Hsla, icon_path: &'static str, msg: impl Into<SharedString>) -> Div {
    hstack(8.0)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(tone.opacity(0.45))
        .bg(tone.opacity(0.09))
        .child(icon(icon_path, 14.0, 14.0, tone).flex_shrink_0())
        .child(txt(12.0, tone, msg).flex_1().min_w_0())
}

/// Shared progress card for background wrapper, tool, and prerequisite jobs.
pub fn job_progress_box(
    title: impl Into<SharedString>,
    accent: Hsla,
    active_percent: Option<u8>,
    detail: Option<String>,
    cancel_btn: Option<Stateful<Div>>,
    theme: SkylineTheme,
) -> Div {
    vstack(6.0)
        .p(px(10.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(accent.opacity(0.35))
        .bg(theme.field)
        .child(
            hbetween(8.0)
                .child(bold_txt(12.0, accent, title).flex_1().min_w_0())
                .when_some(active_percent, |row, pct| {
                    row.child(
                        hstack(8.0)
                            .flex_shrink_0()
                            .child(mono_txt(11.0, theme.sub, format!("{pct}%")))
                            .when_some(cancel_btn, |r, btn| r.child(btn)),
                    )
                }),
        )
        .when_some(active_percent, |b, pct| {
            b.child(progress_bar(pct, 4.0, theme.ice, theme.seg))
        })
        .when_some(detail, |b, msg| b.child(txt(11.5, theme.sub, msg)))
}

