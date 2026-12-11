mod graphics;

pub use crate::controller_bench::{ControllerFamily, PadBenchState, StickDragKind};
use crate::controller_bench::render_controller_pane;
use crate::system_pane::render_system_pane;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, card_heading, dropdown_trigger, hbetween, hstack, icon,
    inline_menu, left_toggle_row, menu_check_item, mono_txt, pane_title, popover_menu,
    subnav_item, toggle_row, toggle_switch, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::locale::fmt;
use crystal_core::{t, AppSnapshot, EngineAction, GamepadSnapshot, PrereqComponent, UiLanguage};
use crystal_ipc::GraphicsWrapper;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use graphics::render_graphics_pane;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    Graphics,
    SoundInterface,
    Controller,
    #[default]
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsDropdown {
    Language,
    AccountProfile,
    Wrapper,
    WindowMode,
    Resolution,
    MenuResolution,
    BgResolution,
    MipMapping,
    TextureComp,
    MapComp,
    EnvAnim,
    FontType,
}

/// Transient UI-only Settings page state passed into `render_settings_page`.
pub struct SettingsUiState<'a> {
    pub active_tab: SettingsTab,
    pub open_dropdown: Option<SettingsDropdown>,
    pub prereq_confirm: Option<PrereqComponent>,
    pub confirm_remove_wrapper: Option<GraphicsWrapper>,
    pub companion_arg_edit: Option<&'a (std::path::PathBuf, String)>,
    pub live_gamepad: GamepadSnapshot,
    pub pad_bench: &'a PadBenchState,
    pub window_width: f32,
}

/// Two-column Settings workspace (Graphics, Sound & interface, Controller, System).
pub fn render_settings_page(
    snap: &AppSnapshot,
    ui: SettingsUiState<'_>,
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let SettingsUiState {
        active_tab,
        open_dropdown,
        prereq_confirm,
        confirm_remove_wrapper,
        companion_arg_edit,
        live_gamepad,
        pad_bench,
        window_width,
    } = ui;
    let nav_items = [
        (SettingsTab::Graphics, "icons/monitor.svg", "Graphics"),
        (SettingsTab::SoundInterface, "icons/volume.svg", "Sound & interface"),
        (SettingsTab::Controller, "icons/gamepad.svg", "Controller"),
        (SettingsTab::System, "icons/chip.svg", "System"),
    ];

    vstack(20.0)
        .id("settings-page-root")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .pt(px(28.0))
        .pb(px(24.0))
        .child(
            hbetween(16.0)
                .child(bold_txt(24.0, theme.ink, t("Settings")))
                .child(
                    hstack(18.0)
                        .child(
                            hstack(10.0)
                                .id("settings-header-privacy")
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::TogglePrivacy, cx)))
                                .child(toggle_switch(snap.settings.privacy_mode, theme))
                                .child(txt(13.0, theme.sub, t("Privacy mode"))),
                        )
                        .child({
                            let lang_open = open_dropdown == Some(SettingsDropdown::Language);
                            let langs = [
                                (UiLanguage::System, t("System")),
                                (UiLanguage::English, "English"),
                                (UiLanguage::Japanese, "日本語"),
                            ];
                            let lang_label = langs.iter().find(|(l, _)| *l == snap.settings.language).map(|(_, s)| *s).unwrap_or_else(|| t("System"));
                            hstack(8.0)
                                .relative()
                                .child(txt(12.5, theme.sub, t("Language")))
                                .child(
                                    dropdown_trigger(
                                        "settings-header-language",
                                        lang_label,
                                        lang_open,
                                        34.0,
                                        theme,
                                        cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::Language, cx)),
                                    )
                                    .w(px(154.0)),
                                )
                                .when(lang_open, |el| {
                                    el.child(
                                        deferred(
                                            popover_menu("settings-lang-popover", theme)
                                                .occlude()
                                                .top(px(38.0))
                                                .right_0()
                                                .w(px(164.0))
                                                .p(px(4.0))
                                                .children(langs.into_iter().enumerate().map(|(i, (lang, label))| {
                                                    menu_check_item(
                                                        SharedString::from(format!("hdr-lang-{i}")),
                                                        label,
                                                        snap.settings.language == lang,
                                                        theme,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.settings_dropdown = None;
                                                            this.dispatch(EngineAction::SetLanguage(lang), cx);
                                                        }),
                                                    )
                                                })),
                                        )
                                        .with_priority(20),
                                    )
                                })
                        }),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .gap(px(28.0))
                .child(
                    vstack(6.0)
                        .w(px(244.0))
                        .flex_shrink_0()
                        .children(nav_items.into_iter().map(|(tab, ico, title)| {
                            subnav_item(
                                SharedString::from(format!("set-nav-{title}")),
                                ico,
                                t(title),
                                None,
                                active_tab == tab,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    this.clear_transient_inputs();
                                    this.settings_tab = tab;
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .child(
                    div()
                        .id("settings-content-scroll")
                        .flex_1()
                        .min_w_0()
                        .overflow_y_scroll()
                        .pr(px(8.0))
                        .child(
                            div().w_full().max_w(px(1220.0)).child(match active_tab {
                                SettingsTab::Graphics => render_graphics_pane(snap, open_dropdown, confirm_remove_wrapper, theme, cx).into_any_element(),
                                SettingsTab::SoundInterface => render_sound_pane(snap, open_dropdown, theme, cx).into_any_element(),
                                SettingsTab::Controller => render_controller_pane(snap, open_dropdown, live_gamepad, pad_bench, window_width, theme, cx).into_any_element(),
                                SettingsTab::System => render_system_pane(snap, prereq_confirm, companion_arg_edit, theme, cx).into_any_element(),
                            }),
                        ),
                ),
        )
}

pub(super) fn toggle_dd(this: &mut CrystalApp, dd: SettingsDropdown, cx: &mut Context<CrystalApp>) {
    this.settings_dropdown = (this.settings_dropdown != Some(dd)).then_some(dd);
    cx.notify();
}

pub(crate) fn render_settings_for_bar(
    snap: &AppSnapshot,
    acc: &crystal_core::AccountView,
    open_dd: Option<SettingsDropdown>,
    reset_action: Option<EngineAction>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let can_switch = snap.accounts.len() > 1;
    let picker_open = can_switch && open_dd == Some(SettingsDropdown::AccountProfile);
    let badge_text = fmt::virtual_profile(&acc.display_name);
    card(16.0, 12.0, theme)
        .child(
            hbetween(12.0)
                .child(
                    hstack(10.0)
                        .relative()
                        .child(txt(12.5, theme.sub, t("Settings for")))
                        .child(if can_switch {
                            hstack(6.0)
                                .id("set-bar-acc-trigger")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(if picker_open { theme.ice } else { theme.line })
                                .bg(theme.field)
                                .hover(move |s| s.bg(theme.fill2))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::AccountProfile, cx)))
                                .child(bold_txt(12.5, theme.ink, badge_text))
                                .child(icon("icons/chevron-down.svg", 11.0, 11.0, theme.sub))
                                .into_any_element()
                        } else {
                            bold_txt(12.5, theme.ink, badge_text)
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(theme.line)
                                .bg(theme.field)
                                .into_any_element()
                        })
                        .when(picker_open, |el| {
                            el.child(
                                deferred(
                                    popover_menu("set-bar-acc-popover", theme)
                                        .occlude()
                                        .top(px(34.0))
                                        .left(px(78.0))
                                        .min_w(px(220.0))
                                        .p(px(4.0))
                                        .children(snap.accounts.iter().map(|candidate| {
                                            let c_idx = candidate.index;
                                            menu_check_item(
                                                SharedString::from(format!("set-bar-acc-{c_idx}")),
                                                candidate.display_name.clone(),
                                                c_idx == acc.index,
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.settings_dropdown = None;
                                                    this.dispatch(EngineAction::SelectAccount(c_idx), cx);
                                                }),
                                            )
                                        })),
                                )
                                .with_priority(20),
                            )
                        }),
                )
                .child(
                    hstack(14.0)
                        .when_some(reset_action, |r, action| {
                            r.child(
                                bold_txt(12.5, theme.sub, t("Restore defaults"))
                                    .id("set-bar-reset")
                                    .hover(|s| s.text_color(theme.ink))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.settings_dropdown = None;
                                        this.dispatch(action.clone(), cx);
                                    })),
                            )
                        })
                        .child(action_btn("set-bar-backup", t("Back up now"), false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CreateBackupNow, cx);
                        }))),
                ),
        )
        .child(txt(11.5, theme.faint, t("Saved per account without modifying the Windows registry.")))
}


fn render_sound_pane(
    snap: &AppSnapshot,
    open_dd: Option<SettingsDropdown>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let font_presets = [(2u32, t("Uncompressed (best)")), (1, t("High")), (0, t("Compressed"))];
    vstack(16.0)
        .child(pane_title(t("Sound & interface"), theme))
        .when(acc.is_none(), |el| {
            el.child(empty_account_settings_card(
                t("Add an account to configure sound & interface"),
                t("Per-account audio channels, background sound, font compression, and opening movie preferences are stored per account."),
                theme,
                cx,
            ))
        })
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let dw = |k: &str, def: u32| acc.virtual_dwords.get(k).copied().unwrap_or(def);
            let max_snd = dw("0029", 20).clamp(12, 20);
            let bg_snd = dw("0035", 1) != 0;
            let full_res_shot = dw("0043", 1) != 0;
            let hw_mouse = dw("0021", 1) != 0;
            let font_type = dw("0036", 2);
            let intro_movie = dw("0022", 0) != 0;
            let simple_char = dw("0023", 0) != 0;

            el.child(render_settings_for_bar(snap, acc, open_dd, Some(EngineAction::ResetAccountSoundDefaults(idx)), theme, cx))
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading(t("Sound"), t("Music, effects and when the game plays them."), theme)))
                        .child(toggle_row("set-snd-en", t("Sound"), t("All game music and sound effects."), acc.sound_enabled, theme, cx.listener(move |this, _, _, cx| {
                            this.dispatch(EngineAction::ToggleAccountSound(idx), cx);
                        })))
                        .child(
                            hbetween(16.0)
                                .px(px(16.0))
                                .py(px(14.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    vstack(2.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(bold_txt(14.0, theme.ink, t("Maximum sounds")))
                                        .child(txt(12.0, theme.sub, t("How many effects can play at once, from 12 to 20."))),
                                )
                                .child(
                                    hstack(12.0)
                                        .flex_shrink_0()
                                        .child(stepped_slider("snd-step", 12..=20, max_snd, 18.0, theme, move |v, this, cx| {
                                            this.dispatch(EngineAction::SetAccountDword { idx, key: "0029".into(), value: v }, cx);
                                        }, cx))
                                        .child(mono_txt(13.0, theme.ink, max_snd.to_string()).w(px(24.0)).font_weight(FontWeight::SEMIBOLD)),
                                ),
                        )
                        .child(dword_toggle(DwordToggle { id: "set-snd-bg", title: t("Play sound in the background"), desc: t("Keep the audio on while another window is in front."), idx, key: "0035", on: bg_snd }, theme, cx)),
                )
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading(t("Screenshots"), t("Screenshot capture resolution."), theme)))
                        .child(dword_toggle(DwordToggle { id: "set-shot-fullres", title: t("Save at display resolution"), desc: t("Capture at the window's full size rather than the game's base size."), idx, key: "0043", on: full_res_shot }, theme, cx)),
                )
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading(t("Interface"), t("The cursor, text and what you see as the game starts."), theme)))
                        .child(dword_toggle(DwordToggle { id: "set-hw-mouse", title: t("Hardware mouse cursor"), desc: t("Use the Windows cursor, which stays smooth at any frame rate."), idx, key: "0021", on: hw_mouse }, theme, cx))
                        .child(div().px(px(16.0)).py(px(14.0)).border_b_1().border_color(theme.hairline).child(dword_dropdown(DwordDropdown { title: t("Font type"), desc: t("How on-screen text is drawn. Uncompressed is the sharpest."), key: "0036", cur_val: font_type, options: &font_presets, dd: SettingsDropdown::FontType, open_dd, idx }, theme, cx)))
                        .child(dword_toggle(DwordToggle { id: "set-opening-movie", title: t("Opening movie"), desc: t("Play the introduction movie when the game starts."), idx, key: "0022", on: intro_movie }, theme, cx))
                        .child(dword_toggle(DwordToggle { id: "set-simple-char", title: t("Simplified character creation"), desc: t("Lighter visuals on the character creation screen."), idx, key: "0023", on: simple_char }, theme, cx)),
                )
        })
}

pub(super) fn stepped_slider(
    id_prefix: &'static str,
    range: std::ops::RangeInclusive<u32>,
    current: u32,
    cell_w: f32,
    theme: SkylineTheme,
    on_select: impl Fn(u32, &mut CrystalApp, &mut Context<CrystalApp>) + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    hstack(0.0).children(range.map(|step| {
        div()
            .id(SharedString::from(format!("{id_prefix}-{step}")))
            .w(px(cell_w))
            .h(px(24.0))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .relative()
            .on_click(cx.listener(move |this, _, _, cx| on_select(step, this, cx)))
            .child(div().w_full().h(px(3.5)).rounded(px(2.0)).bg(if step <= current { theme.ice } else { theme.line }))
            .when(step == current, |cell| {
                cell.child(div().absolute().w(px(11.0)).h(px(11.0)).rounded(px(5.5)).bg(theme.ice_hi).border_1().border_color(theme.ice))
            })
    }))
}

pub(super) struct DwordToggle {
    pub(super) id: &'static str,
    pub(super) title: &'static str,
    pub(super) desc: &'static str,
    pub(super) idx: usize,
    pub(super) key: &'static str,
    pub(super) on: bool,
}

fn dword_toggle(p: DwordToggle, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> Stateful<Div> {
    toggle_row(p.id, t(p.title), t(p.desc), p.on, theme, cx.listener(move |this, _, _, cx| {
        this.dispatch(EngineAction::SetAccountDword { idx: p.idx, key: p.key.into(), value: u32::from(!p.on) }, cx);
    }))
}

pub(super) fn dword_left_toggle(p: DwordToggle, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> Stateful<Div> {
    left_toggle_row(p.id, t(p.title), t(p.desc), p.on, theme, cx.listener(move |this, _, _, cx| {
        this.dispatch(EngineAction::SetAccountDword { idx: p.idx, key: p.key.into(), value: u32::from(!p.on) }, cx);
    }))
}

pub(super) fn dropdown_setting_row(
    id: &'static str,
    title: &str,
    desc: &str,
    current_value: &str,
    open: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    hbetween(16.0)
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(txt(13.5, theme.ink, title.to_string()).font_weight(FontWeight::MEDIUM))
                .child(txt(12.0, theme.sub, desc.to_string())),
        )
        .child(
            dropdown_trigger(id, current_value.to_string(), open, 36.0, theme, on_click)
                .w(px(292.0))
                .flex_shrink_0(),
        )
}

pub(super) fn dropdown_list_box<I: IntoIterator<Item = Stateful<Div>>>(items: I, theme: SkylineTheme) -> Div {
    div().flex().justify_end().child(inline_menu(theme).w(px(292.0)).children(items))
}

pub(super) struct DwordDropdown<'a> {
    pub(super) title: &'static str,
    pub(super) desc: &'static str,
    pub(super) key: &'static str,
    pub(super) cur_val: u32,
    pub(super) options: &'a [(u32, &'static str)],
    pub(super) dd: SettingsDropdown,
    pub(super) open_dd: Option<SettingsDropdown>,
    pub(super) idx: usize,
}

pub(super) fn dword_dropdown(p: DwordDropdown<'_>, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> Div {
    let cur_label = p
        .options
        .iter()
        .find(|(v, _)| *v == p.cur_val)
        .or_else(|| p.options.first())
        .map(|(_, l)| t(l))
        .unwrap_or_else(|| t("Default"));
    let open = p.open_dd == Some(p.dd);
    let (key, idx, dd) = (p.key, p.idx, p.dd);
    vstack(8.0)
        .child(dropdown_setting_row(key, t(p.title), t(p.desc), cur_label, open, theme, cx.listener(move |this, _, _, cx| toggle_dd(this, dd, cx))))
        .when(open, |el| {
            el.child(dropdown_list_box(
                p.options.iter().map(|&(value, label)| {
                    menu_check_item(SharedString::from(format!("dw-{key}-{value}")), t(label), p.cur_val == value, theme, cx.listener(move |this, _, _, cx| {
                        this.settings_dropdown = None;
                        this.dispatch(EngineAction::SetAccountDword { idx, key: key.into(), value }, cx);
                    }))
                }),
                theme,
            ))
        })
}

pub(super) fn empty_account_settings_card(
    title: &'static str,
    desc: &'static str,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    hbetween(16.0)
        .p(px(18.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.fill)
        .child(card_heading(t(title), t(desc), theme))
        .child(action_btn("settings-empty-add-acc", t("+ Add account"), true, theme, cx.listener(|this, _, _, cx| {
            this.dispatch(EngineAction::AddStarterRetailAccount, cx);
            this.open_selected_sheet(cx);
        })).flex_shrink_0().whitespace_nowrap())
}
