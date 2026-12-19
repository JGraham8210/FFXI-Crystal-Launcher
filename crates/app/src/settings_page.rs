mod graphics;
mod graphics_engine;
mod graphics_registry;
mod graphics_wrapper;
pub(crate) mod scope_bar;
mod sound;

pub use crate::controller_bench::{ControllerFamily, PadBenchState, StickDragKind};
use crate::controller_bench::{render_controller_pane, ControllerPaneState};
use crate::system_pane::render_system_pane;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card_heading, dropdown_trigger, hbetween, hstack, inline_menu,
    menu_check_item, popover_menu, subnav_item, toggle_switch, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::{
    t, AccountView, AppSnapshot, EngineAction, GamepadSnapshot, PrereqComponent, UiLanguage,
};
use crystal_ipc::GraphicsWrapper;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use graphics::render_graphics_pane;
use scope_bar::{is_dword_overridden, reg_key_tag, row_override_chip};
use sound::render_sound_pane;
use std::collections::BTreeMap;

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

/// Active persistence scope for virtualized FFXI registry DWORD rows.
#[derive(Clone, Copy)]
pub(crate) enum DwordScope<'a> {
    Global(&'a BTreeMap<String, u32>),
    Account(&'a AccountView),
}

impl<'a> DwordScope<'a> {
    pub(crate) fn read(self, key: &str, def: u32) -> u32 {
        self.read_opt(key).unwrap_or(def)
    }

    pub(crate) fn read_opt(self, key: &str) -> Option<u32> {
        match self {
            Self::Global(map) => map.get(key).copied(),
            Self::Account(acc) => acc.effective_dwords.get(key).copied(),
        }
    }

    pub(crate) fn set_action(self, key: &'static str, value: u32) -> EngineAction {
        match self {
            Self::Global(_) => EngineAction::SetGlobalDword {
                key: key.into(),
                value,
            },
            Self::Account(acc) => EngineAction::SetAccountDword {
                idx: acc.index,
                key: key.into(),
                value,
            },
        }
    }

    pub(crate) fn override_info(self, keys: &[&str]) -> Option<(usize, bool)> {
        match self {
            Self::Global(_) => None,
            Self::Account(acc) => Some((acc.index, is_dword_overridden(acc, keys))),
        }
    }
}

/// Transient UI-only Settings page state passed into `render_settings_page`.
pub struct SettingsUiState<'a> {
    pub active_tab: SettingsTab,
    pub open_dropdown: Option<SettingsDropdown>,
    pub scope_global: bool,
    pub copy_menu_open: bool,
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
        scope_global,
        copy_menu_open,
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
                                .px(px(6.0))
                                .py(px(4.0))
                                .rounded(px(8.0))
                                .hover(move |s| s.bg(theme.fill2))
                                .active(|s| s.opacity(0.82))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::TogglePrivacy, cx);
                                }))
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
                            let lang_label = langs
                                .iter()
                                .find(|(l, _)| *l == snap.settings.language)
                                .map(|(_, s)| *s)
                                .unwrap_or_else(|| t("System"));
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
                                        cx.listener(|this, _, _, cx| {
                                            toggle_dd(this, SettingsDropdown::Language, cx)
                                        }),
                                    )
                                    .w(px(154.0)),
                                )
                                .when(lang_open, |el| {
                                    el.child(
                                        deferred(
                                            popover_menu("settings-lang-popover", theme)
                                                .top(px(38.0))
                                                .right_0()
                                                .w(px(164.0))
                                                .p(px(4.0))
                                                .children(langs.into_iter().enumerate().map(
                                                    |(i, (lang, label))| {
                                                        menu_check_item(
                                                            SharedString::from(format!(
                                                                "hdr-lang-{i}"
                                                            )),
                                                            label,
                                                            snap.settings.language == lang,
                                                            theme,
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.settings_dropdown = None;
                                                                this.dispatch(
                                                                    EngineAction::SetLanguage(lang),
                                                                    cx,
                                                                );
                                                            }),
                                                        )
                                                    },
                                                )),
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
                                SettingsTab::Graphics => render_graphics_pane(
                                    snap,
                                    scope_global,
                                    open_dropdown,
                                    copy_menu_open,
                                    confirm_remove_wrapper,
                                    theme,
                                    cx,
                                )
                                .into_any_element(),
                                SettingsTab::SoundInterface => render_sound_pane(
                                    snap,
                                    scope_global,
                                    open_dropdown,
                                    copy_menu_open,
                                    theme,
                                    cx,
                                )
                                .into_any_element(),
                                SettingsTab::Controller => render_controller_pane(
                                    snap,
                                    ControllerPaneState {
                                        open_dd: open_dropdown,
                                        copy_menu_open,
                                        gp: live_gamepad,
                                        bench: pad_bench,
                                        window_width,
                                    },
                                    theme,
                                    cx,
                                )
                                .into_any_element(),
                                SettingsTab::System => render_system_pane(
                                    snap,
                                    prereq_confirm,
                                    companion_arg_edit,
                                    theme,
                                    cx,
                                )
                                .into_any_element(),
                            }),
                        ),
                ),
        )
}

pub(super) fn toggle_dd(this: &mut CrystalApp, dd: SettingsDropdown, cx: &mut Context<CrystalApp>) {
    this.settings_copy_menu_open = false;
    this.settings_dropdown = (this.settings_dropdown != Some(dd)).then_some(dd);
    cx.notify();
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
            .rounded(px(4.0))
            .hover(move |s| s.bg(theme.fill2))
            .active(|s| s.opacity(0.78))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .relative()
            .on_click(cx.listener(move |this, _, _, cx| on_select(step, this, cx)))
            .child(
                div()
                    .w_full()
                    .h(px(3.5))
                    .rounded(px(2.0))
                    .bg(if step <= current { theme.ice } else { theme.line }),
            )
            .when(step == current, |cell| {
                cell.child(
                    div()
                        .absolute()
                        .w(px(11.0))
                        .h(px(11.0))
                        .rounded(px(5.5))
                        .bg(theme.ice_hi)
                        .border_1()
                        .border_color(theme.ice),
                )
            })
    }))
}

pub(super) struct DwordToggle<'a> {
    pub(super) id: &'static str,
    pub(super) title: &'static str,
    pub(super) reg_code: &'static str,
    pub(super) desc: &'static str,
    pub(super) scope: DwordScope<'a>,
    pub(super) key: &'static str,
    pub(super) on: bool,
}

pub(super) fn dword_toggle(
    p: DwordToggle<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    let action = p.scope.set_action(p.key, u32::from(!p.on));
    let ov = p.scope.override_info(&[p.key]);
    let key = p.key;
    hbetween(16.0)
        .id(p.id)
        .px(px(16.0))
        .py(px(14.0))
        .border_b_1()
        .border_color(theme.hairline)
        .hover(move |s| s.bg(theme.fill2))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| this.dispatch(action.clone(), cx)))
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .child(bold_txt(14.0, theme.ink, t(p.title)))
                        .child(reg_key_tag(p.reg_code, theme))
                        .when_some(ov, |row, (idx, is_custom)| {
                            row.child(row_override_chip(
                                is_custom,
                                key,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.dispatch(
                                        EngineAction::ClearAccountDwordOverride {
                                            idx,
                                            keys: vec![key.into()],
                                        },
                                        cx,
                                    );
                                }),
                            ))
                        }),
                )
                .when(!p.desc.is_empty(), |el| el.child(txt(12.5, theme.sub, t(p.desc)))),
        )
        .child(toggle_switch(p.on, theme))
}

pub(super) fn dword_left_toggle(
    p: DwordToggle<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    let action = p.scope.set_action(p.key, u32::from(!p.on));
    let ov = p.scope.override_info(&[p.key]);
    let key = p.key;
    div()
        .id(p.id)
        .flex()
        .items_start()
        .gap(px(14.0))
        .px(px(6.0))
        .py(px(4.0))
        .rounded(px(7.0))
        .hover(move |s| s.bg(theme.fill2))
        .active(|s| s.opacity(0.82))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| this.dispatch(action.clone(), cx)))
        .child(div().pt(px(1.0)).child(toggle_switch(p.on, theme)))
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .child(
                            txt(13.5, theme.ink, t(p.title)).font_weight(FontWeight::MEDIUM),
                        )
                        .child(reg_key_tag(p.reg_code, theme))
                        .when_some(ov, |row, (idx, is_custom)| {
                            row.child(row_override_chip(
                                is_custom,
                                key,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.dispatch(
                                        EngineAction::ClearAccountDwordOverride {
                                            idx,
                                            keys: vec![key.into()],
                                        },
                                        cx,
                                    );
                                }),
                            ))
                        }),
                )
                .when(!p.desc.is_empty(), |el| el.child(txt(12.0, theme.sub, t(p.desc)))),
        )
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

pub(super) fn dropdown_list_box<I: IntoIterator<Item = Stateful<Div>>>(
    items: I,
    theme: SkylineTheme,
) -> Div {
    div()
        .flex()
        .justify_end()
        .child(inline_menu(theme).w(px(292.0)).children(items))
}

pub(super) struct DwordDropdown<'a> {
    pub(super) title: &'static str,
    pub(super) reg_code: &'static str,
    pub(super) desc: &'static str,
    pub(super) key: &'static str,
    pub(super) reset_keys: &'static [&'static str],
    pub(super) cur_val: u32,
    pub(super) options: &'a [(u32, &'static str)],
    pub(super) dd: SettingsDropdown,
    pub(super) open_dd: Option<SettingsDropdown>,
    pub(super) scope: DwordScope<'a>,
}

pub(super) fn dword_dropdown(
    p: DwordDropdown<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let cur_label = p
        .options
        .iter()
        .find(|(v, _)| *v == p.cur_val)
        .or_else(|| p.options.first())
        .map(|(_, l)| t(l))
        .unwrap_or_else(|| t("Default"));
    let open = p.open_dd == Some(p.dd);
    let (key, dd, reset_keys) = (p.key, p.dd, p.reset_keys);
    let ov = p.scope.override_info(reset_keys);
    let acc_idx = match p.scope {
        DwordScope::Account(a) => Some(a.index),
        DwordScope::Global(_) => None,
    };
    vstack(8.0)
        .child(
            hbetween(16.0)
                .child(
                    vstack(2.0)
                        .flex_1()
                        .min_w_0()
                        .child(
                            hstack(6.0)
                                .flex_wrap()
                                .child(
                                    txt(13.5, theme.ink, t(p.title))
                                        .font_weight(FontWeight::MEDIUM),
                                )
                                .child(reg_key_tag(p.reg_code, theme))
                                .when_some(ov, |row, (idx, is_custom)| {
                                    row.child(row_override_chip(
                                        is_custom,
                                        key,
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.dispatch(
                                                EngineAction::ClearAccountDwordOverride {
                                                    idx,
                                                    keys: reset_keys
                                                        .iter()
                                                        .map(|&k| k.to_string())
                                                        .collect(),
                                                },
                                                cx,
                                            );
                                        }),
                                    ))
                                }),
                        )
                        .child(txt(12.0, theme.sub, t(p.desc))),
                )
                .child(
                    dropdown_trigger(
                        key,
                        cur_label,
                        open,
                        36.0,
                        theme,
                        cx.listener(move |this, _, _, cx| toggle_dd(this, dd, cx)),
                    )
                    .w(px(292.0))
                    .flex_shrink_0(),
                ),
        )
        .when(open, |el| {
            el.child(dropdown_list_box(
                p.options.iter().map(|&(value, label)| {
                    menu_check_item(
                        SharedString::from(format!("dw-{key}-{value}")),
                        t(label),
                        p.cur_val == value,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.settings_dropdown = None;
                            let action = match acc_idx {
                                Some(idx) => EngineAction::SetAccountDword {
                                    idx,
                                    key: key.into(),
                                    value,
                                },
                                None => EngineAction::SetGlobalDword {
                                    key: key.into(),
                                    value,
                                },
                            };
                            this.dispatch(action, cx);
                        }),
                    )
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
        .child(
            action_btn(
                "settings-empty-add-acc",
                t("+ Add account"),
                true,
                theme,
                cx.listener(|this, _, _, cx| {
                    this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                    this.open_selected_sheet(cx);
                }),
            )
            .flex_shrink_0()
            .whitespace_nowrap(),
        )
}
