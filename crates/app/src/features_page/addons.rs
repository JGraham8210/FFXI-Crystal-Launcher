use super::addons_github::render_github_install_panel;
use super::addons_profiles::render_windower_profiles_panel;
use super::FeaturesTab;
use crate::settings_page::SettingsTab;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, card, dropdown_trigger, hbetween, hstack, icon, icon_btn,
    inline_confirm_bar, inline_menu, is_bidi_control, menu_check_item, mono_txt, pane_title,
    pill_badge, pill_toggle, redact_sensitive_text, sanitize_ui_text, seg_options, text_input_box,
    toggle_switch, txt, vstack, TextInput,
};
use crate::{open_url_in_browser, CrystalApp, Page};
use crystal_core::locale::fmt;
use crystal_core::{
    is_japanese, phrase, t, AppSnapshot, EngineAction, HookItemKind, HookItemSource,
    HookManagedItem, HookManagerInventory, HookManagerTool, WindowerProfileSummary,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddonsFilter { #[default] All, Enabled, Installed, Catalog, Plugins, Addons, PolPlugins }

impl AddonsFilter {
    const WINDOWER_ALL: [Self; 6] = [Self::All, Self::Enabled, Self::Installed, Self::Catalog, Self::Plugins, Self::Addons];
    const ASHITA_ALL: [Self; 5] = [Self::All, Self::Enabled, Self::Plugins, Self::Addons, Self::PolPlugins];

    const fn label(self) -> &'static str {
        match self {
            Self::All => "All", Self::Enabled => "Enabled", Self::Installed => "Installed", Self::Catalog => "Catalog",
            Self::Plugins => "Plugins", Self::Addons => "Addons", Self::PolPlugins => "POL Plugins",
        }
    }

    const fn valid_for(self, tool: HookManagerTool) -> bool {
        match tool {
            HookManagerTool::Windower4 => !matches!(self, Self::PolPlugins),
            HookManagerTool::Ashita4 => !matches!(self, Self::Installed | Self::Catalog),
        }
    }

    fn matches(self, item: &HookManagedItem) -> bool {
        match self {
            Self::All => true, Self::Enabled => item.enabled, Self::Installed => item.installed,
            Self::Catalog => !item.installed, Self::Plugins => item.kind == HookItemKind::Plugin,
            Self::Addons => item.kind == HookItemKind::Addon, Self::PolPlugins => item.kind == HookItemKind::PolPlugin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddonsInputField { Search, ProfileName, GithubUrl }

#[derive(Debug, Clone, Default)]
pub struct AddonsUiState {
    pub tool: Option<HookManagerTool>,
    pub filter: AddonsFilter,
    pub search_query: String,
    pub active_input: Option<AddonsInputField>,
    pub ashita_ini_menu_open: bool,
    pub confirm_uninstall: Option<(HookItemKind, String)>,
    pub dismissed_notice: Option<(bool, String)>,
    pub profiles_open: bool,
    pub profile_creating_new: bool,
    pub profile_selected_name: Option<String>,
    pub profile_draft: WindowerProfileSummary,
    pub confirm_delete_profile: Option<String>,
    pub github_open: bool,
    pub github_url_draft: String,
}

impl AddonsUiState {
    pub fn resolved_tool(&self, hm: &HookManagerInventory) -> HookManagerTool {
        self.tool.unwrap_or(if !hm.windower_detected && hm.ashita_detected {
            HookManagerTool::Ashita4
        } else {
            HookManagerTool::Windower4
        })
    }

    pub fn select_tool(&mut self, tool: HookManagerTool) {
        self.tool = Some(tool);
        if !self.filter.valid_for(tool) { self.filter = AddonsFilter::All; }
        self.ashita_ini_menu_open = false;
        self.confirm_uninstall = None;
        self.confirm_delete_profile = None;
        self.active_input = None;
    }

    pub fn clear_transient(&mut self) {
        self.active_input = None;
        self.ashita_ini_menu_open = false;
        self.confirm_uninstall = None;
        self.confirm_delete_profile = None;
    }
}

impl CrystalApp {
    pub(crate) fn open_addons_manager(&mut self, tool: Option<HookManagerTool>, ashita_ini: Option<&str>, cx: &mut Context<Self>) {
        let snap = self.engine.snapshot();
        if self.sheet_open { self.sheet_draft.scrub(); self.sheet_open = false; }
        self.clear_transient_inputs();
        self.canvas_drag = None;
        self.page = Page::Features;
        self.features_tab = FeaturesTab::Addons;
        let chosen = tool.unwrap_or(
            if snap.hook_manager.windower_detected || !snap.hook_manager.ashita_detected {
                HookManagerTool::Windower4
            } else {
                HookManagerTool::Ashita4
            },
        );
        self.addons_ui.select_tool(chosen);
        if chosen == HookManagerTool::Ashita4
            && let Some(ini) = ashita_ini.map(str::trim).filter(|s| !s.is_empty())
            && snap.hook_manager.ashita_boot_inis.iter().any(|x| x.eq_ignore_ascii_case(ini))
            && !snap.hook_manager.ashita_selected_ini.eq_ignore_ascii_case(ini)
        {
            self.addons_ui.dismissed_notice = None;
            self.dispatch(EngineAction::SelectAshitaBootIni { ini_name: ini.to_string() }, cx);
            return;
        }
        cx.notify();
    }
}

pub(crate) fn validate_safe_browser_url(raw_url: &str) -> Option<&str> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c)) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let rest = if bytes.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"https://")) { &trimmed[8..] }
        else if bytes.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://")) { &trimmed[7..] }
        else { return None; };
    (!rest.split(['/', '?', '#']).next().unwrap_or("").is_empty()).then_some(trimmed)
}

fn item_matches_query(item: &HookManagedItem, q_lower: &str) -> bool {
    q_lower.is_empty()
        || item.name.to_ascii_lowercase().contains(q_lower)
        || item.description.to_ascii_lowercase().contains(q_lower)
        || item.author.to_ascii_lowercase().contains(q_lower)
        || item.kind.label().to_ascii_lowercase().contains(q_lower)
}

fn filter_and_sort_items<'a>(items: &'a [HookManagedItem], filter: AddonsFilter, query: &str) -> Vec<&'a HookManagedItem> {
    let q_lower = query.trim().to_ascii_lowercase();
    let mut visible: Vec<&HookManagedItem> = items.iter().filter(|it| filter.matches(it) && item_matches_query(it, &q_lower)).collect();
    let rank = |it: &HookManagedItem| -> u8 { if it.enabled { 0 } else if it.installed { 1 } else { 2 } };
    visible.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())).then_with(|| a.name.cmp(&b.name)));
    visible
}

fn toolbar_icon_btn(
    id: &'static str,
    icon_path: &'static str,
    enabled: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let btn = icon_btn(id, icon_path, (15.0, 15.0), (34.0, 34.0), if enabled { theme.ink2 } else { theme.faint }, theme, on_click)
        .rounded(px(8.0)).border_1().border_color(theme.line).bg(theme.fill);
    if enabled { btn.hover(move |s| s.bg(theme.fill2)) } else { btn.opacity(0.45).cursor_default() }
}

struct ItemRowCtx<'a> {
    tool: HookManagerTool,
    any_windower_addon_enabled: bool,
    any_install_busy: bool,
    busy_item: Option<&'a (HookManagerTool, HookItemKind, String)>,
    confirm_uninstall: Option<&'a (HookItemKind, String)>,
    theme: SkylineTheme,
}

pub(super) fn render_addons_pane(
    snap: &AppSnapshot,
    ui: &AddonsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let hm = &snap.hook_manager;
    let active_tool = ui.resolved_tool(hm);
    let active_filter = if ui.filter.valid_for(active_tool) { ui.filter } else { AddonsFilter::All };
    let w_enabled = hm.windower_items.iter().filter(|i| i.enabled).count();
    let a_enabled = hm.ashita_items.iter().filter(|i| i.enabled).count();
    let active_detected = match active_tool {
        HookManagerTool::Windower4 => hm.windower_detected,
        HookManagerTool::Ashita4 => hm.ashita_detected,
    };
    let visible_notice = hm.status_notice.as_ref().filter(|n| ui.dismissed_notice.as_ref() != Some(*n));

    let header = hbetween(12.0)
        .flex_wrap()
        .child(
            vstack(2.0).min_w_0()
                .child(pane_title("Addons & Plugins", theme))
                .child(txt(12.0, theme.sub, t("Manage Windower 4 & Ashita v4 plugins, Lua addons, boot configs, and profiles."))),
        )
        .child(
            hstack(8.0)
                .flex_shrink_0()
                .child(seg_options(
                    "addons-tool-seg",
                    34.0,
                    [
                        (HookManagerTool::Windower4, fmt::hook_tab_count("Windower 4", w_enabled), active_tool == HookManagerTool::Windower4),
                        (HookManagerTool::Ashita4, fmt::hook_tab_count("Ashita v4", a_enabled), active_tool == HookManagerTool::Ashita4),
                    ],
                    theme,
                    |tool, this, cx| { this.addons_ui.select_tool(tool); cx.notify(); },
                    cx,
                ).min_w(px(288.0)))
                .child(toolbar_icon_btn("addons-refresh-btn", "icons/refresh.svg", true, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::RefreshHookManager { fetch_catalog: false }, cx);
                })))
                .child(toolbar_icon_btn("addons-open-folder-btn", "icons/folder.svg", active_detected, theme, cx.listener(move |this, _, _, cx| {
                    if !active_detected { return; }
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::OpenHookToolFolder(active_tool), cx);
                }))),
        );

    let mut root = vstack(14.0).child(header).when_some(visible_notice, |col, (ok, raw)| {
        let tone = if *ok { theme.ok } else { theme.warn };
        let ico = if *ok { "icons/check.svg" } else { "icons/alert.svg" };
        let notice_key = (*ok, raw.clone());
        col.child(alert_banner(tone, ico, redact_sensitive_text(raw, snap)).child(
            icon_btn("addons-dismiss-notice", "icons/win-close.svg", (12.0, 12.0), (22.0, 22.0), tone, theme, cx.listener(move |this, _, _, cx| {
                this.addons_ui.dismissed_notice = Some(notice_key.clone());
                cx.notify();
            }))
            .flex_shrink_0(),
        ))
    });

    if !active_detected {
        return root.child(render_not_detected_card(active_tool, theme, cx));
    }

    root = match active_tool {
        HookManagerTool::Windower4 => render_windower_context(root, snap, ui, w_enabled, theme, cx),
        HookManagerTool::Ashita4 => render_ashita_context(root, snap, ui, a_enabled, theme, cx),
    };
    if ui.github_open {
        root = root.child(render_github_install_panel(snap, ui, theme, cx));
    }

    let raw_items: &[HookManagedItem] = match active_tool {
        HookManagerTool::Windower4 => &hm.windower_items,
        HookManagerTool::Ashita4 => &hm.ashita_items,
    };
    let clean_search = sanitize_ui_text(&ui.search_query, 64, false);
    let filters: &[AddonsFilter] = match active_tool {
        HookManagerTool::Windower4 => &AddonsFilter::WINDOWER_ALL,
        HookManagerTool::Ashita4 => &AddonsFilter::ASHITA_ALL,
    };
    let visible = filter_and_sort_items(raw_items, active_filter, &ui.search_query);
    let row_ctx = ItemRowCtx {
        tool: active_tool,
        any_windower_addon_enabled: hm.windower_items.iter().any(|i| i.kind == HookItemKind::Addon && i.enabled),
        any_install_busy: hm.busy_item.is_some() || hm.github_check_busy,
        busy_item: hm.busy_item.as_ref(),
        confirm_uninstall: ui.confirm_uninstall.as_ref(),
        theme,
    };

    root.child(
        vstack(8.0)
            .child(
                hstack(6.0)
                    .child(text_input_box(
                        "addons-search-input",
                        TextInput {
                            placeholder: t("Search addons & plugins…"), value: &clean_search, secret: false,
                            focused: ui.active_input == Some(AddonsInputField::Search), height: 34.0,
                        },
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.addons_ui.ashita_ini_menu_open = false;
                            this.addons_ui.confirm_uninstall = None;
                            this.addons_ui.active_input = Some(AddonsInputField::Search);
                            cx.notify();
                        }),
                    ).flex_1().min_w_0())
                    .when(!ui.search_query.is_empty(), |row| {
                        row.child(toolbar_icon_btn("addons-search-clear", "icons/win-close.svg", true, theme, cx.listener(|this, _, _, cx| {
                            this.addons_ui.search_query.clear();
                            if this.addons_ui.active_input == Some(AddonsInputField::Search) { this.addons_ui.active_input = None; }
                            cx.notify();
                        })))
                    }),
            )
            .child(hstack(6.0).flex_wrap().children(filters.iter().enumerate().map(|(i, &f)| {
                let count = raw_items.iter().filter(|it| f.matches(it)).count();
                pill_toggle(SharedString::from(format!("addons-filter-{i}")), fmt::hook_tab_count(f.label(), count), active_filter == f, theme, cx.listener(move |this, _, _, cx| {
                    this.addons_ui.filter = f;
                    this.addons_ui.confirm_uninstall = None;
                    cx.notify();
                }))
                .whitespace_nowrap()
            }))),
    )
    .child(if visible.is_empty() {
        let filtered_empty = !raw_items.is_empty();
        card(18.0, 10.0, theme)
            .child(txt(13.0, theme.sub, if filtered_empty { t("No matching addons or plugins.") } else { t("No addons or plugins found.") }))
            .when(filtered_empty, |c| {
                c.child(hstack(8.0).child(
                    action_btn("addons-reset-filters", t("Clear"), false, theme, cx.listener(|this, _, _, cx| {
                        this.addons_ui.search_query.clear();
                        this.addons_ui.filter = AddonsFilter::All;
                        this.addons_ui.active_input = None;
                        cx.notify();
                    }))
                    .whitespace_nowrap(),
                ))
            })
            .into_any_element()
    } else {
        vstack(0.0)
            .rounded(px(10.0)).border_1().border_color(theme.hairline).bg(theme.fill).overflow_hidden()
            .children(visible.into_iter().enumerate().map(|(row_idx, item)| render_item_row(row_idx, item, &row_ctx, cx)))
            .into_any_element()
    })
}

fn append_github_toolbar_actions(
    row: Div,
    id_suffix: &str,
    hm: &HookManagerInventory,
    ui: &AddonsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let gh_busy = hm.github_check_busy || hm.busy_item.is_some();
    let upd_count = hm.github_updates_available;
    row.child(
        pill_toggle(
            SharedString::from(format!("addons-github-toggle-{id_suffix}")),
            t("+ GitHub"),
            ui.github_open,
            theme,
            cx.listener(|this, _, _, cx| {
                this.addons_ui.github_open = !this.addons_ui.github_open;
                this.addons_ui.active_input =
                    this.addons_ui.github_open.then_some(AddonsInputField::GithubUrl);
                cx.notify();
            }),
        )
        .whitespace_nowrap(),
    )
    .when(hm.github_tracked_count > 0, |r| {
        r.child(
            action_btn(
                SharedString::from(format!("addons-gh-check-{id_suffix}")),
                if hm.github_check_busy { t("Checking…") } else { t("Check GitHub") },
                false,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if gh_busy { return; }
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::CheckGithubAddonUpdates, cx);
                }),
            )
            .whitespace_nowrap()
            .when(gh_busy, |b| b.opacity(0.6).cursor_default()),
        )
        .when(upd_count > 0 && !gh_busy, |r2| {
            r2.child(
                action_btn(
                    SharedString::from(format!("addons-gh-upd-all-{id_suffix}")),
                    fmt::github_update_all_count(upd_count),
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.addons_ui.dismissed_notice = None;
                        this.dispatch(EngineAction::UpdateAllGithubAddons, cx);
                    }),
                )
                .whitespace_nowrap(),
            )
        })
    })
}

fn render_windower_context(
    root: Div,
    snap: &AppSnapshot,
    ui: &AddonsUiState,
    w_enabled: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let hm = &snap.hook_manager;
    let w_installed = hm.windower_items.iter().filter(|i| i.installed).count();
    let cat_busy = hm.windower_catalog_busy;
    let right = append_github_toolbar_actions(hstack(8.0).flex_wrap(), "w", hm, ui, theme, cx)
        .child(
            pill_toggle("addons-profiles-toggle", t("Profile settings"), ui.profiles_open, theme, cx.listener(|this, _, _, cx| {
                let snap = this.engine.snapshot();
                this.addons_ui.toggle_profiles_drawer(&snap.hook_manager);
                cx.notify();
            }))
            .whitespace_nowrap(),
        )
        .child(
            action_btn(
                "addons-sync-catalog",
                if cat_busy { t("Syncing catalog…") } else { t("Sync catalog") },
                !hm.windower_catalog_loaded && !cat_busy,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if cat_busy { return; }
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::RefreshHookManager { fetch_catalog: true }, cx);
                }),
            )
            .whitespace_nowrap()
            .when(cat_busy, |b| b.opacity(0.65).cursor_default()),
        );
    root.child(
        card(12.0, 10.0, theme).child(
            hbetween(10.0)
                .flex_wrap()
                .child(txt(12.5, theme.sub, fmt::hook_counts_summary(w_enabled, w_installed, hm.windower_items.len())).whitespace_nowrap())
                .child(right),
        ),
    )
    .when(!hm.windower_catalog_loaded && !cat_busy, |col| {
        col.child(
            alert_banner(theme.ice, "icons/download.svg", t("Sync the Windower 4 catalog to browse and install plugins and addons.")).child(
                action_btn("addons-hint-sync", t("Sync catalog"), true, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::RefreshHookManager { fetch_catalog: true }, cx);
                }))
                .flex_shrink_0()
                .whitespace_nowrap(),
            ),
        )
    })
    .when(ui.profiles_open, |col| col.child(render_windower_profiles_panel(snap, ui, theme, cx)))
}

fn render_ashita_context(
    root: Div,
    snap: &AppSnapshot,
    ui: &AddonsUiState,
    a_enabled: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let hm = &snap.hook_manager;
    let sel_ini = if hm.ashita_selected_ini.is_empty() { t("Default").to_string() } else { sanitize_ui_text(&hm.ashita_selected_ini, 64, false) };
    let script_disp = sanitize_ui_text(&hm.ashita_script_name, 64, false);
    root.child(
        card(12.0, 10.0, theme)
            .child(
                hbetween(10.0)
                    .flex_wrap()
                    .child(
                        hstack(8.0)
                            .flex_wrap()
                            .child(bold_txt(12.0, theme.sub, t("Boot config")).whitespace_nowrap())
                            .child(
                                dropdown_trigger("addons-ashita-ini-dd", sel_ini, ui.ashita_ini_menu_open, 32.0, theme, cx.listener(|this, _, _, cx| {
                                    this.addons_ui.ashita_ini_menu_open = !this.addons_ui.ashita_ini_menu_open;
                                    this.addons_ui.active_input = None;
                                    cx.notify();
                                }))
                                .min_w(px(176.0)).max_w(px(260.0)),
                            )
                            .when(!script_disp.is_empty(), |r| {
                                r.child(pill_badge(fmt::hook_script_badge(&script_disp), theme.ice, !is_japanese()))
                            }),
                    )
                    .child(append_github_toolbar_actions(
                        hstack(8.0)
                            .flex_wrap()
                            .child(txt(12.5, theme.sub, fmt::hook_installed_enabled_summary(a_enabled, hm.ashita_items.len())).whitespace_nowrap()),
                        "a",
                        hm,
                        ui,
                        theme,
                        cx,
                    )),
            )
            .when(ui.ashita_ini_menu_open && !hm.ashita_boot_inis.is_empty(), |c| {
                c.child(inline_menu(theme).children(hm.ashita_boot_inis.iter().enumerate().map(|(i, ini)| {
                    let active = ini.eq_ignore_ascii_case(&hm.ashita_selected_ini);
                    let ini_val = ini.clone();
                    menu_check_item(SharedString::from(format!("addons-ashita-ini-opt-{i}")), sanitize_ui_text(ini, 64, false), active, theme, cx.listener(move |this, _, _, cx| {
                        this.addons_ui.ashita_ini_menu_open = false;
                        this.addons_ui.dismissed_notice = None;
                        this.dispatch(EngineAction::SelectAshitaBootIni { ini_name: ini_val.clone() }, cx);
                    }))
                })))
            }),
    )
    .when(!hm.ashita_addons_plugin_enabled, |col| {
        col.child(alert_banner(
            theme.warn,
            "icons/alert.svg",
            t("Ashita's addons plugin is off in this script; enabling an addon turns it on."),
        ))
    })
}

fn render_not_detected_card(tool: HookManagerTool, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> Div {
    let title = match tool {
        HookManagerTool::Windower4 => t("Windower 4 not found on disk"),
        HookManagerTool::Ashita4 => t("Ashita v4 not found on disk"),
    };
    card(20.0, 12.0, theme)
        .child(hstack(10.0).child(icon("icons/alert.svg", 18.0, 18.0, theme.warn)).child(bold_txt(14.5, theme.ink, title)))
        .child(txt(12.5, theme.sub, t("Configure or install Windower 4 or Ashita v4 in Settings → System to manage plugins and addons.")))
        .child(
            hstack(8.0)
                .flex_wrap()
                .child(action_btn("addons-open-launch-tools", t("Open Launch tools"), true, theme, cx.listener(|this, _, _, cx| {
                    this.clear_transient_inputs();
                    this.page = Page::Settings;
                    this.settings_tab = SettingsTab::System;
                    cx.notify();
                })).whitespace_nowrap())
                .child(action_btn("addons-empty-refresh", t("Refresh"), false, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::RefreshHookManager { fetch_catalog: false }, cx);
                })).whitespace_nowrap()),
        )
}

fn render_item_row(row_idx: usize, item: &HookManagedItem, ctx: &ItemRowCtx<'_>, cx: &mut Context<CrystalApp>) -> Div {
    let (theme, tool, kind, raw_name, enabled_now) = (ctx.theme, ctx.tool, item.kind, &item.name, item.enabled);
    let clean_name = sanitize_ui_text(&item.name, 64, false);
    let clean_ver = sanitize_ui_text(&item.version, 24, false);
    let ver_label = if clean_ver.is_empty() { String::new() } else if clean_ver.starts_with(['v', 'V']) { clean_ver } else { format!("v{clean_ver}") };
    let clean_author = sanitize_ui_text(&item.author, 48, false);
    let clean_desc = sanitize_ui_text(&item.description, 240, false);
    let safe_url = item.url.as_deref().and_then(validate_safe_browser_url).map(str::to_string);
    let (kind_lbl, kind_tone) = match kind {
        HookItemKind::Plugin => (t("Plugin"), theme.ice),
        HookItemKind::Addon => (t("Addon"), theme.ok),
        HookItemKind::PolPlugin => (t("POL Plugin"), theme.gold),
    };
    let luacore_locked = tool == HookManagerTool::Windower4
        && kind == HookItemKind::Plugin
        && item.name.eq_ignore_ascii_case("LuaCore")
        && item.enabled
        && ctx.any_windower_addon_enabled;
    let can_uninstall = item.installed
        && item.source != HookItemSource::Required
        && match tool {
            HookManagerTool::Windower4 => !item.name.eq_ignore_ascii_case("LuaCore"),
            HookManagerTool::Ashita4 => {
                (item.github.is_some() || item.source == HookItemSource::Custom)
                    && !(kind == HookItemKind::Plugin && item.name.eq_ignore_ascii_case("addons"))
            }
        };
    let is_confirming = ctx.confirm_uninstall.is_some_and(|(k, n)| *k == kind && n.eq_ignore_ascii_case(&item.name));
    let this_busy = ctx.busy_item.is_some_and(|(bt, bk, bn)| {
        *bt == tool && *bk == kind && bn.eq_ignore_ascii_case(&item.name)
    });
    let any_busy = ctx.any_install_busy;
    let gh = item.github.as_ref();
    let gh_has_update = gh.is_some_and(|g| g.update_available_sha.is_some());
    let gh_cap_warn = gh.filter(|g| !g.new_capabilities_warning.is_empty());
    let gh_compare_url = gh.and_then(|g| g.compare_url.as_deref()).and_then(validate_safe_browser_url).map(str::to_string);

    vstack(6.0)
        .px(px(14.0)).py(px(10.0))
        .when(row_idx > 0, |r| r.border_t_1().border_color(theme.hairline))
        .hover(move |s| s.bg(theme.fill2.opacity(0.42)))
        .child(
            hbetween(12.0)
                .flex_wrap()
                .child(
                    vstack(3.0)
                        .flex_1().min_w_0()
                        .child(
                            hstack(6.0)
                                .flex_wrap()
                                .child(pill_badge(kind_lbl, kind_tone, !is_japanese()))
                                .child(bold_txt(13.0, theme.ink, clean_name.clone()).whitespace_nowrap())
                                .when(!ver_label.is_empty(), |r| {
                                    r.child(
                                        mono_txt(10.5, theme.faint, ver_label)
                                            .px(px(5.0)).py(px(1.0)).rounded(px(4.0))
                                            .bg(theme.field).border_1().border_color(theme.hairline).whitespace_nowrap(),
                                    )
                                })
                                .when(!clean_author.is_empty(), |r| r.child(txt(11.5, theme.faint, fmt::hook_author_by(&clean_author)).whitespace_nowrap()))
                                .when(item.source == HookItemSource::Required, |r| r.child(pill_badge(t("Required"), theme.gold, !is_japanese())))
                                .when(gh.is_some(), |r| r.child(pill_badge("GitHub", theme.ice, !is_japanese())))
                                .when(gh.is_none() && item.source == HookItemSource::Custom, |r| r.child(pill_badge(t("Custom"), theme.sub, !is_japanese())))
                                .when(item.via_init_txt, |r| r.child(pill_badge(t("via init.txt"), theme.ice, !is_japanese()))),
                        )
                        .when(!clean_desc.is_empty(), |col| col.child(txt(11.5, theme.sub, clean_desc)))
                        .when_some(gh_cap_warn, |col, g| {
                            let labels: Vec<&str> = g.new_capabilities_warning.iter().map(|c| t(c.label())).collect();
                            col.child(txt(11.0, theme.warn, fmt::github_paused_caps_warning(&labels.join(", "))))
                        })
                        .when(luacore_locked, |col| {
                            col.child(txt(11.0, theme.gold, phrase(
                                "Required while any Windower addon is enabled.",
                                "Windower の Lua アドオンが有効な間は必須のため無効化できません。",
                            )))
                        }),
                )
                .child(
                    hstack(6.0)
                        .flex_shrink_0()
                        .when(item.has_data_dir, |r| {
                            let data_name = raw_name.clone();
                            r.child(icon_btn(SharedString::from(format!("addons-data-{row_idx}")), "icons/folder.svg", (14.0, 14.0), (28.0, 28.0), theme.sub, theme, cx.listener(move |this, _, _, cx| {
                                this.addons_ui.dismissed_notice = None;
                                this.dispatch(EngineAction::OpenHookItemDataFolder { tool, kind, name: data_name.clone() }, cx);
                            })))
                        })
                        .when_some(safe_url, |r, url| {
                            r.child(icon_btn(SharedString::from(format!("addons-web-{row_idx}")), "icons/external-link.svg", (13.5, 13.5), (28.0, 28.0), theme.sub, theme, move |_, _, cx| {
                                open_url_in_browser(&url, cx);
                            }))
                        })
                        .when(item.installed, |r| {
                            let (uninst_name, tog_name, upd_name) = (raw_name.clone(), raw_name.clone(), raw_name.clone());
                            let needs_cap_approval = gh_cap_warn.is_some();
                            r.when_some(gh_compare_url.filter(|_| gh_has_update), |row, cmp_url| {
                                row.child(
                                    action_btn(SharedString::from(format!("addons-diff-{row_idx}")), t("Diff ↗"), false, theme, move |_, _, cx| {
                                        open_url_in_browser(&cmp_url, cx);
                                    })
                                    .whitespace_nowrap(),
                                )
                            })
                            .when(gh_has_update, |row| {
                                if this_busy {
                                    row.child(bold_txt(11.5, theme.ice_hi, t("Updating…")).whitespace_nowrap())
                                } else {
                                    let lbl = if needs_cap_approval { t("Approve & Update") } else { t("Update") };
                                    let approved_sha = gh
                                        .and_then(|g| g.update_available_sha.clone())
                                        .filter(|_| needs_cap_approval);
                                    row.child(
                                        action_btn(
                                            SharedString::from(format!("addons-gh-upd-{row_idx}")),
                                            lbl,
                                            !any_busy && !needs_cap_approval,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                if any_busy { return; }
                                                this.addons_ui.dismissed_notice = None;
                                                this.dispatch(
                                                    EngineAction::UpdateGithubAddon {
                                                        tool,
                                                        kind,
                                                        name: upd_name.clone(),
                                                        approved_sha: approved_sha.clone(),
                                                    },
                                                    cx,
                                                );
                                            }),
                                        )
                                        .whitespace_nowrap()
                                        .when(needs_cap_approval, |b| {
                                            b.border_color(theme.warn)
                                                .bg(theme.warn.opacity(0.18))
                                                .text_color(theme.warn)
                                                .hover(move |s| s.bg(theme.warn.opacity(0.28)).text_color(theme.warn))
                                        })
                                        .when(any_busy, |b| b.opacity(0.55).cursor_default()),
                                    )
                                }
                            })
                            .when(can_uninstall && !is_confirming, |row| {
                                row.child(icon_btn(SharedString::from(format!("addons-trash-{row_idx}")), "icons/trash.svg", (14.0, 14.0), (28.0, 28.0), theme.faint, theme, cx.listener(move |this, _, _, cx| {
                                    this.addons_ui.confirm_uninstall = Some((kind, uninst_name.clone()));
                                    cx.notify();
                                })))
                            })
                            .child(if luacore_locked {
                                div().id(SharedString::from(format!("addons-tog-lock-{row_idx}"))).opacity(0.55).cursor_default().child(toggle_switch(true, theme))
                            } else {
                                div().id(SharedString::from(format!("addons-tog-{row_idx}"))).cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                                    this.addons_ui.confirm_uninstall = None;
                                    this.addons_ui.dismissed_notice = None;
                                    let act = match tool {
                                        HookManagerTool::Windower4 => EngineAction::ToggleWindowerAutoload { kind, name: tog_name.clone(), enable: !enabled_now },
                                        HookManagerTool::Ashita4 => EngineAction::ToggleAshitaItem { kind, name: tog_name.clone(), enable: !enabled_now },
                                    };
                                    this.dispatch(act, cx);
                                }))
                                .child(toggle_switch(enabled_now, theme))
                            })
                        })
                        .when(!item.installed, |r| {
                            if this_busy {
                                r.child(
                                    bold_txt(12.0, theme.ice_hi, t("Installing…"))
                                        .px(px(12.0)).py(px(6.0)).rounded(px(8.0)).border_1()
                                        .border_color(theme.ice.opacity(0.45)).bg(theme.badge).opacity(0.8).whitespace_nowrap(),
                                )
                            } else {
                                let inst_name = raw_name.clone();
                                r.child(
                                    action_btn(SharedString::from(format!("addons-inst-{row_idx}")), t("+ Install"), !any_busy, theme, cx.listener(move |this, _, _, cx| {
                                        if any_busy { return; }
                                        this.addons_ui.dismissed_notice = None;
                                        this.dispatch(EngineAction::InstallWindowerItem { kind, name: inst_name.clone() }, cx);
                                    }))
                                    .whitespace_nowrap()
                                    .when(any_busy, |b| b.opacity(0.55).cursor_default()),
                                )
                            }
                        }),
                ),
        )
        .when(is_confirming, |row| {
            let del_name = raw_name.clone();
            row.child(
                hbetween(10.0)
                    .flex_wrap().pt(px(8.0)).border_t_1().border_color(theme.hairline)
                    .child(txt(12.0, theme.warn, fmt::hook_uninstall_confirm(&clean_name, item.has_data_dir)).flex_1().min_w_0())
                    .child(inline_confirm_bar(
                        &format!("addons-uninst-{row_idx}"),
                        "",
                        "Confirm uninstall",
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.addons_ui.confirm_uninstall = None;
                            this.addons_ui.dismissed_notice = None;
                            let act = match tool {
                                HookManagerTool::Windower4 => EngineAction::UninstallWindowerItem { kind, name: del_name.clone() },
                                HookManagerTool::Ashita4 => EngineAction::UninstallAshitaItem { kind, name: del_name.clone() },
                            };
                            this.dispatch(act, cx);
                        }),
                        cx.listener(|this, _, _, cx| {
                            this.addons_ui.confirm_uninstall = None;
                            cx.notify();
                        }),
                    )),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_item(name: &str, kind: HookItemKind, installed: bool, enabled: bool) -> HookManagedItem {
        HookManagedItem {
            id: name.to_ascii_lowercase(), name: name.into(), kind, source: HookItemSource::Official,
            installed, enabled, via_init_txt: false, version: String::new(), author: String::new(),
            description: String::new(), has_data_dir: false, url: None, github: None,
        }
    }

    #[core::prelude::v1::test]
    fn auto_selects_detected_tool_and_sorts_enabled_installed_catalog() {
        let ui = AddonsUiState::default();
        let mut hm = HookManagerInventory::default();
        assert_eq!(ui.resolved_tool(&hm), HookManagerTool::Windower4);
        hm.ashita_detected = true;
        assert_eq!(ui.resolved_tool(&hm), HookManagerTool::Ashita4);
        hm.windower_detected = true;
        assert_eq!(ui.resolved_tool(&hm), HookManagerTool::Windower4);
        let items = vec![
            mk_item("Zebra", HookItemKind::Addon, false, false),
            mk_item("beta", HookItemKind::Plugin, true, false),
            mk_item("Alpha", HookItemKind::Addon, false, false),
            mk_item("GearSwap", HookItemKind::Addon, true, true),
            mk_item("config", HookItemKind::Plugin, true, true),
            mk_item("AutoRA", HookItemKind::Addon, true, false),
        ];
        let sorted: Vec<&str> = filter_and_sort_items(&items, AddonsFilter::All, "").into_iter().map(|i| i.name.as_str()).collect();
        assert_eq!(sorted, vec!["config", "GearSwap", "AutoRA", "beta", "Alpha", "Zebra"]);
        assert_eq!(filter_and_sort_items(&items, AddonsFilter::Catalog, "alp").len(), 1);
    }

    #[core::prelude::v1::test]
    fn browser_url_validator_accepts_http_and_blocks_unsafe_urls() {
        assert_eq!(validate_safe_browser_url("https://github.com/Windower/Lua"), Some("https://github.com/Windower/Lua"));
        assert_eq!(validate_safe_browser_url("javascript:alert(1)"), None);
        assert_eq!(validate_safe_browser_url("file:///etc/passwd"), None);
        assert_eq!(validate_safe_browser_url("https://"), None);
        assert_eq!(validate_safe_browser_url("https://example.com/\u{202E}bad"), None);
    }
}
