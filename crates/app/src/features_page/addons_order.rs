use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, hbetween, hstack, icon_btn, mono_txt, pill_badge,
    toggle_switch, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::{is_japanese, phrase, t, EngineAction, HookItemKind, HookManagedItem, HookManagerTool};
use gpui_kit::*;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddonsFilter {
    #[default]
    All,
    Enabled,
    Installed,
    Catalog,
    Plugins,
    Addons,
    PolPlugins,
}

impl AddonsFilter {
    pub(super) const WINDOWER_ALL: [Self; 6] = [
        Self::All,
        Self::Enabled,
        Self::Installed,
        Self::Catalog,
        Self::Plugins,
        Self::Addons,
    ];
    pub(super) const ASHITA_ALL: [Self; 5] = [
        Self::All,
        Self::Enabled,
        Self::Plugins,
        Self::Addons,
        Self::PolPlugins,
    ];

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Enabled => "Enabled",
            Self::Installed => "Installed",
            Self::Catalog => "Catalog",
            Self::Plugins => "Plugins",
            Self::Addons => "Addons",
            Self::PolPlugins => "POL Plugins",
        }
    }

    pub(super) const fn valid_for(self, tool: HookManagerTool) -> bool {
        match tool {
            HookManagerTool::Windower4 => !matches!(self, Self::PolPlugins),
            HookManagerTool::Ashita4 => !matches!(self, Self::Installed | Self::Catalog),
        }
    }

    pub(super) fn matches(self, item: &HookManagedItem) -> bool {
        match self {
            Self::All => true,
            Self::Enabled => is_item_active(item),
            Self::Installed => item.installed,
            Self::Catalog => !item.installed,
            Self::Plugins => item.kind == HookItemKind::Plugin,
            Self::Addons => item.kind == HookItemKind::Addon,
            Self::PolPlugins => item.kind == HookItemKind::PolPlugin,
        }
    }
}

pub(super) fn is_item_active(item: &HookManagedItem) -> bool {
    item.enabled || item.via_init_txt
}

pub(super) fn count_active_hook_items(items: &[HookManagedItem]) -> usize {
    items.iter().filter(|i| is_item_active(i)).count()
}

fn has_non_init_windower_addon(tool: HookManagerTool, items: &[HookManagedItem]) -> bool {
    tool == HookManagerTool::Windower4
        && items
            .iter()
            .any(|i| i.kind == HookItemKind::Addon && i.enabled && !i.via_init_txt)
}

const fn kind_exec_rank(kind: HookItemKind) -> u8 {
    match kind {
        HookItemKind::Plugin => 0,
        HookItemKind::Addon => 1,
        HookItemKind::PolPlugin => 2,
    }
}

fn active_exec_key(
    tool: HookManagerTool,
    item: &HookManagedItem,
    has_non_init_windower_addon: bool,
) -> (u8, u8, usize) {
    let k = kind_exec_rank(item.kind);
    if tool == HookManagerTool::Windower4 && item.via_init_txt {
        let is_forced_luacore = item.kind == HookItemKind::Plugin
            && item.name.eq_ignore_ascii_case("LuaCore")
            && has_non_init_windower_addon;
        if is_forced_luacore {
            // `windower_mmf.rs` skips `init.txt` plugins from `<autoload>` then prepends
            // `LuaCore` at index 0 whenever any non-`init.txt` `<autoload>` addon is enabled.
            return (k, 0, 0);
        }
        return (k, 1, item.init_txt_order.unwrap_or(usize::MAX));
    }
    if item.enabled || item.autoload_order.is_some() {
        (k, 0, item.autoload_order.unwrap_or(usize::MAX))
    } else {
        (k, 1, item.init_txt_order.unwrap_or(usize::MAX))
    }
}

fn item_sort_key(
    tool: HookManagerTool,
    item: &HookManagedItem,
    has_non_init_windower_addon: bool,
) -> (u8, u8, u8, usize) {
    if is_item_active(item) {
        let (k, bucket, ord) = active_exec_key(tool, item, has_non_init_windower_addon);
        (0, k, bucket, ord)
    } else if item.installed {
        (1, 0, 0, 0)
    } else {
        (2, 0, 0, 0)
    }
}

pub(super) fn is_item_reorderable(item: &HookManagedItem) -> bool {
    matches!(item.kind, HookItemKind::Plugin | HookItemKind::Addon)
        && item.enabled
        && !item.via_init_txt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ActiveOrderMeta {
    pub(super) exec_rank: usize,
    pub(super) reorder: Option<(bool, bool)>,
}

pub(super) fn compute_active_order_meta(
    tool: HookManagerTool,
    items: &[HookManagedItem],
) -> HashMap<(HookItemKind, String), ActiveOrderMeta> {
    let active_sorted = filter_and_sort_items(tool, items, AddonsFilter::Enabled, "");
    let mut out = HashMap::with_capacity(active_sorted.len());
    for kind in [HookItemKind::Plugin, HookItemKind::Addon, HookItemKind::PolPlugin] {
        let mut reorder_keys: Vec<String> = Vec::new();
        for (idx, item) in active_sorted
            .iter()
            .copied()
            .filter(|it| it.kind == kind)
            .enumerate()
        {
            let key_id = item.id.to_ascii_lowercase();
            out.insert(
                (kind, key_id.clone()),
                ActiveOrderMeta {
                    exec_rank: idx + 1,
                    reorder: None,
                },
            );
            if is_item_reorderable(item) {
                reorder_keys.push(key_id);
            }
        }
        if reorder_keys.len() >= 2 {
            let last = reorder_keys.len() - 1;
            for (pos, key_id) in reorder_keys.into_iter().enumerate() {
                if let Some(meta) = out.get_mut(&(kind, key_id)) {
                    meta.reorder = Some((pos > 0, pos < last));
                }
            }
        }
    }
    out
}

fn item_matches_query(item: &HookManagedItem, q_lower: &str) -> bool {
    q_lower.is_empty()
        || item.name.to_ascii_lowercase().contains(q_lower)
        || item.description.to_ascii_lowercase().contains(q_lower)
        || item.author.to_ascii_lowercase().contains(q_lower)
        || item.kind.label().to_ascii_lowercase().contains(q_lower)
}

pub(super) fn filter_and_sort_items<'a>(
    tool: HookManagerTool,
    items: &'a [HookManagedItem],
    filter: AddonsFilter,
    query: &str,
) -> Vec<&'a HookManagedItem> {
    let q_lower = query.trim().to_ascii_lowercase();
    let forced_luacore = has_non_init_windower_addon(tool, items);
    let mut visible: Vec<&HookManagedItem> = items
        .iter()
        .filter(|it| filter.matches(it) && item_matches_query(it, &q_lower))
        .collect();
    visible.sort_by(|a, b| {
        item_sort_key(tool, a, forced_luacore)
            .cmp(&item_sort_key(tool, b, forced_luacore))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    visible
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ItemOrderState {
    pub(super) luacore_locked: bool,
    pub(super) is_windower_duplicate: bool,
    pub(super) init_txt_only: bool,
    pub(super) exec_rank: Option<usize>,
    pub(super) reorder_bounds: Option<(bool, bool)>,
}

pub(super) fn resolve_item_order_state(
    tool: HookManagerTool,
    item: &HookManagedItem,
    any_windower_addon_enabled: bool,
    has_non_init_windower_addon: bool,
    allow_reorder: bool,
    order_meta: &HashMap<(HookItemKind, String), ActiveOrderMeta>,
) -> ItemOrderState {
    let is_windower_luacore = tool == HookManagerTool::Windower4
        && item.kind == HookItemKind::Plugin
        && item.name.eq_ignore_ascii_case("LuaCore");
    let active_meta = order_meta
        .get(&(item.kind, item.id.to_ascii_lowercase()))
        .copied();
    ItemOrderState {
        luacore_locked: is_windower_luacore && item.enabled && any_windower_addon_enabled,
        is_windower_duplicate: tool == HookManagerTool::Windower4
            && item.enabled
            && item.via_init_txt
            && !(is_windower_luacore && has_non_init_windower_addon),
        init_txt_only: item.via_init_txt && !item.enabled,
        exec_rank: active_meta.map(|m| m.exec_rank),
        reorder_bounds: if allow_reorder {
            active_meta.and_then(|m| m.reorder)
        } else {
            None
        },
    }
}

pub(super) fn via_script_badge_label(
    tool: HookManagerTool,
    init_txt_order: Option<usize>,
) -> String {
    let base = match tool {
        HookManagerTool::Windower4 => t("via init.txt"),
        HookManagerTool::Ashita4 => phrase("via /exec", "/exec 経由"),
    };
    match init_txt_order {
        Some(ord) => format!("{base} #{ord}"),
        None => base.to_string(),
    }
}

pub(super) fn windower_init_count_badge(count: usize) -> String {
    if is_japanese() {
        format!("init.txt 経由 {count}件")
    } else {
        format!("{count} via init.txt")
    }
}

fn windower_overlap_banner_msg(count: usize) -> String {
    if is_japanese() {
        format!("{count} 件の項目が settings.xml と scripts/init.txt の両方で有効になっています。")
    } else if count == 1 {
        "1 item is enabled in both settings.xml and scripts/init.txt.".into()
    } else {
        format!("{count} items are enabled in both settings.xml and scripts/init.txt.")
    }
}

pub(super) fn render_exec_rank_badge(exec_rank: usize, theme: SkylineTheme) -> Div {
    mono_txt(10.5, theme.ice_hi, format!("#{exec_rank}"))
        .min_w(px(24.0))
        .px(px(5.0))
        .py(px(1.5))
        .rounded(px(5.0))
        .bg(theme.badge)
        .border_1()
        .border_color(theme.ice.opacity(0.32))
        .font_weight(FontWeight::SEMIBOLD)
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .whitespace_nowrap()
}

fn reorder_icon_btn(
    id: SharedString,
    icon_path: &'static str,
    enabled: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let btn = icon_btn(
        id,
        icon_path,
        (11.0, 11.0),
        (22.0, 22.0),
        if enabled { theme.sub } else { theme.faint },
        theme,
        on_click,
    )
    .rounded(px(5.0))
    .border_1()
    .border_color(theme.hairline)
    .bg(theme.field);
    if enabled {
        btn.hover(move |s| s.bg(theme.fill2).border_color(theme.line))
    } else {
        btn.opacity(0.32).cursor_default()
    }
}

pub(super) fn render_reorder_controls(
    row_idx: usize,
    tool: HookManagerTool,
    item: &HookManagedItem,
    (can_up, can_down): (bool, bool),
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let kind = item.kind;
    let (up_name, down_name) = (item.name.clone(), item.name.clone());
    hstack(2.0)
        .flex_shrink_0()
        .child(reorder_icon_btn(
            SharedString::from(format!("addons-move-up-{row_idx}")),
            "icons/chevron-up.svg",
            can_up,
            theme,
            cx.listener(move |this, _, _, cx| {
                if !can_up {
                    return;
                }
                this.addons_ui.confirm_uninstall = None;
                this.addons_ui.dismissed_notice = None;
                this.dispatch(
                    EngineAction::ReorderHookItem {
                        tool,
                        kind,
                        name: up_name.clone(),
                        move_up: true,
                    },
                    cx,
                );
            }),
        ))
        .child(reorder_icon_btn(
            SharedString::from(format!("addons-move-down-{row_idx}")),
            "icons/chevron-down.svg",
            can_down,
            theme,
            cx.listener(move |this, _, _, cx| {
                if !can_down {
                    return;
                }
                this.addons_ui.confirm_uninstall = None;
                this.addons_ui.dismissed_notice = None;
                this.dispatch(
                    EngineAction::ReorderHookItem {
                        tool,
                        kind,
                        name: down_name.clone(),
                        move_up: false,
                    },
                    cx,
                );
            }),
        ))
}

pub(super) fn render_windower_duplicate_badge(theme: SkylineTheme) -> Div {
    pill_badge(
        phrase("Duplicate in settings.xml", "settings.xml と重複"),
        theme.warn,
        false,
    )
}

pub(super) fn render_readonly_script_pill(tool: HookManagerTool, theme: SkylineTheme) -> Div {
    let label = match tool {
        HookManagerTool::Windower4 => phrase("In init.txt", "init.txt で管理"),
        HookManagerTool::Ashita4 => phrase("In /exec", "/exec で管理"),
    };
    hstack(5.0)
        .flex_shrink_0()
        .px(px(8.0))
        .py(px(3.5))
        .rounded(px(999.0))
        .border_1()
        .border_color(theme.ice.opacity(0.42))
        .bg(theme.badge)
        .child(div().w(px(6.0)).h(px(6.0)).rounded(px(3.0)).bg(theme.ice))
        .child(bold_txt(10.5, theme.ice_hi, label).whitespace_nowrap())
}

pub(super) fn render_edit_init_txt_btn(
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    action_btn(
        "addons-open-init-txt",
        phrase("Edit init.txt", "init.txt を編集"),
        false,
        theme,
        cx.listener(|this, _, _, cx| {
            this.addons_ui.dismissed_notice = None;
            this.dispatch(EngineAction::OpenWindowerInitScript, cx);
        }),
    )
    .whitespace_nowrap()
}

pub(super) fn render_windower_prefer_init_row(
    prefer_init: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    hbetween(12.0)
        .id("addons-prefer-init-txt")
        .pt(px(8.0))
        .border_t_1()
        .border_color(theme.hairline)
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.addons_ui.dismissed_notice = None;
            this.dispatch(EngineAction::SetWindowerPreferInitTxt(!prefer_init), cx);
        }))
        .child(
            vstack(1.5)
                .flex_1()
                .min_w_0()
                .child(bold_txt(
                    12.0,
                    theme.ink,
                    phrase("Prefer init.txt", "init.txt を優先"),
                ))
                .child(txt(
                    11.5,
                    theme.sub,
                    phrase(
                        "New installs won't auto-edit settings.xml; Crystal preserves exact <autoload> order and defers init.txt items to scripts/init.txt.",
                        "新規導入時に settings.xml を自動編集せず、<autoload> の読み込み順を正確に維持しながら init.txt 項目は scripts/init.txt に任せます。",
                    ),
                )),
        )
        .child(toggle_switch(prefer_init, theme))
}

pub(super) fn render_windower_overlap_banner(
    overlap_count: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    alert_banner(
        theme.warn,
        "icons/alert.svg",
        windower_overlap_banner_msg(overlap_count),
    )
    .flex_wrap()
    .child(
        action_btn(
            "addons-clean-init-dupes",
            phrase("Clean duplicates from settings.xml", "settings.xml から重複を削除"),
            false,
            theme,
            cx.listener(|this, _, _, cx| {
                this.addons_ui.dismissed_notice = None;
                this.dispatch(EngineAction::CleanWindowerInitDuplicates, cx);
            }),
        )
        .flex_shrink_0()
        .whitespace_nowrap()
        .border_color(theme.warn.opacity(0.65))
        .bg(theme.warn.opacity(0.16))
        .text_color(theme.warn)
        .hover(move |s| s.bg(theme.warn.opacity(0.26)).text_color(theme.warn)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_core::HookItemSource;

    fn mk_item(name: &str, kind: HookItemKind, installed: bool, enabled: bool) -> HookManagedItem {
        HookManagedItem {
            id: name.to_ascii_lowercase(),
            name: name.into(),
            kind,
            source: HookItemSource::Official,
            installed,
            enabled,
            via_init_txt: false,
            autoload_order: None,
            init_txt_order: None,
            version: String::new(),
            author: String::new(),
            description: String::new(),
            has_data_dir: false,
            url: None,
            github: None,
        }
    }

    fn mk_ordered(
        name: &str,
        kind: HookItemKind,
        autoload_order: Option<usize>,
        init_txt_order: Option<usize>,
    ) -> HookManagedItem {
        HookManagedItem {
            id: name.to_ascii_lowercase(),
            name: name.into(),
            kind,
            source: HookItemSource::Official,
            installed: true,
            enabled: autoload_order.is_some(),
            via_init_txt: init_txt_order.is_some(),
            autoload_order,
            init_txt_order,
            version: String::new(),
            author: String::new(),
            description: String::new(),
            has_data_dir: false,
            url: None,
            github: None,
        }
    }

    #[core::prelude::v1::test]
    fn filter_and_sort_preserves_execution_order_and_includes_init_txt() {
        let items = vec![
            mk_item("omega", HookItemKind::Addon, false, false),
            mk_item("zephyr", HookItemKind::Plugin, true, false),
            mk_ordered("Distance", HookItemKind::Addon, None, Some(3)),
            mk_ordered("ADG", HookItemKind::PolPlugin, Some(2), None),
            mk_ordered("Alpha", HookItemKind::Plugin, Some(2), None),
            mk_item("aardvark", HookItemKind::Plugin, false, false),
            mk_ordered("GearSwap", HookItemKind::Addon, None, Some(2)),
            mk_ordered("BetaInit", HookItemKind::Plugin, None, Some(2)),
            // Overlap addon has autoload_order=2, init_txt_order=1, while Timers has autoload_order=3.
            // Windower strips overlap items out of MMF `<autoload>` and runs them in `init.txt`!
            mk_ordered("AutoRA", HookItemKind::Addon, Some(2), Some(1)),
            mk_ordered("Timers", HookItemKind::Addon, Some(3), None),
            mk_item("anchor", HookItemKind::Addon, true, false),
            mk_ordered("Sandbox", HookItemKind::PolPlugin, Some(1), None),
            mk_ordered("Send", HookItemKind::Addon, Some(1), None),
            mk_ordered("MidInit", HookItemKind::Plugin, None, Some(1)),
            mk_ordered("Zeta", HookItemKind::Plugin, Some(1), None),
        ];

        assert_eq!(count_active_hook_items(&items), 11);

        let all_names: Vec<&str> =
            filter_and_sort_items(HookManagerTool::Windower4, &items, AddonsFilter::All, "")
                .into_iter()
                .map(|i| i.name.as_str())
                .collect();
        assert_eq!(
            all_names,
            vec![
                // Active Plugins: autoload_order asc, then init_txt_order asc (non-alphabetical!)
                "Zeta", "Alpha", "MidInit", "BetaInit",
                // Active Addons: non-overlap autoload_order asc (Send, Timers), then init_txt_order asc (AutoRA, GearSwap, Distance)
                "Send", "Timers", "AutoRA", "GearSwap", "Distance",
                // Active PolPlugins: autoload_order asc
                "Sandbox", "ADG",
                // Inactive installed alphabetically
                "anchor", "zephyr",
                // Catalog uninstalled alphabetically
                "aardvark", "omega",
            ]
        );

        let enabled_names: Vec<&str> =
            filter_and_sort_items(HookManagerTool::Windower4, &items, AddonsFilter::Enabled, "")
                .into_iter()
                .map(|i| i.name.as_str())
                .collect();
        assert_eq!(
            enabled_names,
            vec![
                "Zeta", "Alpha", "MidInit", "BetaInit", "Send", "Timers", "AutoRA", "GearSwap",
                "Distance", "Sandbox", "ADG"
            ]
        );

        let plugins_only: Vec<&str> =
            filter_and_sort_items(HookManagerTool::Windower4, &items, AddonsFilter::Plugins, "")
                .into_iter()
                .map(|i| i.name.as_str())
                .collect();
        assert_eq!(
            plugins_only,
            vec!["Zeta", "Alpha", "MidInit", "BetaInit", "zephyr", "aardvark"]
        );
    }

    #[core::prelude::v1::test]
    fn active_order_meta_identifies_exec_ranks_and_reorderable_bounds_per_kind() {
        let windower_items = vec![
            mk_ordered("LuaCore", HookItemKind::Plugin, Some(3), None),
            mk_ordered("Zeta", HookItemKind::Plugin, Some(1), None),
            mk_ordered("Alpha", HookItemKind::Plugin, Some(4), None),
            // Overlap plugin at autoload_order=2, init_txt_order=1 sorts into init.txt bucket AFTER Alpha!
            mk_ordered("DupPlug", HookItemKind::Plugin, Some(2), Some(1)),
            mk_ordered("MidInit", HookItemKind::Plugin, None, Some(2)),
            mk_ordered("GearSwap", HookItemKind::Addon, Some(1), None),
            mk_ordered("Send", HookItemKind::Addon, None, Some(1)),
            mk_item("IdleAddon", HookItemKind::Addon, true, false),
        ];

        let meta = compute_active_order_meta(HookManagerTool::Windower4, &windower_items);
        assert_eq!(
            meta.get(&(HookItemKind::Plugin, "zeta".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: Some((false, true)) })
        );
        assert_eq!(
            meta.get(&(HookItemKind::Plugin, "luacore".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: Some((true, true)) })
        );
        assert_eq!(
            meta.get(&(HookItemKind::Plugin, "alpha".into())),
            Some(&ActiveOrderMeta { exec_rank: 3, reorder: Some((true, false)) })
        );
        assert_eq!(
            meta.get(&(HookItemKind::Plugin, "dupplug".into())),
            Some(&ActiveOrderMeta { exec_rank: 4, reorder: None })
        );
        assert_eq!(
            meta.get(&(HookItemKind::Plugin, "midinit".into())),
            Some(&ActiveOrderMeta { exec_rank: 5, reorder: None })
        );
        // Single reorderable addon (< 2) gets exec_rank but no reorder arrows.
        assert_eq!(
            meta.get(&(HookItemKind::Addon, "gearswap".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: None })
        );
        assert_eq!(
            meta.get(&(HookItemKind::Addon, "send".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: None })
        );
        assert_eq!(meta.get(&(HookItemKind::Addon, "idleaddon".into())), None);

        // Forced Windower LuaCore (`via_init_txt` + non-init autoload addon enabled) runs #1 in bucket 0.
        let forced_luacore_items = vec![
            mk_ordered("Zeta", HookItemKind::Plugin, Some(1), None),
            mk_ordered("LuaCore", HookItemKind::Plugin, Some(2), Some(2)),
            mk_ordered("InitPlug", HookItemKind::Plugin, None, Some(1)),
            mk_ordered("Send", HookItemKind::Addon, Some(1), None),
        ];
        let fmeta = compute_active_order_meta(HookManagerTool::Windower4, &forced_luacore_items);
        assert_eq!(
            fmeta.get(&(HookItemKind::Plugin, "luacore".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: None })
        );
        assert_eq!(
            fmeta.get(&(HookItemKind::Plugin, "zeta".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: None })
        );
        assert_eq!(
            fmeta.get(&(HookItemKind::Plugin, "initplug".into())),
            Some(&ActiveOrderMeta { exec_rank: 3, reorder: None })
        );

        // Unforced Windower LuaCore (`via_init_txt` with only init.txt addons) sorts in bucket 1 by init_txt_order.
        let unforced_luacore_items = vec![
            mk_ordered("Zeta", HookItemKind::Plugin, Some(1), None),
            mk_ordered("LuaCore", HookItemKind::Plugin, Some(2), Some(2)),
            mk_ordered("InitPlug", HookItemKind::Plugin, None, Some(1)),
            mk_ordered("GearSwap", HookItemKind::Addon, None, Some(1)),
        ];
        let umeta = compute_active_order_meta(HookManagerTool::Windower4, &unforced_luacore_items);
        assert_eq!(
            umeta.get(&(HookItemKind::Plugin, "zeta".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: None })
        );
        assert_eq!(
            umeta.get(&(HookItemKind::Plugin, "initplug".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: None })
        );
        assert_eq!(
            umeta.get(&(HookItemKind::Plugin, "luacore".into())),
            Some(&ActiveOrderMeta { exec_rank: 3, reorder: None })
        );

        // Ashita: primary script Plugins & Addons reorder cleanly per kind (even with shared names),
        // while /exec items and PolPlugins stay non-reorderable.
        let ashita_items = vec![
            mk_ordered("Timers", HookItemKind::Plugin, Some(1), None),
            mk_ordered("addons", HookItemKind::Plugin, Some(2), None),
            mk_ordered("Timers", HookItemKind::Addon, Some(2), None),
            mk_ordered("luashitacast", HookItemKind::Addon, Some(1), None),
            mk_ordered("subaddon", HookItemKind::Addon, None, Some(1)),
            mk_ordered("sandbox", HookItemKind::PolPlugin, Some(1), None),
            mk_ordered("adg", HookItemKind::PolPlugin, Some(2), None),
        ];
        let ameta = compute_active_order_meta(HookManagerTool::Ashita4, &ashita_items);
        assert_eq!(
            ameta.get(&(HookItemKind::Plugin, "timers".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: Some((false, true)) })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::Plugin, "addons".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: Some((true, false)) })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::Addon, "luashitacast".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: Some((false, true)) })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::Addon, "timers".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: Some((true, false)) })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::Addon, "subaddon".into())),
            Some(&ActiveOrderMeta { exec_rank: 3, reorder: None })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::PolPlugin, "sandbox".into())),
            Some(&ActiveOrderMeta { exec_rank: 1, reorder: None })
        );
        assert_eq!(
            ameta.get(&(HookItemKind::PolPlugin, "adg".into())),
            Some(&ActiveOrderMeta { exec_rank: 2, reorder: None })
        );
    }
}
