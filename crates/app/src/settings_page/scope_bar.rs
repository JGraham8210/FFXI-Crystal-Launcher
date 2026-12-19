use super::{toggle_dd, SettingsDropdown};
use crate::sanitize::display_profile_name;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, hbetween, hstack, icon, menu_check_item, mono_txt, pill_badge,
    popover_menu, txt,
};
use crate::CrystalApp;
use crystal_core::{
    t, AccountOverrideDiagnostics, AccountView, AppSnapshot, CopySettingsScope, EngineAction,
    Installation, FFXI_XINPUT_DEFAULT_PADSIN, GRAPHICS_FFXI_DWORD_KEYS, SOUND_FFXI_DWORD_KEYS,
};
use crystal_ipc::{AssetPoolSize, GraphicsWrapper, NativeFpsMode};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Settings sub-pane identity for the top Scope & Sync bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeBarKind {
    Graphics,
    Sound,
    Controller,
}

impl ScopeBarKind {
    pub(crate) const fn supports_global(self) -> bool {
        matches!(self, Self::Graphics | Self::Sound)
    }

    pub(crate) const fn copy_scope(self) -> CopySettingsScope {
        match self {
            Self::Graphics => CopySettingsScope::Graphics,
            Self::Sound => CopySettingsScope::Sound,
            Self::Controller => CopySettingsScope::Controller,
        }
    }
}

/// Default FFXI `padmode000` flags matching `crystal_core::engine::accounts::parse_pad_flags(None)`.
pub(crate) const DEFAULT_PAD_FLAGS: [bool; 6] = [true, false, true, true, false, true];

/// Returns the effective per-account asset pool override, pruning any value matching `global_pool`.
pub(crate) fn effective_asset_pool_override(
    pool: Option<AssetPoolSize>,
    global_pool: AssetPoolSize,
) -> Option<AssetPoolSize> {
    pool.filter(|&p| p != global_pool)
}

/// Returns `true` when `acc.asset_pool` explicitly diverges from the global `AssetPoolSize`.
pub(crate) fn is_asset_pool_overridden(acc: &AccountView, global_pool: AssetPoolSize) -> bool {
    effective_asset_pool_override(acc.asset_pool, global_pool).is_some()
}

/// Returns `true` when the `"Reset to global"` scope button should be interactive.
pub(crate) const fn can_reset_scope_to_global(custom_n: usize) -> bool {
    custom_n > 0
}

/// Returns `true` when any per-account controller binding or game option differs from defaults.
pub(crate) fn is_controller_customized(acc: &AccountView) -> bool {
    acc.padsin != FFXI_XINPUT_DEFAULT_PADSIN
        || acc.pad_flags != DEFAULT_PAD_FLAGS
        || !acc.block_unfocused_pad
}

/// Returns `true` when every configured installation uses XIris (so global Crystal D3D8
/// graphics controls are bypassed across all installations).
pub(crate) fn all_installs_use_xiris(installations: &[Installation]) -> bool {
    !installations.is_empty()
        && installations
            .iter()
            .all(|i| i.wrapper == GraphicsWrapper::XIris)
}

/// Returns `true` when at least one configured installation uses XIris.
pub(crate) fn any_install_uses_xiris(installations: &[Installation]) -> bool {
    installations
        .iter()
        .any(|i| i.wrapper == GraphicsWrapper::XIris)
}

/// Resolves whether Crystal's D3D8 graphics settings are bypassed by XIris for the current scope.
pub(crate) fn resolve_xiris_bypasses(
    installations: &[Installation],
    acc: Option<&AccountView>,
    scope_global: bool,
) -> bool {
    if !scope_global
        && let Some(a) = acc
    {
        a.overrides.xiris_bypasses_crystal_gfx
    } else {
        all_installs_use_xiris(installations)
    }
}

/// Counts custom overrides for an account within a given settings pane.
pub(crate) fn account_custom_override_count(
    acc: &AccountView,
    global_pool: AssetPoolSize,
    kind: ScopeBarKind,
) -> usize {
    match kind {
        ScopeBarKind::Graphics => {
            acc.overrides.custom_graphics_override_count
                + usize::from(is_asset_pool_overridden(acc, global_pool))
        }
        ScopeBarKind::Sound => acc.overrides.custom_sound_override_count,
        ScopeBarKind::Controller => {
            usize::from(acc.padsin != FFXI_XINPUT_DEFAULT_PADSIN)
                + usize::from(acc.pad_flags != DEFAULT_PAD_FLAGS)
                + usize::from(!acc.block_unfocused_pad)
        }
    }
}

/// Returns `true` when any of `keys` is explicitly overridden away from global defaults on `acc`.
pub(crate) fn is_dword_overridden(acc: &AccountView, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| acc.overrides.overridden_dword_keys.iter().any(|ok| ok == k))
}

/// Resolves the highest-priority Window Resolution override diagnostic for an account.
/// Returns `(amber_message, show_sync_to_windower_button)`.
pub(crate) fn resolution_conflict_badge(
    diag: &AccountOverrideDiagnostics,
    privacy_mode: bool,
) -> Option<(String, bool)> {
    if let Some((sw, sh)) = diag.saved_window_size_override {
        Some((
            format!("Overridden by Windows layout ({sw}×{sh}) — \"Start at saved size\" is ON"),
            false,
        ))
    } else if let Some((pw, ph, ref prof)) = diag.windower_overrides_res {
        let shown = display_profile_name(prof, privacy_mode);
        Some((
            format!("Overridden by Windower profile '{shown}' ({pw}×{ph})"),
            true,
        ))
    } else {
        None
    }
}

/// Resolves a Windower profile window-mode override message for an account.
pub(crate) fn window_mode_conflict_badge(
    diag: &AccountOverrideDiagnostics,
    privacy_mode: bool,
) -> Option<String> {
    diag.windower_overrides_mode.as_ref().map(|(mode, prof)| {
        let shown = display_profile_name(prof, privacy_mode);
        format!("Overridden by Windower profile '{shown}' ({mode})")
    })
}

/// Resolves a Windower UI scale override message for Menu Resolution (`0037`/`0038`).
pub(crate) fn menu_scale_conflict_badge(
    diag: &AccountOverrideDiagnostics,
    privacy_mode: bool,
) -> Option<String> {
    diag.windower_controls_menu_scale
        .as_ref()
        .map(|(scale, prof)| {
            let shown = display_profile_name(prof, privacy_mode);
            format!(
                "Controlled by Windower UI Scale ({scale:.1}x in '{shown}') — 0037/0038 ignored"
            )
        })
}

/// Resolves a dgVoodoo2 forced internal resolution message for Window Resolution.
pub(crate) fn dgvoodoo_res_conflict_badge(diag: &AccountOverrideDiagnostics) -> Option<String> {
    diag.dgvoodoo_forced_resolution
        .as_ref()
        .map(|val| format!("Internal render forced by dgVoodoo.conf ({val})"))
}

/// Resolves an amber clamp warning when `FFXI Game Tick` limits a higher `Foreground FPS Cap`.
pub(crate) const fn fg_cap_clamp_label(
    native_fps: NativeFpsMode,
    fg_cap: Option<u16>,
) -> Option<&'static str> {
    match (native_fps, fg_cap) {
        (NativeFpsMode::Fps30, Some(cap)) if cap > 30 => {
            Some("Capped at ~30 FPS by FFXI Game Tick")
        }
        (NativeFpsMode::Fps60SafeCutscenes | NativeFpsMode::Fps60All, Some(cap)) if cap > 60 => {
            Some("Capped at ~60 FPS by FFXI Game Tick")
        }
        _ => None,
    }
}

/// Renders the visual domain header separating `FFXI REGISTRY` (gold) vs `CRYSTAL ENGINE` (ice).
pub(crate) fn domain_section_header(
    tag: &'static str,
    accent: Hsla,
    subtitle: &'static str,
    theme: SkylineTheme,
) -> Div {
    hstack(10.0)
        .flex_wrap()
        .pt(px(4.0))
        .child(
            pill_badge(tag, accent, true)
                .border_1()
                .border_color(accent.opacity(0.45)),
        )
        .child(txt(12.0, theme.sub, t(subtitle)).flex_1().min_w_0())
}

/// Renders a subtle monochrome FFXI virtual registry key tag (`[0034]`, `[0001/0002]`, etc.).
pub(crate) fn reg_key_tag(code: &'static str, theme: SkylineTheme) -> Div {
    mono_txt(10.5, theme.faint, format!("[{code}]"))
        .flex_shrink_0()
        .px(px(5.0))
        .py(px(1.0))
        .rounded(px(4.0))
        .bg(theme.field)
        .border_1()
        .border_color(theme.hairline)
}

/// Renders the per-row `Global` vs `Custom ↺` inheritance pill when editing a single account.
pub(crate) fn row_override_chip(
    is_custom: bool,
    reset_id: &'static str,
    theme: SkylineTheme,
    on_reset: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    if is_custom {
        hstack(4.0)
            .flex_shrink_0()
            .child(
                pill_badge(t("Custom"), theme.ice_hi, false)
                    .bg(theme.badge)
                    .border_1()
                    .border_color(theme.ice.opacity(0.45)),
            )
            .child(
                bold_txt(11.0, theme.sub, "↺")
                    .id(SharedString::from(format!("reset-ov-{reset_id}")))
                    .w(px(20.0))
                    .h(px(20.0))
                    .rounded(px(5.0))
                    .border_1()
                    .border_color(theme.line)
                    .bg(theme.field)
                    .flex()
                    .items_center()
                    .justify_center()
                    .hover(move |s| s.bg(theme.fill2).text_color(theme.ink).border_color(theme.ice))
                    .active(|s| s.opacity(0.80))
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(on_reset),
            )
    } else {
        hstack(0.0)
            .flex_shrink_0()
            .child(pill_badge(t("Global"), theme.faint, false))
    }
}

/// Renders an inline amber conflict badge row (with an optional 1-click remediation button).
pub(crate) fn conflict_amber_row(
    msg: impl Into<SharedString>,
    action: Option<Stateful<Div>>,
    theme: SkylineTheme,
) -> Div {
    hstack(8.0)
        .flex_wrap()
        .px(px(9.0))
        .py(px(5.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(theme.warn.opacity(0.45))
        .bg(theme.warn.opacity(0.10))
        .child(icon("icons/alert.svg", 12.5, 12.5, theme.warn).flex_shrink_0())
        .child(
            txt(11.5, theme.warn, msg)
                .font_weight(FontWeight::MEDIUM)
                .flex_1()
                .min_w_0(),
        )
        .when_some(action, |row, btn| row.child(btn))
}

/// Renders the top Scope & Sync bar at the top of Graphics, Sound & interface, and Controller.
pub(crate) fn render_scope_bar(
    snap: &AppSnapshot,
    kind: ScopeBarKind,
    scope_global: bool,
    open_dd: Option<SettingsDropdown>,
    copy_menu_open: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let acc = snap.accounts.get(snap.selected_account);
    let effective_global = kind.supports_global() && (scope_global || acc.is_none());
    let acc_picker_open = !effective_global && open_dd == Some(SettingsDropdown::AccountProfile);
    let copy_open = !effective_global && copy_menu_open && snap.accounts.len() > 1;
    let scope = kind.copy_scope();

    let subtitle = if effective_global {
        t("Global defaults apply to every account unless overridden in an individual account profile.")
    } else if kind == ScopeBarKind::Controller {
        t("Saved per account without modifying the Windows registry. Use Copy from or Apply to all to sync boxes.")
    } else {
        t("Editing account overrides only. Unmodified rows stay synced with Global Defaults.")
    };

    card(14.0, 10.0, theme)
        .child(
            hbetween(12.0)
                .flex_wrap()
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .relative()
                        .when(kind.supports_global(), |row| {
                            let active = effective_global;
                            row.child(
                                hstack(6.0)
                                    .id("scope-pill-global")
                                    .h(px(32.0))
                                    .px(px(12.0))
                                    .rounded(px(8.0))
                                    .border_1()
                                    .border_color(if active { theme.ice } else { theme.line })
                                    .bg(if active { theme.badge } else { theme.field })
                                    .hover(move |s| s.border_color(theme.ice).bg(theme.fill2))
                                    .active(|s| s.opacity(0.82))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.settings_scope_global = true;
                                        this.settings_dropdown = None;
                                        this.settings_copy_menu_open = false;
                                        cx.notify();
                                    }))
                                    .child(bold_txt(
                                        12.5,
                                        if active { theme.ice_hi } else { theme.ink2 },
                                        t("Global Defaults (All Accounts)"),
                                    )),
                            )
                        })
                        .when_some(acc, |row, acc| {
                            let custom_n = account_custom_override_count(
                                acc,
                                snap.settings.asset_pool,
                                kind,
                            );
                            let multi = snap.accounts.len() > 1;
                            let active = !effective_global;
                            let status_pill = if custom_n > 0 {
                                let label = if kind == ScopeBarKind::Controller {
                                    t("Custom").to_string()
                                } else {
                                    format!("{custom_n} custom")
                                };
                                pill_badge(label, theme.ice_hi, false)
                                    .bg(theme.badge)
                                    .border_1()
                                    .border_color(theme.ice.opacity(0.45))
                            } else {
                                pill_badge(
                                    if kind == ScopeBarKind::Controller {
                                        t("Default")
                                    } else {
                                        t("Using global")
                                    },
                                    theme.faint,
                                    false,
                                )
                            };
                            row.child(
                                hstack(7.0)
                                    .id("set-bar-acc-trigger")
                                    .h(px(32.0))
                                    .px(px(11.0))
                                    .rounded(px(8.0))
                                    .border_1()
                                    .border_color(if active || acc_picker_open {
                                        theme.ice
                                    } else {
                                        theme.line
                                    })
                                    .bg(if active { theme.badge } else { theme.field })
                                    .hover(move |s| s.border_color(theme.ice).bg(theme.fill2))
                                    .active(|s| s.opacity(0.82))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.settings_copy_menu_open = false;
                                        if kind.supports_global() && this.settings_scope_global {
                                            this.settings_scope_global = false;
                                            if multi {
                                                this.settings_dropdown =
                                                    Some(SettingsDropdown::AccountProfile);
                                            } else {
                                                this.settings_dropdown = None;
                                            }
                                            cx.notify();
                                        } else if multi {
                                            toggle_dd(this, SettingsDropdown::AccountProfile, cx);
                                        }
                                    }))
                                    .child(txt(12.0, theme.sub, t("Account:")))
                                    .child(bold_txt(
                                        12.5,
                                        if active { theme.ink } else { theme.ink2 },
                                        acc.display_name.clone(),
                                    ))
                                    .child(status_pill)
                                    .when(multi, |btn| {
                                        btn.child(icon("icons/chevron-down.svg", 11.0, 11.0, theme.sub))
                                    }),
                            )
                            .when(acc_picker_open && multi, |el| {
                                el.child(
                                    deferred(
                                        popover_menu("set-bar-acc-popover", theme)
                                            .top(px(38.0))
                                            .left(if kind.supports_global() {
                                                px(180.0)
                                            } else {
                                                px(0.0)
                                            })
                                            .min_w(px(240.0))
                                            .p(px(4.0))
                                            .children(snap.accounts.iter().map(|cand| {
                                                let c_idx = cand.index;
                                                let cn = account_custom_override_count(
                                                    cand,
                                                    snap.settings.asset_pool,
                                                    kind,
                                                );
                                                let label = if cn > 0 {
                                                    if kind == ScopeBarKind::Controller {
                                                        format!("{} · Custom", cand.display_name)
                                                    } else {
                                                        format!(
                                                            "{} · {cn} custom",
                                                            cand.display_name
                                                        )
                                                    }
                                                } else if kind == ScopeBarKind::Controller {
                                                    cand.display_name.clone()
                                                } else {
                                                    format!("{} · Using global", cand.display_name)
                                                };
                                                menu_check_item(
                                                    SharedString::from(format!(
                                                        "set-bar-acc-{c_idx}"
                                                    )),
                                                    label,
                                                    c_idx == acc.index,
                                                    theme,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.settings_scope_global = false;
                                                        this.settings_dropdown = None;
                                                        this.settings_copy_menu_open = false;
                                                        this.dispatch(
                                                            EngineAction::SelectAccount(c_idx),
                                                            cx,
                                                        );
                                                    }),
                                                )
                                            })),
                                    )
                                    .with_priority(20),
                                )
                            })
                        }),
                )
                .child(render_scope_actions(
                    ScopeActionsInput {
                        snap,
                        acc,
                        kind,
                        effective_global,
                        copy_open,
                        scope,
                    },
                    theme,
                    cx,
                )),
        )
        .child(txt(11.5, theme.faint, subtitle))
}

struct ScopeActionsInput<'a> {
    snap: &'a AppSnapshot,
    acc: Option<&'a AccountView>,
    kind: ScopeBarKind,
    effective_global: bool,
    copy_open: bool,
    scope: CopySettingsScope,
}

fn render_scope_actions(
    input: ScopeActionsInput<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let ScopeActionsInput {
        snap,
        acc,
        kind,
        effective_global,
        copy_open,
        scope,
    } = input;
    if effective_global {
        let reset_action = match kind {
            ScopeBarKind::Graphics => EngineAction::ResetGlobalGraphicsDefaults,
            ScopeBarKind::Sound => EngineAction::ResetGlobalSoundDefaults,
            ScopeBarKind::Controller => return hstack(0.0),
        };
        return hstack(8.0).child(action_btn(
            "scope-reset-factory",
            t("Restore factory defaults"),
            false,
            theme,
            cx.listener(move |this, _, _, cx| {
                this.settings_dropdown = None;
                this.settings_copy_menu_open = false;
                this.dispatch(reset_action.clone(), cx);
            }),
        ));
    }

    let Some(acc) = acc else {
        return hstack(0.0);
    };
    let idx = acc.index;
    let has_others = snap.accounts.len() > 1;
    let custom_n = account_custom_override_count(acc, snap.settings.asset_pool, kind);
    let has_pool_override = kind == ScopeBarKind::Graphics && acc.asset_pool.is_some();

    hstack(8.0)
        .flex_wrap()
        .relative()
        .when(has_others, |row| {
            row.child(
                hstack(5.0)
                    .id("scope-copy-from-btn")
                    .px(px(11.0))
                    .py(px(6.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(if copy_open { theme.ice } else { theme.line })
                    .bg(theme.fill)
                    .hover(move |s| s.bg(theme.fill2))
                    .active(|s| s.opacity(0.82))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.settings_dropdown = None;
                        this.settings_copy_menu_open = !this.settings_copy_menu_open;
                        cx.notify();
                    }))
                    .child(bold_txt(12.5, theme.ink, t("Copy from…")))
                    .child(icon("icons/chevron-down.svg", 11.0, 11.0, theme.sub)),
            )
            .when(copy_open, |el| {
                el.child(
                    deferred(
                        popover_menu("scope-copy-from-popover", theme)
                            .top(px(36.0))
                            .left_0()
                            .min_w(px(200.0))
                            .p(px(4.0))
                            .children(
                                snap.accounts
                                    .iter()
                                    .filter(|cand| cand.index != idx)
                                    .map(|cand| {
                                        let src_idx = cand.index;
                                        menu_check_item(
                                            SharedString::from(format!(
                                                "scope-copy-src-{src_idx}"
                                            )),
                                            cand.display_name.clone(),
                                            false,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                this.settings_copy_menu_open = false;
                                                this.dispatch(
                                                    EngineAction::CopyAccountSettingsFrom {
                                                        target_idx: idx,
                                                        source_idx: src_idx,
                                                        scope,
                                                    },
                                                    cx,
                                                );
                                            }),
                                        )
                                    }),
                            ),
                    )
                    .with_priority(20),
                )
            })
            .child(action_btn(
                "scope-apply-all",
                t("Apply to all"),
                false,
                theme,
                cx.listener(move |this, _, _, cx| {
                    this.settings_dropdown = None;
                    this.settings_copy_menu_open = false;
                    this.dispatch(
                        EngineAction::ApplyAccountSettingsToAll {
                            source_idx: idx,
                            scope,
                        },
                        cx,
                    );
                }),
            ))
        })
        .when(kind.supports_global(), |row| {
            let keys: &'static [&'static str] = match kind {
                ScopeBarKind::Graphics => GRAPHICS_FFXI_DWORD_KEYS,
                ScopeBarKind::Sound => SOUND_FFXI_DWORD_KEYS,
                ScopeBarKind::Controller => &[],
            };
            if !can_reset_scope_to_global(custom_n) {
                row.child(
                    div()
                        .id("scope-reset-to-global")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.fill)
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.ink)
                        .opacity(0.55)
                        .cursor_default()
                        .child(t("Reset to global")),
                )
            } else {
                row.child(action_btn(
                    "scope-reset-to-global",
                    t("Reset to global"),
                    false,
                    theme,
                    cx.listener(move |this, _, _, cx| {
                        this.settings_dropdown = None;
                        this.settings_copy_menu_open = false;
                        if has_pool_override {
                            this.dispatch(
                                EngineAction::SetAccountAssetPool { idx, pool: None },
                                cx,
                            );
                        }
                        this.dispatch(
                            EngineAction::ClearAccountDwordOverride {
                                idx,
                                keys: keys.iter().map(|&k| k.to_string()).collect(),
                            },
                            cx,
                        );
                    }),
                ))
            }
        })
}

#[cfg(test)]
#[path = "scope_bar_tests.rs"]
mod tests;
