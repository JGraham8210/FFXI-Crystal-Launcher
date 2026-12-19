use super::graphics_engine::{render_engine_graphics_cards, EngineGraphicsCtx};
use super::graphics_registry::render_registry_graphics_cards;
use super::scope_bar::{render_scope_bar, ScopeBarKind};
use super::{empty_account_settings_card, SettingsDropdown};
use crate::theme::SkylineTheme;
use crate::widgets::{pane_title, vstack};
use crate::CrystalApp;
use crystal_core::{t, AppSnapshot};
use crystal_ipc::GraphicsWrapper;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn render_graphics_pane(
    snap: &AppSnapshot,
    scope_global: bool,
    open_dd: Option<SettingsDropdown>,
    copy_menu_open: bool,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let active_inst = acc
        .and_then(|a| snap.installations.iter().find(|i| i.id == a.install_id))
        .or_else(|| snap.installations.first());

    #[cfg(target_os = "windows")]
    let empty_gfx_desc = t("Graphics wrapper (dgVoodoo2 / XIris / Native DirectX 8) and display settings appear once an account or installation is configured.");
    #[cfg(not(target_os = "windows"))]
    let empty_gfx_desc = t("Graphics wrapper (DXVK / dgVoodoo2 / XIris) and display settings appear once an account or installation is configured.");

    vstack(16.0)
        .child(pane_title(t("Graphics"), theme))
        .child(render_scope_bar(
            snap,
            ScopeBarKind::Graphics,
            scope_global,
            open_dd,
            copy_menu_open,
            theme,
            cx,
        ))
        .when(active_inst.is_none() && acc.is_none(), |el| {
            el.child(empty_account_settings_card(
                t("Add an account or install FINAL FANTASY XI first"),
                empty_gfx_desc,
                theme,
                cx,
            ))
        })
        // Domain A: FFXI Virtual Registry (Display & Image Quality)
        .child(render_registry_graphics_cards(
            snap,
            acc,
            scope_global,
            open_dd,
            theme,
            cx,
        ))
        // Domain B: Crystal Engine (Wrapper, Memory & Rendering, Frame Rate & Background Power)
        .when(active_inst.is_some() || acc.is_some(), |el| {
            el.child(render_engine_graphics_cards(
                snap,
                EngineGraphicsCtx {
                    acc,
                    active_inst,
                    scope_global,
                    open_dd,
                    confirm_remove_wrapper,
                },
                theme,
                cx,
            ))
        })
}
