use super::graphics_wrapper::render_wrapper_card;
use super::scope_bar::{
    any_install_uses_xiris, conflict_amber_row, domain_section_header, fg_cap_clamp_label,
    is_asset_pool_overridden, resolve_xiris_bypasses, row_override_chip,
};
use super::SettingsDropdown;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, asset_pool_badge, card, card_heading, eco_mode_options, hairline, hbetween, hstack,
    left_toggle_row, mono_txt, pill_badge, seg_options, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::locale::{fmt, status};
use crystal_core::{is_japanese, phrase, t, AccountView, AppSnapshot, EngineAction, Installation};
use crystal_ipc::{AnisoMode, AssetPoolSize, EcoMode, EcoPolicy, GraphicsWrapper, NativeFpsMode};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) struct EngineGraphicsCtx<'a> {
    pub(super) acc: Option<&'a AccountView>,
    pub(super) active_inst: Option<&'a Installation>,
    pub(super) scope_global: bool,
    pub(super) open_dd: Option<SettingsDropdown>,
    pub(super) confirm_remove_wrapper: Option<GraphicsWrapper>,
}

/// Renders Domain B (`CRYSTAL ENGINE`) — Graphics Wrapper & Shaders, Memory & Rendering,
/// and Unified Frame Rate & Background Power cards.
pub(super) fn render_engine_graphics_cards(
    snap: &AppSnapshot,
    ctx: EngineGraphicsCtx<'_>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let EngineGraphicsCtx {
        acc,
        active_inst,
        scope_global,
        open_dd,
        confirm_remove_wrapper,
    } = ctx;
    let xiris_bypasses = resolve_xiris_bypasses(&snap.installations, acc, scope_global);
    let xiris_synced_fg = if !scope_global
        && let Some(a) = acc
    {
        a.overrides.xiris_bypasses_crystal_gfx
    } else {
        any_install_uses_xiris(&snap.installations)
    };

    vstack(14.0)
        .child(domain_section_header(
            "CRYSTAL ENGINE",
            theme.ice,
            "Crystal runtime wrapper, memory pool, rendering enhancements, and frame pacing",
            theme,
        ))
        .when_some(active_inst, |el, inst| {
            el.child(render_wrapper_card(
                snap,
                inst,
                open_dd,
                confirm_remove_wrapper,
                theme,
                cx,
            ))
        })
        .when(active_inst.is_some() || acc.is_some(), |el| {
            el.child(render_memory_and_rendering_card(
                snap,
                acc,
                scope_global,
                xiris_bypasses,
                theme,
                cx,
            ))
            .child(render_framerate_and_power_card(
                snap,
                acc,
                scope_global,
                xiris_bypasses,
                xiris_synced_fg,
                theme,
                cx,
            ))
        })
}

fn render_memory_and_rendering_card(
    snap: &AppSnapshot,
    acc: Option<&AccountView>,
    scope_global: bool,
    xiris_bypasses: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let global_pool = snap.settings.asset_pool;
    let account_mode = (!scope_global).then_some(acc).flatten();
    let cur_pool = account_mode
        .map(|a| a.effective_asset_pool)
        .unwrap_or(global_pool);
    let override_count = snap
        .accounts
        .iter()
        .filter(|a| is_asset_pool_overridden(a, global_pool))
        .count();
    let live_badge: Option<(String, bool)> = match account_mode {
        Some(a) if a.lamp == crystal_core::AccountLamp::Game && a.telemetry.asset_pool_mib > 0 => {
            asset_pool_badge(a, "verified", "fallback")
        }
        _ => snap
            .accounts
            .iter()
            .filter(|a| a.lamp == crystal_core::AccountLamp::Game && a.telemetry.asset_pool_mib > 0)
            .max_by_key(|a| (a.telemetry.asset_pool_verified, a.telemetry.asset_pool_mib))
            .and_then(|a| asset_pool_badge(a, "verified", "fallback")),
    };
    let low_va_caps_pool = snap.low_va_compat && cur_pool.target_mib() > 384;
    let pool_note = if account_mode.is_none() && override_count > 0 {
        fmt::asset_pool_override_note(override_count)
    } else {
        t("Extended pools (512 MiB / 1 GiB) automatically keep FFXI Classes 1/4/5/6 below 2 GiB for external tool safety. Special thanks to KruelFantasy and Whitewing Honeybadger.").to_string()
    };

    card(16.0, 14.0, theme)
        .child(card_heading(
            t("Memory & rendering"),
            t("FFXI asset memory pool, 32-bit tool VA safety, anisotropic filtering, and aspect correction."),
            theme,
        ))
        .child(
            vstack(10.0)
                .child(
                    hbetween(10.0)
                        .child(
                            vstack(2.0)
                                .flex_1()
                                .min_w_0()
                                .child(
                                    hstack(6.0)
                                        .flex_wrap()
                                        .child(
                                            txt(13.5, theme.ink, t("Asset memory pool"))
                                                .font_weight(FontWeight::MEDIUM),
                                        )
                                        .when_some(account_mode, |row, a| {
                                            let idx = a.index;
                                            row.child(row_override_chip(
                                                is_asset_pool_overridden(a, global_pool),
                                                "asset-pool",
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.dispatch(
                                                        EngineAction::SetAccountAssetPool {
                                                            idx,
                                                            pool: None,
                                                        },
                                                        cx,
                                                    );
                                                }),
                                            ))
                                        }),
                                )
                                .child(txt(
                                    12.0,
                                    theme.sub,
                                    t("Raises FFXI's 192 MiB memory limit to help prevent crashes with HD texture packs and XIris."),
                                )),
                        )
                        .when_some(live_badge, |row, (label, ok)| {
                            row.child(pill_badge(
                                label,
                                if ok { theme.ok } else { theme.warn },
                                !is_japanese(),
                            ))
                        }),
                )
                .child({
                    let target_idx = account_mode.map(|a| a.index);
                    seg_options(
                        "set-asset-pool",
                        34.0,
                        AssetPoolSize::ALL.into_iter().map(|sz| {
                            (
                                (target_idx, sz, global_pool),
                                status::asset_pool_label(sz),
                                cur_pool == sz,
                            )
                        }),
                        theme,
                        |(maybe_idx, size, glob), this, cx| match maybe_idx {
                            Some(idx) => {
                                let pool = (size != glob).then_some(size);
                                this.dispatch(EngineAction::SetAccountAssetPool { idx, pool }, cx);
                            }
                            None => this.dispatch(EngineAction::SetAssetPool(size), cx),
                        },
                        cx,
                    )
                })
                .when(low_va_caps_pool, |col| {
                    col.child(conflict_amber_row(
                        t("32-bit tool compatibility (< 2 GiB) is ON — active pool is capped at 384 MiB on launch."),
                        None,
                        theme,
                    ))
                })
                .child(txt(11.5, theme.faint, pool_note))
                .child(left_toggle_row(
                    "set-low-va-compat",
                    t("32-bit tool compatibility (< 2 GiB)"),
                    t("Reserves VA space above 0x7FFF0000 (zero RAM cost) and caps the pool at 384 MiB for a 100% < 2 GiB guarantee with LesserEvil & Alexandria."),
                    snap.low_va_compat,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        let next = !this.engine.snapshot().low_va_compat;
                        this.dispatch(EngineAction::SetLowVaCompat(next), cx);
                    }),
                )),
        )
        .child(hairline(theme))
        .child(
            vstack(8.0)
                .when(xiris_bypasses, |el| el.opacity(0.55))
                .child(
                    vstack(2.0)
                        .child(
                            hstack(8.0)
                                .flex_wrap()
                                .child(
                                    txt(13.5, theme.ink, t("3D anisotropic filtering"))
                                        .font_weight(FontWeight::MEDIUM),
                                )
                                .when(xiris_bypasses, |row| {
                                    row.child(pill_badge(t("Bypassed on XIris"), theme.warn, false))
                                }),
                        )
                        .child(txt(
                            12.0,
                            theme.sub,
                            t("Sharpens distant 3D textures without blurring 2D text. Skipped when XIris is active."),
                        )),
                )
                .child(seg_options(
                    "set-aniso-mode",
                    34.0,
                    AnisoMode::ALL.into_iter().map(|m| {
                        (
                            m,
                            status::aniso_mode_label(m),
                            snap.settings.anisotropic_filtering == m,
                        )
                    }),
                    theme,
                    |mode, this, cx| this.dispatch(EngineAction::SetAnisoMode(mode), cx),
                    cx,
                )),
        )
        .child(hairline(theme))
        .child(
            vstack(4.0)
                .when(xiris_bypasses, |el| el.opacity(0.55))
                .when(xiris_bypasses, |col| {
                    col.child(
                        hstack(6.0).child(pill_badge(t("Bypassed on XIris"), theme.warn, false)),
                    )
                })
                .child(left_toggle_row(
                    "set-ultrawide-aspect",
                    t("Ultrawide / 16:10 auto-aspect"),
                    t("Fixes stretched visuals on 16:10, 21:9, and 32:9 monitors."),
                    snap.settings.ultrawide_aspect,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::ToggleUltrawideAspect, cx);
                    }),
                )),
        )
}

fn render_framerate_and_power_card(
    snap: &AppSnapshot,
    acc: Option<&AccountView>,
    scope_global: bool,
    xiris_bypasses: bool,
    xiris_synced_fg: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let policy = snap.settings.eco_policy;
    let fg_caps: [(Option<u16>, &'static str); 6] = [
        (None, t("Off")),
        (Some(60), "60"),
        (Some(120), "120"),
        (Some(144), "144"),
        (Some(180), "180"),
        (Some(240), "240"),
    ];
    let bg_fps_presets: [u8; 6] = [10, 12, 15, 20, 30, 60];
    let clamp_msg = (!xiris_bypasses)
        .then(|| fg_cap_clamp_label(snap.settings.native_fps, policy.foreground_fps_cap))
        .flatten();
    let account_mode = (!scope_global).then_some(acc).flatten();

    card(16.0, 14.0, theme)
        .child(card_heading(
            t("Frame rate & background power"),
            t("Game simulation tick, foreground FPS ceiling, and unfocused background power policy."),
            theme,
        ))
        .child(
            vstack(8.0)
                .when(xiris_bypasses, |el| el.opacity(0.55))
                .child(
                    vstack(2.0)
                        .child(
                            hstack(8.0)
                                .flex_wrap()
                                .child(
                                    txt(13.5, theme.ink, t("FFXI game tick"))
                                        .font_weight(FontWeight::MEDIUM),
                                )
                                .when(xiris_bypasses, |row| {
                                    row.child(pill_badge(t("Managed by XIris"), theme.warn, false))
                                }),
                        )
                        .child(txt(
                            12.0,
                            theme.sub,
                            t("Controls FFXI's internal FrameRateDivisor. Leave Off if Windower or Ashita addons manage your FPS."),
                        )),
                )
                .child(seg_options(
                    "set-native-fps",
                    34.0,
                    NativeFpsMode::ALL.into_iter().map(|m| {
                        (m, status::native_fps_label(m), snap.settings.native_fps == m)
                    }),
                    theme,
                    |mode, this, cx| this.dispatch(EngineAction::SetNativeFps(mode), cx),
                    cx,
                )),
        )
        .child(hairline(theme))
        .child(
            vstack(8.0)
                .child(
                    vstack(2.0)
                        .child(
                            hstack(8.0)
                                .flex_wrap()
                                .child(
                                    txt(13.5, theme.ink, t("Foreground FPS cap"))
                                        .font_weight(FontWeight::MEDIUM),
                                )
                                .when(xiris_synced_fg, |row| {
                                    row.child(pill_badge(t("Synced to xiris.ini"), theme.ice, false))
                                }),
                        )
                        .child(txt(
                            12.0,
                            theme.sub,
                            t("Caps active foreground window FPS across all boxes."),
                        )),
                )
                .child(seg_options(
                    "set-gfx-fg-cap",
                    34.0,
                    fg_caps.into_iter().map(|(cap, lbl)| {
                        (
                            EcoPolicy {
                                foreground_fps_cap: cap,
                                ..policy
                            },
                            lbl,
                            policy.foreground_fps_cap == cap,
                        )
                    }),
                    theme,
                    |next, this, cx| this.dispatch(EngineAction::SetEcoPolicy(next), cx),
                    cx,
                ))
                .when_some(clamp_msg, |col, msg| {
                    col.child(conflict_amber_row(msg, None, theme))
                }),
        )
        .child(hairline(theme))
        .child(render_bg_power_section(
            snap,
            account_mode,
            xiris_bypasses,
            &bg_fps_presets,
            theme,
            cx,
        ))
}

fn render_bg_power_section(
    snap: &AppSnapshot,
    account_mode: Option<&AccountView>,
    xiris_bypasses: bool,
    bg_fps_presets: &[u8; 6],
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    if let Some(a) = account_mode {
        let idx = a.index;
        let cur_bg_fps = a.eco.target_fps();
        let eco_for_all = a.eco;
        return vstack(10.0)
            .child(
                hbetween(10.0)
                    .flex_wrap()
                    .child(
                        vstack(2.0)
                            .flex_1()
                            .min_w_0()
                            .child(
                                hstack(8.0)
                                    .flex_wrap()
                                    .child(
                                        txt(13.5, theme.ink, t("Background power mode"))
                                            .font_weight(FontWeight::MEDIUM),
                                    )
                                    .when(xiris_bypasses, |row| {
                                        row.child(pill_badge(
                                            t("Bypassed on XIris"),
                                            theme.warn,
                                            false,
                                        ))
                                        .child(pill_badge(
                                            t("Bg FPS synced to xiris.ini"),
                                            theme.ice,
                                            false,
                                        ))
                                    }),
                            )
                            .child(txt(
                                12.0,
                                theme.sub,
                                t("Controls rendering and frame pacing while this box is unfocused."),
                            )),
                    )
                    .when(snap.accounts.len() > 1, |row| {
                        row.child(action_btn(
                            "set-gfx-eco-apply-all",
                            t("Apply to all accounts"),
                            false,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::ApplyEcoToAll(eco_for_all), cx);
                            }),
                        ))
                    }),
            )
            .child(seg_options(
                &format!("set-gfx-eco-{idx}"),
                34.0,
                eco_mode_options(a.eco)
                    .into_iter()
                    .map(|(lbl, mode, active)| ((idx, mode), t(lbl), active)),
                theme,
                |(i, mode), this, cx| {
                    this.dispatch(EngineAction::SetAccountEco { idx: i, mode }, cx);
                },
                cx,
            ))
            .when_some(cur_bg_fps, |col, active_fps| {
                col.child(render_bg_fps_chip_row(
                    format!("gfx-bgfps-{idx}"),
                    phrase("Background logic FPS", "非アクティブ時の内部処理 FPS"),
                    bg_fps_presets,
                    Some(active_fps),
                    theme,
                    move |fps_val, this, cx| {
                        this.dispatch(
                            EngineAction::SetAccountEcoFps {
                                idx,
                                target_fps: fps_val,
                            },
                            cx,
                        );
                    },
                    cx,
                ))
            });
    }

    let eco_summary = summarize_global_eco(snap.accounts.iter().map(|a| a.eco));
    let summary_pill = global_eco_summary_pill(eco_summary, snap.accounts.len());
    let shared_kind = eco_summary.shared_kind();
    let global_fps_bar = eco_summary.fps_bar_state();
    let preset_modes: [(&'static str, EcoMode); 4] = [
        ("Full", EcoMode::Full),
        ("Eco (15)", EcoMode::default_eco()),
        ("0-GPU (12)", EcoMode::default_zero_gpu()),
        ("Ghost (10)", EcoMode::default_ghost()),
    ];

    vstack(10.0)
        .child(
            vstack(2.0)
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(
                            txt(13.5, theme.ink, t("Background power mode (Apply to all)"))
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(pill_badge(summary_pill, theme.ice, false))
                        .when(xiris_bypasses, |row| {
                            row.child(pill_badge(
                                t("Bypassed on XIris · Bg FPS synced to xiris.ini"),
                                theme.warn,
                                false,
                            ))
                        }),
                )
                .child(txt(
                    12.0,
                    theme.sub,
                    t("Apply an unfocused power mode across every account at once, or switch to an account above to customize individually."),
                )),
        )
        .child(seg_options(
            "set-gfx-eco-all",
            34.0,
            preset_modes.into_iter().map(|(lbl, mode)| {
                let active = shared_kind
                    .is_some_and(|s| std::mem::discriminant(&s) == std::mem::discriminant(&mode));
                (mode, t(lbl), active)
            }),
            theme,
            |mode, this, cx| this.dispatch(EngineAction::ApplyEcoToAll(mode), cx),
            cx,
        ))
        .when_some(global_fps_bar, |col, (eco_base, active_fps)| {
            col.child(render_bg_fps_chip_row(
                "gfx-all-bgfps".into(),
                phrase(
                    "Background logic FPS (all accounts)",
                    "非アクティブ時の内部処理 FPS (全アカウント)",
                ),
                bg_fps_presets,
                active_fps,
                theme,
                move |fps_val, this, cx| {
                    this.dispatch(
                        EngineAction::ApplyEcoToAll(eco_base.with_target_fps(fps_val)),
                        cx,
                    );
                },
                cx,
            ))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalEcoSummary {
    Empty,
    Uniform(EcoMode),
    SameKindMixedFps(EcoMode),
    Mixed,
}

impl GlobalEcoSummary {
    fn shared_kind(self) -> Option<EcoMode> {
        match self {
            Self::Uniform(mode) | Self::SameKindMixedFps(mode) => Some(mode),
            Self::Empty | Self::Mixed => None,
        }
    }

    fn fps_bar_state(self) -> Option<(EcoMode, Option<u8>)> {
        match self {
            Self::Uniform(mode) => mode.target_fps().map(|fps| (mode, Some(fps))),
            Self::SameKindMixedFps(mode) => mode.target_fps().map(|_| (mode, None)),
            Self::Empty | Self::Mixed => None,
        }
    }
}

fn summarize_global_eco(modes: impl IntoIterator<Item = EcoMode>) -> GlobalEcoSummary {
    let mut iter = modes.into_iter();
    let Some(first) = iter.next() else {
        return GlobalEcoSummary::Empty;
    };
    let mut all_exact = true;
    let mut all_same_kind = true;
    for mode in iter {
        if mode != first {
            all_exact = false;
            if std::mem::discriminant(&mode) != std::mem::discriminant(&first) {
                all_same_kind = false;
                break;
            }
        }
    }
    if all_exact {
        GlobalEcoSummary::Uniform(first)
    } else if all_same_kind {
        GlobalEcoSummary::SameKindMixedFps(first)
    } else {
        GlobalEcoSummary::Mixed
    }
}

fn global_eco_summary_pill(summary: GlobalEcoSummary, account_count: usize) -> String {
    match summary {
        GlobalEcoSummary::Empty => t("No accounts").into(),
        GlobalEcoSummary::Uniform(mode) => match mode.target_fps() {
            Some(fps) => format!("All accounts: {} ({fps} FPS)", mode.label()),
            None => format!("All accounts: {}", mode.label()),
        },
        GlobalEcoSummary::SameKindMixedFps(mode) => {
            format!("All accounts: {} (mixed FPS)", mode.label())
        }
        GlobalEcoSummary::Mixed => format!("Mixed across {account_count} accounts"),
    }
}

fn render_bg_fps_chip_row(
    id_prefix: String,
    label: &'static str,
    presets: &[u8; 6],
    active_fps: Option<u8>,
    theme: SkylineTheme,
    on_select: impl Fn(u8, &mut CrystalApp, &mut Context<CrystalApp>) + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    hbetween(10.0)
        .flex_wrap()
        .child(txt(12.0, theme.sub, label))
        .child(hstack(4.0).children(presets.iter().copied().map(|fps_val| {
            let selected = active_fps == Some(fps_val);
            mono_txt(
                11.0,
                if selected { theme.ice_hi } else { theme.sub },
                format!("{fps_val}"),
            )
            .id(SharedString::from(format!("{id_prefix}-{fps_val}")))
            .h(px(24.0))
            .min_w(px(32.0))
            .px(px(7.0))
            .rounded(px(6.0))
            .border_1()
            .border_color(if selected {
                theme.ice.opacity(0.6)
            } else {
                theme.hairline
            })
            .bg(if selected { theme.badge } else { theme.field })
            .flex()
            .items_center()
            .justify_center()
            .font_weight(FontWeight::SEMIBOLD)
            .hover(move |s| s.text_color(theme.ink).bg(theme.fill2))
            .active(|s| s.opacity(0.80))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                on_select(fps_val, this, cx);
            }))
        })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn global_eco_summary_distinguishes_uniform_same_kind_mixed_fps_and_mixed_modes() {
        assert_eq!(summarize_global_eco([]), GlobalEcoSummary::Empty);
        assert_eq!(global_eco_summary_pill(GlobalEcoSummary::Empty, 0), "No accounts");

        let uniform_eco = summarize_global_eco([
            EcoMode::EcoFps { target_fps: 15 },
            EcoMode::EcoFps { target_fps: 15 },
        ]);
        assert_eq!(
            uniform_eco,
            GlobalEcoSummary::Uniform(EcoMode::EcoFps { target_fps: 15 })
        );
        assert_eq!(
            global_eco_summary_pill(uniform_eco, 2),
            "All accounts: Eco (15 FPS)"
        );
        assert_eq!(
            uniform_eco.fps_bar_state(),
            Some((EcoMode::EcoFps { target_fps: 15 }, Some(15)))
        );

        let mixed_fps = summarize_global_eco([
            EcoMode::EcoFps { target_fps: 15 },
            EcoMode::EcoFps { target_fps: 30 },
        ]);
        assert_eq!(
            mixed_fps,
            GlobalEcoSummary::SameKindMixedFps(EcoMode::EcoFps { target_fps: 15 })
        );
        assert_eq!(
            global_eco_summary_pill(mixed_fps, 2),
            "All accounts: Eco (mixed FPS)"
        );
        // Chip row stays visible to unify FPS, with NO chip falsely highlighted.
        assert_eq!(
            mixed_fps.fps_bar_state(),
            Some((EcoMode::EcoFps { target_fps: 15 }, None))
        );

        let uniform_full = summarize_global_eco([EcoMode::Full, EcoMode::Full]);
        assert_eq!(global_eco_summary_pill(uniform_full, 2), "All accounts: Full");
        assert_eq!(uniform_full.fps_bar_state(), None);

        let mixed_modes = summarize_global_eco([EcoMode::Full, EcoMode::default_zero_gpu()]);
        assert_eq!(mixed_modes, GlobalEcoSummary::Mixed);
        assert_eq!(
            global_eco_summary_pill(mixed_modes, 2),
            "Mixed across 2 accounts"
        );
        assert_eq!(mixed_modes.fps_bar_state(), None);
    }
}
