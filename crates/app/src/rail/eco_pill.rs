use crate::theme::SkylineTheme;
use crate::widgets::{bold_txt, hstack, txt, vstack};
use crystal_core::{is_japanese, locale::status, phrase, t};
use crystal_ipc::{EcoMode, EcoRuntimeState};
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EcoPillTone {
    FullIdle,
    FullLive,
    Eco,
    ZeroGpu,
    HoverPeek,
    Ghost,
    CutsceneBoost,
    ZoneSafeCap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EcoPillPresentation {
    pub(super) label: String,
    pub(super) tone: EcoPillTone,
}

/// Computes the compact Account Rail mode/FPS pill label and tone.
///
/// Configured `eco` always takes precedence over stale or foreground/passthrough host telemetry so
/// clicking the live FPS pill gives immediate visual confirmation across all four modes
/// (`Full -> Eco -> 0-GPU -> Ghost`), while still surfacing live FPS and active smart states
/// (`CS`, `Zone`, `Peek`).
pub(super) fn resolve_eco_pill(
    is_live_game: bool,
    small: bool,
    eco: EcoMode,
    eco_state: EcoRuntimeState,
    window_hidden: bool,
    fps: u32,
) -> EcoPillPresentation {
    if !is_live_game {
        let tone = match eco {
            EcoMode::Full => EcoPillTone::FullIdle,
            EcoMode::EcoFps { .. } => EcoPillTone::Eco,
            EcoMode::ZeroGpu { .. } => EcoPillTone::ZeroGpu,
            EcoMode::Ghost { .. } => EcoPillTone::Ghost,
        };
        return EcoPillPresentation {
            label: status::eco_mode_label(eco).into(),
            tone,
        };
    }

    if eco_state == EcoRuntimeState::ZoneSafeCap && fps > 0 {
        return EcoPillPresentation {
            label: format!("{}·{fps}", t("Zone")),
            tone: EcoPillTone::ZoneSafeCap,
        };
    }

    if eco_state == EcoRuntimeState::CutsceneBoost && fps > 0 && !matches!(eco, EcoMode::Full) {
        return EcoPillPresentation {
            label: format!("{}·{fps}", t("CS")),
            tone: EcoPillTone::CutsceneBoost,
        };
    }

    match eco {
        EcoMode::Full => {
            if fps > 0 {
                EcoPillPresentation {
                    label: format!("{fps} fps"),
                    tone: EcoPillTone::FullLive,
                }
            } else {
                EcoPillPresentation {
                    label: status::eco_mode_label(eco).into(),
                    tone: EcoPillTone::FullIdle,
                }
            }
        }
        EcoMode::EcoFps { .. } => {
            let label = if fps > 0 {
                format!("{}·{fps}", t("Eco"))
            } else {
                status::eco_mode_label(eco).into()
            };
            EcoPillPresentation { label, tone: EcoPillTone::Eco }
        }
        EcoMode::ZeroGpu { .. } => {
            if eco_state == EcoRuntimeState::HoverPeek && fps > 0 {
                EcoPillPresentation {
                    label: format!("{}·{fps}", t("Peek")),
                    tone: EcoPillTone::HoverPeek,
                }
            } else {
                let label = if fps > 0 {
                    format!("0G·{fps}")
                } else {
                    status::eco_mode_label(eco).into()
                };
                EcoPillPresentation { label, tone: EcoPillTone::ZeroGpu }
            }
        }
        EcoMode::Ghost { .. } => {
            let label = if !window_hidden && !small && fps > 0 {
                format!("{}·{fps}", t("Ghost"))
            } else {
                t("Ghost").into()
            };
            EcoPillPresentation { label, tone: EcoPillTone::Ghost }
        }
    }
}

pub(super) fn eco_pill_colors(
    tone: EcoPillTone,
    theme: SkylineTheme,
    ghost_col: Hsla,
) -> (Hsla, Hsla, Hsla, Hsla) {
    match tone {
        EcoPillTone::FullIdle => (
            theme.sub,
            theme.hairline,
            theme.field,
            theme.ice.opacity(0.65),
        ),
        EcoPillTone::FullLive => (
            theme.ink2,
            theme.line,
            theme.field,
            theme.ice.opacity(0.65),
        ),
        EcoPillTone::Eco => (
            theme.warn,
            theme.warn.opacity(0.45),
            theme.warn.opacity(0.10),
            theme.warn.opacity(0.85),
        ),
        EcoPillTone::ZeroGpu => (
            theme.ice_hi,
            theme.ice.opacity(0.55),
            theme.badge,
            theme.ice,
        ),
        EcoPillTone::HoverPeek => (
            theme.ice_hi,
            theme.ice.opacity(0.75),
            theme.ice.opacity(0.20),
            theme.ice,
        ),
        EcoPillTone::Ghost => (
            ghost_col,
            ghost_col.opacity(0.50),
            ghost_col.opacity(0.12),
            ghost_col.opacity(0.85),
        ),
        EcoPillTone::CutsceneBoost => (
            theme.ok,
            theme.ok.opacity(0.55),
            theme.ok.opacity(0.14),
            theme.ok,
        ),
        EcoPillTone::ZoneSafeCap => (
            theme.warn,
            theme.warn.opacity(0.55),
            theme.warn.opacity(0.14),
            theme.warn,
        ),
    }
}

pub(super) fn eco_pill_tooltip_text(
    is_live_game: bool,
    eco: EcoMode,
    eco_state: EcoRuntimeState,
    window_hidden: bool,
    focused: bool,
    fps: u32,
    draw_fps_x10: u32,
) -> (String, String) {
    let mode_lbl = status::eco_mode_label(eco);
    let next_lbl = status::eco_mode_label(eco.next_cycle());
    let mode_desc = match eco.target_fps() {
        Some(target_fps) => format!("{mode_lbl} ({target_fps} fps)"),
        None => mode_lbl.to_string(),
    };
    let click_hint = if is_japanese() {
        format!("クリックで「{next_lbl}」に切替")
    } else {
        format!("Click to switch to {next_lbl}")
    };

    if !is_live_game {
        let title = if is_japanese() {
            format!("バックグラウンド省電力: {mode_desc}")
        } else {
            format!("Background mode: {mode_desc}")
        };
        return (title, click_hint);
    }

    let detail: Option<String> = match eco_state {
        EcoRuntimeState::Passthrough => Some(phrase("XIris passthrough", "XIris パススルー").into()),
        EcoRuntimeState::ZoneSafeCap => Some(phrase("Zone cap", "エリア移動上限").into()),
        EcoRuntimeState::CutsceneBoost if !matches!(eco, EcoMode::Full) => {
            Some(phrase("Cutscene boost", "イベント解除中").into())
        }
        EcoRuntimeState::HoverPeek if matches!(eco, EcoMode::ZeroGpu { .. }) => {
            Some(phrase("Hover peek", "ホバー表示").into())
        }
        EcoRuntimeState::ZeroGpuPeek if matches!(eco, EcoMode::ZeroGpu { .. }) => {
            let whole = draw_fps_x10 / 10;
            let tenths = draw_fps_x10 % 10;
            Some(if is_japanese() {
                format!("描画 {whole}.{tenths}")
            } else {
                format!("{whole}.{tenths} draw")
            })
        }
        EcoRuntimeState::ZeroGpuBlack if matches!(eco, EcoMode::ZeroGpu { .. }) => {
            Some(phrase("0 draw (black)", "描画停止（黒画面）").into())
        }
        EcoRuntimeState::Ghost if matches!(eco, EcoMode::Ghost { .. }) => {
            Some(phrase("Hidden", "非表示中").into())
        }
        EcoRuntimeState::ForegroundCap if matches!(eco, EcoMode::Full) => {
            Some(phrase("Foreground cap", "前面FPS上限").into())
        }
        EcoRuntimeState::Full | EcoRuntimeState::ForegroundCap
            if !matches!(eco, EcoMode::Full) && focused =>
        {
            Some(phrase("Focused", "アクティブ中").into())
        }
        _ if matches!(eco, EcoMode::Ghost { .. }) && window_hidden => {
            Some(phrase("Hidden", "非表示中").into())
        }
        _ => None,
    };

    let mut title = mode_desc;
    if fps > 0 {
        title.push_str(&format!(" · {fps} fps"));
    }
    if let Some(detail) = detail {
        title.push_str(" · ");
        title.push_str(&detail);
    }

    let hint = if eco_state == EcoRuntimeState::Passthrough && !matches!(eco, EcoMode::Full) {
        if is_japanese() {
            format!("XIris 使用中は省電力停止 · {click_hint}")
        } else {
            format!("Eco paused on XIris · {click_hint}")
        }
    } else {
        click_hint
    };

    (title, hint)
}

pub(super) struct EcoPillTooltip {
    pub(super) title: String,
    pub(super) hint: String,
    pub(super) accent: Hsla,
    pub(super) theme: SkylineTheme,
}

impl Render for EcoPillTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        vstack(2.0)
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .bg(self.theme.rail)
            .border_1()
            .border_color(self.theme.line)
            .shadow_md()
            .font_family(SkylineTheme::FONT_SANS)
            .child(
                hstack(6.0)
                    .child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded(px(3.0))
                            .bg(self.accent)
                            .flex_shrink_0(),
                    )
                    .child(bold_txt(12.0, self.theme.ink, self.title.clone()).whitespace_nowrap()),
            )
            .child(txt(11.0, self.theme.sub, self.hint.clone()).whitespace_nowrap())
    }
}

/// Omits the redundant `Ghost` pill in the narrow 300 px rail while the purple `Summon` button
/// is already shown for a hidden Ghost-mode window, keeping status text and `Shut down` unclipped.
pub(super) fn should_show_eco_pill(
    needs_otp: bool,
    small: bool,
    is_ghost: bool,
    tone: EcoPillTone,
) -> bool {
    !needs_otp && !(small && is_ghost && tone == EcoPillTone::Ghost)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn idle_eco_pill_matches_configured_mode_and_cycles_order() {
        let mut mode = EcoMode::Full;
        let expected = [
            ("Full", EcoPillTone::FullIdle),
            ("Eco", EcoPillTone::Eco),
            ("0-GPU", EcoPillTone::ZeroGpu),
            ("Ghost", EcoPillTone::Ghost),
        ];
        for (lbl, tone) in expected {
            let pill = resolve_eco_pill(false, false, mode, EcoRuntimeState::Full, false, 0);
            assert_eq!(pill.label, lbl);
            assert_eq!(pill.tone, tone);
            mode = mode.next_cycle();
        }
        assert_eq!(mode, EcoMode::Full);
    }

    #[core::prelude::v1::test]
    fn live_fps_pill_shows_mode_immediately_when_focused_or_passthrough() {
        for state in [
            EcoRuntimeState::Full,
            EcoRuntimeState::ForegroundCap,
            EcoRuntimeState::Passthrough,
        ] {
            assert_eq!(
                resolve_eco_pill(true, false, EcoMode::Full, state, false, 60),
                EcoPillPresentation { label: "60 fps".into(), tone: EcoPillTone::FullLive }
            );
            assert_eq!(
                resolve_eco_pill(true, false, EcoMode::default_eco(), state, false, 60),
                EcoPillPresentation { label: "Eco·60".into(), tone: EcoPillTone::Eco }
            );
            assert_eq!(
                resolve_eco_pill(true, false, EcoMode::default_zero_gpu(), state, false, 60),
                EcoPillPresentation { label: "0G·60".into(), tone: EcoPillTone::ZeroGpu }
            );
            assert_eq!(
                resolve_eco_pill(true, false, EcoMode::default_ghost(), state, false, 60),
                EcoPillPresentation { label: "Ghost·60".into(), tone: EcoPillTone::Ghost }
            );
            // Narrow rail keeps Ghost compact without clipping.
            assert_eq!(
                resolve_eco_pill(true, true, EcoMode::default_ghost(), state, false, 60),
                EcoPillPresentation { label: "Ghost".into(), tone: EcoPillTone::Ghost }
            );
        }
    }

    #[core::prelude::v1::test]
    fn live_fps_pill_ignores_stale_telemetry_immediately_after_cycle() {
        // User just cycled Ghost -> Full while host telemetry still reports Ghost/hidden.
        assert_eq!(
            resolve_eco_pill(true, false, EcoMode::Full, EcoRuntimeState::Ghost, true, 10),
            EcoPillPresentation { label: "10 fps".into(), tone: EcoPillTone::FullLive }
        );
        // User just cycled Eco -> 0-GPU while host telemetry still reports EcoFps.
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_zero_gpu(),
                EcoRuntimeState::EcoFps,
                false,
                15
            ),
            EcoPillPresentation { label: "0G·15".into(), tone: EcoPillTone::ZeroGpu }
        );
        // User just cycled CutsceneBoost -> Full; Full cannot be CutsceneBoost so show FPS directly.
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::Full,
                EcoRuntimeState::CutsceneBoost,
                false,
                60
            ),
            EcoPillPresentation { label: "60 fps".into(), tone: EcoPillTone::FullLive }
        );
    }

    #[core::prelude::v1::test]
    fn live_fps_pill_surfaces_active_runtime_states_and_zero_fps_fallback() {
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_zero_gpu(),
                EcoRuntimeState::ZeroGpuPeek,
                false,
                12
            ),
            EcoPillPresentation { label: "0G·12".into(), tone: EcoPillTone::ZeroGpu }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_zero_gpu(),
                EcoRuntimeState::ZeroGpuBlack,
                false,
                12
            ),
            EcoPillPresentation { label: "0G·12".into(), tone: EcoPillTone::ZeroGpu }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_zero_gpu(),
                EcoRuntimeState::HoverPeek,
                false,
                30
            ),
            EcoPillPresentation { label: "Peek·30".into(), tone: EcoPillTone::HoverPeek }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_ghost(),
                EcoRuntimeState::Ghost,
                true,
                10
            ),
            EcoPillPresentation { label: "Ghost".into(), tone: EcoPillTone::Ghost }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_eco(),
                EcoRuntimeState::CutsceneBoost,
                false,
                60
            ),
            EcoPillPresentation { label: "CS·60".into(), tone: EcoPillTone::CutsceneBoost }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::Full,
                EcoRuntimeState::ZoneSafeCap,
                false,
                60
            ),
            EcoPillPresentation { label: "Zone·60".into(), tone: EcoPillTone::ZoneSafeCap }
        );
        assert_eq!(
            resolve_eco_pill(
                true,
                false,
                EcoMode::default_zero_gpu(),
                EcoRuntimeState::Full,
                false,
                0
            ),
            EcoPillPresentation { label: "0-GPU".into(), tone: EcoPillTone::ZeroGpu }
        );
    }

    #[core::prelude::v1::test]
    fn eco_pill_tooltip_describes_mode_live_state_and_next_cycle() {
        let (title, hint) = eco_pill_tooltip_text(
            false,
            EcoMode::Full,
            EcoRuntimeState::Full,
            false,
            false,
            0,
            0,
        );
        assert_eq!(title, "Background mode: Full");
        assert_eq!(hint, "Click to switch to Eco");

        let (title, hint) = eco_pill_tooltip_text(
            true,
            EcoMode::default_zero_gpu(),
            EcoRuntimeState::ZeroGpuPeek,
            false,
            false,
            12,
            10,
        );
        assert_eq!(title, "0-GPU (12 fps) · 12 fps · 1.0 draw");
        assert_eq!(hint, "Click to switch to Ghost");

        let (title, hint) = eco_pill_tooltip_text(
            true,
            EcoMode::default_zero_gpu(),
            EcoRuntimeState::Full,
            false,
            true,
            60,
            600,
        );
        assert_eq!(title, "0-GPU (12 fps) · 60 fps · Focused");
        assert_eq!(hint, "Click to switch to Ghost");

        let (title, hint) = eco_pill_tooltip_text(
            true,
            EcoMode::default_ghost(),
            EcoRuntimeState::Passthrough,
            false,
            false,
            60,
            600,
        );
        assert_eq!(title, "Ghost (10 fps) · 60 fps · XIris passthrough");
        assert_eq!(hint, "Eco paused on XIris · Click to switch to Full");

        let (title, hint) = eco_pill_tooltip_text(
            true,
            EcoMode::default_ghost(),
            EcoRuntimeState::Ghost,
            true,
            false,
            10,
            0,
        );
        assert_eq!(title, "Ghost (10 fps) · 10 fps · Hidden");
        assert_eq!(hint, "Click to switch to Full");
    }

    #[core::prelude::v1::test]
    fn narrow_rail_omits_redundant_ghost_pill_only_when_summon_is_visible() {
        // Narrow rail with hidden Ghost game (Summon visible) omits redundant Ghost pill.
        assert!(!should_show_eco_pill(false, true, true, EcoPillTone::Ghost));
        // Wide rail keeps both Summon and Ghost pill.
        assert!(should_show_eco_pill(false, false, true, EcoPillTone::Ghost));
        // Narrow rail keeps Ghost pill when window is visible (no Summon) or idle.
        assert!(should_show_eco_pill(false, true, false, EcoPillTone::Ghost));
        // If user already cycled Ghost -> Full while still hidden, show the updated mode pill.
        assert!(should_show_eco_pill(false, true, true, EcoPillTone::FullLive));
        // OTP prompt always hides the eco pill.
        assert!(!should_show_eco_pill(true, false, false, EcoPillTone::FullIdle));
    }
}
