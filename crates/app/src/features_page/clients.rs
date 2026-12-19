use crate::sanitize::{display_ashita_ini_name, display_profile_name};
use crate::settings_page::scope_bar::{
    all_installs_use_xiris, any_install_uses_xiris, conflict_amber_row, fg_cap_clamp_label,
};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, asset_pool_badge, bold_txt, card, checkbox_visual, dropdown_trigger,
    eco_mode_options, flat_toggle_row, format_live_telemetry_parts, hbetween, hstack, icon,
    inline_confirm_bar, labeled_checkbox, mono_txt, pane_title, pill_badge, pill_toggle,
    redact_sensitive_text, sanitize_ui_text, seg_options, txt, vstack, WindowerLaunchState,
};
use crate::CrystalApp;
use crystal_core::locale::{fmt, status};
use crystal_core::{
    is_japanese, phrase, t, AccountLamp, AppSnapshot, DiscordStatus, EngineAction, HookUpdateState,
};
use crystal_ipc::{EcoMode, EcoPolicy, HookLayer};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn render_backups_pane(
    snap: &AppSnapshot,
    confirm_restore_id: Option<&str>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    vstack(16.0)
        .child(pane_title(t("Backups"), theme))
        .child(
            hstack(0.0)
                .child(
                    hstack(7.0)
                        .id("feat-backup-now")
                        .px(px(14.0))
                        .py(px(8.0))
                        .rounded(px(8.0))
                        .bg(theme.ice)
                        .hover(|s| s.bg(theme.ice_hi))
                        .active(|s| s.opacity(0.82))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.backup_confirm_id = None;
                            this.dispatch(EngineAction::CreateBackupNow, cx);
                        }))
                        .child(icon("icons/download.svg", 13.0, 13.0, theme.ice_ink))
                        .child(bold_txt(13.0, theme.ice_ink, t("Back up now"))),
                )
                .when(!snap.accounts.is_empty(), |row| {
                    let sel = snap.selected_account;
                    row.gap(px(10.0)).child(action_btn("feat-save-game-settings", t("Snapshot graphics settings"), false, theme, cx.listener(move |this, _, _, cx| {
                        this.dispatch(EngineAction::SaveGameSettingsBackup(sel), cx);
                    })))
                }),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("feat-backup-before-upd", t("Back up before Update and Repair"), "", snap.settings.backup_before_update, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleBackupBeforeUpdate, cx))))
                .child(
                    hbetween(12.0)
                        .py(px(14.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(txt(14.0, theme.ink, t("Keep")).font_weight(FontWeight::MEDIUM))
                        .child(
                            dropdown_trigger(
                                "feat-backup-keep",
                                fmt::backups_keep_count(snap.settings.backup_keep_count),
                                false,
                                36.0,
                                theme,
                                cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CycleBackupKeepCount, cx)),
                            )
                            .w(px(164.0)),
                        ),
                ),
        )
        .child(
            vstack(0.0)
                .pt(px(4.0))
                .child(bold_txt(12.5, theme.sub, t("Saved backups")).pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(if snap.backups.is_empty() {
                    txt(13.0, theme.faint, t("No backups created yet.")).py(px(14.0)).into_any_element()
                } else {
                    vstack(0.0)
                        .children(snap.backups.iter().map(|b| {
                            let (id_open, id_go) = (b.id.clone(), b.id.clone());
                            let confirming = confirm_restore_id == Some(b.id.as_str());
                            vstack(10.0)
                                .py(px(13.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    hbetween(12.0)
                                        .child(
                                            vstack(2.0)
                                                .child(mono_txt(13.5, theme.ink, b.timestamp.clone()).font_weight(FontWeight::SEMIBOLD))
                                                .child(txt(12.0, theme.sub, fmt::backup_row_meta(&b.kind, b.file_count, &b.size_label()))),
                                        )
                                        .when(!confirming, |r| {
                                            r.child(action_btn(SharedString::from(format!("restore-ask-{}", b.id)), t("Restore files"), false, theme, cx.listener(move |this, _, _, cx| {
                                                this.backup_confirm_id = Some(id_open.clone());
                                                cx.notify();
                                            })))
                                        }),
                                )
                                .when(confirming, |r| {
                                    r.child(
                                        hbetween(12.0)
                                            .child(txt(12.5, theme.sub, t("Replace the current files with this backup? They are backed up first.")))
                                            .child(inline_confirm_bar(
                                                &format!("restore-backup-{}", b.id),
                                                "",
                                                t("Restore files"),
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.backup_confirm_id = None;
                                                    this.dispatch(EngineAction::RestoreBackup(id_go.clone()), cx);
                                                }),
                                                cx.listener(|this, _, _, cx| {
                                                    this.backup_confirm_id = None;
                                                    cx.notify();
                                                }),
                                            )),
                                    )
                                })
                        }))
                        .into_any_element()
                }),
        )
        .when(!snap.game_settings_backups.is_empty(), |el| {
            let sel = snap.selected_account;
            el.child(
                vstack(0.0)
                    .pt(px(8.0))
                    .child(bold_txt(12.5, theme.sub, t("Graphics & sound snapshots")).pb(px(8.0)).border_b_1().border_color(theme.hairline))
                    .children(snap.game_settings_backups.iter().take(6).map(|gs| {
                        let bid = gs.id.clone();
                        let acc_label = snap
                            .accounts
                            .iter()
                            .find(|a| a.id == gs.account_id)
                            .map(|a| a.display_name.clone())
                            .unwrap_or_else(|| {
                                if snap.settings.privacy_mode { t("Account").into() } else { sanitize_ui_text(&gs.account_id, 64, false) }
                            });
                        hbetween(12.0)
                            .py(px(10.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .child(vstack(2.0).child(txt(13.0, theme.ink, fmt::snapshot_meta(&gs.timestamp, gs.dwords.len()))).child(txt(11.5, theme.faint, fmt::snapshot_account_label(&acc_label))))
                            .child(action_btn(SharedString::from(format!("gs-restore-{}", gs.id)), t("Apply to selected"), false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::RestoreGameSettingsBackup { account_idx: sel, backup_id: bid.clone() }, cx);
                            })))
                    })),
            )
        })
}

struct HookBannerSpec<'a> {
    id: &'static str,
    name: &'static str,
    btn_label: &'static str,
    state: &'a HookUpdateState,
    action: EngineAction,
    any_session_busy: bool,
    tool_busy: bool,
}

fn render_hook_update_banner(
    spec: HookBannerSpec<'_>,
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Option<Div> {
    let HookBannerSpec {
        id,
        name,
        btn_label,
        state,
        action,
        any_session_busy,
        tool_busy,
    } = spec;
    if !state.is_available() && !matches!(state, HookUpdateState::Updating { .. }) {
        return None;
    }
    let (detail, updating) = match state {
        HookUpdateState::Available { summary, .. } => {
            let clean = redact_sensitive_text(summary, snap);
            (fmt::hook_update_banner_available(name, &clean, any_session_busy, tool_busy), false)
        }
        HookUpdateState::Updating { percent, step } => {
            (format!("{name} ({percent}%): {}", redact_sensitive_text(step, snap)), true)
        }
        _ => return None,
    };
    Some(
        hbetween(10.0)
            .child(txt(12.0, theme.ice_hi, detail).flex_1().min_w_0().font_weight(FontWeight::MEDIUM))
            .when(!updating && !any_session_busy && !tool_busy, |r| {
                r.child(
                    action_btn(id, t(btn_label), true, theme, cx.listener(move |this, _, _, cx| {
                        this.dispatch(action.clone(), cx);
                    }))
                    .flex_shrink_0()
                    .whitespace_nowrap(),
                )
            }),
    )
}

fn format_hook_detail(
    hook: HookLayer,
    windower_profile: Option<&str>,
    ashita_ini: Option<&str>,
    privacy_mode: bool,
) -> String {
    let lbl = status::hook_layer_label(hook);
    match hook {
        HookLayer::Windower4 => match windower_profile.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => format!("{lbl} · {}", display_profile_name(p, privacy_mode)),
            None => format!("{lbl} · {}", t("default profile")),
        },
        HookLayer::Ashita4 => match ashita_ini.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ini) => format!("{lbl} · {}", display_ashita_ini_name(ini, privacy_mode)),
            None => format!("{lbl} · {}", t("default boot config")),
        },
        HookLayer::Vanilla => format!("{lbl} · {}", t("direct launch")),
    }
}

fn format_missing_hook_warning(is_windower: bool, raw_name: &str, privacy_mode: bool) -> String {
    let shown = if is_windower {
        display_profile_name(raw_name, privacy_mode)
    } else {
        display_ashita_ini_name(raw_name, privacy_mode)
    };
    fmt::missing_hook_profile(is_windower, &shown)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BgMuteCheckboxState {
    checked: bool,
    locked: bool,
    show_forced_badge: bool,
}

const fn resolve_bg_mute_checkbox(
    global_mute_bg_boxes: bool,
    acc_mute_in_background: bool,
) -> BgMuteCheckboxState {
    if global_mute_bg_boxes {
        BgMuteCheckboxState {
            checked: true,
            locked: true,
            show_forced_badge: true,
        }
    } else {
        BgMuteCheckboxState {
            checked: acc_mute_in_background,
            locked: false,
            show_forced_badge: false,
        }
    }
}

pub(super) fn render_clients_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    let tool_busy = snap.tool_install_job.as_ref().is_some_and(|j| j.active);
    let win_state = WindowerLaunchState::from_snapshot(snap);
    let policy = snap.settings.eco_policy;
    let fg_caps: [(Option<u16>, &'static str); 6] = [
        (None, t("Off")),
        (Some(60), "60"),
        (Some(120), "120"),
        (Some(144), "144"),
        (Some(180), "180"),
        (Some(240), "240"),
    ];
    let peek_rates: [(u8, &'static str); 5] = [
        (0, t("Off (Black)")),
        (5, "0.5 fps"),
        (10, "1 fps"),
        (20, "2 fps"),
        (50, "5 fps"),
    ];
    let bg_fps_presets: [u8; 6] = [10, 12, 15, 20, 30, 60];
    let any_xiris = any_install_uses_xiris(&snap.installations)
        || snap
            .accounts
            .iter()
            .any(|a| a.overrides.xiris_bypasses_crystal_gfx);
    let all_xiris = all_installs_use_xiris(&snap.installations);
    let fg_clamp_msg = (!all_xiris)
        .then(|| fg_cap_clamp_label(snap.settings.native_fps, policy.foreground_fps_cap))
        .flatten();
    let any_session_busy = snap.running_count > 0 || snap.signing_in_count > 0 || snap.signed_in_count > 0;
    let win_banner = render_hook_update_banner(
        HookBannerSpec {
            id: "feat-update-windower-now",
            name: "Windower 4",
            btn_label: "Update Windower",
            state: &snap.windower_update,
            action: EngineAction::UpdateWindowerNow,
            any_session_busy,
            tool_busy,
        },
        snap,
        theme,
        cx,
    );
    let ash_banner = render_hook_update_banner(
        HookBannerSpec {
            id: "feat-update-ashita-now",
            name: "Ashita v4",
            btn_label: "Update Ashita",
            state: &snap.ashita_update,
            action: EngineAction::UpdateAshitaNow,
            any_session_busy,
            tool_busy,
        },
        snap,
        theme,
        cx,
    );

    vstack(18.0)
        .child(
            hbetween(12.0)
                .flex_wrap()
                .child(pane_title(t("Clients"), theme))
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(
                            action_btn(
                                "feat-manage-addons",
                                t("Manage addons & plugins"),
                                false,
                                theme,
                                cx.listener(|this, _, _, cx| this.open_addons_manager(None, None, cx)),
                            )
                            .whitespace_nowrap(),
                        )
                        .when(snap.windower_exe_available, |row| {
                            row.child(action_btn(
                                "feat-open-windower",
                                t(win_state.button_label()),
                                win_state.needs_dotnet && !win_state.is_busy(),
                                theme,
                                cx.listener(move |this, _, _, cx| win_state.dispatch(this, false, cx)),
                            ))
                        }),
                ),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(
                    vstack(8.0)
                        .py(px(13.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            vstack(2.0)
                                .child(
                                    hstack(8.0)
                                        .flex_wrap()
                                        .child(txt(13.5, theme.ink, t("Foreground FPS cap")).font_weight(FontWeight::MEDIUM))
                                        .when(any_xiris, |row| {
                                            row.child(pill_badge(t("Synced to xiris.ini"), theme.ice, false))
                                        }),
                                )
                                .child(txt(12.0, theme.sub, t("Caps active game FPS. Syncs to xiris.ini when XIris is active."))),
                        )
                        .child(seg_options(
                            "feat-fg-cap",
                            34.0,
                            fg_caps.into_iter().map(|(cap, lbl)| (EcoPolicy { foreground_fps_cap: cap, ..policy }, lbl, policy.foreground_fps_cap == cap)),
                            theme,
                            |next, this, cx| this.dispatch(EngineAction::SetEcoPolicy(next), cx),
                            cx,
                        ))
                        .when_some(fg_clamp_msg, |col, msg| {
                            col.child(conflict_amber_row(msg, None, theme))
                        }),
                )
                .child(
                    vstack(8.0)
                        .py(px(13.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            vstack(2.0)
                                .child(txt(13.5, theme.ink, t("0-GPU background redraw")).font_weight(FontWeight::MEDIUM))
                                .child(txt(12.0, theme.sub, t("Keep HUD bars and Alt+Tab previews updating at low GPU use, or choose Off for a blank background."))),
                        )
                        .child(seg_options(
                            "feat-peek-hz",
                            34.0,
                            peek_rates.into_iter().map(|(x10, lbl)| (EcoPolicy { zero_gpu_peek_x10: x10, ..policy }, lbl, policy.zero_gpu_peek_x10 == x10)),
                            theme,
                            |next, this, cx| this.dispatch(EngineAction::SetEcoPolicy(next), cx),
                            cx,
                        )),
                )
                .child(flat_toggle_row("feat-uncap-cutscenes", t("Cutscene & NPC auto-uncap"), t("Temporarily lifts background FPS caps during cutscenes and NPC dialogs."), policy.uncap_cutscenes, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetEcoPolicy(EcoPolicy { uncap_cutscenes: !policy.uncap_cutscenes, ..policy }), cx);
                })))
                .child(flat_toggle_row("feat-zone-safe-cap", t("Safe zone-loading cap (60 FPS)"), t("Limits FPS to 60 during zone loads to prevent disconnects."), policy.zone_fps_cap.is_some(), theme, cx.listener(move |this, _, _, cx| {
                    let next_cap = if policy.zone_fps_cap.is_some() { None } else { Some(60) };
                    this.dispatch(EngineAction::SetEcoPolicy(EcoPolicy { zone_fps_cap: next_cap, ..policy }), cx);
                })))
                .child(flat_toggle_row("feat-hover-peek", t("Hover-to-peek on 0-GPU windows"), t("Shows a live 30 FPS preview when hovering over a 0-GPU window."), policy.hover_to_peek, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetEcoPolicy(EcoPolicy { hover_to_peek: !policy.hover_to_peek, ..policy }), cx);
                })))
                .child(flat_toggle_row("feat-ghost-ram-trim", t("Trim memory in Ghost mode"), t("Frees unused memory while Ghost windows are hidden."), policy.trim_ghost_memory, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetEcoPolicy(EcoPolicy { trim_ghost_memory: !policy.trim_ghost_memory, ..policy }), cx);
                })))
                .child(flat_toggle_row("feat-mute-bg-all", t("Mute background boxes"), t("Mutes unfocused game windows automatically."), snap.settings.mute_bg_boxes, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleMuteBgBoxes, cx))))
                .child(flat_toggle_row("feat-zero-dsp-mute", t("Pause muted audio"), t("Pauses background audio processing while muted to save CPU across multiple accounts."), snap.settings.zero_dsp_mute, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleZeroDspMute, cx))))
                .when(win_banner.is_some() || ash_banner.is_some(), |col| {
                    col.child(
                        vstack(6.0)
                            .py(px(10.0))
                            .border_b_1()
                            .border_color(theme.hairline)
                            .when_some(win_banner, |b, el| b.child(el))
                            .when_some(ash_banner, |b, el| b.child(el)),
                    )
                }),
        )
        .child(
            hbetween(10.0)
                .flex_wrap()
                .child(bold_txt(12.5, theme.sub, t("Per account")))
                .when(!snap.accounts.is_empty(), |row| {
                    let presets: [(&'static str, EcoMode); 4] = [
                        ("Full", EcoMode::Full),
                        ("Eco (15)", EcoMode::default_eco()),
                        ("0-GPU (12)", EcoMode::default_zero_gpu()),
                        ("Ghost (10)", EcoMode::default_ghost()),
                    ];
                    let shared = snap.accounts.first().and_then(|first| {
                        snap.accounts
                            .iter()
                            .all(|a| {
                                std::mem::discriminant(&a.eco) == std::mem::discriminant(&first.eco)
                            })
                            .then_some(first.eco)
                    });
                    row.child(
                        hstack(6.0)
                            .flex_wrap()
                            .child(txt(11.5, theme.faint, t("Apply to all:")))
                            .children(presets.into_iter().enumerate().map(|(pi, (lbl, mode))| {
                                let active = shared.is_some_and(|s| {
                                    std::mem::discriminant(&s) == std::mem::discriminant(&mode)
                                });
                                pill_toggle(
                                    SharedString::from(format!("clients-eco-all-{pi}")),
                                    t(lbl),
                                    active,
                                    theme,
                                    cx.listener(move |this, _, _, cx| {
                                        this.dispatch(EngineAction::ApplyEcoToAll(mode), cx);
                                    }),
                                )
                            })),
                    )
                }),
        )
        .child(
            vstack(12.0).children(snap.accounts.iter().map(|acc| {
                let idx = acc.index;
                let cur_bg_fps = acc.eco.target_fps();
                let privacy_on = snap.settings.privacy_mode;
                let hook_detail = format_hook_detail(
                    acc.hook,
                    acc.windower_profile.as_deref(),
                    acc.ashita_ini.as_deref(),
                    privacy_on,
                );
                let hook_warning: Option<String> = match acc.hook {
                    HookLayer::Windower4 => if !snap.windower_detected {
                        Some(t("Windower 4 not found on disk").into())
                    } else if let Some(ref prof) = acc.windower_profile
                        && !snap.windower_profiles.is_empty()
                        && !snap.windower_profiles.iter().any(|p| p.eq_ignore_ascii_case(prof))
                    {
                        Some(format_missing_hook_warning(true, prof, privacy_on))
                    } else { None },
                    HookLayer::Ashita4 => if !snap.ashita_detected {
                        Some(t("Ashita v4 not found on disk").into())
                    } else if let Some(ref ini) = acc.ashita_ini
                        && !snap.ashita_inis.is_empty()
                        && !snap.ashita_inis.iter().any(|a| a.eq_ignore_ascii_case(ini))
                    {
                        Some(format_missing_hook_warning(false, ini, privacy_on))
                    } else { None },
                    HookLayer::Vanilla => None,
                };
                let is_live = acc.lamp == AccountLamp::Game && (acc.telemetry.fps > 0.05 || acc.telemetry.ram_mb > 0);
                let live_metrics = is_live.then(|| format_live_telemetry_parts(&acc.telemetry, false).join(" · "));
                let pool_badge = asset_pool_badge(acc, "pool", "fallback");

                card(16.0, 12.0, theme)
                    .border_color(if hook_warning.is_some() { theme.warn.opacity(0.45) } else { theme.hairline })
                    .child(
                        hbetween(10.0)
                            .flex_wrap()
                            .child(
                                hstack(8.0)
                                    .flex_wrap()
                                    .child(bold_txt(14.5, theme.ink, acc.display_name.clone()).min_w_0().overflow_hidden())
                                    .when(acc.overrides.xiris_bypasses_crystal_gfx, |row| {
                                        row.child(pill_badge(t("Bypassed on XIris"), theme.warn, false))
                                            .child(pill_badge(t("Bg FPS synced to xiris.ini"), theme.ice, false))
                                    }),
                            )
                            .when_some(live_metrics, |hdr, metrics| {
                                hdr.child(
                                    hstack(6.0)
                                        .flex_wrap()
                                        .child(if is_japanese() { txt(11.0, theme.sub, metrics) } else { mono_txt(11.0, theme.sub, metrics) })
                                        .when_some(pool_badge, |row, (lbl, ok)| {
                                            row.child(pill_badge(lbl, if ok { theme.ok } else { theme.warn }, !is_japanese()))
                                        })
                                        .when(acc.telemetry.audio_muted, |row| row.child(pill_badge(t("Muted"), theme.warn, !is_japanese()))),
                                )
                            }),
                    )
                    .child(seg_options(
                        &format!("client-eco-{idx}"),
                        34.0,
                        eco_mode_options(acc.eco).into_iter().map(|(lbl, mode, active)| ((idx, mode), t(lbl), active)),
                        theme,
                        |(i, mode), this, cx| this.dispatch(EngineAction::SetAccountEco { idx: i, mode }, cx),
                        cx,
                    ))
                    .when_some(cur_bg_fps, |card_el, active_fps| {
                        card_el.child(
                            hbetween(10.0)
                                .flex_wrap()
                                .child(txt(12.0, theme.sub, phrase("Background logic FPS", "非アクティブ時の内部処理 FPS")))
                                .child(hstack(4.0).children(bg_fps_presets.into_iter().map(|fps_val| {
                                    let selected = active_fps == fps_val;
                                    mono_txt(11.0, if selected { theme.ice_hi } else { theme.sub }, format!("{fps_val}"))
                                        .id(SharedString::from(format!("client-bgfps-{idx}-{fps_val}")))
                                        .h(px(24.0))
                                        .min_w(px(32.0))
                                        .px(px(7.0))
                                        .rounded(px(6.0))
                                        .border_1()
                                        .border_color(if selected { theme.ice.opacity(0.6) } else { theme.hairline })
                                        .bg(if selected { theme.badge } else { theme.field })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .hover(|s| s.text_color(theme.ink).bg(theme.fill2))
                                        .active(|s| s.opacity(0.80))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::SetAccountEcoFps { idx, target_fps: fps_val }, cx);
                                        }))
                                }))),
                        )
                    })
                    .child(
                        hstack(14.0)
                            .flex_wrap()
                            .child({
                                let mute_ui = resolve_bg_mute_checkbox(
                                    snap.settings.mute_bg_boxes,
                                    acc.mute_in_background,
                                );
                                hstack(6.0)
                                    .flex_wrap()
                                    .child(if mute_ui.locked {
                                        hstack(7.0)
                                            .id(SharedString::from(format!("client-mute-locked-{idx}")))
                                            .px(px(4.0))
                                            .py(px(2.0))
                                            .rounded(px(6.0))
                                            .opacity(0.58)
                                            .cursor_default()
                                            .child(checkbox_visual(16.0, 4.0, true, theme))
                                            .child(txt(12.5, theme.sub, t("Mute in background")).min_w_0())
                                    } else {
                                        labeled_checkbox(
                                            SharedString::from(format!("client-mute-{idx}")),
                                            t("Mute in background"),
                                            mute_ui.checked,
                                            true,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                this.dispatch(EngineAction::ToggleAccountMuteBg(idx), cx);
                                            }),
                                        )
                                    })
                                    .when(mute_ui.show_forced_badge, |r| {
                                        r.child(pill_badge(
                                            t("Forced ON by global 'Mute background boxes'"),
                                            theme.warn,
                                            false,
                                        ))
                                    })
                            })
                            .child(labeled_checkbox(SharedString::from(format!("client-pad-{idx}")), t("Block unfocused pad"), acc.block_unfocused_pad, true, theme, cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountPadBlock(idx), cx))))
                            .child(labeled_checkbox(SharedString::from(format!("client-idle-{idx}")), t("Anti-IDLE guard"), acc.prevent_idle_priority, true, theme, cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountIdleGuard(idx), cx)))),
                    )
                    .child(
                        hbetween(12.0)
                            .pt(px(10.0))
                            .border_t_1()
                            .border_color(theme.hairline)
                            .child(if let Some(warn_msg) = hook_warning {
                                hstack(6.0).flex_1().min_w_0().child(icon("icons/alert.svg", 13.0, 13.0, theme.warn).flex_shrink_0()).child(txt(12.0, theme.warn, warn_msg).flex_1().min_w_0().font_weight(FontWeight::MEDIUM)).into_any_element()
                            } else {
                                txt(12.0, theme.sub, hook_detail).flex_1().min_w_0().into_any_element()
                            })
                            .child(action_btn(SharedString::from(format!("client-edit-{idx}")), t("Edit account"), false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::SelectAccount(idx), cx);
                                this.open_selected_sheet(cx);
                            })).flex_shrink_0().whitespace_nowrap()),
                    )
            })),
        )
}

pub(super) fn render_activity_pane(snap: &AppSnapshot, theme: SkylineTheme, cx: &mut Context<CrystalApp>) -> impl IntoElement {
    let (dot_color, text_color) = match snap.discord_status {
        DiscordStatus::Connected => (theme.ok, theme.ok),
        DiscordStatus::Waiting => (theme.warn, theme.sub),
        DiscordStatus::Disabled => (theme.faint, theme.faint),
    };
    vstack(22.0)
        .child(pane_title(t("Activity"), theme))
        .child(
            vstack(0.0)
                .child(bold_txt(12.5, theme.sub, "Discord").pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(flat_toggle_row(
                    "feat-act-discord",
                    t("Show play status in Discord"),
                    if snap.settings.discord_rpc && snap.settings.privacy_mode {
                        t("Privacy mode hides character & account names.")
                    } else {
                        t("Shows your active play status in Discord.")
                    },
                    snap.settings.discord_rpc,
                    theme,
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleDiscordRpc, cx)),
                ))
                .child(
                    hstack(8.0)
                        .py(px(9.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(dot_color))
                        .child(txt(12.0, text_color, status::translate_discord_status(snap.discord_status)).font_weight(FontWeight::MEDIUM)),
                ),
        )
        .child(
            vstack(0.0)
                .child(bold_txt(12.5, theme.sub, t("Play time")).pb(px(8.0)).border_b_1().border_color(theme.hairline))
                .child(flat_toggle_row("feat-act-playtime", t("Record play time"), "", snap.settings.record_playtime, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleRecordPlaytime, cx))))
                .children(snap.accounts.iter().map(|acc| {
                    let (hrs, mins) = (acc.playtime_secs / 3600, (acc.playtime_secs % 3600) / 60);
                    let dur = fmt::playtime_long(hrs, mins);
                    let meta = fmt::sessions_count(acc.sessions_count, acc.last_played.as_deref());
                    let dur_el = if is_japanese() { txt(13.0, theme.ink2, dur) } else { mono_txt(13.0, theme.ink2, dur) };
                    hbetween(12.0)
                        .py(px(13.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(vstack(2.0).child(txt(14.0, theme.ink, acc.display_name.clone()).font_weight(FontWeight::MEDIUM)).child(txt(12.0, theme.faint, meta)))
                        .child(dur_el)
                })),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn hook_detail_matches_active_hook_layer_without_stale_profiles() {
        assert_eq!(
            format_hook_detail(HookLayer::Windower4, Some("Main"), Some("boot.ini"), false),
            "Windower 4 · Main"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Windower4, None, Some("boot.ini"), false),
            "Windower 4 · default profile"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Ashita4, Some("Main"), Some("boot.ini"), false),
            "Ashita v4 · boot.ini"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Ashita4, Some("Main"), None, false),
            "Ashita v4 · default boot config"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Vanilla, Some("Main"), Some("boot.ini"), false),
            "Vanilla · direct launch"
        );
    }

    #[core::prelude::v1::test]
    fn hook_detail_and_missing_warning_mask_custom_names_in_privacy_mode() {
        // Stock names stay readable in Privacy Mode.
        assert_eq!(
            format_hook_detail(HookLayer::Windower4, Some("Default"), None, true),
            "Windower 4 · Default"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Ashita4, None, Some("example-retail.ini"), true),
            "Ashita v4 · example-retail.ini"
        );
        assert_eq!(
            format_missing_hook_warning(false, "default.ini", true),
            "Ashita boot file 'default.ini' missing"
        );

        // Custom user/character/server names are masked in Privacy Mode.
        assert_eq!(
            format_hook_detail(HookLayer::Windower4, Some("SecretMain"), None, true),
            "Windower 4 · Profile (hidden)"
        );
        assert_eq!(
            format_hook_detail(HookLayer::Ashita4, None, Some("horizon-main.ini"), true),
            "Ashita v4 · Custom config (hidden)"
        );
        assert_eq!(
            format_missing_hook_warning(true, "SecretMain", true),
            "Windower profile 'Profile (hidden)' missing"
        );
        assert_eq!(
            format_missing_hook_warning(false, "horizon-main.ini", true),
            "Ashita boot file 'Custom config (hidden)' missing"
        );
    }

    #[core::prelude::v1::test]
    fn per_account_bg_mute_locks_and_shows_forced_badge_while_global_mute_is_on() {
        assert_eq!(
            resolve_bg_mute_checkbox(false, false),
            BgMuteCheckboxState {
                checked: false,
                locked: false,
                show_forced_badge: false,
            }
        );
        assert_eq!(
            resolve_bg_mute_checkbox(false, true),
            BgMuteCheckboxState {
                checked: true,
                locked: false,
                show_forced_badge: false,
            }
        );
        assert_eq!(
            resolve_bg_mute_checkbox(true, false),
            BgMuteCheckboxState {
                checked: true,
                locked: true,
                show_forced_badge: true,
            }
        );
        assert_eq!(
            resolve_bg_mute_checkbox(true, true),
            BgMuteCheckboxState {
                checked: true,
                locked: true,
                show_forced_badge: true,
            }
        );
    }
}
