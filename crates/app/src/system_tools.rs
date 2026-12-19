use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, card_heading, hairline, hbetween, hstack, icon, job_progress_box,
    left_toggle_row, mono_txt, pill_badge, progress_bar, redact_sensitive_text, redact_user_path,
    spawn_path_picker, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    is_japanese, prereq_plan, t, AppSnapshot, ComponentHealth, EngineAction, HookUpdateState,
    PrereqComponent, PrereqJobProgress, ASHITA_OFFICIAL_URL, WINDOWER_OFFICIAL_URL,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(crate) fn render_launch_tools_card(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let tool_job = snap.tool_install_job.as_ref();
    let tool_busy = tool_job.is_some_and(|j| j.active);
    let ashita_tool_busy = tool_job.is_some_and(|j| j.active && j.tool_name == "Ashita v4");
    let windower_tool_busy = tool_job.is_some_and(|j| j.active && j.tool_name == "Windower 4");
    let ashita_updating = matches!(snap.ashita_update, HookUpdateState::Updating { .. });
    let windower_updating = matches!(snap.windower_update, HookUpdateState::Updating { .. });
    let ashita_checking = matches!(snap.ashita_update, HookUpdateState::Checking);
    let windower_checking = matches!(snap.windower_update, HookUpdateState::Checking);
    let ashita_is_err = matches!(snap.ashita_update, HookUpdateState::Error(_));
    let windower_is_err = matches!(snap.windower_update, HookUpdateState::Error(_));
    let hook_checking = windower_checking || ashita_checking;
    let hook_updating = windower_updating || ashita_updating;
    let any_session_busy =
        snap.running_count > 0 || snap.signing_in_count > 0 || snap.signed_in_count > 0;
    let ashita_detected = snap.ashita_detected;
    let privacy_mode = snap.settings.privacy_mode;
    let windower_path_display = snap
        .windower_resolved_path
        .as_deref()
        .map(|p| redact_user_path(p, privacy_mode));
    let ashita_path_display = snap
        .ashita_resolved_path
        .as_deref()
        .map(|p| redact_user_path(p, privacy_mode));

    card(16.0, 12.0, theme)
        .child(
            hbetween(12.0)
                .child(card_heading(
                    t("Launch tools"),
                    t("Detect, install, and update Windower 4 and Ashita v4."),
                    theme,
                ))
                .child(
                    hstack(8.0)
                        .when(snap.windower_detected || snap.windower_exe_available || snap.ashita_detected, |r| {
                            r.child(action_btn(
                                "sys-check-hook-updates",
                                t(if hook_checking { "Checking…" } else if hook_updating { "Updating…" } else { "Check updates" }),
                                false,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    if !hook_checking && !hook_updating {
                                        this.dispatch(EngineAction::CheckHookUpdates, cx);
                                    }
                                }),
                            ))
                        })
                        .child(action_btn("sys-detect-again", t("Detect again"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)))),
                ),
        )
        .child(
            hstack(8.0)
                .flex_wrap()
                .child(status_badge("Windower 4", snap.windower_detected, theme))
                .when(cfg!(not(target_os = "windows")) && (snap.windower_exe_available || snap.windower_detected), |r| {
                    r.child(status_badge(".NET 4.8", snap.windower_linux_deps_ready, theme))
                })
                .child(status_badge("Ashita v4", snap.ashita_detected, theme)),
        )
        .child(left_toggle_row(
            "sys-auto-update-hooks",
            t("Auto-update Windower 4 & Ashita v4"),
            t("Update Windower 4 and Ashita v4 on startup when no games are running. Your settings and data are preserved."),
            snap.settings.auto_update_hooks,
            theme,
            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleAutoUpdateHooks, cx)),
        ))
        .when(snap.windower_detected || snap.windower_exe_available, |c| {
            c.child(render_hook_update_strip(
                HookStripProps {
                    id_prefix: "sys-windower-upd",
                    label: "Windower 4",
                    state: &snap.windower_update,
                    any_session_busy,
                    tool_busy,
                },
                snap,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if windower_updating {
                        this.dispatch(EngineAction::CancelWindowerUpdate, cx);
                    } else if windower_is_err {
                        this.dispatch(EngineAction::CheckHookUpdates, cx);
                    } else if !any_session_busy && !tool_busy {
                        this.dispatch(EngineAction::UpdateWindowerNow, cx);
                    }
                }),
            ))
        })
        .when(snap.ashita_detected, |c| {
            c.child(render_hook_update_strip(
                HookStripProps {
                    id_prefix: "sys-ashita-upd",
                    label: "Ashita v4",
                    state: &snap.ashita_update,
                    any_session_busy,
                    tool_busy,
                },
                snap,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if ashita_updating {
                        this.dispatch(EngineAction::CancelAshitaUpdate, cx);
                    } else if ashita_is_err {
                        this.dispatch(EngineAction::CheckHookUpdates, cx);
                    } else if !any_session_busy && !tool_busy {
                        this.dispatch(EngineAction::UpdateAshitaNow, cx);
                    }
                }),
            ))
        })
        .child(
            hstack(8.0)
                .flex_wrap()
                .when(!snap.windower_detected && !snap.windower_exe_available, |r| {
                    r.child(action_btn(
                        "sys-download-windower",
                        t(if windower_tool_busy { "Cancel Windower task" } else { "Download Windower 4" }),
                        !tool_busy && !windower_updating,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            if windower_tool_busy {
                                this.dispatch(EngineAction::CancelToolInstall, cx);
                            } else if !tool_busy && !windower_updating {
                                this.dispatch(EngineAction::InstallWindower4, cx);
                            }
                        }),
                    ))
                })
                .when(snap.windower_detected || snap.windower_exe_available, |r| {
                    r.child(action_btn(
                        "sys-update-windower-btn",
                        t(if windower_updating {
                            "Cancel Windower update"
                        } else if windower_tool_busy {
                            "Cancel Windower task"
                        } else if snap.windower_update.is_available() {
                            "Update Windower 4"
                        } else {
                            "Sync Windower 4"
                        }),
                        snap.windower_update.is_available() && !any_session_busy && !windower_updating && !tool_busy,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            if windower_updating {
                                this.dispatch(EngineAction::CancelWindowerUpdate, cx);
                            } else if windower_tool_busy {
                                this.dispatch(EngineAction::CancelToolInstall, cx);
                            } else if !windower_checking && !any_session_busy && !tool_busy {
                                this.dispatch(EngineAction::UpdateWindowerNow, cx);
                            }
                        }),
                    ))
                })
                .when(cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready && !tool_busy && !windower_updating, |r| {
                    r.child(action_btn("sys-install-windower-deps", t("Install Linux deps (.NET 4.8)"), false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::InstallWindowerLinuxDeps, cx);
                    })))
                })
                .when(snap.windower_exe_available && !tool_busy && !windower_updating, |r| {
                    r.child(action_btn("sys-run-windower", t("Open Windower 4"), false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::RunWindowerSetup, cx);
                    })))
                })
                .child(action_btn("sys-open-windower", t("Windower.net ↗"), false, theme, |_, _, cx| open_url_in_browser(WINDOWER_OFFICIAL_URL, cx))),
        )
        .child(
            hstack(8.0)
                .flex_wrap()
                .child(action_btn(
                    "sys-install-ashita",
                    t(if ashita_updating {
                        "Cancel Ashita update"
                    } else if ashita_tool_busy {
                        "Cancel Ashita task"
                    } else if snap.ashita_detected {
                        if snap.ashita_update.is_available() { "Update Ashita v4" } else { "Sync Ashita v4" }
                    } else {
                        "Install Ashita v4"
                    }),
                    (!snap.ashita_detected && !tool_busy && !ashita_updating)
                        || (snap.ashita_detected && snap.ashita_update.is_available() && !any_session_busy && !ashita_updating && !tool_busy),
                    theme,
                    cx.listener(move |this, _, _, cx| {
                        if ashita_updating {
                            this.dispatch(EngineAction::CancelAshitaUpdate, cx);
                        } else if ashita_tool_busy {
                            this.dispatch(EngineAction::CancelToolInstall, cx);
                        } else if ashita_detected {
                            if !ashita_checking && !any_session_busy && !tool_busy {
                                this.dispatch(EngineAction::UpdateAshitaNow, cx);
                            }
                        } else if !tool_busy {
                            this.dispatch(EngineAction::InstallAshitaV4, cx);
                        }
                    }),
                ))
                .child(action_btn("sys-open-ashita", t("Ashita GitHub ↗"), false, theme, |_, _, cx| open_url_in_browser(ASHITA_OFFICIAL_URL, cx))),
        )
        .child(
            vstack(8.0)
                .pt(px(6.0))
                .border_t_1()
                .border_color(theme.hairline)
                .child(render_tool_path_row(
                    "sys-windower-path",
                    t("Windower 4 path"),
                    windower_path_display.as_deref(),
                    snap.settings.windower_path.is_some(),
                    theme,
                    cx.listener(|_, _, _, cx| {
                        spawn_path_picker(true, true, t("Select Windower 4 folder or Hook.dll"), cx, |app, p, cx| {
                            app.dispatch(EngineAction::SetWindowerPath(Some(p.to_string_lossy().into_owned())), cx);
                        });
                    }),
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetWindowerPath(None), cx)),
                ))
                .child(vstack(6.0)
                    .child(bold_txt(11.5, theme.ink2, t("Saved Windower paths")))
                    .when(!snap.settings.windower_paths.is_empty(), |list| {
                        list.children(snap.settings.windower_paths.iter().enumerate().map(|(i, path)| {
                            hbetween(8.0)
                                .id(SharedString::from(format!("sys-windower-saved-path-{i}")))
                                .child(mono_txt(11.0, theme.sub, path.clone()).flex_1().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis())
                                .child(action_btn(
                                    SharedString::from(format!("sys-windower-remove-path-{i}")),
                                    t("Remove"),
                                    false,
                                    theme,
                                    cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::RemoveWindowerPath(i), cx)),
                                ))
                        }))
                    })
                    .child(action_btn(
                        "sys-windower-add-path",
                        t("Add another Windower path…"),
                        false,
                        theme,
                        cx.listener(|_, _, _, cx| {
                            spawn_path_picker(true, true, t("Select Windower 4 folder or Hook.dll"), cx, |app, p, cx| {
                                app.dispatch(EngineAction::AddWindowerPath(p.to_string_lossy().into_owned()), cx);
                            });
                        }),
                    )))
                .child(render_tool_path_row(
                    "sys-ashita-path",
                    t("Ashita v4 path"),
                    ashita_path_display.as_deref(),
                    snap.settings.ashita_path.is_some(),
                    theme,
                    cx.listener(|_, _, _, cx| {
                        spawn_path_picker(true, true, t("Select Ashita v4 folder or Ashita.dll"), cx, |app, p, cx| {
                            app.dispatch(EngineAction::SetAshitaPath(Some(p.to_string_lossy().into_owned())), cx);
                        });
                    }),
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetAshitaPath(None), cx)),
                )),
        )
        .when_some(tool_job, |c, job| {
            let accent = if job.active { theme.ice } else if job.succeeded { theme.ok } else { theme.warn };
            c.child(job_progress_box(job.step.clone(), accent, job.active.then_some(job.percent), Some(redact_sensitive_text(&job.detail, snap)), None, theme))
        })
        .child(hairline(theme))
        .child(
            vstack(8.0)
                .child(
                    hstack(10.0)
                        .flex_wrap()
                        .child({
                            let pol_detected = snap.playonline_import_detected;
                            action_btn(
                                "import-playonline-btn",
                                t(if pol_detected { "Import from PlayOnline" } else { "Import from PlayOnline (login_w.bin)…" }),
                                pol_detected && snap.accounts.is_empty(),
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    if pol_detected {
                                        this.dispatch(EngineAction::ImportFromPlayOnline { path: None, region: None }, cx);
                                    } else {
                                        this.prompt_import_playonline(cx);
                                    }
                                }),
                            )
                        })
                        .when(snap.playonline_import_detected, |r| {
                            r.child(action_btn("import-playonline-browse-btn", t("Browse login_w.bin…"), false, theme, cx.listener(|this, _, _, cx| {
                                this.prompt_import_playonline(cx);
                            })))
                        })
                        .when(snap.forest_detected, |r| {
                            r.child(action_btn("import-forest-btn", t("Import from Forest"), false, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::ImportFromForest, cx);
                            })))
                        }),
                )
                .child(txt(11.5, theme.faint, t("Reads PlayOnline's login_w.bin without modifying it. Enter your Square Enix password in each account after importing."))),
        )
        .child(txt(11.5, theme.faint, t("Official sources: github.com/AshitaXI/Ashita-v4beta & windower.net. Independent third-party tools not affiliated with Crystal Launcher.")))
}

pub(crate) fn render_tool_path_row(
    id_prefix: &'static str,
    label: &'static str,
    resolved: Option<&str>,
    is_custom: bool,
    theme: SkylineTheme,
    on_browse: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_clear: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let path_str = resolved
        .map(str::to_string)
        .unwrap_or_else(|| t("Not detected — click Browse… or Install above").to_string());
    let path_fg = if resolved.is_some() { theme.sub } else { theme.faint };
    let path_el = if is_japanese() && !path_str.is_ascii() && resolved.is_none() {
        txt(11.0, path_fg, path_str)
    } else {
        mono_txt(11.0, path_fg, path_str)
    };
    hbetween(10.0)
        .child(
            vstack(1.5)
                .flex_1()
                .min_w_0()
                .child(bold_txt(12.0, theme.ink2, t(label)))
                .child(path_el.overflow_hidden().whitespace_nowrap().text_ellipsis()),
        )
        .child(
            hstack(6.0)
                .flex_shrink_0()
                .child(action_btn(SharedString::from(format!("{id_prefix}-browse")), t("Browse…"), false, theme, on_browse))
                .when(is_custom, |row| {
                    row.child(action_btn(SharedString::from(format!("{id_prefix}-auto")), t("Auto"), false, theme, on_clear))
                }),
        )
}

pub(crate) fn component_card(
    component: PrereqComponent,
    comp: &ComponentHealth,
    confirm_open: bool,
    job: Option<&PrereqJobProgress>,
    any_job_active: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let accent = if comp.installed { theme.ok } else { theme.warn };
    let is_job_active = job.is_some_and(|j| j.active);
    let (comp_slug, short_action) = match component {
        PrereqComponent::DirectPlay => ("directplay", t("Enable")),
        PrereqComponent::DirectX9 => ("directx9", t("Install")),
        PrereqComponent::VcRedistX86 => ("vcredist", t("Install")),
    };
    let plan = prereq_plan(component);

    card(16.0, 12.0, theme)
        .border_color(if confirm_open { theme.ice.opacity(0.45) } else { theme.hairline })
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(14.0))
                .child(
                    div()
                        .w(px(36.0))
                        .h(px(36.0))
                        .flex_shrink_0()
                        .rounded(px(18.0))
                        .border_1()
                        .border_color(accent.opacity(0.45))
                        .bg(accent.opacity(0.12))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(if comp.installed { "icons/check.svg" } else { "icons/alert.svg" }, 15.0, 15.0, accent)),
                )
                .child(
                    vstack(4.0)
                        .flex_1()
                        .min_w_0()
                        .child(hstack(10.0).child(bold_txt(14.0, theme.ink, status::prereq_title(component))).child(pill_badge(t(if comp.installed { "Installed" } else { "Missing" }), accent, !is_japanese())))
                        .child(txt(12.0, theme.sub, comp.detail.clone())),
                )
                .when(!comp.installed && !is_job_active, |r| {
                    r.child(
                        hstack(8.0)
                            .when(component == PrereqComponent::DirectPlay, |b| {
                                b.child(action_btn("prereq-directplay-winfeatures", t("Windows Features…"), false, theme, cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::OpenWindowsFeatures, cx);
                                })))
                            })
                            .child(action_btn(
                                SharedString::from(format!("prereq-open-{comp_slug}")),
                                if confirm_open { t("Hide steps") } else { short_action },
                                !confirm_open && !any_job_active,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    if !any_job_active {
                                        this.prereq_confirm = (this.prereq_confirm != Some(component)).then_some(component);
                                        cx.notify();
                                    }
                                }),
                            )),
                    )
                }),
        )
        .when(confirm_open && !is_job_active, |c| {
            c.child(
                vstack(8.0)
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(theme.ice.opacity(0.35))
                    .bg(theme.field)
                    .child(bold_txt(12.5, theme.ink, fmt::before_running_plan(plan.title)))
                    .children(plan.steps.iter().map(|step| txt(12.0, theme.ink2, format!("• {}", t(step)))))
                    .when_some(plan.download_note, |b, note| b.child(txt(11.5, theme.sub, fmt::download_note_line(note))))
                    .child(mono_txt(11.0, theme.ink2, plan.command_preview).px(px(10.0)).py(px(6.0)).rounded(px(6.0)).border_1().border_color(theme.hairline).bg(theme.bg))
                    .child(
                        hstack(8.0)
                            .pt(px(2.0))
                            .justify_end()
                            .child(action_btn(SharedString::from(format!("prereq-cancel-plan-{comp_slug}")), t("Cancel"), false, theme, cx.listener(|this, _, _, cx| {
                                this.prereq_confirm = None;
                                cx.notify();
                            })))
                            .child(action_btn(SharedString::from(format!("prereq-confirm-{comp_slug}")), status::prereq_action_label(component), true, theme, cx.listener(move |this, _, _, cx| {
                                this.prereq_confirm = None;
                                this.dispatch(EngineAction::InstallPrereq(component), cx);
                            }))),
                    ),
            )
        })
        .when_some(job, |c, j| {
            let j_accent = if j.active { theme.ice } else if j.error.is_some() || j.restart_required { theme.warn } else { theme.ok };
            let body_msg = j.error.as_deref().unwrap_or(j.detail.as_str()).to_string();
            let cancel = j.active.then(|| {
                action_btn(SharedString::from(format!("prereq-cancel-job-{comp_slug}")), t("Cancel"), false, theme, cx.listener(|this, _, _, cx| {
                    this.dispatch(EngineAction::CancelPrereqJob, cx);
                }))
            });
            c.child(job_progress_box(j.stage.clone(), j_accent, j.active.then_some(j.percent), Some(body_msg), cancel, theme))
        })
}

fn status_badge(name: &'static str, ok: bool, theme: SkylineTheme) -> Div {
    let accent = if ok { theme.ok } else { theme.faint };
    bold_txt(12.0, accent, fmt::tool_found_badge(name, ok))
        .px(px(10.0))
        .py(px(4.0))
        .rounded(px(6.0))
        .bg(if ok { theme.ok.opacity(0.14) } else { theme.field })
        .border_1()
        .border_color(if ok { theme.ok.opacity(0.35) } else { theme.hairline })
}

struct HookStripProps<'a> {
    id_prefix: &'static str,
    label: &'static str,
    state: &'a HookUpdateState,
    any_session_busy: bool,
    tool_busy: bool,
}

fn render_hook_update_strip(
    props: HookStripProps<'_>,
    snap: &AppSnapshot,
    theme: SkylineTheme,
    on_action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let HookStripProps { id_prefix, label, state, any_session_busy, tool_busy } = props;
    let (pill_text, pill_color, detail_text, progress_pct, btn_label, btn_accent, show_btn) = match state {
        HookUpdateState::NotInstalled => (
            t("Not checked").to_string(),
            theme.faint,
            t("Detected on disk · click Check updates to verify latest release.").to_string(),
            None,
            "",
            false,
            false,
        ),
        HookUpdateState::Checking => (
            t("Checking…").to_string(),
            theme.ice,
            t("Querying official release manifest…").to_string(),
            None,
            "",
            false,
            false,
        ),
        HookUpdateState::UpToDate { version_label } => (
            t("Up to date").to_string(),
            theme.ok,
            redact_sensitive_text(version_label, snap),
            None,
            "",
            false,
            false,
        ),
        HookUpdateState::Available { summary, badge } => {
            let clean_summary = redact_sensitive_text(summary, snap);
            let raw_badge = redact_sensitive_text(badge, snap);
            let clean_badge = if raw_badge == "Update available" {
                t("Update available").to_string()
            } else {
                raw_badge
            };
            let detail = if any_session_busy || tool_busy {
                fmt::hook_strip_busy_detail(&clean_summary, any_session_busy)
            } else {
                clean_summary
            };
            (clean_badge, theme.ice, detail, None, t("Update now"), true, !any_session_busy && !tool_busy)
        }
        HookUpdateState::Updating { percent, step } => {
            (format!("{percent}%"), theme.ice, redact_sensitive_text(step, snap), Some(*percent), t("Cancel"), false, true)
        }
        HookUpdateState::Error(err) => {
            (t("Check note").to_string(), theme.warn, redact_sensitive_text(err, snap), None, t("Retry"), false, true)
        }
    };

    vstack(6.0)
        .p(px(10.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if state.is_available() || progress_pct.is_some() { theme.ice.opacity(0.4) } else { theme.hairline })
        .bg(theme.field)
        .child(
            hbetween(10.0)
                .child(
                    vstack(2.0)
                        .flex_1()
                        .min_w_0()
                        .child(hstack(8.0).child(bold_txt(12.5, theme.ink, label)).child(pill_badge(pill_text, pill_color, !is_japanese())))
                        .child(txt(11.5, theme.sub, detail_text)),
                )
                .when(show_btn, |row| {
                    row.child(action_btn(SharedString::from(format!("{id_prefix}-btn")), btn_label, btn_accent, theme, on_action).flex_shrink_0().whitespace_nowrap())
                }),
        )
        .when_some(progress_pct, |box_el, pct| box_el.child(progress_bar(pct, 4.0, theme.ice, theme.line)))
}
