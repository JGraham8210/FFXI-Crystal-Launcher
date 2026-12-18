use crate::system_tools::{component_card, render_launch_tools_card, render_tool_path_row};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, card, card_heading, hairline, hbetween, hstack, icon,
    left_toggle_row, mono_txt, pane_title, pill_badge, redact_sensitive_text, redact_user_path,
    sanitize_ui_text, spawn_path_picker, text_input_box, txt, vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::fmt;
use crystal_core::{
    is_japanese, phrase, t, AppSnapshot, EngineAction, PrereqComponent, ReleaseUpdateState,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Returns `Some(arguments)` to persist, or `None` to leave existing saved arguments untouched
/// when Privacy Mode is active and the blank replacement draft was not filled in.
pub(crate) fn resolve_companion_arg_commit(privacy_mode: bool, draft: &str) -> Option<String> {
    let trimmed = draft.trim();
    if privacy_mode && (trimmed.is_empty() || trimmed == "••••••••") {
        None
    } else {
        Some(draft.to_string())
    }
}

fn release_update_action_kind(state: &ReleaseUpdateState) -> u8 {
    match state {
        ReleaseUpdateState::Checking => 1,
        ReleaseUpdateState::Available(_) => 2,
        ReleaseUpdateState::Downloaded { .. } => 3,
        ReleaseUpdateState::Applying { .. } => 4,
        ReleaseUpdateState::Downloading { .. } => 5,
        ReleaseUpdateState::Idle
        | ReleaseUpdateState::Unpublished
        | ReleaseUpdateState::UpToDate
        | ReleaseUpdateState::Failed(_) => 0,
    }
}

fn release_update_check_btn_label(action_kind: u8) -> &'static str {
    match action_kind {
        1 => "Checking…",
        4 => "Applying…",
        5 => "Downloading…",
        _ => "Check for updates",
    }
}

pub fn render_system_pane(
    snap: &AppSnapshot,
    prereq_confirm: Option<PrereqComponent>,
    companion_arg_edit: Option<&(std::path::PathBuf, String)>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let health = &snap.system_health;
    let prereq_job = snap.prereq_job.as_ref();
    let any_prereq_active = prereq_job.is_some_and(|j| j.active);
    let privacy_mode = snap.settings.privacy_mode;
    let primary_inst = snap
        .accounts
        .get(snap.selected_account)
        .and_then(|a| snap.installations.iter().find(|i| i.id == a.install_id))
        .or_else(|| snap.installations.iter().find(|i| !i.patch_locked))
        .or_else(|| snap.installations.first());
    let ffxi_dir_display = primary_inst
        .map(|i| redact_user_path(&i.ffxi_dir, privacy_mode))
        .filter(|s| !s.trim().is_empty());
    let action_kind = release_update_action_kind(&snap.release_update);
    let status_text = match &snap.release_update {
        ReleaseUpdateState::Idle => fmt::sys_release_idle(env!("CARGO_PKG_VERSION")),
        ReleaseUpdateState::Checking => t("Checking for updates…").into(),
        ReleaseUpdateState::Unpublished => fmt::sys_release_unpublished(env!("CARGO_PKG_VERSION")),
        ReleaseUpdateState::UpToDate => fmt::sys_release_up_to_date(env!("CARGO_PKG_VERSION")),
        ReleaseUpdateState::Available(rel) => {
            fmt::sys_release_ready_download(&rel.version, &rel.filename)
        }
        ReleaseUpdateState::Downloading { version } => fmt::sys_release_downloading(version),
        ReleaseUpdateState::Downloaded { version, path, .. } => fmt::sys_release_ready_install(
            version,
            &redact_user_path(&path.to_string_lossy(), privacy_mode),
        ),
        ReleaseUpdateState::Applying { version } => fmt::sys_release_applying(version),
        ReleaseUpdateState::Failed(err) => {
            fmt::sys_release_failed(&redact_sensitive_text(err, snap))
        }
    };
    let (auto_check, auto_dl) = (
        snap.settings.auto_check_updates,
        snap.settings.auto_install_updates,
    );

    vstack(14.0)
        .child(pane_title(t("System"), theme))
        .child(
            card(16.0, 14.0, theme)
                .child(left_toggle_row("sys-theme", t("Vellum Light Theme"), t("Switch between Obsidian Dark and Vellum Light."), snap.settings.light_theme, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleTheme, cx))))
                .child(left_toggle_row("sys-lookbar", t("Item and wiki search"), t("Show the BG Wiki / FFXIAH quick lookup bar on Home."), snap.settings.show_lookbar, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleShowLookbar, cx))))
                .child(left_toggle_row("sys-controller-nav", t("Controller UI navigation"), t("Use LB/RB, D-Pad, A and X to browse and launch when Crystal is focused."), snap.settings.controller_navigation, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleControllerNavigation, cx))))
                .when(cfg!(windows), |c| {
                    c.child(left_toggle_row("sys-start-win", t("Start with Windows"), t("Launch Crystal automatically when signing in to Windows."), snap.settings.start_with_windows, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleStartWithWindows, cx))))
                        .child(left_toggle_row("sys-close-tray", t("Minimize to system tray on close"), t("Keep Crystal running quietly in the taskbar tray when clicking X."), snap.settings.close_to_tray, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleCloseToTray, cx))))
                }),
        )
        .child(
            card(16.0, 12.0, theme)
                .child(left_toggle_row("sys-launch-companions", t("Launch companion programs with FFXI"), t("Start helper tools automatically when launching an account (skips duplicates)."), snap.settings.launch_companions, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleLaunchCompanions, cx))))
                .children(snap.settings.companion_programs.iter().enumerate().map(|(i, prog)| {
                    let (p_toggle, p_remove, p_edit, p_clear) = (prog.path.clone(), prog.path.clone(), prog.path.clone(), prog.path.clone());
                    let saved_args = prog.arguments.clone();
                    let has_saved_args = !saved_args.trim().is_empty();
                    let is_editing = companion_arg_edit.is_some_and(|(p, _)| p == &prog.path);
                    let display_args = if is_editing {
                        companion_arg_edit.map(|(_, s)| s.as_str()).unwrap_or("")
                    } else if privacy_mode {
                        if has_saved_args { "••••••••" } else { "" }
                    } else {
                        prog.arguments.as_str()
                    };
                    let args_placeholder = if privacy_mode && has_saved_args {
                        t("•••••••• (enter new flags)")
                    } else {
                        t("Optional flags, e.g. --minimized")
                    };
                    let use_mono_args = !is_japanese() || is_editing || !display_args.is_empty();
                    let label = prog
                        .path
                        .file_name()
                        .map(|n| sanitize_ui_text(&n.to_string_lossy(), 128, false))
                        .unwrap_or_else(|| {
                            redact_user_path(&prog.path.to_string_lossy(), privacy_mode)
                        });
                    vstack(8.0)
                        .pt(px(10.0))
                        .border_t_1()
                        .border_color(theme.hairline)
                        .child(
                            hbetween(10.0)
                                .child(
                                    vstack(1.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(txt(13.0, if prog.enabled { theme.ink } else { theme.sub }, label).font_weight(FontWeight::MEDIUM).overflow_hidden())
                                        .child(mono_txt(11.0, theme.faint, redact_user_path(&prog.path.to_string_lossy(), privacy_mode)).overflow_hidden()),
                                )
                                .child(
                                    hstack(6.0)
                                        .child(action_btn(SharedString::from(format!("comp-toggle-{i}")), t(if prog.enabled { "Enabled" } else { "Paused" }), prog.enabled, theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::ToggleCompanionProgram(p_toggle.clone()), cx);
                                        })))
                                        .child(action_btn(SharedString::from(format!("comp-remove-{i}")), t("Remove"), false, theme, cx.listener(move |this, _, _, cx| {
                                            if this.companion_arg_edit.as_ref().is_some_and(|(p, _)| p == &p_remove) {
                                                this.companion_arg_edit = None;
                                            }
                                            this.dispatch(EngineAction::RemoveCompanionProgram(p_remove.clone()), cx);
                                        }))),
                                ),
                        )
                        .child(
                            hstack(8.0)
                                .child(txt(11.5, theme.sub, t("Arguments")))
                                .child(
                                    text_input_box(
                                        SharedString::from(format!("comp-args-{i}")),
                                        TextInput {
                                            placeholder: args_placeholder,
                                            value: display_args,
                                            secret: privacy_mode,
                                            focused: is_editing,
                                            height: 30.0,
                                        },
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            if this
                                                .companion_arg_edit
                                                .as_ref()
                                                .is_some_and(|(p, _)| p == &p_edit)
                                            {
                                                return;
                                            }
                                            this.clear_transient_inputs();
                                            let init_args = if privacy_mode {
                                                String::new()
                                            } else {
                                                saved_args.clone()
                                            };
                                            this.companion_arg_edit =
                                                Some((p_edit.clone(), init_args));
                                            cx.notify();
                                        }),
                                    )
                                    .flex_1()
                                    .min_w_0()
                                    .when(use_mono_args, |el| el.font_family(SkylineTheme::FONT_MONO)),
                                )
                                .when(is_editing, |row| {
                                    row.child(action_btn(SharedString::from(format!("comp-args-save-{i}")), t("Save"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.commit_companion_arg_edit(cx);
                                    })))
                                    .when(privacy_mode && has_saved_args, |r| {
                                        r.child(action_btn(SharedString::from(format!("comp-args-clear-{i}")), t("Clear"), false, theme, cx.listener(move |this, _, _, cx| {
                                            this.companion_arg_edit = None;
                                            this.dispatch(EngineAction::SaveCompanionArguments { path: p_clear.clone(), arguments: String::new() }, cx);
                                        })))
                                    })
                                    .child(action_btn(SharedString::from(format!("comp-args-cancel-{i}")), t("Cancel"), false, theme, cx.listener(|this, _, _, cx| {
                                        this.companion_arg_edit = None;
                                        cx.notify();
                                    })))
                                }),
                        )
                }))
                .child(hstack(0.0).child(action_btn("sys-add-companion", t("Add companion program…"), false, theme, cx.listener(|_, _, _, cx| {
                    spawn_path_picker(true, false, t("Select companion program"), cx, |app, p, cx| {
                        app.dispatch(EngineAction::AddCompanionProgram(p), cx);
                    });
                })))),
        )
        .child(
            card(16.0, 14.0, theme)
                .child(left_toggle_row("sys-close-instant", t("Close games instantly"), t("Ends the game at once, like Windower's terminate."), snap.settings.close_games_instantly, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleCloseGamesInstantly, cx))))
                .child(left_toggle_row(
                    "sys-hotkeys",
                    t("Global multibox hotkeys"),
                    if cfg!(target_os = "windows") {
                        t("Global keyboard shortcuts for switching windows and Eco mode.")
                    } else {
                        t("Global controller shortcuts for switching windows and Eco mode.")
                    },
                    snap.settings.global_hotkeys,
                    theme,
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleGlobalHotkeys, cx)),
                )),
        )
        .child(
            card(16.0, 12.0, theme)
                .child(
                    hbetween(12.0)
                        .child(card_heading(t("Game installation"), t("Point Crystal at an existing FINAL FANTASY XI or PlayOnline folder, or re-scan automatically."), theme))
                        .child(action_btn("sys-rescan-game-dir", t("Re-scan"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)))),
                )
                .child(render_tool_path_row(
                    "sys-ffxi-game-dir",
                    t("FINAL FANTASY XI folder"),
                    ffxi_dir_display.as_deref(),
                    false,
                    theme,
                    cx.listener(|_, _, _, cx| {
                        spawn_path_picker(false, true, t("Select FINAL FANTASY XI or PlayOnline folder"), cx, |app, p, cx| {
                            app.dispatch(EngineAction::SetCustomGameDir(p), cx);
                        });
                    }),
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)),
                )),
        )
        .child(
            card(16.0, 14.0, theme)
                .child(card_heading(t("Fast launch & PlayOnline session"), t("Pre-load game files or keep PlayOnline signed in for faster launches."), theme))
                .child(left_toggle_row("sys-warm-standby", t("Warm standby"), t("Pre-loads PlayOnline and game files in the background."), snap.settings.warm_standby, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleWarmStandby, cx))))
                .child(left_toggle_row("sys-pre-sign-in", t("Pre-sign in to PlayOnline"), t("Default for retail accounts — override per account in each account's settings (turn off for shared accounts)."), snap.settings.pre_sign_in, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::TogglePreSignIn, cx))))
                .when(snap.settings.pre_sign_in, |c| {
                    let overridden_off: Vec<String> = snap
                        .accounts
                        .iter()
                        .filter(|a| !a.is_private && !a.pol_id.trim().is_empty() && a.pre_sign_in == Some(false))
                        .map(|a| a.display_name.clone())
                        .collect();
                    c.when(!overridden_off.is_empty(), |card_el| {
                        let names = overridden_off.join(", ");
                        card_el.child(
                            alert_banner(theme.warn, "icons/alert.svg", fmt::presign_overridden_off(&names))
                                .child(
                                    action_btn("sys-presign-enable-all", t("Enable for all"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ClearPreSignInOverrides, cx);
                                    }))
                                    .flex_shrink_0()
                                    .whitespace_nowrap(),
                                ),
                        )
                    })
                })
                .child(left_toggle_row("sys-keep-signed-in", t("Keep signed in after closing FFXI"), t("Stays signed into PlayOnline after a clean game exit so relaunching is instant."), snap.settings.keep_signed_in, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleKeepSignedIn, cx)))),
        )
        .child(render_launch_tools_card(snap, theme, cx))
        .when(cfg!(target_os = "windows"), |el| {
            el.child(
                hbetween(12.0)
                    .pt(px(4.0))
                    .child(bold_txt(13.0, theme.sub, t("Windows components")))
                    .child(action_btn("sys-recheck-health", t("Re-check"), false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::RecheckSystemHealth, cx);
                    }))),
            )
            .children(
                [
                    (PrereqComponent::DirectPlay, &health.directplay),
                    (PrereqComponent::DirectX9, &health.directx9),
                    (PrereqComponent::VcRedistX86, &health.vcredist_x86),
                ]
                .into_iter()
                .map(|(comp, h)| {
                    component_card(comp, h, prereq_confirm == Some(comp), prereq_job.filter(|j| j.component == comp), any_prereq_active, theme, cx)
                }),
            )
        })
        .when(cfg!(not(target_os = "windows")), |el| {
            let prefix_raw = primary_inst
                .and_then(|i| i.wine_prefix.as_deref())
                .map(str::to_string)
                .or_else(|| snap.installer_status.linux_prefix.as_ref().map(|p| p.to_string_lossy().into_owned()));
            let prefix_display = prefix_raw.as_deref().map(|p| redact_user_path(p, privacy_mode));
            let has_custom_prefix = snap.settings.install_prefix_dir.is_some();
            let proton_display = primary_inst
                .and_then(|i| i.proton_path.as_deref())
                .map(|p| redact_user_path(p, privacy_mode))
                .unwrap_or_else(|| t("Auto-detected (Proton-GE / Valve Proton / system Wine)").into());
            let has_custom_proton = primary_inst.and_then(|i| i.proton_path.as_ref()).is_some();
            let (inst_id_browse, inst_id_clear) = (primary_inst.map(|i| i.id.clone()), primary_inst.map(|i| i.id.clone()));
            let comp_note = match snap.linux_compositor {
                Some(comp) => fmt::linux_session_runtime_note(comp.label(), if comp.is_wayland() { "Wayland" } else { "X11" }),
                None => t("Wine and Proton prefix and runner settings.").into(),
            };
            el.child(
                card(16.0, 12.0, theme)
                    .child(
                        hbetween(12.0)
                            .child(card_heading(t("Linux Wine / Proton runtime"), comp_note, theme))
                            .child(action_btn("sys-recheck-linux-runtime", t("Re-check"), false, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::DiscoverInstalls, cx);
                            }))),
                    )
                    .child(render_tool_path_row(
                        "sys-linux-prefix",
                        t("Wine / Proton prefix"),
                        prefix_display.as_deref(),
                        has_custom_prefix,
                        theme,
                        cx.listener(|_, _, _, cx| {
                            spawn_path_picker(false, true, t("Select Wine or Proton prefix folder"), cx, |app, p, cx| {
                                app.dispatch(EngineAction::SetInstallPrefixDir(Some(p.to_string_lossy().into_owned())), cx);
                            });
                        }),
                        cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetInstallPrefixDir(None), cx)),
                    ))
                    .when(primary_inst.is_some(), |c| {
                        c.child(render_tool_path_row(
                            "sys-linux-proton",
                            t("Proton / Wine runner"),
                            Some(proton_display.as_str()),
                            has_custom_proton,
                            theme,
                            cx.listener(move |_, _, _, cx| {
                                if let Some(iid) = inst_id_browse.clone() {
                                    spawn_path_picker(true, true, t("Select Proton directory or wine executable"), cx, move |app, p, cx| {
                                        app.dispatch(EngineAction::SetInstallProtonPath { install_id: iid.clone(), path: Some(p.to_string_lossy().into_owned()) }, cx);
                                    });
                                }
                            }),
                            cx.listener(move |this, _, _, cx| {
                                if let Some(iid) = inst_id_clear.clone() {
                                    this.dispatch(EngineAction::SetInstallProtonPath { install_id: iid, path: None }, cx);
                                }
                            }),
                        ))
                    }),
            )
        })
        .when_some(snap.game_compat.as_ref().cloned(), |el, rep| {
            let ok = rep.all_ok();
            let badge_col = if ok { theme.ok } else { theme.warn };
            let checks = [
                ("polcore.dll".to_string(), rep.polcore_ok),
                ("FFXiMain".to_string(), rep.ffximain_ok),
                (phrase("D3D8 Eco", "D3D8 省電力").to_string(), rep.d3d8_eco_ok),
                (fmt::auto_login_count(rep.menus_found), rep.auto_login_ok),
            ];
            let checked_lbl = fmt::checked_at(&rep.checked_at);
            el.child(
                card(16.0, 10.0, theme)
                    .child(
                        hbetween(12.0)
                            .child(
                                hstack(10.0)
                                    .child(bold_txt(14.0, theme.ink, t("Game compatibility")))
                                    .child(txt(12.0, theme.sub, rep.install_name))
                                    .child(pill_badge(t(if ok { "Ready" } else { "Check" }), badge_col, false).rounded(px(999.0)).border_1().border_color(badge_col.opacity(0.45))),
                            )
                            .child(if is_japanese() { txt(11.0, theme.faint, checked_lbl) } else { mono_txt(11.0, theme.faint, checked_lbl) }),
                    )
                    .child(
                        hstack(14.0).flex_wrap().children(checks.into_iter().map(|(text, passed)| {
                            let col = if passed { theme.ok } else { theme.warn };
                            let fg = if passed { theme.ink2 } else { theme.warn };
                            let txt_el = if is_japanese() && !text.is_ascii() { txt(11.5, fg, text) } else { mono_txt(11.5, fg, text) };
                            hstack(5.0)
                                .child(icon(if passed { "icons/check.svg" } else { "icons/alert.svg" }, 12.0, 12.0, col))
                                .child(txt_el)
                        })),
                    )
                    .child(txt(12.0, theme.sub, redact_sensitive_text(&rep.detail, snap))),
            )
        })
        .child(
            card(16.0, 14.0, theme)
                .child(
                    hbetween(16.0)
                        .child(card_heading(t("Crystal Launcher updates"), status_text, theme))
                        .child(
                            hstack(8.0)
                                .when_some(snap.vault_error.as_ref(), |r, _| {
                                    r.child(action_btn("sys-unlock-vault", t("Unlock keyring"), false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::UnlockVault, cx);
                                    })))
                                })
                                .when(action_kind == 2, |r| {
                                    r.child(action_btn("sys-dl-release", t("Download update"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::DownloadLauncherUpdate, cx);
                                    })))
                                })
                                .when(action_kind == 3, |r| {
                                    r.child(action_btn("sys-apply-release", t("Install & Restart"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ApplyLauncherUpdate, cx);
                                    })))
                                    .child(action_btn("sys-open-updates", t("Updates folder"), false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::OpenUpdatesFolder, cx);
                                    })))
                                })
                                .child(action_btn(
                                    "sys-check-release",
                                    t(release_update_check_btn_label(action_kind)),
                                    false,
                                    theme,
                                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CheckLauncherUpdate, cx)),
                                )),
                        ),
                )
                .child(hairline(theme))
                .child(left_toggle_row("sys-auto-check-updates", t("Check for updates on startup"), t("Check for updates when Crystal opens."), auto_check, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetAutoCheckUpdates(!auto_check), cx);
                })))
                .child(left_toggle_row("sys-auto-dl-updates", t("Download updates automatically"), t("Download updates in the background without interrupting active games."), auto_dl, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetAutoInstallUpdates(!auto_dl), cx);
                }))),
        )
        .child(
            card(16.0, 0.0, theme)
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .child(card_heading(t("Logs"), t("Launch history and troubleshooting logs. Exports automatically remove account names and IDs."), theme))
                .child(
                    hstack(8.0)
                        .child(action_btn("sys-open-logs", t("Open logs folder"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::OpenLogsFolder, cx))))
                        .child(action_btn("sys-export-logs", t("Export logs"), false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ExportLogs, cx)))),
                ),
        )
        .child(
            vstack(3.0)
                .pt(px(6.0))
                .pb(px(16.0))
                .child(bold_txt(13.5, theme.ink, "Crystal Launcher"))
                .child(txt(12.0, theme.faint, fmt::about_version_line(env!("CARGO_PKG_VERSION"))))
                .child(txt(11.5, theme.faint, t("Independent launcher. Not affiliated with or endorsed by Square Enix."))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn companion_arg_commit_preserves_existing_args_in_privacy_mode() {
        assert_eq!(resolve_companion_arg_commit(true, ""), None);
        assert_eq!(resolve_companion_arg_commit(true, "   "), None);
        assert_eq!(resolve_companion_arg_commit(true, "••••••••"), None);
        assert_eq!(
            resolve_companion_arg_commit(true, "--minimized"),
            Some("--minimized".to_string())
        );
        // Outside privacy mode, saving an empty string explicitly clears arguments.
        assert_eq!(resolve_companion_arg_commit(false, ""), Some(String::new()));
        assert_eq!(
            resolve_companion_arg_commit(false, "--tray"),
            Some("--tray".to_string())
        );
    }

    #[core::prelude::v1::test]
    fn release_update_downloading_has_distinct_button_label() {
        let checking = release_update_action_kind(&ReleaseUpdateState::Checking);
        let downloading = release_update_action_kind(&ReleaseUpdateState::Downloading {
            version: "1.3.0".into(),
        });
        let applying = release_update_action_kind(&ReleaseUpdateState::Applying {
            version: "1.3.0".into(),
        });
        let idle = release_update_action_kind(&ReleaseUpdateState::Idle);
        assert_ne!(checking, downloading);
        assert_eq!(release_update_check_btn_label(checking), "Checking…");
        assert_eq!(release_update_check_btn_label(downloading), "Downloading…");
        assert_eq!(release_update_check_btn_label(applying), "Applying…");
        assert_eq!(release_update_check_btn_label(idle), "Check for updates");
    }
}
