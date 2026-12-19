use super::{dropdown_list_box, dropdown_setting_row, toggle_dd, SettingsDropdown};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, hbetween, hstack, inline_confirm_bar, job_progress_box,
    menu_check_item, pill_badge, redact_sensitive_text, redact_user_path, spawn_path_picker,
    toggle_switch, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp};
use crystal_core::locale::fmt;
use crystal_core::{
    t, AppSnapshot, EngineAction, Installation, XIrisUpdateState, RESHADE_OFFICIAL_URL,
    XIRIS_OFFICIAL_URL,
};
use crystal_ipc::GraphicsWrapper;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Renders the Graphics Wrapper & Shaders card (DXVK / dgVoodoo2 / ReShade / XIris),
/// explicitly badged with installation scope and account count.
pub(super) fn render_wrapper_card(
    snap: &AppSnapshot,
    inst: &Installation,
    open_dd: Option<SettingsDropdown>,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let inst_id = inst.id.clone();
    let shared_count = snap
        .accounts
        .iter()
        .filter(|a| a.install_id == inst.id)
        .count();
    let shared_badge = if shared_count == 1 {
        format!("Shared by installation: {} (1 account)", inst.name)
    } else {
        format!(
            "Shared by installation: {} ({shared_count} accounts)",
            inst.name
        )
    };

    #[cfg(target_os = "windows")]
    let (wrappers, wrapper_desc, default_wrapper_label) = (
        [
            (
                GraphicsWrapper::DgVoodoo2,
                t("dgVoodoo2 (DirectX 8 → D3D11 · Recommended)"),
            ),
            (
                GraphicsWrapper::XIris,
                t("XIris (DirectX 8 → D3D12 · Experimental)"),
            ),
            (GraphicsWrapper::Native, t("Native DirectX 8")),
        ],
        t("Translates DirectX 8 via dgVoodoo2 (D3D11), XIris (experimental D3D12 engine), or Native DirectX 8."),
        t("Native DirectX 8"),
    );
    #[cfg(not(target_os = "windows"))]
    let (wrappers, wrapper_desc, default_wrapper_label) = (
        [
            (GraphicsWrapper::DxvkD3d8, t("DXVK (DirectX 8 → Vulkan)")),
            (
                GraphicsWrapper::DgVoodoo2,
                t("dgVoodoo2 (DirectX 8 → D3D11)"),
            ),
            (
                GraphicsWrapper::XIris,
                t("XIris (DirectX 8 → D3D12 · Experimental)"),
            ),
            (GraphicsWrapper::Native, t("Native DirectX 8")),
        ],
        t("Draws DirectX 8 through Vulkan (DXVK), Direct3D 11 (dgVoodoo2), or experimental Direct3D 12 (XIris)."),
        t("DXVK"),
    );

    let cur_label = wrappers
        .iter()
        .find(|(w, _)| *w == inst.wrapper)
        .map(|(_, l)| *l)
        .unwrap_or(default_wrapper_label);
    let open = open_dd == Some(SettingsDropdown::Wrapper);

    card(16.0, 12.0, theme)
        .child(
            hbetween(10.0)
                .flex_wrap()
                .child(bold_txt(14.5, theme.ink, t("Graphics wrapper & shaders")))
                .child(
                    pill_badge(shared_badge, theme.ice_hi, false)
                        .bg(theme.badge)
                        .border_1()
                        .border_color(theme.ice.opacity(0.4)),
                ),
        )
        .child(dropdown_setting_row(
            "set-wrap-dd",
            &fmt::graphics_wrapper_for(&inst.name),
            wrapper_desc,
            cur_label,
            open,
            theme,
            cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::Wrapper, cx)),
        ))
        .when(open, |c| {
            c.child(dropdown_list_box(
                wrappers.into_iter().enumerate().map(|(i, (w, label))| {
                    let iid = inst_id.clone();
                    menu_check_item(
                        SharedString::from(format!("set-wrap-{i}")),
                        label,
                        inst.wrapper == w,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.settings_dropdown = None;
                            this.dispatch(
                                EngineAction::SetInstallWrapper {
                                    install_id: iid.clone(),
                                    wrapper: w,
                                },
                                cx,
                            );
                        }),
                    )
                }),
                theme,
            ))
        })
        .when(inst.wrapper == GraphicsWrapper::DgVoodoo2, |el| {
            el.child(render_dgvoodoo_controls(
                snap,
                confirm_remove_wrapper,
                theme,
                cx,
            ))
        })
        .when(inst.wrapper == GraphicsWrapper::XIris, |el| {
            el.child(render_xiris_controls(
                snap,
                confirm_remove_wrapper,
                theme,
                cx,
            ))
        })
}

fn render_dgvoodoo_controls(
    snap: &AppSnapshot,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let dg_job = snap.dg_job.as_ref();
    let dg_busy = dg_job.is_some_and(|j| j.active);
    let reshade_label = snap
        .settings
        .reshade_preset_name
        .clone()
        .or_else(|| snap.reshade_preset_staged.then(|| "CrystalPreset.ini".into()))
        .unwrap_or_else(|| t("No preset staged").into());

    vstack(10.0)
        .pt(px(10.0))
        .border_t_1()
        .border_color(theme.hairline)
        .child(
            hstack(8.0)
                .flex_wrap()
                .child(action_btn(
                    "set-dgvoodoo-install",
                    t(if dg_busy {
                        "Installing dgVoodoo2…"
                    } else if snap.dgvoodoo_installed {
                        "Re-sync dgVoodoo2"
                    } else {
                        "Install dgVoodoo2"
                    }),
                    !snap.dgvoodoo_installed && !dg_busy,
                    theme,
                    cx.listener(move |this, _, _, cx| {
                        if !dg_busy {
                            this.dispatch(EngineAction::InstallDgVoodoo, cx);
                        }
                    }),
                ))
                .when(snap.dgvoodoo_installed && !dg_busy, |r| {
                    r.child(action_btn(
                        "set-dgvoodoo-cpl",
                        t("Open dgVoodooCpl.exe"),
                        false,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::OpenDgVoodooCpl, cx);
                        }),
                    ))
                })
                .child(action_btn(
                    "set-dgvoodoo-conf",
                    t("Import dgVoodoo.conf…"),
                    false,
                    theme,
                    cx.listener(|_, _, _, cx| {
                        spawn_path_picker(true, false, t("Select dgVoodoo.conf"), cx, |app, p, cx| {
                            app.dispatch(EngineAction::SetDgVoodooConfig(Some(p)), cx);
                        });
                    }),
                ))
                .when(snap.dgvoodoo_installed, |r| {
                    let r = r.child(action_btn(
                        "set-dgvoodoo-reset",
                        t("Reset config"),
                        false,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::SetDgVoodooConfig(None), cx);
                        }),
                    ));
                    if confirm_remove_wrapper == Some(GraphicsWrapper::DgVoodoo2) {
                        r.child(inline_confirm_bar(
                            "set-dgvoodoo-remove",
                            "",
                            t("Confirm remove"),
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = None;
                                this.dispatch(EngineAction::RemoveDgVoodoo, cx);
                            }),
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = None;
                                cx.notify();
                            }),
                        ))
                    } else {
                        r.child(action_btn(
                            "set-dgvoodoo-remove",
                            t("Remove"),
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = Some(GraphicsWrapper::DgVoodoo2);
                                cx.notify();
                            }),
                        ))
                    }
                }),
        )
        .when_some(dg_job, |col, job| {
            let accent = if job.error.is_some() { theme.warn } else { theme.ice };
            col.child(job_progress_box(
                job.error.clone().unwrap_or_else(|| job.step.clone()),
                accent,
                job.active.then_some(job.percent),
                None,
                None,
                theme,
            ))
        })
        .child(
            vstack(8.0)
                .pt(px(10.0))
                .border_t_1()
                .border_color(theme.hairline)
                .child(
                    hbetween(12.0)
                        .child(
                            vstack(1.5)
                                .child(bold_txt(13.0, theme.ink, t("ReShade")))
                                .child(txt(11.5, theme.sub, fmt::preset_label(&reshade_label))),
                        )
                        .child(
                            div()
                                .id("set-reshade-toggle")
                                .p(px(3.0))
                                .rounded(px(14.0))
                                .hover(move |s| s.bg(theme.fill2))
                                .active(|s| s.opacity(0.82))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::ToggleReShade, cx);
                                }))
                                .child(toggle_switch(snap.settings.reshade_enabled, theme)),
                        ),
                )
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(action_btn(
                            "set-reshade-preset",
                            t("Choose preset…"),
                            false,
                            theme,
                            cx.listener(|_, _, _, cx| {
                                spawn_path_picker(
                                    true,
                                    false,
                                    t("Select ReShade .ini preset"),
                                    cx,
                                    |app, p, cx| {
                                        app.dispatch(EngineAction::SetReShadePreset(p), cx);
                                    },
                                );
                            }),
                        ))
                        .child(action_btn(
                            "set-reshade-folder",
                            t("Open wrapper folder"),
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::OpenDgVoodooFolder, cx);
                            }),
                        ))
                        .child(action_btn(
                            "set-reshade-site",
                            t("ReShade.me ↗"),
                            false,
                            theme,
                            |_, _, cx| open_url_in_browser(RESHADE_OFFICIAL_URL, cx),
                        )),
                ),
        )
}

fn render_xiris_controls(
    snap: &AppSnapshot,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let xi_job = snap.xiris_job.as_ref();
    let xi_busy = xi_job.is_some_and(|j| j.active);
    let xi_checking = snap.xiris_update == XIrisUpdateState::Checking;
    let installed_ver = snap
        .xiris_version
        .clone()
        .unwrap_or_else(|| t("installed").into());
    let (available_tag, release_notes_url) = match &snap.xiris_update {
        XIrisUpdateState::Available(rel) => (Some(rel.tag.clone()), Some(rel.html_url.clone())),
        _ => (None, None),
    };
    let manual_xiris_dir = snap.manual_xiris_dir.clone();
    let (status_line, status_color) = if !snap.xiris_installed {
        if let Some(ref manual_dir) = manual_xiris_dir {
            let safe_dir = redact_user_path(manual_dir, snap.settings.privacy_mode);
            (fmt::xiris_status_manual_detected(&safe_dir), theme.ice)
        } else {
            (
                t("Not installed · downloads the latest official release from KraturLabs/XIris.")
                    .to_string(),
                theme.sub,
            )
        }
    } else {
        match &snap.xiris_update {
            XIrisUpdateState::Available(rel) => {
                (fmt::xiris_status_available(&installed_ver, &rel.tag), theme.ice)
            }
            XIrisUpdateState::UpToDate { version } => {
                (fmt::xiris_status_up_to_date(version), theme.sub)
            }
            XIrisUpdateState::Checking => (fmt::xiris_status_checking(&installed_ver), theme.sub),
            XIrisUpdateState::Failed(err) => (
                fmt::xiris_status_failed(&installed_ver, &redact_sensitive_text(err, snap)),
                theme.warn,
            ),
            XIrisUpdateState::Idle => (fmt::xiris_status_idle(&installed_ver), theme.sub),
        }
    };
    let primary_label = if xi_busy {
        t("Installing XIris…").to_string()
    } else if let Some(ref tag) = available_tag {
        if snap.xiris_installed {
            fmt::update_to_tag(tag)
        } else {
            fmt::install_xiris_tag(tag)
        }
    } else if snap.xiris_installed {
        t("Re-sync XIris").to_string()
    } else {
        t("Install XIris (latest)").to_string()
    };
    let primary_accent =
        !xi_busy && ((!snap.xiris_installed && manual_xiris_dir.is_none()) || available_tag.is_some());
    let addon_status_text = {
        let mut parts = Vec::new();
        if snap.windower_detected {
            parts.push(t(if snap.xiris_addons.windower_installed {
                "Windower 4: installed (//xiris)"
            } else {
                "Windower 4: not installed"
            }));
        }
        if snap.ashita_detected {
            parts.push(t(if snap.xiris_addons.ashita_installed {
                "Ashita v4: installed (/xiris)"
            } else {
                "Ashita v4: not installed"
            }));
        }
        if parts.is_empty() {
            t("Optional in-game settings panel — configure Windower 4 or Ashita v4 to install.")
                .to_string()
        } else {
            fmt::xiris_addons_joined(&parts.join(" · "))
        }
    };
    let any_addon_installed =
        snap.xiris_addons.windower_installed || snap.xiris_addons.ashita_installed;
    let can_install_addons =
        snap.xiris_installed && (snap.windower_detected || snap.ashita_detected);
    #[cfg(target_os = "windows")]
    let platform_note = t("Experimental Direct3D 12 renderer by KraturLabs (GPL-3.0). Foreground/background FPS caps sync to xiris.ini.");
    #[cfg(not(target_os = "windows"))]
    let platform_note = t("Experimental Direct3D 12 renderer by KraturLabs (GPL-3.0) via VKD3D-Proton. Proton 11+ recommended.");

    vstack(10.0)
        .pt(px(10.0))
        .border_t_1()
        .border_color(theme.hairline)
        .child(
            hbetween(12.0)
                .child(
                    vstack(1.5)
                        .child(bold_txt(13.0, theme.ink, t("XIris by KraturLabs")))
                        .child(txt(11.5, status_color, status_line)),
                )
                .when_some(release_notes_url, |row, url| {
                    row.child(action_btn(
                        "set-xiris-notes",
                        t("Release notes ↗"),
                        false,
                        theme,
                        move |_, _, cx| open_url_in_browser(&url, cx),
                    ))
                }),
        )
        .child(
            hstack(8.0)
                .flex_wrap()
                .when(!snap.xiris_installed && !xi_busy && manual_xiris_dir.is_some(), |r| {
                    r.child(action_btn(
                        "set-xiris-import-detected",
                        t("Import detected XIris"),
                        true,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::ImportManualXIris(None), cx);
                        }),
                    ))
                })
                .child(action_btn(
                    "set-xiris-install",
                    &primary_label,
                    primary_accent,
                    theme,
                    cx.listener(move |this, _, _, cx| {
                        if !xi_busy {
                            this.dispatch(EngineAction::InstallXIris, cx);
                        }
                    }),
                ))
                .when(!snap.xiris_installed && !xi_busy, |r| {
                    r.child(action_btn(
                        "set-xiris-import-folder",
                        t("Import folder…"),
                        false,
                        theme,
                        cx.listener(|_, _, _, cx| {
                            spawn_path_picker(
                                false,
                                true,
                                t("Select existing XIris folder"),
                                cx,
                                |app, p, cx| {
                                    app.dispatch(EngineAction::ImportManualXIris(Some(p)), cx);
                                },
                            );
                        }),
                    ))
                })
                .when(snap.xiris_installed && !xi_busy, |r| {
                    let r = r
                        .child(action_btn(
                            "set-xiris-check",
                            t(if xi_checking { "Checking…" } else { "Check updates" }),
                            false,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                if !xi_checking {
                                    this.dispatch(EngineAction::CheckXIrisUpdate, cx);
                                }
                            }),
                        ))
                        .child(action_btn(
                            "set-xiris-folder",
                            t("Open folder"),
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::OpenXIrisFolder, cx);
                            }),
                        ));
                    if confirm_remove_wrapper == Some(GraphicsWrapper::XIris) {
                        r.child(inline_confirm_bar(
                            "set-xiris-remove",
                            "",
                            t("Confirm remove"),
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = None;
                                this.dispatch(EngineAction::RemoveXIris, cx);
                            }),
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = None;
                                cx.notify();
                            }),
                        ))
                    } else {
                        r.child(action_btn(
                            "set-xiris-remove",
                            t("Remove"),
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.confirm_remove_wrapper = Some(GraphicsWrapper::XIris);
                                cx.notify();
                            }),
                        ))
                    }
                })
                .child(action_btn(
                    "set-xiris-site",
                    t("KraturLabs/XIris ↗"),
                    false,
                    theme,
                    |_, _, cx| open_url_in_browser(XIRIS_OFFICIAL_URL, cx),
                )),
        )
        .when_some(xi_job, |col, job| {
            let accent = if job.error.is_some() { theme.warn } else { theme.ice };
            col.child(job_progress_box(
                job.error.clone().unwrap_or_else(|| job.step.clone()),
                accent,
                job.active.then_some(job.percent),
                None,
                None,
                theme,
            ))
        })
        .child(
            vstack(8.0)
                .pt(px(10.0))
                .border_t_1()
                .border_color(theme.hairline)
                .child(
                    hbetween(12.0)
                        .child(
                            vstack(1.5)
                                .flex_1()
                                .min_w_0()
                                .child(bold_txt(
                                    13.0,
                                    theme.ink,
                                    t("In-game settings addon (/xiris · //xiris)"),
                                ))
                                .child(txt(11.5, theme.sub, addon_status_text)),
                        )
                        .when(can_install_addons, |row| {
                            row.child(action_btn(
                                "set-xiris-addons",
                                t(if any_addon_installed {
                                    "Refresh addon"
                                } else {
                                    "Install addon"
                                }),
                                !any_addon_installed,
                                theme,
                                cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::InstallXIrisAddons, cx);
                                }),
                            ))
                        }),
                )
                .child(txt(11.0, theme.sub, platform_note)),
        )
}
