use super::{
    dropdown_list_box, dropdown_setting_row, dword_dropdown, dword_left_toggle,
    empty_account_settings_card, render_settings_for_bar, stepped_slider, toggle_dd,
    DwordDropdown, DwordToggle, SettingsDropdown,
};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, asset_pool_badge, bold_txt, card, card_heading, hairline, hbetween, hstack,
    inline_confirm_bar, job_progress_box, left_toggle_row, menu_check_item, mono_txt, pane_title,
    pill_badge, redact_sensitive_text, redact_user_path, seg_options, spawn_path_picker,
    toggle_switch, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    is_japanese, t, AppSnapshot, EngineAction, XIrisUpdateState, RESHADE_OFFICIAL_URL,
    XIRIS_OFFICIAL_URL,
};
use crystal_ipc::{AnisoMode, AssetPoolSize, GraphicsWrapper, NativeFpsMode};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

fn decode_gamma_step(raw_opt: Option<u32>) -> u32 {
    match raw_opt {
        None | Some(0) => 5,
        Some(v) if v <= 10 => v,
        Some(bits) => {
            let f = f32::from_bits(bits);
            if f.is_finite() {
                ((f.clamp(-1.0, 1.0) / 0.2) + 5.0).round().clamp(0.0, 10.0) as u32
            } else {
                5
            }
        }
    }
}

fn encode_gamma_step(step: u32) -> u32 {
    let clamped = step.min(10);
    if clamped == 5 {
        0u32
    } else {
        ((clamped as f32 - 5.0) * 0.2).to_bits()
    }
}

pub(super) fn render_graphics_pane(
    snap: &AppSnapshot,
    open_dd: Option<SettingsDropdown>,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let active_inst = acc
        .and_then(|a| snap.installations.iter().find(|i| i.id == a.install_id))
        .or_else(|| snap.installations.first());

    let res_presets = [
        ("1280 × 720", 1280u32, 720u32),
        ("1280 × 800", 1280, 800),
        ("1600 × 900", 1600, 900),
        ("1920 × 1080", 1920, 1080),
        ("2560 × 1440", 2560, 1440),
        ("3440 × 1440", 3440, 1440),
        ("3840 × 2160", 3840, 2160),
    ];
    let menu_res_presets: [(&str, Option<(u32, u32)>); 4] = [
        (t("Auto (match display)"), None),
        ("1280 × 720", Some((1280, 720))),
        ("1920 × 1080", Some((1920, 1080))),
        ("2560 × 1440", Some((2560, 1440))),
    ];
    let win_modes = [
        (3u32, t("Borderless fullscreen")),
        (2, t("Borderless windowed")),
        (1, t("Windowed")),
        (0, t("Fullscreen")),
    ];
    let bg_presets = [
        (1024u32, "1024 × 1024"),
        (2048, "2048 × 2048"),
        (4096, t("4096 × 4096 · recommended")),
    ];
    let mip_presets = [
        (6u32, t("Level 6 (best)")),
        (5, t("Level 5")),
        (4, t("Level 4")),
        (3, t("Level 3")),
        (2, t("Level 2")),
        (1, t("Level 1")),
        (0, t("Off")),
    ];
    let tex_presets = [(2u32, t("Uncompressed (best)")), (1, t("High")), (0, t("Low"))];
    let map_presets = [(1u32, t("Uncompressed (sharper)")), (0, t("Compressed"))];
    let env_presets = [(0u32, t("Off")), (1, t("Normal")), (2, t("Smooth"))];

    #[cfg(target_os = "windows")]
    let empty_gfx_desc = t("Graphics wrapper (dgVoodoo2 / XIris / Native DirectX 8) and per-account resolution settings appear once an account or installation is configured.");
    #[cfg(not(target_os = "windows"))]
    let empty_gfx_desc = t("Graphics wrapper (DXVK / dgVoodoo2 / XIris) and per-account resolution settings appear once an account or installation is configured.");

    vstack(16.0)
        .child(pane_title(t("Graphics"), theme))
        .when(active_inst.is_none() && acc.is_none(), |el| {
            el.child(empty_account_settings_card(
                t("Add an account or install FINAL FANTASY XI first"),
                empty_gfx_desc,
                theme,
                cx,
            ))
        })
        .when_some(active_inst, |el, inst| {
            let inst_id = inst.id.clone();
            #[cfg(target_os = "windows")]
            let (wrappers, wrapper_desc, default_wrapper_label) = (
                [
                    (GraphicsWrapper::DgVoodoo2, t("dgVoodoo2 (DirectX 8 → D3D11 · Recommended)")),
                    (GraphicsWrapper::XIris, t("XIris (DirectX 8 → D3D12 · Experimental)")),
                    (GraphicsWrapper::Native, t("Native DirectX 8")),
                ],
                t("Translates DirectX 8 via dgVoodoo2 (D3D11), XIris (experimental D3D12 engine), or Native DirectX 8."),
                t("Native DirectX 8"),
            );
            #[cfg(not(target_os = "windows"))]
            let (wrappers, wrapper_desc, default_wrapper_label) = (
                [
                    (GraphicsWrapper::DxvkD3d8, t("DXVK (DirectX 8 → Vulkan)")),
                    (GraphicsWrapper::DgVoodoo2, t("dgVoodoo2 (DirectX 8 → D3D11)")),
                    (GraphicsWrapper::XIris, t("XIris (DirectX 8 → D3D12 · Experimental)")),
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
            el.child(
                card(16.0, 12.0, theme)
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
                                        this.dispatch(EngineAction::SetInstallWrapper { install_id: iid.clone(), wrapper: w }, cx);
                                    }),
                                )
                            }),
                            theme,
                        ))
                    })
                    .when(inst.wrapper == GraphicsWrapper::DgVoodoo2, |el| {
                        let dg_job = snap.dg_job.as_ref();
                        let dg_busy = dg_job.is_some_and(|j| j.active);
                        let reshade_label = snap
                            .settings
                            .reshade_preset_name
                            .clone()
                            .or_else(|| snap.reshade_preset_staged.then(|| "CrystalPreset.ini".into()))
                            .unwrap_or_else(|| t("No preset staged").into());
                        el.child(
                            vstack(10.0)
                                .pt(px(10.0))
                                .border_t_1()
                                .border_color(theme.hairline)
                                .child(
                                    hstack(8.0)
                                        .flex_wrap()
                                        .child(action_btn(
                                            "set-dgvoodoo-install",
                                            t(if dg_busy { "Installing dgVoodoo2…" } else if snap.dgvoodoo_installed { "Re-sync dgVoodoo2" } else { "Install dgVoodoo2" }),
                                            !snap.dgvoodoo_installed && !dg_busy,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                if !dg_busy {
                                                    this.dispatch(EngineAction::InstallDgVoodoo, cx);
                                                }
                                            }),
                                        ))
                                        .when(snap.dgvoodoo_installed && !dg_busy, |r| {
                                            r.child(action_btn("set-dgvoodoo-cpl", t("Open dgVoodooCpl.exe"), false, theme, cx.listener(|this, _, _, cx| {
                                                this.dispatch(EngineAction::OpenDgVoodooCpl, cx);
                                            })))
                                        })
                                        .child(action_btn("set-dgvoodoo-conf", t("Import dgVoodoo.conf…"), false, theme, cx.listener(|_, _, _, cx| {
                                            spawn_path_picker(true, false, t("Select dgVoodoo.conf"), cx, |app, p, cx| {
                                                app.dispatch(EngineAction::SetDgVoodooConfig(Some(p)), cx);
                                            });
                                        })))
                                        .when(snap.dgvoodoo_installed, |r| {
                                            let r = r.child(action_btn("set-dgvoodoo-reset", t("Reset config"), false, theme, cx.listener(|this, _, _, cx| {
                                                this.dispatch(EngineAction::SetDgVoodooConfig(None), cx);
                                            })));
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
                                                r.child(action_btn("set-dgvoodoo-remove", t("Remove"), false, theme, cx.listener(|this, _, _, cx| {
                                                    this.confirm_remove_wrapper = Some(GraphicsWrapper::DgVoodoo2);
                                                    cx.notify();
                                                })))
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
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleReShade, cx)))
                                                        .child(toggle_switch(snap.settings.reshade_enabled, theme)),
                                                ),
                                        )
                                        .child(
                                            hstack(8.0)
                                                .flex_wrap()
                                                .child(action_btn("set-reshade-preset", t("Choose preset…"), false, theme, cx.listener(|_, _, _, cx| {
                                                    spawn_path_picker(true, false, t("Select ReShade .ini preset"), cx, |app, p, cx| {
                                                        app.dispatch(EngineAction::SetReShadePreset(p), cx);
                                                    });
                                                })))
                                                .child(action_btn("set-reshade-folder", t("Open wrapper folder"), false, theme, cx.listener(|this, _, _, cx| {
                                                    this.dispatch(EngineAction::OpenDgVoodooFolder, cx);
                                                })))
                                                .child(action_btn("set-reshade-site", t("ReShade.me ↗"), false, theme, |_, _, cx| {
                                                    open_url_in_browser(RESHADE_OFFICIAL_URL, cx);
                                                })),
                                        ),
                                ),
                        )
                    })
                    .when(inst.wrapper == GraphicsWrapper::XIris, |el| {
                        let xi_job = snap.xiris_job.as_ref();
                        let xi_busy = xi_job.is_some_and(|j| j.active);
                        let xi_checking = snap.xiris_update == XIrisUpdateState::Checking;
                        let installed_ver = snap.xiris_version.clone().unwrap_or_else(|| t("installed").into());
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
                                (t("Not installed · downloads the latest official release from KraturLabs/XIris.").to_string(), theme.sub)
                            }
                        } else {
                            match &snap.xiris_update {
                                XIrisUpdateState::Available(rel) => (fmt::xiris_status_available(&installed_ver, &rel.tag), theme.ice),
                                XIrisUpdateState::UpToDate { version } => (fmt::xiris_status_up_to_date(version), theme.sub),
                                XIrisUpdateState::Checking => (fmt::xiris_status_checking(&installed_ver), theme.sub),
                                XIrisUpdateState::Failed(err) => (fmt::xiris_status_failed(&installed_ver, &redact_sensitive_text(err, snap)), theme.warn),
                                XIrisUpdateState::Idle => (fmt::xiris_status_idle(&installed_ver), theme.sub),
                            }
                        };
                        let primary_label = if xi_busy {
                            t("Installing XIris…").to_string()
                        } else if let Some(ref tag) = available_tag {
                            if snap.xiris_installed { fmt::update_to_tag(tag) } else { fmt::install_xiris_tag(tag) }
                        } else if snap.xiris_installed {
                            t("Re-sync XIris").to_string()
                        } else {
                            t("Install XIris (latest)").to_string()
                        };
                        let primary_accent = !xi_busy
                            && ((!snap.xiris_installed && manual_xiris_dir.is_none()) || available_tag.is_some());
                        let addon_status_text = {
                            let mut parts = Vec::new();
                            if snap.windower_detected {
                                parts.push(t(if snap.xiris_addons.windower_installed { "Windower 4: installed (//xiris)" } else { "Windower 4: not installed" }));
                            }
                            if snap.ashita_detected {
                                parts.push(t(if snap.xiris_addons.ashita_installed { "Ashita v4: installed (/xiris)" } else { "Ashita v4: not installed" }));
                            }
                            if parts.is_empty() {
                                t("Optional in-game settings panel — configure Windower 4 or Ashita v4 to install.").to_string()
                            } else {
                                fmt::xiris_addons_joined(&parts.join(" · "))
                            }
                        };
                        let any_addon_installed = snap.xiris_addons.windower_installed || snap.xiris_addons.ashita_installed;
                        let can_install_addons = snap.xiris_installed && (snap.windower_detected || snap.ashita_detected);
                        #[cfg(target_os = "windows")]
                        let platform_note = t("Experimental Direct3D 12 renderer by KraturLabs (GPL-3.0). Eco frame-skipping is paused while XIris is active.");
                        #[cfg(not(target_os = "windows"))]
                        let platform_note = t("Experimental Direct3D 12 renderer by KraturLabs (GPL-3.0) via VKD3D-Proton. Proton 11+ recommended.");

                        el.child(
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
                                            row.child(action_btn("set-xiris-notes", t("Release notes ↗"), false, theme, move |_, _, cx| {
                                                open_url_in_browser(&url, cx);
                                            }))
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
                                                    this.dispatch(
                                                        EngineAction::ImportManualXIris(None),
                                                        cx,
                                                    );
                                                }),
                                            ))
                                        })
                                        .child(action_btn("set-xiris-install", &primary_label, primary_accent, theme, cx.listener(move |this, _, _, cx| {
                                            if !xi_busy {
                                                this.dispatch(EngineAction::InstallXIris, cx);
                                            }
                                        })))
                                        .when(!snap.xiris_installed && !xi_busy, |r| {
                                            r.child(action_btn("set-xiris-import-folder", t("Import folder…"), false, theme, cx.listener(|_, _, _, cx| {
                                                spawn_path_picker(false, true, t("Select existing XIris folder"), cx, |app, p, cx| {
                                                    app.dispatch(EngineAction::ImportManualXIris(Some(p)), cx);
                                                });
                                            })))
                                        })
                                        .when(snap.xiris_installed && !xi_busy, |r| {
                                            let r = r
                                                .child(action_btn("set-xiris-check", t(if xi_checking { "Checking…" } else { "Check updates" }), false, theme, cx.listener(move |this, _, _, cx| {
                                                    if !xi_checking {
                                                        this.dispatch(EngineAction::CheckXIrisUpdate, cx);
                                                    }
                                                })))
                                                .child(action_btn("set-xiris-folder", t("Open folder"), false, theme, cx.listener(|this, _, _, cx| {
                                                    this.dispatch(EngineAction::OpenXIrisFolder, cx);
                                                })));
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
                                                r.child(action_btn("set-xiris-remove", t("Remove"), false, theme, cx.listener(|this, _, _, cx| {
                                                    this.confirm_remove_wrapper = Some(GraphicsWrapper::XIris);
                                                    cx.notify();
                                                })))
                                            }
                                        })
                                        .child(action_btn("set-xiris-site", t("KraturLabs/XIris ↗"), false, theme, |_, _, cx| {
                                            open_url_in_browser(XIRIS_OFFICIAL_URL, cx);
                                        })),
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
                                                        .child(bold_txt(13.0, theme.ink, t("In-game settings addon (/xiris · //xiris)")))
                                                        .child(txt(11.5, theme.sub, addon_status_text)),
                                                )
                                                .when(can_install_addons, |row| {
                                                    row.child(action_btn("set-xiris-addons", t(if any_addon_installed { "Refresh addon" } else { "Install addon" }), !any_addon_installed, theme, cx.listener(|this, _, _, cx| {
                                                        this.dispatch(EngineAction::InstallXIrisAddons, cx);
                                                    })))
                                                }),
                                        )
                                        .child(txt(11.0, theme.sub, platform_note)),
                                ),
                        )
                    }),
            )
        })
        // Native FFXI internal Class-0 asset memory pool expansion (zero Lua addons required)
        .when(active_inst.is_some() || acc.is_some(), |el| {
            let cur_pool = snap.settings.asset_pool;
            let override_count = snap.accounts.iter().filter(|a| a.asset_pool.is_some_and(|p| p != cur_pool)).count();
            let live_badge: Option<(String, bool)> = snap
                .accounts
                .iter()
                .filter(|a| a.lamp == crystal_core::AccountLamp::Game && a.telemetry.asset_pool_mib > 0)
                .max_by_key(|a| (a.telemetry.asset_pool_verified, a.telemetry.asset_pool_mib))
                .and_then(|a| asset_pool_badge(a, "verified", "fallback"));
            let note = fmt::asset_pool_override_note(override_count);

            el.child(
                card(16.0, 12.0, theme)
                    .child(
                        hbetween(10.0)
                            .child(
                                vstack(2.0)
                                    .flex_1()
                                    .min_w_0()
                                    .child(bold_txt(13.5, theme.ink, t("Asset memory pool")))
                                    .child(txt(
                                        12.0,
                                        theme.sub,
                                        t("Raises FFXI's 192 MiB memory limit to help prevent crashes with HD texture packs and XIris."),
                                    )),
                            )
                            .when_some(live_badge, |row, (label, ok)| {
                                row.child(pill_badge(label, if ok { theme.ok } else { theme.warn }, !is_japanese()))
                            }),
                    )
                    .child(seg_options(
                        "set-asset-pool",
                        34.0,
                        AssetPoolSize::ALL.into_iter().map(|sz| (sz, status::asset_pool_label(sz), cur_pool == sz)),
                        theme,
                        |size, this, cx| this.dispatch(EngineAction::SetAssetPool(size), cx),
                        cx,
                    ))
                    .child(
                        vstack(2.0)
                            .child(txt(11.5, theme.faint, note))
                            .child(txt(
                                11.5,
                                theme.faint,
                                t("Special thanks to KruelFantasy and Whitewing Honeybadger."),
                            )),
                    ),
            )
            .child(
                card(16.0, 14.0, theme)
                    .child(card_heading(
                        t("Engine enhancements"),
                        t("Frame rate, texture filtering, and aspect ratio options."),
                        theme,
                    ))
                    .child(
                        vstack(8.0)
                            .child(
                                vstack(2.0)
                                    .child(txt(13.5, theme.ink, t("Frame rate cap")).font_weight(FontWeight::MEDIUM))
                                    .child(txt(
                                        12.0,
                                        theme.sub,
                                        t("Leave Off if Windower or Ashita controls your FPS. Automatically drops to 30 FPS in cutscenes."),
                                    )),
                            )
                            .child(seg_options(
                                "set-native-fps",
                                34.0,
                                NativeFpsMode::ALL.into_iter().map(|m| (m, status::native_fps_label(m), snap.settings.native_fps == m)),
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
                                    .child(txt(13.5, theme.ink, t("3D anisotropic filtering")).font_weight(FontWeight::MEDIUM))
                                    .child(txt(
                                        12.0,
                                        theme.sub,
                                        t("Sharpens distant 3D textures without blurring 2D text. Skipped when XIris is active."),
                                    )),
                            )
                            .child(seg_options(
                                "set-aniso-mode",
                                34.0,
                                AnisoMode::ALL.into_iter().map(|m| (m, status::aniso_mode_label(m), snap.settings.anisotropic_filtering == m)),
                                theme,
                                |mode, this, cx| this.dispatch(EngineAction::SetAnisoMode(mode), cx),
                                cx,
                            )),
                    )
                    .child(hairline(theme))
                    .child(left_toggle_row(
                        "set-ultrawide-aspect",
                        t("Ultrawide / 16:10 auto-aspect"),
                        t("Fixes stretched visuals on 16:10, 21:9, and 32:9 monitors."),
                        snap.settings.ultrawide_aspect,
                        theme,
                        cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleUltrawideAspect, cx)),
                    )),
            )
        })
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let dw = |k: &str, def: u32| acc.virtual_dwords.get(k).copied().unwrap_or(def);
            let bg_res = dw("0003", 2048);
            let mip = dw("0000", 6);
            let bump = dw("0017", 1) != 0;
            let tex = dw("0018", 2);
            let map_comp = dw("0019", 1);
            let env = dw("0011", 2);
            let gamma_step = decode_gamma_step(acc.virtual_dwords.get("0028").copied());
            let gamma_val = (gamma_step as f32 - 5.0) * 0.2;
            let gfx_stab = dw("0040", 0) != 0;
            let cur_menu_res = match (acc.virtual_dwords.get("0037").copied(), acc.virtual_dwords.get("0038").copied()) {
                (Some(mw), Some(mh)) if mw > 0 && mh > 0 => Some((mw, mh)),
                _ => None,
            };

            let wm_label = win_modes.iter().find(|(m, _)| *m == acc.window_mode).map(|(_, l)| *l).unwrap_or_else(|| t("Borderless fullscreen"));
            let res_label = format!("{} × {}", acc.resolution.0, acc.resolution.1);
            let menu_label = menu_res_presets
                .iter()
                .find(|(_, sz)| *sz == cur_menu_res)
                .map(|(l, _)| l.to_string())
                .unwrap_or_else(|| match cur_menu_res {
                    Some((w, h)) => format!("{w} × {h}"),
                    None => t("Auto (match display)").into(),
                });

            el.child(render_settings_for_bar(snap, acc, open_dd, Some(EngineAction::ResetAccountGraphicsDefaults(idx)), theme, cx))
                .child(
                    card(16.0, 14.0, theme)
                        .child(card_heading(t("Display"), t("The game window and how large the interface is drawn."), theme))
                        .child(dropdown_setting_row("set-dd-wm", t("Window mode"), t("How the game window sits on your desktop."), wm_label, open_dd == Some(SettingsDropdown::WindowMode), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::WindowMode, cx))))
                        .when(open_dd == Some(SettingsDropdown::WindowMode), |c| {
                            c.child(dropdown_list_box(win_modes.into_iter().map(|(mode, label)| {
                                menu_check_item(SharedString::from(format!("set-wm-{mode}")), label, acc.window_mode == mode, theme, cx.listener(move |this, _, _, cx| {
                                    this.settings_dropdown = None;
                                    this.dispatch(EngineAction::SetAccountWindowMode { idx, mode }, cx);
                                }))
                            }), theme))
                        })
                        .child(hairline(theme))
                        .child(dropdown_setting_row("set-dd-res", t("Window resolution"), t("The size the game renders at."), &res_label, open_dd == Some(SettingsDropdown::Resolution), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::Resolution, cx))))
                        .when(open_dd == Some(SettingsDropdown::Resolution), |c| {
                            c.child(dropdown_list_box(res_presets.into_iter().enumerate().map(|(i, (label, width, height))| {
                                menu_check_item(SharedString::from(format!("set-res-{i}")), label, acc.resolution == (width, height), theme, cx.listener(move |this, _, _, cx| {
                                    this.settings_dropdown = None;
                                    this.dispatch(EngineAction::SetAccountResolution { idx, width, height }, cx);
                                }))
                            }), theme))
                        })
                        .child(hairline(theme))
                        .child(dropdown_setting_row("set-dd-mres", t("Menu resolution"), t("The size menus are laid out at (Vanilla & Ashita UI scale)."), &menu_label, open_dd == Some(SettingsDropdown::MenuResolution), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::MenuResolution, cx))))
                        .when(open_dd == Some(SettingsDropdown::MenuResolution), |c| {
                            c.child(dropdown_list_box(menu_res_presets.into_iter().enumerate().map(|(i, (label, size))| {
                                menu_check_item(SharedString::from(format!("set-mres-{i}")), label, cur_menu_res == size, theme, cx.listener(move |this, _, _, cx| {
                                    this.settings_dropdown = None;
                                    this.dispatch(EngineAction::SetAccountMenuResolution { idx, size }, cx);
                                }))
                            }), theme))
                        }),
                )
                .child(
                    card(16.0, 14.0, theme)
                        .child(card_heading(t("Brightness & performance"), t("Picture brightness and options for smoother play."), theme))
                        .child(
                            hbetween(16.0)
                                .child(
                                    vstack(2.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(txt(13.5, theme.ink, t("Gamma")).font_weight(FontWeight::MEDIUM))
                                        .child(txt(12.0, theme.sub, t("Overall brightness. Click the value to reset to +0.00."))),
                                )
                                .child(
                                    hstack(10.0)
                                        .flex_shrink_0()
                                        .child(stepped_slider("gamma-step", 0..=10, gamma_step, 16.0, theme, move |step, this, cx| {
                                            this.dispatch(EngineAction::SetAccountDword { idx, key: "0028".into(), value: encode_gamma_step(step) }, cx);
                                        }, cx))
                                        .child(
                                            mono_txt(12.5, theme.ink, format!("{gamma_val:+.2}"))
                                                .id("gamma-reset-val")
                                                .w(px(44.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .hover(|s| s.text_color(theme.ice))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.dispatch(EngineAction::SetAccountDword { idx, key: "0028".into(), value: 0 }, cx);
                                                })),
                                        ),
                                ),
                        )
                        .child(hairline(theme))
                        .child(dword_left_toggle(DwordToggle { id: "set-gfx-stab", title: t("Graphics stabilization"), desc: t("A compatibility option for drivers that flicker or stutter. Usually off."), idx, key: "0040", on: gfx_stab }, theme, cx))
                        .child(hairline(theme))
                        .child(
                            vstack(2.0)
                                .child(txt(13.5, theme.ink, t("Frame rate")).font_weight(FontWeight::MEDIUM))
                                .child(txt(12.0, theme.sub, t("Set by Engine enhancements above, Windower, Ashita, or per-account Eco mode in Features → Clients."))),
                        ),
                )
                .child(
                    card(16.0, 14.0, theme)
                        .child(card_heading(t("Image quality"), t("Texture and scenery detail. Higher settings use more video memory."), theme))
                        .child(dword_dropdown(DwordDropdown { title: t("Background resolution"), desc: t("Detail of the surrounding scenery. 4096 suits most modern graphics cards."), key: "0003", cur_val: bg_res, options: &bg_presets, dd: SettingsDropdown::BgResolution, open_dd, idx }, theme, cx))
                        .child(hairline(theme))
                        .child(dword_dropdown(DwordDropdown { title: t("Mip mapping"), desc: t("Smooths textures in the distance to reduce shimmering."), key: "0000", cur_val: mip, options: &mip_presets, dd: SettingsDropdown::MipMapping, open_dd, idx }, theme, cx))
                        .child(hairline(theme))
                        .child(dword_dropdown(DwordDropdown { title: t("Texture compression"), desc: t("Uncompressed textures are the sharpest."), key: "0018", cur_val: tex, options: &tex_presets, dd: SettingsDropdown::TextureComp, open_dd, idx }, theme, cx))
                        .child(hairline(theme))
                        .child(dword_dropdown(DwordDropdown { title: t("Map compression"), desc: t("Uncompressed maps are easier to read."), key: "0019", cur_val: map_comp, options: &map_presets, dd: SettingsDropdown::MapComp, open_dd, idx }, theme, cx))
                        .child(hairline(theme))
                        .child(dword_dropdown(DwordDropdown { title: t("Environment animation"), desc: t("Moving water, foliage and other scenery."), key: "0011", cur_val: env, options: &env_presets, dd: SettingsDropdown::EnvAnim, open_dd, idx }, theme, cx))
                        .child(hairline(theme))
                        .child(dword_left_toggle(DwordToggle { id: "set-bump-map", title: t("Bump mapping"), desc: t("Adds surface depth and lighting detail to terrain and stone."), idx, key: "0017", on: bump }, theme, cx)),
                )
        })
}

