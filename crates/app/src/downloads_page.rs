use crate::settings_page::SettingsTab;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, card, hairline, hbetween, hstack, icon, mono_txt,
    progress_bar, redact_sensitive_text, redact_user_path, sanitize_ui_text, seg_options,
    spawn_path_picker, txt, vstack,
};
use crate::{open_folder_in_system, open_url_in_browser, CrystalApp, Page};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    format_bytes, is_japanese, official_download_page_url, t, AppSnapshot, EngineAction,
    InstallStage, InstallUpdateStatus,
};
use crystal_ipc::Region;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrimaryUpdateAction {
    None,
    CheckRetailUpdates,
    UpdateInstall,
}

fn resolve_primary_update_action(
    has_primary_retail: bool,
    ffxi_installed: bool,
    any_needs_upd: bool,
    update_job_active: bool,
    status: &InstallUpdateStatus,
) -> PrimaryUpdateAction {
    if !has_primary_retail
        || !ffxi_installed
        || update_job_active
        || matches!(status, InstallUpdateStatus::Checking)
    {
        return PrimaryUpdateAction::None;
    }
    if any_needs_upd {
        return PrimaryUpdateAction::UpdateInstall;
    }
    match status {
        InstallUpdateStatus::UpdateAvailable { .. } | InstallUpdateStatus::Error(_) => {
            PrimaryUpdateAction::UpdateInstall
        }
        InstallUpdateStatus::Unknown => PrimaryUpdateAction::CheckRetailUpdates,
        InstallUpdateStatus::Checking | InstallUpdateStatus::UpToDate { .. } => {
            PrimaryUpdateAction::None
        }
    }
}

/// Two-column Downloads workspace with installer, updates, and verification controls.
pub fn render_downloads_page(
    snap: &AppSnapshot,
    troubleshoot_open: bool,
    primary_dirs_installed: (bool, bool),
    theme: SkylineTheme,
    page_x: Pixels,
    small: bool,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let gauge_dim = if theme.light { "crystal/gauge-dim-light.png" } else { "crystal/gauge-dim.png" };
    let gauge_lit = if theme.light { "crystal/gauge-lit-light.png" } else { "crystal/gauge-lit.png" };
    let gauge_line = if theme.light { "crystal/gauge-line-light.png" } else { "crystal/gauge-line.png" };
    let missing_runtime = snap.system_health.summary_warning();
    let primary_retail = snap.installations.iter().find(|i| !i.patch_locked);
    let primary_any = primary_retail.or_else(|| snap.installations.first());
    let first_retail_id = primary_retail.map(|i| i.id.clone());
    let (ffxi_ver, pol_ver) = primary_any.and_then(|i| snap.install_versions.get(&i.id)).cloned().unwrap_or((None, None));
    let primary_status = primary_retail.and_then(|i| snap.install_update_status.get(&i.id)).cloned().unwrap_or(InstallUpdateStatus::Unknown);
    let privacy_on = snap.settings.privacy_mode;
    let (ffxi_installed, pol_installed) = primary_dirs_installed;
    let ffxi_ver_label = if primary_retail.is_some() && !ffxi_installed {
        t("Not installed").into()
    } else {
        match &primary_status {
            InstallUpdateStatus::UpdateAvailable { ffxi_local, ffxi_server, ffxi_needs_update: true, .. } => {
                format!("{} → {}", ffxi_local.as_deref().unwrap_or(t("Unpatched")), ffxi_server)
            }
            InstallUpdateStatus::UpToDate { ffxi_ver, .. } => ffxi_ver.clone(),
            _ => ffxi_ver.clone().unwrap_or_else(|| t("Unpatched").into()),
        }
    };
    let pol_ver_label = if primary_retail.is_some() && !pol_installed {
        t("Not installed").into()
    } else {
        match &primary_status {
            InstallUpdateStatus::UpdateAvailable { pol_local, pol_server, pol_needs_update: true, .. } => {
                format!("{} → {}", pol_local.as_deref().unwrap_or(t("Unpatched")), pol_server)
            }
            InstallUpdateStatus::UpToDate { pol_ver, .. } => pol_ver.clone(),
            _ => pol_ver.clone().unwrap_or_else(|| t("Unpatched").into()),
        }
    };
    let ffxi_needs_upd = ffxi_installed
        && matches!(primary_status, InstallUpdateStatus::UpdateAvailable { ffxi_needs_update: true, .. });
    let pol_needs_upd = pol_installed
        && matches!(primary_status, InstallUpdateStatus::UpdateAvailable { pol_needs_update: true, .. });
    let has_primary_retail = primary_retail.is_some();
    let any_needs_upd = has_primary_retail
        && ffxi_installed
        && (primary_status.needs_update() || ffxi_ver.is_none() || (pol_installed && pol_ver.is_none()));
    let pol_dir_label = primary_any.map(|i| i.pol_dir.as_str()).filter(|s| !s.is_empty()).map(|s| redact_user_path(s, privacy_on)).unwrap_or_else(|| t("Not detected").into());
    let game_dir_label = primary_any.map(|i| i.ffxi_dir.as_str()).filter(|s| !s.is_empty()).map(|s| redact_user_path(s, privacy_on)).unwrap_or_else(|| t("Not selected").into());
    let extra_installs: Vec<_> = snap.installations.iter().filter(|i| primary_any.is_none_or(|p| p.id != i.id)).collect();
    let install_job = snap.install_job.as_ref();
    let job = snap.update_job.as_ref();
    let fill_pct = install_job.filter(|j| j.active).map(|j| j.percent)
        .or_else(|| job.filter(|j| j.active).map(|j| j.percent))
        .or_else(|| install_job.map(|j| j.percent))
        .or_else(|| job.map(|j| j.percent))
        .unwrap_or(0);
    let crystal_h = 320.0_f32;
    let inst_status = &snap.installer_status;
    let inst_region = snap.installer_region;
    let official_page_url = official_download_page_url(inst_region);
    let inst_busy = install_job.is_some_and(|j| j.active);
    let installer_dir_open = inst_status.installer_dir.clone();
    let installer_dir = redact_user_path(&inst_status.installer_dir.to_string_lossy(), privacy_on);

    div()
        .id("downloads-root")
        .flex_1()
        .min_h_0()
        .flex()
        .child(
            vstack(22.0)
                .id("downloads-scroll")
                .flex_1()
                .min_w_0()
                .overflow_y_scroll()
                .px(page_x)
                .py(px(28.0))
                .child(
                    vstack(4.0)
                        .child(bold_txt(24.0, theme.ink, t("Downloads")))
                        .child(txt(13.0, theme.sub, t("Install FINAL FANTASY XI and PlayOnline, and check or repair their files."))),
                )
                .when_some(missing_runtime, |el, msg| {
                    el.child(
                        alert_banner(theme.warn, "icons/alert.svg", msg)
                            .px(px(14.0))
                            .py(px(10.0))
                            .rounded(px(10.0))
                            .child(action_btn("dl-view-runtime", t("View →"), false, theme, cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.page = Page::Settings;
                                this.settings_tab = SettingsTab::System;
                                cx.notify();
                            }))),
                    )
                })
                .when_some(install_job.cloned(), |el, ij| {
                    let accent = match ij.stage {
                        InstallStage::Completed => theme.ok,
                        InstallStage::Error => theme.danger,
                        InstallStage::Cancelled => theme.warn,
                        _ => theme.ice,
                    };
                    let stats = if ij.bytes_total > 0 {
                        format!("{} / {}", format_bytes(ij.bytes_done), format_bytes(ij.bytes_total))
                    } else if ij.parts_total > 0 {
                        fmt::parts_progress(ij.parts_done, ij.parts_total)
                    } else {
                        String::new()
                    };
                    let cancel = ij.active.then(|| {
                        let label = if ij.stage == InstallStage::RunningSetup {
                            t("× Cancel")
                        } else {
                            t("× Pause")
                        };
                        action_btn("dl-cancel-install-job", label, false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CancelInstallJob, cx);
                        }))
                    });
                    el.child(dl_progress_card(
                        DlProgressCard {
                            title: fmt::official_installer_header(ij.region.label(), &ij.step),
                            percent: ij.percent,
                            active: ij.active,
                            is_error: ij.stage == InstallStage::Error,
                            accent,
                            detail: redact_user_path(&ij.detail, privacy_on),
                            stats,
                            cancel_btn: cancel,
                        },
                        theme,
                    ))
                })
                .when_some(job.filter(|j| j.active || j.failed).cloned(), |el, j| {
                    let is_error = !j.active && j.failed;
                    let accent = if j.active { theme.ice } else if is_error { theme.danger } else { theme.ok };
                    let stats = if j.bytes_total > 0 {
                        if j.speed_bps > 0 {
                            format!("{} / {} · {}/s", format_bytes(j.bytes_done), format_bytes(j.bytes_total), format_bytes(j.speed_bps))
                        } else {
                            format!("{} / {}", format_bytes(j.bytes_done), format_bytes(j.bytes_total))
                        }
                    } else if is_error && j.ok_count == 0 && j.missing_count == 0 && j.mismatch_count == 0 {
                        String::new()
                    } else {
                        fmt::checked_files_summary(j.ok_count, j.missing_count, j.mismatch_count, false)
                    };
                    let raw_detail = j.summary.clone().unwrap_or_else(|| {
                        if !j.current_file.is_empty() { j.current_file.clone() } else { t("Scanning manifest...").into() }
                    });
                    let cancel = j.active.then(|| {
                        action_btn("dl-cancel-job", t("× Cancel"), false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CancelUpdateJob, cx);
                        }))
                    });
                    el.child(dl_progress_card(
                        DlProgressCard {
                            title: format!("{} · {}", j.install_name, j.step),
                            percent: j.percent,
                            active: j.active,
                            is_error,
                            accent,
                            detail: redact_user_path(&raw_detail, privacy_on),
                            stats,
                            cancel_btn: cancel,
                        },
                        theme,
                    ))
                })
                .child(
                    card(20.0, 16.0, theme)
                        .w_full()
                        .max_w(px(1120.0))
                        .rounded(px(12.0))
                        .shadow_sm()
                        .child(
                            hbetween(12.0)
                                .child(bold_txt(15.0, theme.ink, t("Installation")))
                                .child(
                                    hstack(14.0)
                                        .when(primary_retail.is_some(), |r| {
                                            r.child(
                                                bold_txt(12.5, theme.ice, t("Check updates"))
                                                    .id("check-updates-btn")
                                                    .hover(|s| s.text_color(theme.ice_hi))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CheckRetailUpdates, cx))),
                                            )
                                        })
                                        .child(
                                            bold_txt(12.5, theme.sub, t("Scan again"))
                                                .id("scan-installs-btn")
                                                .hover(|s| s.text_color(theme.ice))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx))),
                                        ),
                                ),
                        )
                        .child({
                            let rid = first_retail_id.clone();
                            let update_job_active = job.is_some_and(|j| j.active);
                            let is_checking = matches!(primary_status, InstallUpdateStatus::Checking);
                            let primary_action = resolve_primary_update_action(
                                has_primary_retail,
                                ffxi_installed,
                                any_needs_upd,
                                update_job_active,
                                &primary_status,
                            );
                            let show_primary_pill = any_needs_upd && !is_checking && !update_job_active;
                            let ffxi_ok = has_primary_retail && ffxi_installed && primary_status.is_up_to_date() && !ffxi_needs_upd;
                            let status_badge = t(if !has_primary_retail {
                                if snap.installations.is_empty() { "Not installed" } else { "Patch-locked" }
                            } else if !ffxi_installed {
                                "Not installed"
                            } else if is_checking {
                                "Checking…"
                            } else if any_needs_upd {
                                "Update now"
                            } else {
                                match &primary_status {
                                    InstallUpdateStatus::UpToDate { .. } => "Up to date",
                                    InstallUpdateStatus::Error(_) => "Retry update",
                                    _ => "Check now",
                                }
                            });
                            let status_sub = t(if has_primary_retail && !ffxi_installed {
                                "Run Install PlayOnline and FFXI below, or click Browse… beside Game folder"
                            } else if !has_primary_retail && !snap.installations.is_empty() {
                                "Patch-locked (Private Servers)"
                            } else {
                                match &primary_status {
                                    InstallUpdateStatus::UpToDate { .. } => "Latest official version · Click Check files to verify",
                                    InstallUpdateStatus::Checking => "Contacting Square Enix patch server…",
                                    InstallUpdateStatus::UpdateAvailable { .. } => "Official patch ready · Click Update now or press Play",
                                    InstallUpdateStatus::Error(_) => "Patch server check failed · Click Retry update",
                                    InstallUpdateStatus::Unknown => {
                                        if any_needs_upd {
                                            "Needs initial patch · Click Update now or press Play"
                                        } else {
                                            "Compares directly with Square Enix POLP servers"
                                        }
                                    }
                                }
                            });
                            vstack(4.0)
                                .child(
                                    hstack(12.0)
                                        .child(
                                            hstack(10.0)
                                                .w(px(192.0))
                                                .flex_shrink_0()
                                                .child(icon(if ffxi_ok { "icons/check.svg" } else { "icons/alert.svg" }, 14.0, 14.0, if ffxi_ok { theme.ok } else { theme.warn }))
                                                .child(bold_txt(13.5, theme.ink, "FINAL FANTASY XI")),
                                        )
                                        .child(
                                            vstack(1.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(smart_mono_txt(12.5, theme.ink2, ffxi_ver_label))
                                                .child(txt(11.5, theme.faint, status_sub)),
                                        )
                                        .child(
                                            bold_txt(
                                                13.0,
                                                if !has_primary_retail || !ffxi_installed { theme.warn } else if show_primary_pill { theme.ice_ink } else if ffxi_ok { theme.ok } else { theme.ice },
                                                status_badge,
                                            )
                                            .id("dl-update-primary")
                                            .px(if show_primary_pill { px(10.0) } else { px(0.0) })
                                            .py(if show_primary_pill { px(5.0) } else { px(0.0) })
                                            .rounded(px(7.0))
                                            .when(show_primary_pill, |b| b.bg(theme.ice))
                                            .when(primary_action != PrimaryUpdateAction::None, |el| {
                                                el.hover(|s| s.opacity(0.88)).cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                                                    match primary_action {
                                                        PrimaryUpdateAction::CheckRetailUpdates => {
                                                            this.dispatch(EngineAction::CheckRetailUpdates, cx);
                                                        }
                                                        PrimaryUpdateAction::UpdateInstall => {
                                                            if let Some(ref id) = rid {
                                                                this.dispatch(EngineAction::UpdateInstall { install_id: id.clone(), launch_after: Vec::new() }, cx);
                                                            }
                                                        }
                                                        PrimaryUpdateAction::None => {}
                                                    }
                                                }))
                                            }),
                                        ),
                                )
                                .child(txt(12.0, theme.faint, t("Checks and downloads updates directly from Square Enix's patch servers.")).pl(px(24.0)))
                        })
                        .child({
                            let pol_ok = pol_installed && primary_status.is_up_to_date() && !pol_needs_upd;
                            let pol_warn = !pol_installed || pol_needs_upd || pol_ver.is_none();
                            hstack(12.0)
                                .child(
                                    hstack(10.0)
                                        .w(px(192.0))
                                        .flex_shrink_0()
                                        .child(icon(if pol_ok { "icons/check.svg" } else { "icons/alert.svg" }, 14.0, 14.0, if pol_ok { theme.ok } else if pol_warn { theme.warn } else { theme.sub }))
                                        .child(bold_txt(13.5, theme.ink, t("PlayOnline"))),
                                )
                                .child(
                                    vstack(1.0)
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .child(smart_mono_txt(12.5, theme.ink2, pol_ver_label))
                                        .child(smart_mono_txt(11.5, theme.faint, pol_dir_label)),
                                )
                                .child(bold_txt(
                                    13.0,
                                    if pol_ok { theme.ok } else if pol_warn { theme.warn } else { theme.ice },
                                    t(if pol_ok { "Up to date" } else if !pol_installed { "Not installed" } else if pol_needs_upd || pol_ver.is_none() { "Update needed" } else { "Checking…" }),
                                ))
                        })
                        .child(
                            hstack(12.0)
                                .child(hstack(10.0).w(px(192.0)).child(icon("icons/folder.svg", 14.0, 14.0, theme.sub)).child(bold_txt(13.5, theme.ink, t("Game folder"))))
                                .child(smart_mono_txt(12.0, theme.sub, game_dir_label).flex_1().min_w_0().overflow_hidden())
                                .child(action_btn("dl-change-settings", t("Browse…"), false, theme, cx.listener(|_, _, _, cx| {
                                    spawn_path_picker(false, true, t("Select FINAL FANTASY XI or PlayOnline folder"), cx, |app, dir, cx| {
                                        app.dispatch(EngineAction::SetCustomGameDir(dir), cx);
                                    });
                                }))),
                        )
                        .when(!extra_installs.is_empty(), |el| {
                            el.child(hairline(theme)).children(extra_installs.into_iter().enumerate().map(|(idx, inst)| {
                                let inst_id = inst.id.clone();
                                let locked = inst.patch_locked;
                                let safe_ffxi_dir = redact_user_path(&inst.ffxi_dir, privacy_on);
                                hstack(12.0)
                                    .child(hstack(10.0).w(px(192.0)).child(icon("icons/shield.svg", 14.0, 14.0, if locked { theme.warn } else { theme.ok })).child(bold_txt(13.5, theme.ink, sanitize_ui_text(&inst.name, 64, false))))
                                    .child(mono_txt(11.5, theme.sub, safe_ffxi_dir).flex_1().min_w_0().overflow_hidden())
                                    .child(bold_txt(12.0, if locked { theme.warn } else { theme.ok }, t(if locked { "Patch-locked (Private Servers)" } else { "Retail" })))
                                    .when(!locked, |row| {
                                        row.child(action_btn(SharedString::from(format!("verify-inst-{idx}")), t("Check files"), false, theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::VerifyInstall(inst_id.clone()), cx);
                                        })))
                                    })
                            }))
                        })
                        .when_some(
                            snap.last_update_result.as_ref().filter(|_| !job.is_some_and(|j| j.active)).cloned(),
                            |el, res| {
                                let col = if res.succeeded { theme.ok } else { theme.warn };
                                let counts = (res.files_checked > 0).then(|| fmt::checked_files_summary(res.files_checked, res.missing_count, res.mismatch_count, true));
                                el.child(hairline(theme)).child(
                                    hbetween(12.0)
                                        .child(
                                            hstack(8.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(icon(if res.succeeded { "icons/check.svg" } else { "icons/alert.svg" }, 13.0, 13.0, col))
                                                .child(bold_txt(12.0, theme.ink2, fmt::last_result_at(&res.completed_at)))
                                                .child(txt(12.0, theme.sub, redact_sensitive_text(&res.summary, snap)).flex_1().min_w_0().overflow_hidden()),
                                        )
                                        .when_some(counts, |row, c| row.child(smart_mono_txt(11.0, theme.faint, c).flex_shrink_0())),
                                )
                            },
                        ),
                )
                .child(
                    vstack(8.0)
                        .child(
                            hstack(8.0)
                                .id("dl-troubleshoot-toggle")
                                .text_size(px(15.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.ink)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.downloads_troubleshoot = !this.downloads_troubleshoot;
                                    cx.notify();
                                }))
                                .child(t("Troubleshooting"))
                                .child(icon(if troubleshoot_open { "icons/chevron-down.svg" } else { "icons/chevron-right.svg" }, 14.0, 14.0, theme.sub)),
                        )
                        .when(troubleshoot_open, |el| {
                            let (rid, rid_repair) = (first_retail_id.clone(), first_retail_id.clone());
                            let game_dir = primary_any.map(|i| i.ffxi_dir.clone()).filter(|s| !s.is_empty());
                            el.child(
                                vstack(4.0)
                                    .pt(px(4.0))
                                    .child(troubleshoot_row("dl-ts-check", "icons/shield.svg", t("Check files"), theme, cx.listener(move |this, _, _, cx| {
                                        if let Some(ref id) = rid {
                                            this.dispatch(EngineAction::VerifyInstall(id.clone()), cx);
                                        }
                                    })))
                                    .child(troubleshoot_row("dl-ts-repair", "icons/refresh.svg", t("Repair files (force verify & re-download)"), theme, cx.listener(move |this, _, _, cx| {
                                        if let Some(ref id) = rid_repair {
                                            this.dispatch(EngineAction::RepairInstall(id.clone()), cx);
                                        }
                                    })))
                                    .child(troubleshoot_row("dl-ts-open-folder", "icons/folder.svg", t("Open game folder"), theme, move |_, _, cx| {
                                        if let Some(ref dir) = game_dir {
                                            open_folder_in_system(std::path::Path::new(dir), cx);
                                        }
                                    }))
                                    .child(hstack(7.0).px(px(12.0)).pt(px(4.0)).child(icon("icons/alert.svg", 13.0, 13.0, theme.faint).flex_shrink_0()).child(txt(12.0, theme.faint, t("Close all games before repairing.")).flex_1().min_w_0())),
                            )
                        }),
                )
                .child(
                    card(20.0, 14.0, theme)
                        .w_full()
                        .max_w(px(1120.0))
                        .rounded(px(12.0))
                        .shadow_sm()
                        .child(bold_txt(15.0, theme.ink, t("Install PlayOnline and FFXI")))
                        .child(
                            vstack(6.0)
                                .child(txt(12.0, theme.sub, t("Region")))
                                .child(
                                    hstack(16.0)
                                        .child(
                                            seg_options(
                                                "dl-region",
                                                34.0,
                                                [Region::Us, Region::Eu, Region::Jp]
                                                    .into_iter()
                                                    .map(|r| (r, status::region_label(r), inst_region == r)),
                                                theme,
                                                |region, this, cx| this.dispatch(EngineAction::SetInstallerRegion(region), cx),
                                                cx,
                                            )
                                            .w(px(210.0)),
                                        )
                                        .child(
                                            hstack(6.0)
                                                .id("dl-official-page")
                                                .text_size(px(12.5))
                                                .text_color(theme.sub)
                                                .hover(|s| s.text_color(theme.ice))
                                                .cursor_pointer()
                                                .on_click(move |_, _, cx| open_url_in_browser(official_page_url, cx))
                                                .child(t("Official download page"))
                                                .child(icon("icons/external-link.svg", 12.0, 12.0, theme.sub)),
                                        ),
                                ),
                        )
                        .child({
                            let expected_parts = inst_status.parts_expected.max(1);
                            let has_local = inst_status.setup_exe.is_some()
                                || (inst_status.is_fxpk_format && inst_status.parts_downloaded >= expected_parts);
                            let install_desc: SharedString = if has_local {
                                t("Uses your downloaded local files and patches to the latest version.").into()
                            } else {
                                t("Streams official Square Enix files and patches to the latest version (~15 GB free).").into()
                            };
                            let install_btn = t(if inst_busy && install_job.is_some_and(|j| j.stage == InstallStage::RunningSetup) {
                                "Installing…"
                            } else {
                                "▶ Install FFXI"
                            });
                            hbetween(12.0)
                                .p(px(12.0))
                                .rounded(px(10.0))
                                .border_1()
                                .border_color(theme.line)
                                .bg(theme.field)
                                .child(
                                    vstack(2.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(bold_txt(13.5, theme.ink, t("Install & patch FFXI")))
                                        .child(txt(12.0, theme.sub, install_desc)),
                                )
                                .child(
                                    action_btn("dl-step-3", install_btn, true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::StartRunOfficialSetup, cx);
                                    }))
                                    .flex_shrink_0()
                                    .whitespace_nowrap(),
                                )
                        })
                        .when_some(inst_status.linux_prefix.clone(), |el, pfx| {
                            let pfx_display = redact_user_path(&pfx.to_string_lossy(), privacy_on);
                            el.child(dl_folder_row(
                                DlFolderProps {
                                    slug: "prefix",
                                    label: t("Install folder (DXVK prefix)"),
                                    path_display: pfx_display,
                                    has_custom: snap.settings.install_prefix_dir.is_some(),
                                },
                                theme,
                                cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetInstallPrefixDir(None), cx)),
                                cx.listener(|_, _, _, cx| {
                                    spawn_path_picker(false, true, t("Choose FFXI install folder"), cx, |app, dir, cx| {
                                        app.dispatch(EngineAction::SetInstallPrefixDir(Some(dir.to_string_lossy().into_owned())), cx);
                                    });
                                }),
                                move |_, _, cx| {
                                    let target = if pfx.exists() { pfx.clone() } else if let Some(parent) = pfx.parent() && parent.exists() { parent.to_path_buf() } else { let _ = std::fs::create_dir_all(&pfx); pfx.clone() };
                                    open_folder_in_system(&target, cx);
                                },
                            ))
                        })
                        .child(txt(11.5, theme.faint, t("Offline archive (optional)")).pt(px(2.0)))
                        .child(dl_folder_row(
                            DlFolderProps {
                                slug: "inst",
                                label: t("Installer folder"),
                                path_display: installer_dir,
                                has_custom: snap.settings.installer_dir.is_some(),
                            },
                            theme,
                            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetInstallerDir(None), cx)),
                            cx.listener(|_, _, _, cx| {
                                spawn_path_picker(false, true, t("Choose installer download folder"), cx, |app, dir, cx| {
                                    app.dispatch(EngineAction::SetInstallerDir(Some(dir.to_string_lossy().into_owned())), cx);
                                });
                            }),
                            move |_, _, cx| {
                                let _ = std::fs::create_dir_all(&installer_dir_open);
                                open_folder_in_system(&installer_dir_open, cx);
                            },
                        ))
                        .child({
                            let expected_parts = inst_status.parts_expected.max(1);
                            let step1_desc = if inst_status.parts_downloaded >= expected_parts {
                                fmt::all_parts_ready(inst_status.parts_downloaded, &format_bytes(inst_status.downloaded_bytes))
                            } else if inst_status.parts_downloaded > 0 || inst_status.partial_files > 0 {
                                fmt::parts_saved_resume(inst_status.parts_downloaded, expected_parts, &format_bytes(inst_status.downloaded_bytes))
                            } else {
                                t("Official Square Enix installer (~6.4 GB) with automatic resume.").into()
                            };
                            let step1_btn = t(if inst_busy && install_job.is_some_and(|j| matches!(j.stage, InstallStage::Resolving | InstallStage::Downloading)) {
                                "Downloading…"
                            } else if inst_status.parts_downloaded >= expected_parts {
                                "✓ Verify parts"
                            } else if inst_status.parts_downloaded > 0 || inst_status.partial_files > 0 {
                                "↓ Resume"
                            } else {
                                "↓ Download"
                            });
                            install_step_row("1", t("Download official installer"), step1_desc, "dl-step-1", step1_btn, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::StartDownloadOfficialInstaller, cx);
                            }))
                        })
                        .when(
                            {
                                let active_parts = install_job
                                    .filter(|j| j.active && !j.part_percents.is_empty())
                                    .map(|j| j.part_percents.as_slice())
                                    .unwrap_or(inst_status.part_percents.as_slice());
                                active_parts.iter().any(|&p| p > 0)
                                    || (inst_busy && install_job.is_some_and(|j| matches!(j.stage, InstallStage::Resolving | InstallStage::Downloading)))
                            },
                            |el| {
                                let expected_parts = inst_status.parts_expected.max(1);
                                let part_pcts: Vec<u8> = install_job.filter(|j| j.active && !j.part_percents.is_empty()).map(|j| j.part_percents.clone())
                                    .unwrap_or_else(|| if !inst_status.part_percents.is_empty() { inst_status.part_percents.clone() } else { vec![0; expected_parts] });
                                el.child(
                                    hstack(8.0)
                                        .pl(px(36.0))
                                        .children(part_pcts.into_iter().take(12).enumerate().map(|(i, pct)| {
                                            let bar_col = if pct >= 100 { theme.ok } else { theme.ice };
                                            vstack(4.0)
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    hbetween(4.0)
                                                        .child(smart_mono_txt(10.5, theme.sub, fmt::part_label(i + 1)))
                                                        .child(mono_txt(10.5, if pct >= 100 { theme.ok } else { theme.faint }, format!("{pct}%"))),
                                                )
                                                .child(progress_bar(pct, 4.0, bar_col, theme.field))
                                        })),
                                )
                            },
                        )
                        .child({
                            let step2_desc = if let Some(ref exe) = inst_status.setup_exe {
                                fmt::step2_ready_exe(&exe.file_name().unwrap_or_default().to_string_lossy())
                            } else if inst_status.has_part1 {
                                t("Archive ready to extract.").into()
                            } else {
                                t("Unpack downloaded installer parts to the installer folder.").into()
                            };
                            let step2_btn = t(if inst_busy && install_job.is_some_and(|j| j.stage == InstallStage::Extracting) {
                                "Extracting…"
                            } else if inst_status.setup_exe.is_some() {
                                "Re-extract"
                            } else {
                                "Extract"
                            });
                            install_step_row("2", t("Extract"), step2_desc, "dl-step-2", step2_btn, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::StartExtractOfficialInstaller, cx);
                            }))
                        }),
                ),
        )
        .when(!small, |el| {
            let gauge_active = install_job.is_some_and(|j| j.active) || job.is_some_and(|j| j.active);
            let up_to_date = !gauge_active && primary_status.is_up_to_date() && ffxi_installed;
            let gauge_title = if gauge_active || fill_pct > 0 { format!("{fill_pct}%") } else if up_to_date { t("Up to date").into() } else { t("Ready").into() };
            let gauge_sub = install_job.filter(|j| j.active).map(|j| j.step.clone())
                .or_else(|| job.filter(|j| j.active).map(|j| j.step.clone()))
                .unwrap_or_else(|| if up_to_date { t("Crystal Gauge · Verified").into() } else { t("Crystal Gauge").into() });
            let display_fill_pct = if up_to_date && fill_pct == 0 { 100u8 } else { fill_pct };
            let display_fill_h = (crystal_h * (display_fill_pct as f32 / 100.0)).round();
            let title_col = if up_to_date { theme.ok } else { theme.ink };
            let title_el = if is_japanese() && !gauge_title.is_ascii() {
                bold_txt(17.0, title_col, gauge_title)
            } else {
                mono_txt(17.0, title_col, gauge_title).font_weight(FontWeight::BOLD)
            };
            el.child(
                vstack(0.0)
                    .w(px(344.0))
                    .flex_shrink_0()
                    .px(px(24.0))
                    .py(px(28.0))
                    .items_center()
                    .justify_center()
                    .child(
                        card(0.0, 16.0, theme)
                            .w(px(292.0))
                            .py(px(28.0))
                            .px(px(20.0))
                            .rounded(px(14.0))
                            .shadow_sm()
                            .items_center()
                            .child(
                                div()
                                    .relative()
                                    .w(px(164.0))
                                    .h(px(crystal_h))
                                    .child(img(SharedString::from(gauge_dim)).absolute().inset_0().w(px(164.0)).h(px(crystal_h)).object_fit(ObjectFit::Contain))
                                    .when(display_fill_pct > 0, |c| {
                                        c.child(
                                            div().absolute().left_0().right_0().bottom_0().h(px(display_fill_h)).overflow_hidden().child(
                                                img(SharedString::from(gauge_lit)).absolute().left_0().bottom_0().w(px(164.0)).h(px(crystal_h)).object_fit(ObjectFit::Contain),
                                            ),
                                        )
                                        .when(display_fill_pct < 100, |c2| {
                                            c2.child(img(SharedString::from(gauge_line)).absolute().left_0().bottom(px((display_fill_h - 4.0).max(0.0))).w(px(164.0)).h(px(8.0)).object_fit(ObjectFit::Fill))
                                        })
                                    }),
                            )
                            .child(vstack(3.0).items_center().child(title_el).child(txt(12.0, theme.sub, gauge_sub))),
                    ),
            )
        })
}

fn smart_mono_txt(size: f32, color: Hsla, content: String) -> Div {
    if is_japanese() && !content.is_ascii() { txt(size, color, content) } else { mono_txt(size, color, content) }
}

struct DlProgressCard {
    title: String,
    percent: u8,
    active: bool,
    is_error: bool,
    accent: Hsla,
    detail: String,
    stats: String,
    cancel_btn: Option<Stateful<Div>>,
}

fn dl_progress_card(p: DlProgressCard, theme: SkylineTheme) -> Div {
    card(16.0, 10.0, theme)
        .border_color(if p.active { theme.ice } else if p.is_error { theme.danger.opacity(0.6) } else { theme.hairline })
        .child(
            hbetween(12.0)
                .child(bold_txt(14.5, theme.ink, p.title).flex_1().min_w_0().overflow_hidden())
                .child(
                    hstack(10.0)
                        .child(mono_txt(13.0, p.accent, format!("{}%", p.percent)).font_weight(FontWeight::SEMIBOLD))
                        .when_some(p.cancel_btn, |r, b| r.child(b)),
                ),
        )
        .child(progress_bar(p.percent, 5.0, p.accent, theme.field))
        .child(
            hbetween(12.0)
                .child(smart_mono_txt(11.5, if p.is_error { theme.danger } else { theme.sub }, p.detail).flex_1().min_w_0().overflow_hidden())
                .when(!p.stats.is_empty(), |r| r.child(smart_mono_txt(11.5, theme.faint, p.stats).flex_shrink_0())),
        )
}

fn troubleshoot_row(
    id: &'static str,
    ico: &'static str,
    label: &'static str,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(10.0)
        .id(id)
        .px(px(12.0))
        .py(px(10.0))
        .rounded(px(8.0))
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
        .child(hstack(10.0).child(icon(ico, 14.0, 14.0, theme.sub)).child(txt(13.5, theme.ink, label)))
        .child(txt(13.0, theme.faint, "→"))
}

struct DlFolderProps {
    slug: &'static str,
    label: &'static str,
    path_display: String,
    has_custom: bool,
}

fn dl_folder_row(
    p: DlFolderProps,
    theme: SkylineTheme,
    on_reset: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_choose: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_open: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(6.0)
        .child(
            hbetween(8.0)
                .child(txt(12.0, theme.sub, p.label))
                .when(p.has_custom, |hdr| {
                    hdr.child(
                        txt(11.5, theme.sub, t("Reset default"))
                            .id(SharedString::from(format!("dl-reset-{}-folder", p.slug)))
                            .hover(move |s| s.text_color(theme.ice))
                            .cursor_pointer()
                            .on_click(on_reset),
                    )
                }),
        )
        .child(
            hstack(8.0)
                .child(
                    hstack(0.0)
                        .flex_1()
                        .min_w_0()
                        .h(px(36.0))
                        .px(px(12.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.field)
                        .overflow_hidden()
                        .child(mono_txt(12.0, theme.ink2, p.path_display)),
                )
                .child(action_btn(SharedString::from(format!("dl-choose-{}-folder", p.slug)), t("Choose…"), false, theme, on_choose))
                .child(
                    div()
                        .id(SharedString::from(format!("dl-open-{}-folder", p.slug)))
                        .w(px(36.0))
                        .h(px(36.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.fill)
                        .hover(move |s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_click(on_open)
                        .child(icon("icons/folder.svg", 14.0, 14.0, theme.sub)),
                ),
        )
}

fn install_step_row(
    num: &'static str,
    title: &'static str,
    desc: impl Into<SharedString>,
    btn_id: &'static str,
    btn_label: impl Into<SharedString>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    hbetween(12.0)
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(14.0))
                .flex_1()
                .min_w_0()
                .child(mono_txt(12.0, theme.faint, num).w(px(16.0)).flex_shrink_0().pt(px(2.0)))
                .child(
                    vstack(1.0)
                        .flex_1()
                        .min_w_0()
                        .child(txt(13.5, theme.ink, title).font_weight(FontWeight::MEDIUM))
                        .child(txt(12.0, theme.faint, desc.into())),
                ),
        )
        .child(action_btn(btn_id, btn_label.into(), false, theme, on_click).flex_shrink_0().whitespace_nowrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn primary_update_action_gates_patch_locked_checking_unknown_and_up_to_date() {
        // Patch-locked / missing retail install is never clickable.
        assert_eq!(
            resolve_primary_update_action(false, true, false, false, &InstallUpdateStatus::Unknown),
            PrimaryUpdateAction::None
        );
        // Missing game directory is never clickable.
        assert_eq!(
            resolve_primary_update_action(true, false, true, false, &InstallUpdateStatus::Unknown),
            PrimaryUpdateAction::None
        );
        // Active update job suppresses clicks.
        assert_eq!(
            resolve_primary_update_action(true, true, true, true, &InstallUpdateStatus::Unknown),
            PrimaryUpdateAction::None
        );
        // Checking status is a no-op even when unpatched (`any_needs_upd == true`).
        assert_eq!(
            resolve_primary_update_action(true, true, true, false, &InstallUpdateStatus::Checking),
            PrimaryUpdateAction::None
        );
        // Retail install with Unknown status and versions present dispatches CheckRetailUpdates.
        assert_eq!(
            resolve_primary_update_action(true, true, false, false, &InstallUpdateStatus::Unknown),
            PrimaryUpdateAction::CheckRetailUpdates
        );
        // Retail install that is UpToDate is not clickable.
        assert_eq!(
            resolve_primary_update_action(
                true,
                true,
                false,
                false,
                &InstallUpdateStatus::UpToDate {
                    pol_ver: "20261022_0".into(),
                    ffxi_ver: "30261102_1".into(),
                }
            ),
            PrimaryUpdateAction::None
        );
        // Retail install needing update or retrying error dispatches UpdateInstall.
        assert_eq!(
            resolve_primary_update_action(true, true, true, false, &InstallUpdateStatus::Unknown),
            PrimaryUpdateAction::UpdateInstall
        );
        assert_eq!(
            resolve_primary_update_action(
                true,
                true,
                false,
                false,
                &InstallUpdateStatus::Error("timeout".into())
            ),
            PrimaryUpdateAction::UpdateInstall
        );
    }
}
