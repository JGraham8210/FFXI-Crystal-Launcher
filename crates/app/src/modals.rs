use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, danger_btn, hbetween, hstack, icon, icon_btn, modal_shell,
    mono_txt, redact_sensitive_text, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp, Page};
use crystal_core::{
    i18n_fmt as fmt, is_japanese, t, AppSnapshot, EngineAction, InstallUpdateStatus,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub use crate::modals_lookup::{render_ah_lookup_modal, render_portrait_picker_modal};

pub fn render_connection_activity_modal(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let primary_retail = snap.installations.iter().find(|i| !i.patch_locked);
    let primary_region = if is_japanese() {
        crystal_ipc::Region::Jp
    } else {
        primary_retail.map(|i| i.region).unwrap_or(crystal_ipc::Region::Us)
    };
    let (world_status_url, notices_url) = match primary_region {
        crystal_ipc::Region::Eu => (
            "https://www.playonline.com/ff11eu/index.shtml",
            "https://www.playonline.com/ff11eu/polnews/news.shtml",
        ),
        crystal_ipc::Region::Jp => (
            "https://www.playonline.com/ff11/index.shtml",
            "https://www.playonline.com/ff11/polnews/news.shtml",
        ),
        crystal_ipc::Region::Us => (
            "https://www.playonline.com/ff11us/index.shtml",
            "https://www.playonline.com/ff11us/polnews/news.shtml",
        ),
    };
    let installed_ver = match primary_retail.and_then(|i| snap.install_versions.get(&i.id)) {
        Some((Some(fv), Some(pv))) => format!("FFXI {fv} · POL {pv}"),
        Some((Some(fv), None)) => format!("FFXI {fv}"),
        Some((None, Some(pv))) => format!("POL {pv}"),
        _ => t("Not installed").into(),
    };
    let (latest_ver, latest_is_warn, version_title, version_is_ok) =
        match primary_retail.and_then(|i| snap.install_update_status.get(&i.id)) {
            Some(InstallUpdateStatus::UpToDate { pol_ver, ffxi_ver }) => {
                (format!("FFXI {ffxi_ver} · POL {pol_ver}"), false, t("Up to date").into(), true)
            }
            Some(InstallUpdateStatus::UpdateAvailable { pol_server, ffxi_server, .. }) => {
                (format!("FFXI {ffxi_server} · POL {pol_server}"), true, t("Update available").into(), false)
            }
            Some(InstallUpdateStatus::Checking) => {
                (t("Checking patch server…").into(), false, t("Checking…").into(), true)
            }
            Some(InstallUpdateStatus::Error(err)) => {
                (redact_sensitive_text(err, snap), true, t("Check unavailable").into(), false)
            }
            Some(InstallUpdateStatus::Unknown) | None => {
                let title = match snap.update_job.as_ref() {
                    Some(j) if j.active => fmt::checking_files_pct(j.percent),
                    Some(j) if j.missing_count == 0 && j.mismatch_count == 0 => t("Version current").into(),
                    Some(j) => fmt::files_need_attention(j.missing_count + j.mismatch_count),
                    None => t("Not checked yet").into(),
                };
                (t("Click Check now to query server").into(), false, title, true)
            }
        };
    let latest_activity = snap
        .logs
        .last()
        .map(|l| redact_sensitive_text(&l.message, snap))
        .unwrap_or_else(|| t("Crystal Launcher is ready.").into());
    let service_title = if snap.running_count > 0 {
        fmt::playing_active(snap.running_count)
    } else if snap.signed_in_count > 0 {
        fmt::accounts_signed_in(snap.signed_in_count)
    } else if snap.social.state.is_authenticated() {
        t("PlayOnline connected").into()
    } else {
        t("Ready to connect").into()
    };
    let service_sub = if snap.installations.is_empty() {
        t("No FFXI installation detected yet.").to_string()
    } else {
        fmt::installs_and_accounts(snap.installations.len(), snap.accounts.len())
    };
    let close = cx.listener(|this, _, _, cx| {
        this.connection_modal_open = false;
        cx.notify();
    });

    modal_shell(
        "conn-modal",
        560.0,
        theme,
        close,
        vstack(18.0)
            .p(px(4.0))
            .child(
                hbetween(12.0)
                    .items_start()
                    .pb(px(14.0))
                    .border_b_1()
                    .border_color(theme.hairline)
                    .child(
                        vstack(3.0)
                            .flex_1()
                            .min_w_0()
                            .child(bold_txt(18.5, theme.ink, t("Connection & activity")))
                            .child(txt(12.5, theme.sub, t("Service status, your game version and the launcher's latest message."))),
                    )
                    .child(icon_btn(
                        "conn-modal-close-x",
                        "icons/win-close.svg",
                        (12.0, 12.0),
                        (28.0, 28.0),
                        theme.sub,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.connection_modal_open = false;
                            cx.notify();
                        }),
                    ).flex_shrink_0()),
            )
            .child(
                div()
                    .flex()
                    .gap(px(20.0))
                    .child(
                        vstack(6.0)
                            .flex_1()
                            .min_w_0()
                            .child(bold_txt(11.5, theme.faint, t("Service")))
                            .child(
                                hstack(7.0)
                                    .child(div().w(px(8.0)).h(px(8.0)).flex_shrink_0().rounded(px(4.0)).bg(theme.ok))
                                    .child(bold_txt(14.0, theme.ink, service_title).min_w_0()),
                            )
                            .child(txt(12.0, theme.sub, service_sub)),
                    )
                    .child(
                        vstack(6.0)
                            .flex_1()
                            .min_w_0()
                            .child(bold_txt(11.5, theme.faint, t("Game version")))
                            .child(
                                hstack(7.0)
                                    .child(icon(
                                        if version_is_ok { "icons/check.svg" } else { "icons/alert.svg" },
                                        13.0,
                                        13.0,
                                        if version_is_ok { theme.ok } else { theme.warn },
                                    ).flex_shrink_0())
                                    .child(bold_txt(14.0, if version_is_ok { theme.ink } else { theme.warn }, version_title).min_w_0()),
                            )
                            .child(txt(12.0, theme.sub, t("The launcher compares your installation with the official patch service."))),
                    ),
            )
            .child(
                card(14.0, 0.0, theme)
                    .flex_row()
                    .gap(px(20.0))
                    .child(
                        vstack(3.0)
                            .flex_1()
                            .min_w_0()
                            .child(txt(11.5, theme.faint, t("Installed")))
                            .child(if is_japanese() && !installed_ver.bytes().any(|b| b.is_ascii_digit()) {
                                txt(12.5, theme.ink, installed_ver)
                            } else {
                                mono_txt(12.5, theme.ink, installed_ver)
                            }),
                    )
                    .child(
                        vstack(3.0)
                            .flex_1()
                            .min_w_0()
                            .child(txt(11.5, theme.faint, t("Latest (Square Enix)")))
                            .child({
                                let col = if latest_is_warn { theme.warn } else { theme.ink2 };
                                if is_japanese() && !latest_ver.bytes().any(|b| b.is_ascii_digit()) {
                                    txt(12.5, col, latest_ver)
                                } else {
                                    mono_txt(12.5, col, latest_ver)
                                }
                            }),
                    ),
            )
            .child(
                hstack(10.0)
                    .flex_wrap()
                    .child(action_btn("conn-check-now", t("Check now"), false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::CheckRetailUpdates, cx);
                    })))
                    .child(action_btn("conn-world-status", t("World status ↗"), false, theme, move |_, _, cx| {
                        open_url_in_browser(world_status_url, cx);
                    }))
                    .child(action_btn("conn-maint-notices", t("Notices ↗"), false, theme, move |_, _, cx| {
                        open_url_in_browser(notices_url, cx);
                    })),
            )
            .child(
                vstack(4.0)
                    .pt(px(10.0))
                    .border_t_1()
                    .border_color(theme.hairline)
                    .child(txt(11.5, theme.faint, t("Latest activity")))
                    .child(txt(12.5, theme.ink2, latest_activity)),
            )
            .child(
                hstack(8.0)
                    .pt(px(4.0))
                    .justify_end()
                    .child(action_btn("conn-open-dl", t("→ Open Downloads"), false, theme, cx.listener(|this, _, _, cx| {
                        this.connection_modal_open = false;
                        this.page = Page::Downloads;
                        cx.notify();
                    })))
                    .child(action_btn("conn-done-btn", t("Done"), true, theme, cx.listener(|this, _, _, cx| {
                        this.connection_modal_open = false;
                        cx.notify();
                    }))),
            ),
    )
}

pub fn render_close_confirm_modal(
    snap: &AppSnapshot,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let running = snap.running_count;
    let verifying = snap.update_job.as_ref().is_some_and(|j| j.active);
    let installing = snap.install_job.as_ref().is_some_and(|j| j.active);
    let tool_or_prereq = snap.prereq_job.as_ref().is_some_and(|j| j.active)
        || snap.tool_install_job.as_ref().is_some_and(|j| j.active);
    let body = if running > 0 && (verifying || installing || tool_or_prereq) {
        fmt::close_running_and_bg(running)
    } else if running > 0 {
        fmt::close_running_only(running)
    } else if installing {
        t("An official FFXI download or setup task is in progress. Downloads resume automatically if you close now.").into()
    } else if tool_or_prereq {
        t("A prerequisite or launch-tool setup task is currently running. Wait for it to finish or cancel before closing.").into()
    } else {
        t("File verification is currently in progress. Wait for it to finish or cancel before closing.").into()
    };

    modal_shell(
        "close-confirm",
        520.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.close_confirm_open = false;
            cx.notify();
        }),
        vstack(18.0)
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
                            .border_color(theme.danger.opacity(0.45))
                            .bg(theme.danger.opacity(0.12))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("icons/alert.svg", 17.0, 17.0, theme.danger)),
                    )
                    .child(
                        vstack(4.0)
                            .flex_1()
                            .min_w_0()
                            .child(bold_txt(16.0, theme.ink, t("Close the launcher?")))
                            .child(txt(13.0, theme.sub, body)),
                    ),
            )
            .child(
                hstack(8.0)
                    .flex_wrap()
                    .justify_end()
                    .child(action_btn("close-keep-open", t("Keep launcher open"), false, theme, cx.listener(|this, _, _, cx| {
                        this.close_confirm_open = false;
                        cx.notify();
                    })).whitespace_nowrap())
                    .when(running > 0, |el| {
                        el.child(action_btn("close-games-quit", t("Close games & quit"), false, theme, cx.listener(|this, _, _, cx| {
                            this.quit_launcher(true, cx);
                        })).whitespace_nowrap())
                    })
                    .child(danger_btn("close-now-btn", t("Close now"), theme, cx.listener(|this, _, _, cx| {
                        this.quit_launcher(false, cx);
                    })).whitespace_nowrap()),
            ),
    )
}

pub fn render_delete_confirm_modal(
    acc: &crystal_core::AccountView,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let idx = acc.index;
    modal_shell(
        "delete-confirm",
        430.0,
        theme,
        cx.listener(|this, _, _, cx| {
            this.delete_confirm_idx = None;
            cx.notify();
        }),
        vstack(18.0)
            .child(
                vstack(6.0)
                    .child(bold_txt(16.5, theme.ink, fmt::delete_confirm(&acc.display_name)))
                    .child(txt(13.0, theme.sub, t("This removes its saved sign-in details and launcher choices. Game files and account data folders are kept."))),
            )
            .child(
                hstack(8.0)
                    .justify_end()
                    .child(action_btn("delete-acc-cancel", t("Cancel"), false, theme, cx.listener(|this, _, _, cx| {
                        this.delete_confirm_idx = None;
                        cx.notify();
                    })))
                    .child(danger_btn("delete-acc-confirm", t("Delete account"), theme, cx.listener(move |this, _, _, cx| {
                        this.delete_confirm_idx = None;
                        this.dispatch(EngineAction::RemoveAccount(idx), cx);
                        this.close_sheet(cx);
                    }))),
            ),
    )
}
