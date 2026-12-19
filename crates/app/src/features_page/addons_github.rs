use super::addons::{AddonsInputField, AddonsUiState};
use crate::runtime::validate_safe_browser_url;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, card, flat_toggle_row, hairline, hbetween, hstack, icon,
    icon_btn, mono_txt, pill_badge, pill_toggle, redact_sensitive_text, sanitize_ui_text,
    text_input_box, txt, vstack, TextInput,
};
use crate::{open_url_in_browser, CrystalApp};
use crystal_core::locale::fmt;
use crystal_core::{
    is_japanese, t, AppSnapshot, CapabilityFlag, EngineAction, GithubCandidate, GithubInspectReport,
    HookItemKind, HookManagerInventory, HookManagerTool,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn append_github_toolbar_actions(
    row: Div,
    id_suffix: &str,
    hm: &HookManagerInventory,
    ui: &AddonsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let gh_busy = hm.github_check_busy || hm.github_batch_busy || hm.busy_item.is_some();
    let upd_count = hm.github_updates_available;
    row.child(
        pill_toggle(
            SharedString::from(format!("addons-github-toggle-{id_suffix}")),
            t("+ GitHub"),
            ui.github_open,
            theme,
            cx.listener(|this, _, _, cx| {
                this.addons_ui.github_open = !this.addons_ui.github_open;
                this.addons_ui.active_input =
                    this.addons_ui.github_open.then_some(AddonsInputField::GithubUrl);
                cx.notify();
            }),
        )
        .whitespace_nowrap(),
    )
    .when(hm.github_tracked_count > 0, |r| {
        r.child(
            action_btn(
                SharedString::from(format!("addons-gh-check-{id_suffix}")),
                if hm.github_check_busy { t("Checking…") } else { t("Check GitHub") },
                false,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if gh_busy {
                        return;
                    }
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::CheckGithubAddonUpdates, cx);
                }),
            )
            .whitespace_nowrap()
            .when(gh_busy, |b| b.opacity(0.6).cursor_default()),
        )
        .when(upd_count > 0 && !gh_busy, |r2| {
            r2.child(
                action_btn(
                    SharedString::from(format!("addons-gh-upd-all-{id_suffix}")),
                    fmt::github_update_all_count(upd_count),
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.addons_ui.dismissed_notice = None;
                        this.dispatch(EngineAction::UpdateAllGithubAddons, cx);
                    }),
                )
                .whitespace_nowrap(),
            )
        })
    })
}

pub(super) fn render_github_install_panel(
    snap: &AppSnapshot,
    ui: &AddonsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let hm = &snap.hook_manager;
    let busy = hm.github_inspect_busy;
    let clean_url = sanitize_ui_text(&ui.github_url_draft, 256, false);
    let can_inspect = !busy && !ui.github_url_draft.trim().is_empty();

    card(16.0, 12.0, theme)
        .border_color(theme.ice.opacity(0.32))
        .child(
            hbetween(10.0)
                .child(
                    hstack(7.0)
                        .child(icon("icons/download.svg", 14.0, 14.0, theme.ice).flex_shrink_0())
                        .child(bold_txt(13.5, theme.ink, t("Install from GitHub"))),
                )
                .child(icon_btn(
                    "addons-gh-close",
                    "icons/win-close.svg",
                    (12.0, 12.0),
                    (24.0, 24.0),
                    theme.sub,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.addons_ui.github_open = false;
                        if this.addons_ui.active_input == Some(AddonsInputField::GithubUrl) {
                            this.addons_ui.active_input = None;
                        }
                        cx.notify();
                    }),
                )),
        )
        .child(
            hstack(8.0)
                .child(
                    text_input_box(
                        "addons-gh-url-input",
                        TextInput {
                            placeholder: t("owner/repo or https://github.com/owner/repo"),
                            value: &clean_url,
                            secret: false,
                            focused: ui.active_input == Some(AddonsInputField::GithubUrl),
                            height: 34.0,
                        },
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.addons_ui.ashita_ini_menu_open = false;
                            this.addons_ui.confirm_uninstall = None;
                            this.addons_ui.active_input = Some(AddonsInputField::GithubUrl);
                            cx.notify();
                        }),
                    )
                    .flex_1()
                    .min_w_0(),
                )
                .child(
                    action_btn(
                        "addons-gh-inspect-btn",
                        if busy { t("Checking…") } else { t("Inspect") },
                        can_inspect,
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            if busy {
                                return;
                            }
                            let url = this.addons_ui.github_url_draft.trim().to_string();
                            if url.is_empty() {
                                this.addons_ui.active_input = Some(AddonsInputField::GithubUrl);
                                cx.notify();
                                return;
                            }
                            this.addons_ui.active_input = None;
                            this.addons_ui.dismissed_notice = None;
                            this.dispatch(EngineAction::InspectGithubAddonRepo { url }, cx);
                        }),
                    )
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .when(!can_inspect, |b| b.opacity(0.55).cursor_default()),
                ),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row(
                    "addons-gh-auto-update",
                    "Auto-update GitHub addons",
                    "Updates GitHub addons automatically when no game is running. Pauses if a new version adds system, network, or DLL access.",
                    snap.settings.auto_update_github_addons,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::ToggleAutoUpdateGithubAddons, cx);
                    }),
                )),
        )
        .when_some(hm.github_inspect_result.as_ref(), |col, res| match res {
            Ok(report) => col
                .child(hairline(theme))
                .child(render_inspect_report(snap, report, theme, cx)),
            Err(err) => col.child(alert_banner(
                theme.warn,
                "icons/alert.svg",
                redact_sensitive_text(err, snap),
            )),
        })
}

fn render_inspect_report(
    snap: &AppSnapshot,
    report: &GithubInspectReport,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let hm = &snap.hook_manager;
    let short_sha = if report.commit_sha.len() >= 7 { &report.commit_sha[..7] } else { &report.commit_sha };
    let safe_repo_url = validate_safe_browser_url(&report.repo_url).map(str::to_string);
    let any_busy = hm.busy_item.is_some() || hm.github_check_busy;

    let mut box_el = vstack(10.0)
        .child(
            hbetween(8.0)
                .flex_wrap()
                .child(
                    hstack(6.0)
                        .flex_1()
                        .min_w_0()
                        .flex_wrap()
                        .child(
                            bold_txt(13.0, theme.ink, sanitize_ui_text(&report.slug(), 80, false))
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis(),
                        )
                        .child(
                            mono_txt(
                                11.0,
                                theme.sub,
                                format!("{} · {short_sha}", sanitize_ui_text(&report.branch, 32, false)),
                            )
                            .px(px(6.0))
                            .py(px(1.5))
                            .rounded(px(5.0))
                            .bg(theme.field)
                            .border_1()
                            .border_color(theme.hairline),
                        ),
                )
                .child(
                    hstack(6.0)
                        .flex_shrink_0()
                        .when_some(safe_repo_url, |r, url| {
                            r.child(
                                action_btn("addons-gh-open-repo", t("Open on GitHub ↗"), false, theme, move |_, _, cx| {
                                    open_url_in_browser(&url, cx);
                                })
                                .whitespace_nowrap(),
                            )
                        })
                        .child(
                            action_btn("addons-gh-clear-report", t("Clear"), false, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::ClearGithubInspect, cx);
                            }))
                            .whitespace_nowrap(),
                        ),
                ),
        )
        .child(alert_banner(
            theme.warn,
            "icons/alert.svg",
            t("Third-party GitHub addons are not reviewed by Crystal Launcher. Only install from authors you trust, and check private server rules."),
        ));

    if report.candidates.is_empty() {
        box_el = box_el.child(txt(
            12.5,
            theme.sub,
            fmt::github_no_candidates_msg(report.skipped_v3, report.skipped_gearswap, report.skipped_w5),
        ));
        return box_el;
    }

    let rows = vstack(0.0)
        .rounded(px(8.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.bg)
        .overflow_hidden()
        .children(report.candidates.iter().enumerate().map(|(i, cand)| {
            render_candidate_row(i, report, cand, hm, any_busy, theme, cx)
        }));

    box_el.child(rows)
}

fn render_candidate_row(
    idx: usize,
    report: &GithubInspectReport,
    cand: &GithubCandidate,
    hm: &crystal_core::HookManagerInventory,
    any_busy: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let tool_ready = match cand.tool {
        HookManagerTool::Windower4 => hm.windower_detected,
        HookManagerTool::Ashita4 => hm.ashita_detected,
    };
    let this_busy = hm.busy_item.as_ref().is_some_and(|(bt, bk, bn)| {
        *bt == cand.tool && *bk == cand.kind && bn.eq_ignore_ascii_case(&cand.name)
    });
    let clean_name = sanitize_ui_text(&cand.name, 64, false);
    let clean_ver = sanitize_ui_text(&cand.version, 24, false);
    let ver_lbl = if clean_ver.is_empty() { String::new() } else if clean_ver.starts_with(['v', 'V']) { clean_ver } else { format!("v{clean_ver}") };
    let clean_author = sanitize_ui_text(&cand.author, 48, false);
    let clean_desc = sanitize_ui_text(&cand.description, 220, false);
    let kind_tone = match cand.kind {
        HookItemKind::Plugin => theme.ice,
        HookItemKind::Addon => theme.ok,
        HookItemKind::PolPlugin => theme.gold,
    };

    let (owner, repo, branch, sha, subpath, tool, kind, name) = (
        report.owner.clone(),
        report.repo.clone(),
        report.branch.clone(),
        report.commit_sha.clone(),
        cand.subpath.clone(),
        cand.tool,
        cand.kind,
        cand.name.clone(),
    );

    hbetween(12.0)
        .px(px(12.0))
        .py(px(9.0))
        .when(idx > 0, |r| r.border_t_1().border_color(theme.hairline))
        .child(
            vstack(4.0)
                .flex_1()
                .min_w_0()
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .child(pill_badge(cand.tool.label(), theme.ice, !is_japanese()))
                        .child(pill_badge(t(cand.kind.label()), kind_tone, !is_japanese()))
                        .child(bold_txt(13.0, theme.ink, clean_name).whitespace_nowrap())
                        .when(!ver_lbl.is_empty(), |r| r.child(mono_txt(10.5, theme.faint, ver_lbl)))
                        .when(!clean_author.is_empty(), |r| {
                            r.child(txt(11.5, theme.faint, fmt::hook_author_by(&clean_author)).whitespace_nowrap())
                        }),
                )
                .when(!clean_desc.is_empty(), |col| col.child(txt(11.5, theme.sub, clean_desc)))
                .child(render_capability_pills(&cand.capabilities, theme)),
        )
        .child(if !tool_ready {
            pill_badge(t("Not detected"), theme.faint, !is_japanese()).into_any_element()
        } else if this_busy {
            bold_txt(12.0, theme.ice_hi, t("Installing…"))
                .flex_shrink_0()
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(7.0))
                .border_1()
                .border_color(theme.ice.opacity(0.45))
                .bg(theme.badge)
                .whitespace_nowrap()
                .into_any_element()
        } else {
            let lbl = if cand.already_installed { t("Reinstall") } else { t("+ Install") };
            action_btn(
                SharedString::from(format!("addons-gh-cand-inst-{idx}")),
                lbl,
                !cand.already_installed && !any_busy,
                theme,
                cx.listener(move |this, _, _, cx| {
                    if any_busy {
                        return;
                    }
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(
                        EngineAction::InstallGithubAddon {
                            owner: owner.clone(),
                            repo: repo.clone(),
                            branch: branch.clone(),
                            commit_sha: sha.clone(),
                            subpath: subpath.clone(),
                            tool,
                            kind,
                            name: name.clone(),
                        },
                        cx,
                    );
                }),
            )
            .flex_shrink_0()
            .whitespace_nowrap()
            .when(any_busy, |b| b.opacity(0.55).cursor_default())
            .into_any_element()
        })
}

pub(super) fn render_capability_pills(caps: &[CapabilityFlag], theme: SkylineTheme) -> Div {
    if caps.is_empty() {
        return hstack(5.0).child(pill_badge(t("Standard Lua"), theme.ok, !is_japanese()));
    }
    hstack(5.0).flex_wrap().children(caps.iter().map(|cap| {
        let tone = match cap {
            CapabilityFlag::OsExecute | CapabilityFlag::NativeFfi | CapabilityFlag::NativeDll | CapabilityFlag::ObfuscatedBytecode => theme.danger,
            CapabilityFlag::Network | CapabilityFlag::FileIo | CapabilityFlag::Clipboard => theme.warn,
        };
        pill_badge(t(cap.label()), tone, !is_japanese())
    }))
}
