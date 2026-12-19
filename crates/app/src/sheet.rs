mod controls;
mod draft;
#[cfg(test)]
mod draft_tests;
mod private_controls;
pub use draft::{commit_sheet_draft, AccountSheetDraft, SheetField};

use controls::{
    eyebrow, field_label, focus_field, input_field, input_with_btn,
    render_launch_and_status_sections, render_totp_section, SheetInput,
};
use draft::{pol_password_exceeds_limit, resolve_sheet_idx};
use private_controls::render_private_server_controls;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, hbetween, hstack, icon, icon_btn, inline_confirm_bar,
    pill_badge, portrait_badge, sanitize_ui_text, seg_bar, seg_item, seg_options, text_input_box,
    txt, vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::{fmt, status};
use crystal_core::{t, AccountView, AppSnapshot, EngineAction};
use crystal_ipc::Region;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub fn render_account_sheet(
    acc: &AccountView,
    snap: &AppSnapshot,
    draft: &AccountSheetDraft,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let privacy_on = snap.settings.privacy_mode;
    let has_unsaved = draft.has_identity_edits(acc) || draft.has_credential_edits();
    let regions = [
        (Region::Us, status::region_label(Region::Us)),
        (Region::Eu, status::region_label(Region::Eu)),
        (Region::Jp, status::region_label(Region::Jp)),
    ];

    div()
        .id("sheet-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(hsla(0.0, 0.0, 0.0, 0.56))
        .flex()
        .justify_end()
        .on_click(cx.listener(|this, _, _, cx| this.close_sheet(cx)))
        .child(
            vstack(0.0)
                .id("sheet-panel")
                .w(px(460.0))
                .h_full()
                .overflow_hidden()
                .bg(theme.rail)
                .border_l_1()
                .border_color(theme.line)
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
                .child(
                    hbetween(12.0)
                        .px(px(24.0))
                        .py(px(18.0))
                        .border_b_1()
                        .border_color(theme.hairline)
                        .child(
                            vstack(2.0)
                                .flex_1()
                                .min_w_0()
                                .child(eyebrow(t("ACCOUNT SETTINGS"), theme))
                                .child(
                                    bold_txt(19.0, theme.ink, sanitize_ui_text(&acc.display_name, 64, false))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis(),
                                ),
                        )
                        .child(icon_btn("sheet-close-btn", "icons/win-close.svg", (13.0, 13.0), (30.0, 30.0), theme.sub, theme, cx.listener(|this, _, _, cx| this.close_sheet(cx))).flex_shrink_0()),
                )
                .child(
                    div()
                        .id("sheet-body-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .min_w_0()
                        .overflow_y_scroll()
                        .child(
                            vstack(14.0)
                                .w_full()
                                .min_w_0()
                                .px(px(24.0))
                                .py(px(20.0))
                        .child(eyebrow(t("ACCOUNT"), theme))
                        .child(
                            vstack(6.0)
                                .child(field_label(t("Portrait"), theme))
                                .child(
                                    hstack(12.0)
                                        .child(match acc.portrait.as_deref() {
                                            Some(code) => portrait_badge(code, 44.0, theme),
                                            None => div()
                                                .w(px(44.0))
                                                .h(px(44.0))
                                                .rounded(px(8.0))
                                                .border_1()
                                                .border_color(theme.line)
                                                .bg(theme.fill)
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .child(icon("icons/users.svg", 18.0, 18.0, theme.sub)),
                                        })
                                        .child(action_btn("sheet-change-portrait", t("Change"), false, theme, cx.listener(|this, _, _, cx| {
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.portrait_picker_page = 0;
                                                this.portrait_picker_idx = Some(live_idx);
                                                cx.notify();
                                            }
                                        }))),
                                ),
                        )
                        .child(input_field(
                            SheetInput {
                                id: "field-name",
                                label: t("Display name"),
                                placeholder: if draft.opened_in_privacy {
                                    t("•••••••• (enter new name)")
                                } else {
                                    t("How it appears in Crystal, e.g. Main")
                                },
                                value: &draft.name,
                                secret: privacy_on,
                                focused: draft.active_field == Some(SheetField::Name),
                            },
                            theme,
                            focus_field(SheetField::Name, cx),
                        ))
                        .child(
                            vstack(5.0)
                                .child(field_label(t("Server"), theme))
                                .child(
                                    seg_bar(36.0, theme)
                                        .child(seg_item("sheet-srv-retail", t("Retail PlayOnline"), !draft.is_private, theme, cx.listener(|this, _, _, cx| {
                                            this.sheet_draft.is_private = false;
                                            this.sheet_draft.close_lsb_change_password();
                                            cx.notify();
                                        })))
                                        .child(seg_item("sheet-srv-lsb", t("Private Server"), draft.is_private, theme, cx.listener(|this, _, _, cx| {
                                            this.sheet_draft.is_private = true;
                                            cx.notify();
                                        }))),
                                ),
                        )
                        .when(!draft.is_private, |el| {
                            let pol_pass_placeholder = if acc.has_saved_credentials { "••••••••••••" } else { t("PlayOnline password") };
                            let se_pass_placeholder = if acc.has_saved_credentials { "••••••••••••" } else { t("Password") };
                            let pol_id_placeholder = if draft.opened_in_privacy && !acc.pol_id.is_empty() {
                                "••••••••"
                            } else {
                                t("Your PlayOnline ID")
                            };
                            let pol_pass_too_long = pol_password_exceeds_limit(&draft.pol_password);
                            let has_saved_creds = acc.has_saved_credentials;
                            let pol_btn_lbl = if draft.pol_password.is_empty() && has_saved_creds { t("Change") } else if draft.show_pol_pass && !privacy_on { t("Hide") } else { t("Show") };
                            el.child(input_with_btn(
                                SheetInput {
                                    id: "field-polid",
                                    label: t("PlayOnline ID"),
                                    placeholder: pol_id_placeholder,
                                    value: &draft.pol_id,
                                    secret: !draft.show_pol_id || privacy_on,
                                    focused: draft.active_field == Some(SheetField::PolId),
                                },
                                ("sheet-toggle-polid", if draft.show_pol_id && !privacy_on { t("Hide") } else { t("Show") }),
                                theme,
                                focus_field(SheetField::PolId, cx),
                                cx.listener(move |this, _, _, cx| {
                                    if this.sheet_draft.toggle_show_pol_id(privacy_on) {
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(
                                vstack(4.0)
                                    .child(input_with_btn(
                                        SheetInput {
                                            id: "field-polpass",
                                            label: t("PlayOnline password"),
                                            placeholder: pol_pass_placeholder,
                                            value: &draft.pol_password,
                                            secret: !draft.show_pol_pass || privacy_on,
                                            focused: draft.active_field == Some(SheetField::PolPassword),
                                        },
                                        ("sheet-toggle-polpass", pol_btn_lbl),
                                        theme,
                                        focus_field(SheetField::PolPassword, cx),
                                        cx.listener(move |this, _, _, cx| {
                                            match this.sheet_draft.handle_pol_pass_button(has_saved_creds, privacy_on) {
                                                Some(true) => {
                                                    this.clear_transient_inputs();
                                                    this.sheet_draft.active_field = Some(SheetField::PolPassword);
                                                    cx.notify();
                                                }
                                                Some(false) => cx.notify(),
                                                None => {}
                                            }
                                        }),
                                    ))
                                    .child(txt(11.5, theme.faint, t("Legacy PlayOnline password (up to 15 bytes — separate from Square Enix password).")))
                                    .when(pol_pass_too_long, |col| {
                                        col.child(alert_banner(
                                            theme.warn,
                                            "icons/alert.svg",
                                            t("PlayOnline passwords are limited to 15 bytes (PlayOnline rejects longer passwords)"),
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(10.0))
                                    .child(div().flex_1().min_w_0().child(input_field(
                                        SheetInput {
                                            id: "field-user",
                                            label: t("Square Enix ID"),
                                            placeholder: if acc.has_saved_credentials { t("Saved in vault") } else { t("Square Enix account ID") },
                                            value: &draft.username,
                                            secret: privacy_on,
                                            focused: draft.active_field == Some(SheetField::Username),
                                        },
                                        theme,
                                        focus_field(SheetField::Username, cx),
                                    )))
                                    .child(
                                        vstack(5.0)
                                            .flex_1()
                                            .min_w_0()
                                            .child(
                                                hbetween(6.0)
                                                    .child(field_label(t("Square Enix password"), theme))
                                                    .when(!draft.password.is_empty() && !privacy_on, |lbl| {
                                                        lbl.child(
                                                            bold_txt(11.5, theme.ice, if draft.show_se_pass { t("Hide") } else { t("Show") })
                                                                .id("sheet-toggle-sepass")
                                                                .px(px(4.0))
                                                                .rounded(px(4.0))
                                                                .hover(|s| s.bg(theme.fill2))
                                                                .active(|s| s.opacity(0.80))
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(|this, _, _, cx| {
                                                                    this.sheet_draft.show_se_pass = !this.sheet_draft.show_se_pass;
                                                                    cx.notify();
                                                                })),
                                                        )
                                                    }),
                                            )
                                            .child(text_input_box("field-pass", TextInput { placeholder: se_pass_placeholder, value: &draft.password, secret: !draft.show_se_pass || privacy_on, focused: draft.active_field == Some(SheetField::Password), height: 38.0 }, theme, focus_field(SheetField::Password, cx))),
                                    ),
                            )
                            .child(render_totp_section(
                                acc,
                                draft,
                                privacy_on,
                                t("Authenticator key"),
                                t("Paste a Base32 secret or otpauth://totp/... URI (1Password, Bitwarden, Aegis). Codes are filled in automatically."),
                                theme,
                                cx,
                            ))
                            .child(
                                vstack(5.0)
                                    .child(field_label(t("Region"), theme))
                                    .child(seg_options(
                                        "sheet-reg",
                                        36.0,
                                        regions.into_iter().map(|(r, lbl)| (r, lbl, draft.region == r)),
                                        theme,
                                        |r, this, cx| {
                                            this.sheet_draft.region = r;
                                            cx.notify();
                                        },
                                        cx,
                                    ))
                                    .when_some(
                                        snap.installations.iter().find(|i| i.id == draft.install_id).or_else(|| snap.installations.iter().find(|i| !i.patch_locked)).filter(|i| !i.patch_locked && i.region != draft.region).cloned(),
                                        |col, inst| {
                                            let inst_region = inst.region;
                                            let (inst_label, draft_label) = (inst_region.label(), draft.region.label());
                                            let safe_inst_name = sanitize_ui_text(&inst.name, 64, false);
                                            let matching_install = snap.installations.iter().find(|i| !i.patch_locked && i.region == draft.region).cloned();
                                            col.child(
                                                vstack(8.0)
                                                    .mt(px(4.0))
                                                    .p(px(10.0))
                                                    .rounded(px(8.0))
                                                    .border_1()
                                                    .border_color(theme.warn.opacity(0.45))
                                                    .bg(theme.warn.opacity(0.09))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_start()
                                                            .gap(px(7.0))
                                                            .child(icon("icons/alert.svg", 14.0, 14.0, theme.warn).flex_shrink_0())
                                                            .child(txt(11.5, theme.warn, fmt::region_mismatch_warning(&safe_inst_name, inst_label, draft_label)).flex_1().min_w_0()),
                                                    )
                                                    .child(
                                                        hstack(8.0)
                                                            .flex_wrap()
                                                            .child(action_btn("sheet-fix-region-match-install", SharedString::from(fmt::switch_region_to(inst_label)), false, theme, cx.listener(move |this, _, _, cx| {
                                                                this.sheet_draft.region = inst_region;
                                                                cx.notify();
                                                            })))
                                                            .when_some(matching_install, |row, alt_inst| {
                                                                let alt_id = alt_inst.id.clone();
                                                                let safe_alt_name = sanitize_ui_text(&alt_inst.name, 64, false);
                                                                row.child(action_btn("sheet-fix-install-match-region", SharedString::from(fmt::use_alt_install(&safe_alt_name)), false, theme, cx.listener(move |this, _, _, cx| {
                                                                    this.sheet_draft.install_id = alt_id.clone();
                                                                    cx.notify();
                                                                })))
                                                            }),
                                                    ),
                                            )
                                        },
                                    ),
                            )
                        })
                        .when(draft.is_private, |el| {
                            el.child(render_private_server_controls(acc, snap, draft, theme, cx))
                        })
                        .child(
                            hbetween(8.0)
                                .flex_wrap()
                                .child(
                                    hstack(7.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(icon("icons/check.svg", 12.0, 12.0, if acc.has_saved_credentials { theme.ok } else { theme.sub }).flex_shrink_0())
                                        .child(
                                            txt(
                                                11.5,
                                                theme.sub,
                                                if draft.is_private {
                                                    t("Saved encrypted on this PC. Sent only to your private server.")
                                                } else {
                                                    t("Saved encrypted on this PC. Sent only to PlayOnline.")
                                                },
                                            )
                                            .flex_1()
                                            .min_w_0(),
                                        ),
                                )
                                .when(acc.has_saved_credentials, |el| {
                                    if draft.confirm_clear_vault {
                                        el.child(inline_confirm_bar(
                                            "sheet-clear-vault",
                                            t("Clear vault?"),
                                            t("Clear"),
                                            theme,
                                            cx.listener(|this, _, _, cx| {
                                                this.sheet_draft.confirm_clear_vault = false;
                                                if let Some(live_idx) = resolve_sheet_idx(this) {
                                                    this.dispatch(EngineAction::ClearAccountCredentials(live_idx), cx);
                                                } else {
                                                    cx.notify();
                                                }
                                            }),
                                            cx.listener(|this, _, _, cx| {
                                                this.sheet_draft.confirm_clear_vault = false;
                                                cx.notify();
                                            }),
                                        ))
                                    } else {
                                        el.child(
                                            bold_txt(11.5, theme.danger, t("Clear saved"))
                                                .id("sheet-clear-vault")
                                                .flex_shrink_0()
                                                .hover(|s| s.opacity(0.85))
                                                .active(|s| s.opacity(0.75))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.sheet_draft.confirm_clear_vault = true;
                                                    cx.notify();
                                                })),
                                        )
                                    }
                                }),
                        )
                        .child(render_launch_and_status_sections(acc, snap, draft, theme, cx)),
                    ),
                )
                .child(
                    hbetween(12.0)
                        .px(px(24.0))
                        .py(px(14.0))
                        .border_t_1()
                        .border_color(theme.hairline)
                        .child(
                            bold_txt(13.0, theme.danger, t("Delete account"))
                                .id("sheet-remove-acc")
                                .px(px(6.0))
                                .py(px(5.0))
                                .rounded(px(7.0))
                                .hover(|s| s.bg(theme.fill))
                                .active(|s| s.opacity(0.80))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                        this.delete_confirm_idx = Some(live_idx);
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(
                            hstack(8.0)
                                .when(has_unsaved, |row| {
                                    row.child(
                                        pill_badge(t("Unsaved changes"), theme.warn, false)
                                            .border_1()
                                            .border_color(theme.warn.opacity(0.45)),
                                    )
                                })
                                .child(action_btn("sheet-footer-cancel", t("Cancel"), false, theme, cx.listener(|this, _, _, cx| this.close_sheet(cx))))
                                .child(action_btn("sheet-footer-save", t("Save"), true, theme, cx.listener(|this, _, _, cx| {
                                    let _ = commit_sheet_draft(this, cx);
                                    this.close_sheet(cx);
                                }))),
                        ),
                ),
        )
}

