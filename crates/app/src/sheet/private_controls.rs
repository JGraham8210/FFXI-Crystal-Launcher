use super::controls::{focus_field, input_field, render_totp_section, SheetInput};
use super::draft::{commit_lsb_identity_if_needed, AccountSheetDraft, SheetField};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, hbetween, hstack, icon, labeled_checkbox, mono_txt,
    pill_badge, redact_sensitive_text, text_input_box, txt, vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::{is_japanese, t, AccountView, AppSnapshot, EngineAction, LsbOpStatus};
use crystal_ipc::ServerTarget;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Formats a SHA-256 hex fingerprint (plain or colon-separated) into a compact TOFU summary
/// such as `"ab12c3…9f01e2"`, returning `None` if empty.
pub(super) fn format_tofu_fingerprint(fp: &str) -> Option<String> {
    let clean: String = fp
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .flat_map(char::to_lowercase)
        .collect();
    if clean.is_empty() {
        return None;
    }
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() > 12 {
        let head: String = chars[..6].iter().collect();
        let tail: String = chars[chars.len() - 6..].iter().collect();
        Some(format!("{head}…{tail}"))
    } else {
        Some(clean)
    }
}

pub(super) fn resolve_lsb_op_for_account<'a>(
    status: Option<&'a LsbOpStatus>,
    account_id: &str,
) -> Option<&'a LsbOpStatus> {
    status.filter(|s| !account_id.is_empty() && s.account_id == account_id)
}

pub(super) fn render_private_server_controls(
    acc: &AccountView,
    snap: &AppSnapshot,
    draft: &AccountSheetDraft,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let privacy_on = snap.settings.privacy_mode;
    let preserving_bootloader = draft.is_preserving_bootloader();
    let tls_on = draft.effective_tls();
    let hairpin_on = draft.hairpin;
    let tofu_fp = acc.lsb_cert_fingerprint.as_deref().and_then(format_tofu_fingerprint);
    let op_status = resolve_lsb_op_for_account(snap.lsb_op_status.as_ref(), &acc.id);
    let op_busy = op_status.is_some_and(|s| s.busy);
    let host_placeholder = if draft.opened_in_privacy
        && matches!(
            draft.orig_target,
            ServerTarget::LandSandBoat { .. } | ServerTarget::ExternalBootloader { .. }
        ) {
        t("•••••••• (enter new host or host:port)")
    } else {
        t("127.0.0.1 or play.example.org:54231")
    };

    vstack(12.0)
        .when(preserving_bootloader, |col| {
            col.child(alert_banner(
                theme.ice,
                "icons/shield.svg",
                t("External bootloader target preserved. Enter a new host or host:port below to migrate to native LandSandBoat."),
            ))
        })
        .child(input_field(
            SheetInput {
                id: "field-host",
                label: t("Server host / IP (optional :port)"),
                placeholder: host_placeholder,
                value: &draft.server_host,
                secret: privacy_on,
                focused: draft.active_field == Some(SheetField::ServerHost),
            },
            theme,
            focus_field(SheetField::ServerHost, cx),
        ))
        .when(!preserving_bootloader, |col| {
            col.child(
                vstack(7.0)
                    .child(labeled_checkbox("sheet-lsb-tls-check", t("TLS encryption (modern LandSandBoat v2/v3)"), tls_on, true, theme, cx.listener(move |this, _, _, cx| {
                        this.sheet_draft.tls_override = Some(!tls_on);
                        cx.notify();
                    })))
                    .child(labeled_checkbox("sheet-hairpin-check", t("Hairpin NAT fix (local LAN / self-hosted server)"), hairpin_on, true, theme, cx.listener(|this, _, _, cx| {
                        this.sheet_draft.hairpin = !this.sheet_draft.hairpin;
                        cx.notify();
                    })))
                    .when(!tls_on, |sub| {
                        sub.child(
                            hstack(7.0)
                                .px(px(10.0))
                                .py(px(6.0))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(theme.warn.opacity(0.45))
                                .bg(theme.warn.opacity(0.09))
                                .child(icon("icons/alert.svg", 13.0, 13.0, theme.warn).flex_shrink_0())
                                .child(pill_badge(t("CLEARTEXT"), theme.warn, !is_japanese()))
                                .child(txt(11.5, theme.warn, t("Credentials are sent unencrypted (legacy v1 / Topaz servers only).")).flex_1().min_w_0()),
                        )
                    })
                    .when_some(tofu_fp.filter(|_| tls_on), |sub, short_fp| {
                        sub.child(
                            hbetween(8.0)
                                .flex_wrap()
                                .px(px(10.0))
                                .py(px(6.5))
                                .rounded(px(8.0))
                                .border_1()
                                .border_color(theme.ok.opacity(0.38))
                                .bg(theme.ok.opacity(0.08))
                                .child(
                                    hstack(7.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(icon("icons/shield.svg", 13.0, 13.0, theme.ok).flex_shrink_0())
                                        .child(txt(11.5, theme.sub, t("TLS fingerprint")).min_w_0())
                                        .child(mono_txt(11.5, theme.ink, short_fp).font_weight(FontWeight::SEMIBOLD).flex_shrink_0()),
                                )
                                .child(action_btn("sheet-lsb-reset-trust", t("Reset Trust"), false, theme, cx.listener(move |this, _, _, cx| {
                                    if op_busy {
                                        return;
                                    }
                                    let account_id = this.sheet_draft.account_id.clone();
                                    if !account_id.is_empty() {
                                        this.dispatch(EngineAction::ResetLsbServerTrust { account_id }, cx);
                                    }
                                })).flex_shrink_0().whitespace_nowrap()),
                        )
                    }),
            )
        })
        .child(
            div()
                .flex()
                .gap(px(10.0))
                .child(div().flex_1().min_w_0().child(input_field(
                    SheetInput {
                        id: "field-user",
                        label: t("Username"),
                        placeholder: if acc.has_saved_credentials { t("Saved in vault") } else { t("Server username") },
                        value: &draft.username,
                        secret: privacy_on,
                        focused: draft.active_field == Some(SheetField::Username),
                    },
                    theme,
                    focus_field(SheetField::Username, cx),
                )))
                .child(div().flex_1().min_w_0().child(input_field(
                    SheetInput {
                        id: "field-pass",
                        label: t("Password"),
                        placeholder: if acc.has_saved_credentials { "••••••••••••" } else { t("Password") },
                        value: &draft.password,
                        secret: true,
                        focused: draft.active_field == Some(SheetField::Password),
                    },
                    theme,
                    focus_field(SheetField::Password, cx),
                ))),
        )
        .when(!preserving_bootloader, |col| {
            col.child(render_totp_section(
                acc,
                draft,
                privacy_on,
                t("Authenticator key (optional)"),
                t("Optional Base32 secret or otpauth://totp/... URI for servers with 2FA enabled."),
                theme,
                cx,
            ))
            .child(render_lsb_account_tools(snap, draft, op_status, theme, cx))
        })
}

fn render_lsb_account_tools(
    snap: &AppSnapshot,
    draft: &AccountSheetDraft,
    op_status: Option<&LsbOpStatus>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let op_busy = op_status.is_some_and(|s| s.busy);
    let change_pw_open = draft.lsb_change_pw_open;
    let can_confirm_pw = !op_busy && !draft.lsb_new_password.trim().is_empty();
    vstack(8.0)
        .p(px(11.0))
        .rounded(px(9.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.fill)
        .child(
            hbetween(8.0)
                .flex_wrap()
                .child(hstack(6.0).child(icon("icons/user-plus.svg", 13.0, 13.0, theme.sub).flex_shrink_0()).child(bold_txt(12.0, theme.ink2, t("Server Account Tools"))))
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .child(action_btn("sheet-lsb-create-acc", t("Create Account"), false, theme, cx.listener(move |this, _, _, cx| {
                            if op_busy {
                                return;
                            }
                            if let Some(account_id) = commit_lsb_identity_if_needed(this, cx) {
                                let (username, password) = this.sheet_draft.lsb_create_account_credentials();
                                this.dispatch(EngineAction::CreateLsbAccount { account_id, username, password }, cx);
                            }
                        })).whitespace_nowrap())
                        .child(action_btn("sheet-lsb-toggle-chpw", t("Change Password"), change_pw_open, theme, cx.listener(move |this, _, _, cx| {
                            if this.sheet_draft.lsb_change_pw_open {
                                this.sheet_draft.close_lsb_change_password();
                            } else {
                                this.clear_transient_inputs();
                                this.sheet_draft.lsb_change_pw_open = true;
                                this.sheet_draft.active_field = Some(SheetField::LsbNewPassword);
                                this.sheet_draft.open_dropdown = None;
                            }
                            cx.notify();
                        })).whitespace_nowrap()),
                ),
        )
        .when(change_pw_open, |box_el| {
            box_el.child(
                hstack(8.0)
                    .child(
                        text_input_box(
                            "field-lsb-newpass",
                            TextInput {
                                placeholder: t("New server password"),
                                value: &draft.lsb_new_password,
                                secret: true,
                                focused: draft.active_field == Some(SheetField::LsbNewPassword),
                                height: 36.0,
                            },
                            theme,
                            focus_field(SheetField::LsbNewPassword, cx),
                        )
                        .flex_1()
                        .min_w_0(),
                    )
                    .child(action_btn("sheet-lsb-confirm-chpw", t("Update"), can_confirm_pw, theme, cx.listener(move |this, _, _, cx| {
                        if op_busy {
                            return;
                        }
                        let Some((username, current_password, new_password)) = this.sheet_draft.take_lsb_password_change() else {
                            this.clear_transient_inputs();
                            this.sheet_draft.active_field = Some(SheetField::LsbNewPassword);
                            cx.notify();
                            return;
                        };
                        if let Some(account_id) = commit_lsb_identity_if_needed(this, cx) {
                            this.dispatch(EngineAction::ChangeLsbPassword { account_id, username, current_password, new_password }, cx);
                        } else {
                            cx.notify();
                        }
                    }))),
            )
        })
        .when_some(op_status, |box_el, st| {
            let (tone, ico) = if st.busy {
                (theme.ice, "icons/refresh.svg")
            } else if st.ok {
                (theme.ok, "icons/check.svg")
            } else {
                (theme.danger, "icons/alert.svg")
            };
            box_el.child(alert_banner(tone, ico, redact_sensitive_text(&st.message, snap)))
        })
}
