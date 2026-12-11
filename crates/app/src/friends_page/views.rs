use super::{FriendsInputField, FriendsPane, FriendsUiState};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, card, hbetween, hstack, icon, mono_txt, pill_badge,
    popover_menu, redact_sensitive_text, sanitize_ui_text, text_input_box, txt, vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::status;
use crystal_core::{
    is_japanese, t, AppSnapshot, EngineAction, FriendEntry, FriendStatus, PolSocialState,
    PresenceMode,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) fn pane_shell(theme: SkylineTheme) -> Div {
    vstack(0.0).flex_1().min_w_0().min_h_0().rounded(px(12.0)).border_1().border_color(theme.hairline).bg(theme.fill)
}

pub(super) fn render_signed_out_view(
    snap: &AppSnapshot,
    ui: &FriendsUiState,
    active_acc: Option<&crystal_core::AccountView>,
    retail_accounts: &[&crystal_core::AccountView],
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let connecting = matches!(snap.social.state, PolSocialState::Connecting { .. });
    let err_msg = match &snap.social.state {
        PolSocialState::Error { message, .. } => Some(redact_sensitive_text(message, snap)),
        _ => None,
    };
    let acc_name = active_acc.map(|a| a.display_name.clone()).unwrap_or_else(|| t("No retail account").into());
    let acc_sub = match active_acc {
        Some(a) if a.has_totp => t("Choose the account to sign in · TOTP auto-code ready"),
        Some(a) if a.has_saved_credentials => t("Choose the account to sign in · Vault ready"),
        Some(_) => t("Save PlayOnline credentials in the account editor first"),
        None => t("Add a Retail PlayOnline account to use Friends"),
    };
    let sign_in_acc_id = active_acc.map(|a| a.id.clone());
    let clean_otp = sanitize_ui_text(&ui.otp_draft, 12, false);

    vstack(0.0)
        .id("friends-signed-out")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .py(px(28.0))
        .child(bold_txt(24.0, theme.ink, t("PlayOnline friends")))
        .child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    card(28.0, 16.0, theme)
                        .relative()
                        .w(px(456.0))
                        .rounded(px(14.0))
                        .items_center()
                        .child(
                            div()
                                .w(px(48.0))
                                .h(px(48.0))
                                .rounded(px(24.0))
                                .bg(theme.fill2)
                                .border_1()
                                .border_color(theme.line)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(icon("icons/users.svg", 22.0, 22.0, theme.ice)),
                        )
                        .child(
                            vstack(4.0)
                                .items_center()
                                .child(bold_txt(18.0, theme.ink, t("Your PlayOnline friends")))
                                .child(txt(13.0, theme.sub, t("Sign in to view your PlayOnline friends and mail."))),
                        )
                        .when_some(err_msg, |el, msg| {
                            el.child(alert_banner(theme.danger, "icons/alert.svg", msg).w_full())
                        })
                        .child(
                            hstack(12.0)
                                .id("friends-signin-acc-btn")
                                .w_full()
                                .px(px(12.0))
                                .py(px(10.0))
                                .rounded(px(10.0))
                                .border_1()
                                .border_color(if ui.account_menu_open { theme.ice } else { theme.hairline })
                                .bg(theme.field)
                                .hover(|s| s.bg(theme.fill2))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.friends_ui.account_menu_open = !this.friends_ui.account_menu_open;
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .w(px(34.0))
                                        .h(px(34.0))
                                        .rounded(px(17.0))
                                        .bg(theme.ice.opacity(0.20))
                                        .border_1()
                                        .border_color(theme.ice.opacity(0.45))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(icon("icons/users.svg", 16.0, 16.0, theme.ice_hi)),
                                )
                                .child(
                                    vstack(0.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(hstack(6.0).child(bold_txt(13.5, theme.ink, acc_name)).child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.faint)))
                                        .child(txt(11.5, theme.sub, acc_sub)),
                                ),
                        )
                        .child(
                            hstack(10.0)
                                .w_full()
                                .child(
                                    text_input_box(
                                        "friends-otp-input",
                                        TextInput {
                                            placeholder: t("One-time code (optional)"),
                                            value: &clean_otp,
                                            secret: snap.settings.privacy_mode,
                                            focused: ui.active_input == Some(FriendsInputField::Otp),
                                            height: 38.0,
                                        },
                                        theme,
                                        cx.listener(|this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.friends_ui.active_input = Some(FriendsInputField::Otp);
                                            this.friends_ui.account_menu_open = false;
                                            cx.notify();
                                        }),
                                    )
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(if ui.otp_draft.is_empty() { SkylineTheme::FONT_SANS } else { SkylineTheme::FONT_MONO }),
                                )
                                .child(
                                    action_btn("friends-signin-submit", if connecting { t("Signing in...") } else { t("Sign in to PlayOnline") }, true, theme, cx.listener(move |this, _, _, cx| {
                                        if connecting { return; }
                                        if let Some(ref acc_id) = sign_in_acc_id {
                                            this.commit_friends_sign_in(acc_id.clone(), cx);
                                        }
                                    }))
                                    .whitespace_nowrap(),
                                ),
                        )
                        .when(ui.account_menu_open, |el| {
                            el.child(render_account_dropdown(retail_accounts, active_acc.map(|a| a.id.as_str()), 212.0, theme, cx))
                        }),
                ),
        )
}


pub(super) fn render_account_dropdown(
    retail_accounts: &[&crystal_core::AccountView],
    active_id: Option<&str>,
    top_px: f32,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    popover_menu("friends-acc-dropdown", theme)
        .top(px(top_px))
        .left(px(12.0))
        .right(px(12.0))
        .children(retail_accounts.iter().map(|acc| {
            let aid = acc.id.clone();
            let active = active_id == Some(acc.id.as_str());
            hbetween(8.0)
                .id(SharedString::from(format!("social-acc-pick-{}", acc.id)))
                .px(px(10.0))
                .py(px(8.0))
                .rounded(px(7.0))
                .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                .hover(|s| s.bg(theme.fill2))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.friends_ui.account_menu_open = false;
                    this.dispatch(EngineAction::SocialSelectAccount(aid.clone()), cx);
                }))
                .child(txt(13.0, if active { theme.ice_hi } else { theme.ink }, acc.display_name.clone()).font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }))
                .child({
                    let cred_col = if acc.has_saved_credentials { theme.ok } else { theme.faint };
                    let cred_lbl = if acc.has_saved_credentials { t("Vault") } else { t("No creds") };
                    if is_japanese() {
                        txt(11.0, cred_col, cred_lbl)
                    } else {
                        mono_txt(11.0, cred_col, cred_lbl)
                    }
                })
        }))
}

pub(super) fn render_friend_row(
    f: &FriendEntry,
    selected: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let (fid, handle) = (f.id.clone(), f.handle.clone());
    let safe_handle = sanitize_ui_text(&f.handle, 64, false);
    let safe_sub = sanitize_ui_text(&status::friend_subtitle(f), 80, false);
    hstack(10.0)
        .id(SharedString::from(format!("friend-row-{}", f.id)))
        .px(px(10.0))
        .py(px(8.0))
        .rounded(px(9.0))
        .bg(if selected { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .border_1()
        .border_color(if selected { theme.line } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .hover(|s| s.bg(theme.fill2))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.friends_ui.pane = FriendsPane::Thread;
            this.friends_ui.selected_friend_id = Some(fid.clone());
            this.friends_ui.clear_confirmations();
            this.friends_ui.close_popovers();
            this.dispatch(EngineAction::SocialMarkThreadRead(handle.clone()), cx);
        }))
        .child(avatar_badge(&safe_handle, f.avatar_hue, friend_status_color(f.status, theme), 34.0, theme))
        .child(vstack(0.0).flex_1().min_w_0().child(bold_txt(13.5, theme.ink, safe_handle)).child(txt(11.5, theme.sub, safe_sub)))
        .when(f.unread_count > 0, |el| {
            el.child(pill_badge(f.unread_count.to_string(), theme.ice_hi, true).rounded(px(9.0)).bg(theme.badge))
        })
}

pub(super) fn section_header(
    id: &'static str,
    label: &'static str,
    count: usize,
    collapsed: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    hstack(5.0)
        .id(id)
        .px(px(6.0))
        .pt(px(8.0))
        .pb(px(3.0))
        .cursor_pointer()
        .on_click(on_click)
        .child(icon(if collapsed { "icons/chevron-right.svg" } else { "icons/chevron-down.svg" }, 11.0, 11.0, theme.faint))
        .child(bold_txt(11.5, theme.sub, format!("{}  {count}", t(label))))
}

pub(super) struct FooterNavSpec {
    pub(super) id: &'static str,
    pub(super) ico: &'static str,
    pub(super) label: &'static str,
    pub(super) count: usize,
    pub(super) accent_badge: bool,
    pub(super) active: bool,
}

pub(super) fn rail_footer_item(
    spec: FooterNavSpec,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    hbetween(8.0)
        .id(spec.id)
        .px(px(10.0))
        .py(px(8.0))
        .rounded(px(9.0))
        .bg(if spec.active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .hover(move |s| s.bg(theme.fill2))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            hstack(10.0)
                .child(icon(spec.ico, 15.0, 15.0, if spec.active { theme.ice } else { theme.sub }))
                .child(txt(13.0, if spec.active { theme.ink } else { theme.ink2 }, t(spec.label)).font_weight(if spec.active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })),
        )
        .when(spec.count > 0, |el| {
            el.child(
                mono_txt(11.0, if spec.accent_badge { theme.ice_hi } else { theme.faint }, spec.count.to_string())
                    .px(px(6.5))
                    .py(px(1.0))
                    .rounded(px(9.0))
                    .bg(if spec.accent_badge { theme.badge } else { hsla(0.0, 0.0, 0.0, 0.0) }),
            )
        })
}

pub(super) fn day_divider(label: &str, accent: bool, theme: SkylineTheme) -> impl IntoElement {
    let line_color = if accent { theme.ice.opacity(0.45) } else { theme.hairline };
    hstack(10.0)
        .py(px(8.0))
        .child(div().flex_1().h(px(1.0)).bg(line_color))
        .child(bold_txt(11.0, if accent { theme.ice } else { theme.faint }, label.to_string()))
        .child(div().flex_1().h(px(1.0)).bg(line_color))
}

pub(super) fn avatar_badge(name: &str, hue: u16, dot_color: Hsla, size: f32, theme: SkylineTheme) -> impl IntoElement {
    let initial = name.chars().next().unwrap_or('?').to_ascii_uppercase().to_string();
    let bg = hsla((hue as f32) / 360.0, 0.45, if theme.light { 0.46 } else { 0.36 }, 1.0);
    div()
        .relative()
        .w(px(size))
        .h(px(size))
        .flex_shrink_0()
        .rounded(px(size * 0.5))
        .bg(bg)
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(size * 0.40))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(0xFFFFFF))
        .child(initial)
        .when(dot_color.a > 0.01, |el| {
            el.child(div().absolute().right(px(-1.0)).bottom(px(-1.0)).w(px(10.0)).h(px(10.0)).rounded(px(5.0)).border_2().border_color(theme.bg).bg(dot_color))
        })
}

pub(super) fn presence_color(mode: PresenceMode, theme: SkylineTheme) -> Hsla {
    match mode {
        PresenceMode::Visible => theme.ok,
        PresenceMode::Away => theme.warn,
        PresenceMode::Busy => theme.danger,
        PresenceMode::Invisible => theme.faint,
    }
}

pub(super) fn friend_status_color(status: FriendStatus, theme: SkylineTheme) -> Hsla {
    match status {
        FriendStatus::InGame => theme.ok,
        FriendStatus::OnlineLobby => theme.ice,
        FriendStatus::Away => theme.warn,
        FriendStatus::Offline | FriendStatus::Waiting => theme.faint,
    }
}
