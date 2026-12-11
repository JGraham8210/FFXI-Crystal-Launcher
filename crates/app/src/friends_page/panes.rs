use super::views::{avatar_badge, day_divider, friend_status_color, pane_shell};
use super::{resolve_reply_friend_id, FriendsInputField, FriendsPane, FriendsUiState};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, alert_banner, bold_txt, hbetween, hstack, icon, icon_btn, inline_confirm_bar,
    mono_txt, sanitize_ui_text, text_input_box, txt, vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::{fmt, status};
use crystal_core::{
    is_japanese, phrase, pol_wire_byte_len, t, AppSnapshot, EngineAction, FriendEntry, MailFolder,
    MailMessage, POL_MAX_BODY_BYTES, POL_MAX_SUBJECT_BYTES,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

pub(super) struct ThreadPaneCtx<'a> {
    pub(super) self_name: &'a str,
    pub(super) self_hue: u16,
    pub(super) in_game_locked: bool,
    pub(super) privacy_mode: bool,
}

pub(super) fn render_thread_pane(
    friend: Option<&FriendEntry>,
    all_messages: &[MailMessage],
    ctx: ThreadPaneCtx<'_>,
    ui: &FriendsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let ThreadPaneCtx { self_name, self_hue, in_game_locked, privacy_mode } = ctx;
    let Some(f) = friend else {
        return pane_shell(theme)
            .items_center()
            .justify_center()
            .child(
                vstack(8.0)
                    .items_center()
                    .child(icon("icons/users.svg", 26.0, 26.0, theme.faint))
                    .child(txt(14.0, theme.sub, t("Select a friend or add a PlayOnline handle to message them."))),
            )
            .into_any_element();
    };

    let (friend_id, friend_handle) = (f.id.clone(), f.handle.clone());
    let safe_friend_handle = sanitize_ui_text(&f.handle, 64, false);
    let confirm_remove = ui.confirm_remove_id.as_deref() == Some(f.id.as_str());
    let confirm_block = ui.confirm_block_id.as_deref() == Some(f.id.as_str());
    let thread_msgs: Vec<&MailMessage> = all_messages.iter().filter(|m| m.peer_handle.eq_ignore_ascii_case(&f.handle)).collect();

    let mut timeline: Vec<AnyElement> = Vec::new();
    let mut last_day = String::new();
    let mut unread_divider_drawn = false;
    for msg in &thread_msgs {
        if !msg.day_group.is_empty() && msg.day_group != last_day {
            last_day = sanitize_ui_text(&msg.day_group, 32, false);
            let day_label = match last_day.as_str() {
                "Today" => phrase("Today", "今日"),
                "Yesterday" => phrase("Yesterday", "昨日"),
                other => other,
            };
            timeline.push(day_divider(day_label, false, theme).into_any_element());
        }
        if msg.unread && !msg.from_me && !unread_divider_drawn {
            unread_divider_drawn = true;
            timeline.push(day_divider(t("New messages"), true, theme).into_any_element());
        }
        let sender_label = if msg.from_me { t("You") } else { safe_friend_handle.as_str() };
        let hue = if msg.from_me { self_hue } else { f.avatar_hue };
        let avatar_text = if msg.from_me { self_name } else { safe_friend_handle.as_str() };
        let safe_subject = sanitize_ui_text(&msg.subject, 96, false);
        let safe_body = if privacy_mode {
            "•".repeat(msg.body.chars().count().clamp(4, 24))
        } else {
            sanitize_ui_text(&msg.body, 2048, true)
        };
        timeline.push(
            div()
                .flex()
                .items_start()
                .gap(px(12.0))
                .py(px(6.0))
                .child(avatar_badge(avatar_text, hue, hsla(0.0, 0.0, 0.0, 0.0), 32.0, theme))
                .child(
                    vstack(3.0)
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .flex()
                                .items_baseline()
                                .gap(px(8.0))
                                .child(bold_txt(13.5, if msg.from_me { theme.ice_hi } else { theme.ink }, sender_label.to_string()))
                                .child(mono_txt(11.0, theme.faint, sanitize_ui_text(&msg.timestamp, 32, false))),
                        )
                        .when(!safe_subject.is_empty(), |el| {
                            el.child(bold_txt(12.5, theme.sub, if privacy_mode { "••••••".into() } else { safe_subject }))
                        })
                        .child(txt(13.5, theme.ink2, safe_body)),
                )
                .into_any_element(),
        );
    }

    let body_bytes = pol_wire_byte_len(&ui.composer_draft);
    let subject_bytes = pol_wire_byte_len(&ui.subject_draft);
    let over_body = body_bytes > POL_MAX_BODY_BYTES;
    let over_subject = ui.show_subject && subject_bytes > POL_MAX_SUBJECT_BYTES;
    let over_limit = over_body || over_subject;
    let can_send = !ui.composer_draft.trim().is_empty() && !in_game_locked && !over_limit;

    pane_shell(theme)
        .child(
            hbetween(12.0)
                .px(px(18.0))
                .py(px(14.0))
                .border_b_1()
                .border_color(theme.hairline)
                .child(
                    hstack(12.0)
                        .child(avatar_badge(&safe_friend_handle, f.avatar_hue, friend_status_color(f.status, theme), 36.0, theme))
                        .child(vstack(1.0).child(bold_txt(15.0, theme.ink, safe_friend_handle.clone())).child(txt(12.0, theme.sub, sanitize_ui_text(&status::friend_subtitle(f), 80, false)))),
                )
                .child(
                    hstack(6.0)
                        .child(icon_btn("thread-refresh", "icons/refresh.svg", (15.0, 15.0), (30.0, 30.0), theme.sub, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialRefresh, cx))).hover(move |s| s.bg(theme.fill2)))
                        .when(!in_game_locked, |el| {
                            let (fid_block, fid_rem) = (friend_id.clone(), friend_id.clone());
                            el.child(icon_btn("thread-block", "icons/ban.svg", (15.0, 15.0), (30.0, 30.0), if confirm_block { theme.danger } else { theme.sub }, theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_remove_id = None;
                                this.friends_ui.confirm_block_id = (this.friends_ui.confirm_block_id.as_deref() != Some(fid_block.as_str())).then(|| fid_block.clone());
                                cx.notify();
                            })).hover(move |s| s.bg(theme.fill2)))
                            .child(icon_btn("thread-remove", "icons/user-minus.svg", (15.0, 15.0), (30.0, 30.0), if confirm_remove { theme.danger } else { theme.sub }, theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_block_id = None;
                                this.friends_ui.confirm_remove_id = (this.friends_ui.confirm_remove_id.as_deref() != Some(fid_rem.as_str())).then(|| fid_rem.clone());
                                cx.notify();
                            })).hover(move |s| s.bg(theme.fill2)))
                        }),
                ),
        )
        .when(confirm_block && !in_game_locked, |el| {
            let fid = friend_id.clone();
            el.child(
                hbetween(12.0)
                    .mx(px(16.0))
                    .mt(px(12.0))
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.danger.opacity(0.45))
                    .bg(theme.field)
                    .child(txt(13.0, theme.ink, fmt::block_friend_confirm(&safe_friend_handle)))
                    .child(inline_confirm_bar(
                        "block-friend",
                        "",
                        t("Block"),
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.friends_ui.confirm_block_id = None;
                            this.friends_ui.selected_friend_id = None;
                            this.dispatch(EngineAction::SocialBlockFriend(fid.clone()), cx);
                        }),
                        cx.listener(|this, _, _, cx| {
                            this.friends_ui.confirm_block_id = None;
                            cx.notify();
                        }),
                    )),
            )
        })
        .when(confirm_remove && !in_game_locked, |el| {
            let fid = friend_id.clone();
            el.child(
                hbetween(12.0)
                    .mx(px(16.0))
                    .mt(px(12.0))
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.danger.opacity(0.45))
                    .bg(theme.field)
                    .child(txt(13.0, theme.ink, fmt::remove_friend_confirm(&safe_friend_handle)))
                    .child(inline_confirm_bar(
                        "remove-friend",
                        "",
                        t("Remove"),
                        theme,
                        cx.listener(move |this, _, _, cx| {
                            this.friends_ui.confirm_remove_id = None;
                            this.friends_ui.selected_friend_id = None;
                            this.dispatch(EngineAction::SocialRemoveFriend(fid.clone()), cx);
                        }),
                        cx.listener(|this, _, _, cx| {
                            this.friends_ui.confirm_remove_id = None;
                            cx.notify();
                        }),
                    )),
            )
        })
        .child(
            vstack(6.0)
                .id("friends-thread-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px(px(20.0))
                .py(px(14.0))
                .when(timeline.is_empty(), |el| {
                    el.child(txt(13.0, theme.faint, fmt::no_messages_with(&safe_friend_handle)).py(px(32.0)).flex().justify_center())
                })
                .children(timeline),
        )
        .child(if in_game_locked {
            hstack(14.0)
                .mx(px(16.0))
                .mb(px(16.0))
                .px(px(16.0))
                .py(px(14.0))
                .rounded(px(10.0))
                .border_1()
                .border_color(theme.hairline)
                .bg(theme.field)
                .child(div().w(px(34.0)).h(px(34.0)).flex_shrink_0().rounded(px(17.0)).bg(theme.fill2).flex().items_center().justify_center().child(icon("icons/gamepad.svg", 17.0, 17.0, theme.ice)))
                .child(vstack(2.0).flex_1().min_w_0().child(bold_txt(13.5, theme.ink, t("FINAL FANTASY XI is running"))).child(txt(12.0, theme.sub, t("Messages and friend changes open again when FINAL FANTASY XI closes."))))
                .into_any_element()
        } else {
            let peer_for_send = friend_handle.clone();
            let subject_focused = ui.active_input == Some(FriendsInputField::Subject);
            let composer_focused = ui.active_input == Some(FriendsInputField::Composer);
            let composer_lines: Vec<String> = if ui.composer_draft.is_empty() {
                Vec::new()
            } else {
                let raw = if privacy_mode {
                    ui.composer_draft.chars().map(|c| if c == '\n' { '\n' } else { '•' }).collect::<String>()
                } else {
                    ui.composer_draft.clone()
                };
                let mut lines: Vec<String> = raw.split('\n').map(String::from).collect();
                if composer_focused && let Some(last) = lines.last_mut() {
                    last.push('|');
                }
                lines
            };
            let byte_color = if over_limit { theme.danger } else if body_bytes >= 900 || (ui.show_subject && subject_bytes >= 40) { theme.warn } else { theme.faint };
            let show_subj_bytes = ui.show_subject && (subject_bytes >= 36 || over_subject);
            let byte_label = if show_subj_bytes {
                fmt::mail_bytes_with_subj(subject_bytes, POL_MAX_SUBJECT_BYTES, body_bytes, POL_MAX_BODY_BYTES)
            } else {
                format!("{body_bytes} / {POL_MAX_BODY_BYTES} B")
            };

            vstack(8.0)
                .px(px(16.0))
                .pb(px(14.0))
                .pt(px(8.0))
                .when(ui.show_subject, |el| {
                    el.child(
                        text_input_box(
                            "friends-subject-input",
                            TextInput {
                                placeholder: t("Subject (optional)"),
                                value: &ui.subject_draft,
                                secret: privacy_mode,
                                focused: subject_focused,
                                height: 34.0,
                            },
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.friends_ui.active_input = Some(FriendsInputField::Subject);
                                cx.notify();
                            }),
                        )
                        .when(over_subject, |b| b.border_color(theme.danger))
                        .when(subject_bytes > 0, |row| {
                            row.child(mono_txt(10.5, if over_subject { theme.danger } else { theme.faint }, format!("{subject_bytes}/{POL_MAX_SUBJECT_BYTES}")).flex_shrink_0())
                        }),
                    )
                })
                .child(
                    div()
                        .id("friends-composer-input")
                        .min_h(px(48.0))
                        .px(px(12.0))
                        .py(px(9.0))
                        .rounded(px(10.0))
                        .border_1()
                        .border_color(if over_body { theme.danger } else if composer_focused { theme.ice } else { theme.line })
                        .bg(theme.field)
                        .flex()
                        .items_end()
                        .gap(px(10.0))
                        .cursor_text()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_transient_inputs();
                            this.friends_ui.active_input = Some(FriendsInputField::Composer);
                            this.friends_ui.close_popovers();
                            cx.notify();
                        }))
                        .child(
                            vstack(2.0)
                                .id("friends-composer-lines")
                                .flex_1()
                                .min_w_0()
                                .max_h(px(120.0))
                                .overflow_y_scroll()
                                .py(px(4.0))
                                .child(if composer_lines.is_empty() {
                                    txt(13.0, theme.faint, if composer_focused { "|" } else { t("Write a PlayOnline message...") }).line_height(px(18.5)).into_any_element()
                                } else {
                                    vstack(0.0)
                                        .children(composer_lines.into_iter().map(|line| {
                                            txt(13.0, theme.ink, if line.is_empty() { " ".to_string() } else { line }).min_h(px(18.5)).line_height(px(18.5))
                                        }))
                                        .into_any_element()
                                }),
                        )
                        .child(
                            div()
                                .id("friends-send-btn")
                                .flex_shrink_0()
                                .w(px(34.0))
                                .h(px(34.0))
                                .rounded(px(8.0))
                                .bg(if can_send { theme.ice } else { theme.fill2 })
                                .hover(|s| s.opacity(0.9))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.commit_friends_send(peer_for_send.clone(), cx);
                                }))
                                .child(icon("icons/send.svg", 15.0, 15.0, if can_send { theme.ice_ink } else { theme.faint })),
                        ),
                )
                .child(
                    hbetween(8.0)
                        .flex_wrap()
                        .child(
                            bold_txt(12.0, theme.ice, if ui.show_subject { t("Remove subject") } else { t("Add subject") })
                                .id("friends-toggle-subject")
                                .whitespace_nowrap()
                                .hover(|s| s.text_color(theme.ice_hi))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.friends_ui.show_subject = !this.friends_ui.show_subject;
                                    if this.friends_ui.show_subject {
                                        this.friends_ui.active_input = Some(FriendsInputField::Subject);
                                    } else {
                                        this.friends_ui.subject_draft.clear();
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            hstack(10.0)
                                .flex_wrap()
                                .child(
                                    txt(
                                        11.0,
                                        theme.faint,
                                        phrase("Enter to send · Shift+Enter for a new line", "Enter送信 · Shift+Enter改行"),
                                    )
                                    .whitespace_nowrap(),
                                )
                                .child(
                                    (if show_subj_bytes && is_japanese() {
                                        txt(11.0, byte_color, byte_label)
                                    } else {
                                        mono_txt(11.0, byte_color, byte_label)
                                    })
                                    .whitespace_nowrap()
                                    .font_weight(if over_limit { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
                                ),
                        ),
                )
                .into_any_element()
        })
        .into_any_element()
}

pub(super) fn render_mailbox_pane(
    snap: &AppSnapshot,
    ui: &FriendsUiState,
    in_game_locked: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let folder = ui.mail_folder;
    let folder_msgs: Vec<&MailMessage> = snap.social.messages.iter().rev().filter(|m| m.folder == folder).collect();
    const MAIL_PAGE_SIZE: usize = 15;
    let total_msgs = folder_msgs.len();
    let total_pages = total_msgs.div_ceil(MAIL_PAGE_SIZE).max(1);
    let page = ui.mail_page.min(total_pages - 1);
    let page_msgs: Vec<&MailMessage> = folder_msgs.iter().skip(page * MAIL_PAGE_SIZE).take(MAIL_PAGE_SIZE).copied().collect();
    let selected_msg = ui
        .selected_mail_id
        .as_deref()
        .and_then(|id| folder_msgs.iter().find(|m| m.id == id).copied())
        .or_else(|| page_msgs.first().copied());

    pane_shell(theme)
        .child(
            hbetween(12.0)
                .px(px(18.0))
                .py(px(14.0))
                .border_b_1()
                .border_color(theme.hairline)
                .child(
                    hstack(12.0)
                        .flex_1()
                        .min_w_0()
                        .child(icon("icons/mail.svg", 18.0, 18.0, theme.ice).flex_shrink_0())
                        .child(vstack(1.0).flex_1().min_w_0().child(bold_txt(15.0, theme.ink, t("Mailbox"))).child(txt(12.0, theme.sub, t("All your stored PlayOnline mail, from friends and others.")))),
                )
                .child(icon_btn("mailbox-refresh", "icons/refresh.svg", (15.0, 15.0), (30.0, 30.0), theme.sub, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialRefresh, cx))).flex_shrink_0().hover(move |s| s.bg(theme.fill2))),
        )
        .when(snap.social.unread_count > 0, |el| {
            el.child(
                alert_banner(theme.ice, "icons/mail.svg", t("New PlayOnline mail has arrived. Open Inbox to read it."))
                    .mx(px(18.0))
                    .mt(px(12.0))
                    .bg(theme.field),
            )
        })
        .child(
            hbetween(12.0)
                .px(px(18.0))
                .pt(px(12.0))
                .pb(px(10.0))
                .child(hstack(6.0).children([MailFolder::Inbox, MailFolder::Sent, MailFolder::Archived].into_iter().map(|f| {
                    let active = folder == f;
                    let tab_id = match f {
                        MailFolder::Inbox => "mail-tab-inbox",
                        MailFolder::Sent => "mail-tab-sent",
                        MailFolder::Archived => "mail-tab-archived",
                    };
                    txt(12.5, if active { theme.ice_hi } else { theme.sub }, status::mail_folder_label(f))
                        .id(tab_id)
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(7.0))
                        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                        .hover(|s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.friends_ui.mail_folder = f;
                            this.friends_ui.mail_page = 0;
                            this.friends_ui.selected_mail_id = None;
                            cx.notify();
                        }))
                })))
                .child(if is_japanese() {
                    txt(11.5, theme.faint, fmt::messages_count(folder_msgs.len()))
                } else {
                    mono_txt(11.5, theme.faint, fmt::messages_count(folder_msgs.len()))
                }),
        )
        .when_some(selected_msg, |el, msg| {
            let (mail_id, mail_id_ask) = (msg.id.clone(), msg.id.clone());
            let reply_friend_id = resolve_reply_friend_id(&snap.social, &msg.peer_handle);
            let confirming_mail_del = ui.confirm_delete_mail_id.as_deref() == Some(msg.id.as_str());
            let privacy_on = snap.settings.privacy_mode;
            let next_folder = if msg.folder == MailFolder::Archived { MailFolder::Inbox } else { MailFolder::Archived };
            let archive_label = if msg.folder == MailFolder::Archived { t("Move to Inbox") } else { t("Archive") };
            let safe_peer = sanitize_ui_text(&msg.peer_handle, 64, false);
            let header_peer = if msg.from_me { fmt::mail_peer_to(&safe_peer) } else { fmt::mail_peer_from(&safe_peer) };
            let safe_subj = if msg.subject.is_empty() { t("No subject").into() } else if privacy_on { "••••••".into() } else { sanitize_ui_text(&msg.subject, 96, false) };
            let safe_body = if privacy_on { "•".repeat(msg.body.chars().count().clamp(4, 24)) } else { sanitize_ui_text(&msg.body, 2048, true) };
            el.child(
                vstack(6.0)
                    .mx(px(18.0))
                    .mb(px(10.0))
                    .p(px(14.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.hairline)
                    .bg(theme.field)
                    .child(
                        hbetween(8.0)
                            .flex_wrap()
                            .child(div().flex().items_baseline().gap(px(8.0)).min_w_0().child(bold_txt(13.5, theme.ink, header_peer).min_w_0()).child(mono_txt(11.0, theme.faint, sanitize_ui_text(&msg.timestamp, 32, false)).flex_shrink_0()))
                            .child(
                                hstack(6.0)
                                    .when_some(
                                        reply_friend_id.filter(|_| !in_game_locked && !confirming_mail_del),
                                        |acts, fid| {
                                            acts.child(action_btn("mail-reply", t("Reply"), false, theme, cx.listener(move |this, _, _, cx| {
                                                this.clear_transient_inputs();
                                                this.friends_ui.clear_confirmations();
                                                this.friends_ui.search_query.clear();
                                                this.friends_ui.pane = FriendsPane::Thread;
                                                this.friends_ui.selected_friend_id = Some(fid.clone());
                                                this.friends_ui.active_input = Some(FriendsInputField::Composer);
                                                cx.notify();
                                            })))
                                        },
                                    )
                                    .when(!confirming_mail_del, |acts| {
                                        let mid = mail_id.clone();
                                        acts.child(action_btn("mail-archive", archive_label, false, theme, cx.listener(move |this, _, _, cx| {
                                            this.friends_ui.confirm_delete_mail_id = None;
                                            this.dispatch(EngineAction::SocialSetMailFolder { mail_id: mid.clone(), folder: next_folder }, cx);
                                        })))
                                        .child(icon_btn("mail-delete", "icons/trash.svg", (15.0, 15.0), (30.0, 30.0), theme.danger, theme, cx.listener(move |this, _, _, cx| {
                                            this.friends_ui.confirm_delete_mail_id = Some(mail_id_ask.clone());
                                            cx.notify();
                                        })).hover(move |s| s.bg(theme.fill2)))
                                    })
                                    .when(confirming_mail_del, |acts| {
                                        acts.child(inline_confirm_bar(
                                            "mail-delete",
                                            t("Delete mail?"),
                                            t("Delete"),
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                this.friends_ui.confirm_delete_mail_id = None;
                                                this.friends_ui.selected_mail_id = None;
                                                this.dispatch(EngineAction::SocialDeleteMail(mail_id.clone()), cx);
                                            }),
                                            cx.listener(|this, _, _, cx| {
                                                this.friends_ui.confirm_delete_mail_id = None;
                                                cx.notify();
                                            }),
                                        ))
                                    }),
                            ),
                    )
                    .child(bold_txt(12.5, theme.sub, safe_subj))
                    .child(txt(13.0, theme.ink2, safe_body)),
            )
        })
        .child(
            vstack(2.0)
                .id("mailbox-list-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px(px(14.0))
                .pb(px(14.0))
                .when(folder_msgs.is_empty(), |el| {
                    el.child(txt(13.0, theme.faint, fmt::no_messages_in_folder(folder.label())).py(px(32.0)).flex().justify_center())
                })
                .children(page_msgs.into_iter().map(|m| {
                    let mid = m.id.clone();
                    let active = selected_msg.is_some_and(|s| s.id == m.id);
                    let safe_peer = sanitize_ui_text(&m.peer_handle, 64, false);
                    let hue = crystal_core::pol::handle_hue(&safe_peer);
                    let label = if m.from_me { fmt::mail_peer_to(&safe_peer) } else { fmt::mail_peer_from(&safe_peer) };
                    let row_subj = if m.subject.is_empty() { t("No subject").into() } else if snap.settings.privacy_mode { "••••••".into() } else { sanitize_ui_text(&m.subject, 96, false) };
                    hstack(10.0)
                        .id(SharedString::from(format!("mail-row-{}", m.id)))
                        .px(px(10.0))
                        .py(px(9.0))
                        .rounded(px(9.0))
                        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                        .hover(|s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.friends_ui.confirm_delete_mail_id = None;
                            this.friends_ui.selected_mail_id = Some(mid.clone());
                            this.dispatch(EngineAction::SocialMarkMailRead(mid.clone()), cx);
                        }))
                        .child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(if m.unread { theme.ice } else { hsla(0.0, 0.0, 0.0, 0.0) }))
                        .child(avatar_badge(&safe_peer, hue, hsla(0.0, 0.0, 0.0, 0.0), 30.0, theme))
                        .child(
                            vstack(0.0)
                                .flex_1()
                                .min_w_0()
                                .child(txt(13.0, theme.ink, label).font_weight(if m.unread { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }))
                                .child(txt(12.0, theme.sub, row_subj)),
                        )
                        .child(icon("icons/chevron-right.svg", 13.0, 13.0, theme.faint))
                }))
                .when(total_msgs > MAIL_PAGE_SIZE, |el| {
                    let (has_prev, has_next) = (page > 0, page + 1 < total_pages);
                    let page_str = fmt::page_of(page + 1, total_pages);
                    el.child(
                        hbetween(10.0)
                            .pt(px(10.0))
                            .px(px(4.0))
                            .child(
                                action_btn("mail-page-prev", t("← Previous"), false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_prev {
                                        this.friends_ui.mail_page = page - 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_prev, |b| b.opacity(0.42)),
                            )
                            .child(if is_japanese() { txt(11.5, theme.sub, page_str) } else { mono_txt(11.5, theme.sub, page_str) })
                            .child(
                                action_btn("mail-page-next", t("Next →"), false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_next {
                                        this.friends_ui.mail_page = page + 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_next, |b| b.opacity(0.42)),
                            ),
                    )
                }),
        )
}

pub(super) fn render_blocked_pane(
    blocked: &[crystal_core::BlockedEntry],
    in_game_locked: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    pane_shell(theme)
        .child(
            hstack(12.0)
                .px(px(18.0))
                .py(px(14.0))
                .border_b_1()
                .border_color(theme.hairline)
                .child(icon("icons/ban.svg", 18.0, 18.0, theme.sub))
                .child(vstack(1.0).child(bold_txt(15.0, theme.ink, t("Blocked"))).child(txt(12.0, theme.sub, t("People you block can't message you.")))),
        )
        .child(
            vstack(8.0)
                .id("blocked-list-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(16.0))
                .when(blocked.is_empty(), |el| {
                    el.child(txt(13.0, theme.faint, t("You haven't blocked anyone.")).py(px(32.0)).flex().justify_center())
                })
                .children(blocked.iter().map(|b| {
                    let bid = b.id.clone();
                    let safe_handle = sanitize_ui_text(&b.handle, 64, false);
                    hbetween(12.0)
                        .px(px(12.0))
                        .py(px(10.0))
                        .rounded(px(10.0))
                        .border_1()
                        .border_color(theme.hairline)
                        .bg(theme.field)
                        .child(hstack(10.0).child(avatar_badge(&safe_handle, b.avatar_hue, hsla(0.0, 0.0, 0.0, 0.0), 32.0, theme)).child(bold_txt(13.5, theme.ink, safe_handle)))
                        .when(!in_game_locked, |el| {
                            el.child(action_btn(SharedString::from(format!("unblock-{}", b.id)), t("Unblock"), false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::SocialUnblock(bid.clone()), cx);
                            })))
                        })
                })),
        )
}
