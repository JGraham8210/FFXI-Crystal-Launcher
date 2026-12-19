mod panes;
mod views;

use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, dropdown_trigger, hbetween, hstack, icon, icon_btn,
    labeled_checkbox, popover_menu, portrait_badge, sanitize_ui_text, text_input_box, txt, vstack,
    TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::{fmt, status};
use crystal_core::{
    t, AppSnapshot, EngineAction, FriendEntry, FriendStatus, MailFolder, PolSocialState,
    PresenceMode, SocialSnapshot,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use panes::{render_blocked_pane, render_mailbox_pane, render_thread_pane, ThreadPaneCtx};
use views::{
    avatar_badge, presence_color, rail_footer_item, render_account_dropdown, render_friend_row,
    render_signed_out_view, section_header, FooterNavSpec,
};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FriendsPane {
    #[default]
    Thread,
    Mailbox,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendsInputField {
    Otp,
    Search,
    AddFriend,
    Subject,
    Composer,
}

#[derive(Debug, Clone, Default)]
pub struct FriendsUiState {
    pub pane: FriendsPane,
    pub selected_friend_id: Option<String>,
    pub mail_folder: MailFolder,
    pub mail_page: usize,
    pub selected_mail_id: Option<String>,
    pub active_input: Option<FriendsInputField>,
    pub otp_draft: String,
    pub search_query: String,
    pub add_friend_open: bool,
    pub add_friend_draft: String,
    pub show_subject: bool,
    pub subject_draft: String,
    pub composer_draft: String,
    pub status_menu_open: bool,
    pub status_options_open: bool,
    pub account_menu_open: bool,
    pub confirm_remove_id: Option<String>,
    pub confirm_block_id: Option<String>,
    pub confirm_delete_mail_id: Option<String>,
    pub collapse_online: bool,
    pub collapse_offline: bool,
    pub collapse_waiting: bool,
}

impl FriendsUiState {
    pub fn active_buf_mut(&mut self) -> Option<&mut String> {
        match self.active_input? {
            FriendsInputField::Otp => Some(&mut self.otp_draft),
            FriendsInputField::Search => Some(&mut self.search_query),
            FriendsInputField::AddFriend => Some(&mut self.add_friend_draft),
            FriendsInputField::Subject if self.show_subject => Some(&mut self.subject_draft),
            FriendsInputField::Subject => None,
            FriendsInputField::Composer => Some(&mut self.composer_draft),
        }
    }

    pub fn toggle_subject(&mut self) {
        self.show_subject = !self.show_subject;
        if self.show_subject {
            self.active_input = Some(FriendsInputField::Subject);
        } else {
            self.subject_draft.clear();
            self.active_input = Some(FriendsInputField::Composer);
        }
    }

    pub fn close_popovers(&mut self) {
        self.status_menu_open = false;
        self.account_menu_open = false;
    }

    pub fn clear_confirmations(&mut self) {
        self.confirm_remove_id = None;
        self.confirm_block_id = None;
        self.confirm_delete_mail_id = None;
    }
}

fn friend_matches_query(friend: &FriendEntry, query_lower: &str) -> bool {
    query_lower.is_empty()
        || friend.handle.to_ascii_lowercase().contains(query_lower)
        || friend.area.to_ascii_lowercase().contains(query_lower)
        || friend
            .character
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains(query_lower))
}

/// Resolves a mailbox message's `peer_handle` (including Privacy Mode `"Friend N"` aliases)
/// to the stable `FriendEntry::id` in `social.friends`, returning `None` for removed,
/// blocked, or non-friend senders so `Mailbox -> Reply` never misdirects Composer focus.
pub fn resolve_reply_friend_id(social: &SocialSnapshot, peer_handle: &str) -> Option<String> {
    social
        .friends
        .iter()
        .find(|f| f.handle.eq_ignore_ascii_case(peer_handle))
        .map(|f| f.id.clone())
}

/// Resolves the active Retail PlayOnline account for Friends sign-in and presence,
/// ignoring deleted/stale `selected_account_id`s and Private Server accounts (`a.is_private`).
pub fn resolve_active_social_account<'a>(
    accounts: &'a [crystal_core::AccountView],
    selected_account_id: Option<&str>,
) -> Option<&'a crystal_core::AccountView> {
    selected_account_id
        .and_then(|id| accounts.iter().find(|a| !a.is_private && a.id == id))
        .or_else(|| accounts.iter().find(|a| !a.is_private))
}

/// Shared friend selection resolver used by both `friends_page.rs` rendering and `input.rs`
/// `Enter`-to-send so active search filters, `Mailbox -> Reply` (which stores stable
/// `FriendEntry::id`), `AddFriend` (which stores a lowercase handle), and default roster
/// selection (`online -> offline -> waiting`) never diverge.
pub fn resolve_selected_friend<'a>(
    social: &'a SocialSnapshot,
    selected_id: Option<&str>,
    search_query: &str,
) -> Option<&'a FriendEntry> {
    let query = search_query.trim().to_ascii_lowercase();
    if let Some(id) = selected_id
        && let Some(found) = social.friends.iter().find(|f| {
            (f.id == id || f.handle.eq_ignore_ascii_case(id)) && friend_matches_query(f, &query)
        })
    {
        return Some(found);
    }
    social
        .friends
        .iter()
        .find(|f| f.status.is_online() && friend_matches_query(f, &query))
        .or_else(|| {
            social
                .friends
                .iter()
                .find(|f| f.status == FriendStatus::Offline && friend_matches_query(f, &query))
        })
        .or_else(|| {
            social
                .friends
                .iter()
                .find(|f| f.status == FriendStatus::Waiting && friend_matches_query(f, &query))
        })
}

/// Two-pane PlayOnline Friends, Presence & Mailbox hub.
pub fn render_friends_page(
    snap: &AppSnapshot,
    ui: &FriendsUiState,
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let social = &snap.social;
    let retail_accounts: Vec<_> = snap.accounts.iter().filter(|a| !a.is_private).collect();
    let active_acc =
        resolve_active_social_account(&snap.accounts, social.selected_account_id.as_deref());

    if !social.state.is_authenticated() {
        return render_signed_out_view(snap, ui, active_acc, &retail_accounts, theme, page_x, cx)
            .into_any_element();
    }

    let in_game_locked = social.state.is_in_game_locked();
    let updated_label = match &social.state {
        PolSocialState::SignedIn { updated_at, .. } => fmt::friends_signed_in_bar(social.friends.len(), updated_at),
        PolSocialState::InGameSuspended { updated_at, .. } => fmt::friends_in_game_bar(social.friends.len(), updated_at),
        _ => String::new(),
    };

    let query = ui.search_query.trim().to_ascii_lowercase();
    let online: Vec<&FriendEntry> = social.friends.iter().filter(|f| f.status.is_online() && friend_matches_query(f, &query)).collect();
    let offline: Vec<&FriendEntry> = social.friends.iter().filter(|f| f.status == FriendStatus::Offline && friend_matches_query(f, &query)).collect();
    let waiting: Vec<&FriendEntry> = social.friends.iter().filter(|f| f.status == FriendStatus::Waiting && friend_matches_query(f, &query)).collect();

    let selected_friend =
        resolve_selected_friend(social, ui.selected_friend_id.as_deref(), &ui.search_query);

    let self_name = active_acc.map(|a| a.display_name.clone()).unwrap_or_else(|| t("Account").into());
    let self_hue = active_acc.map(|a| crystal_core::pol::handle_hue(&a.display_name)).unwrap_or(200);
    let self_dot = if in_game_locked { theme.ice } else { presence_color(social.presence, theme) };
    let self_status_label = if in_game_locked { t("In FINAL FANTASY XI") } else { status::presence_label(social.presence) };
    let auto_away_label = if social.auto_away_mins == 0 {
        t("Auto-Away off").to_string()
    } else {
        fmt::auto_away_after(social.auto_away_mins)
    };

    let active_acc_idx = active_acc.map(|a| a.index);
    let sel_friend_id = selected_friend.map(|f| f.id.as_str());
    let map_rows = |list: &[&FriendEntry], cx: &mut Context<CrystalApp>| -> Vec<AnyElement> {
        list.iter()
            .map(|f| render_friend_row(f, ui.pane == FriendsPane::Thread && sel_friend_id == Some(f.id.as_str()), theme, cx).into_any_element())
            .collect()
    };
    let online_els = map_rows(&online, cx);
    let offline_els = map_rows(&offline, cx);
    let waiting_els = map_rows(&waiting, cx);
    let clean_search = sanitize_ui_text(&ui.search_query, 64, false);
    let clean_add = sanitize_ui_text(&ui.add_friend_draft, 64, false);

    vstack(16.0)
        .id("friends-page")
        .relative()
        .flex_1()
        .min_h_0()
        .px(page_x)
        .py(px(24.0))
        .child(
            hbetween(12.0)
                .child(vstack(2.0).child(bold_txt(24.0, theme.ink, t("PlayOnline friends"))).child(txt(12.5, theme.sub, updated_label)))
                .child(
                    hstack(8.0)
                        .child(action_btn("friends-sign-out", t("Sign out"), false, theme, cx.listener(|this, _, _, cx| {
                            this.friends_ui.close_popovers();
                            this.friends_ui.clear_confirmations();
                            this.dispatch(EngineAction::SocialSignOut, cx);
                        })))
                        .child(action_btn("friends-start-ffxi", if in_game_locked { t("In FFXI") } else { t("▶ Start FFXI") }, !in_game_locked, theme, cx.listener(move |this, _, _, cx| {
                            if in_game_locked { return; }
                            if let Some(idx) = active_acc_idx {
                                this.dispatch(EngineAction::LaunchOne(idx), cx);
                            } else {
                                this.dispatch(EngineAction::LaunchPicked, cx);
                            }
                        }))),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .gap(px(20.0))
                .child(
                    vstack(10.0)
                        .relative()
                        .w(px(276.0))
                        .flex_shrink_0()
                        .min_h_0()
                        .child(
                            hstack(10.0)
                                .px(px(10.0))
                                .py(px(8.0))
                                .rounded(px(10.0))
                                .border_1()
                                .border_color(theme.hairline)
                                .bg(theme.fill)
                                .child({
                                    let self_portrait = active_acc.and_then(|a| a.portrait.as_deref());
                                    let avatar_inner = if let Some(code) = self_portrait {
                                        div()
                                            .relative()
                                            .child(portrait_badge(code, 36.0, theme))
                                            .child(div().absolute().right(px(-1.0)).bottom(px(-1.0)).w(px(10.0)).h(px(10.0)).rounded(px(5.0)).border_2().border_color(theme.bg).bg(self_dot))
                                            .into_any_element()
                                    } else {
                                        avatar_badge(&self_name, self_hue, self_dot, 36.0, theme).into_any_element()
                                    };
                                    div()
                                        .id("friends-self-avatar")
                                        .flex_shrink_0()
                                        .rounded(px(10.0))
                                        .when_some(active_acc_idx, |el, idx| {
                                            el.cursor_pointer().hover(|s| s.opacity(0.86)).on_click(cx.listener(move |this, _, _, cx| {
                                                this.friends_ui.close_popovers();
                                                this.portrait_picker_page = 0;
                                                this.portrait_picker_idx = Some(idx);
                                                cx.notify();
                                            }))
                                        })
                                        .child(avatar_inner)
                                })
                                .child(
                                    vstack(1.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(
                                            hstack(4.0)
                                                .id("friends-acc-switch")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.friends_ui.account_menu_open = !this.friends_ui.account_menu_open;
                                                    this.friends_ui.status_menu_open = false;
                                                    cx.notify();
                                                }))
                                                .child(bold_txt(13.5, theme.ink, self_name.clone()))
                                                .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.faint)),
                                        )
                                        .child(
                                            hstack(4.0)
                                                .id("friends-status-switch")
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if in_game_locked { return; }
                                                    this.friends_ui.status_menu_open = !this.friends_ui.status_menu_open;
                                                    this.friends_ui.account_menu_open = false;
                                                    cx.notify();
                                                }))
                                                .child(txt(12.0, if in_game_locked { theme.ice } else { theme.sub }, self_status_label))
                                                .when(!in_game_locked, |el| el.child(icon("icons/chevron-down.svg", 11.0, 11.0, theme.faint))),
                                        ),
                                )
                                .child(
                                    icon_btn(
                                        "friends-status-opts-btn",
                                        "icons/sliders.svg",
                                        (14.0, 14.0),
                                        (28.0, 28.0),
                                        if ui.status_options_open { theme.ice } else { theme.sub },
                                        theme,
                                        cx.listener(|this, _, _, cx| {
                                            this.friends_ui.status_options_open = !this.friends_ui.status_options_open;
                                            this.friends_ui.close_popovers();
                                            cx.notify();
                                        }),
                                    )
                                    .bg(if ui.status_options_open { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                    .hover(move |s| s.bg(theme.fill2)),
                                ),
                        )
                        .when(ui.status_options_open, |el| {
                            el.child(
                                card(10.0, 8.0, theme)
                                    .child(labeled_checkbox(
                                        "friends-apply-groups",
                                        t("Also set for my groups"),
                                        social.apply_to_groups,
                                        true,
                                        theme,
                                        cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialToggleApplyGroups, cx)),
                                    ))
                                    .child(dropdown_trigger(
                                        "friends-auto-away",
                                        auto_away_label,
                                        false,
                                        34.0,
                                        theme,
                                        cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialCycleAutoAway, cx)),
                                    ))
                                    .child(txt(11.0, theme.faint, t("Applies at the next sign-in."))),
                            )
                        })
                        .child(
                            hstack(6.0)
                                .child(
                                    text_input_box(
                                        "friends-search-input",
                                        TextInput {
                                            placeholder: t("Find a friend..."),
                                            value: &clean_search,
                                            secret: snap.settings.privacy_mode,
                                            focused: ui.active_input == Some(FriendsInputField::Search),
                                            height: 34.0,
                                        },
                                        theme,
                                        cx.listener(|this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.friends_ui.active_input = Some(FriendsInputField::Search);
                                            this.friends_ui.close_popovers();
                                            cx.notify();
                                        }),
                                    )
                                    .flex_1()
                                    .min_w_0()
                                    .when(!ui.search_query.is_empty(), |el| {
                                        el.child(
                                            txt(12.0, theme.faint, "×")
                                                .id("friends-search-clear")
                                                .hover(|s| s.text_color(theme.ink))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.friends_ui.search_query.clear();
                                                    cx.notify();
                                                })),
                                        )
                                    }),
                                )
                                .child(
                                    div()
                                        .id("friends-add-toggle")
                                        .w(px(34.0))
                                        .h(px(34.0))
                                        .rounded(px(8.0))
                                        .border_1()
                                        .border_color(if ui.add_friend_open { theme.ice } else { theme.line })
                                        .bg(if ui.add_friend_open { theme.fill2 } else { theme.fill })
                                        .hover(|s| s.bg(theme.fill2))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if in_game_locked { return; }
                                            this.friends_ui.add_friend_open = !this.friends_ui.add_friend_open;
                                            if this.friends_ui.add_friend_open {
                                                this.friends_ui.active_input = Some(FriendsInputField::AddFriend);
                                            } else if this.friends_ui.active_input == Some(FriendsInputField::AddFriend) {
                                                this.friends_ui.active_input = None;
                                            }
                                            this.friends_ui.close_popovers();
                                            cx.notify();
                                        }))
                                        .child(icon("icons/user-plus.svg", 15.0, 15.0, if in_game_locked { theme.faint } else if ui.add_friend_open { theme.ice } else { theme.ink2 })),
                                ),
                        )
                        .when(ui.add_friend_open && !in_game_locked, |el| {
                            el.child(
                                hstack(6.0)
                                    .p(px(8.0))
                                    .rounded(px(8.0))
                                    .border_1()
                                    .border_color(theme.ice.opacity(0.6))
                                    .bg(theme.fill)
                                    .child(
                                        text_input_box(
                                            "friends-add-input",
                                            TextInput {
                                                placeholder: t("PlayOnline handle..."),
                                                value: &clean_add,
                                                secret: snap.settings.privacy_mode,
                                                focused: ui.active_input == Some(FriendsInputField::AddFriend),
                                                height: 28.0,
                                            },
                                            theme,
                                            cx.listener(|this, _, _, cx| {
                                                this.clear_transient_inputs();
                                                this.friends_ui.active_input = Some(FriendsInputField::AddFriend);
                                                cx.notify();
                                            }),
                                        )
                                        .flex_1()
                                        .min_w_0(),
                                    )
                                    .child(action_btn("friends-add-confirm", t("Add"), true, theme, cx.listener(|this, _, _, cx| {
                                        this.commit_friends_add(cx);
                                    }))),
                            )
                        })
                        .child(
                            vstack(4.0)
                                .id("friends-list-scroll")
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .when(online.is_empty() && offline.is_empty() && waiting.is_empty(), |el| {
                                    el.child(txt(12.5, theme.faint, if query.is_empty() { t("No PlayOnline friends yet. Click + above to add a handle.") } else { t("No friends match your search.") }).px(px(10.0)).py(px(18.0)))
                                })
                                .when(!online_els.is_empty(), |el| {
                                    el.child(section_header("grp-online", t("Online"), online_els.len(), ui.collapse_online, theme, cx.listener(|this, _, _, cx| {
                                        this.friends_ui.collapse_online = !this.friends_ui.collapse_online;
                                        cx.notify();
                                    })))
                                    .when(!ui.collapse_online, |list| list.children(online_els))
                                })
                                .when(!offline_els.is_empty(), |el| {
                                    el.child(section_header("grp-offline", t("Offline"), offline_els.len(), ui.collapse_offline, theme, cx.listener(|this, _, _, cx| {
                                        this.friends_ui.collapse_offline = !this.friends_ui.collapse_offline;
                                        cx.notify();
                                    })))
                                    .when(!ui.collapse_offline, |list| list.children(offline_els))
                                })
                                .when(!waiting_els.is_empty(), |el| {
                                    el.child(section_header("grp-waiting", t("Waiting"), waiting_els.len(), ui.collapse_waiting, theme, cx.listener(|this, _, _, cx| {
                                        this.friends_ui.collapse_waiting = !this.friends_ui.collapse_waiting;
                                        cx.notify();
                                    })))
                                    .when(!ui.collapse_waiting, |list| list.children(waiting_els))
                                }),
                        )
                        .child(
                            vstack(4.0)
                                .pt(px(8.0))
                                .border_t_1()
                                .border_color(theme.hairline)
                                .child(rail_footer_item(
                                    FooterNavSpec { id: "friends-nav-mailbox", ico: "icons/mail.svg", label: t("Mailbox"), count: social.unread_count, accent_badge: true, active: ui.pane == FriendsPane::Mailbox },
                                    theme,
                                    cx.listener(|this, _, _, cx| {
                                        this.friends_ui.pane = FriendsPane::Mailbox;
                                        this.friends_ui.clear_confirmations();
                                        this.friends_ui.close_popovers();
                                        cx.notify();
                                    }),
                                ))
                                .child(rail_footer_item(
                                    FooterNavSpec { id: "friends-nav-blocked", ico: "icons/ban.svg", label: t("Blocked"), count: social.blocked.len(), accent_badge: false, active: ui.pane == FriendsPane::Blocked },
                                    theme,
                                    cx.listener(|this, _, _, cx| {
                                        this.friends_ui.pane = FriendsPane::Blocked;
                                        this.friends_ui.clear_confirmations();
                                        this.friends_ui.close_popovers();
                                        cx.notify();
                                    }),
                                )),
                        )
                        .when(ui.account_menu_open, |el| {
                            el.child(render_account_dropdown(&retail_accounts, active_acc.map(|a| a.id.as_str()), 56.0, theme, cx))
                        })
                        .when(ui.status_menu_open && !in_game_locked, |el| {
                            el.child(
                                popover_menu("friends-status-dropdown", theme)
                                    .top(px(56.0))
                                    .left_0()
                                    .w(px(248.0))
                                    .children(PresenceMode::ALL.into_iter().map(|mode| {
                                        let active = social.presence == mode;
                                        let pres_id = match mode {
                                            PresenceMode::Visible => "pol-pres-visible",
                                            PresenceMode::Away => "pol-pres-away",
                                            PresenceMode::Busy => "pol-pres-busy",
                                            PresenceMode::Invisible => "pol-pres-invisible",
                                        };
                                        hbetween(8.0)
                                            .id(pres_id)
                                            .px(px(10.0))
                                            .py(px(7.0))
                                            .rounded(px(7.0))
                                            .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                            .hover(|s| s.bg(theme.fill2))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.friends_ui.status_menu_open = false;
                                                this.dispatch(EngineAction::SocialSetPresence(mode), cx);
                                            }))
                                            .child(
                                                hstack(8.0)
                                                    .child(div().w(px(8.0)).h(px(8.0)).rounded(px(4.0)).bg(presence_color(mode, theme)))
                                                    .child(txt(12.5, if active { theme.ice_hi } else { theme.ink }, status::presence_label(mode))),
                                            )
                                            .when(active, |r| r.child(txt(12.0, theme.ice, "✓")))
                                    })),
                            )
                        }),
                )
                .child(match ui.pane {
                    FriendsPane::Thread => render_thread_pane(
                        selected_friend,
                        &social.messages,
                        ThreadPaneCtx { self_name: &self_name, self_hue, in_game_locked, privacy_mode: snap.settings.privacy_mode },
                        ui,
                        theme,
                        cx,
                    )
                    .into_any_element(),
                    FriendsPane::Mailbox => render_mailbox_pane(snap, ui, in_game_locked, theme, cx).into_any_element(),
                    FriendsPane::Blocked => render_blocked_pane(&social.blocked, in_game_locked, theme, cx).into_any_element(),
                }),
        )
        .into_any_element()
}


#[cfg(test)]
mod tests {
    use super::*;

    fn sample_friend(slot: usize, handle: &str, status: FriendStatus) -> FriendEntry {
        FriendEntry {
            id: format!("pol-fr-{slot}"),
            handle: handle.to_string(),
            status,
            character: None,
            world: String::new(),
            area: String::new(),
            avatar_hue: 200,
            unread_count: 0,
        }
    }

    #[core::prelude::v1::test]
    fn resolve_selected_friend_matches_id_or_handle_and_prefers_online_fallback() {
        let social = SocialSnapshot {
            state: PolSocialState::SignedOut,
            selected_account_id: None,
            presence: PresenceMode::Visible,
            apply_to_groups: false,
            auto_away_mins: 0,
            online_count: 1,
            unread_count: 0,
            friends: vec![
                sample_friend(0, "Alice", FriendStatus::Offline),
                sample_friend(1, "Bob", FriendStatus::InGame),
                sample_friend(2, "Kupo", FriendStatus::Waiting),
            ],
            messages: Vec::new(),
            blocked: Vec::new(),
        };

        assert_eq!(resolve_selected_friend(&social, None, "").map(|f| f.handle.as_str()), Some("Bob"));
        assert_eq!(resolve_selected_friend(&social, Some("pol-fr-0"), "").map(|f| f.handle.as_str()), Some("Alice"));
        assert_eq!(resolve_selected_friend(&social, Some("kupo"), "").map(|f| f.id.as_str()), Some("pol-fr-2"));
    }

    #[core::prelude::v1::test]
    fn resolve_selected_friend_respects_active_search_filter() {
        let mut char_friend = sample_friend(3, "Shantotto", FriendStatus::Offline);
        char_friend.character = Some("WindurstMage".into());
        char_friend.area = "Port Jeuno".into();
        let social = SocialSnapshot {
            state: PolSocialState::SignedOut,
            selected_account_id: None,
            presence: PresenceMode::Visible,
            apply_to_groups: false,
            auto_away_mins: 0,
            online_count: 1,
            unread_count: 0,
            friends: vec![
                sample_friend(0, "Alice", FriendStatus::Offline),
                sample_friend(1, "Bob", FriendStatus::InGame),
                sample_friend(2, "Kupo", FriendStatus::Waiting),
                char_friend,
            ],
            messages: Vec::new(),
            blocked: Vec::new(),
        };

        // Searching for "alice" while "Bob" is selected must resolve to "Alice", not "Bob".
        assert_eq!(
            resolve_selected_friend(&social, Some("pol-fr-1"), "  ALICE ").map(|f| f.handle.as_str()),
            Some("Alice")
        );
        // Searching by character name or area matches the visible filtered friend.
        assert_eq!(
            resolve_selected_friend(&social, Some("pol-fr-1"), "jeuno").map(|f| f.handle.as_str()),
            Some("Shantotto")
        );
        assert_eq!(
            resolve_selected_friend(&social, None, "windurst").map(|f| f.handle.as_str()),
            Some("Shantotto")
        );
        // Non-matching search must return None rather than sending to a hidden friend.
        assert!(resolve_selected_friend(&social, Some("pol-fr-1"), "zzznomatch").is_none());
    }

    fn sample_social_account(
        index: usize,
        id: &str,
        is_private: bool,
    ) -> crystal_core::AccountView {
        let target = if is_private {
            crystal_ipc::ServerTarget::LandSandBoat {
                name: "LSB".into(),
                host: "127.0.0.1".into(),
                auth_port: 54231,
                data_port: 54230,
                view_port: 54001,
                tls: false,
                hairpin: false,
                fingerprint_sha256: None,
            }
        } else {
            crystal_ipc::ServerTarget::Retail { region: crystal_ipc::Region::Us }
        };
        crystal_core::AccountView {
            index,
            id: id.into(),
            display_name: format!("Acc {index}"),
            raw_name: format!("Acc {index}"),
            pol_id: "ABCD1234".into(),
            checked: true,
            selected: false,
            is_private,
            server_label: "Retail".into(),
            target,
            install_id: "retail-us".into(),
            hook: crystal_ipc::HookLayer::Windower4,
            windower_profile: None,
            ashita_ini: None,
            portrait: None,
            eco: crystal_ipc::EcoMode::Full,
            asset_pool: None,
            effective_asset_pool: crystal_ipc::AssetPoolSize::Stock,
            mute_in_background: false,
            auto_login_slot: None,
            pre_sign_in: None,
            effective_pre_sign_in: false,
            prevent_idle_priority: false,
            block_unfocused_pad: false,
            resolution: (1920, 1080),
            window_mode: 3,
            window_pos: None,
            window_size: None,
            sound_enabled: true,
            virtual_dwords: std::collections::BTreeMap::new(),
            effective_dwords: std::collections::BTreeMap::new(),
            overrides: crystal_core::AccountOverrideDiagnostics::default(),
            pad_flags: [false; 6],
            padsin: [0; 32],
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            session_elapsed_label: None,
            session_started_clock: None,
            has_saved_credentials: true,
            has_totp: false,
            lsb_cert_fingerprint: None,
            lamp: crystal_core::AccountLamp::Ready,
            status_text: "Ready".into(),
            shutting_down: false,
            pre_signing_in: false,
            needs_otp: false,
            telemetry: crystal_ipc::Telemetry::default(),
        }
    }

    #[core::prelude::v1::test]
    fn resolve_reply_friend_id_returns_stable_id_and_rejects_unknown_senders() {
        let masked_social = SocialSnapshot {
            state: PolSocialState::SignedOut,
            selected_account_id: None,
            presence: PresenceMode::Visible,
            apply_to_groups: false,
            auto_away_mins: 0,
            online_count: 1,
            unread_count: 0,
            friends: vec![
                sample_friend(0, "Friend 1", FriendStatus::InGame),
                sample_friend(1, "Friend 2", FriendStatus::Offline),
            ],
            messages: Vec::new(),
            blocked: Vec::new(),
        };
        assert_eq!(
            resolve_reply_friend_id(&masked_social, "friend 2").as_deref(),
            Some("pol-fr-1")
        );
        assert!(resolve_reply_friend_id(&masked_social, "PlayOnline User").is_none());
        assert!(resolve_reply_friend_id(&masked_social, "RemovedHandle").is_none());
    }

    #[core::prelude::v1::test]
    fn resolve_active_social_account_ignores_private_and_deleted_accounts() {
        let accounts = vec![
            sample_social_account(0, "lsb-1", true),
            sample_social_account(1, "ret-1", false),
            sample_social_account(2, "ret-2", false),
        ];
        assert_eq!(
            resolve_active_social_account(&accounts, Some("ret-2")).map(|a| a.id.as_str()),
            Some("ret-2")
        );
        assert_eq!(
            resolve_active_social_account(&accounts, Some("deleted-id")).map(|a| a.id.as_str()),
            Some("ret-1")
        );
        assert_eq!(
            resolve_active_social_account(&accounts, Some("lsb-1")).map(|a| a.id.as_str()),
            Some("ret-1")
        );
        let private_only = vec![sample_social_account(0, "lsb-1", true)];
        assert!(resolve_active_social_account(&private_only, Some("lsb-1")).is_none());
        assert!(resolve_active_social_account(&private_only, None).is_none());
    }

    #[core::prelude::v1::test]
    fn toggling_subject_off_moves_focus_to_composer_and_blocks_hidden_subject_input() {
        let mut ui = FriendsUiState::default();
        ui.toggle_subject();
        assert!(ui.show_subject);
        assert_eq!(ui.active_input, Some(FriendsInputField::Subject));
        ui.active_buf_mut()
            .expect("visible subject must expose buffer")
            .push_str("Secret subject");

        ui.toggle_subject();
        assert!(!ui.show_subject);
        assert!(ui.subject_draft.is_empty());
        assert_eq!(ui.active_input, Some(FriendsInputField::Composer));

        // Even if active_input were somehow left on Subject while hidden, active_buf_mut refuses it.
        ui.active_input = Some(FriendsInputField::Subject);
        assert!(ui.active_buf_mut().is_none());
    }
}
