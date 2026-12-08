use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, danger_btn, hbetween, hstack, icon, mono_txt, portrait_badge,
    redact_sensitive_text, sanitize_ui_text, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::{
    pol_wire_byte_len, AppSnapshot, EngineAction, FriendEntry, FriendStatus, MailFolder,
    MailMessage, PolSocialState, PresenceMode, SocialSnapshot, POL_MAX_BODY_BYTES,
    POL_MAX_SUBJECT_BYTES,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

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
            FriendsInputField::Subject => Some(&mut self.subject_draft),
            FriendsInputField::Composer => Some(&mut self.composer_draft),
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

/// Shared friend selection resolver used by both `friends_page.rs` rendering and `main.rs`
/// `Enter`-to-send so `Mailbox -> Reply` (which stores a lowercase handle) and default roster
/// selection (`online -> offline -> waiting`) never diverge.
pub fn resolve_selected_friend<'a>(
    social: &'a SocialSnapshot,
    selected_id: Option<&str>,
) -> Option<&'a FriendEntry> {
    if let Some(id) = selected_id
        && let Some(found) = social
            .friends
            .iter()
            .find(|f| f.id == id || f.handle.eq_ignore_ascii_case(id))
    {
        return Some(found);
    }
    social
        .friends
        .iter()
        .find(|f| f.status.is_online())
        .or_else(|| social.friends.iter().find(|f| f.status == FriendStatus::Offline))
        .or_else(|| social.friends.iter().find(|f| f.status == FriendStatus::Waiting))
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
    let active_acc = social
        .selected_account_id
        .as_deref()
        .and_then(|id| snap.accounts.iter().find(|a| a.id == id))
        .or_else(|| retail_accounts.first().copied())
        .or_else(|| snap.accounts.first());

    if !social.state.is_authenticated() {
        return render_signed_out_view(snap, ui, active_acc, &retail_accounts, theme, page_x, cx)
            .into_any_element();
    }

    let in_game_locked = social.state.is_in_game_locked();
    let updated_label = match &social.state {
        PolSocialState::SignedIn { updated_at, .. } => {
            format!(
                "Signed in to PlayOnline · {} friends · Updated {updated_at}",
                social.friends.len()
            )
        }
        PolSocialState::InGameSuspended { updated_at, .. } => {
            format!(
                "FFXI session active · {} friends · Updated {updated_at}",
                social.friends.len()
            )
        }
        _ => String::new(),
    };

    let query = ui.search_query.trim().to_ascii_lowercase();
    let matches_query = |f: &&FriendEntry| -> bool {
        if query.is_empty() {
            return true;
        }
        f.handle.to_ascii_lowercase().contains(&query)
            || f.area.to_ascii_lowercase().contains(&query)
            || f.character
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains(&query))
    };

    let online: Vec<&FriendEntry> = social
        .friends
        .iter()
        .filter(|f| f.status.is_online() && matches_query(f))
        .collect();
    let offline: Vec<&FriendEntry> = social
        .friends
        .iter()
        .filter(|f| f.status == FriendStatus::Offline && matches_query(f))
        .collect();
    let waiting: Vec<&FriendEntry> = social
        .friends
        .iter()
        .filter(|f| f.status == FriendStatus::Waiting && matches_query(f))
        .collect();

    let selected_friend: Option<&FriendEntry> = if query.is_empty() {
        resolve_selected_friend(social, ui.selected_friend_id.as_deref())
    } else {
        ui.selected_friend_id
            .as_deref()
            .and_then(|id| {
                social
                    .friends
                    .iter()
                    .find(|f| (f.id == id || f.handle.eq_ignore_ascii_case(id)) && matches_query(f))
            })
            .or_else(|| online.first().copied())
            .or_else(|| offline.first().copied())
            .or_else(|| waiting.first().copied())
    };

    let self_name = active_acc
        .map(|a| a.display_name.clone())
        .unwrap_or_else(|| "Account".into());
    let self_hue = active_acc
        .map(|a| crystal_core::pol::handle_hue(&a.display_name))
        .unwrap_or(200);
    let self_dot = if in_game_locked {
        theme.ice
    } else {
        presence_color(social.presence, theme)
    };
    let self_status_label = if in_game_locked {
        "In FINAL FANTASY XI"
    } else {
        social.presence.label()
    };

    let auto_away_label = if social.auto_away_mins == 0 {
        "Auto-Away off".to_string()
    } else {
        format!("Auto-Away after {} min", social.auto_away_mins)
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

    vstack(16.0)
        .id("friends-page")
        .relative()
        .flex_1()
        .min_h_0()
        .px(page_x)
        .py(px(24.0))
        .child(
            hbetween(12.0)
                .child(vstack(2.0).child(bold_txt(24.0, theme.ink, "PlayOnline friends")).child(txt(12.5, theme.sub, updated_label)))
                .child(
                    hstack(8.0)
                        .child(action_btn("friends-sign-out", "Sign out", false, theme, cx.listener(|this, _, _, cx| {
                            this.friends_ui.close_popovers();
                            this.friends_ui.clear_confirmations();
                            this.dispatch(EngineAction::SocialSignOut, cx);
                        })))
                        .child(action_btn("friends-start-ffxi", if in_game_locked { "In FFXI" } else { "▶ Start FFXI" }, !in_game_locked, theme, cx.listener(move |this, _, _, cx| {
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
                                            .child(
                                                div()
                                                    .absolute()
                                                    .right(px(-1.0))
                                                    .bottom(px(-1.0))
                                                    .w(px(10.0))
                                                    .h(px(10.0))
                                                    .rounded(px(5.0))
                                                    .border_2()
                                                    .border_color(theme.bg)
                                                    .bg(self_dot),
                                            )
                                            .into_any_element()
                                    } else {
                                        avatar_badge(&self_name, self_hue, self_dot, 36.0, theme)
                                            .into_any_element()
                                    };
                                    div()
                                        .id("friends-self-avatar")
                                        .flex_shrink_0()
                                        .rounded(px(10.0))
                                        .when_some(active_acc_idx, |el, idx| {
                                            el.cursor_pointer()
                                                .hover(|s| s.opacity(0.86))
                                                .on_click(cx.listener(move |this, _, _, cx| {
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
                                    div()
                                        .id("friends-status-opts-btn")
                                        .w(px(28.0))
                                        .h(px(28.0))
                                        .rounded(px(7.0))
                                        .bg(if ui.status_options_open { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
                                        .hover(|s| s.bg(theme.fill2))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.friends_ui.status_options_open = !this.friends_ui.status_options_open;
                                            this.friends_ui.close_popovers();
                                            cx.notify();
                                        }))
                                        .child(icon("icons/sliders.svg", 14.0, 14.0, if ui.status_options_open { theme.ice } else { theme.sub })),
                                ),
                        )
                        .when(ui.status_options_open, |el| {
                            el.child(
                                card(10.0, 8.0, theme)
                                    .child(
                                        hstack(8.0)
                                            .id("friends-apply-groups")
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialToggleApplyGroups, cx)))
                                            .child(
                                                div()
                                                    .w(px(16.0))
                                                    .h(px(16.0))
                                                    .rounded(px(4.0))
                                                    .border_1()
                                                    .border_color(if social.apply_to_groups { theme.ice } else { theme.line })
                                                    .bg(if social.apply_to_groups { theme.ice } else { theme.field })
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .when(social.apply_to_groups, |c| c.child(icon("icons/check.svg", 11.0, 11.0, theme.ice_ink))),
                                            )
                                            .child(txt(12.5, theme.ink2, "Also set for my groups")),
                                    )
                                    .child(
                                        hbetween(6.0)
                                            .id("friends-auto-away")
                                            .px(px(10.0))
                                            .py(px(7.0))
                                            .rounded(px(8.0))
                                            .border_1()
                                            .border_color(theme.line)
                                            .bg(theme.field)
                                            .hover(|s| s.bg(theme.fill2))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialCycleAutoAway, cx)))
                                            .child(txt(12.5, theme.ink, auto_away_label))
                                            .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.faint)),
                                    )
                                    .child(txt(11.0, theme.faint, "Applies at the next sign-in.")),
                            )
                        })
                        .child(
                            hstack(6.0)
                                .child(
                                    hstack(6.0)
                                        .id("friends-search-input")
                                        .flex_1()
                                        .min_w_0()
                                        .h(px(34.0))
                                        .px(px(10.0))
                                        .rounded(px(8.0))
                                        .border_1()
                                        .border_color(if ui.active_input == Some(FriendsInputField::Search) { theme.ice } else { theme.line })
                                        .bg(theme.field)
                                        .cursor_text()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.friends_ui.active_input = Some(FriendsInputField::Search);
                                            this.friends_ui.close_popovers();
                                            cx.notify();
                                        }))
                                        .child(
                                            txt(
                                                12.5,
                                                if ui.search_query.is_empty() { theme.faint } else { theme.ink },
                                                if ui.search_query.is_empty() {
                                                    "Find a friend...".into()
                                                } else if snap.settings.privacy_mode {
                                                    "•".repeat(ui.search_query.chars().count())
                                                } else {
                                                    sanitize_ui_text(&ui.search_query, 64, false)
                                                },
                                            )
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden(),
                                        )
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
                                        hstack(0.0)
                                            .id("friends-add-input")
                                            .flex_1()
                                            .min_w_0()
                                            .h(px(28.0))
                                            .px(px(8.0))
                                            .rounded(px(6.0))
                                            .bg(theme.field)
                                            .border_1()
                                            .border_color(if ui.active_input == Some(FriendsInputField::AddFriend) { theme.ice } else { theme.line })
                                            .cursor_text()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.clear_transient_inputs();
                                                this.friends_ui.active_input = Some(FriendsInputField::AddFriend);
                                                cx.notify();
                                            }))
                                            .text_size(px(12.0))
                                            .text_color(if ui.add_friend_draft.is_empty() { theme.faint } else { theme.ink })
                                            .child(if ui.add_friend_draft.is_empty() {
                                                "PlayOnline handle...".into()
                                            } else if snap.settings.privacy_mode {
                                                "•".repeat(ui.add_friend_draft.chars().count())
                                            } else {
                                                sanitize_ui_text(&ui.add_friend_draft, 64, false)
                                            }),
                                    )
                                    .child(action_btn("friends-add-confirm", "Add", true, theme, cx.listener(|this, _, _, cx| {
                                        let handle = this.friends_ui.add_friend_draft.trim().to_string();
                                        if !handle.is_empty() {
                                            this.friends_ui.add_friend_draft.clear();
                                            this.friends_ui.add_friend_open = false;
                                            this.friends_ui.active_input = None;
                                            this.friends_ui.selected_friend_id = Some(handle.to_ascii_lowercase());
                                            this.friends_ui.pane = FriendsPane::Thread;
                                            this.dispatch(EngineAction::SocialAddFriend(handle), cx);
                                        }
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
                                    el.child(txt(12.5, theme.faint, if query.is_empty() { "No PlayOnline friends yet. Click + above to add a handle." } else { "No friends match your search." }).px(px(10.0)).py(px(18.0)))
                                })
                                .when(!online_els.is_empty(), |el| {
                                    el.child(section_header("grp-online", "Online", online_els.len(), ui.collapse_online, theme, cx.listener(|this, _, _, cx| {
                                        this.friends_ui.collapse_online = !this.friends_ui.collapse_online;
                                        cx.notify();
                                    })))
                                    .when(!ui.collapse_online, |list| list.children(online_els))
                                })
                                .when(!offline_els.is_empty(), |el| {
                                    el.child(section_header("grp-offline", "Offline", offline_els.len(), ui.collapse_offline, theme, cx.listener(|this, _, _, cx| {
                                        this.friends_ui.collapse_offline = !this.friends_ui.collapse_offline;
                                        cx.notify();
                                    })))
                                    .when(!ui.collapse_offline, |list| list.children(offline_els))
                                })
                                .when(!waiting_els.is_empty(), |el| {
                                    el.child(section_header("grp-waiting", "Waiting", waiting_els.len(), ui.collapse_waiting, theme, cx.listener(|this, _, _, cx| {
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
                                .child(rail_footer_item("friends-nav-mailbox", "icons/mail.svg", "Mailbox", social.unread_count, true, ui.pane == FriendsPane::Mailbox, theme, cx.listener(|this, _, _, cx| {
                                    this.friends_ui.pane = FriendsPane::Mailbox;
                                    this.friends_ui.clear_confirmations();
                                    this.friends_ui.close_popovers();
                                    cx.notify();
                                })))
                                .child(rail_footer_item("friends-nav-blocked", "icons/ban.svg", "Blocked", social.blocked.len(), false, ui.pane == FriendsPane::Blocked, theme, cx.listener(|this, _, _, cx| {
                                    this.friends_ui.pane = FriendsPane::Blocked;
                                    this.friends_ui.clear_confirmations();
                                    this.friends_ui.close_popovers();
                                    cx.notify();
                                }))),
                        )
                        .when(ui.account_menu_open, |el| {
                            el.child(render_account_dropdown(&retail_accounts, active_acc.map(|a| a.id.as_str()), 56.0, theme, cx))
                        })
                        .when(ui.status_menu_open && !in_game_locked, |el| {
                            el.child(
                                vstack(2.0)
                                    .id("friends-status-dropdown")
                                    .absolute()
                                    .top(px(56.0))
                                    .left_0()
                                    .w(px(210.0))
                                    .p(px(6.0))
                                    .rounded(px(10.0))
                                    .border_1()
                                    .border_color(theme.line)
                                    .bg(theme.rail)
                                    .shadow_lg()
                                    .children(PresenceMode::ALL.into_iter().map(|mode| {
                                        let active = social.presence == mode;
                                        hbetween(8.0)
                                            .id(SharedString::from(format!("pol-pres-{}", mode.label())))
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
                                                    .child(txt(12.5, if active { theme.ice_hi } else { theme.ink }, mode.label())),
                                            )
                                            .when(active, |r| r.child(txt(12.0, theme.ice, "✓")))
                                    })),
                            )
                        }),
                )
                .child(match ui.pane {
                    FriendsPane::Thread => render_thread_pane(selected_friend, &social.messages, &self_name, self_hue, in_game_locked, snap.settings.privacy_mode, ui, theme, cx).into_any_element(),
                    FriendsPane::Mailbox => render_mailbox_pane(snap, ui, in_game_locked, theme, cx).into_any_element(),
                    FriendsPane::Blocked => render_blocked_pane(&social.blocked, in_game_locked, theme, cx).into_any_element(),
                }),
        )
        .into_any_element()
}

fn pane_shell(theme: SkylineTheme) -> Div {
    vstack(0.0).flex_1().min_w_0().min_h_0().rounded(px(12.0)).border_1().border_color(theme.hairline).bg(theme.fill)
}

fn render_signed_out_view(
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
    let acc_name = active_acc.map(|a| a.display_name.clone()).unwrap_or_else(|| "No retail account".into());
    let acc_sub = match active_acc {
        Some(a) if a.has_totp => "Choose the account to sign in · TOTP auto-code ready",
        Some(a) if a.has_saved_credentials => "Choose the account to sign in · Vault ready",
        Some(_) => "Save PlayOnline credentials in the account editor first",
        None => "Add a Retail PlayOnline account to use Friends",
    };
    let sign_in_acc_id = active_acc.map(|a| a.id.clone());

    vstack(0.0)
        .id("friends-signed-out")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .py(px(28.0))
        .child(bold_txt(24.0, theme.ink, "PlayOnline friends"))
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
                                .child(bold_txt(18.0, theme.ink, "Your PlayOnline friends"))
                                .child(txt(13.0, theme.sub, "Sign in to connect via Crystal's native 64-bit PlayOnline client.")),
                        )
                        .when_some(err_msg, |el, msg| {
                            el.child(
                                hstack(10.0)
                                    .w_full()
                                    .px(px(12.0))
                                    .py(px(10.0))
                                    .rounded(px(9.0))
                                    .border_1()
                                    .border_color(theme.danger.opacity(0.45))
                                    .bg(theme.danger.opacity(0.10))
                                    .child(icon("icons/alert.svg", 16.0, 16.0, theme.danger))
                                    .child(txt(12.5, theme.danger, msg).flex_1()),
                            )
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
                                    hstack(0.0)
                                        .id("friends-otp-input")
                                        .flex_1()
                                        .h(px(38.0))
                                        .px(px(12.0))
                                        .rounded(px(9.0))
                                        .border_1()
                                        .border_color(if ui.active_input == Some(FriendsInputField::Otp) { theme.ice } else { theme.line })
                                        .bg(theme.field)
                                        .cursor_text()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.friends_ui.active_input = Some(FriendsInputField::Otp);
                                            this.friends_ui.account_menu_open = false;
                                            cx.notify();
                                        }))
                                        .font_family(if ui.otp_draft.is_empty() { SkylineTheme::FONT_SANS } else { SkylineTheme::FONT_MONO })
                                        .text_size(px(13.0))
                                        .text_color(if ui.otp_draft.is_empty() { theme.faint } else { theme.ink })
                                        .child(if ui.otp_draft.is_empty() {
                                            "One-time code (optional)".into()
                                        } else if snap.settings.privacy_mode {
                                            "•".repeat(ui.otp_draft.chars().count())
                                        } else {
                                            sanitize_ui_text(&ui.otp_draft, 12, false)
                                        }),
                                )
                                .child(action_btn("friends-signin-submit", if connecting { "Signing in..." } else { "Sign in to PlayOnline" }, true, theme, cx.listener(move |this, _, _, cx| {
                                    if connecting { return; }
                                    if let Some(ref acc_id) = sign_in_acc_id {
                                        let otp = (!this.friends_ui.otp_draft.trim().is_empty()).then(|| this.friends_ui.otp_draft.clone());
                                        crystal_core::util::zeroize_string(&mut this.friends_ui.otp_draft);
                                        this.friends_ui.active_input = None;
                                        this.friends_ui.account_menu_open = false;
                                        this.dispatch(EngineAction::SocialSignIn { account_id: acc_id.clone(), otp }, cx);
                                    }
                                }))),
                        )
                        .when(ui.account_menu_open, |el| {
                            el.child(render_account_dropdown(retail_accounts, active_acc.map(|a| a.id.as_str()), 212.0, theme, cx))
                        }),
                ),
        )
}

#[allow(clippy::too_many_arguments)]
fn render_thread_pane(
    friend: Option<&FriendEntry>,
    all_messages: &[MailMessage],
    self_name: &str,
    self_hue: u16,
    in_game_locked: bool,
    privacy_mode: bool,
    ui: &FriendsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let Some(f) = friend else {
        return pane_shell(theme)
            .items_center()
            .justify_center()
            .child(
                vstack(8.0)
                    .items_center()
                    .child(icon("icons/users.svg", 26.0, 26.0, theme.faint))
                    .child(txt(14.0, theme.sub, "Select a friend or add a PlayOnline handle to message them.")),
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
            timeline.push(day_divider(&last_day, false, theme).into_any_element());
        }
        if msg.unread && !msg.from_me && !unread_divider_drawn {
            unread_divider_drawn = true;
            timeline.push(day_divider("New messages", true, theme).into_any_element());
        }
        let sender_label = if msg.from_me { "You" } else { safe_friend_handle.as_str() };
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
                            el.child(bold_txt(
                                12.5,
                                theme.sub,
                                if privacy_mode { "••••••".into() } else { safe_subject },
                            ))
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
                        .child(vstack(1.0).child(bold_txt(15.0, theme.ink, safe_friend_handle.clone())).child(txt(12.0, theme.sub, sanitize_ui_text(&f.subtitle(), 80, false)))),
                )
                .child(
                    hstack(6.0)
                        .child(pane_icon_btn("thread-refresh", "icons/refresh.svg", theme.sub, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialRefresh, cx))))
                        .when(!in_game_locked, |el| {
                            let (fid_block, fid_rem) = (friend_id.clone(), friend_id.clone());
                            el.child(pane_icon_btn("thread-block", "icons/ban.svg", if confirm_block { theme.danger } else { theme.sub }, theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_remove_id = None;
                                this.friends_ui.confirm_block_id = (this.friends_ui.confirm_block_id.as_deref() != Some(fid_block.as_str())).then(|| fid_block.clone());
                                cx.notify();
                            })))
                            .child(pane_icon_btn("thread-remove", "icons/user-minus.svg", if confirm_remove { theme.danger } else { theme.sub }, theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_block_id = None;
                                this.friends_ui.confirm_remove_id = (this.friends_ui.confirm_remove_id.as_deref() != Some(fid_rem.as_str())).then(|| fid_rem.clone());
                                cx.notify();
                            })))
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
                    .child(txt(13.0, theme.ink, format!("Block {safe_friend_handle} on PlayOnline?")))
                    .child(
                        hstack(8.0)
                            .child(action_btn("block-friend-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                this.friends_ui.confirm_block_id = None;
                                cx.notify();
                            })))
                            .child(danger_btn("block-friend-confirm", "Block", theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_block_id = None;
                                this.friends_ui.selected_friend_id = None;
                                this.dispatch(EngineAction::SocialBlockFriend(fid.clone()), cx);
                            }))),
                    ),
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
                    .child(txt(13.0, theme.ink, format!("Remove {safe_friend_handle} from your PlayOnline friends?")))
                    .child(
                        hstack(8.0)
                            .child(action_btn("remove-friend-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                this.friends_ui.confirm_remove_id = None;
                                cx.notify();
                            })))
                            .child(danger_btn("remove-friend-confirm", "Remove", theme, cx.listener(move |this, _, _, cx| {
                                this.friends_ui.confirm_remove_id = None;
                                this.friends_ui.selected_friend_id = None;
                                this.dispatch(EngineAction::SocialRemoveFriend(fid.clone()), cx);
                            }))),
                    ),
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
                    el.child(txt(13.0, theme.faint, format!("No PlayOnline messages with {safe_friend_handle} yet.")).py(px(32.0)).flex().justify_center())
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
                .child(div().w(px(34.0)).h(px(34.0)).rounded(px(17.0)).bg(theme.fill2).flex().items_center().justify_center().child(icon("icons/gamepad.svg", 17.0, 17.0, theme.ice)))
                .child(
                    vstack(2.0)
                        .child(bold_txt(13.5, theme.ink, "FINAL FANTASY XI is running"))
                        .child(txt(12.0, theme.sub, "Messages and friend changes open again when FINAL FANTASY XI closes.")),
                )
                .into_any_element()
        } else {
            let peer_for_send = friend_handle.clone();
            let subject_focused = ui.active_input == Some(FriendsInputField::Subject);
            let composer_focused = ui.active_input == Some(FriendsInputField::Composer);
            let display_subject = if ui.subject_draft.is_empty() {
                if subject_focused { "|".into() } else { "Subject (optional)".into() }
            } else {
                let raw = if privacy_mode { "•".repeat(ui.subject_draft.chars().count()) } else { ui.subject_draft.clone() };
                if subject_focused { format!("{raw}|") } else { raw }
            };
            let composer_lines: Vec<String> = if ui.composer_draft.is_empty() {
                Vec::new()
            } else {
                let raw = if privacy_mode {
                    ui.composer_draft.chars().map(|c| if c == '\n' { '\n' } else { '•' }).collect::<String>()
                } else {
                    ui.composer_draft.clone()
                };
                let mut lines: Vec<String> = raw.split('\n').map(String::from).collect();
                if composer_focused && let Some(last) = lines.last_mut() { last.push('|'); }
                lines
            };
            let byte_color = if over_limit { theme.danger } else if body_bytes >= 900 || (ui.show_subject && subject_bytes >= 40) { theme.warn } else { theme.faint };
            let byte_label = if ui.show_subject && (subject_bytes >= 36 || over_subject) {
                format!("Subj {subject_bytes}/{POL_MAX_SUBJECT_BYTES} B · {body_bytes}/{POL_MAX_BODY_BYTES} B")
            } else {
                format!("{body_bytes} / {POL_MAX_BODY_BYTES} B")
            };

            vstack(8.0)
                .px(px(16.0))
                .pb(px(14.0))
                .pt(px(8.0))
                .when(ui.show_subject, |el| {
                    el.child(
                        hbetween(8.0)
                            .id("friends-subject-input")
                            .h(px(34.0))
                            .px(px(12.0))
                            .rounded(px(8.0))
                            .border_1()
                            .border_color(if over_subject { theme.danger } else if subject_focused { theme.ice } else { theme.line })
                            .bg(theme.field)
                            .cursor_text()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_transient_inputs();
                                this.friends_ui.active_input = Some(FriendsInputField::Subject);
                                cx.notify();
                            }))
                            .child(txt(13.0, if ui.subject_draft.is_empty() { theme.faint } else { theme.ink }, display_subject).flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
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
                                    txt(13.0, theme.faint, if composer_focused { "|" } else { "Write a PlayOnline message..." }).line_height(px(18.5)).into_any_element()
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
                                    let body = this.friends_ui.composer_draft.trim().to_string();
                                    let subject = this.friends_ui.subject_draft.trim().to_string();
                                    if body.is_empty() || pol_wire_byte_len(&body) > POL_MAX_BODY_BYTES || (this.friends_ui.show_subject && pol_wire_byte_len(&subject) > POL_MAX_SUBJECT_BYTES) {
                                        return;
                                    }
                                    this.friends_ui.composer_draft.clear();
                                    this.friends_ui.subject_draft.clear();
                                    this.friends_ui.show_subject = false;
                                    this.dispatch(EngineAction::SocialSendMessage { peer_handle: peer_for_send.clone(), subject, body }, cx);
                                }))
                                .child(icon("icons/send.svg", 15.0, 15.0, if can_send { theme.ice_ink } else { theme.faint })),
                        ),
                )
                .child(
                    hbetween(10.0)
                        .child(
                            bold_txt(12.0, theme.ice, if ui.show_subject { "Remove subject" } else { "Add subject" })
                                .id("friends-toggle-subject")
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
                                .child(txt(11.0, theme.faint, "Enter to send · Shift+Enter for a new line"))
                                .child(mono_txt(11.0, byte_color, byte_label).font_weight(if over_limit { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })),
                        ),
                )
                .into_any_element()
        })
        .into_any_element()
}

fn render_mailbox_pane(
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
    let page_start = page * MAIL_PAGE_SIZE;
    let page_msgs: Vec<&MailMessage> = folder_msgs
        .iter()
        .skip(page_start)
        .take(MAIL_PAGE_SIZE)
        .copied()
        .collect();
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
                        .child(icon("icons/mail.svg", 18.0, 18.0, theme.ice))
                        .child(vstack(1.0).child(bold_txt(15.0, theme.ink, "Mailbox")).child(txt(12.0, theme.sub, "All your stored PlayOnline mail, from friends and others."))),
                )
                .child(pane_icon_btn("mailbox-refresh", "icons/refresh.svg", theme.sub, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SocialRefresh, cx)))),
        )
        .when(snap.social.unread_count > 0, |el| {
            el.child(
                hstack(10.0)
                    .mx(px(18.0))
                    .mt(px(12.0))
                    .px(px(12.0))
                    .py(px(9.0))
                    .rounded(px(9.0))
                    .border_1()
                    .border_color(theme.ice.opacity(0.35))
                    .bg(theme.field)
                    .child(icon("icons/mail.svg", 15.0, 15.0, theme.ice))
                    .child(txt(12.5, theme.ink2, "New PlayOnline mail has arrived. Open Inbox to read it.")),
            )
        })
        .child(
            hbetween(12.0)
                .px(px(18.0))
                .pt(px(12.0))
                .pb(px(10.0))
                .child(
                    hstack(6.0).children([MailFolder::Inbox, MailFolder::Sent, MailFolder::Archived].into_iter().map(|f| {
                        let active = folder == f;
                        txt(12.5, if active { theme.ice_hi } else { theme.sub }, f.label())
                            .id(SharedString::from(format!("mail-tab-{}", f.label())))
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
                    })),
                )
                .child(mono_txt(11.5, theme.faint, format!("{} messages", folder_msgs.len()))),
        )
        .when_some(selected_msg, |el, msg| {
            let (mail_id, mail_id_ask, peer) = (msg.id.clone(), msg.id.clone(), msg.peer_handle.clone());
            let confirming_mail_del = ui.confirm_delete_mail_id.as_deref() == Some(msg.id.as_str());
            let privacy_on = snap.settings.privacy_mode;
            let next_folder = if msg.folder == MailFolder::Archived { MailFolder::Inbox } else { MailFolder::Archived };
            let archive_label = if msg.folder == MailFolder::Archived { "Move to Inbox" } else { "Archive" };
            let safe_peer = sanitize_ui_text(&msg.peer_handle, 64, false);
            let header_peer = format!("{} {safe_peer}", if msg.from_me { "To" } else { "From" });
            let safe_subj = if msg.subject.is_empty() {
                "No subject".into()
            } else if privacy_on {
                "••••••".into()
            } else {
                sanitize_ui_text(&msg.subject, 96, false)
            };
            let safe_body = if privacy_on {
                "•".repeat(msg.body.chars().count().clamp(4, 24))
            } else {
                sanitize_ui_text(&msg.body, 2048, true)
            };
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
                            .child(div().flex().items_baseline().gap(px(8.0)).child(bold_txt(13.5, theme.ink, header_peer)).child(mono_txt(11.0, theme.faint, sanitize_ui_text(&msg.timestamp, 32, false))))
                            .child(
                                hstack(6.0)
                                    .when(!in_game_locked && !confirming_mail_del, |acts| {
                                        let p = peer.clone();
                                        acts.child(action_btn("mail-reply", "Reply", false, theme, cx.listener(move |this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.friends_ui.clear_confirmations();
                                            this.friends_ui.pane = FriendsPane::Thread;
                                            this.friends_ui.selected_friend_id = Some(p.to_ascii_lowercase());
                                            this.friends_ui.active_input = Some(FriendsInputField::Composer);
                                            cx.notify();
                                        })))
                                    })
                                    .when(!confirming_mail_del, |acts| {
                                        acts.child(action_btn("mail-archive", archive_label, false, theme, cx.listener({
                                            let mid = mail_id.clone();
                                            move |this, _, _, cx| {
                                                this.friends_ui.confirm_delete_mail_id = None;
                                                this.dispatch(EngineAction::SocialSetMailFolder { mail_id: mid.clone(), folder: next_folder }, cx);
                                            }
                                        })))
                                        .child(pane_icon_btn("mail-delete", "icons/trash.svg", theme.danger, theme, cx.listener(move |this, _, _, cx| {
                                            this.friends_ui.confirm_delete_mail_id = Some(mail_id_ask.clone());
                                            cx.notify();
                                        })))
                                    })
                                    .when(confirming_mail_del, |acts| {
                                        acts.child(txt(12.0, theme.danger, "Delete mail?"))
                                            .child(danger_btn("mail-delete-confirm", "Delete", theme, cx.listener(move |this, _, _, cx| {
                                                this.friends_ui.confirm_delete_mail_id = None;
                                                this.friends_ui.selected_mail_id = None;
                                                this.dispatch(EngineAction::SocialDeleteMail(mail_id.clone()), cx);
                                            })))
                                            .child(action_btn("mail-delete-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                                this.friends_ui.confirm_delete_mail_id = None;
                                                cx.notify();
                                            })))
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
                    el.child(txt(13.0, theme.faint, format!("No messages in {}.", folder.label())).py(px(32.0)).flex().justify_center())
                })
                .children(page_msgs.into_iter().map(|m| {
                    let mid = m.id.clone();
                    let active = selected_msg.is_some_and(|s| s.id == m.id);
                    let safe_peer = sanitize_ui_text(&m.peer_handle, 64, false);
                    let hue = crystal_core::pol::handle_hue(&safe_peer);
                    let label = format!("{} {safe_peer}", if m.from_me { "To" } else { "From" });
                    let row_subj = if m.subject.is_empty() {
                        "No subject".into()
                    } else if snap.settings.privacy_mode {
                        "••••••".into()
                    } else {
                        sanitize_ui_text(&m.subject, 96, false)
                    };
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
                    let has_prev = page > 0;
                    let has_next = page + 1 < total_pages;
                    el.child(
                        hbetween(10.0)
                            .pt(px(10.0))
                            .px(px(4.0))
                            .child(
                                action_btn("mail-page-prev", "← Previous", false, theme, cx.listener(move |this, _, _, cx| {
                                    if has_prev {
                                        this.friends_ui.mail_page = page - 1;
                                        cx.notify();
                                    }
                                }))
                                .when(!has_prev, |b| b.opacity(0.42)),
                            )
                            .child(mono_txt(11.5, theme.sub, format!("Page {} of {}", page + 1, total_pages)))
                            .child(
                                action_btn("mail-page-next", "Next →", false, theme, cx.listener(move |this, _, _, cx| {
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

fn render_blocked_pane(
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
                .child(vstack(1.0).child(bold_txt(15.0, theme.ink, "Blocked")).child(txt(12.0, theme.sub, "People you block can't message you."))),
        )
        .child(
            vstack(8.0)
                .id("blocked-list-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(16.0))
                .when(blocked.is_empty(), |el| {
                    el.child(txt(13.0, theme.faint, "You haven't blocked anyone.").py(px(32.0)).flex().justify_center())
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
                            el.child(action_btn(SharedString::from(format!("unblock-{}", b.id)), "Unblock", false, theme, cx.listener(move |this, _, _, cx| {
                                this.dispatch(EngineAction::SocialUnblock(bid.clone()), cx);
                            })))
                        })
                })),
        )
}

fn render_account_dropdown(
    retail_accounts: &[&crystal_core::AccountView],
    active_id: Option<&str>,
    top_px: f32,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    vstack(2.0)
        .id("friends-acc-dropdown")
        .absolute()
        .top(px(top_px))
        .left(px(12.0))
        .right(px(12.0))
        .p(px(6.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.line)
        .bg(theme.rail)
        .shadow_lg()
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
                .child(mono_txt(11.0, if acc.has_saved_credentials { theme.ok } else { theme.faint }, if acc.has_saved_credentials { "Vault" } else { "No creds" }))
        }))
}

fn render_friend_row(
    f: &FriendEntry,
    selected: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let (fid, handle) = (f.id.clone(), f.handle.clone());
    let safe_handle = sanitize_ui_text(&f.handle, 64, false);
    let safe_sub = sanitize_ui_text(&f.subtitle(), 80, false);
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
            el.child(mono_txt(10.5, theme.ice_hi, f.unread_count.to_string()).px(px(6.5)).py(px(1.5)).rounded(px(9.0)).bg(theme.badge).font_weight(FontWeight::SEMIBOLD))
        })
}

fn section_header(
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
        .child(bold_txt(11.5, theme.sub, format!("{label}  {count}")))
}

#[allow(clippy::too_many_arguments)]
fn rail_footer_item(
    id: &'static str,
    ico: &'static str,
    label: &'static str,
    count: usize,
    accent_badge: bool,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    hbetween(8.0)
        .id(id)
        .px(px(10.0))
        .py(px(8.0))
        .rounded(px(9.0))
        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .hover(move |s| s.bg(theme.fill2))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            hstack(10.0)
                .child(icon(ico, 15.0, 15.0, if active { theme.ice } else { theme.sub }))
                .child(txt(13.0, if active { theme.ink } else { theme.ink2 }, label).font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })),
        )
        .when(count > 0, |el| {
            el.child(
                mono_txt(11.0, if accent_badge { theme.ice_hi } else { theme.faint }, count.to_string())
                    .px(px(6.5))
                    .py(px(1.0))
                    .rounded(px(9.0))
                    .bg(if accent_badge { theme.badge } else { hsla(0.0, 0.0, 0.0, 0.0) }),
            )
        })
}

fn pane_icon_btn(
    id: &'static str,
    ico: &'static str,
    color: Hsla,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(30.0))
        .h(px(30.0))
        .rounded(px(7.0))
        .hover(move |s| s.bg(theme.fill2))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .on_click(on_click)
        .child(icon(ico, 15.0, 15.0, color))
}

fn day_divider(label: &str, accent: bool, theme: SkylineTheme) -> impl IntoElement {
    let line_color = if accent { theme.ice.opacity(0.45) } else { theme.hairline };
    hstack(10.0)
        .py(px(8.0))
        .child(div().flex_1().h(px(1.0)).bg(line_color))
        .child(bold_txt(11.0, if accent { theme.ice } else { theme.faint }, label.to_string()))
        .child(div().flex_1().h(px(1.0)).bg(line_color))
}

fn avatar_badge(
    name: &str,
    hue: u16,
    dot_color: Hsla,
    size: f32,
    theme: SkylineTheme,
) -> impl IntoElement {
    let initial = name
        .chars()
        .next()
        .unwrap_or('?')
        .to_ascii_uppercase()
        .to_string();
    let bg = hsla((hue as f32) / 360.0, 0.45, if theme.light { 0.46 } else { 0.36 }, 1.0);
    let show_dot = dot_color.a > 0.01;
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
        .when(show_dot, |el| {
            el.child(
                div()
                    .absolute()
                    .right(px(-1.0))
                    .bottom(px(-1.0))
                    .w(px(10.0))
                    .h(px(10.0))
                    .rounded(px(5.0))
                    .border_2()
                    .border_color(theme.bg)
                    .bg(dot_color),
            )
        })
}

fn presence_color(mode: PresenceMode, theme: SkylineTheme) -> Hsla {
    match mode {
        PresenceMode::Visible => theme.ok,
        PresenceMode::Away => theme.warn,
        PresenceMode::Busy => theme.danger,
        PresenceMode::Invisible => theme.faint,
    }
}

fn friend_status_color(status: FriendStatus, theme: SkylineTheme) -> Hsla {
    match status {
        FriendStatus::InGame => theme.ok,
        FriendStatus::OnlineLobby => theme.ice,
        FriendStatus::Away => theme.warn,
        FriendStatus::Offline | FriendStatus::Waiting => theme.faint,
    }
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

        // No explicit selection -> picks online "Bob" ahead of slot-0 offline "Alice".
        assert_eq!(
            resolve_selected_friend(&social, None).map(|f| f.handle.as_str()),
            Some("Bob")
        );
        // Exact slot ID match.
        assert_eq!(
            resolve_selected_friend(&social, Some("pol-fr-0")).map(|f| f.handle.as_str()),
            Some("Alice")
        );
        // Mailbox -> Reply lowercase handle match.
        assert_eq!(
            resolve_selected_friend(&social, Some("kupo")).map(|f| f.id.as_str()),
            Some("pol-fr-2")
        );
    }
}
