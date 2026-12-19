use crate::features_page::{AddonsInputField, CaptureTarget, FeaturesTab};
use crate::friends_page::{
    resolve_active_social_account, resolve_selected_friend, FriendsInputField, FriendsPane,
};
use crate::input_pointer::{resolve_arrow_key_action, ArrowKeyAction};
use crate::settings_page::{ControllerFamily, SettingsTab};
use crate::sheet::SheetField;
use crate::widgets::is_bidi_control;
use crate::{CrystalApp, Page, RailMenu};
use crystal_core::util::zeroize_string;
use crystal_core::{
    ffxi_slot_label, format_ffxi_code_for_family, i18n_fmt as fmt, key_name_to_vk,
    pad_mask_to_ffxi_code, t, EngineAction, KeyBinding, PolSocialState, MOD_MASK_ALT,
    MOD_MASK_CTRL, MOD_MASK_SHIFT, MOD_MASK_WIN,
};
use gpui_kit::*;

enum InlineEdit {
    Cancel,
    Commit,
    Changed,
    Ignored,
}

fn handle_inline_edit(
    buf: &mut String,
    ev: &KeyDownEvent,
    cx: &Context<CrystalApp>,
) -> InlineEdit {
    match ev.keystroke.key.as_str() {
        "escape" => InlineEdit::Cancel,
        "enter" => InlineEdit::Commit,
        _ if edit_text_key(buf, ev, cx, false) => InlineEdit::Changed,
        _ => InlineEdit::Ignored,
    }
}

fn edit_otp_key(buf: &mut String, ev: &KeyDownEvent, cx: &Context<CrystalApp>) -> bool {
    let key = ev.keystroke.key.as_str();
    let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
    let alt = ev.keystroke.modifiers.alt;
    if key == "backspace" {
        return buf.pop().is_some();
    }
    if ctrl && key.eq_ignore_ascii_case("v") {
        if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
            let mut added = false;
            for c in clip.chars().filter(char::is_ascii_digit) {
                if buf.len() < 6 {
                    buf.push(c);
                    added = true;
                }
            }
            return added;
        }
        return false;
    }
    if !ctrl
        && !alt
        && let Some(ref ch) = ev.keystroke.key_char
    {
        let mut added = false;
        for c in ch.chars().filter(char::is_ascii_digit) {
            if buf.len() < 6 {
                buf.push(c);
                added = true;
            }
        }
        return added;
    }
    false
}

fn edit_text_key(
    buf: &mut String,
    ev: &KeyDownEvent,
    cx: &Context<CrystalApp>,
    allow_newline: bool,
) -> bool {
    let key = ev.keystroke.key.as_str();
    let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
    let alt = ev.keystroke.modifiers.alt;
    if ctrl && key.eq_ignore_ascii_case("v") {
        if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
            let norm = clip.replace("\r\n", "\n").replace('\r', "\n");
            let clean: String = norm
                .chars()
                .filter(|&c| ((allow_newline && c == '\n') || !c.is_control()) && !is_bidi_control(c))
                .collect();
            if clean.is_empty() {
                return false;
            }
            buf.push_str(&clean);
            return true;
        }
        return false;
    }
    if ctrl && (key == "backspace" || key.eq_ignore_ascii_case("u")) {
        if buf.is_empty() {
            return false;
        }
        buf.clear();
        return true;
    }
    match key {
        "backspace" if !ctrl && !alt => buf.pop().is_some(),
        "space" if !ctrl && !alt => {
            buf.push(' ');
            true
        }
        _ if !ctrl && !alt => {
            if let Some(ref ch) = ev.keystroke.key_char
                && !ch.chars().any(|c| c.is_control() || is_bidi_control(c))
            {
                buf.push_str(ch);
                return true;
            }
            false
        }
        _ => false,
    }
}

impl CrystalApp {
    /// If Settings -> Controller is actively listening for a button remap, bind `bit` to that FFXI
    /// action slot and return `true` (consuming the click event).
    pub fn commit_pad_remap_bit(&mut self, bit: u32, cx: &mut Context<Self>) -> bool {
        let Some(slot) = self.pad_bench.remap_slot else {
            return false;
        };
        let Some(code) = pad_mask_to_ffxi_code(bit) else {
            self.pad_bench.last_event =
                t("That button cannot be bound in FFXI — pick another button").into();
            cx.notify();
            return true;
        };
        self.pad_bench.remap_slot = None;
        let idx = self.engine.snapshot().selected_account;
        let is_ps = self.pad_bench.family == ControllerFamily::DualSense;
        let (btn_lbl, _) = format_ffxi_code_for_family(code, is_ps);
        self.pad_bench.last_event = fmt::mapped_button(ffxi_slot_label(slot), btn_lbl);
        self.dispatch(EngineAction::SetAccountPadButton { idx, slot, code }, cx);
        true
    }

    pub fn commit_friends_sign_in(&mut self, account_id: String, cx: &mut Context<Self>) {
        let mut raw = std::mem::take(&mut self.friends_ui.otp_draft);
        let otp = (!raw.trim().is_empty()).then(|| raw.trim().to_string());
        zeroize_string(&mut raw);
        zeroize_string(&mut self.friends_ui.otp_draft);
        self.friends_ui.active_input = None;
        self.dispatch(EngineAction::SocialSignIn { account_id, otp }, cx);
    }

    pub fn commit_friends_add(&mut self, cx: &mut Context<Self>) {
        let handle = self.friends_ui.add_friend_draft.trim().to_string();
        if !handle.is_empty() {
            self.friends_ui.add_friend_draft.clear();
            self.friends_ui.add_friend_open = false;
            self.friends_ui.active_input = None;
            self.friends_ui.search_query.clear();
            self.friends_ui.selected_friend_id = Some(handle.to_ascii_lowercase());
            self.friends_ui.pane = FriendsPane::Thread;
            self.dispatch(EngineAction::SocialAddFriend(handle), cx);
        }
    }

    pub fn commit_friends_send(&mut self, peer_handle: String, cx: &mut Context<Self>) {
        let snap = self.engine.snapshot();
        if snap.social.state.is_in_game_locked() {
            return;
        }
        let body = self.friends_ui.composer_draft.trim().to_string();
        let subject = if self.friends_ui.show_subject {
            self.friends_ui.subject_draft.trim().to_string()
        } else {
            String::new()
        };
        if !body.is_empty()
            && crystal_core::pol_wire_byte_len(&body) <= crystal_core::POL_MAX_BODY_BYTES
            && (!self.friends_ui.show_subject
                || crystal_core::pol_wire_byte_len(&subject) <= crystal_core::POL_MAX_SUBJECT_BYTES)
        {
            self.friends_ui.composer_draft.clear();
            self.friends_ui.subject_draft.clear();
            self.friends_ui.show_subject = false;
            if self.friends_ui.active_input == Some(FriendsInputField::Subject) {
                self.friends_ui.active_input = Some(FriendsInputField::Composer);
            }
            self.dispatch(
                EngineAction::SocialSendMessage {
                    peer_handle,
                    subject,
                    body,
                },
                cx,
            );
        }
    }

    fn handle_escape(&mut self, cx: &mut Context<Self>) -> bool {
        if self.close_confirm_open {
            self.close_confirm_open = false;
        } else if self.ah_modal_open {
            self.ah_modal_open = false;
            self.look_focused = false;
        } else if self.connection_modal_open {
            self.connection_modal_open = false;
        } else if self.delete_confirm_idx.take().is_some()
            || self.portrait_picker_idx.take().is_some()
        {
        } else if self.sheet_open {
            if self.sheet_draft.open_dropdown.take().is_some() {
            } else if self.sheet_draft.confirm_clear_vault {
                self.sheet_draft.confirm_clear_vault = false;
            } else if self.sheet_draft.lsb_change_pw_open {
                self.sheet_draft.close_lsb_change_password();
            } else {
                self.close_sheet(cx);
                return true;
            }
        } else if self.settings_dropdown.take().is_some() || self.settings_copy_menu_open {
            self.settings_copy_menu_open = false;
        } else if self.confirm_remove_wrapper.is_some()
            || self.confirm_reset_windows
            || self.confirm_delete_group_id.is_some()
            || self.prereq_confirm.is_some()
            || self.backup_confirm_id.is_some()
        {
            self.confirm_remove_wrapper = None;
            self.confirm_reset_windows = false;
            self.confirm_delete_group_id = None;
            self.prereq_confirm = None;
            self.backup_confirm_id = None;
        } else if self.ah_server_menu_open {
            self.ah_server_menu_open = false;
        } else if self.canvas_drag.take().is_some() {
        } else if self.friends_ui.status_menu_open
            || self.friends_ui.account_menu_open
            || self.friends_ui.confirm_remove_id.is_some()
            || self.friends_ui.confirm_block_id.is_some()
            || self.friends_ui.confirm_delete_mail_id.is_some()
        {
            self.friends_ui.close_popovers();
            self.friends_ui.clear_confirmations();
        } else if self.addons_ui.ashita_ini_menu_open
            || self.addons_ui.confirm_uninstall.is_some()
            || self.addons_ui.confirm_delete_profile.is_some()
        {
            self.addons_ui.clear_transient();
        } else if self.page == Page::Features
            && self.features_tab == FeaturesTab::Addons
            && self.addons_ui.github_open
        {
            self.addons_ui.github_open = false;
            self.addons_ui.active_input = None;
        } else if self.monitor_menu_open {
            self.monitor_menu_open = false;
        } else if self.rail_menu != RailMenu::None {
            self.rail_menu = RailMenu::None;
            self.confirm_delete_group_id = None;
        } else {
            return false;
        }
        cx.notify();
        true
    }

    pub(crate) fn handle_key_down(
        &mut self,
        ev: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = ev.keystroke.key.as_str();
        let modal_open = self.any_modal_open();

        // Hotkey / controller binding recorder
        if !self.sheet_open
            && !modal_open
            && self.page == Page::Features
            && self.features_tab == FeaturesTab::Hotkeys
            && let Some(target) = self.hotkey_capture.clone()
        {
            match key {
                "escape" => {
                    self.set_hotkey_capture(None, cx);
                }
                "backspace" | "delete" => {
                    self.set_hotkey_capture(None, cx);
                    let action = match target {
                        CaptureTarget::Keyboard(action) => {
                            EngineAction::SetKeyBinding { action, binding: None }
                        }
                        CaptureTarget::Controller(action) => {
                            EngineAction::SetPadBinding { action, binding: None }
                        }
                    };
                    self.dispatch(action, cx);
                }
                _ => {
                    if let CaptureTarget::Keyboard(action) = target
                        && let Some(vk) = key_name_to_vk(key)
                    {
                        let m = &ev.keystroke.modifiers;
                        let mut mods = 0u32;
                        if m.control {
                            mods |= MOD_MASK_CTRL;
                        }
                        if m.alt {
                            mods |= MOD_MASK_ALT;
                        }
                        if m.shift {
                            mods |= MOD_MASK_SHIFT;
                        }
                        if m.platform {
                            mods |= MOD_MASK_WIN;
                        }
                        self.set_hotkey_capture(None, cx);
                        self.dispatch(
                            EngineAction::SetKeyBinding {
                                action,
                                binding: Some(KeyBinding::new(mods, vk)),
                            },
                            cx,
                        );
                    }
                }
            }
            return;
        }

        // Click-to-map FFXI controller binding listener
        if !self.sheet_open
            && !modal_open
            && let Some(slot) = self.pad_bench.remap_slot
            && self.page == Page::Settings
            && self.settings_tab == SettingsTab::Controller
        {
            match key {
                "escape" => {
                    self.pad_bench.remap_slot = None;
                    self.pad_bench.last_event = "Cancelled button remapping".into();
                    cx.notify();
                    return;
                }
                "backspace" | "delete" => {
                    self.pad_bench.remap_slot = None;
                    let idx = self.engine.snapshot().selected_account;
                    self.pad_bench.last_event = format!("Unbound {}", ffxi_slot_label(slot));
                    self.dispatch(
                        EngineAction::SetAccountPadButton { idx, slot, code: -1 },
                        cx,
                    );
                    return;
                }
                _ => {}
            }
        }

        // Companion program arguments input
        if !self.sheet_open
            && !modal_open
            && self.page == Page::Settings
            && self.settings_tab == SettingsTab::System
            && let Some((_, ref mut buf)) = self.companion_arg_edit
        {
            match handle_inline_edit(buf, ev, cx) {
                InlineEdit::Cancel => {
                    self.companion_arg_edit = None;
                    cx.notify();
                }
                InlineEdit::Commit => self.commit_companion_arg_edit(cx),
                InlineEdit::Changed => cx.notify(),
                InlineEdit::Ignored => {}
            }
            return;
        }

        // Account rail selection group rename input
        if !self.sheet_open
            && !modal_open
            && self.rail_menu == RailMenu::Select
            && let Some((_, ref mut draft)) = self.group_rename_edit
        {
            match handle_inline_edit(draft, ev, cx) {
                InlineEdit::Cancel => {
                    self.group_rename_edit = None;
                    cx.notify();
                }
                InlineEdit::Commit => self.commit_group_rename(cx),
                InlineEdit::Changed => cx.notify(),
                InlineEdit::Ignored => {}
            }
            return;
        }

        // Account rail selection group input
        if !self.sheet_open
            && !modal_open
            && self.rail_menu == RailMenu::Select
            && self.group_input_active
        {
            match handle_inline_edit(&mut self.group_name_draft, ev, cx) {
                InlineEdit::Cancel => {
                    self.group_input_active = false;
                    self.group_name_draft.clear();
                    cx.notify();
                }
                InlineEdit::Commit => self.commit_group_draft(cx),
                InlineEdit::Changed => cx.notify(),
                InlineEdit::Ignored => {}
            }
            return;
        }

        // Account/vault sheet input
        if self.sheet_open && !modal_open && self.sheet_draft.active_field.is_some() {
            match key {
                "escape" | "enter" => {
                    self.sheet_draft.active_field = None;
                    cx.notify();
                }
                "tab" => {
                    let order: &[SheetField] = if self.sheet_draft.is_private {
                        if self.sheet_draft.is_preserving_bootloader() {
                            &[
                                SheetField::Name,
                                SheetField::ServerHost,
                                SheetField::Username,
                                SheetField::Password,
                            ]
                        } else if self.sheet_draft.lsb_change_pw_open {
                            &[
                                SheetField::Name,
                                SheetField::ServerHost,
                                SheetField::Username,
                                SheetField::Password,
                                SheetField::TotpSecret,
                                SheetField::LsbNewPassword,
                            ]
                        } else {
                            &[
                                SheetField::Name,
                                SheetField::ServerHost,
                                SheetField::Username,
                                SheetField::Password,
                                SheetField::TotpSecret,
                            ]
                        }
                    } else {
                        &[
                            SheetField::Name,
                            SheetField::PolId,
                            SheetField::PolPassword,
                            SheetField::Username,
                            SheetField::Password,
                            SheetField::TotpSecret,
                        ]
                    };
                    if let Some(cur) = self.sheet_draft.active_field {
                        let pos = order.iter().position(|&f| f == cur).unwrap_or(0);
                        let step = if ev.keystroke.modifiers.shift {
                            order.len() - 1
                        } else {
                            1
                        };
                        self.sheet_draft.active_field = Some(order[(pos + step) % order.len()]);
                        cx.notify();
                    }
                }
                _ => {
                    let edited = self
                        .sheet_draft
                        .active_buf_mut()
                        .is_some_and(|buf| edit_text_key(buf, ev, cx, false));
                    if edited {
                        self.sheet_draft.on_active_field_edited();
                        cx.notify();
                    }
                }
            }
            return;
        }

        // LookBar / FFXIAH modal search input
        if self.look_focused && !self.sheet_open && (!modal_open || self.ah_modal_open) {
            match handle_inline_edit(&mut self.look_query, ev, cx) {
                InlineEdit::Cancel => {
                    self.look_focused = false;
                    if !self.ah_modal_open {
                        self.look_query.clear();
                    }
                    cx.notify();
                }
                InlineEdit::Commit => self.submit_lookbar_search(cx),
                InlineEdit::Changed => cx.notify(),
                InlineEdit::Ignored => {}
            }
            return;
        }

        let snap = self.engine.snapshot();

        // Friends page inputs
        if self.page == Page::Friends
            && !self.sheet_open
            && !modal_open
            && let Some(field) = self.friends_ui.active_input
        {
            match key {
                "escape" => {
                    self.friends_ui.active_input = None;
                    if field == FriendsInputField::AddFriend {
                        self.friends_ui.add_friend_open = false;
                        self.friends_ui.add_friend_draft.clear();
                    } else if field == FriendsInputField::Otp {
                        zeroize_string(&mut self.friends_ui.otp_draft);
                    }
                    cx.notify();
                }
                "enter" => match field {
                    FriendsInputField::Otp => {
                        if !matches!(snap.social.state, PolSocialState::Connecting { .. })
                            && let Some(acc) = resolve_active_social_account(
                                &snap.accounts,
                                snap.social.selected_account_id.as_deref(),
                            )
                        {
                            self.commit_friends_sign_in(acc.id.clone(), cx);
                        }
                    }
                    FriendsInputField::Search => {
                        self.friends_ui.active_input = None;
                        cx.notify();
                    }
                    FriendsInputField::AddFriend => self.commit_friends_add(cx),
                    FriendsInputField::Subject => {
                        self.friends_ui.active_input = Some(FriendsInputField::Composer);
                        cx.notify();
                    }
                    FriendsInputField::Composer => {
                        if ev.keystroke.modifiers.shift {
                            self.friends_ui.composer_draft.push('\n');
                            cx.notify();
                        } else if self.friends_ui.pane == FriendsPane::Thread
                            && let Some(peer) = resolve_selected_friend(
                                &snap.social,
                                self.friends_ui.selected_friend_id.as_deref(),
                                &self.friends_ui.search_query,
                            )
                        {
                            self.commit_friends_send(peer.handle.clone(), cx);
                        }
                    }
                },
                _ if field == FriendsInputField::Otp => {
                    if edit_otp_key(&mut self.friends_ui.otp_draft, ev, cx) {
                        cx.notify();
                    }
                }
                _ => {
                    let allow_nl = field == FriendsInputField::Composer;
                    if let Some(buf) = self.friends_ui.active_buf_mut()
                        && edit_text_key(buf, ev, cx, allow_nl)
                    {
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Addons & Plugins manager search and Windower profile name inputs
        if self.page == Page::Features
            && self.features_tab == FeaturesTab::Addons
            && !self.sheet_open
            && !modal_open
            && let Some(field) = self.addons_ui.active_input
        {
            match key {
                "escape" => {
                    if field == AddonsInputField::Search {
                        self.addons_ui.search_query.clear();
                    }
                    self.addons_ui.active_input = None;
                    cx.notify();
                }
                "enter" => {
                    if field == AddonsInputField::GithubUrl {
                        let url = self.addons_ui.github_url_draft.trim().to_string();
                        if !url.is_empty() {
                            self.addons_ui.active_input = None;
                            self.addons_ui.dismissed_notice = None;
                            self.dispatch(EngineAction::InspectGithubAddonRepo { url }, cx);
                            return;
                        }
                    }
                    self.addons_ui.active_input = None;
                    cx.notify();
                }
                _ => {
                    let buf = match field {
                        AddonsInputField::Search => &mut self.addons_ui.search_query,
                        AddonsInputField::ProfileName => &mut self.addons_ui.profile_draft.name,
                        AddonsInputField::GithubUrl => &mut self.addons_ui.github_url_draft,
                    };
                    if edit_text_key(buf, ev, cx, false) {
                        if field == AddonsInputField::ProfileName && buf.chars().count() > 64 {
                            *buf = buf.chars().take(64).collect();
                        } else if field == AddonsInputField::GithubUrl && buf.chars().count() > 256 {
                            *buf = buf.chars().take(256).collect();
                        }
                        cx.notify();
                    }
                }
            }
            return;
        }

        // Inline 6-digit OTP entry (placed after focused search/friends inputs so digits aren't stolen)
        if !self.sheet_open
            && !modal_open
            && let Some((otp_idx, otp_id)) =
                crate::rail::resolve_active_otp_account(&snap.accounts, snap.selected_account)
        {
            crate::rail::sync_otp_draft(
                &mut self.otp_draft,
                &mut self.otp_target_account_id,
                Some(otp_id),
            );
            if key == "escape" && !self.otp_draft.is_empty() {
                zeroize_string(&mut self.otp_draft);
                cx.notify();
                return;
            }
            if edit_otp_key(&mut self.otp_draft, ev, cx) {
                if self.otp_draft.len() >= 6 {
                    let code: String = self.otp_draft.chars().take(6).collect();
                    zeroize_string(&mut self.otp_draft);
                    self.dispatch(
                        EngineAction::SubmitOtp {
                            idx: otp_idx,
                            code,
                        },
                        cx,
                    );
                } else {
                    cx.notify();
                }
                return;
            }
        }

        // Global keyboard shortcuts
        let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
        if ctrl && !self.sheet_open && !modal_open {
            if key.eq_ignore_ascii_case("a") {
                let filter = if ev.keystroke.modifiers.shift {
                    crystal_core::AccountSelectionFilter::None
                } else {
                    crystal_core::AccountSelectionFilter::All
                };
                self.dispatch(EngineAction::SelectAccountsFilter(filter), cx);
                return;
            }
            if key.eq_ignore_ascii_case("i") {
                self.dispatch(
                    EngineAction::SelectAccountsFilter(
                        crystal_core::AccountSelectionFilter::Invert,
                    ),
                    cx,
                );
                return;
            }
        }
        if key == "escape" && self.handle_escape(cx) {
            return;
        }
        match key {
            "enter" if !self.sheet_open && !modal_open => {
                self.dispatch(EngineAction::LaunchPicked, cx);
            }
            "left" | "right" | "up" | "down" if !self.sheet_open && !modal_open => {
                let on_windows_tab =
                    self.page == Page::Features && self.features_tab == FeaturesTab::Windows;
                match resolve_arrow_key_action(
                    key,
                    ev.keystroke.modifiers.shift,
                    on_windows_tab,
                    snap.linux_compositor,
                ) {
                    Some(ArrowKeyAction::Nudge(dx, dy)) => {
                        self.dispatch(
                            EngineAction::NudgeAccountWindow {
                                idx: snap.selected_account,
                                dx,
                                dy,
                            },
                            cx,
                        );
                    }
                    Some(ArrowKeyAction::StepAccount(delta)) => {
                        self.dispatch(EngineAction::StepSelectedAccount(delta), cx);
                    }
                    None => {}
                }
            }
            "[" if !self.sheet_open && !modal_open => {
                self.clear_transient_inputs();
                self.canvas_drag = None;
                self.page = self.page.step(-1);
                cx.notify();
            }
            "]" if !self.sheet_open && !modal_open => {
                self.clear_transient_inputs();
                self.canvas_drag = None;
                self.page = self.page.step(1);
                cx.notify();
            }
            "e" if !modal_open && !ctrl && !ev.keystroke.modifiers.alt => {
                if self.sheet_open {
                    self.close_sheet(cx);
                } else {
                    self.open_selected_sheet(cx);
                }
            }
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
                if !self.sheet_open && !modal_open && !ctrl && !ev.keystroke.modifiers.alt =>
            {
                if let Ok(n) = key.parse::<usize>() {
                    let idx = n - 1;
                    self.dispatch(EngineAction::SelectAccount(idx), cx);
                    self.dispatch(EngineAction::ToggleAccountPick(idx), cx);
                }
            }
            _ => {}
        }
    }
}
