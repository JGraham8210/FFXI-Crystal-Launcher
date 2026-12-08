//! Slide-over Account Settings drawer.
//!
//! Unified scrollable form (`ACCOUNT` · `LAUNCH` · `STATUS`) whose footer `Save` button
//! commits both account profile settings and vault credentials together.

use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, checkbox, danger_btn, hbetween, hstack, icon, mono_txt, portrait_badge,
    redact_sensitive_text, redact_user_path, sanitize_ui_text, txt, vstack,
};
use crate::{CrystalApp, Page};
use crystal_core::{
    AccountCredentials, AccountLamp, AccountView, AppSnapshot, EngineAction, Installation,
};
use crystal_ipc::{EcoMode, HookLayer, Region, ServerTarget};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetField {
    Name,
    PolId,
    PolPassword,
    ServerHost,
    Username,
    Password,
    TotpSecret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetDropdown {
    WindowerProfile,
    AshitaIni,
    CharSlot,
    Installation,
}

/// Ephemeral UI draft for the unified Account Settings drawer (never persisted until `Save`).
/// Bound by immutable `account_id` so background selection changes never cross-contaminate saves,
/// and zeroizes all secret heap buffers on close and `Drop`.
#[derive(Clone)]
pub struct AccountSheetDraft {
    pub account_id: String,
    pub orig_target: ServerTarget,
    pub active_field: Option<SheetField>,
    pub open_dropdown: Option<SheetDropdown>,
    pub show_pol_id: bool,
    pub show_pol_pass: bool,
    pub show_se_pass: bool,
    pub show_totp: bool,
    pub clear_totp_requested: bool,
    pub confirm_clear_vault: bool,
    pub name: String,
    pub pol_id: String,
    pub pol_password: String,
    pub install_id: String,
    pub is_private: bool,
    pub region: Region,
    pub server_host: String,
    pub hairpin: bool,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
}

impl Default for AccountSheetDraft {
    fn default() -> Self {
        Self {
            account_id: String::new(),
            orig_target: ServerTarget::Retail { region: Region::Us },
            active_field: None,
            open_dropdown: None,
            show_pol_id: false,
            show_pol_pass: false,
            show_se_pass: false,
            show_totp: false,
            clear_totp_requested: false,
            confirm_clear_vault: false,
            name: String::new(),
            pol_id: String::new(),
            pol_password: String::new(),
            install_id: String::new(),
            is_private: false,
            region: Region::Us,
            server_host: String::new(),
            hairpin: false,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
        }
    }
}

impl fmt::Debug for AccountSheetDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSheetDraft")
            .field("account_id", &self.account_id)
            .field("active_field", &self.active_field)
            .field("open_dropdown", &self.open_dropdown)
            .field("install_id", &self.install_id)
            .field("is_private", &self.is_private)
            .field("region", &self.region)
            .field("pol_id", &"[REDACTED]")
            .field("pol_password", &"[REDACTED]")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for AccountSheetDraft {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

fn parse_host_and_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.trim().parse::<u16>().ok())
            .filter(|&p| p > 0);
        return (format!("[{ipv6}]"), port);
    }
    if trimmed.matches(':').count() == 1
        && let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.trim().parse::<u16>()
        && port > 0
        && !h.trim().is_empty()
    {
        return (h.trim().to_string(), Some(port));
    }
    (trimmed.to_string(), None)
}

impl AccountSheetDraft {
    pub fn from_account(acc: &AccountView, privacy_mode: bool) -> Self {
        let (is_private, region, server_host, hairpin) = match &acc.target {
            ServerTarget::Retail { region } => (false, *region, "127.0.0.1".to_string(), false),
            ServerTarget::LandSandBoat {
                host,
                auth_port,
                hairpin,
                ..
            } => {
                let host_label = if *auth_port != 54231 {
                    format!("{host}:{auth_port}")
                } else {
                    host.clone()
                };
                (true, Region::Us, host_label, *hairpin)
            }
            ServerTarget::ExternalBootloader { name, .. } => {
                (true, Region::Us, name.clone(), false)
            }
        };
        Self {
            account_id: acc.id.clone(),
            orig_target: acc.target.clone(),
            active_field: None,
            open_dropdown: None,
            show_pol_id: acc.pol_id.is_empty() && !privacy_mode,
            show_pol_pass: false,
            show_se_pass: false,
            show_totp: false,
            clear_totp_requested: false,
            confirm_clear_vault: false,
            name: acc.raw_name.clone(),
            pol_id: acc.pol_id.clone(),
            pol_password: String::new(),
            install_id: acc.install_id.clone(),
            is_private,
            region,
            server_host,
            hairpin,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
        }
    }

    pub fn zeroize_secrets(&mut self) {
        for secret in [
            &mut self.pol_password,
            &mut self.password,
            &mut self.totp_secret,
            &mut self.username,
            &mut self.pol_id,
        ] {
            crystal_core::util::zeroize_string(secret);
            secret.shrink_to_fit();
        }
    }

    pub fn scrub(&mut self) {
        self.zeroize_secrets();
        self.account_id.clear();
        self.name.clear();
        self.server_host.clear();
        self.install_id.clear();
        self.active_field = None;
        self.open_dropdown = None;
        self.show_pol_id = false;
        self.show_pol_pass = false;
        self.show_se_pass = false;
        self.show_totp = false;
        self.clear_totp_requested = false;
        self.confirm_clear_vault = false;
    }

    pub fn active_buf_mut(&mut self) -> Option<&mut String> {
        match self.active_field? {
            SheetField::Name => Some(&mut self.name),
            SheetField::PolId => {
                self.confirm_clear_vault = false;
                Some(&mut self.pol_id)
            }
            SheetField::PolPassword => {
                self.confirm_clear_vault = false;
                Some(&mut self.pol_password)
            }
            SheetField::ServerHost => Some(&mut self.server_host),
            SheetField::Username => {
                self.confirm_clear_vault = false;
                Some(&mut self.username)
            }
            SheetField::Password => {
                self.confirm_clear_vault = false;
                Some(&mut self.password)
            }
            SheetField::TotpSecret => {
                self.clear_totp_requested = false;
                self.confirm_clear_vault = false;
                Some(&mut self.totp_secret)
            }
        }
    }

    pub fn has_credential_edits(&self) -> bool {
        !self.pol_password.trim().is_empty()
            || !self.username.trim().is_empty()
            || !self.password.trim().is_empty()
            || !self.totp_secret.trim().is_empty()
            || self.clear_totp_requested
    }

    pub fn has_identity_edits(&self, acc: &AccountView) -> bool {
        self.name.trim() != acc.raw_name.trim()
            || !self.pol_id.trim().eq_ignore_ascii_case(acc.pol_id.trim())
            || self.install_id != acc.install_id
            || self.build_target() != acc.target
    }

    pub fn build_target(&self) -> ServerTarget {
        if !self.is_private {
            return ServerTarget::Retail {
                region: self.region,
            };
        }
        if let ServerTarget::ExternalBootloader { ref name, .. } = self.orig_target {
            let trimmed = self.server_host.trim();
            if trimmed.is_empty() || trimmed == name.trim() {
                return self.orig_target.clone();
            }
        }
        let (parsed_host, explicit_port) = parse_host_and_port(&self.server_host);
        let host = if parsed_host.is_empty() {
            "127.0.0.1".to_string()
        } else {
            parsed_host
        };
        if let ServerTarget::LandSandBoat {
            ref name,
            host: ref orig_host,
            auth_port,
            data_port,
            view_port,
            tls,
            ref fingerprint_sha256,
            ..
        } = self.orig_target
        {
            let same_host = host.eq_ignore_ascii_case(orig_host);
            let next_name = if same_host && !name.trim().is_empty() {
                name.clone()
            } else if host == "127.0.0.1" {
                "LandSandBoat".into()
            } else {
                host.clone()
            };
            ServerTarget::LandSandBoat {
                name: next_name,
                host,
                auth_port: explicit_port.unwrap_or(auth_port),
                data_port,
                view_port,
                tls,
                hairpin: self.hairpin,
                fingerprint_sha256: if same_host {
                    fingerprint_sha256.clone()
                } else {
                    None
                },
            }
        } else {
            ServerTarget::LandSandBoat {
                name: if host == "127.0.0.1" {
                    "LandSandBoat".into()
                } else {
                    host.clone()
                },
                host,
                auth_port: explicit_port.unwrap_or(54231),
                data_port: 54230,
                view_port: 54001,
                tls: true,
                hairpin: self.hairpin,
                fingerprint_sha256: None,
            }
        }
    }
}

/// Resolves the live account index matching `sheet_draft.account_id` and commits any pending
/// profile or vault edits, taking/zeroizing plaintext secret buffers instead of cloning them.
pub fn commit_sheet_draft(this: &mut CrystalApp, cx: &mut Context<CrystalApp>) -> Option<usize> {
    let snap = this.engine.snapshot();
    let acc = snap
        .accounts
        .iter()
        .find(|a| a.id == this.sheet_draft.account_id)?;
    let idx = acc.index;

    if this.sheet_draft.has_identity_edits(acc) {
        let target = this.sheet_draft.build_target();
        let name = sanitize_ui_text(&this.sheet_draft.name, 64, false);
        let pol_id = sanitize_ui_text(&this.sheet_draft.pol_id, 32, false);
        let install_id = this.sheet_draft.install_id.clone();
        this.sheet_draft.orig_target = target.clone();
        this.dispatch(
            EngineAction::UpdateAccountIdentity {
                idx,
                name,
                pol_id,
                install_id,
                target,
            },
            cx,
        );
    }

    if this.sheet_draft.has_credential_edits() {
        let is_prv = this.sheet_draft.is_private;
        let username = std::mem::take(&mut this.sheet_draft.username);
        let password = std::mem::take(&mut this.sheet_draft.password);
        let pol_password = std::mem::take(&mut this.sheet_draft.pol_password);
        let mut raw_totp = std::mem::take(&mut this.sheet_draft.totp_secret);
        let clear_totp = this.sheet_draft.clear_totp_requested;
        this.sheet_draft.clear_totp_requested = false;

        let totp_secret = if !raw_totp.trim().is_empty() {
            let trimmed = raw_totp.trim().to_string();
            crystal_core::util::zeroize_string(&mut raw_totp);
            Some(trimmed)
        } else if clear_totp {
            crystal_core::util::zeroize_string(&mut raw_totp);
            Some(String::new())
        } else {
            crystal_core::util::zeroize_string(&mut raw_totp);
            None
        };

        let creds = if is_prv {
            let mut unused_pol = pol_password;
            crystal_core::util::zeroize_string(&mut unused_pol);
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: String::new(),
                lsb_username: username,
                lsb_password: password,
                totp_secret: None,
            }
        } else {
            AccountCredentials {
                se_id: username,
                se_password: password,
                pol_password,
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret,
            }
        };
        this.dispatch(EngineAction::SaveAccountCredentials { idx, creds }, cx);
    }

    Some(idx)
}

fn resolve_sheet_idx(this: &CrystalApp) -> Option<usize> {
    this.engine
        .snapshot()
        .accounts
        .iter()
        .find(|a| a.id == this.sheet_draft.account_id)
        .map(|a| a.index)
}

pub fn render_account_sheet(
    acc: &AccountView,
    snap: &AppSnapshot,
    draft: &AccountSheetDraft,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let privacy_on = snap.settings.privacy_mode;
    let is_live =
        acc.lamp == AccountLamp::Game || (acc.lamp == AccountLamp::Working && !acc.pre_signing_in);
    let auto_login_on = acc.auto_login_slot.is_some();
    let hooks = [
        (HookLayer::Windower4, "Windower"),
        (HookLayer::Ashita4, "Ashita"),
        (HookLayer::Vanilla, "Vanilla"),
    ];
    let hook_help = match acc.hook {
        HookLayer::Windower4 => "Signs in without PlayOnline and starts the game through Windower.",
        HookLayer::Ashita4 => "Signs in without PlayOnline and starts the game through Ashita v4.",
        HookLayer::Vanilla => "Starts FINAL FANTASY XI directly with no external hook layer.",
    };
    let regions = [(Region::Us, "US"), (Region::Eu, "EU"), (Region::Jp, "JP")];
    let eco_opts = [
        ("Full", EcoMode::Full, matches!(acc.eco, EcoMode::Full)),
        ("Eco 15", EcoMode::default_eco(), matches!(acc.eco, EcoMode::EcoFps { .. })),
        ("Zero-GPU", EcoMode::default_zero_gpu(), matches!(acc.eco, EcoMode::ZeroGpu { .. })),
        ("Ghost", EcoMode::default_ghost(), matches!(acc.eco, EcoMode::Ghost { .. })),
    ];

    let cur_windower_label = acc
        .windower_profile
        .clone()
        .unwrap_or_else(|| "Default (Windower's default profile)".into());
    let cur_ashita_label = acc
        .ashita_ini
        .clone()
        .unwrap_or_else(|| "Auto (default boot config)".into());
    let cur_slot_label = match acc.auto_login_slot {
        Some(s) => format!("Slot {s}"),
        None => "Slot 1".into(),
    };
    let cur_install_label = snap
        .installations
        .iter()
        .find(|i| i.id == draft.install_id)
        .map(|i| format!("{} ({})", i.name, redact_user_path(&i.ffxi_dir, privacy_on)))
        .unwrap_or_else(|| "Use the launcher's default game folder".into());

    let status_dot = match acc.lamp {
        AccountLamp::Game => theme.ice,
        AccountLamp::Working => theme.ice,
        AccountLamp::SignedIn => theme.ok,
        AccountLamp::Code => theme.warn,
        AccountLamp::Error => theme.danger,
        AccountLamp::Ready => theme.ok,
        AccountLamp::Off => theme.faint,
    };
    let is_signed_in = acc.lamp == AccountLamp::SignedIn;
    let draft_has_retail_creds = acc.has_saved_credentials
        || (!draft.pol_password.trim().is_empty() && !draft.password.trim().is_empty());
    let can_presign = !draft.is_private
        && !is_live
        && !is_signed_in
        && !acc.pre_signing_in
        && draft_has_retail_creds
        && !draft.pol_id.trim().is_empty();
    let preserving_bootloader = match &draft.orig_target {
        ServerTarget::ExternalBootloader { name, .. } => {
            let trimmed = draft.server_host.trim();
            trimmed.is_empty() || trimmed == name.trim()
        }
        _ => false,
    };

    div()
        .id("sheet-backdrop")
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.56))
        .flex()
        .justify_end()
        .on_click(cx.listener(|this, _, _, cx| this.close_sheet(cx)))
        .child(
            vstack(0.0)
                .id("sheet-panel")
                .w(px(460.0))
                .h_full()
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
                        .child(vstack(2.0).child(eyebrow("ACCOUNT SETTINGS", theme)).child(bold_txt(19.0, theme.ink, sanitize_ui_text(&acc.display_name, 64, false))))
                        .child(
                            div()
                                .id("sheet-close-btn")
                                .w(px(30.0))
                                .h(px(30.0))
                                .rounded(px(7.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .hover(|s| s.bg(theme.fill))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| this.close_sheet(cx)))
                                .child(icon("icons/win-close.svg", 13.0, 13.0, theme.sub)),
                        ),
                )
                .child(
                    vstack(14.0)
                        .id("sheet-body-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .px(px(24.0))
                        .py(px(20.0))
                        .child(eyebrow("ACCOUNT", theme))
                        .child(
                            vstack(6.0)
                                .child(field_label("Portrait", theme))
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
                                        .child(action_btn("sheet-change-portrait", "Change", false, theme, cx.listener(|this, _, _, cx| {
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.portrait_picker_page = 0;
                                                this.portrait_picker_idx = Some(live_idx);
                                                cx.notify();
                                            }
                                        }))),
                                ),
                        )
                        .child(input_field(
                            "field-name",
                            "Display name",
                            "How it appears in Crystal, e.g. Main",
                            &draft.name,
                            privacy_on && draft.active_field != Some(SheetField::Name),
                            draft.active_field == Some(SheetField::Name),
                            theme,
                            focus_field(SheetField::Name, cx),
                        ))
                        .child(
                            vstack(5.0)
                                .child(field_label("Server", theme))
                                .child(
                                    seg_bar(theme)
                                        .child(seg_item("sheet-srv-retail", "Retail PlayOnline", !draft.is_private, theme, cx.listener(|this, _, _, cx| {
                                            this.sheet_draft.is_private = false;
                                            cx.notify();
                                        })))
                                        .child(seg_item("sheet-srv-lsb", "Private Server (WIP)", draft.is_private, theme, cx.listener(|this, _, _, cx| {
                                            this.sheet_draft.is_private = true;
                                            cx.notify();
                                        }))),
                                ),
                        )
                        .when(!draft.is_private, |el| {
                            let pol_pass_placeholder = if acc.has_saved_credentials { "••••••••••••" } else { "PlayOnline password" };
                            let se_pass_placeholder = if acc.has_saved_credentials { "••••••••••••" } else { "Password" };
                            let totp_placeholder = if draft.clear_totp_requested {
                                "Will be removed on Save"
                            } else if acc.has_totp {
                                "Saved in vault (enter new to replace)"
                            } else {
                                "Optional"
                            };
                            let pol_btn_lbl = if draft.pol_password.is_empty() && acc.has_saved_credentials { "Change" } else if draft.show_pol_pass { "Hide" } else { "Show" };
                            el.child(input_with_btn(
                                "field-polid", "PlayOnline ID", "Your PlayOnline ID", &draft.pol_id, !draft.show_pol_id || privacy_on,
                                draft.active_field == Some(SheetField::PolId), "sheet-toggle-polid", if draft.show_pol_id && !privacy_on { "Hide" } else { "Show" }, theme,
                                focus_field(SheetField::PolId, cx),
                                cx.listener(|this, _, _, cx| { this.sheet_draft.show_pol_id = !this.sheet_draft.show_pol_id; cx.notify(); }),
                            ))
                            .child(
                                vstack(4.0)
                                    .child(input_with_btn(
                                        "field-polpass", "PlayOnline password", pol_pass_placeholder, &draft.pol_password, !draft.show_pol_pass || privacy_on,
                                        draft.active_field == Some(SheetField::PolPassword), "sheet-toggle-polpass", pol_btn_lbl, theme,
                                        focus_field(SheetField::PolPassword, cx),
                                        cx.listener(|this, _, _, cx| {
                                            if this.sheet_draft.pol_password.is_empty() {
                                                this.clear_transient_inputs();
                                                this.sheet_draft.active_field = Some(SheetField::PolPassword);
                                            } else {
                                                this.sheet_draft.show_pol_pass = !this.sheet_draft.show_pol_pass;
                                            }
                                            cx.notify();
                                        }),
                                    ))
                                    .child(txt(11.5, theme.faint, "Legacy PlayOnline password (up to 15 chars — separate from Square Enix password).")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(10.0))
                                    .child(div().flex_1().min_w_0().child(input_field(
                                        "field-user",
                                        "Square Enix ID",
                                        if acc.has_saved_credentials { "Saved in vault" } else { "Square Enix account ID" },
                                        &draft.username,
                                        privacy_on,
                                        draft.active_field == Some(SheetField::Username),
                                        theme,
                                        focus_field(SheetField::Username, cx),
                                    )))
                                    .child(
                                        vstack(5.0)
                                            .flex_1()
                                            .min_w_0()
                                            .child(
                                                hbetween(6.0)
                                                    .child(field_label("Square Enix password", theme))
                                                    .when(!draft.password.is_empty() && !privacy_on, |lbl| {
                                                        lbl.child(
                                                            bold_txt(11.5, theme.ice, if draft.show_se_pass { "Hide" } else { "Show" })
                                                                .id("sheet-toggle-sepass")
                                                                .hover(|s| s.opacity(0.85))
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(|this, _, _, cx| {
                                                                    this.sheet_draft.show_se_pass = !this.sheet_draft.show_se_pass;
                                                                    cx.notify();
                                                                })),
                                                        )
                                                    }),
                                            )
                                            .child(input_box("field-pass", se_pass_placeholder, &draft.password, !draft.show_se_pass || privacy_on, draft.active_field == Some(SheetField::Password), theme, focus_field(SheetField::Password, cx))),
                                    ),
                            )
                            .child(
                                vstack(4.0)
                                    .child(input_with_btn(
                                        "field-totp", "Authenticator key", totp_placeholder, &draft.totp_secret, !draft.show_totp || privacy_on,
                                        draft.active_field == Some(SheetField::TotpSecret), "sheet-toggle-totp", if draft.show_totp && !privacy_on { "Hide" } else { "Show" }, theme,
                                        focus_field(SheetField::TotpSecret, cx),
                                        cx.listener(|this, _, _, cx| { this.sheet_draft.show_totp = !this.sheet_draft.show_totp; cx.notify(); }),
                                    ))
                                    .child(
                                        hbetween(8.0)
                                            .child(txt(11.5, theme.faint, "From Square Enix's authenticator setup. Codes are filled in for you.").flex_1())
                                            .when(acc.has_totp || draft.clear_totp_requested, |row| {
                                                let removing = draft.clear_totp_requested;
                                                row.child(
                                                    bold_txt(11.5, if removing { theme.ice } else { theme.warn }, if removing { "Undo remove TOTP" } else { "Remove TOTP" })
                                                        .id("sheet-remove-totp")
                                                        .flex_shrink_0()
                                                        .hover(|s| s.opacity(0.85))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            crystal_core::util::zeroize_string(&mut this.sheet_draft.totp_secret);
                                                            this.sheet_draft.clear_totp_requested = !removing;
                                                            cx.notify();
                                                        })),
                                                )
                                            }),
                                    ),
                            )
                            .child(
                                vstack(5.0)
                                    .child(field_label("Region", theme))
                                    .child(seg_bar(theme).children(regions.into_iter().map(|(r, label)| {
                                        seg_item(SharedString::from(format!("sheet-reg-{label}")), label, draft.region == r, theme, cx.listener(move |this, _, _, cx| {
                                            this.sheet_draft.region = r;
                                            cx.notify();
                                        }))
                                    })))
                                    .when_some(
                                        snap.installations.iter().find(|i| i.id == draft.install_id).or_else(|| snap.installations.iter().find(|i| !i.patch_locked)).filter(|i| !i.patch_locked && i.region != draft.region).cloned(),
                                        |col, inst| {
                                            let inst_region = inst.region;
                                            let (inst_label, draft_label) = (inst_region.label(), draft.region.label());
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
                                                            .child(icon("icons/alert.svg", 14.0, 14.0, theme.warn))
                                                            .child(txt(11.5, theme.warn, format!("Selected install '{}' is {inst_label}, but account region is {draft_label}. Mismatched regions fail PlayOnline login.", inst.name)).flex_1()),
                                                    )
                                                    .child(
                                                        hstack(8.0)
                                                            .flex_wrap()
                                                            .child(action_btn("sheet-fix-region-match-install", SharedString::from(format!("Switch region to {inst_label}")), false, theme, cx.listener(move |this, _, _, cx| {
                                                                this.sheet_draft.region = inst_region;
                                                                cx.notify();
                                                            })))
                                                            .when_some(matching_install, |row, alt_inst| {
                                                                let (alt_id, alt_name) = (alt_inst.id.clone(), alt_inst.name.clone());
                                                                row.child(action_btn("sheet-fix-install-match-region", SharedString::from(format!("Use {alt_name}")), false, theme, cx.listener(move |this, _, _, cx| {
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
                            let hairpin_on = draft.hairpin;
                            el.child(
                                hstack(10.0)
                                    .items_start()
                                    .p(px(12.0))
                                    .rounded(px(10.0))
                                    .border_1()
                                    .border_color(theme.warn.opacity(0.45))
                                    .bg(theme.warn.opacity(0.08))
                                    .child(div().pt(px(2.0)).child(icon("icons/alert.svg", 14.0, 14.0, theme.warn)))
                                    .child(
                                        vstack(3.0)
                                            .flex_1()
                                            .min_w_0()
                                            .child(bold_txt(12.5, theme.warn, "Private servers (Work in Progress)"))
                                            .child(
                                                txt(
                                                    11.5,
                                                    theme.ink2,
                                                    if preserving_bootloader {
                                                        "External bootloader target preserved. Change the host/IP below only if migrating this profile to LandSandBoat."
                                                    } else {
                                                        "LandSandBoat private server support is under active development (supports host or host:port). Retail PlayOnline is fully supported."
                                                    },
                                                )
                                                .line_height(px(16.0)),
                                            ),
                                    ),
                            )
                            .child(input_field(
                                "field-host",
                                "Server host / IP (optional :port)",
                                "127.0.0.1 or play.example.org:54231",
                                &draft.server_host,
                                privacy_on && draft.active_field != Some(SheetField::ServerHost),
                                draft.active_field == Some(SheetField::ServerHost),
                                theme,
                                focus_field(SheetField::ServerHost, cx),
                            ))
                            .when(!preserving_bootloader, |col| {
                                col.child(
                                    hstack(10.0)
                                        .id("sheet-hairpin-check")
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.sheet_draft.hairpin = !this.sheet_draft.hairpin;
                                            cx.notify();
                                        }))
                                        .child(checkbox("sheet-hairpin-box", 18.0, 5.0, hairpin_on, theme, cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.sheet_draft.hairpin = !this.sheet_draft.hairpin;
                                            cx.notify();
                                        })))
                                        .child(txt(13.0, theme.ink, "Hairpin NAT fix (local LAN / self-hosted server)")),
                                )
                            })
                            .child(
                                div()
                                    .flex()
                                    .gap(px(10.0))
                                    .child(div().flex_1().min_w_0().child(input_field("field-user", "Username", if acc.has_saved_credentials { "Saved in vault" } else { "Server username" }, &draft.username, privacy_on, draft.active_field == Some(SheetField::Username), theme, focus_field(SheetField::Username, cx))))
                                    .child(div().flex_1().min_w_0().child(input_field("field-pass", "Password", if acc.has_saved_credentials { "••••••••••••" } else { "Password" }, &draft.password, true, draft.active_field == Some(SheetField::Password), theme, focus_field(SheetField::Password, cx)))),
                            )
                        })
                        .child(
                            hbetween(8.0)
                                .child(
                                    hstack(7.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(icon("icons/check.svg", 12.0, 12.0, if acc.has_saved_credentials { theme.ok } else { theme.sub }))
                                        .child(txt(
                                            11.5,
                                            theme.sub,
                                            if draft.is_private {
                                                "Saved encrypted on this PC. Sent only to your private server."
                                            } else {
                                                "Saved encrypted on this PC. Sent only to PlayOnline."
                                            },
                                        )),
                                )
                                .when(acc.has_saved_credentials, |el| {
                                    if draft.confirm_clear_vault {
                                        el.child(
                                            hstack(6.0)
                                                .flex_shrink_0()
                                                .child(txt(11.5, theme.danger, "Clear vault?"))
                                                .child(danger_btn("sheet-clear-vault-confirm", "Clear", theme, cx.listener(|this, _, _, cx| {
                                                    this.sheet_draft.confirm_clear_vault = false;
                                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                                        this.dispatch(EngineAction::ClearAccountCredentials(live_idx), cx);
                                                    } else {
                                                        cx.notify();
                                                    }
                                                })))
                                                .child(action_btn("sheet-clear-vault-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                                    this.sheet_draft.confirm_clear_vault = false;
                                                    cx.notify();
                                                }))),
                                        )
                                    } else {
                                        el.child(
                                            bold_txt(11.5, theme.danger, "Clear saved")
                                                .id("sheet-clear-vault")
                                                .flex_shrink_0()
                                                .hover(|s| s.opacity(0.85))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.sheet_draft.confirm_clear_vault = true;
                                                    cx.notify();
                                                })),
                                        )
                                    }
                                }),
                        )
                        .child(div().pt(px(8.0)).child(eyebrow("LAUNCH", theme)))
                        .child(
                            vstack(5.0)
                                .child(field_label("Launch with", theme))
                                .child(seg_bar(theme).children(hooks.into_iter().map(|(h, label)| {
                                    seg_item(SharedString::from(format!("sheet-hook-{label}")), label, acc.hook == h, theme, cx.listener(move |this, _, _, cx| {
                                        this.sheet_draft.open_dropdown = None;
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            this.dispatch(EngineAction::UpdateAccountHook { idx: live_idx, hook: h }, cx);
                                        }
                                    }))
                                })))
                                .child(txt(11.5, theme.faint, hook_help)),
                        )
                        .when(acc.hook == HookLayer::Windower4, |el| {
                            el.child(optional_profile_dropdown(
                                "wprof", "Windower profile", "Default (Windower's default profile)", &cur_windower_label,
                                &snap.windower_profiles, acc.windower_profile.as_deref(),
                                SheetDropdown::WindowerProfile, draft.open_dropdown == Some(SheetDropdown::WindowerProfile), theme,
                                |live_idx, val| EngineAction::SetAccountWindowerProfile { idx: live_idx, profile: val }, cx,
                            ))
                            .when(snap.windower_exe_available, |col| {
                                let windower_open = snap
                                    .tool_install_job
                                    .as_ref()
                                    .is_some_and(|j| j.active && j.tool_name == "Windower 4");
                                let needs_dotnet = cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready;
                                col.child(
                                    hstack(8.0)
                                        .child(action_btn(
                                            "sheet-edit-windower-profiles",
                                            if windower_open { "Windower running…" } else if needs_dotnet { "Install .NET 4.8" } else { "Open Windower 4" },
                                            needs_dotnet && !windower_open,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                if windower_open {
                                                    return;
                                                }
                                                if needs_dotnet {
                                                    this.close_sheet(cx);
                                                    this.page = Page::Settings;
                                                    this.settings_tab = crate::settings_page::SettingsTab::System;
                                                    cx.notify();
                                                } else {
                                                    this.dispatch(EngineAction::RunWindowerSetup, cx);
                                                }
                                            }),
                                        ))
                                        .child(txt(
                                            11.5,
                                            if needs_dotnet { theme.warn } else { theme.faint },
                                            if needs_dotnet {
                                                "Windower.exe requires .NET 4.8 in the Wine prefix (not Wine Mono)."
                                            } else {
                                                "Manage plugins, addons, settings, and profiles."
                                            },
                                        )),
                                )
                            })
                        })
                        .when(acc.hook == HookLayer::Ashita4, |el| {
                            el.child(optional_profile_dropdown(
                                "aini", "Ashita boot config", "Auto (default boot config)", &cur_ashita_label,
                                &snap.ashita_inis, acc.ashita_ini.as_deref(),
                                SheetDropdown::AshitaIni, draft.open_dropdown == Some(SheetDropdown::AshitaIni), theme,
                                |live_idx, val| EngineAction::SetAccountAshitaIni { idx: live_idx, ini: val }, cx,
                            ))
                        })
                        .child(
                            vstack(8.0)
                                .child(
                                    hstack(10.0)
                                        .id("sheet-autologin-check")
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.sheet_draft.open_dropdown = None;
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.dispatch(EngineAction::SetAccountAutoLogin { idx: live_idx, slot: (!auto_login_on).then_some(1) }, cx);
                                            }
                                        }))
                                        .child(checkbox("sheet-autologin-box", 18.0, 5.0, auto_login_on, theme, cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.sheet_draft.open_dropdown = None;
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.dispatch(EngineAction::SetAccountAutoLogin { idx: live_idx, slot: (!auto_login_on).then_some(1) }, cx);
                                            }
                                        })))
                                        .child(txt(13.5, theme.ink, "Log in to a character automatically")),
                                )
                                .when(acc.auto_login_slot.is_some(), |el| {
                                    let open = draft.open_dropdown == Some(SheetDropdown::CharSlot);
                                    el.child(
                                        vstack(5.0)
                                            .pl(px(28.0))
                                            .child(field_label("Character slot", theme))
                                            .child(dropdown_box("sheet-slot-trigger", &cur_slot_label, open, theme, toggle_sheet_dd(SheetDropdown::CharSlot, cx)))
                                            .when(open, |list| {
                                                list.child(
                                                    dropdown_menu_box(theme)
                                                        .id("sheet-slot-list")
                                                        .max_h(px(180.0))
                                                        .overflow_y_scroll()
                                                        .children((1u8..=16u8).map(|slot| {
                                                            dropdown_opt(SharedString::from(format!("sheet-slot-opt-{slot}")), format!("Slot {slot}"), acc.auto_login_slot == Some(slot), theme, cx.listener(move |this, _, _, cx| {
                                                                this.sheet_draft.open_dropdown = None;
                                                                if let Some(live_idx) = resolve_sheet_idx(this) {
                                                                    this.dispatch(EngineAction::SetAccountAutoLogin { idx: live_idx, slot: Some(slot) }, cx);
                                                                }
                                                            }))
                                                        })),
                                                )
                                            })
                                            .child(txt(11.5, theme.faint, "Unavailable slots stay at character selection.")),
                                    )
                                }),
                        )
                        .when(!draft.is_private, |el| {
                            let pre_on = acc.effective_pre_sign_in;
                            el.child(
                                vstack(4.0)
                                    .child(
                                        hstack(10.0)
                                            .id("sheet-presign-check")
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.sheet_draft.open_dropdown = None;
                                                if let Some(live_idx) = resolve_sheet_idx(this) {
                                                    this.dispatch(
                                                        EngineAction::SetAccountPreSignIn {
                                                            idx: live_idx,
                                                            mode: Some(!pre_on),
                                                        },
                                                        cx,
                                                    );
                                                }
                                            }))
                                            .child(checkbox(
                                                "sheet-presign-box",
                                                18.0,
                                                5.0,
                                                pre_on,
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.sheet_draft.open_dropdown = None;
                                                    if let Some(live_idx) = resolve_sheet_idx(this) {
                                                        this.dispatch(
                                                            EngineAction::SetAccountPreSignIn {
                                                                idx: live_idx,
                                                                mode: Some(!pre_on),
                                                            },
                                                            cx,
                                                        );
                                                    }
                                                }),
                                            ))
                                            .child(txt(13.5, theme.ink, "Pre-sign in when Crystal opens")),
                                    )
                                    .child(
                                        txt(
                                            11.5,
                                            theme.faint,
                                            "Signs into PlayOnline in the background for instant Play. Turn off for shared accounts so opening Crystal won't kick anyone off.",
                                        )
                                        .pl(px(28.0)),
                                    ),
                            )
                        })
                        .child(render_install_dropdown(&snap.installations, &draft.install_id, &cur_install_label, privacy_on, draft.open_dropdown == Some(SheetDropdown::Installation), theme, cx))
                        .child(
                            vstack(5.0)
                                .child(field_label("Background power mode", theme))
                                .child(seg_bar(theme).children(eco_opts.into_iter().enumerate().map(|(i, (label, mode, active))| {
                                    seg_item(SharedString::from(format!("sheet-eco-{i}")), label, active, theme, cx.listener(move |this, _, _, cx| {
                                        if let Some(live_idx) = resolve_sheet_idx(this) {
                                            this.dispatch(EngineAction::SetAccountEco { idx: live_idx, mode }, cx);
                                        }
                                    }))
                                }))),
                        )
                        .child(div().pt(px(8.0)).child(eyebrow("STATUS", theme)))
                        .child(
                            hbetween(12.0)
                                .px(px(14.0))
                                .py(px(12.0))
                                .rounded(px(10.0))
                                .border_1()
                                .border_color(theme.hairline)
                                .bg(theme.fill)
                                .child(hstack(8.0).child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(status_dot)).child(bold_txt(13.0, theme.ink, redact_sensitive_text(&acc.status_text, snap))))
                                .child(
                                    hstack(8.0)
                                        .when(is_signed_in, |el| el.child(action_btn("sheet-status-signout", "Sign out", false, theme, cx.listener(|this, _, _, cx| {
                                            if let Some(live_idx) = resolve_sheet_idx(this) {
                                                this.dispatch(EngineAction::SignOutOne(live_idx), cx);
                                            }
                                        }))))
                                        .when(can_presign, |el| el.child(action_btn("sheet-status-signin", "Sign in", false, theme, cx.listener(|this, _, _, cx| {
                                            if let Some(live_idx) = commit_sheet_draft(this, cx) {
                                                this.dispatch(EngineAction::PreSignInOne(live_idx), cx);
                                            }
                                        }))))
                                        .child(action_btn("sheet-status-act", if is_live { "Shut down" } else { "Play now" }, is_signed_in, theme, cx.listener(move |this, _, _, cx| {
                                            if is_live {
                                                if let Some(live_idx) = resolve_sheet_idx(this) {
                                                    this.dispatch(EngineAction::ShutdownOne(live_idx), cx);
                                                }
                                            } else if let Some(live_idx) = commit_sheet_draft(this, cx) {
                                                this.dispatch(EngineAction::LaunchOne(live_idx), cx);
                                            }
                                        }))),
                                ),
                        )
                        .child({
                            let total_mins = acc.playtime_secs / 60;
                            let playtime_label = if total_mins >= 60 {
                                format!("{}h {}m played", total_mins / 60, total_mins % 60)
                            } else if total_mins > 0 {
                                format!("{total_mins}m played")
                            } else {
                                "No recorded playtime".to_string()
                            };
                            let last_str = match acc.last_played.as_deref() {
                                Some(lp) if !lp.is_empty() => format!("Last played {lp} · {playtime_label}"),
                                _ => playtime_label,
                            };
                            hbetween(10.0)
                                .px(px(2.0))
                                .child(mono_txt(11.5, theme.sub, last_str))
                                .child(action_btn("sheet-view-log", "View log", false, theme, cx.listener(|this, _, _, cx| {
                                    this.close_sheet(cx);
                                    this.page = Page::Logs;
                                    cx.notify();
                                })))
                        }),
                )
                .child(
                    hbetween(12.0)
                        .px(px(24.0))
                        .py(px(14.0))
                        .border_t_1()
                        .border_color(theme.hairline)
                        .child(
                            bold_txt(13.0, theme.danger, "Delete account")
                                .id("sheet-remove-acc")
                                .px(px(6.0))
                                .py(px(5.0))
                                .rounded(px(7.0))
                                .hover(|s| s.bg(theme.fill))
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
                                .child(action_btn("sheet-footer-cancel", "Cancel", false, theme, cx.listener(|this, _, _, cx| this.close_sheet(cx))))
                                .child(action_btn("sheet-footer-save", "Save", true, theme, cx.listener(|this, _, _, cx| {
                                    let _ = commit_sheet_draft(this, cx);
                                    this.close_sheet(cx);
                                }))),
                        ),
                ),
        )
}

fn focus_field(field: SheetField, cx: &mut Context<CrystalApp>) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.clear_transient_inputs();
        this.sheet_draft.active_field = Some(field);
        this.sheet_draft.open_dropdown = None;
        cx.notify();
    })
}

fn toggle_sheet_dd(dd: SheetDropdown, cx: &mut Context<CrystalApp>) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    cx.listener(move |this, _, _, cx| {
        this.sheet_draft.open_dropdown = (this.sheet_draft.open_dropdown != Some(dd)).then_some(dd);
        cx.notify();
    })
}

fn seg_bar(theme: SkylineTheme) -> Div {
    hstack(0.0).h(px(36.0)).p(px(3.0)).rounded(px(9.0)).bg(theme.field).border_1().border_color(theme.hairline)
}

fn dropdown_menu_box(theme: SkylineTheme) -> Div {
    vstack(1.0).p(px(5.0)).rounded(px(9.0)).border_1().border_color(theme.line).bg(theme.bg)
}

#[allow(clippy::too_many_arguments)]
fn optional_profile_dropdown(
    slug: &'static str,
    label: &'static str,
    default_opt: &'static str,
    cur_label: &str,
    items: &[String],
    current: Option<&str>,
    dd: SheetDropdown,
    open: bool,
    theme: SkylineTheme,
    make_action: impl Fn(usize, Option<String>) -> EngineAction + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let mut opts: Vec<(Option<String>, String)> = vec![(None, default_opt.into())];
    for it in items {
        opts.push((Some(it.clone()), it.clone()));
    }
    if let Some(cur) = current && !opts.iter().any(|(v, _)| v.as_deref() == Some(cur)) {
        opts.push((Some(cur.to_string()), cur.to_string()));
    }
    vstack(5.0)
        .child(field_label(label, theme))
        .child(dropdown_box(SharedString::from(format!("sheet-{slug}-trigger")), cur_label, open, theme, toggle_sheet_dd(dd, cx)))
        .when(open, |box_el| {
            box_el.child(dropdown_menu_box(theme).children(opts.into_iter().enumerate().map(|(i, (val, lbl))| {
                let active = current == val.as_deref();
                dropdown_opt(SharedString::from(format!("sheet-{slug}-opt-{i}")), lbl, active, theme, cx.listener(move |this, _, _, cx| {
                    this.sheet_draft.open_dropdown = None;
                    if let Some(live_idx) = resolve_sheet_idx(this) {
                        this.dispatch(make_action(live_idx, val.clone()), cx);
                    }
                }))
            })))
        })
}

fn render_install_dropdown(
    installations: &[Installation],
    selected_id: &str,
    cur_label: &str,
    privacy_on: bool,
    open: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    vstack(5.0)
        .child(field_label("Game folder for this account", theme))
        .child(dropdown_box("sheet-inst-trigger", cur_label, open, theme, toggle_sheet_dd(SheetDropdown::Installation, cx)))
        .when(open, |el| {
            el.child(dropdown_menu_box(theme).children(installations.iter().enumerate().map(|(i, inst)| {
                let iid = inst.id.clone();
                let safe_dir = redact_user_path(&inst.ffxi_dir, privacy_on);
                dropdown_opt(SharedString::from(format!("sheet-inst-opt-{i}")), format!("{} · {safe_dir}", inst.name), selected_id == inst.id, theme, cx.listener(move |this, _, _, cx| {
                    this.sheet_draft.install_id = iid.clone();
                    this.sheet_draft.open_dropdown = None;
                    cx.notify();
                }))
            })))
        })
        .child(txt(11.5, theme.faint, "Pick a Retail or Patch-Locked Private Server (WIP) installation."))
}

fn eyebrow(text: &'static str, theme: SkylineTheme) -> Div {
    bold_txt(10.5, theme.faint, text)
}

fn field_label(text: &'static str, theme: SkylineTheme) -> Div {
    txt(12.5, theme.ink2, text).font_weight(FontWeight::MEDIUM)
}

fn input_box(
    id: &'static str,
    placeholder: &'static str,
    value: &str,
    secret: bool,
    focused: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hstack(0.0)
        .id(id)
        .h(px(38.0))
        .px(px(12.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if focused { theme.ice } else { theme.line })
        .bg(theme.field)
        .cursor_text()
        .on_click(on_click)
        .child(txt(13.0, if value.is_empty() { theme.faint } else { theme.ink }, format_input_display(value, placeholder, secret, focused)).flex_1().min_w_0().overflow_hidden())
}

#[allow(clippy::too_many_arguments)]
fn input_field(
    id: &'static str,
    label: &'static str,
    placeholder: &'static str,
    value: &str,
    secret: bool,
    focused: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(5.0)
        .child(field_label(label, theme))
        .child(input_box(id, placeholder, value, secret, focused, theme, on_click))
}

#[allow(clippy::too_many_arguments)]
fn input_with_btn(
    id: &'static str,
    label: &'static str,
    placeholder: &'static str,
    value: &str,
    secret: bool,
    focused: bool,
    btn_id: &'static str,
    btn_label: &'static str,
    theme: SkylineTheme,
    on_focus: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_btn: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    vstack(5.0)
        .child(field_label(label, theme))
        .child(
            hstack(8.0)
                .child(input_box(id, placeholder, value, secret, focused, theme, on_focus).flex_1().min_w_0())
                .child(
                    bold_txt(12.5, theme.ink, btn_label)
                        .id(btn_id)
                        .w(px(74.0))
                        .h(px(38.0))
                        .rounded(px(8.0))
                        .border_1()
                        .border_color(theme.line)
                        .bg(theme.fill)
                        .hover(move |s| s.bg(theme.fill2))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_click(on_btn),
                ),
        )
}

fn format_input_display(value: &str, placeholder: &str, secret: bool, focused: bool) -> String {
    if value.is_empty() {
        if focused { "|".into() } else { placeholder.into() }
    } else if secret {
        let dots = "•".repeat(value.chars().count());
        if focused { format!("{dots}|") } else { dots }
    } else if focused {
        format!("{value}|")
    } else {
        value.into()
    }
}

fn seg_item(
    id: impl Into<ElementId>,
    label: &'static str,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    bold_txt(12.5, if active { theme.ink } else { theme.sub }, label)
        .id(id)
        .flex_1()
        .h_full()
        .rounded(px(6.0))
        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .flex()
        .items_center()
        .justify_center()
        .hover(move |s| s.text_color(theme.ink))
        .cursor_pointer()
        .on_click(on_click)
}

fn dropdown_box(
    id: impl Into<ElementId>,
    value: &str,
    open: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(8.0)
        .id(id)
        .h(px(38.0))
        .px(px(12.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if open { theme.ice } else { theme.line })
        .bg(theme.field)
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
        .child(txt(13.0, theme.ink, value.to_string()).flex_1().min_w_0().overflow_hidden())
        .child(icon("icons/chevron-down.svg", 13.0, 13.0, theme.sub))
}

fn dropdown_opt(
    id: impl Into<ElementId>,
    label: String,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(8.0)
        .id(id)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(6.0))
        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .hover(move |s| s.bg(theme.fill2))
        .cursor_pointer()
        .on_click(on_click)
        .child(txt(12.5, if active { theme.ice_hi } else { theme.ink }, label).flex_1().min_w_0().overflow_hidden().font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }))
        .when(active, |r| r.child(txt(11.5, theme.ice, "✓")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn draft_debug_redacts_secrets_and_scrub_clears_all_fields() {
        let mut draft = AccountSheetDraft::default();
        draft.account_id = "acc-1".into();
        draft.pol_id = "ABCD1234".into();
        draft.pol_password = "secret_pol_pass".into();
        draft.username = "se_account".into();
        draft.password = "secret_se_password".into();
        draft.totp_secret = "JBSWY3DPEHPK3PXP".into();
        draft.show_pol_id = true;
        draft.show_totp = true;
        let dbg = format!("{draft:?}");
        assert!(!dbg.contains("ABCD1234"));
        assert!(!dbg.contains("secret_pol_pass"));
        assert!(!dbg.contains("se_account"));
        assert!(!dbg.contains("secret_se_password"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(dbg.contains("[REDACTED]"));

        draft.scrub();
        assert!(draft.pol_password.is_empty() && draft.pol_password.capacity() == 0);
        assert!(draft.password.is_empty() && draft.password.capacity() == 0);
        assert!(draft.totp_secret.is_empty() && draft.totp_secret.capacity() == 0);
        assert!(!draft.show_pol_id && !draft.show_totp);
    }

    #[core::prelude::v1::test]
    fn build_target_preserves_external_bootloader_and_custom_lsb_fields() {
        let bootloader = ServerTarget::ExternalBootloader {
            name: "CustomServer".into(),
            exe_path: r"C:\Games\CustomServer\loader.exe".into(),
            args: vec!["--user".into(), "hero".into()],
        };
        let mut draft_bl = AccountSheetDraft::default();
        draft_bl.orig_target = bootloader.clone();
        draft_bl.is_private = true;
        draft_bl.server_host = "CustomServer".into();
        assert_eq!(draft_bl.build_target(), bootloader);

        let custom_lsb = ServerTarget::LandSandBoat {
            name: "ExampleLSB".into(),
            host: "play.example.org".into(),
            auth_port: 54331,
            data_port: 54330,
            view_port: 54002,
            tls: false,
            hairpin: false,
            fingerprint_sha256: Some("aa".repeat(32)),
        };
        let mut draft_lsb = AccountSheetDraft::default();
        draft_lsb.orig_target = custom_lsb;
        draft_lsb.is_private = true;
        draft_lsb.server_host = "play.example.org:54331".into();
        draft_lsb.hairpin = true;
        assert_eq!(
            draft_lsb.build_target(),
            ServerTarget::LandSandBoat {
                name: "ExampleLSB".into(),
                host: "play.example.org".into(),
                auth_port: 54331,
                data_port: 54330,
                view_port: 54002,
                tls: false,
                hairpin: true,
                fingerprint_sha256: Some("aa".repeat(32)),
            }
        );

        // Changing host:port updates auth_port and drops the old host's TOFU fingerprint.
        draft_lsb.server_host = "new.server.org:55555".into();
        assert_eq!(
            draft_lsb.build_target(),
            ServerTarget::LandSandBoat {
                name: "new.server.org".into(),
                host: "new.server.org".into(),
                auth_port: 55555,
                data_port: 54330,
                view_port: 54002,
                tls: false,
                hairpin: true,
                fingerprint_sha256: None,
            }
        );
    }
}
