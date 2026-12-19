use crate::widgets::sanitize_ui_text;
use crate::CrystalApp;
use crystal_core::{AccountCredentials, AccountView, EngineAction};
use crystal_ipc::{Region, ServerTarget};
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
    LsbNewPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetDropdown {
    WindowerProfile,
    WindowerPath,
    AshitaIni,
    CharSlot,
    Installation,
}

/// Sanitized identity payload ready to dispatch via `EngineAction::UpdateAccountIdentity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityUpdate {
    pub name: String,
    pub pol_id: String,
    pub install_id: String,
    pub target: ServerTarget,
}

/// Ephemeral UI draft for the unified Account Settings drawer (never persisted until `Save`).
/// Bound by immutable `account_id` so background selection changes never cross-contaminate saves,
/// and zeroizes all secret heap buffers on close and `Drop`.
#[derive(Clone)]
pub struct AccountSheetDraft {
    pub account_id: String,
    pub orig_target: ServerTarget,
    /// True when the sheet was opened from a Privacy Mode masked snapshot; blank `name`,
    /// `pol_id`, and `server_host` mean "untouched — keep existing saved value".
    pub opened_in_privacy: bool,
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
    pub tls_override: Option<bool>,
    pub hairpin: bool,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub lsb_change_pw_open: bool,
    pub lsb_new_password: String,
}

impl Default for AccountSheetDraft {
    fn default() -> Self {
        Self {
            account_id: String::new(),
            orig_target: ServerTarget::Retail { region: Region::Us },
            opened_in_privacy: false,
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
            tls_override: None,
            hairpin: false,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            lsb_change_pw_open: false,
            lsb_new_password: String::new(),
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
            .field("lsb_new_password", &"[REDACTED]")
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
            ServerTarget::Retail { region } => (
                false,
                *region,
                if privacy_mode {
                    String::new()
                } else {
                    "127.0.0.1".to_string()
                },
                false,
            ),
            ServerTarget::LandSandBoat {
                host,
                auth_port,
                hairpin,
                ..
            } => {
                let host_label = if privacy_mode {
                    String::new()
                } else if *auth_port != 54231 {
                    format!("{host}:{auth_port}")
                } else {
                    host.clone()
                };
                (true, Region::Us, host_label, *hairpin)
            }
            ServerTarget::ExternalBootloader { name, .. } => (
                true,
                Region::Us,
                if privacy_mode {
                    String::new()
                } else {
                    name.clone()
                },
                false,
            ),
        };
        Self {
            account_id: acc.id.clone(),
            orig_target: acc.target.clone(),
            opened_in_privacy: privacy_mode,
            active_field: None,
            open_dropdown: None,
            show_pol_id: acc.pol_id.is_empty() && !privacy_mode,
            show_pol_pass: false,
            show_se_pass: false,
            show_totp: false,
            clear_totp_requested: false,
            confirm_clear_vault: false,
            name: if privacy_mode {
                String::new()
            } else {
                acc.raw_name.clone()
            },
            pol_id: if privacy_mode {
                String::new()
            } else {
                acc.pol_id.clone()
            },
            pol_password: String::new(),
            install_id: acc.install_id.clone(),
            is_private,
            region,
            server_host,
            tls_override: None,
            hairpin,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            lsb_change_pw_open: false,
            lsb_new_password: String::new(),
        }
    }

    pub fn toggle_show_pol_id(&mut self, privacy_on: bool) -> bool {
        if privacy_on {
            return false;
        }
        self.show_pol_id = !self.show_pol_id;
        true
    }

    pub fn toggle_show_totp(&mut self, privacy_on: bool) -> bool {
        if privacy_on {
            return false;
        }
        self.show_totp = !self.show_totp;
        true
    }

    /// Handles clicking the PlayOnline password accessory button (`Change` / `Show` / `Hide`).
    /// Returns `Some(true)` to focus the password input, `Some(false)` when visibility toggled,
    /// or `None` when Privacy Mode suppresses secret unmasking.
    pub fn handle_pol_pass_button(
        &mut self,
        has_saved_credentials: bool,
        privacy_on: bool,
    ) -> Option<bool> {
        if self.pol_password.is_empty() && has_saved_credentials {
            Some(true)
        } else if privacy_on {
            None
        } else {
            self.show_pol_pass = !self.show_pol_pass;
            Some(false)
        }
    }

    pub fn is_preserving_bootloader(&self) -> bool {
        if !self.is_private {
            return false;
        }
        match &self.orig_target {
            ServerTarget::ExternalBootloader { name, .. } => {
                let trimmed = self.server_host.trim();
                trimmed.is_empty() || trimmed == name.trim()
            }
            _ => false,
        }
    }

    pub fn effective_tls(&self) -> bool {
        self.tls_override.unwrap_or(match &self.orig_target {
            ServerTarget::LandSandBoat { tls, .. } => *tls,
            _ => true,
        })
    }

    pub fn close_lsb_change_password(&mut self) {
        crystal_core::util::zeroize_string(&mut self.lsb_new_password);
        self.lsb_new_password.shrink_to_fit();
        self.lsb_change_pw_open = false;
        if self.active_field == Some(SheetField::LsbNewPassword) {
            self.active_field = None;
        }
    }

    pub fn lsb_create_account_credentials(&self) -> (String, String) {
        (
            clean_lsb_username(&self.username),
            clean_lsb_password(&self.password),
        )
    }

    /// Extracts `(username, current_password, new_password)` for `EngineAction::ChangeLsbPassword`,
    /// returning `None` if the new password is empty/masked, and immediately zeroizing transient
    /// password drafts so subsequent `Save` or sheet close never retains or clobbers secrets.
    pub fn take_lsb_password_change(&mut self) -> Option<(String, String, String)> {
        let new_password = clean_lsb_password(&self.lsb_new_password);
        if new_password.is_empty() {
            return None;
        }
        let username = clean_lsb_username(&self.username);
        let current_password = clean_lsb_password(&self.password);
        self.close_lsb_change_password();
        crystal_core::util::zeroize_string(&mut self.password);
        self.password.shrink_to_fit();
        Some((username, current_password, new_password))
    }

    pub fn zeroize_secrets(&mut self) {
        for secret in [
            &mut self.pol_password,
            &mut self.password,
            &mut self.lsb_new_password,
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
        self.tls_override = None;
        self.opened_in_privacy = false;
        self.active_field = None;
        self.open_dropdown = None;
        self.show_pol_id = false;
        self.show_pol_pass = false;
        self.show_se_pass = false;
        self.show_totp = false;
        self.clear_totp_requested = false;
        self.confirm_clear_vault = false;
        self.lsb_change_pw_open = false;
    }

    pub fn active_buf_mut(&mut self) -> Option<&mut String> {
        match self.active_field? {
            SheetField::Name => Some(&mut self.name),
            SheetField::PolId => Some(&mut self.pol_id),
            SheetField::PolPassword => Some(&mut self.pol_password),
            SheetField::ServerHost => Some(&mut self.server_host),
            SheetField::Username => Some(&mut self.username),
            SheetField::Password => Some(&mut self.password),
            SheetField::TotpSecret => Some(&mut self.totp_secret),
            SheetField::LsbNewPassword => Some(&mut self.lsb_new_password),
        }
    }

    /// Clears pending confirmation flags only after an actual text edit occurs in `active_field`,
    /// so non-editing keys (Shift/Ctrl/Alt/arrows/Delete) never silently desync UI state.
    pub fn on_active_field_edited(&mut self) {
        match self.active_field {
            Some(SheetField::TotpSecret) => {
                self.clear_totp_requested = false;
                self.confirm_clear_vault = false;
            }
            Some(
                SheetField::PolId
                | SheetField::PolPassword
                | SheetField::Username
                | SheetField::Password
                | SheetField::LsbNewPassword,
            ) => {
                self.confirm_clear_vault = false;
            }
            Some(SheetField::Name | SheetField::ServerHost) | None => {}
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
        let name_changed = if self.opened_in_privacy {
            !self.name.trim().is_empty()
        } else {
            self.name.trim() != acc.raw_name.trim()
        };
        let pol_id_changed = if self.opened_in_privacy {
            !self.pol_id.trim().is_empty()
        } else {
            !self.pol_id.trim().eq_ignore_ascii_case(acc.pol_id.trim())
        };
        let target_changed = if self.opened_in_privacy
            && self.is_private
            && self.server_host.trim().is_empty()
            && let (
                ServerTarget::LandSandBoat {
                    auth_port: o_ap,
                    data_port: o_dp,
                    view_port: o_vp,
                    ..
                },
                ServerTarget::LandSandBoat {
                    auth_port: a_ap,
                    data_port: a_dp,
                    view_port: a_vp,
                    tls: a_tls,
                    hairpin: a_hairpin,
                    ..
                },
            ) = (&self.orig_target, &acc.target)
        {
            *o_ap != *a_ap
                || *o_dp != *a_dp
                || *o_vp != *a_vp
                || self.effective_tls() != *a_tls
                || self.hairpin != *a_hairpin
        } else {
            self.build_target() != acc.target
        };
        name_changed || pol_id_changed || self.install_id != acc.install_id || target_changed
    }

    /// Builds an `IdentityUpdate` if the user changed any identity field, ensuring untouched
    /// privacy-mode fields never emit masked literals (`"••••••••"` / `"Account N"`) or clobber
    /// saved values even if privacy mode was toggled while the sheet stayed open.
    pub fn build_identity_update(
        &self,
        acc: &AccountView,
        privacy_mode: bool,
    ) -> Option<IdentityUpdate> {
        if !self.has_identity_edits(acc) {
            return None;
        }
        let mut target = self.build_target();
        if self.opened_in_privacy
            && self.is_private
            && self.server_host.trim().is_empty()
            && !privacy_mode
            && let (
                ServerTarget::LandSandBoat {
                    name: dst_name,
                    host: dst_host,
                    fingerprint_sha256: dst_fp,
                    ..
                },
                ServerTarget::LandSandBoat {
                    name: src_name,
                    host: src_host,
                    fingerprint_sha256: src_fp,
                    ..
                },
            ) = (&mut target, &acc.target)
        {
            *dst_name = src_name.clone();
            *dst_host = src_host.clone();
            *dst_fp = src_fp.clone();
        }
        let raw_name = sanitize_ui_text(&self.name, 64, false);
        let name = if self.opened_in_privacy && raw_name.trim().is_empty() {
            if privacy_mode {
                String::new()
            } else {
                acc.raw_name.clone()
            }
        } else {
            raw_name
        };
        let raw_pol_id = sanitize_ui_text(&self.pol_id, 32, false);
        let pol_id = if self.opened_in_privacy && raw_pol_id.trim().is_empty() {
            if privacy_mode {
                String::new()
            } else {
                acc.pol_id.clone()
            }
        } else {
            raw_pol_id
        };
        Some(IdentityUpdate {
            name,
            pol_id,
            install_id: self.install_id.clone(),
            target,
        })
    }

    pub fn build_target(&self) -> ServerTarget {
        if !self.is_private {
            return ServerTarget::Retail { region: self.region };
        }
        if self.is_preserving_bootloader() {
            return self.orig_target.clone();
        }
        let tls = self.effective_tls();
        let (parsed_host, explicit_port) = parse_host_and_port(&self.server_host);
        if let ServerTarget::LandSandBoat {
            ref name,
            host: ref orig_host,
            auth_port,
            data_port,
            view_port,
            ref fingerprint_sha256,
            ..
        } = self.orig_target
        {
            if self.opened_in_privacy && parsed_host.is_empty() {
                return ServerTarget::LandSandBoat {
                    name: String::new(),
                    host: String::new(),
                    auth_port,
                    data_port,
                    view_port,
                    tls,
                    hairpin: self.hairpin,
                    fingerprint_sha256: None,
                };
            }
            let host = if parsed_host.is_empty() {
                "127.0.0.1".to_string()
            } else {
                parsed_host
            };
            let same_host = !self.opened_in_privacy && host.eq_ignore_ascii_case(orig_host);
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
                auth_port: explicit_port.unwrap_or(54231),
                data_port,
                view_port,
                tls,
                hairpin: self.hairpin,
                fingerprint_sha256: if same_host { fingerprint_sha256.clone() } else { None },
            }
        } else {
            let host = if parsed_host.is_empty() {
                "127.0.0.1".to_string()
            } else {
                parsed_host
            };
            ServerTarget::LandSandBoat {
                name: if host == "127.0.0.1" { "LandSandBoat".into() } else { host.clone() },
                host,
                auth_port: explicit_port.unwrap_or(54231),
                data_port: 54230,
                view_port: 54001,
                tls,
                hairpin: self.hairpin,
                fingerprint_sha256: None,
            }
        }
    }
}

/// Resolves the live account index matching `sheet_draft.account_id` and commits any pending
/// profile or vault edits, taking/zeroizing plaintext secret buffers instead of cloning them.
pub fn commit_sheet_draft(this: &mut CrystalApp, cx: &mut Context<CrystalApp>) -> Option<usize> {
    let (idx, _) = commit_identity_if_needed(this, cx)?;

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
                totp_secret,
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

pub(super) fn commit_lsb_identity_if_needed(
    this: &mut CrystalApp,
    cx: &mut Context<CrystalApp>,
) -> Option<String> {
    commit_identity_if_needed(this, cx).map(|(_, acc_id)| acc_id)
}

fn commit_identity_if_needed(
    this: &mut CrystalApp,
    cx: &mut Context<CrystalApp>,
) -> Option<(usize, String)> {
    let snap = this.engine.snapshot();
    let acc = snap.accounts.iter().find(|a| a.id == this.sheet_draft.account_id)?;
    let (idx, acc_id) = (acc.index, acc.id.clone());
    if let Some(update) = this
        .sheet_draft
        .build_identity_update(acc, snap.settings.privacy_mode)
    {
        this.sheet_draft.orig_target = update.target.clone();
        this.sheet_draft.tls_override = None;
        this.dispatch(
            EngineAction::UpdateAccountIdentity {
                idx,
                name: update.name,
                pol_id: update.pol_id,
                install_id: update.install_id,
                target: update.target,
            },
            cx,
        );
    }
    Some((idx, acc_id))
}

fn is_bullet_mask(trimmed: &str) -> bool {
    !trimmed.is_empty() && trimmed.chars().all(|c| c == '•')
}

fn clean_lsb_username(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_bullet_mask(trimmed) {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn clean_lsb_password(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_bullet_mask(trimmed) {
        String::new()
    } else {
        raw.to_string()
    }
}

pub(super) fn resolve_sheet_idx(this: &CrystalApp) -> Option<usize> {
    this.engine
        .snapshot()
        .accounts
        .iter()
        .find(|a| a.id == this.sheet_draft.account_id)
        .map(|a| a.index)
}


pub(super) fn pol_password_exceeds_limit(pw: &str) -> bool {
    !pw.is_empty() && pw.len() > 15
}

pub(super) fn format_totp_preview_code(code: &str, privacy_mode: bool) -> String {
    if privacy_mode { "••••••".to_string() } else { code.to_string() }
}
