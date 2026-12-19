use super::types::{AccountLamp, AccountSelectionFilter, EngineAction, PadPreset};
use super::Engine;
use crate::config::{AccountGroup, AccountProfile};
use crate::discovery::probe_game_compat_for_install;
use crate::updater::InstallUpdateStatus;
use crate::vault::{normalize_totp_secret, AccountCredentials};
use crystal_ipc::{EcoMode, HookLayer, HostCommand, Region, ServerTarget, VirtualGameConfig};

impl Engine {
    pub(super) fn unique_account_id(&self, prefix: &str) -> String {
        for n in 1usize.. {
            let candidate = format!("{prefix}-{n}");
            if !self.config.accounts.iter().any(|a| a.id == candidate) {
                return candidate;
            }
        }
        unreachable!()
    }

    pub(super) fn apply_account_selection_filter(
        &mut self,
        filter: AccountSelectionFilter,
        additive: bool,
    ) {
        for acc in &mut self.config.accounts {
            let sess = self.sessions.get(&acc.id);
            let is_live = sess.is_some_and(|s| s.is_live_game());
            let is_signed_in = sess.is_some_and(|s| s.signed_in || s.lamp == AccountLamp::SignedIn);
            let matched = match filter {
                AccountSelectionFilter::All => true,
                AccountSelectionFilter::None => false,
                AccountSelectionFilter::Invert => !acc.checked,
                AccountSelectionFilter::InGame => is_live,
                AccountSelectionFilter::Ready => !is_live,
                AccountSelectionFilter::SignedIn => is_signed_in,
                AccountSelectionFilter::NotSignedIn => !is_signed_in && !is_live,
            };
            acc.checked = if additive && !matches!(filter, AccountSelectionFilter::None) {
                acc.checked || matched
            } else {
                matched
            };
        }
        self.save_config();
    }

    pub(super) fn apply_account_group(&mut self, group_id: &str, additive: bool) {
        if let Some(grp) = self.config.groups.iter().find(|g| g.id == group_id).cloned() {
            for acc in &mut self.config.accounts {
                let in_group = grp.account_ids.iter().any(|id| id == &acc.id);
                if additive {
                    if in_group {
                        acc.checked = true;
                    }
                } else {
                    acc.checked = in_group;
                }
            }
            self.save_config();
        }
    }

    pub(super) fn launch_account_group(&mut self, group_id: &str) {
        let Some(grp) = self.config.groups.iter().find(|g| g.id == group_id).cloned() else {
            return;
        };
        let mut indices = Vec::new();
        for (idx, acc) in self.config.accounts.iter_mut().enumerate() {
            let in_group = grp.account_ids.iter().any(|id| id == &acc.id);
            acc.checked = in_group;
            if in_group {
                indices.push(idx);
            }
        }
        self.save_config();
        if !indices.is_empty() {
            self.logs.info(
                "accounts",
                format!("Launching group '{}' ({} account(s))", grp.name, indices.len()),
            );
            self.request_launch_indices(indices);
        }
    }

    fn unique_group_id(&self) -> String {
        for n in 1usize.. {
            let candidate = format!("grp-{n}");
            if !self.config.groups.iter().any(|g| g.id == candidate) {
                return candidate;
            }
        }
        unreachable!()
    }

    pub(super) fn save_account_group(&mut self, raw_name: String) {
        let name = raw_name.trim().to_string();
        let picked_ids: Vec<String> = self
            .config
            .accounts
            .iter()
            .filter(|a| a.checked)
            .map(|a| a.id.clone())
            .collect();
        if name.is_empty() || name == "••••••••" || picked_ids.is_empty() {
            return;
        }
        if let Some(existing) = self
            .config
            .groups
            .iter_mut()
            .find(|g| g.name.eq_ignore_ascii_case(&name))
        {
            existing.account_ids = picked_ids;
        } else {
            let id = self.unique_group_id();
            self.config.groups.push(AccountGroup {
                id,
                name: name.clone(),
                account_ids: picked_ids,
            });
        }
        self.logs
            .info("accounts", format!("Saved selection group '{name}'"));
        self.save_config();
    }

    pub(super) fn rename_account_group(&mut self, group_id: &str, new_name: String) {
        let trimmed = new_name.trim();
        if trimmed.is_empty() || trimmed == "••••••••" {
            return;
        }
        let privacy_on = self.config.settings.privacy_mode;
        if let Some((idx, grp)) = self
            .config
            .groups
            .iter_mut()
            .enumerate()
            .find(|(_, g)| g.id == group_id)
        {
            if privacy_on && trimmed == format!("Group {}", idx + 1) {
                return;
            }
            let old = std::mem::replace(&mut grp.name, trimmed.to_string());
            self.logs.info(
                "accounts",
                format!("Renamed selection group '{old}' -> '{trimmed}'"),
            );
            self.save_config();
        }
    }

    pub(super) fn sign_out_idle_host_for_index(&mut self, idx: usize) {
        let Some(acc) = self.config.accounts.get(idx) else {
            return;
        };
        let is_idle_host = self.sessions.get(&acc.id).is_some_and(|s| {
            !s.is_live_game()
                && (s.signed_in
                    || s.parked
                    || s.pre_signing_in
                    || matches!(s.lamp, AccountLamp::SignedIn | AccountLamp::Code))
        });
        let has_queued_presign = self.pending_presigns.iter().any(|p| p.idx == idx)
            || self
                .deferred_totp_launches
                .iter()
                .any(|d| d.account_id == acc.id && !d.start_game);
        if is_idle_host || has_queued_presign {
            self.sign_out_index(idx);
            self.sync_live_sessions_file();
        }
    }

    pub(super) fn update_account_identity(
        &mut self,
        idx: usize,
        name: String,
        pol_id: String,
        install_id: String,
        target: ServerTarget,
    ) {
        let privacy_on = self.config.settings.privacy_mode;
        let mut identity_changed = false;
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let old_pol_id = acc.pol_id.clone();
            let old_install_id = acc.install_id.clone();
            let old_target = acc.target.clone();
            let masked_name = format!("Account {}", idx + 1);
            let trimmed_name = name.trim();
            if !trimmed_name.is_empty()
                && trimmed_name != "••••••••"
                && !(privacy_on && trimmed_name == masked_name)
            {
                acc.name = trimmed_name.to_string();
            }
            let trimmed_pol = pol_id.trim();
            let preserve_pol = trimmed_pol == "••••••••"
                || (privacy_on && trimmed_pol.is_empty() && !acc.pol_id.is_empty());
            if !preserve_pol {
                acc.pol_id = trimmed_pol.to_ascii_uppercase();
            }
            if !install_id.is_empty() {
                acc.install_id = install_id;
            }
            let next_target = match (target, &acc.target) {
                (
                    ServerTarget::LandSandBoat {
                        name: in_name,
                        host: in_host,
                        auth_port,
                        data_port,
                        view_port,
                        tls,
                        hairpin,
                        fingerprint_sha256,
                    },
                    ServerTarget::LandSandBoat {
                        name: old_name,
                        host: old_host,
                        fingerprint_sha256: old_fp,
                        ..
                    },
                ) => {
                    let host_trimmed = in_host.trim();
                    let preserve_host = host_trimmed == "••••••••"
                        || (privacy_on && host_trimmed.is_empty() && !old_host.is_empty());
                    let final_host = if preserve_host {
                        old_host.clone()
                    } else {
                        host_trimmed.to_string()
                    };
                    let name_trimmed = in_name.trim();
                    let preserve_name = name_trimmed == "••••••••"
                        || (privacy_on
                            && (name_trimmed.is_empty() || name_trimmed == "Private Server")
                            && !old_name.is_empty());
                    let final_name = if preserve_name {
                        old_name.clone()
                    } else if name_trimmed.is_empty() {
                        final_host.clone()
                    } else {
                        name_trimmed.to_string()
                    };
                    let final_fp = if fingerprint_sha256.is_some() {
                        fingerprint_sha256
                    } else if preserve_host || final_host.eq_ignore_ascii_case(old_host) {
                        old_fp.clone()
                    } else {
                        None
                    };
                    ServerTarget::LandSandBoat {
                        name: final_name,
                        host: final_host,
                        auth_port,
                        data_port,
                        view_port,
                        tls,
                        hairpin,
                        fingerprint_sha256: final_fp,
                    }
                }
                (
                    ServerTarget::ExternalBootloader {
                        name: in_name,
                        exe_path: in_exe,
                        args: in_args,
                    },
                    ServerTarget::ExternalBootloader {
                        name: old_name,
                        exe_path: old_exe,
                        args: old_args,
                    },
                ) if in_exe.trim() == "••••••••" => ServerTarget::ExternalBootloader {
                    name: if in_name.trim().is_empty() || in_name.trim() == "Private Server" {
                        old_name.clone()
                    } else {
                        in_name.trim().to_string()
                    },
                    exe_path: old_exe.clone(),
                    args: if in_args.is_empty() { old_args.clone() } else { in_args },
                },
                (other, _) => other,
            };
            acc.target = next_target;
            identity_changed = acc.pol_id != old_pol_id
                || acc.install_id != old_install_id
                || acc.target != old_target;
            self.logs.info(
                "accounts",
                format!("Updated profile '{}' ({})", acc.name, acc.target.short_name()),
            );
            self.game_compat = probe_game_compat_for_install(
                &self.config.installations,
                self.selected_install_id(),
            );
            self.revalidate_social_account_id();
            self.save_config();
        }
        if identity_changed {
            self.sign_out_idle_host_for_index(idx);
        }
    }

    pub(super) fn revalidate_social_account_id(&mut self) {
        let is_retail = |id: &str, accounts: &[AccountProfile]| {
            accounts.iter().any(|a| a.id == id && !a.target.is_private())
        };
        if self
            .social_state
            .account_id()
            .is_some_and(|id| !is_retail(id, &self.config.accounts))
        {
            self.social_state = crate::pol::PolSocialState::SignedOut;
        }
        if !self
            .social_account_id
            .as_deref()
            .is_some_and(|id| is_retail(id, &self.config.accounts))
        {
            self.social_account_id = self
                .config
                .accounts
                .iter()
                .find(|a| !a.target.is_private())
                .map(|a| a.id.clone());
        }
    }

    pub(super) fn save_account_credentials(&mut self, idx: usize, mut creds: AccountCredentials) {
        let Some(acc) = self.config.accounts.get(idx) else {
            return;
        };
        let id = acc.id.clone();
        let name = acc.name.clone();
        if let Some(sess) = self.sessions.get_mut(&id) {
            sess.consecutive_auth_failures = 0;
        }
        // Smart merge: preserve existing vaulted secrets when a form field is left blank.
        // Explicit empty string (`Some("")`) clears TOTP, while `None` preserves it.
        let prev = self.vault.get(&id).cloned();
        let mut merged = prev.clone().unwrap_or_default();
        if !creds.se_id.trim().is_empty() {
            merged.se_id = creds.se_id.trim().to_string();
        }
        if !creds.se_password.is_empty() {
            merged.se_password = std::mem::take(&mut creds.se_password);
        }
        if !creds.pol_password.is_empty() {
            merged.pol_password = std::mem::take(&mut creds.pol_password);
        }
        if !creds.lsb_username.trim().is_empty() {
            merged.lsb_username = creds.lsb_username.trim().to_string();
        }
        if !creds.lsb_password.is_empty() {
            merged.lsb_password = std::mem::take(&mut creds.lsb_password);
        }
        if let Some(mut secret) = creds.totp_secret.take() {
            let trimmed = secret.trim();
            if trimmed.is_empty() {
                merged.totp_secret = None;
            } else if let Some(normalized) = normalize_totp_secret(trimmed) {
                merged.totp_secret = Some(normalized);
            } else {
                self.logs.warn(
                    "vault",
                    format!("Ignored invalid TOTP secret or otpauth URI for '{name}'"),
                );
            }
            crate::util::zeroize_string(&mut secret);
        }
        let creds_changed = prev.as_ref() != Some(&merged);
        if self.vault.access_error.is_some() {
            self.vault.set_temporary(id, merged);
            self.logs.warn(
                "vault",
                format!(
                    "Keyring is locked — kept credentials for '{name}' in memory for this session only"
                ),
            );
        } else {
            self.vault.set(id.clone(), merged.clone());
            match self.vault.save(&self.data_dir) {
                Ok(()) => self.logs.info(
                    "vault",
                    format!("Saved OS-encrypted credentials for '{name}'"),
                ),
                Err(err) => {
                    let msg = format!("Failed to seal credential vault: {err}");
                    self.vault.access_error = Some(msg.clone());
                    self.vault.set_temporary(id, merged);
                    self.logs.error(
                        "vault",
                        format!("{msg} — kept credentials for '{name}' in session memory only"),
                    );
                }
            }
        }
        if creds_changed {
            self.sign_out_idle_host_for_index(idx);
        }
    }

    pub(super) fn set_account_pre_sign_in(&mut self, idx: usize, mode: Option<bool>) {
        let global = self.config.settings.pre_sign_in;
        let Some((acc_id, acc_name, inst_id, is_private, eff)) =
            self.config.accounts.get_mut(idx).map(|acc| {
                acc.pre_sign_in = mode;
                let eff = acc.effective_pre_sign_in(global);
                (
                    acc.id.clone(),
                    acc.name.clone(),
                    acc.install_id.clone(),
                    acc.target.is_private(),
                    eff,
                )
            })
        else {
            return;
        };
        self.save_config();
        if !is_private && self.supervisor.has_host(&acc_id) {
            let keep_enabled = self.config.settings.keep_signed_in && mode != Some(false);
            let _ = self.supervisor.send(
                &acc_id,
                HostCommand::SetKeepSignedIn {
                    enabled: keep_enabled,
                },
            );
        }
        self.logs.info(
            "accounts",
            format!(
                "Auto pre-sign-in for '{}' {}",
                acc_name,
                if eff { "enabled" } else { "disabled" }
            ),
        );
        if eff {
            let ready = self
                .install_update_status
                .get(&inst_id)
                .is_some_and(InstallUpdateStatus::is_up_to_date);
            if ready {
                self.queue_auto_presign_for_install(&inst_id);
            }
        } else {
            self.pending_presigns
                .retain(|p| p.idx != idx || !p.auto_presign);
            let only_presigned = self
                .sessions
                .get(&acc_id)
                .is_some_and(|s| s.signed_in || s.pre_signing_in);
            if only_presigned {
                self.sign_out_index(idx);
            }
            if self.config.settings.warm_standby {
                self.maybe_park_warm_standby_for_install(&inst_id);
            }
        }
    }

    pub(super) fn reset_account_graphics_defaults(&mut self, idx: usize) {
        let settings = &self.config.settings;
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let name = acc.name.clone();
            acc.reset_graphics_defaults_for(settings);
            self.save_config();
            self.logs.info(
                "graphics",
                format!("Restored recommended virtual graphics defaults for '{name}'"),
            );
        }
    }

    pub(super) fn reset_account_sound_defaults(&mut self, idx: usize) {
        let settings = &self.config.settings;
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let name = acc.name.clone();
            acc.reset_sound_and_interface_defaults_for(settings);
            self.save_config();
            self.logs.info(
                "sound",
                format!("Restored recommended sound & interface defaults for '{name}'"),
            );
        }
    }

    pub(super) fn apply_pad_preset(&mut self, idx: usize, preset: PadPreset) {
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            acc.virtual_config.pad_mode = Some(preset.pad_mode_string().into());
            match preset.default_padsin() {
                None => acc.virtual_config.pad_sin = None,
                Some(default_sin) => {
                    // Preserve custom button bindings when switching between Xbox / Steam Deck
                    // presets, while upgrading missing or legacy DirectInput strings.
                    let parsed =
                        crate::gamepad::parse_padsin(acc.virtual_config.pad_sin.as_deref());
                    acc.virtual_config.pad_sin = Some(
                        if acc.virtual_config.pad_sin.is_some()
                            && parsed != crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN
                        {
                            crate::gamepad::format_padsin(&parsed)
                        } else {
                            default_sin.to_string()
                        },
                    );
                }
            }
            self.logs.info(
                format!("pad::{}", acc.name),
                format!("Applied Pad Config preset '{}'", preset.label()),
            );
            self.save_config();
        }
    }

    pub(super) fn toggle_pad_mode_bit(&mut self, idx: usize, bit: usize) {
        if bit < 6
            && let Some(acc) = self.config.accounts.get_mut(idx)
        {
            let mut flags = parse_pad_flags(acc.virtual_config.pad_mode.as_deref());
            flags[bit] = !flags[bit];
            acc.virtual_config.pad_mode = Some(format_pad_flags(flags));
            self.save_config();
        }
    }

    pub(super) fn set_account_pad_button(&mut self, idx: usize, slot: usize, code: i32) {
        if crate::gamepad::FFXI_BINDABLE_BUTTON_SLOTS.contains(&slot)
            && (code == -1 || (0..=15).contains(&code))
            && let Some(acc) = self.config.accounts.get_mut(idx)
        {
            let mut slots = crate::gamepad::parse_padsin(acc.virtual_config.pad_sin.as_deref());
            let prev = slots[slot];
            slots[slot] = code;
            let mut swapped_with: Option<usize> = None;
            if code >= 0 {
                for &other in crate::gamepad::FFXI_BINDABLE_BUTTON_SLOTS {
                    if other != slot && slots[other] == code {
                        slots[other] = prev;
                        swapped_with = Some(other);
                        break;
                    }
                }
            }
            acc.virtual_config.pad_sin = Some(crate::gamepad::format_padsin(&slots));
            if acc.virtual_config.pad_mode.is_none() {
                acc.virtual_config.pad_mode = Some(format_pad_flags(parse_pad_flags(None)));
            }
            let action_name = crate::gamepad::ffxi_slot_label(slot);
            let msg = if code < 0 {
                format!("Unbound {action_name}")
            } else {
                let (btn, _) = crate::gamepad::format_ffxi_code_for_family(code, false);
                if let Some(other) = swapped_with {
                    format!(
                        "Bound {action_name} to {btn} (swapped with {})",
                        crate::gamepad::ffxi_slot_label(other)
                    )
                } else {
                    format!("Bound {action_name} to {btn}")
                }
            };
            self.logs.info(format!("pad::{}", acc.name), msg);
            self.save_config();
        }
    }

    pub(super) fn swap_account_pad_confirm_cancel(&mut self, idx: usize) {
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            let mut slots = crate::gamepad::parse_padsin(acc.virtual_config.pad_sin.as_deref());
            slots.swap(7, 5);
            acc.virtual_config.pad_sin = Some(crate::gamepad::format_padsin(&slots));
            if acc.virtual_config.pad_mode.is_none() {
                acc.virtual_config.pad_mode = Some(format_pad_flags(parse_pad_flags(None)));
            }
            self.logs.info(
                format!("pad::{}", acc.name),
                "Swapped Confirm and Cancel controller buttons",
            );
            self.save_config();
        }
    }

    pub(super) fn reset_account_pad_bindings(&mut self, idx: usize) {
        if let Some(acc) = self.config.accounts.get_mut(idx) {
            acc.virtual_config.pad_sin =
                Some(crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN_STR.into());
            self.logs.info(
                format!("pad::{}", acc.name),
                "Reset FFXI controller bindings to XInput defaults",
            );
            self.save_config();
        }
    }

    pub(super) fn move_account(&mut self, from: usize, to: usize) {
        let len = self.config.accounts.len();
        if from >= len || to >= len || from == to {
            return;
        }
        let item = self.config.accounts.remove(from);
        self.config.accounts.insert(to, item);
        self.selected_account = to;
        for p in &mut self.pending_presigns {
            p.idx = remap_moved_index(p.idx, from, to);
        }
        for list in self.pending_launch_after_update.values_mut() {
            for i in list {
                *i = remap_moved_index(*i, from, to);
            }
        }
        for (list, _) in self.pending_launch_after_check.values_mut() {
            for i in list {
                *i = remap_moved_index(*i, from, to);
            }
        }
        for i in &mut self.pending_hook_update_launches {
            *i = remap_moved_index(*i, from, to);
        }
        for (i, _) in &mut self.pending_wayland_arranges {
            *i = remap_moved_index(*i, from, to);
        }
        self.last_focused_running = remap_moved_index(self.last_focused_running, from, to);
        self.save_config();
    }

    pub(super) fn remove_account(&mut self, idx: usize) {
        if idx < self.config.accounts.len() {
            let removed = self.config.accounts.remove(idx);
            self.cancel_pending_totp_queues(idx, &removed.id);
            self.pending_presigns.retain(|p| p.idx != idx);
            for p in &mut self.pending_presigns {
                if p.idx > idx {
                    p.idx -= 1;
                }
            }
            for list in self.pending_launch_after_update.values_mut() {
                drop_and_shift_idx(list, idx);
            }
            self.pending_launch_after_update
                .retain(|_, list| !list.is_empty());
            for (list, _) in self.pending_launch_after_check.values_mut() {
                drop_and_shift_idx(list, idx);
            }
            self.pending_launch_after_check
                .retain(|_, (list, _)| !list.is_empty());
            drop_and_shift_idx(&mut self.pending_hook_update_launches, idx);
            self.pending_wayland_arranges.retain(|&(i, _)| i != idx);
            for (i, _) in &mut self.pending_wayland_arranges {
                if *i > idx {
                    *i -= 1;
                }
            }
            if self.last_focused_running == idx {
                self.last_focused_running = 0;
            } else if self.last_focused_running > idx {
                self.last_focused_running -= 1;
            }
            let _ = self.supervisor.detach_and_sign_out(&removed.id);
            self.crashed.retain(|c| c.account_id != removed.id);
            self.pending_crash_relaunches.remove(&removed.id);
            let hk = &mut self.config.settings.hotkeys;
            let removed_hk = hk.per_account.remove(&removed.id).is_some()
                | hk.pad_per_account.remove(&removed.id).is_some();
            if removed_hk {
                self.hotkeys
                    .apply(self.config.settings.global_hotkeys, &self.config.settings.hotkeys);
            }
            let (freed_bucket, was_in_flight) = self
                .sessions
                .remove(&removed.id)
                .map(|s| (s.deferred_sqex_otp_bucket_key, s.totp_auth_in_flight))
                .unwrap_or((None, false));
            let now = std::time::Instant::now();
            if let Some(bucket) = freed_bucket {
                self.wake_next_deferred_totp_for_bucket(&bucket, now);
            }
            if was_in_flight {
                self.wake_in_flight_totp_waiters(&removed.id, now);
            }
            if self.selected_account > idx {
                self.selected_account -= 1;
            } else if self.selected_account >= self.config.accounts.len()
                && !self.config.accounts.is_empty()
            {
                self.selected_account = self.config.accounts.len() - 1;
            }
            self.sync_live_sessions_file();
            self.logs
                .info("accounts", format!("Removed account '{}'", removed.name));
            self.revalidate_social_account_id();
            self.save_config();
        }
    }

    pub(super) fn add_starter_retail_account(&mut self) {
        let id = self.unique_account_id("acct");
        let n = self.config.accounts.len() + 1;
        let (install_id, region) = self
            .config
            .installations
            .iter()
            .find(|i| !i.patch_locked)
            .or_else(|| self.config.installations.first())
            .map(|i| (i.id.clone(), i.region))
            .unwrap_or_else(|| ("retail-us".into(), Region::Us));
        let hook = if self.discovered.windower_hook_dll.is_some()
            || self.config.settings.windower_path.is_some()
        {
            HookLayer::Windower4
        } else if self.discovered.ashita_dll.is_some() || self.config.settings.ashita_path.is_some()
        {
            HookLayer::Ashita4
        } else {
            HookLayer::Vanilla
        };
        let eco = if n == 1 { EcoMode::Full } else { EcoMode::default_zero_gpu() };
        let target = ServerTarget::Retail { region };
        let profile = starter_profile(id, format!("Character {n}"), install_id, target, hook, eco, n);
        self.dispatch(EngineAction::AddAccount(Box::new(profile)));
    }
}

fn drop_and_shift_idx(list: &mut Vec<usize>, removed: usize) {
    list.retain(|&i| i != removed);
    for i in list {
        if *i > removed {
            *i -= 1;
        }
    }
}

pub(super) fn starter_profile(
    id: String,
    name: String,
    install_id: String,
    target: ServerTarget,
    hook: HookLayer,
    eco: EcoMode,
    n: usize,
) -> AccountProfile {
    let is_priv = target.is_private();
    AccountProfile {
        id,
        name,
        pol_id: String::new(),
        install_id,
        target,
        hook,
        eco,
        checked: !is_priv,
        auto_login_slot: Some(1),
        pre_sign_in: None,
        prevent_idle_priority: true,
        block_unfocused_pad: true,
        playtime_secs: 0,
        sessions_count: 0,
        last_played: None,
        mute_in_background: n > 1,
        virtual_config: VirtualGameConfig::default(),
        windower_profile: None,
        windower_path: None,
        ashita_ini: None,
        portrait: None,
        asset_pool: None,
    }
}

pub(super) fn parse_pad_flags(raw: Option<&str>) -> [bool; 6] {
    let mut flags = [true, false, true, true, false, true];
    let Some(s) = raw else {
        return flags;
    };
    let tokens: Vec<char> = s.chars().filter(|c| *c == '0' || *c == '1').collect();
    for (i, ch) in tokens.into_iter().take(6).enumerate() {
        flags[i] = ch == '1';
    }
    flags
}

pub(super) fn format_pad_flags(flags: [bool; 6]) -> String {
    flags
        .iter()
        .map(|&b| if b { "1" } else { "0" })
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn next_hook(hook: HookLayer) -> HookLayer {
    match hook {
        HookLayer::Windower4 => HookLayer::Ashita4,
        HookLayer::Ashita4 => HookLayer::Vanilla,
        HookLayer::Vanilla => HookLayer::Windower4,
    }
}

fn remap_moved_index(idx: usize, from: usize, to: usize) -> usize {
    if idx == from {
        to
    } else if from < to && idx > from && idx <= to {
        idx - 1
    } else if to < from && idx >= to && idx < from {
        idx + 1
    } else {
        idx
    }
}
