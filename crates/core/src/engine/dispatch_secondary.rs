use super::types::{AccountLamp, EngineAction};
use super::{ensure_and_open_dir, Engine};
use super::accounts::next_hook;

use crate::graphics::{self};
use crate::hook_manager;
use crate::pol::PolSocialState;
use crate::release::ReleaseUpdateState;
use crate::windows_desktop;
use crystal_ipc::{
    HookLayer, HostCommand,
};
use std::sync::atomic::Ordering;


impl Engine {
    pub(super) fn dispatch_secondary(&mut self, action: EngineAction) {
        match action {
            EngineAction::UpdateAccountHook { idx, hook } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.hook = hook;
                    self.save_config();
                }
            }
            EngineAction::SetAccountWindowerProfile { idx, profile } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.windower_profile = profile.filter(|s| !s.trim().is_empty());
                    self.save_config();
                }
            }
            EngineAction::SetAccountWindowerPath { idx, path_index } => {
                let path = path_index
                    .and_then(|path_idx| self.config.settings.windower_paths.get(path_idx).cloned());
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.windower_path = path;
                    self.save_config();
                }
            }
            EngineAction::SetAccountAshitaIni { idx, ini } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.ashita_ini = ini.filter(|s| !s.trim().is_empty());
                    self.save_config();
                }
            }
            EngineAction::UpdateAccountIdentity {
                idx,
                name,
                pol_id,
                install_id,
                target,
            } => self.update_account_identity(idx, name, pol_id, install_id, target),
            EngineAction::SaveAccountCredentials { idx, creds } => {
                self.save_account_credentials(idx, creds)
            }
            EngineAction::ClearAccountCredentials(idx) => {
                if let Some(acc) = self.config.accounts.get(idx) {
                    let id = acc.id.clone();
                    let name = acc.name.clone();
                    self.vault.remove(&id);
                    if let Err(err) = self.vault.save(&self.data_dir) {
                        self.logs.warn(
                            "vault",
                            format!(
                                "Cleared session credentials for '{name}', but could not update vault on disk: {err}"
                            ),
                        );
                    } else {
                        self.logs
                            .info("vault", format!("Cleared vaulted credentials for '{name}'"));
                    }
                    self.sign_out_idle_host_for_index(idx);
                }
            }
            EngineAction::SetAccountAutoLogin { idx, slot } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.auto_login_slot = slot.map(|s| s.clamp(1, 16));
                    self.save_config();
                }
            }
            EngineAction::SetAccountPreSignIn { idx, mode } => {
                self.set_account_pre_sign_in(idx, mode)
            }
            EngineAction::ToggleAccountIdleGuard(idx) => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.prevent_idle_priority = !acc.prevent_idle_priority;
                    let _ = self.supervisor.send(
                        &acc.id,
                        HostCommand::SetPreventIdlePriority {
                            prevent: acc.prevent_idle_priority,
                        },
                    );
                    self.save_config();
                }
            }
            EngineAction::ToggleAccountPadBlock(idx) => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.block_unfocused_pad = !acc.block_unfocused_pad;
                    let acc_id = acc.id.clone();
                    let enabled = acc.block_unfocused_pad;
                    let _ = self
                        .supervisor
                        .send(&acc_id, HostCommand::SetBlockUnfocusedPad { enabled });
                    self.save_config();
                }
            }
            EngineAction::SetAccountResolution { idx, width, height } => {
                let settings = &self.config.settings;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.set_dword_override("0001", width, settings);
                    acc.set_dword_override("0002", height, settings);
                    self.save_config();
                }
            }
            EngineAction::SetAccountMenuResolution { idx, size } => {
                let settings = &self.config.settings;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    let (w, h) = size.unwrap_or((0, 0));
                    acc.set_dword_override("0037", w, settings);
                    acc.set_dword_override("0038", h, settings);
                    self.save_config();
                }
            }
            EngineAction::ResetAccountGraphicsDefaults(idx) => {
                self.reset_account_graphics_defaults(idx)
            }
            EngineAction::ResetAccountSoundDefaults(idx) => self.reset_account_sound_defaults(idx),
            EngineAction::SetAccountPortrait { idx, portrait } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.portrait = portrait.filter(|s| !s.trim().is_empty());
                    self.save_config();
                }
            }
            EngineAction::SetAccountWindowMode { idx, mode } => {
                let settings = &self.config.settings;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.set_dword_override("0034", mode, settings);
                    self.save_config();
                }
            }
            EngineAction::SetAccountDword { idx, key, value } => {
                let settings = &self.config.settings;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    if key == "0003" {
                        acc.set_dword_override("0004", value, settings);
                    }
                    acc.set_dword_override(&key, value, settings);
                    self.save_config();
                }
            }
            EngineAction::SetGlobalDword { key, value } => self.set_global_dword(key, value),
            EngineAction::SetGlobalDwords(pairs) => self.set_global_dwords(pairs),
            EngineAction::ResetGlobalGraphicsDefaults => self.reset_global_graphics_defaults(),
            EngineAction::ResetGlobalSoundDefaults => self.reset_global_sound_defaults(),
            EngineAction::ClearAccountDwordOverride { idx, keys } => {
                self.clear_account_dword_override(idx, keys)
            }
            EngineAction::ApplyAccountSettingsToAll { source_idx, scope } => {
                self.apply_account_settings_to_all(source_idx, scope)
            }
            EngineAction::CopyAccountSettingsFrom {
                target_idx,
                source_idx,
                scope,
            } => self.copy_account_settings_from(target_idx, source_idx, scope),
            EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx } => {
                self.sync_crystal_display_to_windower_profile(account_idx)
            }
            EngineAction::SetInstallWrapper {
                install_id,
                wrapper,
            } => self.set_install_wrapper(&install_id, wrapper),
            EngineAction::SetCustomGameDir(raw_path) => self.set_custom_game_dir(raw_path),
            EngineAction::SetInstallProtonPath { install_id, path } => {
                self.set_install_proton_path(&install_id, path)
            }
            EngineAction::ToggleAccountSound(idx) => {
                let settings = &self.config.settings;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    let eff_sound = acc
                        .effective_dwords(settings)
                        .get("0007")
                        .copied()
                        .unwrap_or(1);
                    acc.set_dword_override("0007", u32::from(eff_sound == 0), settings);
                    self.save_config();
                }
            }
            EngineAction::ApplyPadPreset { idx, preset } => self.apply_pad_preset(idx, preset),
            EngineAction::TogglePadModeBit { idx, bit } => self.toggle_pad_mode_bit(idx, bit),
            EngineAction::SetAccountPadButton { idx, slot, code } => {
                self.set_account_pad_button(idx, slot, code)
            }
            EngineAction::SwapAccountPadConfirmCancel(idx) => {
                self.swap_account_pad_confirm_cancel(idx)
            }
            EngineAction::ResetAccountPadBindings(idx) => self.reset_account_pad_bindings(idx),
            EngineAction::MoveAccount { from, to } => self.move_account(from, to),
            EngineAction::RemoveAccount(idx) => self.remove_account(idx),
            EngineAction::CyclePickedHook => {
                let next = self
                    .config
                    .accounts
                    .iter()
                    .find(|a| a.checked)
                    .map(|a| next_hook(a.hook))
                    .unwrap_or(HookLayer::Windower4);
                for acc in &mut self.config.accounts {
                    if acc.checked {
                        acc.hook = next;
                    }
                }
                self.save_config();
            }
            EngineAction::LaunchPicked => {
                let indices: Vec<usize> = self
                    .config
                    .accounts
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| a.checked)
                    .map(|(i, _)| i)
                    .collect();
                self.request_launch_indices(indices);
            }
            EngineAction::LaunchAll => {
                let indices: Vec<usize> = (0..self.config.accounts.len()).collect();
                self.request_launch_indices(indices);
            }
            EngineAction::LaunchOne(idx) => self.request_launch_indices(vec![idx]),
            EngineAction::PreSignInOne(idx) => self.pre_sign_in_index(idx, false),
            EngineAction::SignOutOne(idx) => self.sign_out_index(idx),
            EngineAction::SignOutAllSignedIn => {
                let signed_indices: Vec<usize> = self
                    .config
                    .accounts
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| {
                        self.sessions
                            .get(&a.id)
                            .is_some_and(|s| s.signed_in || s.lamp == AccountLamp::SignedIn)
                    })
                    .map(|(i, _)| i)
                    .collect();
                for idx in signed_indices {
                    self.sign_out_index(idx);
                }
            }
            EngineAction::ShutdownOne(idx) => self.shutdown_index(idx),
            EngineAction::SubmitOtp { idx, code } => {
                if let Some(acc) = self.config.accounts.get(idx) {
                    let acc_id = acc.id.clone();
                    self.pending_otp_resends.retain(|(id, _)| id != &acc_id);
                    self.record_manual_otp_submission(&acc_id, &code);
                    if self
                        .supervisor
                        .send(&acc_id, HostCommand::SubmitOtp { code })
                        .is_ok()
                    {
                        let sess = self.sessions.entry(acc_id).or_default();
                        sess.needs_otp = false;
                        sess.totp_auth_in_flight = true;
                        sess.lamp = AccountLamp::Working;
                        sess.status_text = "Signing in".into();
                    } else {
                        self.rollback_totp_claim(&acc_id);
                    }
                }
            }
            EngineAction::FocusAccount(idx) => self.focus_account(idx),
            EngineAction::AutoTileRunning => self.auto_tile_running(),
            EngineAction::ShutdownPicked => {
                let picked_running: Vec<usize> = self
                    .running_account_indices()
                    .into_iter()
                    .filter(|&idx| self.config.accounts.get(idx).is_some_and(|a| a.checked))
                    .collect();
                for idx in picked_running {
                    self.shutdown_index(idx);
                }
            }
            EngineAction::ShutdownRunning => {
                for idx in self.running_account_indices() {
                    self.shutdown_index(idx);
                }
            }
            EngineAction::RelaunchCrashed(account_id) => {
                self.pending_crash_relaunches.remove(&account_id);
                self.crashed.retain(|c| c.account_id != account_id);
                if let Some(idx) = self.config.accounts.iter().position(|a| a.id == account_id) {
                    self.request_launch_indices(vec![idx]);
                }
            }
            EngineAction::CancelScheduledRelaunch(account_id) => {
                if self.pending_crash_relaunches.remove(&account_id).is_some() {
                    if let Some(entry) = self
                        .crashed
                        .iter_mut()
                        .find(|c| c.account_id == account_id)
                    {
                        entry.relaunch_in_secs = None;
                    }
                    let label = self
                        .config
                        .accounts
                        .iter()
                        .find(|a| a.id == account_id)
                        .map(|a| a.name.as_str())
                        .unwrap_or(&account_id);
                    self.logs.info(
                        "recovery",
                        format!("Cancelled automatic relaunch for '{label}'"),
                    );
                }
            }
            EngineAction::DismissCrash(account_id) => {
                self.pending_crash_relaunches.remove(&account_id);
                self.crashed.retain(|c| c.account_id != account_id);
            }
            EngineAction::CreateBackupNow => self.create_backup_now(),
            EngineAction::RestoreBackup(backup_id) => self.restore_backup_action(&backup_id),
            EngineAction::AddAccount(profile) => {
                self.logs
                    .info("accounts", format!("Added account '{}'", profile.name));
                self.config.accounts.push(*profile);
                self.selected_account = self.config.accounts.len().saturating_sub(1);
                self.revalidate_social_account_id();
                self.save_config();
            }
            EngineAction::AddStarterRetailAccount => self.add_starter_retail_account(),
            EngineAction::VerifyInstall(inst_id) => self.verify_install(&inst_id),
            EngineAction::CheckRetailUpdates => self.spawn_retail_update_checks(),
            EngineAction::UpdateInstall {
                install_id,
                launch_after,
            } => self.start_retail_job(install_id, launch_after, false),
            EngineAction::CancelUpdateJob => self.cancel_update_job(),
            EngineAction::SyncPlatformDisplays(displays) => self.sync_platform_displays(displays),
            EngineAction::RefreshMonitors => self.refresh_monitors(),
            EngineAction::SetInstallerRegion(region) => {
                self.installer_region = region;
                self.refresh_installer_status();
            }
            EngineAction::SetInstallerDir(dir) => {
                self.config.settings.installer_dir = dir
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                self.save_config();
                self.refresh_installer_status();
                self.refresh_fs_probe_cache();
                self.logs.info(
                    "installer",
                    format!(
                        "Installer folder set to {}",
                        self.installer_status.installer_dir.display()
                    ),
                );
            }
            EngineAction::SetInstallPrefixDir(dir) => self.set_install_prefix_dir(dir),
            EngineAction::StartDownloadOfficialInstaller => {
                self.start_download_official_installer()
            }
            EngineAction::StartExtractOfficialInstaller => self.start_extract_official_installer(),
            EngineAction::StartRunOfficialSetup => self.start_run_official_setup(),
            EngineAction::CancelInstallJob => {
                self.install_cancel.store(true, Ordering::Release);
                self.logs
                    .info("installer", "Pausing/cancelling official installer task...");
            }
            EngineAction::InstallWindower4 => self.install_windower4(),
            EngineAction::InstallWindowerLinuxDeps => self.install_windower_linux_deps(),
            EngineAction::RunWindowerSetup => self.run_windower_setup(),
            EngineAction::InstallAshitaV4 => self.install_ashita_v4(),
            EngineAction::CancelToolInstall => {
                self.tool_install_cancel.store(true, Ordering::Release);
                self.logs.info("tools", "Cancelling launch-tool task...");
            }
            EngineAction::ExportLogs => self.export_logs(),
            EngineAction::OpenLogsFolder => self.open_logs_folder(),
            EngineAction::SocialSelectAccount(account_id) => {
                self.social_account_id = Some(account_id.clone());
                if self.social_state.is_authenticated()
                    && self.social_state.account_id() != Some(account_id.as_str())
                {
                    self.start_social_sign_in(&account_id, None);
                }
            }
            EngineAction::SocialSignIn { account_id, otp } => {
                self.social_account_id = Some(account_id.clone());
                self.start_social_sign_in(&account_id, otp);
            }
            EngineAction::SocialSignOut => {
                self.social_state = PolSocialState::SignedOut;
                self.logs
                    .info("pol", "Signed out of PlayOnline social session");
            }
            EngineAction::SocialRefresh => self.social_refresh(),
            EngineAction::SocialSetPresence(mode) => self.social_set_presence(mode),
            EngineAction::SocialToggleApplyGroups => {
                self.social_store.apply_to_groups = !self.social_store.apply_to_groups;
                self.save_social_store();
            }
            EngineAction::SocialCycleAutoAway => self.social_cycle_auto_away(),
            EngineAction::SocialAddFriend(handle) => self.social_add_friend(&handle),
            EngineAction::SocialRemoveFriend(friend_id) => self.social_remove_friend(&friend_id),
            EngineAction::SocialBlockFriend(friend_id) => self.social_block_friend(&friend_id),
            EngineAction::SocialUnblock(blocked_id) => self.social_unblock(&blocked_id),
            EngineAction::SocialSendMessage {
                peer_handle,
                subject,
                body,
            } => self.social_send_message(&peer_handle, &subject, &body),
            EngineAction::SocialMarkThreadRead(peer_handle) => {
                let real_peer = self.resolve_social_peer_handle(&peer_handle);
                self.social_store.mark_thread_read(&real_peer);
                self.save_social_store();
            }
            EngineAction::SocialMarkMailRead(mail_id) => {
                self.social_store.mark_mail_read(&mail_id);
                self.save_social_store();
            }
            EngineAction::SocialSetMailFolder { mail_id, folder } => {
                self.social_set_mail_folder(&mail_id, folder)
            }
            EngineAction::SocialDeleteMail(mail_id) => {
                if self.social_store.delete_mail(&mail_id) {
                    self.save_social_store();
                }
            }
            EngineAction::SetLanguage(lang) => {
                let was_ja = crate::locale::is_japanese();
                self.config.settings.language = lang;
                lang.activate();
                self.save_config();
                if was_ja != crate::locale::is_japanese() {
                    self.refresh_news();
                }
            }
            EngineAction::ToggleCloseToTray => {
                self.config.settings.close_to_tray = !self.config.settings.close_to_tray;
                if !self.config.settings.close_to_tray {
                    windows_desktop::clear_tray();
                }
                self.save_config();
            }
            EngineAction::ToggleStartWithWindows => self.toggle_start_with_windows(),
            EngineAction::AddCompanionProgram(path) => self.add_companion_program(path),
            EngineAction::RemoveCompanionProgram(path) => self.remove_companion_program(&path),
            EngineAction::ToggleCompanionProgram(path) => self.toggle_companion_program(&path),
            EngineAction::SaveCompanionArguments { path, arguments } => {
                self.save_companion_arguments(&path, &arguments)
            }
            EngineAction::RestorePreviousLayout => self.restore_previous_layout(),
            EngineAction::UnlockVault => self.unlock_vault(),
            EngineAction::SaveGameSettingsBackup(idx) => self.save_game_settings_backup(idx),
            EngineAction::RestoreGameSettingsBackup {
                account_idx,
                backup_id,
            } => self.restore_game_settings_backup(account_idx, &backup_id),
            EngineAction::InstallDgVoodoo => self.install_dgvoodoo_action(),
            EngineAction::OpenDgVoodooCpl => self.open_dgvoodoo_cpl(),
            EngineAction::RemoveDgVoodoo => self.remove_dgvoodoo_action(),
            EngineAction::OpenDgVoodooFolder => {
                ensure_and_open_dir(&graphics::dgvoodoo_dir(&self.data_dir));
            }
            EngineAction::SetDgVoodooConfig(path) => {
                match graphics::apply_dgvoodoo_config(&self.data_dir, path.as_deref()) {
                    Ok(()) => {
                        self.refresh_fs_probe_cache();
                        let msg = if path.is_some() {
                            "Applied custom dgVoodoo.conf to managed wrapper folder"
                        } else {
                            "Reset dgVoodoo.conf to Crystal defaults"
                        };
                        self.logs.info("graphics", msg);
                    }
                    Err(err) => self.logs.error("graphics", err.to_string()),
                }
            }
            EngineAction::CheckXIrisUpdate => self.check_xiris_update(),
            EngineAction::InstallXIris => self.install_xiris_action(),
            EngineAction::ImportManualXIris(dir) => {
                self.import_manual_xiris_action(dir.as_deref())
            }
            EngineAction::RemoveXIris => self.remove_xiris_action(),
            EngineAction::OpenXIrisFolder => {
                ensure_and_open_dir(&graphics::xiris_dir(&self.data_dir));
            }
            EngineAction::InstallXIrisAddons => self.install_xiris_addons_action(),
            EngineAction::SetReShadePreset(path) => self.set_reshade_preset(&path),
            EngineAction::ToggleReShade => self.toggle_reshade(),
            EngineAction::SetWindowerPath(raw) => {
                self.set_custom_hook_path(HookLayer::Windower4, raw)
            }
            EngineAction::AddWindowerPath(raw) => self.add_windower_path(raw),
            EngineAction::RemoveWindowerPath(index) => {
                if index < self.config.settings.windower_paths.len() {
                    let removed = self.config.settings.windower_paths.remove(index);
                    for account in &mut self.config.accounts {
                        if account.windower_path.as_deref() == Some(removed.as_str()) {
                            account.windower_path = None;
                        }
                    }
                    self.save_config();
                }
            }
            EngineAction::SetAshitaPath(raw) => self.set_custom_hook_path(HookLayer::Ashita4, raw),
            EngineAction::RepairInstall(inst_id) => self.start_retail_job(inst_id, Vec::new(), true),
            EngineAction::LookupMarketQuote { query, stack } => {
                self.lookup_market_quote(query, stack)
            }
            EngineAction::CheckLauncherUpdate => self.check_launcher_update(),
            EngineAction::DownloadLauncherUpdate => self.download_launcher_update(),
            EngineAction::ApplyLauncherUpdate => self.apply_launcher_update(),
            EngineAction::SetAutoCheckUpdates(enabled) => {
                self.config.settings.auto_check_updates = enabled;
                self.save_config();
            }
            EngineAction::SetAutoInstallUpdates(enabled) => {
                self.config.settings.auto_install_updates = enabled;
                self.save_config();
                if enabled && matches!(self.release_update, ReleaseUpdateState::Available(_)) {
                    self.download_launcher_update();
                }
            }
            EngineAction::ToggleAutoUpdateHooks => {
                let next = !self.config.settings.auto_update_hooks;
                self.config.settings.auto_update_hooks = next;
                self.save_config();
                self.logs.info(
                    "tools",
                    if next {
                        "Auto-update Windower 4 & Ashita v4 enabled"
                    } else {
                        "Auto-update Windower 4 & Ashita v4 disabled (check manually)"
                    },
                );
                if next && !self.tool_install_job.as_ref().is_some_and(|j| j.active) {
                    if self.pending_windower_plan.is_some()
                        && !self.windower_update.is_busy()
                        && !self.has_active_hook_host(HookLayer::Windower4)
                    {
                        self.start_hook_update(HookLayer::Windower4);
                    }
                    if self.pending_ashita_plan.is_some()
                        && !self.ashita_update.is_busy()
                        && !self.has_active_hook_host(HookLayer::Ashita4)
                    {
                        self.start_hook_update(HookLayer::Ashita4);
                    }
                }
            }
            EngineAction::CheckHookUpdates => self.check_hook_updates(),
            EngineAction::UpdateWindowerNow => self.start_hook_update(HookLayer::Windower4),
            EngineAction::UpdateAshitaNow => self.start_hook_update(HookLayer::Ashita4),
            EngineAction::CancelWindowerUpdate => self.cancel_hook_update(HookLayer::Windower4),
            EngineAction::CancelAshitaUpdate => self.cancel_hook_update(HookLayer::Ashita4),
            EngineAction::OpenUpdatesFolder => self.open_updates_folder(),
            EngineAction::CreateLsbAccount {
                account_id,
                username,
                password,
            } => self.create_lsb_account_action(account_id, username, password),
            EngineAction::ChangeLsbPassword {
                account_id,
                username,
                current_password,
                new_password,
            } => self.change_lsb_password_action(
                account_id,
                username,
                current_password,
                new_password,
            ),
            EngineAction::ResetLsbServerTrust { account_id } => {
                self.reset_lsb_server_trust_action(account_id)
            }
            EngineAction::RefreshHookManager { fetch_catalog } => {
                self.refresh_hook_manager_action(fetch_catalog)
            }
            EngineAction::ToggleWindowerAutoload { kind, name, enable } => {
                self.toggle_windower_autoload_action(kind, name, enable)
            }
            EngineAction::InstallWindowerItem { kind, name } => {
                self.install_windower_item_action(kind, name)
            }
            EngineAction::UninstallWindowerItem { kind, name } => {
                self.uninstall_windower_item_action(kind, name)
            }
            EngineAction::SaveWindowerProfile {
                profile,
                rename_from,
            } => self.save_windower_profile_action(profile, rename_from),
            EngineAction::DeleteWindowerProfile { name } => {
                self.delete_windower_profile_action(name)
            }
            EngineAction::SelectAshitaBootIni { ini_name } => {
                self.select_ashita_boot_ini_action(ini_name)
            }
            EngineAction::ToggleAshitaItem { kind, name, enable } => {
                self.toggle_ashita_item_action(kind, name, enable)
            }
            EngineAction::OpenHookItemDataFolder { tool, kind, name } => {
                self.open_hook_item_data_folder_action(tool, kind, name)
            }
            EngineAction::OpenHookToolFolder(tool) => self.open_hook_tool_folder_action(tool),
            EngineAction::InspectGithubAddonRepo { url } => self.inspect_github_addon_repo_action(url),
            EngineAction::ClearGithubInspect => self.clear_github_inspect_action(),
            EngineAction::InstallGithubAddon {
                owner,
                repo,
                branch,
                commit_sha,
                subpath,
                tool,
                kind,
                name,
            } => self.install_github_addon_action(hook_manager::GithubInstallRequest {
                owner,
                repo,
                branch,
                commit_sha,
                subpath,
                tool,
                kind,
                name,
            }),
            EngineAction::CheckGithubAddonUpdates => self.check_github_addon_updates_action(false),
            EngineAction::UpdateGithubAddon {
                tool,
                kind,
                name,
                approved_sha,
            } => self.update_github_addon_action(tool, kind, name, approved_sha),
            EngineAction::UpdateAllGithubAddons => self.update_all_github_addons_action(false),
            EngineAction::UninstallAshitaItem { kind, name } => {
                self.uninstall_ashita_item_action(kind, name)
            }
            EngineAction::ToggleAutoUpdateGithubAddons => {
                self.toggle_auto_update_github_addons_action()
            }
            EngineAction::ReorderHookItem {
                tool,
                kind,
                name,
                move_up,
            } => self.reorder_hook_item_action(tool, kind, name, move_up),
            EngineAction::CleanWindowerInitDuplicates => {
                self.clean_windower_init_duplicates_action()
            }
            EngineAction::OpenWindowerInitScript => self.open_windower_init_script_action(),
            EngineAction::SetWindowerPreferInitTxt(prefer) => {
                self.set_windower_prefer_init_txt_action(prefer)
            }
            _ => unreachable!("handled in dispatch"),
        }
    }
}

