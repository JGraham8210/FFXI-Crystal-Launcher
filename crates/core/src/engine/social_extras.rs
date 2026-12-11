use super::types::{ffxiah_server_id, AccountLamp, SocialWorkerResult};
use super::{ensure_and_open_dir, Engine};
use crate::backups::{create_backup, list_backups, restore_backup};
use crate::companion;
use crate::config::CompanionProgram;
use crate::discord::PresenceSnapshot;
use crate::game_settings::{self, GameSettingsBackup};
use crate::market;
use crate::news::{fallback_news, fetch_live_pol_news_for};
use crate::pol::{
    is_valid_pol_id, probe_playonline_endpoint, MailFolder, PolSocialState, PolSocialStore,
    PresenceMode,
};
use crate::vault::CredentialVault;
use crate::windows_desktop;
use crystal_ipc::HostCommand;
use std::path::PathBuf;

impl Engine {
    pub(super) fn is_account_running(&self, account_id: &str) -> bool {
        self.sessions.get(account_id).is_some_and(|s| {
            matches!(s.lamp, AccountLamp::Game | AccountLamp::Working | AccountLamp::Code)
        })
    }

    pub(super) fn save_social_store(&self) {
        if let Some(acc_id) = self
            .social_state
            .account_id()
            .or(self.social_account_id.as_deref())
        {
            let _ = self.social_store.save(&self.data_dir, acc_id);
        }
    }

    pub(super) fn resolve_social_peer_handle(&self, peer_or_alias: &str) -> String {
        let trimmed = peer_or_alias.trim();
        if let Some(num_s) = trimmed.strip_prefix("Friend ")
            && let Ok(n) = num_s.trim().parse::<usize>()
            && n >= 1
            && let Some(entry) = self.social_store.friends.get(n - 1)
        {
            return entry.handle.clone();
        }
        trimmed.to_string()
    }

    pub(super) fn suspend_social_for_account(&mut self, account_id: &str) {
        if let PolSocialState::SignedIn {
            account_id: ref sid,
            ref pol_id,
            ref updated_at,
            ..
        } = self.social_state
            && sid == account_id
        {
            self.social_state = PolSocialState::InGameSuspended {
                account_id: sid.clone(),
                pol_id: pol_id.clone(),
                updated_at: updated_at.clone(),
            };
        }
    }

    pub(super) fn start_social_sign_in(&mut self, account_id: &str, otp: Option<String>) {
        let Some(acc) = self.config.accounts.iter().find(|a| a.id == account_id).cloned() else {
            self.social_state = PolSocialState::Error {
                account_id: account_id.to_string(),
                message: "Selected account was not found.".into(),
            };
            return;
        };
        if acc.target.is_private() {
            self.social_state = PolSocialState::Error {
                account_id: acc.id,
                message: "PlayOnline friends is only available for Retail PlayOnline accounts."
                    .into(),
            };
            return;
        }
        let pol_id = acc.pol_id.trim().to_ascii_uppercase();
        if !is_valid_pol_id(&pol_id) {
            self.social_state = PolSocialState::Error {
                account_id: acc.id,
                message: "Configure a valid 8-character PlayOnline ID (e.g. ABCD1234) in the account editor.".into(),
            };
            return;
        }
        if !self.vault.has_credentials(&acc.id) {
            self.social_state = PolSocialState::Error {
                account_id: acc.id,
                message: "Save PlayOnline & Square Enix credentials in the account editor before signing in.".into(),
            };
            return;
        }
        let _otp_clean = otp.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

        // If FFXI is already running for this account, load cached social data directly in
        // read-only InGameSuspended state without opening a competing PlayOnline connection.
        if self.is_account_running(&acc.id) {
            let mut store = PolSocialStore::load_or_default(&self.data_dir, &acc.id);
            store.recompute_friend_unreads();
            self.social_store = store;
            self.social_state = PolSocialState::InGameSuspended {
                account_id: acc.id,
                pol_id,
                updated_at: chrono::Local::now().format("%H:%M:%S").to_string(),
            };
            return;
        }

        self.social_state = PolSocialState::Connecting {
            account_id: acc.id.clone(),
        };
        let tx = self.social_tx.clone();
        let data_dir = self.data_dir.clone();
        let acc_id = acc.id.clone();
        std::thread::Builder::new()
            .name("crystal-pol-social".into())
            .spawn(move || match probe_playonline_endpoint() {
                Ok(endpoint_note) => {
                    let store = PolSocialStore::load_or_default(&data_dir, &acc_id);
                    let updated_at = chrono::Local::now().format("%H:%M:%S").to_string();
                    let _ = tx.send(SocialWorkerResult::Connected {
                        account_id: acc_id,
                        pol_id,
                        endpoint_note,
                        updated_at,
                        store,
                    });
                }
                Err(message) => {
                    let _ = tx.send(SocialWorkerResult::Failed {
                        account_id: acc_id,
                        message,
                    });
                }
            })
            .ok();
    }

    pub(super) fn social_refresh(&mut self) {
        if let Some(acc_id) = self
            .social_state
            .account_id()
            .map(str::to_string)
            .or_else(|| self.social_account_id.clone())
        {
            if self.supervisor.has_host(&acc_id) {
                let _ = self.supervisor.send(&acc_id, HostCommand::ReadFriendRoster);
            }
            self.start_social_sign_in(&acc_id, None);
        }
    }

    pub(super) fn social_set_presence(&mut self, mode: PresenceMode) {
        self.social_store.presence = mode;
        self.save_social_store();
        self.logs
            .info("pol", format!("PlayOnline presence set to {}", mode.label()));
    }

    pub(super) fn social_cycle_auto_away(&mut self) {
        self.social_store.auto_away_mins = match self.social_store.auto_away_mins {
            0 => 5,
            5 => 10,
            10 => 15,
            15 => 30,
            _ => 0,
        };
        self.save_social_store();
    }

    pub(super) fn social_add_friend(&mut self, handle: &str) {
        if !self.social_state.is_in_game_locked() && self.social_store.add_friend(handle) {
            self.save_social_store();
            self.logs.info(
                "pol",
                format!("Added '{}' to PlayOnline friend list", handle.trim()),
            );
        }
    }

    pub(super) fn social_remove_friend(&mut self, friend_id: &str) {
        if !self.social_state.is_in_game_locked()
            && let Some(removed) = self.social_store.remove_friend(friend_id)
        {
            self.save_social_store();
            self.logs
                .info("pol", format!("Removed '{removed}' from PlayOnline friends"));
        }
    }

    pub(super) fn social_block_friend(&mut self, friend_id: &str) {
        if !self.social_state.is_in_game_locked()
            && let Some(handle) = self.social_store.block_friend(friend_id)
        {
            self.save_social_store();
            self.logs
                .info("pol", format!("Blocked PlayOnline user '{handle}'"));
        }
    }

    pub(super) fn social_unblock(&mut self, blocked_id: &str) {
        if !self.social_state.is_in_game_locked()
            && let Some(handle) = self.social_store.unblock_user(blocked_id)
        {
            self.save_social_store();
            self.logs
                .info("pol", format!("Unblocked PlayOnline user '{handle}'"));
        }
    }

    pub(super) fn social_send_message(&mut self, peer_handle: &str, subject: &str, body: &str) {
        let real_peer = self.resolve_social_peer_handle(peer_handle);
        if !self.social_state.is_in_game_locked()
            && self
                .social_store
                .send_message(&real_peer, subject, body)
                .is_some()
        {
            self.save_social_store();
            self.logs.info(
                "pol",
                format!("Sent PlayOnline message to '{}'", real_peer.trim()),
            );
        }
    }

    pub(super) fn social_set_mail_folder(&mut self, mail_id: &str, folder: MailFolder) {
        if self.social_store.set_mail_folder(mail_id, folder) {
            self.save_social_store();
        }
    }

    pub(super) fn refresh_news(&mut self) {
        self.news = fallback_news();
        self.news_is_live = false;
        self.spawn_news_fetch();
    }

    pub(super) fn spawn_news_fetch(&mut self) {
        self.news_loading = true;
        let ja = crate::locale::is_japanese();
        let tx = self.news_tx.clone();
        let logs = self.logs.clone();
        std::thread::Builder::new()
            .name("crystal-pol-news".into())
            .spawn(move || match fetch_live_pol_news_for(ja) {
                Ok(items) => {
                    logs.info(
                        "news",
                        format!("Fetched {} live PlayOnline headlines", items.len()),
                    );
                    let _ = tx.send(items);
                }
                Err(err) => {
                    logs.warn("news", format!("PlayOnline RSS offline fallback: {err}"));
                    let _ = tx.send(Vec::new());
                }
            })
            .ok();
    }

    pub(super) fn lookup_market_quote(&mut self, query: String, stack: bool) {
        let sid = ffxiah_server_id(&self.config.settings.ah_server) as u8;
        self.market_search_gen = self.market_search_gen.wrapping_add(1);
        let seq = self.market_search_gen;
        self.market_searching = true;
        let tx = self.market_tx.clone();
        std::thread::Builder::new()
            .name("crystal-market".into())
            .spawn(move || {
                let _ = tx.send((seq, market::fetch_search_results(&query, sid, stack)));
            })
            .ok();
    }

    pub(super) fn sync_discord_presence(&mut self) {
        if !self.config.settings.discord_rpc {
            self.discord_worker.disable();
            return;
        }
        let running = self
            .sessions
            .values()
            .filter(|s| s.is_live_game())
            .count();
        let session_start_unix = if running > 0 {
            let earliest_live = self
                .sessions
                .values()
                .filter(|s| s.is_live_game())
                .filter_map(|s| s.started_unix)
                .min();
            let start = self
                .discord_session_start_unix
                .get_or_insert_with(|| earliest_live.unwrap_or_else(crate::util::unix_now_secs));
            Some(*start)
        } else {
            self.discord_session_start_unix = None;
            None
        };
        let snap = PresenceSnapshot {
            running_accounts: running,
            active_label: self
                .config
                .accounts
                .get(self.selected_account)
                .map(|a| a.name.clone()),
            privacy_mode: self.config.settings.privacy_mode,
            session_start_unix,
        };
        self.discord_worker.update(snap);
    }

    pub(super) fn backup_targets(&self) -> (Vec<PathBuf>, Vec<PathBuf>, usize) {
        let ffxi_dirs = self
            .config
            .installations
            .iter()
            .map(|i| PathBuf::from(&i.ffxi_dir))
            .collect();
        let hook_dirs = self.resolved_hook_dirs();
        let keep = self.config.settings.backup_keep_count as usize;
        (ffxi_dirs, hook_dirs, keep)
    }

    pub(super) fn create_backup_now(&mut self) {
        let (ffxi_dirs, hook_dirs, keep) = self.backup_targets();
        match create_backup(&self.data_dir, &ffxi_dirs, &hook_dirs, "Manual", keep) {
            Ok(rec) => {
                self.logs.info(
                    "backups",
                    format!(
                        "Created backup {} ({} files, {})",
                        rec.timestamp,
                        rec.file_count,
                        rec.size_label()
                    ),
                );
                self.backups = list_backups(&self.data_dir);
            }
            Err(err) => self.logs.error("backups", format!("Backup failed: {err}")),
        }
    }

    pub(super) fn restore_backup_action(&mut self, backup_id: &str) {
        let (ffxi_dirs, hook_dirs, keep) = self.backup_targets();
        match restore_backup(&self.data_dir, backup_id, &ffxi_dirs, &hook_dirs, keep) {
            Ok(count) => {
                self.logs.info(
                    "backups",
                    format!(
                        "Restored {count} file(s) from backup '{backup_id}' (current files backed up first)"
                    ),
                );
                self.backups = list_backups(&self.data_dir);
                self.refresh_fs_probe_cache();
            }
            Err(err) => self.logs.error("backups", format!("Restore failed: {err}")),
        }
    }

    pub(super) fn save_game_settings_backup(&mut self, idx: usize) {
        if let Some(acc) = self.config.accounts.get(idx) {
            let snap = GameSettingsBackup::from_config(&acc.id, &acc.virtual_config);
            match game_settings::save_backup(&self.data_dir, &snap) {
                Ok(()) => {
                    self.logs.info(
                        "backups",
                        format!("Saved game settings snapshot for '{}'", acc.name),
                    );
                    self.game_settings_backups = game_settings::list_backups(&self.data_dir);
                }
                Err(err) => self
                    .logs
                    .error("backups", format!("Failed to save game settings: {err}")),
            }
        }
    }

    pub(super) fn restore_game_settings_backup(&mut self, account_idx: usize, backup_id: &str) {
        if let Some(backup) = self
            .game_settings_backups
            .iter()
            .find(|b| b.id == backup_id)
            .cloned()
            && let Some(acc) = self.config.accounts.get_mut(account_idx)
        {
            let name = acc.name.clone();
            backup.restore_into(&mut acc.virtual_config);
            self.save_config();
            self.logs.info(
                "backups",
                format!(
                    "Restored game settings snapshot '{}' onto '{name}'",
                    backup.timestamp
                ),
            );
        }
    }

    pub(super) fn export_logs(&self) {
        self.logs.flush();
        let _ = std::fs::create_dir_all(&self.data_dir);
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let path = self.data_dir.join(format!("crystal-diagnostics-{stamp}.log"));
        let sensitive = self.collect_sensitive_tokens();
        match crate::util::write_private_atomic(
            &path,
            self.logs.export_sanitized_text(&sensitive).as_bytes(),
        ) {
            Ok(()) => self.logs.info(
                "logs",
                format!("Exported sanitized diagnostics to {}", path.display()),
            ),
            Err(err) => self
                .logs
                .error("logs", format!("Diagnostic export failed: {err}")),
        }
    }

    pub(super) fn open_logs_folder(&self) {
        self.logs.flush();
        ensure_and_open_dir(&self.data_dir);
    }

    pub(super) fn unlock_vault(&mut self) {
        match CredentialVault::load_or_default(&self.data_dir) {
            Ok(mut loaded) => {
                for (id, creds) in self.vault.take_temporary() {
                    loaded.merge(id, creds);
                }
                self.vault = loaded;
                if let Err(err) = self.vault.save(&self.data_dir) {
                    self.logs
                        .warn("vault", format!("Unlocked keyring, save warning: {err}"));
                } else {
                    self.logs
                        .info("vault", "Keyring unlocked and vault synchronized");
                }
            }
            Err(err) => {
                let msg = err.to_string();
                self.vault.access_error = Some(msg.clone());
                self.logs
                    .warn("vault", format!("Keyring still locked or unavailable: {msg}"));
            }
        }
    }

    pub(super) fn toggle_start_with_windows(&mut self) {
        let target = !self.config.settings.start_with_windows;
        match windows_desktop::set_start_with_windows(target) {
            Ok(()) => {
                self.config.settings.start_with_windows = target;
                self.save_config();
            }
            Err(err) => self
                .logs
                .error("desktop", format!("Failed to update Windows startup: {err}")),
        }
    }

    pub(super) fn add_companion_program(&mut self, path: PathBuf) {
        match companion::validate_executable(&path) {
            Ok(clean) => {
                if !self
                    .config
                    .settings
                    .companion_programs
                    .iter()
                    .any(|p| p.path == clean)
                {
                    self.config.settings.companion_programs.push(CompanionProgram {
                        path: clean,
                        arguments: String::new(),
                        enabled: true,
                    });
                    self.save_config();
                }
            }
            Err(err) => self.logs.warn("companions", err),
        }
    }

    pub(super) fn remove_companion_program(&mut self, path: &PathBuf) {
        let before = self.config.settings.companion_programs.len();
        self.config
            .settings
            .companion_programs
            .retain(|p| &p.path != path);
        if self.config.settings.companion_programs.len() != before {
            self.save_config();
        }
    }

    pub(super) fn toggle_companion_program(&mut self, path: &PathBuf) {
        if let Some(item) = self
            .config
            .settings
            .companion_programs
            .iter_mut()
            .find(|p| &p.path == path)
        {
            item.enabled = !item.enabled;
            self.save_config();
        }
    }

    pub(super) fn save_companion_arguments(&mut self, path: &PathBuf, arguments: &str) {
        let trimmed = arguments.trim();
        if let Err(err) = companion::validate_arguments(trimmed) {
            self.logs.warn("companions", err);
            return;
        }
        if let Some(item) = self
            .config
            .settings
            .companion_programs
            .iter_mut()
            .find(|p| &p.path == path)
        {
            item.arguments = trimmed.to_string();
            self.save_config();
        }
    }
}
