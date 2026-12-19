use super::types::{EngineAction, FFXIAH_SERVERS};
use super::Engine;

use crate::discord::DiscordStatus;
use crate::discovery::{
    probe_game_compat_for_install, probe_system_health,
};
use crate::hotkeys::HotkeyAction;
use crate::prereqs::{self};
use crystal_ipc::HostCommand;
use std::sync::atomic::Ordering;


impl Engine {
    pub fn dispatch(&mut self, action: EngineAction) {
        match action {
            EngineAction::ToggleTheme
            | EngineAction::TogglePrivacy
            | EngineAction::ToggleShowLookbar
            | EngineAction::ToggleCloseGamesInstantly
            | EngineAction::ToggleOfferRelaunch
            | EngineAction::ToggleAutoRelaunchCrashes
            | EngineAction::ToggleUltrawideAspect
            | EngineAction::ToggleZeroDspMute
            | EngineAction::ToggleCrashMinidumps
            | EngineAction::ToggleRecordPlaytime
            | EngineAction::ToggleRememberWindows
            | EngineAction::ToggleRestoreWindowsOnLaunch
            | EngineAction::ToggleRestoreWindowSize
            | EngineAction::ToggleBackupBeforeUpdate
            | EngineAction::ToggleLaunchCompanions
            | EngineAction::ToggleControllerNavigation => {
                let is_privacy = matches!(action, EngineAction::TogglePrivacy);
                let s = &mut self.config.settings;
                let flag = match action {
                    EngineAction::ToggleTheme => &mut s.light_theme,
                    EngineAction::TogglePrivacy => &mut s.privacy_mode,
                    EngineAction::ToggleShowLookbar => &mut s.show_lookbar,
                    EngineAction::ToggleCloseGamesInstantly => &mut s.close_games_instantly,
                    EngineAction::ToggleOfferRelaunch => &mut s.offer_relaunch,
                    EngineAction::ToggleAutoRelaunchCrashes => &mut s.auto_relaunch_crashes,
                    EngineAction::ToggleUltrawideAspect => &mut s.ultrawide_aspect,
                    EngineAction::ToggleZeroDspMute => &mut s.zero_dsp_mute,
                    EngineAction::ToggleCrashMinidumps => &mut s.crash_minidumps,
                    EngineAction::ToggleRecordPlaytime => &mut s.record_playtime,
                    EngineAction::ToggleRememberWindows => &mut s.remember_windows,
                    EngineAction::ToggleRestoreWindowsOnLaunch => &mut s.restore_windows_on_launch,
                    EngineAction::ToggleRestoreWindowSize => &mut s.restore_window_size,
                    EngineAction::ToggleBackupBeforeUpdate => &mut s.backup_before_update,
                    EngineAction::ToggleLaunchCompanions => &mut s.launch_companions,
                    EngineAction::ToggleControllerNavigation => &mut s.controller_navigation,
                    _ => unreachable!(),
                };
                *flag = !*flag;
                self.save_config();
                if is_privacy && self.config.settings.discord_rpc {
                    self.sync_discord_presence();
                }
            }
            EngineAction::SetNativeFps(mode) => {
                self.config.settings.native_fps = mode;
                self.broadcast_eco_command(|_| HostCommand::SetNativeFps { mode });
                self.logs
                    .info("engine", format!("Native FPS mode set to {}", mode.label()));
                self.save_config();
            }
            EngineAction::SetAnisoMode(mode) => {
                if self.config.settings.anisotropic_filtering != mode {
                    self.config.settings.anisotropic_filtering = mode;
                    self.logs.info(
                        "graphics",
                        format!(
                            "3D anisotropic filtering set to {} (takes effect on next launch)",
                            mode.label()
                        ),
                    );
                    self.save_config();
                }
            }
            EngineAction::ReconnectController => {
                let sent = self.broadcast_eco_command(|_| HostCommand::ReconnectController);
                self.logs.info(
                    "gamepad",
                    format!("Requested controller reconnect on {sent} active host(s)"),
                );
            }
            EngineAction::ToggleMuteBgBoxes => {
                self.config.settings.mute_bg_boxes = !self.config.settings.mute_bg_boxes;
                let global_mute = self.config.settings.mute_bg_boxes;
                self.broadcast_eco_command(|acc| HostCommand::SetMuteInBackground {
                    enabled: acc.mute_in_background || global_mute,
                });
                self.save_config();
            }
            EngineAction::SetEcoPolicy(policy) => {
                self.config.settings.eco_policy = policy;
                self.broadcast_eco_command(|_| HostCommand::SetEcoPolicy(policy));
                self.sync_xiris_fps_limits_if_installed(policy.foreground_fps_cap, None);
                self.save_config();
            }
            EngineAction::ApplyEcoToAll(mode) => self.apply_eco_to_all(mode),
            EngineAction::SetLowVaCompat(enabled) => {
                if self.config.settings.low_va_compat != enabled {
                    self.config.settings.low_va_compat = enabled;
                    self.logs.info(
                        "engine",
                        format!(
                            "Low-VA compatibility mode {} (takes effect on next launch)",
                            if enabled { "enabled" } else { "disabled" }
                        ),
                    );
                    self.save_config();
                }
            }
            EngineAction::SetHotkeyCaptureSuspended(suspended) => {
                self.hotkeys.set_capture_suspended(suspended);
                self.drain_hotkey_errors();
            }
            EngineAction::SetAssetPool(pool) => {
                if self.config.settings.asset_pool != pool {
                    self.config.settings.asset_pool = pool;
                    for acc in &mut self.config.accounts {
                        if acc.asset_pool == Some(pool) {
                            acc.asset_pool = None;
                        }
                    }
                    self.logs.info(
                        "pool",
                        format!(
                            "Default FFXI asset memory pool set to {} (takes effect on next launch)",
                            pool.label()
                        ),
                    );
                    self.save_config();
                }
            }
            EngineAction::SetAccountAssetPool { idx, pool } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    let normalized = pool.filter(|&p| p != self.config.settings.asset_pool);
                    if acc.asset_pool != normalized {
                        acc.asset_pool = normalized;
                        let eff = acc.effective_asset_pool(self.config.settings.asset_pool);
                        let acc_name = acc.name.clone();
                        self.logs.info(
                            "pool",
                            format!(
                                "Asset memory pool for '{}' set to {} (takes effect on next launch)",
                                acc_name,
                                eff.label()
                            ),
                        );
                        self.save_config();
                    }
                }
            }
            EngineAction::ToggleDiscordRpc => {
                self.config.settings.discord_rpc = !self.config.settings.discord_rpc;
                self.discord_status = if self.config.settings.discord_rpc {
                    DiscordStatus::Waiting
                } else {
                    self.discord_worker.disable();
                    DiscordStatus::Disabled
                };
                self.save_config();
                if self.config.settings.discord_rpc {
                    self.sync_discord_presence();
                }
            }
            EngineAction::ToggleGlobalHotkeys => {
                self.config.settings.global_hotkeys = !self.config.settings.global_hotkeys;
                self.hotkeys.apply(
                    self.config.settings.global_hotkeys,
                    &self.config.settings.hotkeys,
                );
                self.drain_hotkey_errors();
                self.logs.info(
                    "hotkeys",
                    format!(
                        "Global multibox hotkeys {}",
                        if self.config.settings.global_hotkeys {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                );
                self.save_config();
            }
            EngineAction::SetKeyBinding { action, binding } => {
                let label = binding
                    .as_ref()
                    .map(|b| b.label.clone())
                    .unwrap_or_else(|| "Not set".into());
                self.config.settings.hotkeys.set_key(&action, binding);
                self.apply_hotkey_binding("Keyboard", &action, &label);
            }
            EngineAction::SetPadBinding { action, binding } => {
                let label = binding
                    .as_ref()
                    .map(|b| b.label.clone())
                    .unwrap_or_else(|| "Not set".into());
                self.config.settings.hotkeys.set_pad(&action, binding);
                self.apply_hotkey_binding("Controller", &action, &label);
            }
            EngineAction::SetPadSwapBindings { next, prev } => {
                let next_lbl = next
                    .as_ref()
                    .map(|b| b.label.clone())
                    .unwrap_or_else(|| "Not set".into());
                let prev_lbl = prev
                    .as_ref()
                    .map(|b| b.label.clone())
                    .unwrap_or_else(|| "Not set".into());
                self.config
                    .settings
                    .hotkeys
                    .set_pad(&HotkeyAction::CycleNext, next);
                self.config
                    .settings
                    .hotkeys
                    .set_pad(&HotkeyAction::CyclePrev, prev);
                self.hotkeys.apply(
                    self.config.settings.global_hotkeys,
                    &self.config.settings.hotkeys,
                );
                self.drain_hotkey_errors();
                self.logs.info(
                    "hotkeys",
                    format!("Controller window swap -> Next: {next_lbl}, Prev: {prev_lbl}"),
                );
                self.save_config();
            }
            EngineAction::ToggleWarmStandby => {
                self.config.settings.warm_standby = !self.config.settings.warm_standby;
                let enabled = self.config.settings.warm_standby;
                self.save_config();
                self.logs.info(
                    "engine",
                    format!(
                        "Warm standby {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                );
                if enabled {
                    self.spawn_startup_prefetch_all();
                    for inst_id in self.ready_retail_install_ids() {
                        self.maybe_park_warm_standby_for_install(&inst_id);
                    }
                } else {
                    self.sign_out_parked_hosts(None);
                }
            }
            EngineAction::TogglePreSignIn => {
                self.config.settings.pre_sign_in = !self.config.settings.pre_sign_in;
                let enabled = self.config.settings.pre_sign_in;
                self.save_config();
                self.logs.info(
                    "engine",
                    format!(
                        "Pre-sign-in to PlayOnline {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                );
                self.sync_presign_and_standby_after_toggle(false);
            }
            EngineAction::ClearPreSignInOverrides => {
                let mut cleared = 0usize;
                let keep_global = self.config.settings.keep_signed_in;
                let mut reenable_keep_ids = Vec::new();
                for acc in &mut self.config.accounts {
                    if !acc.target.is_private() && acc.pre_sign_in.is_some() {
                        let was_opted_out = acc.pre_sign_in == Some(false);
                        acc.pre_sign_in = None;
                        cleared += 1;
                        if was_opted_out && keep_global {
                            reenable_keep_ids.push(acc.id.clone());
                        }
                    }
                }
                if cleared > 0 {
                    self.save_config();
                    for id in reenable_keep_ids {
                        if self.supervisor.has_host(&id) {
                            let _ = self
                                .supervisor
                                .send(&id, HostCommand::SetKeepSignedIn { enabled: true });
                        }
                    }
                    self.logs.info(
                        "accounts",
                        format!(
                            "Reset per-account pre-sign-in override on {cleared} account(s) to follow default"
                        ),
                    );
                }
                self.sync_presign_and_standby_after_toggle(true);
            }
            EngineAction::ToggleKeepSignedIn => {
                self.config.settings.keep_signed_in = !self.config.settings.keep_signed_in;
                let enabled = self.config.settings.keep_signed_in;
                self.save_config();
                self.logs.info(
                    "engine",
                    format!(
                        "Keep signed in after closing FFXI {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                );
                for acc in &self.config.accounts {
                    if !acc.target.is_private() && self.supervisor.has_host(&acc.id) {
                        let acc_enabled = enabled && acc.pre_sign_in != Some(false);
                        let _ = self.supervisor.send(
                            &acc.id,
                            HostCommand::SetKeepSignedIn {
                                enabled: acc_enabled,
                            },
                        );
                    }
                }
            }
            EngineAction::SetAccountWindowRect {
                idx,
                x,
                y,
                width,
                height,
                resize_live,
            } => self.set_account_window_rect(idx, x, y, width, height, resize_live),
            EngineAction::NudgeAccountWindow { idx, dx, dy } => {
                self.nudge_account_window(idx, dx, dy)
            }
            EngineAction::CycleBackupKeepCount => {
                self.config.settings.backup_keep_count =
                    match self.config.settings.backup_keep_count {
                        5 => 10,
                        10 => 20,
                        20 => 50,
                        _ => 5,
                    };
                self.save_config();
            }
            EngineAction::SetLayoutPreset(preset) => {
                self.apply_layout_change(|s| s.layout_preset = preset);
            }
            EngineAction::SetLayoutMonitor(mon) => {
                self.apply_layout_change(|s| s.layout_monitor = mon);
            }
            EngineAction::ApplyLayoutNow => {
                self.clear_pending_window_rects();
                self.auto_tile_running();
            }
            EngineAction::ForgetAccountWindow(idx) => self.forget_account_window(idx),
            EngineAction::ResetAllWindowLayouts => self.reset_all_window_layouts(),
            EngineAction::RecheckSystemHealth => {
                self.system_health = probe_system_health();
                self.game_compat = probe_game_compat_for_install(
                    &self.config.installations,
                    self.selected_install_id(),
                );
                self.logs.info(
                    "system",
                    format!(
                        "System components checked: DirectPlay={}, DX9c={}, VC++x86={}",
                        self.system_health.directplay.installed,
                        self.system_health.directx9.installed,
                        self.system_health.vcredist_x86.installed
                    ),
                );
            }
            EngineAction::InstallPrereq(component) => self.install_prereq_action(component),
            EngineAction::CancelPrereqJob => {
                self.prereq_cancel.store(true, Ordering::Relaxed);
                self.logs
                    .info("system", "Cancellation requested for Windows component setup");
            }
            EngineAction::OpenWindowsFeatures => match prereqs::open_windows_optional_features() {
                Ok(()) => self.logs.info(
                    "system",
                    "Opened Windows Features (Legacy Components → DirectPlay)",
                ),
                Err(err) => self.logs.warn("system", err),
            },
            EngineAction::CycleAhServer => {
                let pos = FFXIAH_SERVERS
                    .iter()
                    .position(|(s, _)| s.eq_ignore_ascii_case(&self.config.settings.ah_server))
                    .unwrap_or(0);
                self.config.settings.ah_server =
                    FFXIAH_SERVERS[(pos + 1) % FFXIAH_SERVERS.len()].0.into();
                self.market_search_gen = self.market_search_gen.wrapping_add(1);
                self.market_searching = false;
                self.market_search = None;
                self.save_config();
            }
            EngineAction::SetAhServer(server) => {
                if let Some(&(canonical, _)) = FFXIAH_SERVERS
                    .iter()
                    .find(|(s, _)| s.eq_ignore_ascii_case(server.trim()))
                {
                    if !self.config.settings.ah_server.eq_ignore_ascii_case(canonical) {
                        self.market_search_gen = self.market_search_gen.wrapping_add(1);
                        self.market_searching = false;
                        self.market_search = None;
                    }
                    self.config.settings.ah_server = canonical.into();
                    self.save_config();
                }
            }
            EngineAction::SetNewsFilter(filter) => self.news_filter = filter,
            EngineAction::RefreshNews => self.spawn_news_fetch(),
            EngineAction::DiscoverInstalls => self.discover_installs(),
            EngineAction::ImportFromPlayOnline { path, region } => {
                self.import_from_playonline_action(path, region)
            }
            EngineAction::ImportFromForest => self.import_from_forest_action(),
            EngineAction::SelectAccount(idx) => {
                if idx < self.config.accounts.len() {
                    self.selected_account = idx;
                    self.game_compat = probe_game_compat_for_install(
                        &self.config.installations,
                        self.selected_install_id(),
                    );
                }
            }
            EngineAction::StepSelectedAccount(delta) => {
                let len = self.config.accounts.len();
                if len > 0 {
                    let next = (self.selected_account as isize + delta).rem_euclid(len as isize)
                        as usize;
                    self.selected_account = next;
                    self.game_compat = probe_game_compat_for_install(
                        &self.config.installations,
                        self.selected_install_id(),
                    );
                }
            }
            EngineAction::ToggleAccountPick(idx) => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.checked = !acc.checked;
                    self.save_config();
                }
            }
            EngineAction::TogglePickAll => {
                let all = !self.config.accounts.is_empty()
                    && self.config.accounts.iter().all(|a| a.checked);
                for acc in &mut self.config.accounts {
                    acc.checked = !all;
                }
                self.save_config();
            }
            EngineAction::SelectAccountsFilter(filter) => {
                self.apply_account_selection_filter(filter, false);
            }
            EngineAction::SelectAccountsFilterAdd(filter) => {
                self.apply_account_selection_filter(filter, true);
            }
            EngineAction::SetAccountCheckedRange { from, to, checked } => {
                let len = self.config.accounts.len();
                if len > 0 {
                    let lo = from.min(to).min(len - 1);
                    let hi = from.max(to).min(len - 1);
                    let mut changed = false;
                    for acc in &mut self.config.accounts[lo..=hi] {
                        if acc.checked != checked {
                            acc.checked = checked;
                            changed = true;
                        }
                    }
                    if changed {
                        self.save_config();
                    }
                }
            }
            EngineAction::SaveAccountGroup(raw_name) => self.save_account_group(raw_name),
            EngineAction::RenameAccountGroup { group_id, new_name } => {
                self.rename_account_group(&group_id, new_name)
            }
            EngineAction::ApplyAccountGroup(group_id) => self.apply_account_group(&group_id, false),
            EngineAction::ApplyAccountGroupAdd(group_id) => {
                self.apply_account_group(&group_id, true)
            }
            EngineAction::LaunchAccountGroup(group_id) => self.launch_account_group(&group_id),
            EngineAction::DeleteAccountGroup(group_id) => {
                self.config.groups.retain(|g| g.id != group_id);
                self.save_config();
            }
            EngineAction::ToggleAccountMuteBg(idx) => {
                let global_mute = self.config.settings.mute_bg_boxes;
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.mute_in_background = !acc.mute_in_background;
                    let enabled = acc.mute_in_background || global_mute;
                    let acc_id = acc.id.clone();
                    if self
                        .sessions
                        .get(&acc_id)
                        .is_none_or(|s| s.supports_eco_policy)
                    {
                        let _ = self
                            .supervisor
                            .send(&acc_id, HostCommand::SetMuteInBackground { enabled });
                    }
                    self.save_config();
                }
            }
            EngineAction::SetAccountEcoFps { idx, target_fps } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    let updated = acc.eco.with_target_fps(target_fps);
                    if updated != acc.eco {
                        acc.eco = updated;
                        let acc_id = acc.id.clone();
                        let _ = self
                            .supervisor
                            .send(&acc_id, HostCommand::SetEcoMode(updated));
                        self.sync_xiris_fps_limits_if_installed(
                            self.config.settings.eco_policy.foreground_fps_cap,
                            updated.target_fps(),
                        );
                        self.save_config();
                    }
                }
            }
            EngineAction::CycleAccountEco(idx) => {
                if let Some(acc) = self.config.accounts.get(idx) {
                    let next = acc.eco.next_cycle();
                    self.dispatch(EngineAction::SetAccountEco { idx, mode: next });
                }
            }
            EngineAction::SetAccountEco { idx, mode } => {
                if let Some(acc) = self.config.accounts.get_mut(idx) {
                    acc.eco = mode;
                    let acc_id = acc.id.clone();
                    let acc_name = acc.name.clone();
                    let _ = self.supervisor.send(&acc_id, HostCommand::SetEcoMode(mode));
                    self.sync_xiris_fps_limits_if_installed(
                        self.config.settings.eco_policy.foreground_fps_cap,
                        mode.target_fps(),
                    );
                    self.logs.info(
                        format!("eco::{acc_name}"),
                        format!("Background mode -> {}", mode.label()),
                    );
                    self.save_config();
                    // Immediately push authoritative Wayland compositor focus so switching to
                    // Zero-GPU / Ghost from Crystal Launcher takes effect in <20 ms.
                    self.sync_compositor_focus(true);
                }
            }
            other => self.dispatch_secondary(other),
        }
    }
}
