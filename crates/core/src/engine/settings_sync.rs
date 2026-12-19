//! Global FFXI registry defaults, Copy / Apply-to-All settings sync, Windower profile display
//! sync, XIris `xiris.ini` FPS synchronization, and zero-I/O override diagnostics.

use super::types::{AccountOverrideDiagnostics, CopySettingsScope};
use super::Engine;
use crate::config::{
    normalize_ffxi_dword, stock_managed_ffxi_dword, AccountProfile, GRAPHICS_FFXI_DWORD_KEYS,
    SOUND_FFXI_DWORD_KEYS,
};
use crate::graphics;
use crate::hook_manager::{self, WindowerProfileDisplay};
use crate::util::is_real_dir;
use crystal_ipc::{EcoMode, GraphicsWrapper, HookLayer, HostCommand, NativeFpsMode};
use std::collections::BTreeMap;

impl Engine {
    fn set_global_dword_entry(&mut self, key: &str, value: u32) {
        let norm = normalize_ffxi_dword(key, value);
        if stock_managed_ffxi_dword(key) == Some(norm) {
            self.config.settings.default_ffxi_dwords.remove(key);
        } else {
            self.config
                .settings
                .default_ffxi_dwords
                .insert(key.to_string(), norm);
        }
    }

    pub(super) fn set_global_dword(&mut self, key: String, value: u32) {
        if key == "0003" {
            self.set_global_dword_entry("0004", value);
        }
        self.set_global_dword_entry(&key, value);
        self.save_config();
    }

    pub(super) fn set_global_dwords(&mut self, pairs: Vec<(String, u32)>) {
        if pairs.is_empty() {
            return;
        }
        let has_0004 = pairs.iter().any(|(k, _)| k == "0004");
        for (key, value) in pairs {
            if key == "0003" && !has_0004 {
                self.set_global_dword_entry("0004", value);
            }
            self.set_global_dword_entry(&key, value);
        }
        self.save_config();
    }

    pub(super) fn reset_global_graphics_defaults(&mut self) {
        for &key in GRAPHICS_FFXI_DWORD_KEYS {
            self.config.settings.default_ffxi_dwords.remove(key);
        }
        self.logs
            .info("settings", "Reset global FFXI graphics defaults to stock values");
        self.save_config();
    }

    pub(super) fn reset_global_sound_defaults(&mut self) {
        for &key in SOUND_FFXI_DWORD_KEYS {
            self.config.settings.default_ffxi_dwords.remove(key);
        }
        self.logs
            .info("settings", "Reset global FFXI sound defaults to stock values");
        self.save_config();
    }

    pub(super) fn clear_account_dword_override(&mut self, idx: usize, keys: Vec<String>) {
        let Some(acc) = self.config.accounts.get_mut(idx) else {
            return;
        };
        let mut changed = false;
        for key in keys {
            if acc.virtual_config.dwords.remove(&key).is_some() {
                changed = true;
            }
            if key == "0003" && acc.virtual_config.dwords.remove("0004").is_some() {
                changed = true;
            }
        }
        if changed {
            self.save_config();
        }
    }

    pub(super) fn apply_account_settings_to_all(
        &mut self,
        source_idx: usize,
        scope: CopySettingsScope,
    ) {
        let Some(source) = self.config.accounts.get(source_idx).cloned() else {
            return;
        };
        let src_eff = source.effective_dwords(&self.config.settings);
        let apply_gfx = matches!(scope, CopySettingsScope::Graphics | CopySettingsScope::All);
        let apply_snd = matches!(scope, CopySettingsScope::Sound | CopySettingsScope::All);
        let apply_pad = matches!(scope, CopySettingsScope::Controller | CopySettingsScope::All);

        if apply_gfx {
            for &key in GRAPHICS_FFXI_DWORD_KEYS {
                if let Some(&val) = src_eff.get(key) {
                    self.set_global_dword_entry(key, val);
                }
            }
            self.config.settings.asset_pool =
                source.effective_asset_pool(self.config.settings.asset_pool);
            for acc in &mut self.config.accounts {
                for &key in GRAPHICS_FFXI_DWORD_KEYS {
                    acc.virtual_config.dwords.remove(key);
                }
                acc.asset_pool = None;
            }
        }

        if apply_snd {
            for &key in SOUND_FFXI_DWORD_KEYS {
                if let Some(&val) = src_eff.get(key) {
                    self.set_global_dword_entry(key, val);
                }
            }
            let global_mute = self.config.settings.mute_bg_boxes;
            let mute_updates: Vec<(String, bool)> = self
                .config
                .accounts
                .iter_mut()
                .map(|acc| {
                    for &key in SOUND_FFXI_DWORD_KEYS {
                        acc.virtual_config.dwords.remove(key);
                    }
                    acc.mute_in_background = source.mute_in_background;
                    (acc.id.clone(), acc.mute_in_background || global_mute)
                })
                .collect();
            for (acc_id, enabled) in mute_updates {
                if self
                    .sessions
                    .get(&acc_id)
                    .is_none_or(|s| s.supports_eco_policy)
                {
                    let _ = self
                        .supervisor
                        .send(&acc_id, HostCommand::SetMuteInBackground { enabled });
                }
            }
        }

        if apply_pad {
            let pad_updates: Vec<(String, bool)> = self
                .config
                .accounts
                .iter_mut()
                .map(|acc| {
                    acc.virtual_config.pad_mode = source.virtual_config.pad_mode.clone();
                    acc.virtual_config.pad_sin = source.virtual_config.pad_sin.clone();
                    acc.block_unfocused_pad = source.block_unfocused_pad;
                    (acc.id.clone(), acc.block_unfocused_pad)
                })
                .collect();
            for (acc_id, enabled) in pad_updates {
                let _ = self
                    .supervisor
                    .send(&acc_id, HostCommand::SetBlockUnfocusedPad { enabled });
            }
        }

        let scope_label = match scope {
            CopySettingsScope::Graphics => "graphics",
            CopySettingsScope::Sound => "sound",
            CopySettingsScope::Controller => "controller",
            CopySettingsScope::All => "all game",
        };
        self.logs.info(
            "settings",
            format!(
                "Applied {} settings from '{}' across {} account(s)",
                scope_label,
                source.name,
                self.config.accounts.len()
            ),
        );
        self.save_config();
    }

    pub(super) fn copy_account_settings_from(
        &mut self,
        target_idx: usize,
        source_idx: usize,
        scope: CopySettingsScope,
    ) {
        if target_idx == source_idx {
            return;
        }
        let Some(source) = self.config.accounts.get(source_idx).cloned() else {
            return;
        };
        if target_idx >= self.config.accounts.len() {
            return;
        }
        let src_eff = source.effective_dwords(&self.config.settings);
        let apply_gfx = matches!(scope, CopySettingsScope::Graphics | CopySettingsScope::All);
        let apply_snd = matches!(scope, CopySettingsScope::Sound | CopySettingsScope::All);
        let apply_pad = matches!(scope, CopySettingsScope::Controller | CopySettingsScope::All);

        let settings_ref = &self.config.settings;
        let global_mute = settings_ref.mute_bg_boxes;
        let mut live_mute: Option<(String, bool)> = None;
        let mut live_pad: Option<(String, bool)> = None;
        let target_name;
        {
            let target = &mut self.config.accounts[target_idx];
            target_name = target.name.clone();
            if apply_gfx {
                for &key in GRAPHICS_FFXI_DWORD_KEYS {
                    if let Some(&val) = src_eff.get(key) {
                        if AccountProfile::global_dword_default(key, settings_ref) == Some(val) {
                            target.virtual_config.dwords.remove(key);
                        } else {
                            target.virtual_config.dwords.insert(key.into(), val);
                        }
                    }
                }
                let src_pool = source.effective_asset_pool(settings_ref.asset_pool);
                target.asset_pool = (src_pool != settings_ref.asset_pool).then_some(src_pool);
            }
            if apply_snd {
                for &key in SOUND_FFXI_DWORD_KEYS {
                    if let Some(&val) = src_eff.get(key) {
                        if AccountProfile::global_dword_default(key, settings_ref) == Some(val) {
                            target.virtual_config.dwords.remove(key);
                        } else {
                            target.virtual_config.dwords.insert(key.into(), val);
                        }
                    }
                }
                target.mute_in_background = source.mute_in_background;
                live_mute = Some((target.id.clone(), target.mute_in_background || global_mute));
            }
            if apply_pad {
                target.virtual_config.pad_mode = source.virtual_config.pad_mode.clone();
                target.virtual_config.pad_sin = source.virtual_config.pad_sin.clone();
                target.block_unfocused_pad = source.block_unfocused_pad;
                live_pad = Some((target.id.clone(), target.block_unfocused_pad));
            }
        }

        if let Some((acc_id, enabled)) = live_mute
            && self
                .sessions
                .get(&acc_id)
                .is_none_or(|s| s.supports_eco_policy)
        {
            let _ = self
                .supervisor
                .send(&acc_id, HostCommand::SetMuteInBackground { enabled });
        }
        if let Some((acc_id, enabled)) = live_pad {
            let _ = self
                .supervisor
                .send(&acc_id, HostCommand::SetBlockUnfocusedPad { enabled });
        }

        self.logs.info(
            "settings",
            format!("Copied {scope:?} settings from '{}' -> '{target_name}'", source.name),
        );
        self.save_config();
    }

    pub(super) fn apply_eco_to_all(&mut self, mode: EcoMode) {
        let ids: Vec<String> = self
            .config
            .accounts
            .iter_mut()
            .map(|acc| {
                acc.eco = mode;
                acc.id.clone()
            })
            .collect();
        for acc_id in &ids {
            let _ = self.supervisor.send(acc_id, HostCommand::SetEcoMode(mode));
        }
        self.sync_xiris_fps_limits_if_installed(
            self.config.settings.eco_policy.foreground_fps_cap,
            mode.target_fps(),
        );
        self.logs.info(
            "eco",
            format!(
                "Applied background mode '{}' to {} account(s)",
                mode.label(),
                ids.len()
            ),
        );
        self.save_config();
        self.sync_compositor_focus(true);
    }

    pub(super) fn sync_crystal_display_to_windower_profile(&mut self, account_idx: usize) {
        let Some(acc) = self.config.accounts.get(account_idx).cloned() else {
            return;
        };
        let Some(wdir) = self.resolved_windower_update_dir().filter(|d| is_real_dir(d)) else {
            self.logs.warn(
                "hooks",
                "Cannot sync display to Windower profile: Windower 4 folder was not found.",
            );
            return;
        };
        let eff = acc.effective_dwords(&self.config.settings);
        let width = eff.get("0001").copied().unwrap_or(1920);
        let height = eff.get("0002").copied().unwrap_or(1080);
        let mode_0034 = eff.get("0034").copied().unwrap_or(3);
        let raw_profile = acc.windower_profile.as_deref().unwrap_or("").trim();
        let profile_name = if raw_profile.eq_ignore_ascii_case("default") {
            ""
        } else {
            raw_profile
        };
        match hook_manager::sync_windower_profile_display(
            &wdir,
            profile_name,
            width,
            height,
            mode_0034,
        ) {
            Ok(()) => {
                let label = if profile_name.is_empty() {
                    "Default"
                } else {
                    profile_name
                };
                self.logs.info(
                    "hooks",
                    format!(
                        "Synced Crystal display ({width}x{height}, mode={mode_0034}) into Windower profile '{label}'"
                    ),
                );
                self.refresh_fs_probe_cache();
            }
            Err(err) => {
                self.logs.warn(
                    "hooks",
                    format!("Failed to sync Crystal display into Windower profile: {err}"),
                );
            }
        }
    }

    /// Sync Crystal's explicit foreground/background FPS limits into managed `xiris/xiris.ini`
    /// when XIris is installed. Never clobbers user-configured values when Crystal caps are off.
    pub(super) fn sync_xiris_fps_limits_if_installed(
        &self,
        fg_cap: Option<u16>,
        bg_fps: Option<u8>,
    ) {
        if !self.cached_xiris_installed {
            return;
        }
        let xiris_dir = graphics::xiris_dir(&self.data_dir);
        if !graphics::xiris_installed(&xiris_dir) {
            return;
        }
        match graphics::sync_xiris_fps_limits(&xiris_dir, fg_cap, bg_fps) {
            Ok(true) => self.logs.info(
                "graphics",
                format!(
                    "Synced XIris native FPS limits (fg={fg_cap:?}, bg={bg_fps:?}) into xiris.ini"
                ),
            ),
            Ok(false) => {}
            Err(err) => self
                .logs
                .warn("graphics", format!("Could not sync xiris.ini FPS limits: {err}")),
        }
    }

    pub(super) fn compute_account_override_diagnostics(
        &self,
        acc: &AccountProfile,
        eff_dwords: &BTreeMap<String, u32>,
    ) -> AccountOverrideDiagnostics {
        let eff_w = eff_dwords.get("0001").copied().unwrap_or(1920);
        let eff_h = eff_dwords.get("0002").copied().unwrap_or(1080);
        let eff_mode = eff_dwords.get("0034").copied().unwrap_or(3);
        let crystal_mode_label = match eff_mode {
            0 => "Fullscreen",
            1 => "Windowed",
            _ => "Borderless",
        };

        let mut diag = AccountOverrideDiagnostics::default();

        if acc.hook == HookLayer::Windower4
            && let Some(prof) = self.find_cached_windower_display(acc.windower_profile.as_deref())
        {
            let prof_label = if prof.name.is_empty() {
                "Default".to_string()
            } else {
                prof.name.clone()
            };
            if let (Some(pw), Some(ph)) = (prof.width, prof.height)
                && (pw, ph) != (eff_w, eff_h)
            {
                diag.windower_overrides_res = Some((pw, ph, prof_label.clone()));
            }
            if let Some(ref wm) = prof.window_mode
                && !wm.eq_ignore_ascii_case(crystal_mode_label)
            {
                diag.windower_overrides_mode = Some((wm.clone(), prof_label.clone()));
            }
            let crystal_custom_menu = eff_dwords.get("0037").copied().unwrap_or(0) > 0
                || eff_dwords.get("0038").copied().unwrap_or(0) > 0;
            if crystal_custom_menu
                || (prof.ui_scale - 1.0).abs() > 0.01
                || prof.ui_width.is_some()
                || prof.ui_height.is_some()
            {
                diag.windower_controls_menu_scale = Some((prof.ui_scale, prof_label));
            }
        }

        let inst_wrapper = self
            .config
            .installations
            .iter()
            .find(|i| i.id == acc.install_id)
            .map(|i| i.wrapper);
        if inst_wrapper == Some(GraphicsWrapper::DgVoodoo2) {
            diag.dgvoodoo_forced_resolution = self.cached_dgvoodoo_forced_resolution.clone();
        }
        diag.xiris_bypasses_crystal_gfx = inst_wrapper == Some(GraphicsWrapper::XIris);

        if self.config.settings.restore_window_size
            && let Some((sw, sh)) = acc.virtual_config.window_size
            && (sw, sh) != (eff_w, eff_h)
        {
            diag.saved_window_size_override = Some((sw, sh));
        }

        diag.native_fps_clamps_fg_cap = match (
            self.config.settings.native_fps,
            self.config.settings.eco_policy.foreground_fps_cap,
        ) {
            (NativeFpsMode::Fps30, Some(cap)) => cap > 30,
            (NativeFpsMode::Fps60SafeCutscenes | NativeFpsMode::Fps60All, Some(cap)) => cap > 60,
            _ => false,
        };

        diag.global_mute_forces_bg_mute =
            self.config.settings.mute_bg_boxes && !acc.mute_in_background;

        let overridden = acc.overridden_dword_keys(&self.config.settings);
        diag.custom_graphics_override_count = overridden
            .iter()
            .filter(|k| GRAPHICS_FFXI_DWORD_KEYS.contains(&k.as_str()))
            .count();
        diag.custom_sound_override_count = overridden
            .iter()
            .filter(|k| SOUND_FFXI_DWORD_KEYS.contains(&k.as_str()))
            .count();
        diag.overridden_dword_keys = overridden;

        diag
    }

    fn find_cached_windower_display(
        &self,
        profile_name: Option<&str>,
    ) -> Option<&WindowerProfileDisplay> {
        let target = profile_name.map(str::trim).unwrap_or("");
        if target.is_empty() || target.eq_ignore_ascii_case("default") {
            self.cached_windower_profile_displays
                .iter()
                .find(|p| p.name.is_empty())
        } else {
            self.cached_windower_profile_displays
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(target))
                .or_else(|| {
                    self.cached_windower_profile_displays
                        .iter()
                        .find(|p| p.name.is_empty())
                })
        }
    }
}
