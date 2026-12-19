use super::accounts::parse_pad_flags;
use super::types::{
    scrub_hook_update_state, AccountLamp, AccountView, AppSnapshot, CrashedAccountView, NewsFilter,
};
use super::{format_compact_duration, Engine};
use crate::config::{AccountGroup, Installation};
use crate::graphics;
use crate::import::{discover_playonline_member_files, forest_data_dir};
use crate::installer::prefix_has_dotnet48;
use crate::logging::sanitize_log_text;
use crate::news::{NewsItem, NewsKind};
use crate::pol::{
    opaque_social_id, BlockedEntry, FriendEntry, MailMessage, PolSocialState, SocialSnapshot,
};
use crate::release::ReleaseUpdateState;
use crate::sky::VanaClock;
use crate::updater::{has_patch_ver_files, InstallUpdateStatus};
use crystal_ipc::{EcoMode, HookLayer, ServerTarget};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

impl Engine {
    pub fn snapshot(&self) -> AppSnapshot {
        let ja = crate::locale::is_japanese();
        let masked = self.config.settings.privacy_mode;
        let sensitive = if masked { self.collect_sensitive_tokens() } else { Vec::new() };
        let scrub = |text: &str| {
            if masked { sanitize_log_text(text, &sensitive) } else { text.to_string() }
        };
        let loc_step = |text: &str| crate::locale::status::translate_job_step(&scrub(text));
        let accounts: Vec<AccountView> = self
            .config
            .accounts
            .iter()
            .enumerate()
            .map(|(index, acc)| {
                let session = self.sessions.get(&acc.id);
                let lamp = session.map(|s| s.lamp).unwrap_or(AccountLamp::Ready);
                let shutting_down = session.is_some_and(|s| s.status_text == "Shutting down…");
                let raw_status_text = session
                    .map(|s| s.status_text.clone())
                    .unwrap_or_else(|| "Ready".into());
                let status_text =
                    crate::locale::status::translate_status_text(&scrub(&raw_status_text));
                let needs_otp = session.is_some_and(|s| s.needs_otp);
                let mut telemetry = session.map(|s| s.telemetry.clone()).unwrap_or_default();
                if masked && telemetry.window_title.is_some() {
                    telemetry.window_title = Some(format!("Account {}", index + 1));
                }

                let effective_dwords = acc.effective_dwords(&self.config.settings);
                let width = effective_dwords.get("0001").copied().unwrap_or(1920);
                let height = effective_dwords.get("0002").copied().unwrap_or(1080);
                let window_mode = effective_dwords.get("0034").copied().unwrap_or(3);
                let sound_enabled = effective_dwords.get("0007").copied().unwrap_or(1) != 0;
                let overrides = self.compute_account_override_diagnostics(acc, &effective_dwords);
                let pad_flags = parse_pad_flags(acc.virtual_config.pad_mode.as_deref());
                let padsin = crate::gamepad::parse_padsin(acc.virtual_config.pad_sin.as_deref());

                let has_totp = self
                    .vault
                    .get(&acc.id)
                    .and_then(|c| c.totp_secret.as_ref())
                    .is_some_and(|s| !s.trim().is_empty());

                let session_elapsed_label = session
                    .and_then(|s| s.started_at)
                    .map(|t| format_compact_duration(t.elapsed().as_secs()));
                let session_started_clock = session.and_then(|s| s.started_clock.clone());

                let masked_target = if masked {
                    match &acc.target {
                        ServerTarget::LandSandBoat {
                            auth_port,
                            data_port,
                            view_port,
                            tls,
                            hairpin,
                            ..
                        } => ServerTarget::LandSandBoat {
                            name: "Private Server".into(),
                            host: "••••••••".into(),
                            auth_port: *auth_port,
                            data_port: *data_port,
                            view_port: *view_port,
                            tls: *tls,
                            hairpin: *hairpin,
                            fingerprint_sha256: None,
                        },
                        ServerTarget::ExternalBootloader { .. } => {
                            ServerTarget::ExternalBootloader {
                                name: "Private Server".into(),
                                exe_path: "••••••••".into(),
                                args: Vec::new(),
                            }
                        }
                        other => other.clone(),
                    }
                } else {
                    acc.target.clone()
                };

                let display_name = if masked { format!("Account {}", index + 1) } else { acc.name.clone() };
                AccountView {
                    index,
                    id: acc.id.clone(),
                    raw_name: display_name.clone(),
                    display_name,
                    pol_id: if masked && !acc.pol_id.is_empty() { "••••••••".into() } else { acc.pol_id.clone() },
                    checked: acc.checked,
                    selected: index == self.selected_account,
                    is_private: acc.target.is_private(),
                    server_label: if acc.target.is_private() {
                        if masked { crate::locale::t("Private Server").into() } else { acc.target.short_name().to_string() }
                    } else {
                        crate::locale::t(acc.hook.label()).to_string()
                    },
                    target: masked_target,
                    install_id: acc.install_id.clone(),
                    hook: acc.hook,
                    windower_profile: acc.windower_profile.clone(),
                    windower_path: acc.windower_path.as_deref().map(&scrub),
                    windower_path_index: acc.windower_path.as_ref().and_then(|path| {
                        self.config.settings.windower_paths.iter().position(|saved| saved == path)
                    }),
                    ashita_ini: acc.ashita_ini.clone(),
                    portrait: if masked { None } else { acc.portrait.clone() },
                    eco: acc.eco,
                    asset_pool: acc.asset_pool,
                    effective_asset_pool: acc.effective_asset_pool(self.config.settings.asset_pool),
                    mute_in_background: acc.mute_in_background,
                    auto_login_slot: acc.auto_login_slot,
                    pre_sign_in: acc.pre_sign_in,
                    effective_pre_sign_in: acc
                        .effective_pre_sign_in(self.config.settings.pre_sign_in),
                    prevent_idle_priority: acc.prevent_idle_priority,
                    block_unfocused_pad: acc.block_unfocused_pad,
                    resolution: (width, height),
                    window_mode,
                    window_pos: acc.virtual_config.window_pos,
                    window_size: acc.virtual_config.window_size,
                    sound_enabled,
                    virtual_dwords: acc.virtual_config.dwords.clone(),
                    effective_dwords,
                    overrides,
                    pad_flags,
                    padsin,
                    playtime_secs: acc.playtime_secs,
                    sessions_count: acc.sessions_count,
                    last_played: acc.last_played.clone(),
                    session_elapsed_label,
                    session_started_clock,
                    has_saved_credentials: self.vault.has_credentials(&acc.id),
                    has_totp,
                    lsb_cert_fingerprint: if masked {
                        None
                    } else {
                        self.lsb_state.fingerprint_for_target(&acc.target)
                    },
                    lamp,
                    status_text,
                    shutting_down,
                    pre_signing_in: session.is_some_and(|s| s.pre_signing_in),
                    needs_otp,
                    telemetry,
                }
            })
            .collect();

        let picked_count = accounts.iter().filter(|a| a.checked).count();
        let is_live_game = |a: &AccountView| {
            a.lamp == AccountLamp::Game || (a.lamp == AccountLamp::Working && !a.pre_signing_in)
        };
        let picked_running_count = accounts
            .iter()
            .filter(|a| a.checked && is_live_game(a))
            .count();
        let running_count = accounts.iter().filter(|a| is_live_game(a)).count();
        let signing_in_count = accounts.iter().filter(|a| a.pre_signing_in).count();
        let signed_in_count = accounts
            .iter()
            .filter(|a| a.lamp == AccountLamp::SignedIn)
            .count();
        let all_picked_running =
            picked_count > 0 && accounts.iter().filter(|a| a.checked).all(is_live_game);
        let zero_gpu_count = accounts
            .iter()
            .filter(|a| {
                is_live_game(a)
                    && matches!(a.eco, EcoMode::ZeroGpu { .. } | EcoMode::Ghost { .. })
            })
            .count();

        let picked_names = accounts
            .iter()
            .filter(|a| a.checked)
            .map(|a| a.display_name.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        let picked_hook_label = {
            let mut it = accounts.iter().filter(|a| a.checked);
            match it.next() {
                None => "Windower 4",
                Some(first) if it.all(|a| a.hook == first.hook) => first.hook.label(),
                Some(_) => "Mixed",
            }
        };

        let social = self.build_social_snapshot(masked, &sensitive);

        let filtered_news: Vec<NewsItem> = self
            .news
            .iter()
            .filter(|item| match self.news_filter {
                NewsFilter::All => true,
                NewsFilter::Updates => item.kind == NewsKind::Update,
                NewsFilter::Events => item.kind == NewsKind::Event,
                NewsFilter::Maintenance => item.kind == NewsKind::Maintenance,
            })
            .cloned()
            .collect();

        let mut settings_view = self.config.settings.clone();
        if masked {
            settings_view.windower_path = settings_view.windower_path.as_deref().map(&scrub);
            settings_view.windower_paths = settings_view.windower_paths.iter().map(|path| scrub(path)).collect();
            settings_view.ashita_path = settings_view.ashita_path.as_deref().map(&scrub);
            settings_view.installer_dir = settings_view.installer_dir.as_deref().map(&scrub);
            settings_view.install_prefix_dir =
                settings_view.install_prefix_dir.as_deref().map(&scrub);
            settings_view.reshade_preset_name =
                settings_view.reshade_preset_name.as_deref().map(&scrub);
        }
        let groups_view: Vec<AccountGroup> = if masked {
            self.config
                .groups
                .iter()
                .enumerate()
                .map(|(i, g)| AccountGroup {
                    id: g.id.clone(),
                    name: format!("Group {}", i + 1),
                    account_ids: g.account_ids.clone(),
                })
                .collect()
        } else {
            self.config.groups.clone()
        };
        let installs_view: Vec<Installation> = if masked {
            self.config
                .installations
                .iter()
                .map(|inst| Installation {
                    id: inst.id.clone(),
                    name: scrub(&inst.name),
                    region: inst.region,
                    ffxi_dir: inst.ffxi_dir.clone(),
                    pol_dir: inst.pol_dir.clone(),
                    patch_locked: inst.patch_locked,
                    wrapper: inst.wrapper,
                    wine_prefix: inst.wine_prefix.as_deref().map(&scrub),
                    proton_path: inst.proton_path.as_deref().map(&scrub),
                })
                .collect()
        } else {
            self.config.installations.clone()
        };
        let installer_status_view = self.installer_status.clone();

        let resolved_hook_path = |configured: Option<&String>, discovered: Option<&PathBuf>| {
            configured
                .cloned()
                .or_else(|| discovered.map(|p| p.to_string_lossy().into_owned()))
                .map(|p| scrub(&p))
        };

        AppSnapshot {
            default_ffxi_dwords: self.config.settings.effective_global_dwords(),
            low_va_compat: self.config.settings.low_va_compat,
            windower_prefer_init_txt: self.config.settings.windower_prefer_init_txt,
            settings: settings_view,
            clock: VanaClock::now(),
            accounts,
            groups: groups_view,
            installations: installs_view,
            selected_account: self.selected_account,
            picked_count,
            picked_running_count,
            running_count,
            signing_in_count,
            signed_in_count,
            all_picked_running,
            zero_gpu_count,
            picked_names,
            picked_hook_label,
            social,
            news: if filtered_news.is_empty() {
                self.news.clone()
            } else {
                filtered_news
            },
            news_filter: self.news_filter,
            news_is_live: self.news_is_live,
            news_loading: self.news_loading,
            windower_detected: self.discovered.windower_hook_dll.is_some()
                || self.config.settings.windower_path.is_some(),
            windower_exe_available: self.cached_windower_exe_available,
            windower_linux_deps_ready: self.cached_windower_linux_deps_ready,
            windower_resolved_path: resolved_hook_path(
                self.config.settings.windower_path.as_ref(),
                self.discovered.windower_hook_dll.as_ref(),
            ),
            windower_update: scrub_hook_update_state(&self.windower_update, &scrub, masked),
            ashita_detected: self.discovered.ashita_dll.is_some()
                || self.config.settings.ashita_path.is_some(),
            ashita_resolved_path: resolved_hook_path(
                self.config.settings.ashita_path.as_ref(),
                self.discovered.ashita_dll.as_ref(),
            ),
            ashita_update: scrub_hook_update_state(&self.ashita_update, &scrub, masked),
            windower_profiles: self.windower_profiles.clone(),
            ashita_inis: self.ashita_inis.clone(),
            monitors: self.monitors.clone(),
            linux_compositor: self.linux_compositor,
            system_health: if ja {
                let mut sh = self.system_health.clone();
                sh.directplay.detail = loc_step(&sh.directplay.detail);
                sh.directx9.detail = loc_step(&sh.directx9.detail);
                sh.vcredist_x86.detail = loc_step(&sh.vcredist_x86.detail);
                sh
            } else {
                self.system_health.clone()
            },
            game_compat: self.game_compat.clone().map(|mut gc| {
                if masked {
                    gc.install_name = scrub(&gc.install_name);
                }
                if masked || ja {
                    gc.detail = loc_step(&gc.detail);
                }
                gc
            }),
            pol_portrait_dir: self.pol_portrait_dir.clone(),
            pol_portrait_sheets: self.pol_portrait_sheets.clone(),
            hotkey_statuses: self.hotkeys.status_snapshot(),
            install_versions: self.install_versions.clone(),
            install_update_status: if masked {
                self.install_update_status
                    .iter()
                    .map(|(k, v)| {
                        let status = match v {
                            InstallUpdateStatus::Error(err) => {
                                InstallUpdateStatus::Error(scrub(err))
                            }
                            other => other.clone(),
                        };
                        (k.clone(), status)
                    })
                    .collect()
            } else {
                self.install_update_status.clone()
            },
            picked_needs_update: self.picked_retail_needs_update(),
            update_job: self.update_job.clone().map(|mut j| {
                if masked {
                    j.install_name = scrub(&j.install_name);
                }
                if masked || ja {
                    j.step = loc_step(&j.step);
                    j.summary = j.summary.as_deref().map(&loc_step);
                }
                j
            }),
            last_update_result: self.last_update_result.clone().map(|mut r| {
                if masked {
                    r.install_name = scrub(&r.install_name);
                }
                if masked || ja {
                    r.summary = loc_step(&r.summary);
                }
                r
            }),
            installer_region: self.installer_region,
            installer_status: installer_status_view,
            install_job: self.install_job.clone().map(|mut j| {
                if ja {
                    j.step = crate::locale::status::translate_job_step(&j.step);
                }
                if masked || ja {
                    j.detail = loc_step(&j.detail);
                }
                j
            }),
            tool_install_job: self.tool_install_job.clone().map(|mut j| {
                if ja {
                    j.step = crate::locale::status::translate_job_step(&j.step);
                }
                if masked || ja {
                    j.detail = loc_step(&j.detail);
                }
                j
            }),
            crashed: {
                let now = Instant::now();
                self.crashed
                    .iter()
                    .map(|c| {
                        let relaunch_in_secs = self
                            .pending_crash_relaunches
                            .get(&c.account_id)
                            .map(|due| due.saturating_duration_since(now).as_secs().max(1));
                        let display_name = if masked {
                            self.config
                                .accounts
                                .iter()
                                .position(|a| a.id == c.account_id)
                                .map(|idx| format!("Account {}", idx + 1))
                                .unwrap_or_else(|| "Account".into())
                        } else {
                            c.display_name.clone()
                        };
                        CrashedAccountView {
                            account_id: c.account_id.clone(),
                            display_name,
                            reason: crate::locale::status::translate_status_text(&scrub(&c.reason)),
                            relaunch_in_secs,
                        }
                    })
                    .collect()
            },
            backups: if ja {
                self.backups
                    .iter()
                    .cloned()
                    .map(|mut b| {
                        b.kind = crate::locale::status::translate_backup_kind(&b.kind);
                        b
                    })
                    .collect()
            } else {
                self.backups.clone()
            },
            game_settings_backups: self.game_settings_backups.clone(),
            vault_error: self.vault.access_error.as_deref().map(&scrub),
            can_undo_layout: !self.layout_undo_saved.is_empty(),
            dgvoodoo_installed: self.cached_dgvoodoo_installed,
            dg_job: self.dg_job.clone().map(|mut j| {
                if masked || ja {
                    j.step = loc_step(&j.step);
                }
                if masked {
                    j.error = j.error.as_deref().map(&scrub);
                }
                j
            }),
            xiris_installed: self.cached_xiris_installed,
            xiris_version: self.cached_xiris_version.clone(),
            manual_xiris_dir: self.cached_manual_xiris_dir.as_ref().map(|p| {
                let s = p.display().to_string();
                if masked { scrub(&s) } else { s }
            }),
            xiris_job: self.xiris_job.clone().map(|mut j| {
                if masked || ja {
                    j.step = loc_step(&j.step);
                }
                if masked {
                    j.error = j.error.as_deref().map(&scrub);
                }
                j
            }),
            xiris_update: match &self.xiris_update {
                graphics::XIrisUpdateState::Failed(err) if masked => {
                    graphics::XIrisUpdateState::Failed(scrub(err))
                }
                other => other.clone(),
            },
            xiris_addons: self.cached_xiris_addons,
            reshade_preset_staged: self.cached_reshade_preset_staged,
            discord_status: self.discord_status,
            market_searching: self.market_searching,
            market_search: self.market_search.clone(),
            release_update: match &self.release_update {
                ReleaseUpdateState::Failed(err) if masked => {
                    ReleaseUpdateState::Failed(scrub(err))
                }
                other => other.clone(),
            },
            prereq_job: self.prereq_job.clone().map(|mut j| {
                if masked || ja {
                    j.stage = loc_step(&j.stage);
                    j.detail = loc_step(&j.detail);
                }
                if masked {
                    j.error = j.error.as_deref().map(&scrub);
                }
                j
            }),
            playonline_import_detected: self.cached_playonline_import_detected,
            forest_detected: self.cached_forest_detected,
            lsb_op_status: self.lsb_state.op_status.clone().map(|mut st| {
                if masked || ja {
                    st.message = crate::locale::status::translate_lsb_status(&scrub(&st.message));
                }
                st
            }),
            hook_manager: self.build_hook_manager_snapshot(&scrub, masked, ja),
            logs: if masked {
                self.logs
                    .snapshot()
                    .into_iter()
                    .map(|mut entry| {
                        entry.target = scrub(&entry.target);
                        entry.message = scrub(&entry.message);
                        entry
                    })
                    .collect()
            } else {
                self.logs.snapshot()
            },
        }
    }

    /// Refresh all filesystem probe booleans cached on `Engine` so `snapshot()` performs zero disk I/O.
    pub(super) fn refresh_fs_probe_cache(&mut self) {
        self.cached_windower_exe_available = self.find_windower_exe().is_some();
        let (pfx, _) = self.primary_wine_prefix_and_proton();
        self.cached_windower_linux_deps_ready = prefix_has_dotnet48(pfx.as_deref());
        self.cached_dgvoodoo_installed =
            graphics::dgvoodoo_installed(&graphics::dgvoodoo_dir(&self.data_dir));
        self.cached_dgvoodoo_forced_resolution = if self.cached_dgvoodoo_installed {
            graphics::read_dgvoodoo_forced_resolution(&self.data_dir)
        } else {
            None
        };
        self.cached_xiris_installed =
            graphics::xiris_installed(&graphics::xiris_dir(&self.data_dir));
        self.cached_xiris_version = graphics::xiris_installed_version(&self.data_dir);
        self.cached_manual_xiris_dir = if self.cached_xiris_installed {
            None
        } else {
            let mut candidates: Vec<PathBuf> = Vec::new();
            for inst in &self.config.installations {
                if !inst.pol_dir.is_empty() {
                    candidates.push(PathBuf::from(&inst.pol_dir));
                }
                if !inst.ffxi_dir.is_empty() {
                    candidates.push(PathBuf::from(&inst.ffxi_dir));
                }
            }
            if let Some(parent) = self.supervisor.host_exe().parent() {
                candidates.push(parent.to_path_buf());
            }
            if let Ok(exe) = std::env::current_exe()
                && let Some(parent) = exe.parent()
            {
                candidates.push(parent.to_path_buf());
            }
            graphics::detect_manual_xiris_dir(&self.data_dir, &candidates)
        };
        let windower_dir = self.resolved_hook_dir(HookLayer::Windower4);
        let ashita_dir = self.resolved_hook_dir(HookLayer::Ashita4);
        self.refresh_windower_profile_displays();
        self.cached_xiris_addons =
            graphics::xiris_addon_status(windower_dir.as_deref(), ashita_dir.as_deref());
        self.cached_reshade_preset_staged = graphics::reshade_preset_staged(&self.data_dir);
        self.cached_playonline_import_detected =
            !discover_playonline_member_files(&self.config.installations).is_empty();
        self.cached_forest_detected = forest_data_dir().is_some();
        self.cached_install_exists.clear();
        self.cached_install_has_patch_ver.clear();
        for inst in &self.config.installations {
            let exists = Self::install_exists_on_disk(inst);
            self.cached_install_exists.insert(inst.id.clone(), exists);
            let has_ver = exists && has_patch_ver_files(inst);
            self.cached_install_has_patch_ver
                .insert(inst.id.clone(), has_ver);
        }
        self.reconcile_reshade_state();
        self.refresh_hook_manager_cache();
    }

    pub(super) fn refresh_windower_profile_displays(&mut self) {
        let windower_dir = self.resolved_hook_dir(HookLayer::Windower4);
        self.cached_windower_profile_displays = self
            .resolved_windower_update_dir()
            .as_deref()
            .or(windower_dir.as_deref())
            .map(crate::hook_manager::parse_windower_profile_displays)
            .unwrap_or_default();
    }

    pub(super) fn selected_install_id(&self) -> Option<&str> {
        self.config
            .accounts
            .get(self.selected_account)
            .or_else(|| self.config.accounts.first())
            .map(|a| a.install_id.as_str())
    }

    pub(super) fn reconcile_reshade_state(&mut self) {
        if let Some(on_disk) = graphics::detect_reshade_dll_state(&self.data_dir)
            && self.config.settings.reshade_enabled != on_disk
        {
            self.config.settings.reshade_enabled = on_disk;
            if self.config_load_error.is_none() {
                let _ = self.config.save(&self.data_dir);
            }
        }
        if self.config.settings.reshade_preset_name.is_none() && self.cached_reshade_preset_staged {
            self.config.settings.reshade_preset_name = Some("CrystalPreset.ini".into());
        }
    }

    pub(super) fn collect_sensitive_tokens(&self) -> Vec<String> {
        let mut tokens: Vec<String> = Vec::new();
        let mut push_tok = |s: &str| {
            let t = s.trim();
            if t.len() >= 2 && !tokens.iter().any(|existing| existing == t) {
                tokens.push(t.to_string());
            }
        };
        let is_generic_account_id = |id: &str| -> bool {
            let low = id.trim().to_ascii_lowercase();
            if low.len() < 3 || matches!(low.as_str(), "main" | "alt" | "default") {
                return true;
            }
            ["acc-", "acct-", "alt-", "lsb-"].iter().any(|pfx| {
                low.strip_prefix(pfx)
                    .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            })
        };
        let is_stock_hook_name = |raw: &str| -> bool {
            let t = raw.trim();
            t.is_empty()
                || t.eq_ignore_ascii_case("Default")
                || t.eq_ignore_ascii_case("default.ini")
                || t.eq_ignore_ascii_case("default.txt")
                || t.eq_ignore_ascii_case("example-retail.ini")
                || t.eq_ignore_ascii_case("example-private.ini")
                || t.eq_ignore_ascii_case("example-privateserver.ini")
        };
        for acc in &self.config.accounts {
            push_tok(&acc.name);
            push_tok(&acc.pol_id);
            if !is_generic_account_id(&acc.id) {
                push_tok(&acc.id);
            }
            if let Some(ref prof) = acc.windower_profile
                && !is_stock_hook_name(prof)
            {
                push_tok(prof);
            }
            if let Some(ref ini) = acc.ashita_ini
                && !is_stock_hook_name(ini)
            {
                push_tok(ini);
            }
            match &acc.target {
                ServerTarget::LandSandBoat {
                    name,
                    host,
                    fingerprint_sha256,
                    ..
                } => {
                    if !name.eq_ignore_ascii_case("Private Server") {
                        push_tok(name);
                    }
                    if !host.eq_ignore_ascii_case("localhost") && host != "127.0.0.1" {
                        push_tok(host);
                    }
                    if let Some(fp) = fingerprint_sha256 {
                        let fp_trim = fp.trim();
                        push_tok(fp_trim);
                        if fp_trim.len() >= 12 {
                            push_tok(&format!(
                                "{}…{}",
                                &fp_trim[..6],
                                &fp_trim[fp_trim.len() - 6..]
                            ));
                        }
                    }
                }
                ServerTarget::ExternalBootloader {
                    name,
                    exe_path,
                    args,
                } => {
                    push_tok(name);
                    push_tok(exe_path);
                    for arg in args {
                        push_tok(arg);
                    }
                }
                ServerTarget::Retail { .. } => {}
            }
            if let Some(c) = self.vault.get(&acc.id) {
                push_tok(&c.se_id);
                push_tok(&c.se_password);
                push_tok(&c.pol_password);
                push_tok(&c.lsb_username);
                push_tok(&c.lsb_password);
                if let Some(ref totp) = c.totp_secret {
                    push_tok(totp);
                }
            }
            if let Some(tok) = self.supervisor.session_token_hex(&acc.id) {
                push_tok(&tok);
            }
            if let Some(sess) = self.sessions.get(&acc.id)
                && let Some(ref rtok) = sess.reattach_token
            {
                push_tok(rtok);
            }
        }
        for group in &self.config.groups {
            push_tok(&group.name);
            let gid = group.id.trim();
            let is_generic_gid = gid
                .strip_prefix("grp-")
                .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
            if gid.len() >= 3 && !is_generic_gid {
                push_tok(gid);
            }
        }
        for (host_port, fp) in &self.lsb_state.known_servers.fingerprints {
            let fp_trim = fp.trim();
            push_tok(fp_trim);
            if fp_trim.len() >= 12 {
                push_tok(&format!(
                    "{}…{}",
                    &fp_trim[..6],
                    &fp_trim[fp_trim.len() - 6..]
                ));
            }
            if let Some((host, _)) = host_port.rsplit_once(':')
                && !host.eq_ignore_ascii_case("localhost")
                && host != "127.0.0.1"
            {
                push_tok(host);
            }
        }
        for prof in &self.windower_profiles {
            if !is_stock_hook_name(prof) {
                push_tok(prof);
            }
        }
        for prof in &self.cached_windower_profile_displays {
            if !is_stock_hook_name(&prof.name) {
                push_tok(&prof.name);
            }
        }
        for prof in &self.hook_mgr.cached.windower_profiles {
            if !is_stock_hook_name(&prof.name) {
                push_tok(&prof.name);
            }
        }
        for ini in &self.ashita_inis {
            if !is_stock_hook_name(ini) {
                push_tok(ini);
            }
        }
        for ini in &self.hook_mgr.cached.ashita_boot_inis {
            if !is_stock_hook_name(ini) {
                push_tok(ini);
            }
        }
        if !is_stock_hook_name(&self.hook_mgr.cached.ashita_selected_ini) {
            push_tok(&self.hook_mgr.cached.ashita_selected_ini);
        }
        if !is_stock_hook_name(&self.hook_mgr.cached.ashita_script_name) {
            push_tok(&self.hook_mgr.cached.ashita_script_name);
        }
        for f in &self.social_store.friends {
            push_tok(&f.handle);
            if let Some(ref ch) = f.character {
                push_tok(ch);
            }
        }
        for b in &self.social_store.blocked {
            push_tok(&b.handle);
        }
        for m in &self.social_store.messages {
            push_tok(&m.peer_handle);
        }
        tokens
    }

    pub(super) fn build_social_snapshot(&self, masked: bool, sensitive: &[String]) -> SocialSnapshot {
        let mut handle_map: HashMap<String, String> = HashMap::new();
        let friends: Vec<FriendEntry> = self
            .social_store
            .friends
            .iter()
            .enumerate()
            .map(|(i, f)| {
                if masked {
                    let alias = format!("Friend {}", i + 1);
                    handle_map.insert(f.handle.to_ascii_lowercase(), alias.clone());
                    let safe_id = if f.id.is_empty() || f.id.eq_ignore_ascii_case(&f.handle) {
                        opaque_social_id("pol-fr", &f.handle)
                    } else {
                        f.id.clone()
                    };
                    FriendEntry {
                        id: safe_id,
                        handle: alias,
                        character: f.character.as_ref().map(|_| format!("Character {}", i + 1)),
                        world: "Hidden".into(),
                        area: if f.area.is_empty() { String::new() } else { "Hidden".into() },
                        status: f.status,
                        unread_count: f.unread_count,
                        avatar_hue: f.avatar_hue,
                    }
                } else {
                    f.clone()
                }
            })
            .collect();

        let messages: Vec<MailMessage> = self
            .social_store
            .messages
            .iter()
            .map(|m| {
                if masked {
                    let peer = handle_map
                        .get(&m.peer_handle.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_else(|| "PlayOnline User".into());
                    MailMessage {
                        id: m.id.clone(),
                        peer_handle: peer,
                        from_me: m.from_me,
                        subject: if m.subject.is_empty() { String::new() } else { "Hidden subject".into() },
                        body: "Message hidden while privacy mode is active.".into(),
                        timestamp: m.timestamp.clone(),
                        day_group: m.day_group.clone(),
                        folder: m.folder,
                        unread: m.unread,
                    }
                } else {
                    m.clone()
                }
            })
            .collect();

        let blocked: Vec<BlockedEntry> = self
            .social_store
            .blocked
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if masked {
                    let safe_id = if b.id.is_empty() || b.id.eq_ignore_ascii_case(&b.handle) {
                        opaque_social_id("pol-blk", &b.handle)
                    } else {
                        b.id.clone()
                    };
                    BlockedEntry {
                        id: safe_id,
                        handle: format!("Blocked {}", i + 1),
                        avatar_hue: b.avatar_hue,
                    }
                } else {
                    b.clone()
                }
            })
            .collect();

        let online_count = friends.iter().filter(|f| f.status.is_online()).count();
        let unread_count = if self.social_state.is_authenticated() {
            self.social_store.unread_inbox_count()
        } else {
            0
        };
        let state = match &self.social_state {
            PolSocialState::SignedIn {
                account_id,
                updated_at,
                endpoint_note,
                ..
            } if masked => PolSocialState::SignedIn {
                account_id: account_id.clone(),
                pol_id: "••••••••".into(),
                updated_at: updated_at.clone(),
                endpoint_note: sanitize_log_text(endpoint_note, sensitive),
            },
            PolSocialState::InGameSuspended {
                account_id,
                updated_at,
                ..
            } if masked => PolSocialState::InGameSuspended {
                account_id: account_id.clone(),
                pol_id: "••••••••".into(),
                updated_at: updated_at.clone(),
            },
            PolSocialState::Error {
                account_id,
                message,
            } if masked || crate::locale::is_japanese() => {
                let cleaned = if masked {
                    sanitize_log_text(message, sensitive)
                } else {
                    message.clone()
                };
                PolSocialState::Error {
                    account_id: account_id.clone(),
                    message: crate::locale::status::translate_social_error(&cleaned),
                }
            }
            other => other.clone(),
        };

        SocialSnapshot {
            state,
            selected_account_id: self.social_account_id.clone(),
            presence: self.social_store.presence,
            apply_to_groups: self.social_store.apply_to_groups,
            auto_away_mins: self.social_store.auto_away_mins,
            friends,
            messages,
            blocked,
            unread_count,
            online_count,
        }
    }
}
