mod accounts;
mod discovery_import;
mod dispatch;
mod dispatch_secondary;
mod focus;
mod graphics_release_jobs;
mod hook_github_ops;
mod hook_manager_ops;
mod hook_updates;
mod import_merge;
mod installer_jobs;
mod launch;
mod launch_ops;
mod layout;
mod poll;
mod poll_host;
mod private_launch;
mod settings_sync;
mod snapshot;
mod social_extras;
mod standby;
mod totp_pacing;
mod types;
mod updates_tools;

#[cfg(test)]
mod tests;

pub use types::{
    ffxiah_server_id, AccountLamp, AccountOverrideDiagnostics, AccountSelectionFilter, AccountView,
    AppSnapshot, CopySettingsScope, CrashedAccountView, EngineAction, LastUpdateResult,
    LsbOpStatus, NewsFilter, PadPreset, FFXIAH_SERVERS,
};

use import_merge::{
    apply_bundle_to_state, deduplicate_installation_ids, rebind_placeholder_retail_accounts,
};
#[cfg(target_os = "windows")]
use import_merge::heal_windows_legacy_dxvk_config;
use poll::{allow_foreground_handoff, ensure_and_open_dir, format_compact_duration};
use types::{
    DeferredTotpLaunch, HookUpdateMsg, LiveSession, PendingPresign, SavedWindowRect,
    SocialWorkerResult, UsedTotpWindow,
};

use crate::backups::{list_backups, BackupRecord};
use crate::config::LauncherConfig;
use crate::discord::{DiscordRpcWorker, DiscordStatus, DEFAULT_DISCORD_APP_ID};
use crate::discovery::{
    detect_linux_compositor, discover_ashita_inis, discover_environment_with_hints,
    discover_monitors, discover_windower_profiles,
    has_polcore_dll, probe_pol_dir, probe_system_health, unique_install_id, DiscoveredEnvironment,
    GameCompatReport, LinuxCompositor, MonitorInfo, SystemHealth, WaylandWindowTarget,
};
use crate::game_settings::{self, GameSettingsBackup};
use crate::graphics::{self, DgVoodooProgress, XIrisAddonStatus, XIrisUpdateState};
use crate::hook_manager::WindowerProfileDisplay;
use crate::hotkeys::{FiredHotkey, HotkeyManager};
#[cfg(windows)]
use crate::import::crystal_v1_data_dir;
use crate::import::{crystal_v1_data_dir_in, crystal_v1_root_dir, import_from_crystal_v1};
use crate::installer::{
    probe_local_installer, InstallJobProgress, LocalInstallerStatus,
    ToolInstallProgress,
};
use crate::logging::{prune_old_logs, LogRing};
use crate::market::MarketSearchResult;
use crate::news::{fallback_news, NewsItem};
use crate::pol::{PolSocialState, PolSocialStore};
use crate::prereqs::PrereqJobProgress;
use crate::release::{self, ReleaseUpdateState};
use crate::supervisor::{SessionEvent, Supervisor};
use crate::tool_updates::{AshitaUpdatePlan, HookUpdateState, WindowerUpdatePlan};
use crate::updater::{InstallUpdateStatus, UpdateJobProgress};
use crate::vault::{CredentialVault, VaultError};
use crate::windows_desktop;
use crystal_ipc::{
    GraphicsWrapper, HookLayer, Region,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

pub(super) enum CompositorFocusReq {
    Compositor {
        comp: LinuxCompositor,
        monitors: Vec<MonitorInfo>,
        all_names: Vec<String>,
    },
    X11Active,
}

pub(super) enum CompositorFocusProbe {
    Compositor(Option<Vec<WaylandWindowTarget>>),
    X11Active(Option<u32>),
}

/// UI-agnostic Crystal V2 Engine.
///
/// Owns 100% of configuration, installations, accounts, host supervision, and logging.
/// Any UI layer can be completely replaced without modifying a single line of `crystal-core`.
pub struct Engine {
    data_dir: PathBuf,
    config: LauncherConfig,
    vault: CredentialVault,
    discovered: DiscoveredEnvironment,
    windower_profiles: Vec<String>,
    ashita_inis: Vec<String>,
    monitors: Vec<MonitorInfo>,
    linux_compositor: Option<LinuxCompositor>,
    system_health: SystemHealth,
    game_compat: Option<GameCompatReport>,
    pol_portrait_dir: Option<PathBuf>,
    pol_portrait_sheets: Vec<String>,
    install_versions: HashMap<String, (Option<String>, Option<String>)>,
    install_update_status: HashMap<String, InstallUpdateStatus>,
    update_status_tx: Sender<(String, InstallUpdateStatus)>,
    update_status_rx: Receiver<(String, InstallUpdateStatus)>,
    pending_launch_after_update: HashMap<String, Vec<usize>>,
    pending_launch_after_check: HashMap<String, (Vec<usize>, Instant)>,
    used_totp_codes: HashMap<String, UsedTotpWindow>,
    deferred_totp_launches: Vec<DeferredTotpLaunch>,
    pending_otp_resends: Vec<(String, Instant)>,
    pending_deferred_sqex_auth: Vec<(String, Instant)>,
    pending_presigns: Vec<PendingPresign>,
    last_otp_countdown_tick: Instant,
    #[cfg(test)]
    pub(super) test_clock_unix_ms: Option<u64>,
    pending_wayland_arranges: Vec<(usize, Instant)>,
    last_compositor_focus_poll: Instant,
    compositor_focus_req_tx: Option<Sender<CompositorFocusReq>>,
    compositor_focus_tx: Sender<CompositorFocusProbe>,
    compositor_focus_rx: Receiver<CompositorFocusProbe>,
    compositor_focus_in_flight: bool,
    compositor_focus_force_pending: bool,
    last_external_window_poll: Instant,
    update_job: Option<UpdateJobProgress>,
    last_update_result: Option<LastUpdateResult>,
    update_tx: Sender<UpdateJobProgress>,
    update_rx: Receiver<UpdateJobProgress>,
    update_cancel: Arc<AtomicBool>,
    installer_region: Region,
    installer_status: LocalInstallerStatus,
    install_job: Option<InstallJobProgress>,
    install_tx: Sender<InstallJobProgress>,
    install_rx: Receiver<InstallJobProgress>,
    install_cancel: Arc<AtomicBool>,
    tool_install_job: Option<ToolInstallProgress>,
    tool_install_tx: Sender<ToolInstallProgress>,
    tool_install_rx: Receiver<ToolInstallProgress>,
    tool_install_cancel: Arc<AtomicBool>,
    backups: Vec<BackupRecord>,
    game_settings_backups: Vec<GameSettingsBackup>,
    config_load_error: Option<String>,
    layout_undo_saved: Vec<SavedWindowRect>,
    market_search_gen: u64,
    market_searching: bool,
    market_search: Option<Result<MarketSearchResult, String>>,
    market_tx: Sender<(u64, Result<MarketSearchResult, String>)>,
    market_rx: Receiver<(u64, Result<MarketSearchResult, String>)>,
    dg_job: Option<DgVoodooProgress>,
    dg_job_tx: Sender<DgVoodooProgress>,
    dg_job_rx: Receiver<DgVoodooProgress>,
    xiris_job: Option<DgVoodooProgress>,
    xiris_job_tx: Sender<(DgVoodooProgress, Option<String>)>,
    xiris_job_rx: Receiver<(DgVoodooProgress, Option<String>)>,
    xiris_update: XIrisUpdateState,
    xiris_update_tx: Sender<XIrisUpdateState>,
    xiris_update_rx: Receiver<XIrisUpdateState>,
    windower_update: HookUpdateState,
    ashita_update: HookUpdateState,
    pending_windower_plan: Option<WindowerUpdatePlan>,
    pending_ashita_plan: Option<AshitaUpdatePlan>,
    pending_hook_update_launches: Vec<usize>,
    hook_update_tx: Sender<HookUpdateMsg>,
    hook_update_rx: Receiver<HookUpdateMsg>,
    windower_update_cancel: Arc<AtomicBool>,
    ashita_update_cancel: Arc<AtomicBool>,
    release_update: ReleaseUpdateState,
    release_tx: Sender<ReleaseUpdateState>,
    release_rx: Receiver<ReleaseUpdateState>,
    release_apply_tx: Sender<Result<(), String>>,
    release_apply_rx: Receiver<Result<(), String>>,
    restart_requested: bool,
    prereq_job: Option<PrereqJobProgress>,
    prereq_tx: Sender<PrereqJobProgress>,
    prereq_rx: Receiver<PrereqJobProgress>,
    prereq_cancel: Arc<AtomicBool>,
    discord_status: DiscordStatus,
    discord_worker: DiscordRpcWorker,
    discord_rx: Receiver<DiscordStatus>,
    discord_session_start_unix: Option<u64>,
    maintenance_detected_until: Option<Instant>,
    pending_crash_relaunches: HashMap<String, Instant>,
    last_crash_countdown_tick: Instant,
    crashed: Vec<CrashedAccountView>,
    selected_account: usize,
    last_focused_running: usize,
    sessions: HashMap<String, LiveSession>,
    social_state: PolSocialState,
    social_account_id: Option<String>,
    social_store: PolSocialStore,
    social_tx: Sender<SocialWorkerResult>,
    social_rx: Receiver<SocialWorkerResult>,
    news: Vec<NewsItem>,
    news_filter: NewsFilter,
    news_is_live: bool,
    news_loading: bool,
    news_tx: Sender<Vec<NewsItem>>,
    news_rx: Receiver<Vec<NewsItem>>,
    hotkeys: HotkeyManager,
    hotkey_rx: Receiver<FiredHotkey>,
    logs: LogRing,
    supervisor: Supervisor,
    evt_rx: Receiver<SessionEvent>,
    cached_windower_exe_available: bool,
    cached_windower_linux_deps_ready: bool,
    cached_dgvoodoo_installed: bool,
    cached_xiris_installed: bool,
    cached_xiris_version: Option<String>,
    cached_manual_xiris_dir: Option<PathBuf>,
    cached_xiris_addons: XIrisAddonStatus,
    cached_reshade_preset_staged: bool,
    cached_playonline_import_detected: bool,
    cached_forest_detected: bool,
    cached_install_exists: HashMap<String, bool>,
    cached_install_has_patch_ver: HashMap<String, bool>,
    cached_windower_profile_displays: Vec<WindowerProfileDisplay>,
    cached_dgvoodoo_forced_resolution: Option<String>,
    last_hotkey_tracked_games: Vec<(String, u32)>,
    pending_layout_save_due: Option<Instant>,
    lsb_state: private_launch::LsbEngineState,
    hook_mgr: hook_manager_ops::HookManagerEngineState,
}

impl Engine {
    pub fn default_data_dir() -> PathBuf {
        LauncherConfig::default_data_dir()
    }

    pub fn new(data_dir: PathBuf, host_exe: PathBuf) -> Self {
        let logs = LogRing::with_file(4096, data_dir.join("crystal.log"));
        logs.info(
            "engine",
            format!(
                "Crystal Launcher v{} started (data_dir={})",
                env!("CARGO_PKG_VERSION"),
                data_dir.display()
            ),
        );

        let config_path = data_dir.join("crystal.toml");
        let had_existing_config = config_path.is_file();
        let mut config_load_error = None;
        let mut config = match LauncherConfig::load_or_default(&data_dir) {
            Ok(cfg) => cfg,
            Err(err) => {
                let msg = format!("Could not read crystal.toml ({err}); preserving file on disk");
                logs.error("config", &msg);
                config_load_error = Some(msg);
                LauncherConfig::default()
            }
        };

        let mut vault = match CredentialVault::load_or_default(&data_dir) {
            Ok(v) => v,
            Err(VaultError::Keyring(msg)) => {
                logs.warn("vault", format!("Keyring locked or unavailable: {msg}"));
                let mut v = CredentialVault::default();
                v.access_error = Some(msg);
                v
            }
            Err(err) => {
                let msg = format!("Could not open vault.bin ({err}); unlock or fix before saving");
                logs.error("vault", &msg);
                let mut v = CredentialVault::default();
                v.access_error = Some(msg);
                v
            }
        };

        // First-boot upgrade from Crystal Launcher 1.2.x (read-only: never modifies 1.2.x files).
        let mut v1_preferred_wrapper: Option<GraphicsWrapper> = None;
        if !had_existing_config && config_load_error.is_none() {
            #[cfg(windows)]
            let v1_dir = crystal_v1_data_dir_in(&data_dir).or_else(|| {
                (data_dir == LauncherConfig::default_data_dir())
                    .then(crystal_v1_data_dir)
                    .flatten()
            });
            #[cfg(not(windows))]
            let v1_dir = crystal_v1_data_dir_in(&data_dir);
            if let Some(v1_dir) = v1_dir {
                match import_from_crystal_v1(&v1_dir) {
                    Ok(bundle) => {
                        v1_preferred_wrapper = bundle.settings.preferred_wrapper;
                        let summary = apply_bundle_to_state(&mut config, &mut vault, bundle);
                        if let Some(v1_root) = crystal_v1_root_dir(&v1_dir)
                            && graphics::migrate_v1_dgvoodoo_and_reshade(
                                &v1_root,
                                &data_dir,
                                &host_exe,
                                config.settings.reshade_enabled,
                            )
                        {
                            logs.info(
                                "graphics",
                                format!(
                                    "Migrated Crystal Launcher 1.2.x dgVoodoo2/ReShade files from {}",
                                    v1_root.display()
                                ),
                            );
                        }
                        if summary.enable_start_with_windows {
                            let _ = windows_desktop::set_start_with_windows(true);
                        }
                        if let Err(err) = config.save(&data_dir) {
                            logs.error(
                                "import",
                                format!("Failed to save migrated crystal.toml: {err}"),
                            );
                        }
                        if let Err(err) = vault.save(&data_dir) {
                            logs.error("vault", format!("Failed to save migrated vault: {err}"));
                        }
                        logs.info(
                            "import",
                            format!(
                                "Migrated Crystal Launcher 1.2.x from {} ({} account(s), {} group(s), {} TOTP, settings & layouts preserved)",
                                v1_dir.display(),
                                summary.added + summary.updated,
                                summary.groups_added,
                                summary.totp_count
                            ),
                        );
                    }
                    Err(err) => {
                        logs.warn(
                            "import",
                            format!(
                                "Detected Crystal Launcher 1.2.x data at {} but could not migrate automatically: {err}",
                                v1_dir.display()
                            ),
                        );
                    }
                }
            } else {
                #[cfg(windows)]
                if data_dir == LauncherConfig::default_data_dir()
                    && let Ok(local) = std::env::var("LOCALAPPDATA")
                {
                    let alpha_dir = PathBuf::from(local).join("Crystal Launcher V2");
                    if alpha_dir.join("crystal.toml").is_file()
                        && let Ok(alpha_cfg) = LauncherConfig::load_or_default(&alpha_dir)
                    {
                        config = alpha_cfg;
                        let _ = config.save(&data_dir);
                        if !data_dir.join("vault.bin").is_file()
                            && alpha_dir.join("vault.bin").is_file()
                            && let Ok(alpha_vault) = CredentialVault::load_or_default(&alpha_dir)
                        {
                            vault = alpha_vault;
                            let _ = vault.save(&data_dir);
                        }
                        logs.info(
                            "import",
                            format!(
                                "Carried over previous pre-release settings from {}",
                                alpha_dir.display()
                            ),
                        );
                    }
                }
            }
        }

        config.settings.language.activate();
        config.settings.start_with_windows = windows_desktop::starts_with_windows();
        let initial_prefix_hints: Vec<PathBuf> = config
            .settings
            .install_prefix_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .into_iter()
            .collect();
        let discovered = discover_environment_with_hints(&initial_prefix_hints);
        let mut added_on_boot = 0usize;
        if !discovered.installations.is_empty() {
            logs.info(
                "discovery",
                format!(
                    "Detected {} local FFXI installation(s) (Windower={}, Ashita={})",
                    discovered.installations.len(),
                    discovered.windower_hook_dll.is_some(),
                    discovered.ashita_dll.is_some()
                ),
            );
            for inst in &discovered.installations {
                if !config
                    .installations
                    .iter()
                    .any(|e| e.ffxi_dir.eq_ignore_ascii_case(&inst.ffxi_dir))
                {
                    let mut inst = inst.clone();
                    let base = if inst.id.trim().is_empty() { "retail" } else { inst.id.trim() };
                    inst.id = unique_install_id(base, &config.installations);
                    config.installations.insert(0, inst);
                    added_on_boot += 1;
                }
            }
        }
        let deduped_installs = deduplicate_installation_ids(&mut config.installations);
        let mut applied_v1_wrapper = false;
        if let Some(pref) = v1_preferred_wrapper {
            for inst in &mut config.installations {
                if !inst.patch_locked && inst.wrapper != pref {
                    inst.wrapper = pref;
                    applied_v1_wrapper = true;
                }
            }
        }
        let rebound_on_boot = rebind_placeholder_retail_accounts(&mut config, &logs);

        // Automatically heal any saved retail installation whose `pol_dir` does not contain `polcore.dll`
        let mut repaired_pol =
            added_on_boot > 0 || rebound_on_boot > 0 || applied_v1_wrapper || deduped_installs;
        for inst in &mut config.installations {
            if !inst.patch_locked
                && !has_polcore_dll(&inst.pol_dir)
                && let Some(real_pol) = probe_pol_dir(inst.region, Some(&inst.ffxi_dir))
            {
                logs.info(
                    "discovery",
                    format!(
                        "Resolved PlayOnlineViewer path for '{}' -> {}",
                        inst.name, real_pol
                    ),
                );
                inst.pol_dir = real_pol;
                repaired_pol = true;
            }
        }
        if repaired_pol && config_load_error.is_none() {
            let _ = config.save(&data_dir);
        }

        // On Windows, heal any earlier 1.3.0 `crystal.toml` that had Linux-only `DxvkD3d8`.
        #[cfg(target_os = "windows")]
        {
            let v1_dir = crystal_v1_data_dir_in(&data_dir).or_else(|| {
                (data_dir == LauncherConfig::default_data_dir())
                    .then(crystal_v1_data_dir)
                    .flatten()
            });
            let (healed, _) = heal_windows_legacy_dxvk_config(
                &mut config,
                &data_dir,
                &host_exe,
                v1_dir.as_deref(),
                &logs,
            );
            if healed && config_load_error.is_none() {
                let _ = config.save(&data_dir);
            }
        }

        let (supervisor, evt_rx) = Supervisor::new(host_exe, logs.clone());
        let supervisor = supervisor.with_data_dir(data_dir.clone());
        let (news_tx, news_rx) = mpsc::channel();
        let windower_profiles = discover_windower_profiles(
            config.settings.windower_path.as_deref(),
            discovered.windower_hook_dll.as_deref(),
        );
        let ashita_inis = discover_ashita_inis(
            config.settings.ashita_path.as_deref(),
            discovered.ashita_dll.as_deref(),
        );
        let pruned = prune_old_logs(&data_dir, 14);
        if pruned > 0 {
            logs.info(
                "logs",
                format!("Cleaned up {pruned} log archive(s) older than 14 days"),
            );
        }
        let linux_compositor = detect_linux_compositor();
        let monitors = discover_monitors();
        if let Some(comp) = linux_compositor {
            logs.info(
                "display",
                format!(
                    "Detected {} desktop ({} monitor(s))",
                    comp.label(),
                    monitors.len()
                ),
            );
        }
        let system_health = probe_system_health();
        let (update_tx, update_rx) = mpsc::channel();
        let (update_status_tx, update_status_rx) = mpsc::channel();
        let installer_region = config
            .installations
            .iter()
            .find(|i| !i.patch_locked)
            .map(|i| i.region)
            .unwrap_or(Region::Us);
        let installer_status = probe_local_installer(
            installer_region,
            config.settings.installer_dir.as_deref(),
            config.settings.install_prefix_dir.as_deref(),
        );
        let (install_tx, install_rx) = mpsc::channel();
        let (tool_install_tx, tool_install_rx) = mpsc::channel();
        let (social_tx, social_rx) = mpsc::channel();
        let backups = list_backups(&data_dir);
        let (hotkeys, hotkey_rx) =
            HotkeyManager::new(config.settings.global_hotkeys, &config.settings.hotkeys);
        let default_social_acc = config
            .accounts
            .iter()
            .find(|a| !a.target.is_private())
            .or_else(|| config.accounts.first())
            .map(|a| a.id.clone());

        let (market_tx, market_rx) = mpsc::channel();
        let (dg_job_tx, dg_job_rx) = mpsc::channel();
        let (xiris_job_tx, xiris_job_rx) = mpsc::channel();
        let (xiris_update_tx, xiris_update_rx) = mpsc::channel();
        let (hook_update_tx, hook_update_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (release_apply_tx, release_apply_rx) = mpsc::channel();
        let (prereq_tx, prereq_rx) = mpsc::channel();
        let (compositor_focus_tx, compositor_focus_rx) = mpsc::channel();
        let (discord_tx, discord_rx) = mpsc::channel();
        let discord_worker =
            DiscordRpcWorker::spawn(DEFAULT_DISCORD_APP_ID, discord_tx, logs.clone());
        let initial_discord_status = if config.settings.discord_rpc {
            DiscordStatus::Waiting
        } else {
            DiscordStatus::Disabled
        };
        release::clean_stale_apply_helpers(&release::updates_dir(&data_dir));
        if let Some(install_dir) = supervisor
            .host_exe()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            release::clean_stale_inuse_pol_files(install_dir);
        }
        let game_settings_backups = game_settings::list_backups(&data_dir);
        let lsb_state = private_launch::LsbEngineState::new(&data_dir);
        let hook_mgr = hook_manager_ops::HookManagerEngineState::new(&data_dir);
        let mut engine = Self {
            data_dir,
            config,
            vault,
            discovered,
            windower_profiles,
            ashita_inis,
            monitors,
            linux_compositor,
            system_health,
            game_compat: None,
            pol_portrait_dir: None,
            pol_portrait_sheets: Vec::new(),
            install_versions: HashMap::new(),
            install_update_status: HashMap::new(),
            update_status_tx,
            update_status_rx,
            pending_launch_after_update: HashMap::new(),
            pending_launch_after_check: HashMap::new(),
            used_totp_codes: HashMap::new(),
            deferred_totp_launches: Vec::new(),
            pending_otp_resends: Vec::new(),
            pending_deferred_sqex_auth: Vec::new(),
            pending_presigns: Vec::new(),
            last_otp_countdown_tick: Instant::now(),
            #[cfg(test)]
            test_clock_unix_ms: None,
            pending_wayland_arranges: Vec::new(),
            last_compositor_focus_poll: Instant::now(),
            compositor_focus_req_tx: None,
            compositor_focus_tx,
            compositor_focus_rx,
            compositor_focus_in_flight: false,
            compositor_focus_force_pending: false,
            last_external_window_poll: Instant::now(),
            update_job: None,
            last_update_result: None,
            update_tx,
            update_rx,
            update_cancel: Arc::new(AtomicBool::new(false)),
            installer_region,
            installer_status,
            install_job: None,
            install_tx,
            install_rx,
            install_cancel: Arc::new(AtomicBool::new(false)),
            tool_install_job: None,
            tool_install_tx,
            tool_install_rx,
            tool_install_cancel: Arc::new(AtomicBool::new(false)),
            backups,
            game_settings_backups,
            config_load_error,
            layout_undo_saved: Vec::new(),
            market_search_gen: 0,
            market_searching: false,
            market_search: None,
            market_tx,
            market_rx,
            dg_job: None,
            dg_job_tx,
            dg_job_rx,
            xiris_job: None,
            xiris_job_tx,
            xiris_job_rx,
            xiris_update: XIrisUpdateState::Idle,
            xiris_update_tx,
            xiris_update_rx,
            windower_update: HookUpdateState::NotInstalled,
            ashita_update: HookUpdateState::NotInstalled,
            pending_windower_plan: None,
            pending_ashita_plan: None,
            pending_hook_update_launches: Vec::new(),
            hook_update_tx,
            hook_update_rx,
            windower_update_cancel: Arc::new(AtomicBool::new(false)),
            ashita_update_cancel: Arc::new(AtomicBool::new(false)),
            release_update: ReleaseUpdateState::Idle,
            release_tx,
            release_rx,
            release_apply_tx,
            release_apply_rx,
            restart_requested: false,
            prereq_job: None,
            prereq_tx,
            prereq_rx,
            prereq_cancel: Arc::new(AtomicBool::new(false)),
            discord_status: initial_discord_status,
            discord_worker,
            discord_rx,
            discord_session_start_unix: None,
            maintenance_detected_until: None,
            pending_crash_relaunches: HashMap::new(),
            last_crash_countdown_tick: Instant::now(),
            crashed: Vec::new(),
            selected_account: 0,
            last_focused_running: 0,
            sessions: HashMap::new(),
            social_state: PolSocialState::SignedOut,
            social_account_id: default_social_acc,
            social_store: PolSocialStore::default(),
            social_tx,
            social_rx,
            news: fallback_news(),
            news_filter: NewsFilter::All,
            news_is_live: false,
            news_loading: false,
            news_tx,
            news_rx,
            hotkeys,
            hotkey_rx,
            logs,
            supervisor,
            evt_rx,
            cached_windower_exe_available: false,
            cached_windower_linux_deps_ready: false,
            cached_dgvoodoo_installed: false,
            cached_xiris_installed: false,
            cached_xiris_version: None,
            cached_manual_xiris_dir: None,
            cached_xiris_addons: XIrisAddonStatus::default(),
            cached_reshade_preset_staged: false,
            cached_playonline_import_detected: false,
            cached_forest_detected: false,
            cached_install_exists: HashMap::new(),
            cached_install_has_patch_ver: HashMap::new(),
            cached_windower_profile_displays: Vec::new(),
            cached_dgvoodoo_forced_resolution: None,
            last_hotkey_tracked_games: Vec::new(),
            pending_layout_save_due: None,
            lsb_state,
            hook_mgr,
        };
        engine.drain_hotkey_errors();
        engine.refresh_install_metadata();
        engine.refresh_fs_probe_cache();
        engine.reattach_live_sessions();
        engine.sync_hotkey_tracked_games();
        engine.spawn_news_fetch();
        if engine.config.settings.warm_standby {
            engine.spawn_startup_prefetch_all();
            // Start zero-network Warm Standby parking immediately on startup instead of waiting
            // for the retail update probe; parked hosts are only cancelled if an update is found.
            for inst_id in engine.ready_retail_install_ids() {
                engine.maybe_park_warm_standby_for_install(&inst_id);
            }
        }
        engine.spawn_retail_update_checks();
        engine.maybe_auto_install_dgvoodoo();
        #[cfg(not(test))]
        if engine.config.settings.auto_check_updates {
            engine.dispatch(EngineAction::CheckLauncherUpdate);
            if engine.cached_xiris_installed {
                engine.dispatch(EngineAction::CheckXIrisUpdate);
            }
        }
        #[cfg(not(test))]
        if (engine.config.settings.auto_check_updates || engine.config.settings.auto_update_hooks)
            && (engine.resolved_windower_update_dir().is_some()
                || engine.resolved_hook_dir(HookLayer::Ashita4).is_some())
        {
            engine.dispatch(EngineAction::CheckHookUpdates);
        }
        #[cfg(not(test))]
        if !engine.hook_mgr.tracked_github.is_empty()
            && (engine.config.settings.auto_check_updates
                || engine.config.settings.auto_update_hooks
                || engine.config.settings.auto_update_github_addons)
        {
            engine.check_github_addon_updates_action(true);
        }
        #[cfg(not(test))]
        if engine.config.settings.discord_rpc {
            engine.sync_discord_presence();
        }
        engine
    }

    /// True after a signed self-update helper has been spawned and the launcher should exit
    /// so the helper can swap files and relaunch without touching running FFXI processes.
    pub fn restart_requested(&self) -> bool {
        self.restart_requested
    }

    /// True while global controller hotkeys are enabled and at least one controller chord is bound.
    pub fn has_active_pad_hotkeys(&self) -> bool {
        self.hotkeys.has_active_pad_watcher()
    }

    /// Zero-allocation count of currently live game sessions (matches `AppSnapshot::running_count`).
    pub fn running_count(&self) -> usize {
        self.config
            .accounts
            .iter()
            .filter(|acc| {
                self.sessions
                    .get(&acc.id)
                    .is_some_and(LiveSession::is_live_game)
            })
            .count()
    }

    /// Zero-allocation check for whether any account session is currently `AccountLamp::Working`.
    pub fn any_working(&self) -> bool {
        self.lsb_state.is_op_busy()
            || self.config.accounts.iter().any(|acc| {
                self.sessions
                    .get(&acc.id)
                    .is_some_and(|s| s.lamp == AccountLamp::Working)
            })
    }

    /// Zero-allocation check for whether controller UI navigation is enabled.
    pub fn controller_navigation_enabled(&self) -> bool {
        self.config.settings.controller_navigation
    }

    pub(super) fn save_config(&mut self) {
        self.pending_layout_save_due = None;
        if let Some(ref err) = self.config_load_error {
            self.logs.warn(
                "config",
                format!("Skipping crystal.toml write because startup load failed: {err}"),
            );
            return;
        }
        if let Err(err) = self.config.save(&self.data_dir) {
            self.logs
                .error("config", format!("Failed to save crystal.toml: {err}"));
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if self.pending_layout_save_due.take().is_some() {
            self.save_config();
        }
        self.shutdown_idle_hosts();
        self.logs.flush();
    }
}

