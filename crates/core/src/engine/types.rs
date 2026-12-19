use crate::backups::BackupRecord;
use crate::config::{AccountGroup, AccountProfile, AppSettings, Installation};
use crate::discord::DiscordStatus;
use crate::discovery::{GameCompatReport, LinuxCompositor, MonitorInfo, SystemHealth};
use crate::game_settings::GameSettingsBackup;
use crate::graphics::{DgVoodooProgress, XIrisAddonStatus, XIrisUpdateState};
use crate::hook_manager::{
    HookItemKind, HookManagerInventory, HookManagerTool, WindowerProfileSummary,
};
use crate::hotkeys::{BindingStatus, HotkeyAction, KeyBinding, PadBinding};
use crate::installer::{InstallJobProgress, LocalInstallerStatus, ToolInstallProgress};
use crate::locale::UiLanguage;
use crate::logging::LogEntry;
use crate::market::MarketSearchResult;
use crate::news::NewsItem;
use crate::pol::{MailFolder, PolSocialStore, PresenceMode, SocialSnapshot};
use crate::prereqs::{PrereqComponent, PrereqJobProgress};
use crate::release::ReleaseUpdateState;
use crate::sky::VanaClock;
use crate::tool_updates::{AshitaUpdatePlan, HookUpdateState, WindowerUpdatePlan};
use crate::updater::{InstallUpdateStatus, UpdateJobProgress};
use crate::vault::AccountCredentials;
use crystal_ipc::{
    AnisoMode, AssetPoolSize, EcoMode, EcoPolicy, GraphicsWrapper, HookLayer, NativeFpsMode,
    Region, ServerTarget, Telemetry,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Instant;

/// High-level lamp state for any UI skin to render without knowing internal host details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountLamp {
    Off,
    Ready,
    SignedIn,
    Working,
    Game,
    Code,
    Error,
}

/// Built-in controller presets replacing `FFXiPadConfig.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadPreset {
    XInputDefault,
    SteamDeck,
    Disabled,
}

impl PadPreset {
    pub const fn label(self) -> &'static str {
        match self {
            Self::XInputDefault => "Xbox / XInput",
            Self::SteamDeck => "Steam Deck",
            Self::Disabled => "Disabled",
        }
    }

    pub const fn pad_mode_string(self) -> &'static str {
        match self {
            Self::XInputDefault => "1,1,1,1,0,1",
            Self::SteamDeck => "1,0,1,1,0,1",
            Self::Disabled => "0,0,0,0,0,0",
        }
    }

    pub const fn default_padsin(self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::XInputDefault | Self::SteamDeck => {
                Some(crate::gamepad::FFXI_XINPUT_DEFAULT_PADSIN_STR)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewsFilter {
    All,
    Updates,
    Events,
    Maintenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountSelectionFilter {
    All,
    None,
    Invert,
    InGame,
    Ready,
    SignedIn,
    NotSignedIn,
}

/// Scope for bulk Copy / Apply-to-All settings operations across accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopySettingsScope {
    Graphics,
    Sound,
    Controller,
    All,
}

/// Cached per-account diagnostics flagging external or cross-setting overrides (zero disk I/O in `snapshot()`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccountOverrideDiagnostics {
    pub windower_overrides_res: Option<(u32, u32, String)>,
    pub windower_overrides_mode: Option<(String, String)>,
    pub windower_controls_menu_scale: Option<(f32, String)>,
    pub dgvoodoo_forced_resolution: Option<String>,
    pub saved_window_size_override: Option<(u32, u32)>,
    pub xiris_bypasses_crystal_gfx: bool,
    pub native_fps_clamps_fg_cap: bool,
    pub global_mute_forces_bg_mute: bool,
    pub custom_graphics_override_count: usize,
    pub custom_sound_override_count: usize,
    pub overridden_dword_keys: Vec<String>,
}

/// Latest LandSandBoat private-server account or trust operation status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsbOpStatus {
    pub account_id: String,
    pub busy: bool,
    pub ok: bool,
    pub message: String,
}

/// Waiting crash-recovery entry displayed in `Features -> Crash recovery` and above the Play bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashedAccountView {
    pub account_id: String,
    pub display_name: String,
    pub reason: String,
    /// Countdown in seconds until automatic relaunch fires (when scheduled and not cancelled).
    pub relaunch_in_secs: Option<u64>,
}

/// Active Retail FFXI worlds paired with their FFXIAH server ID (`sid`).
pub const FFXIAH_SERVERS: &[(&str, u16)] = &[
    ("Asura", 28), ("Bahamut", 1), ("Bismarck", 25), ("Carbuncle", 6),
    ("Cerberus", 23), ("Fenrir", 7), ("Lakshmi", 27), ("Leviathan", 11),
    ("Odin", 12), ("Phoenix", 5), ("Quetzalcoatl", 16), ("Ragnarok", 20),
    ("Shiva", 2), ("Siren", 17), ("Sylph", 8), ("Valefor", 19),
];

/// Return the FFXIAH `sid` for a world name (defaults to Asura = 28).
pub fn ffxiah_server_id(world: &str) -> u16 {
    FFXIAH_SERVERS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(world.trim()))
        .map(|&(_, sid)| sid)
        .unwrap_or(28)
}

/// Actions dispatched from a UI or CLI frontend into the engine.
#[derive(Debug, Clone)]
pub enum EngineAction {
    ToggleTheme,
    TogglePrivacy,
    ToggleDiscordRpc,
    ToggleGlobalHotkeys,
    ToggleShowLookbar,
    ToggleCloseGamesInstantly,
    ToggleWarmStandby,
    TogglePreSignIn,
    ClearPreSignInOverrides,
    ToggleKeepSignedIn,
    ToggleOfferRelaunch,
    ToggleAutoRelaunchCrashes,
    ToggleMuteBgBoxes,
    SetEcoPolicy(EcoPolicy),
    SetAssetPool(AssetPoolSize),
    SetAccountAssetPool {
        idx: usize,
        pool: Option<AssetPoolSize>,
    },
    SetNativeFps(NativeFpsMode),
    SetAnisoMode(AnisoMode),
    ToggleUltrawideAspect,
    ToggleZeroDspMute,
    ToggleCrashMinidumps,
    ReconnectController,
    ToggleRecordPlaytime,
    ToggleRememberWindows,
    ToggleRestoreWindowsOnLaunch,
    ToggleRestoreWindowSize,
    ToggleBackupBeforeUpdate,
    CycleBackupKeepCount,
    SetLayoutPreset(String),
    SetLayoutMonitor(Option<usize>),
    ApplyLayoutNow,
    ForgetAccountWindow(usize),
    ResetAllWindowLayouts,
    SetAccountWindowRect {
        idx: usize,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        resize_live: bool,
    },
    NudgeAccountWindow {
        idx: usize,
        dx: i32,
        dy: i32,
    },
    SetKeyBinding {
        action: HotkeyAction,
        binding: Option<KeyBinding>,
    },
    SetPadBinding {
        action: HotkeyAction,
        binding: Option<PadBinding>,
    },
    SetPadSwapBindings {
        next: Option<PadBinding>,
        prev: Option<PadBinding>,
    },
    CycleAhServer,
    SetAhServer(String),
    SetNewsFilter(NewsFilter),
    RefreshNews,
    DiscoverInstalls,
    RecheckSystemHealth,
    InstallPrereq(PrereqComponent),
    CancelPrereqJob,
    OpenWindowsFeatures,
    ImportFromPlayOnline {
        path: Option<PathBuf>,
        region: Option<Region>,
    },
    ImportFromForest,
    SelectAccount(usize),
    StepSelectedAccount(isize),
    ToggleAccountPick(usize),
    TogglePickAll,
    SelectAccountsFilter(AccountSelectionFilter),
    SelectAccountsFilterAdd(AccountSelectionFilter),
    SetAccountCheckedRange { from: usize, to: usize, checked: bool },
    SaveAccountGroup(String),
    RenameAccountGroup { group_id: String, new_name: String },
    ApplyAccountGroup(String),
    ApplyAccountGroupAdd(String),
    LaunchAccountGroup(String),
    DeleteAccountGroup(String),
    CycleAccountEco(usize),
    SetAccountEco { idx: usize, mode: EcoMode },
    SetAccountEcoFps { idx: usize, target_fps: u8 },
    ToggleAccountMuteBg(usize),
    UpdateAccountHook { idx: usize, hook: HookLayer },
    SetAccountWindowerProfile { idx: usize, profile: Option<String> },
    SetAccountWindowerPath { idx: usize, path_index: Option<usize> },
    SetAccountAshitaIni { idx: usize, ini: Option<String> },
    UpdateAccountIdentity {
        idx: usize,
        name: String,
        pol_id: String,
        install_id: String,
        target: ServerTarget,
    },
    SaveAccountCredentials {
        idx: usize,
        creds: AccountCredentials,
    },
    ClearAccountCredentials(usize),
    SetAccountAutoLogin { idx: usize, slot: Option<u8> },
    SetAccountPreSignIn { idx: usize, mode: Option<bool> },
    ToggleAccountIdleGuard(usize),
    ToggleAccountPadBlock(usize),
    SetAccountResolution { idx: usize, width: u32, height: u32 },
    SetAccountMenuResolution { idx: usize, size: Option<(u32, u32)> },
    ResetAccountGraphicsDefaults(usize),
    ResetAccountSoundDefaults(usize),
    SetAccountPortrait { idx: usize, portrait: Option<String> },
    SetAccountWindowMode { idx: usize, mode: u32 },
    SetAccountDword { idx: usize, key: String, value: u32 },
    SetGlobalDword { key: String, value: u32 },
    SetGlobalDwords(Vec<(String, u32)>),
    ResetGlobalGraphicsDefaults,
    ResetGlobalSoundDefaults,
    ClearAccountDwordOverride { idx: usize, keys: Vec<String> },
    ApplyAccountSettingsToAll { source_idx: usize, scope: CopySettingsScope },
    CopyAccountSettingsFrom { target_idx: usize, source_idx: usize, scope: CopySettingsScope },
    ApplyEcoToAll(EcoMode),
    SetLowVaCompat(bool),
    SetHotkeyCaptureSuspended(bool),
    SyncCrystalDisplayToWindowerProfile { account_idx: usize },
    SetInstallWrapper { install_id: String, wrapper: GraphicsWrapper },
    SetCustomGameDir(PathBuf),
    SetInstallProtonPath { install_id: String, path: Option<String> },
    ToggleAccountSound(usize),
    ApplyPadPreset { idx: usize, preset: PadPreset },
    TogglePadModeBit { idx: usize, bit: usize },
    SetAccountPadButton { idx: usize, slot: usize, code: i32 },
    SwapAccountPadConfirmCancel(usize),
    ResetAccountPadBindings(usize),
    MoveAccount { from: usize, to: usize },
    RemoveAccount(usize),
    CyclePickedHook,
    LaunchPicked,
    LaunchAll,
    LaunchOne(usize),
    PreSignInOne(usize),
    SignOutOne(usize),
    SignOutAllSignedIn,
    ShutdownOne(usize),
    SubmitOtp { idx: usize, code: String },
    FocusAccount(usize),
    AutoTileRunning,
    ShutdownPicked,
    ShutdownRunning,
    RelaunchCrashed(String),
    CancelScheduledRelaunch(String),
    DismissCrash(String),
    CreateBackupNow,
    RestoreBackup(String),
    AddAccount(Box<AccountProfile>),
    AddStarterRetailAccount,
    VerifyInstall(String),
    CheckRetailUpdates,
    UpdateInstall {
        install_id: String,
        launch_after: Vec<usize>,
    },
    CancelUpdateJob,
    SyncPlatformDisplays(Vec<MonitorInfo>),
    RefreshMonitors,
    SetInstallerRegion(Region),
    SetInstallerDir(Option<String>),
    SetInstallPrefixDir(Option<String>),
    StartDownloadOfficialInstaller,
    StartExtractOfficialInstaller,
    StartRunOfficialSetup,
    CancelInstallJob,
    InstallWindower4,
    InstallWindowerLinuxDeps,
    RunWindowerSetup,
    InstallAshitaV4,
    CancelToolInstall,
    ExportLogs,
    OpenLogsFolder,
    SocialSelectAccount(String),
    SocialSignIn {
        account_id: String,
        otp: Option<String>,
    },
    SocialSignOut,
    SocialRefresh,
    SocialSetPresence(PresenceMode),
    SocialToggleApplyGroups,
    SocialCycleAutoAway,
    SocialAddFriend(String),
    SocialRemoveFriend(String),
    SocialBlockFriend(String),
    SocialUnblock(String),
    SocialSendMessage {
        peer_handle: String,
        subject: String,
        body: String,
    },
    SocialMarkThreadRead(String),
    SocialMarkMailRead(String),
    SocialSetMailFolder {
        mail_id: String,
        folder: MailFolder,
    },
    SocialDeleteMail(String),
    SetLanguage(UiLanguage),
    ToggleCloseToTray,
    ToggleStartWithWindows,
    ToggleLaunchCompanions,
    ToggleControllerNavigation,
    AddCompanionProgram(PathBuf),
    RemoveCompanionProgram(PathBuf),
    ToggleCompanionProgram(PathBuf),
    SaveCompanionArguments {
        path: PathBuf,
        arguments: String,
    },
    RestorePreviousLayout,
    UnlockVault,
    SaveGameSettingsBackup(usize),
    RestoreGameSettingsBackup {
        account_idx: usize,
        backup_id: String,
    },
    InstallDgVoodoo,
    OpenDgVoodooCpl,
    RemoveDgVoodoo,
    OpenDgVoodooFolder,
    SetDgVoodooConfig(Option<PathBuf>),
    CheckXIrisUpdate,
    InstallXIris,
    ImportManualXIris(Option<PathBuf>),
    RemoveXIris,
    OpenXIrisFolder,
    InstallXIrisAddons,
    SetReShadePreset(PathBuf),
    ToggleReShade,
    SetWindowerPath(Option<String>),
    AddWindowerPath(String),
    RemoveWindowerPath(usize),
    SetAshitaPath(Option<String>),
    RepairInstall(String),
    LookupMarketQuote {
        query: String,
        stack: bool,
    },
    CheckLauncherUpdate,
    DownloadLauncherUpdate,
    ApplyLauncherUpdate,
    SetAutoCheckUpdates(bool),
    SetAutoInstallUpdates(bool),
    ToggleAutoUpdateHooks,
    CheckHookUpdates,
    UpdateWindowerNow,
    UpdateAshitaNow,
    CancelWindowerUpdate,
    CancelAshitaUpdate,
    OpenUpdatesFolder,
    CreateLsbAccount { account_id: String, username: String, password: String },
    ChangeLsbPassword {
        account_id: String,
        username: String,
        current_password: String,
        new_password: String,
    },
    ResetLsbServerTrust { account_id: String },
    RefreshHookManager { fetch_catalog: bool },
    ToggleWindowerAutoload { kind: HookItemKind, name: String, enable: bool },
    InstallWindowerItem { kind: HookItemKind, name: String },
    UninstallWindowerItem { kind: HookItemKind, name: String },
    SaveWindowerProfile {
        profile: WindowerProfileSummary,
        rename_from: Option<String>,
    },
    DeleteWindowerProfile { name: String },
    SelectAshitaBootIni { ini_name: String },
    ToggleAshitaItem { kind: HookItemKind, name: String, enable: bool },
    OpenHookItemDataFolder { tool: HookManagerTool, kind: HookItemKind, name: String },
    OpenHookToolFolder(HookManagerTool),
    InspectGithubAddonRepo { url: String },
    ClearGithubInspect,
    InstallGithubAddon {
        owner: String,
        repo: String,
        branch: String,
        commit_sha: String,
        subpath: String,
        tool: HookManagerTool,
        kind: HookItemKind,
        name: String,
    },
    CheckGithubAddonUpdates,
    UpdateGithubAddon {
        tool: HookManagerTool,
        kind: HookItemKind,
        name: String,
        approved_sha: Option<String>,
    },
    UpdateAllGithubAddons,
    UninstallAshitaItem { kind: HookItemKind, name: String },
    ToggleAutoUpdateGithubAddons,
    ReorderHookItem { tool: HookManagerTool, kind: HookItemKind, name: String, move_up: bool },
    CleanWindowerInitDuplicates,
    OpenWindowerInitScript,
    SetWindowerPreferInitTxt(bool),
}

/// Read-only account view model consumed by any UI layer.
#[derive(Debug, Clone)]
pub struct AccountView {
    pub index: usize,
    pub id: String,
    pub display_name: String,
    pub raw_name: String,
    pub pol_id: String,
    pub checked: bool,
    pub selected: bool,
    pub is_private: bool,
    pub server_label: String,
    pub target: ServerTarget,
    pub install_id: String,
    pub hook: HookLayer,
    pub windower_profile: Option<String>,
    pub windower_path: Option<String>,
    pub windower_path_index: Option<usize>,
    pub ashita_ini: Option<String>,
    pub portrait: Option<String>,
    pub eco: EcoMode,
    pub asset_pool: Option<AssetPoolSize>,
    pub effective_asset_pool: AssetPoolSize,
    pub mute_in_background: bool,
    pub auto_login_slot: Option<u8>,
    pub pre_sign_in: Option<bool>,
    pub effective_pre_sign_in: bool,
    pub prevent_idle_priority: bool,
    pub block_unfocused_pad: bool,
    pub resolution: (u32, u32),
    pub window_mode: u32,
    pub window_pos: Option<(i32, i32)>,
    pub window_size: Option<(u32, u32)>,
    pub sound_enabled: bool,
    pub virtual_dwords: BTreeMap<String, u32>,
    pub effective_dwords: BTreeMap<String, u32>,
    pub overrides: AccountOverrideDiagnostics,
    pub pad_flags: [bool; 6],
    pub padsin: [i32; 32],
    pub playtime_secs: u64,
    pub sessions_count: u32,
    pub last_played: Option<String>,
    pub session_elapsed_label: Option<String>,
    pub session_started_clock: Option<String>,
    pub has_saved_credentials: bool,
    pub has_totp: bool,
    pub lsb_cert_fingerprint: Option<String>,
    pub lamp: AccountLamp,
    pub status_text: String,
    pub shutting_down: bool,
    pub pre_signing_in: bool,
    pub needs_otp: bool,
    pub telemetry: Telemetry,
}

/// Summary of the most recent completed Retail Verify / Update / Repair job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastUpdateResult {
    pub install_name: String,
    pub succeeded: bool,
    pub summary: String,
    pub files_checked: usize,
    pub missing_count: usize,
    pub mismatch_count: usize,
    pub completed_at: String,
}

/// Read-only snapshot of the entire launcher state — UIs are pure functions of `AppSnapshot`.
#[derive(Debug, Clone)]
pub struct AppSnapshot {
    pub settings: AppSettings,
    pub default_ffxi_dwords: BTreeMap<String, u32>,
    pub low_va_compat: bool,
    pub windower_prefer_init_txt: bool,
    pub clock: VanaClock,
    pub accounts: Vec<AccountView>,
    pub groups: Vec<AccountGroup>,
    pub installations: Vec<Installation>,
    pub selected_account: usize,
    pub picked_count: usize,
    pub picked_running_count: usize,
    pub running_count: usize,
    pub signing_in_count: usize,
    pub signed_in_count: usize,
    pub all_picked_running: bool,
    pub zero_gpu_count: usize,
    pub picked_names: String,
    pub picked_hook_label: &'static str,
    pub social: SocialSnapshot,
    pub news: Vec<NewsItem>,
    pub news_filter: NewsFilter,
    pub news_is_live: bool,
    pub news_loading: bool,
    pub windower_detected: bool,
    pub windower_exe_available: bool,
    pub windower_linux_deps_ready: bool,
    pub windower_resolved_path: Option<String>,
    pub windower_update: HookUpdateState,
    pub ashita_detected: bool,
    pub ashita_resolved_path: Option<String>,
    pub ashita_update: HookUpdateState,
    pub windower_profiles: Vec<String>,
    pub ashita_inis: Vec<String>,
    pub monitors: Vec<MonitorInfo>,
    pub linux_compositor: Option<LinuxCompositor>,
    pub system_health: SystemHealth,
    pub game_compat: Option<GameCompatReport>,
    pub pol_portrait_dir: Option<PathBuf>,
    pub pol_portrait_sheets: Vec<String>,
    pub hotkey_statuses: HashMap<HotkeyAction, BindingStatus>,
    pub install_versions: HashMap<String, (Option<String>, Option<String>)>,
    pub install_update_status: HashMap<String, InstallUpdateStatus>,
    pub picked_needs_update: bool,
    pub update_job: Option<UpdateJobProgress>,
    pub last_update_result: Option<LastUpdateResult>,
    pub installer_region: Region,
    pub installer_status: LocalInstallerStatus,
    pub install_job: Option<InstallJobProgress>,
    pub tool_install_job: Option<ToolInstallProgress>,
    pub crashed: Vec<CrashedAccountView>,
    pub backups: Vec<BackupRecord>,
    pub game_settings_backups: Vec<GameSettingsBackup>,
    pub vault_error: Option<String>,
    pub can_undo_layout: bool,
    pub dgvoodoo_installed: bool,
    pub dg_job: Option<DgVoodooProgress>,
    pub xiris_installed: bool,
    pub xiris_version: Option<String>,
    pub manual_xiris_dir: Option<String>,
    pub xiris_job: Option<DgVoodooProgress>,
    pub xiris_update: XIrisUpdateState,
    pub xiris_addons: XIrisAddonStatus,
    pub reshade_preset_staged: bool,
    pub discord_status: DiscordStatus,
    pub market_searching: bool,
    pub market_search: Option<Result<MarketSearchResult, String>>,
    pub release_update: ReleaseUpdateState,
    pub prereq_job: Option<PrereqJobProgress>,
    pub playonline_import_detected: bool,
    pub forest_detected: bool,
    pub lsb_op_status: Option<LsbOpStatus>,
    pub hook_manager: HookManagerInventory,
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PendingPresign {
    pub(super) idx: usize,
    pub(super) due: Instant,
    pub(super) auto_presign: bool,
    pub(super) anchor_wait_started: Option<Instant>,
}

#[derive(Debug, Clone)]
pub(super) struct LiveSession {
    pub(super) lamp: AccountLamp,
    pub(super) status_text: String,
    pub(super) needs_otp: bool,
    pub(super) parked: bool,
    pub(super) signed_in: bool,
    pub(super) pre_signing_in: bool,
    pub(super) pending_start_after_signin: bool,
    pub(super) bootstrapped_with_ashita: bool,
    pub(super) attached_hook: Option<(HookLayer, Option<String>)>,
    pub(super) host_wrapper: GraphicsWrapper,
    pub(super) host_low_va_compat: bool,
    pub(super) telemetry: Telemetry,
    pub(super) started_at: Option<Instant>,
    pub(super) started_unix: Option<u64>,
    pub(super) started_clock: Option<String>,
    pub(super) launch_started_at: Option<Instant>,
    pub(super) launch_mode_tag: &'static str,
    pub(super) logged_d3d_milestone: bool,
    pub(super) shutdown_requested: bool,
    pub(super) auto_relaunch_times: Vec<Instant>,
    pub(super) consecutive_auth_failures: u8,
    pub(super) disconnect_backoff_streak: u8,
    pub(super) pending_window_rect: Option<(i32, i32, u32, u32)>,
    pub(super) last_wayland_remember_poll: Option<Instant>,
    pub(super) reattach_port: Option<u16>,
    pub(super) reattach_token: Option<String>,
    pub(super) host_pid: u32,
    pub(super) host_start_time: u64,
    pub(super) reattached: bool,
    pub(super) supports_eco_policy: bool,
    pub(super) external_live: bool,
    pub(super) last_pushed_focus: Option<Option<bool>>,
    pub(super) deferred_sqex_otp_bucket_key: Option<String>,
    pub(super) waiting_sqex_auth: bool,
    pub(super) totp_auth_in_flight: bool,
}

impl LiveSession {
    pub(super) fn is_live_game(&self) -> bool {
        self.lamp == AccountLamp::Game
            || (self.lamp == AccountLamp::Working && !self.pre_signing_in)
    }

    pub(super) fn is_wrapper_missing_error(&self) -> bool {
        self.lamp == AccountLamp::Error
            && self.status_text.starts_with("Install ")
            && self.status_text.ends_with(" in Settings -> Graphics")
    }

    pub(super) fn reset_to_ready(&mut self) {
        *self = Self {
            launch_mode_tag: self.launch_mode_tag,
            shutdown_requested: self.shutdown_requested,
            auto_relaunch_times: std::mem::take(&mut self.auto_relaunch_times),
            consecutive_auth_failures: self.consecutive_auth_failures,
            disconnect_backoff_streak: self.disconnect_backoff_streak,
            ..Self::default()
        };
    }
}

impl Default for LiveSession {
    fn default() -> Self {
        Self {
            lamp: AccountLamp::Ready,
            status_text: "Ready".into(),
            needs_otp: false,
            parked: false,
            signed_in: false,
            pre_signing_in: false,
            pending_start_after_signin: false,
            bootstrapped_with_ashita: false,
            attached_hook: None,
            host_wrapper: GraphicsWrapper::Native,
            host_low_va_compat: false,
            telemetry: Telemetry::default(),
            started_at: None,
            started_unix: None,
            started_clock: None,
            launch_started_at: None,
            launch_mode_tag: "cold",
            logged_d3d_milestone: false,
            shutdown_requested: false,
            auto_relaunch_times: Vec::new(),
            consecutive_auth_failures: 0,
            disconnect_backoff_streak: 0,
            pending_window_rect: None,
            last_wayland_remember_poll: None,
            reattach_port: None,
            reattach_token: None,
            host_pid: 0,
            host_start_time: 0,
            reattached: false,
            supports_eco_policy: true,
            external_live: false,
            last_pushed_focus: None,
            deferred_sqex_otp_bucket_key: None,
            waiting_sqex_auth: false,
            totp_auth_in_flight: false,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct LiveSessionRecord {
    pub(super) account_id: String,
    pub(super) reattach_port: u16,
    #[serde(default)]
    pub(super) token_hex: String,
    #[serde(default)]
    pub(super) reattach_token: Option<String>,
    #[serde(default)]
    pub(super) pid: u32,
    #[serde(default)]
    pub(super) start_time: u64,
    #[serde(default)]
    pub(super) bootstrapped_with_ashita: bool,
    #[serde(default)]
    pub(super) attached_hook: Option<(HookLayer, Option<String>)>,
    #[serde(default)]
    pub(super) host_wrapper: GraphicsWrapper,
    #[serde(default)]
    pub(super) host_low_va_compat: bool,
    #[serde(default)]
    pub(super) started_clock: Option<String>,
    #[serde(default)]
    pub(super) signed_in: bool,
}

pub(super) enum SocialWorkerResult {
    Connected {
        account_id: String,
        pol_id: String,
        endpoint_note: String,
        updated_at: String,
        store: PolSocialStore,
    },
    Failed {
        account_id: String,
        message: String,
    },
}

pub(super) enum HookUpdateMsg {
    WindowerChecked(Result<WindowerUpdatePlan, String>),
    AshitaChecked(Result<AshitaUpdatePlan, String>),
    Progress {
        hook: HookLayer,
        percent: u8,
        step: String,
    },
    WindowerDone {
        result: Result<String, String>,
        version_label: String,
        windower_dir: PathBuf,
    },
    AshitaDone {
        result: Result<PathBuf, String>,
        version_label: String,
    },
}

pub(super) fn scrub_hook_update_state(
    state: &HookUpdateState,
    scrub: &impl Fn(&str) -> String,
    masked: bool,
) -> HookUpdateState {
    if !masked && !crate::locale::is_japanese() {
        return state.clone();
    }
    match state {
        HookUpdateState::NotInstalled => HookUpdateState::NotInstalled,
        HookUpdateState::Checking => HookUpdateState::Checking,
        HookUpdateState::UpToDate { version_label } => HookUpdateState::UpToDate {
            version_label: scrub(version_label),
        },
        HookUpdateState::Available { summary, badge } => HookUpdateState::Available {
            summary: scrub(summary),
            badge: scrub(badge),
        },
        HookUpdateState::Updating { percent, step } => HookUpdateState::Updating {
            percent: *percent,
            step: crate::locale::status::translate_job_step(&scrub(step)),
        },
        HookUpdateState::Error(err) => HookUpdateState::Error(scrub(err)),
    }
}

pub(super) type SavedWindowRect = (String, Option<(i32, i32)>, Option<(u32, u32)>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrelaunchUpdateGate {
    Ready,
    WaitForInFlightCheck,
    StartCheckAndWait,
    NeedsUpdate,
}

#[derive(Debug, Clone)]
pub(super) struct DeferredTotpLaunch {
    pub(super) account_id: String,
    pub(super) due: Instant,
    pub(super) start_game: bool,
    pub(super) auto_presign: bool,
}

#[derive(Debug, Clone)]
pub(super) struct UsedTotpWindow {
    pub(super) window_step: u64,
    pub(super) code: String,
    pub(super) claimed_at: Instant,
    pub(super) account_id: String,
}

pub(super) enum TotpClaim {
    Ready(String),
    WaitNextWindow { wait_ms: u64 },
    Unavailable,
}

pub(super) struct WindowRectRequest {
    pub(super) idx: usize,
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) apply_size: bool,
    pub(super) fullscreen_preset: bool,
    pub(super) retry_for_map: bool,
}

pub(super) struct ToolJobSpec<'a> {
    pub(super) tool_name: &'static str,
    pub(super) thread_name: &'a str,
    pub(super) initial_pct: u8,
    pub(super) initial_step: &'a str,
    pub(super) initial_detail: String,
    pub(super) log_msg: String,
    pub(super) cancelled_step: &'static str,
    pub(super) err_step: &'static str,
}
