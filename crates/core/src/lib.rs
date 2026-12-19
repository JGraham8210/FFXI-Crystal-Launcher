pub mod backups;
pub mod companion;
pub mod config;
pub mod discord;
pub mod discovery;
pub mod engine;
pub mod game_settings;
pub mod gamepad;
pub mod graphics;
pub mod hook_manager;
pub mod hotkeys;
pub(crate) mod hotkeys_ll_matcher;
pub mod hotkeys_win;
pub(crate) mod hotkeys_win_focus;
pub(crate) mod http;
pub mod import;
pub mod installer;
pub mod locale;
pub mod logging;
pub mod lsb;
pub mod lsb_json;
pub mod lsb_proxy;
pub mod lsb_tls;
pub mod market;
pub mod news;
pub mod pol;
pub mod pol_codecs;
pub mod prefetch;
pub mod prereqs;
pub mod release;
pub mod runner;
pub mod sky;
pub mod supervisor;
pub mod tool_updates;
pub mod updater;
pub mod util;
pub mod vault;
pub mod windows_desktop;
pub(crate) mod winreg;

pub use backups::BackupRecord;
pub use config::{
    AccountGroup, AccountProfile, AppSettings, CompanionProgram, Installation, LauncherConfig,
    GRAPHICS_FFXI_DWORD_KEYS, SOUND_FFXI_DWORD_KEYS,
};
pub use discord::DiscordStatus;
pub use game_settings::GameSettingsBackup;
pub use graphics::{
    DgVoodooProgress, XIrisAddonStatus, XIrisInstallOutcome, XIrisReleaseInfo, XIrisUpdateState,
    RESHADE_OFFICIAL_URL, XIRIS_OFFICIAL_URL, XIRIS_RELEASES_URL,
};
pub use hook_manager::{
    CapabilityFlag, GithubCandidate, GithubInspectReport, HookGithubTracking, HookItemKind,
    HookItemSource, HookManagedItem, HookManagerInventory, HookManagerTool,
    WindowerProfileDisplay, WindowerProfileSummary,
};
pub use locale::{fmt as i18n_fmt, is_japanese, phrase, t, UiLanguage};
pub use market::{format_gil, MarketQuote, MarketSearchResult};
pub use discovery::{
    compute_layout_rects, compute_multi_monitor_layout_rects, detect_linux_compositor,
    has_live_ffxi_window_for_account, monitor_for_point, snap_resize_edge,
    snap_window_rect, ComponentHealth, GameCompatReport, LinuxCompositor, MonitorInfo, ResizeEdge,
    SnapResult, SystemHealth, WindowControlMode,
};
pub use engine::{
    ffxiah_server_id, AccountLamp, AccountOverrideDiagnostics, AccountSelectionFilter, AccountView,
    AppSnapshot, CopySettingsScope, CrashedAccountView, Engine, EngineAction, LastUpdateResult,
    LsbOpStatus, NewsFilter, PadPreset, FFXIAH_SERVERS,
};
pub use installer::{
    default_installer_dir, default_linux_prefix_dir, format_bytes, official_download_page_url,
    prefix_has_dotnet48, resolve_installer_dir, resolve_linux_prefix_dir, InstallJobProgress,
    InstallStage, LocalInstallerStatus, ToolInstallProgress, ASHITA_OFFICIAL_URL,
    WINDOWER_OFFICIAL_URL,
};
pub use gamepad::{
    ffxi_code_to_pad_bit, ffxi_slot_label, format_ffxi_code_for_family, format_pad_mask,
    format_pad_mask_for_family, format_padsin, pad_mask_to_ffxi_code, parse_padsin,
    poll_all_gamepads, poll_any_gamepad_mask, poll_primary_gamepad, pulse_gamepad_vibration,
    GamepadSnapshot, FFXI_BINDABLE_BUTTON_SLOTS, FFXI_XINPUT_DEFAULT_PADSIN,
    FFXI_XINPUT_DEFAULT_PADSIN_STR,
};
pub use hotkeys::{
    format_key_combo, key_name_to_vk, BindingStatus, HotkeyAction, HotkeyBindings, KeyBinding,
    PadBinding, MOD_MASK_ALT, MOD_MASK_CTRL, MOD_MASK_SHIFT, MOD_MASK_WIN,
};
pub use import::{discover_playonline_member_files, import_from_playonline};
pub use logging::{LogEntry, LogRing};
pub use news::{default_pol_news_url, NewsItem, NewsKind};
pub use pol::{
    pol_wire_byte_len, BlockedEntry, FriendEntry, FriendStatus, MailFolder, MailMessage,
    PolSocialState, PresenceMode, SocialSnapshot, POL_MAX_BODY_BYTES, POL_MAX_SUBJECT_BYTES,
};
pub use pol_codecs::decode_pol_png;
pub use prereqs::{
    open_windows_optional_features, plan as prereq_plan, PrereqComponent, PrereqJobProgress,
    PrereqOutcome, PrereqPlan,
};
pub use release::{
    clean_stale_apply_helpers, run_apply_helper_if_requested, start_apply_update, ReleaseCheck,
    ReleaseUpdateState, SignedRelease,
};
pub use sky::{SkyPhase, VanaClock, VanaWeekday};
pub use supervisor::{SessionEvent, Supervisor, SupervisorError};
pub use tool_updates::{AshitaUpdatePlan, HookUpdateState, WindowerUpdatePlan};
pub use updater::{InstallUpdateStatus, UpdateJobProgress};
pub use vault::{
    generate_totp, normalize_totp_secret, preview_totp, preview_totp_at, AccountCredentials,
    CredentialVault,
};
