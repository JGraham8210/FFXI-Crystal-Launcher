use crate::sanitize::sanitize_ui_text;
use crate::theme::SkylineTheme;
use crate::widgets::{bold_txt, hstack, icon};
use crystal_core::{t, AppSnapshot, CopySettingsScope, EngineAction, LogEntry};
use crystal_ipc::LogLevel;
use gpui_kit::*;
use std::time::{Duration, Instant};

/// Auto-dismiss lifetime for the bottom-right transient save/action feedback pill.
pub const FEEDBACK_TOAST_TTL: Duration = Duration::from_secs(2);

/// Visual accent tone for transient feedback toasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackTone {
    Saved,
    Info,
    Warn,
}

/// Returns `true` once a toast shown at `shown_at` has reached `FEEDBACK_TOAST_TTL`.
pub fn is_toast_expired(shown_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(shown_at) >= FEEDBACK_TOAST_TTL
}

/// Computes whether `EngineAction::SetHotkeyCaptureSuspended` should be dispatched when
/// `CrystalApp::hotkey_capture` transitions between active and idle.
pub const fn hotkey_capture_suspend_transition(
    was_capturing: bool,
    now_capturing: bool,
) -> Option<bool> {
    if was_capturing != now_capturing {
        Some(now_capturing)
    } else {
        None
    }
}

fn scope_display_label(scope: CopySettingsScope) -> &'static str {
    match scope {
        CopySettingsScope::Graphics => t("Graphics"),
        CopySettingsScope::Sound => t("Sound"),
        CopySettingsScope::Controller => t("Controller"),
        CopySettingsScope::All => t("All settings"),
    }
}

/// Returns `true` when `feedback_for_action` needs live account count or source name metadata.
pub fn action_needs_account_meta(action: &EngineAction) -> bool {
    matches!(
        action,
        EngineAction::ApplyAccountSettingsToAll { .. }
            | EngineAction::CopyAccountSettingsFrom { .. }
            | EngineAction::ApplyEcoToAll(_)
    )
}

/// Maps a dispatched `EngineAction` to a concise transient confirmation toast, or `None` for
/// navigation, selection, launch, and background-polling actions that should stay quiet.
pub fn feedback_for_action(
    action: &EngineAction,
    account_count: usize,
    source_account_name: Option<&str>,
) -> Option<(FeedbackTone, String)> {
    let plural = |n: usize| if n == 1 { "1 account".to_string() } else { format!("{n} accounts") };
    match action {
        EngineAction::ApplyAccountSettingsToAll { scope, .. } => Some((
            FeedbackTone::Saved,
            format!("Applied {} to {}", scope_display_label(*scope), plural(account_count)),
        )),
        EngineAction::CopyAccountSettingsFrom { scope, .. } => {
            let from = source_account_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("account");
            Some((
                FeedbackTone::Saved,
                format!("Copied {} from {from}", scope_display_label(*scope)),
            ))
        }
        EngineAction::ApplyEcoToAll(mode) => Some((
            FeedbackTone::Saved,
            format!("Applied {} to {}", mode.label(), plural(account_count)),
        )),
        EngineAction::ResetGlobalGraphicsDefaults
        | EngineAction::ResetGlobalSoundDefaults
        | EngineAction::ResetAccountGraphicsDefaults(_)
        | EngineAction::ResetAccountSoundDefaults(_)
        | EngineAction::ResetAccountPadBindings(_) => {
            Some((FeedbackTone::Saved, t("Restored defaults").into()))
        }
        EngineAction::ClearAccountDwordOverride { .. } => {
            Some((FeedbackTone::Saved, t("Reset to global default").into()))
        }
        EngineAction::SyncCrystalDisplayToWindowerProfile { .. } => {
            Some((FeedbackTone::Saved, t("Synced display to Windower").into()))
        }
        EngineAction::CreateBackupNow | EngineAction::SaveGameSettingsBackup(_) => {
            Some((FeedbackTone::Saved, t("Backup saved").into()))
        }
        EngineAction::RestoreBackup(_) | EngineAction::RestoreGameSettingsBackup { .. } => {
            Some((FeedbackTone::Info, t("Backup restored").into()))
        }
        EngineAction::UpdateAccountIdentity { .. } | EngineAction::SaveAccountCredentials { .. } => {
            Some((FeedbackTone::Saved, t("Account saved").into()))
        }
        EngineAction::ClearAccountCredentials(_) => {
            Some((FeedbackTone::Info, t("Cleared saved credentials").into()))
        }
        EngineAction::SetLowVaCompat(true) => Some((
            FeedbackTone::Info,
            t("32-bit tool compatibility ON (< 2 GiB)").into(),
        )),
        EngineAction::SetLowVaCompat(false)
        | EngineAction::ToggleTheme
        | EngineAction::TogglePrivacy
        | EngineAction::ToggleDiscordRpc
        | EngineAction::ToggleGlobalHotkeys
        | EngineAction::ToggleShowLookbar
        | EngineAction::ToggleCloseGamesInstantly
        | EngineAction::ToggleWarmStandby
        | EngineAction::TogglePreSignIn
        | EngineAction::ClearPreSignInOverrides
        | EngineAction::ToggleKeepSignedIn
        | EngineAction::ToggleOfferRelaunch
        | EngineAction::ToggleAutoRelaunchCrashes
        | EngineAction::ToggleMuteBgBoxes
        | EngineAction::SetEcoPolicy(_)
        | EngineAction::SetAssetPool(_)
        | EngineAction::SetAccountAssetPool { .. }
        | EngineAction::SetNativeFps(_)
        | EngineAction::SetAnisoMode(_)
        | EngineAction::ToggleUltrawideAspect
        | EngineAction::ToggleZeroDspMute
        | EngineAction::ToggleCrashMinidumps
        | EngineAction::ToggleRecordPlaytime
        | EngineAction::ToggleRememberWindows
        | EngineAction::ToggleRestoreWindowsOnLaunch
        | EngineAction::ToggleRestoreWindowSize
        | EngineAction::ToggleBackupBeforeUpdate
        | EngineAction::CycleBackupKeepCount
        | EngineAction::SetLayoutPreset(_)
        | EngineAction::SetLayoutMonitor(_)
        | EngineAction::SetAccountWindowRect { .. }
        | EngineAction::SetKeyBinding { .. }
        | EngineAction::SetPadBinding { .. }
        | EngineAction::SetPadSwapBindings { .. }
        | EngineAction::SetAhServer(_)
        | EngineAction::CycleAccountEco(_)
        | EngineAction::SetAccountEco { .. }
        | EngineAction::SetAccountEcoFps { .. }
        | EngineAction::ToggleAccountMuteBg(_)
        | EngineAction::UpdateAccountHook { .. }
        | EngineAction::SetAccountWindowerProfile { .. }
        | EngineAction::SetAccountWindowerPath { .. }
        | EngineAction::SetAccountAshitaIni { .. }
        | EngineAction::SetAccountAutoLogin { .. }
        | EngineAction::SetAccountPreSignIn { .. }
        | EngineAction::ToggleAccountIdleGuard(_)
        | EngineAction::ToggleAccountPadBlock(_)
        | EngineAction::SetAccountResolution { .. }
        | EngineAction::SetAccountMenuResolution { .. }
        | EngineAction::SetAccountWindowMode { .. }
        | EngineAction::SetAccountDword { .. }
        | EngineAction::SetGlobalDword { .. }
        | EngineAction::SetGlobalDwords(_)
        | EngineAction::SetInstallWrapper { .. }
        | EngineAction::ToggleAccountSound(_)
        | EngineAction::ApplyPadPreset { .. }
        | EngineAction::TogglePadModeBit { .. }
        | EngineAction::SetAccountPadButton { .. }
        | EngineAction::SwapAccountPadConfirmCancel(_)
        | EngineAction::SetLanguage(_)
        | EngineAction::ToggleCloseToTray
        | EngineAction::ToggleStartWithWindows
        | EngineAction::ToggleLaunchCompanions
        | EngineAction::ToggleControllerNavigation
        | EngineAction::ToggleReShade
        | EngineAction::SetAutoCheckUpdates(_)
        | EngineAction::SetAutoInstallUpdates(_)
        | EngineAction::ToggleAutoUpdateHooks
        | EngineAction::ToggleAutoUpdateGithubAddons
        | EngineAction::ToggleWindowerAutoload { .. }
        | EngineAction::ToggleAshitaItem { .. }
        | EngineAction::ReorderHookItem { .. }
        | EngineAction::CleanWindowerInitDuplicates
        | EngineAction::SetWindowerPreferInitTxt(_) => {
            Some((FeedbackTone::Saved, t("Saved").into()))
        }
        _ => None,
    }
}

/// Classifies how a dispatched `EngineAction` reports failure or no-op state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchFeedbackKind {
    Standard,
    /// Action surfaces its result directly in the Addons page `status_notice` banner.
    HookNotice,
    /// `CleanWindowerInitDuplicates` surfaces both failures and zero-duplicate no-ops via `status_notice`.
    CleanWindowerDuplicates,
}

impl DispatchFeedbackKind {
    pub fn for_action(action: &EngineAction) -> Self {
        match action {
            EngineAction::CleanWindowerInitDuplicates => Self::CleanWindowerDuplicates,
            EngineAction::ToggleWindowerAutoload { .. }
            | EngineAction::ToggleAshitaItem { .. }
            | EngineAction::ReorderHookItem { .. } => Self::HookNotice,
            _ => Self::Standard,
        }
    }

    pub const fn uses_hook_notice(self) -> bool {
        matches!(self, Self::HookNotice | Self::CleanWindowerDuplicates)
    }
}

/// Pre-dispatch snapshot indicators used to prevent false-positive `"✓ Saved"` toasts when
/// `Engine::dispatch` rejects an action, logs a warning/error, or exits as a no-op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchFeedbackBaseline {
    pub kind: DispatchFeedbackKind,
    pub skip_notice_diff: bool,
    pub privacy_toggled: bool,
    pub log_len: usize,
    pub last_log: Option<LogEntry>,
    pub hook_notice: Option<(bool, String)>,
}

impl DispatchFeedbackBaseline {
    pub fn capture(action: &EngineAction, snap: &AppSnapshot) -> Self {
        Self {
            kind: DispatchFeedbackKind::for_action(action),
            skip_notice_diff: matches!(
                action,
                EngineAction::TogglePrivacy | EngineAction::SetLanguage(_)
            ),
            privacy_toggled: matches!(action, EngineAction::TogglePrivacy),
            log_len: snap.logs.len(),
            last_log: snap.logs.last().cloned(),
            hook_notice: snap.hook_manager.status_notice.clone(),
        }
    }
}

fn log_entry_matches(a: &LogEntry, b: &LogEntry, privacy_toggled: bool) -> bool {
    if privacy_toggled {
        a.timestamp == b.timestamp && a.level == b.level
    } else {
        a == b
    }
}

fn new_logs_since<'a>(
    baseline: &DispatchFeedbackBaseline,
    post_logs: &'a [LogEntry],
) -> &'a [LogEntry] {
    if post_logs.len() > baseline.log_len {
        return &post_logs[baseline.log_len..];
    }
    if post_logs.is_empty() {
        return &[];
    }
    match baseline.last_log.as_ref() {
        None => post_logs,
        Some(prev) => {
            if post_logs
                .last()
                .is_some_and(|e| log_entry_matches(e, prev, baseline.privacy_toggled))
            {
                &[]
            } else if let Some(pos) = post_logs
                .iter()
                .rposition(|e| log_entry_matches(e, prev, baseline.privacy_toggled))
            {
                &post_logs[pos + 1..]
            } else {
                post_logs
            }
        }
    }
}

fn compact_warn_toast(raw: &str) -> String {
    let clean = sanitize_ui_text(raw.trim(), 76, false);
    if clean.is_empty() {
        t("Action failed").into()
    } else {
        clean
    }
}

/// Validates a pre-computed `candidate` toast against the post-dispatch snapshot.
///
/// - Suppresses false-positive `"✓ Saved"` toasts when a hook-manager action failed (or
///   `CleanWindowerInitDuplicates` was a no-op), since the Addons banner already shows the notice.
/// - Downgrades to a `FeedbackTone::Warn` toast with the actual failure message when the dispatch
///   appended a `LogLevel::Error` / `LogLevel::Warn` entry or raised an unexpected failure notice.
pub fn resolve_feedback_after_dispatch(
    candidate: (FeedbackTone, String),
    baseline: &DispatchFeedbackBaseline,
    post_logs: &[LogEntry],
    post_hook_notice: Option<&(bool, String)>,
) -> Option<(FeedbackTone, String)> {
    let added_logs = new_logs_since(baseline, post_logs);
    let uses_hook_notice = baseline.kind.uses_hook_notice();
    let notice_changed =
        !baseline.skip_notice_diff && post_hook_notice != baseline.hook_notice.as_ref();

    if let Some((false, err_msg)) = post_hook_notice
        && (uses_hook_notice || notice_changed)
    {
        return if uses_hook_notice {
            None
        } else {
            Some((FeedbackTone::Warn, compact_warn_toast(err_msg)))
        };
    }

    if baseline.kind == DispatchFeedbackKind::CleanWindowerDuplicates {
        let is_noop = matches!(post_hook_notice, Some((true, msg)) if msg.starts_with("No duplicate"))
            || added_logs.iter().any(|e| e.message.starts_with("No duplicate"));
        if is_noop {
            return None;
        }
    }

    let failed_log = added_logs
        .iter()
        .rev()
        .find(|e| e.level == LogLevel::Error)
        .or_else(|| added_logs.iter().rev().find(|e| e.level == LogLevel::Warn));
    if let Some(entry) = failed_log {
        return Some((FeedbackTone::Warn, compact_warn_toast(&entry.message)));
    }

    Some(candidate)
}

/// Renders the compact bottom-right Skyline transient save/action feedback pill.
pub fn render_feedback_toast(msg: &str, tone: FeedbackTone, theme: SkylineTheme) -> Div {
    let (accent, icon_path) = match tone {
        FeedbackTone::Saved => (theme.ok, "icons/check.svg"),
        FeedbackTone::Info => (theme.ice, "icons/check.svg"),
        FeedbackTone::Warn => (theme.warn, "icons/alert.svg"),
    };
    div()
        .absolute()
        .right(px(20.0))
        .bottom(px(20.0))
        .child(
            hstack(8.0)
                .px(px(13.0))
                .py(px(7.0))
                .rounded(px(999.0))
                .border_1()
                .border_color(accent.opacity(0.55))
                .bg(theme.rail)
                .shadow_md()
                .child(icon(icon_path, 13.0, 13.0, accent).flex_shrink_0())
                .child(bold_txt(12.5, theme.ink, msg.to_string()).whitespace_nowrap()),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::EcoMode;

    #[core::prelude::v1::test]
    fn feedback_classifies_settings_and_bulk_actions_without_noisy_nav_toasts() {
        assert_eq!(
            feedback_for_action(
                &EngineAction::ApplyAccountSettingsToAll {
                    source_idx: 0,
                    scope: CopySettingsScope::Graphics,
                },
                6,
                Some("Main"),
            ),
            Some((FeedbackTone::Saved, "Applied Graphics to 6 accounts".into()))
        );
        assert_eq!(
            feedback_for_action(
                &EngineAction::CopyAccountSettingsFrom {
                    target_idx: 1,
                    source_idx: 0,
                    scope: CopySettingsScope::Controller,
                },
                6,
                Some("Main"),
            ),
            Some((FeedbackTone::Saved, "Copied Controller from Main".into()))
        );
        assert_eq!(
            feedback_for_action(&EngineAction::ApplyEcoToAll(EcoMode::default_zero_gpu()), 4, None),
            Some((FeedbackTone::Saved, "Applied 0-GPU to 4 accounts".into()))
        );
        assert_eq!(
            feedback_for_action(
                &EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx: 0 },
                1,
                None,
            ),
            Some((FeedbackTone::Saved, "Synced display to Windower".into()))
        );
        assert_eq!(
            feedback_for_action(&EngineAction::ResetGlobalGraphicsDefaults, 2, None),
            Some((FeedbackTone::Saved, "Restored defaults".into()))
        );
        assert_eq!(
            feedback_for_action(
                &EngineAction::SetGlobalDword {
                    key: "0000".into(),
                    value: 6,
                },
                2,
                None,
            ),
            Some((FeedbackTone::Saved, "Saved".into()))
        );
        assert_eq!(
            feedback_for_action(&EngineAction::SetLowVaCompat(true), 2, None),
            Some((
                FeedbackTone::Info,
                "32-bit tool compatibility ON (< 2 GiB)".into(),
            ))
        );
        // Navigation, selection, launch, and internal capture suspend remain quiet.
        assert_eq!(feedback_for_action(&EngineAction::SelectAccount(1), 2, None), None);
        assert_eq!(
            feedback_for_action(&EngineAction::SetHotkeyCaptureSuspended(true), 2, None),
            None
        );
        assert_eq!(feedback_for_action(&EngineAction::LaunchPicked, 2, None), None);
    }

    fn mk_log(ts: &str, level: LogLevel, msg: &str) -> LogEntry {
        LogEntry {
            timestamp: ts.into(),
            level,
            target: "hooks".into(),
            message: msg.into(),
        }
    }

    fn mk_baseline(
        action: &EngineAction,
        logs: &[LogEntry],
        hook_notice: Option<(bool, String)>,
    ) -> DispatchFeedbackBaseline {
        DispatchFeedbackBaseline {
            kind: DispatchFeedbackKind::for_action(action),
            skip_notice_diff: matches!(
                action,
                EngineAction::TogglePrivacy | EngineAction::SetLanguage(_)
            ),
            privacy_toggled: matches!(action, EngineAction::TogglePrivacy),
            log_len: logs.len(),
            last_log: logs.last().cloned(),
            hook_notice,
        }
    }

    #[core::prelude::v1::test]
    fn post_dispatch_suppresses_or_downgrades_failed_and_noop_toasts() {
        use crystal_core::HookItemKind;

        // 1. Disabling LuaCore while addons are active sets hook_notice=(false, ...) -> suppress green toast.
        let luacore_act = EngineAction::ToggleWindowerAutoload {
            kind: HookItemKind::Plugin,
            name: "LuaCore".into(),
            enable: false,
        };
        let err_notice = (false, "Cannot disable LuaCore while Windower addons are enabled.".into());
        let base1 = mk_baseline(&luacore_act, &[], None);
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Saved".into()),
                &base1,
                &[],
                Some(&err_notice),
            ),
            None
        );
        // Repeated failing click where notice text did not change still suppresses false green toast.
        let base1_retry = mk_baseline(&luacore_act, &[], Some(err_notice.clone()));
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Saved".into()),
                &base1_retry,
                &[],
                Some(&err_notice),
            ),
            None
        );

        // 2. SyncCrystalDisplayToWindowerProfile when Windower is missing logs Warn -> downgrade to Warn toast.
        let sync_act = EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx: 0 };
        let pre_logs = vec![mk_log("10:00:00.000", LogLevel::Info, "Engine ready")];
        let base2 = mk_baseline(&sync_act, &pre_logs, None);
        let mut post_logs = pre_logs.clone();
        post_logs.push(mk_log(
            "10:00:01.000",
            LogLevel::Warn,
            "Cannot sync display to Windower profile: Windower 4 folder was not found.",
        ));
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Synced display to Windower".into()),
                &base2,
                &post_logs,
                None,
            ),
            Some((
                FeedbackTone::Warn,
                "Cannot sync display to Windower profile: Windower 4 folder was not found.".into(),
            ))
        );

        // 3. Error log takes precedence over Warn log in the same dispatch.
        let bak_act = EngineAction::CreateBackupNow;
        let base3 = mk_baseline(&bak_act, &pre_logs, None);
        let post_err_logs = vec![
            pre_logs[0].clone(),
            mk_log("10:00:02.000", LogLevel::Warn, "Minor warning"),
            mk_log("10:00:02.001", LogLevel::Error, "Backup failed: disk full"),
        ];
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Backup saved".into()),
                &base3,
                &post_err_logs,
                None,
            ),
            Some((FeedbackTone::Warn, "Backup failed: disk full".into()))
        );

        // 4. CleanWindowerInitDuplicates: error and no-op suppress green toast; actual cleanup keeps it.
        let clean_act = EngineAction::CleanWindowerInitDuplicates;
        let base4 = mk_baseline(&clean_act, &[], None);
        let noop_notice = (
            true,
            String::from("No duplicate entries between settings.xml and scripts/init.txt."),
        );
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Saved".into()),
                &base4,
                &[mk_log("10:00:03.000", LogLevel::Info, &noop_notice.1)],
                Some(&noop_notice),
            ),
            None
        );
        let cleaned_notice = (
            true,
            String::from("Removed 2 duplicate <autoload> entry(s) already in init.txt."),
        );
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Saved".into()),
                &base4,
                &[mk_log("10:00:04.000", LogLevel::Info, &cleaned_notice.1)],
                Some(&cleaned_notice),
            ),
            Some((FeedbackTone::Saved, "Saved".into()))
        );

        // 5. Unrelated settings toggle is not poisoned by a stale pre-existing hook error notice.
        let theme_act = EngineAction::ToggleTheme;
        let base5 = mk_baseline(&theme_act, &pre_logs, Some(err_notice.clone()));
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Saved".into()),
                &base5,
                &pre_logs,
                Some(&err_notice),
            ),
            Some((FeedbackTone::Saved, "Saved".into()))
        );

        // 6. Full ring buffer rollover (len unchanged) still detects a newly appended Warn entry.
        let ring_pre = vec![
            mk_log("10:00:00.000", LogLevel::Info, "old-1"),
            mk_log("10:00:01.000", LogLevel::Info, "old-2"),
        ];
        let base6 = mk_baseline(&sync_act, &ring_pre, None);
        let ring_post = vec![
            mk_log("10:00:01.000", LogLevel::Info, "old-2"),
            mk_log("10:00:02.000", LogLevel::Warn, "Failed to write settings.xml"),
        ];
        assert_eq!(
            resolve_feedback_after_dispatch(
                (FeedbackTone::Saved, "Synced display to Windower".into()),
                &base6,
                &ring_post,
                None,
            ),
            Some((FeedbackTone::Warn, "Failed to write settings.xml".into()))
        );
    }

    #[core::prelude::v1::test]
    fn toast_ttl_and_hotkey_suspend_transitions_are_exact() {
        let t0 = Instant::now();
        assert!(!is_toast_expired(t0, t0 + Duration::from_millis(1999)));
        assert!(is_toast_expired(t0, t0 + Duration::from_millis(2000)));
        assert!(is_toast_expired(t0, t0 + Duration::from_secs(5)));

        assert_eq!(hotkey_capture_suspend_transition(false, true), Some(true));
        assert_eq!(hotkey_capture_suspend_transition(true, true), None);
        assert_eq!(hotkey_capture_suspend_transition(true, false), Some(false));
        assert_eq!(hotkey_capture_suspend_transition(false, false), None);
    }
}
