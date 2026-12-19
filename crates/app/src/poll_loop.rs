use crate::features_page::{CaptureTarget, FeaturesTab};
use crate::feedback::{is_toast_expired, FeedbackTone};
use crate::input_pointer::{controller_nav_edge, PadNavEvent};
use crate::rail::{resolve_active_otp_account, sync_otp_draft};
use crate::runtime::{
    choose_poll_interval_ms, current_clock_key, current_unix_secs, PollCadenceInputs,
};
use crate::settings_page::{ControllerFamily, SettingsTab};
use crate::{CrystalApp, Page};
use crystal_core::gamepad::{
    PAD_A, PAD_DPAD_DOWN, PAD_DPAD_UP, PAD_LB, PAD_RB, PAD_X,
};
use crystal_core::{
    ffxi_slot_label, format_ffxi_code_for_family, format_pad_mask_for_family,
    pad_mask_to_ffxi_code, poll_all_gamepads, poll_any_gamepad_mask, poll_primary_gamepad,
    pulse_gamepad_vibration, t, windows_desktop, EngineAction, GamepadSnapshot, PadBinding,
};
use gpui_kit::*;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ControllerNavGate {
    pub(crate) hotkey_capturing: bool,
    pub(crate) window_active: bool,
    pub(crate) hidden_or_min: bool,
    pub(crate) launcher_foreground: bool,
    pub(crate) sheet_open: bool,
    pub(crate) modal_open: bool,
    pub(crate) look_focused: bool,
    pub(crate) companion_arg_editing: bool,
    pub(crate) group_input_active: bool,
    pub(crate) group_renaming: bool,
    pub(crate) friends_input_active: bool,
    pub(crate) addons_input_active: bool,
    pub(crate) on_controller_bench: bool,
}

pub(crate) const fn should_clear_hotkey_capture(
    ui_visible: bool,
    on_hotkeys_tab: bool,
    sheet_open: bool,
    modal_open: bool,
) -> bool {
    !ui_visible || !on_hotkeys_tab || sheet_open || modal_open
}

pub(crate) const fn controller_nav_allowed(gate: ControllerNavGate) -> bool {
    !gate.hotkey_capturing
        && gate.window_active
        && !gate.hidden_or_min
        && gate.launcher_foreground
        && !gate.sheet_open
        && !gate.modal_open
        && !gate.look_focused
        && !gate.companion_arg_editing
        && !gate.group_input_active
        && !gate.group_renaming
        && !gate.friends_input_active
        && !gate.addons_input_active
        && !gate.on_controller_bench
}

/// Combines pressed buttons across all connected gamepads and identifies the exact slot
/// that produced the rising-edge navigation input so haptic feedback targets that controller.
pub(crate) fn poll_nav_mask_and_slot(
    prev_mask: u32,
    pads: &[GamepadSnapshot],
) -> (u32, Option<(PadNavEvent, u32)>) {
    let mut combined = 0u32;
    for pad in pads {
        if pad.connected {
            combined |= pad.buttons_mask;
        }
    }
    let Some(nav) = controller_nav_edge(prev_mask, combined) else {
        return (combined, None);
    };
    let rising = combined & !prev_mask;
    let trigger_bit = match nav {
        PadNavEvent::PrevPage => PAD_LB,
        PadNavEvent::NextPage => PAD_RB,
        PadNavEvent::PrevAccount => PAD_DPAD_UP,
        PadNavEvent::NextAccount => PAD_DPAD_DOWN,
        PadNavEvent::TogglePick => PAD_X,
        PadNavEvent::PrimaryAction => PAD_A,
    };
    let active_slot = pads
        .iter()
        .find(|p| p.connected && (p.buttons_mask & rising & trigger_bit) != 0)
        .or_else(|| pads.iter().find(|p| p.connected && (p.buttons_mask & rising) != 0))
        .or_else(|| pads.iter().find(|p| p.connected))
        .map(|p| p.slot)
        .unwrap_or(0);
    (combined, Some((nav, active_slot)))
}

/// Drains 32-bit host events & global hotkeys with adaptive cadence so the background
/// launcher never hammers disk, allocator, or GPUI SwapChain presents while FFXI runs.
pub(crate) fn spawn_poll_task(cx: &mut Context<CrystalApp>) -> Task<()> {
    cx.spawn(async move |this, cx| {
            let mut poll_ms: u64 = 50;
            let mut last_totp_tick_sec = current_unix_secs();
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(poll_ms))
                    .await;
                let mut next_poll_ms: u64 = 50;
                let keep_going = this
                    .update(cx, |app, cx| {
                        let hidden_or_min = windows_desktop::is_window_hidden_or_minimized();
                        let ui_visible = !hidden_or_min && app.window_active;

                        let mut dirty = app.engine.poll_events_with_visibility(ui_visible);
                        if let Some(cmd) = windows_desktop::take_tray_command() {
                            match cmd {
                                windows_desktop::TrayCommand::PlayAll => {
                                    app.engine.dispatch(EngineAction::LaunchAll);
                                }
                                windows_desktop::TrayCommand::ShutdownAll => {
                                    app.engine.dispatch(EngineAction::ShutdownRunning);
                                }
                            }
                            dirty = true;
                        }
                        if app.engine.restart_requested() {
                            app.force_quit = true;
                            windows_desktop::clear_tray();
                            cx.quit();
                            return;
                        }

                        let running_count = app.engine.running_count();
                        let any_working = app.engine.any_working();

                        if let Some((_, _, shown_at)) = app.feedback_toast
                            && is_toast_expired(shown_at, Instant::now())
                        {
                            app.feedback_toast = None;
                            dirty = true;
                        }

                        // Only redraw for Vana'diel / Earth clock when the displayed minute
                        // actually changes and the Home clock is visible (or idle).
                        if app.page == Page::Home
                            && !hidden_or_min
                            && (app.window_active || running_count == 0)
                        {
                            let clock_key = current_clock_key();
                            if clock_key != app.last_clock_key {
                                app.last_clock_key = clock_key;
                                dirty = true;
                            }
                        }

                        // Tick once per second while the Account Sheet live TOTP preview is shown
                        // so the displayed 6-digit code and countdown never freeze or expire.
                        if !hidden_or_min
                            && (app.window_active || running_count == 0)
                            && app.sheet_open
                            && !app.sheet_draft.is_preserving_bootloader()
                            && !app.sheet_draft.totp_secret.trim().is_empty()
                        {
                            let now_sec = current_unix_secs();
                            if now_sec != last_totp_tick_sec {
                                last_totp_tick_sec = now_sec;
                                dirty = true;
                            }
                        }

                        // Zeroize stale partial rail OTP digits as soon as `needs_otp` clears or
                        // switches to another account.
                        if dirty
                            && (!app.otp_draft.is_empty() || app.otp_target_account_id.is_some())
                        {
                            let snap = app.engine.snapshot();
                            let active_otp_id = resolve_active_otp_account(
                                &snap.accounts,
                                snap.selected_account,
                            )
                            .map(|(_, id)| id);
                            sync_otp_draft(
                                &mut app.otp_draft,
                                &mut app.otp_target_account_id,
                                active_otp_id,
                            );
                        }

                        let on_hotkeys_tab = app.page == Page::Features
                            && app.features_tab == FeaturesTab::Hotkeys;
                        if should_clear_hotkey_capture(
                            ui_visible,
                            on_hotkeys_tab,
                            app.sheet_open,
                            app.any_modal_open(),
                        ) && app.clear_hotkey_capture_silent()
                        {
                            dirty = true;
                        }
                        if ui_visible
                            && on_hotkeys_tab
                            && !app.sheet_open
                            && !app.any_modal_open()
                            && let Some(CaptureTarget::Controller(ref action)) = app.hotkey_capture
                        {
                            let mask = poll_any_gamepad_mask();
                            if mask != 0 {
                                let next = app.pad_capture_peak | mask;
                                if next != app.pad_capture_peak {
                                    app.pad_capture_peak = next;
                                    dirty = true;
                                }
                            } else if app.pad_capture_peak != 0 {
                                let action = action.clone();
                                let committed = app.pad_capture_peak;
                                app.clear_hotkey_capture_silent();
                                app.engine.dispatch(EngineAction::SetPadBinding {
                                    action,
                                    binding: Some(PadBinding::new(committed)),
                                });
                                app.feedback_toast =
                                    Some((t("Saved").into(), FeedbackTone::Saved, Instant::now()));
                                dirty = true;
                            }
                        }

                        let on_controller_bench = app.page == Page::Settings
                            && app.settings_tab == SettingsTab::Controller;
                        let active_controller_bench = on_controller_bench
                            && ui_visible
                            && !app.sheet_open
                            && !app.any_modal_open();
                        if ui_visible
                            && (on_controller_bench || on_hotkeys_tab)
                            && !app.pad_family_auto_set
                        {
                            let gp = poll_primary_gamepad();
                            if gp.connected {
                                app.pad_bench.family = if gp.is_playstation {
                                    ControllerFamily::DualSense
                                } else {
                                    ControllerFamily::Xbox
                                };
                                app.live_gamepad = gp;
                                app.pad_family_auto_set = true;
                                dirty = true;
                            }
                        }
                        if !on_controller_bench && app.pad_bench.remap_slot.is_some() {
                            app.pad_bench.remap_slot = None;
                        }
                        if active_controller_bench {
                            let all_pads = poll_all_gamepads();
                            let pad_meta: Vec<(u32, &'static str, bool)> = all_pads
                                .iter()
                                .map(|p| {
                                    (
                                        p.slot,
                                        p.kind_label.unwrap_or("Controller"),
                                        p.is_playstation,
                                    )
                                })
                                .collect();
                            if pad_meta != app.pad_bench.connected_pads {
                                app.pad_bench.connected_pads = pad_meta;
                                if let Some(sel) = app.pad_bench.selected_pad_slot
                                    && !all_pads.iter().any(|p| p.slot == sel)
                                {
                                    app.pad_bench.selected_pad_slot = None;
                                }
                                dirty = true;
                            }
                            let gp = app
                                .pad_bench
                                .selected_pad_slot
                                .and_then(|sel| all_pads.iter().find(|p| p.slot == sel).copied())
                                .or_else(|| all_pads.first().copied())
                                .unwrap_or_default();
                            if gp != app.live_gamepad {
                                let prev_mask = if gp.connected
                                    && app.live_gamepad.connected
                                    && gp.slot == app.live_gamepad.slot
                                {
                                    app.live_gamepad.buttons_mask
                                } else {
                                    gp.buttons_mask
                                };
                                let rising = gp.buttons_mask & !prev_mask;
                                if rising != 0 {
                                    app.pad_bench.mash_count =
                                        app.pad_bench.mash_count.saturating_add(1);
                                    let is_ps =
                                        app.pad_bench.family == ControllerFamily::DualSense;
                                    if let Some(slot) = app.pad_bench.remap_slot {
                                        if let Some(code) = pad_mask_to_ffxi_code(rising) {
                                            app.pad_bench.remap_slot = None;
                                            let idx = app.engine.snapshot().selected_account;
                                            let (btn_lbl, _) =
                                                format_ffxi_code_for_family(code, is_ps);
                                            app.pad_bench.last_event = format!(
                                                "Mapped {} → {btn_lbl}",
                                                ffxi_slot_label(slot)
                                            );
                                            app.engine.dispatch(
                                                EngineAction::SetAccountPadButton {
                                                    idx,
                                                    slot,
                                                    code,
                                                },
                                            );
                                            app.feedback_toast = Some((
                                                t("Saved").into(),
                                                FeedbackTone::Saved,
                                                Instant::now(),
                                            ));
                                        } else {
                                            app.pad_bench.last_event =
                                                "Guide / PS button cannot be bound in FFXI — press another button"
                                                    .into();
                                        }
                                    } else {
                                        app.pad_bench.last_event = format!(
                                            "Hardware: {}",
                                            format_pad_mask_for_family(rising, is_ps)
                                        );
                                    }
                                }
                                app.live_gamepad = gp;
                                dirty = true;
                            }
                        }

                        // Drive smooth 60 FPS sweep animation on the Account Rail working bar
                        // only while the launcher is focused and visible.
                        if ui_visible && any_working {
                            dirty = true;
                        }

                        // Gate controller navigation strictly on true foreground focus so in-game
                        // FFXI gamepad inputs never trigger launcher actions.
                        let nav_gate = ControllerNavGate {
                            hotkey_capturing: app.hotkey_capture.is_some(),
                            window_active: app.window_active,
                            hidden_or_min,
                            launcher_foreground: windows_desktop::is_launcher_foreground(),
                            sheet_open: app.sheet_open,
                            modal_open: app.any_modal_open(),
                            look_focused: app.look_focused,
                            companion_arg_editing: app.companion_arg_edit.is_some(),
                            group_input_active: app.group_input_active,
                            group_renaming: app.group_rename_edit.is_some(),
                            friends_input_active: app.friends_ui.active_input.is_some(),
                            addons_input_active: app.addons_ui.active_input.is_some(),
                            on_controller_bench,
                        };
                        if controller_nav_allowed(nav_gate) {
                            if app.engine.controller_navigation_enabled() {
                                let pads = poll_all_gamepads();
                                let (mask, edge) =
                                    poll_nav_mask_and_slot(app.prev_pad_nav_mask, &pads);
                                app.prev_pad_nav_mask = mask;
                                if let Some((nav, active_slot)) = edge {
                                    let snap = app.engine.snapshot();
                                    app.apply_controller_nav(nav, &snap);
                                    if matches!(nav, PadNavEvent::PrimaryAction)
                                        && snap.accounts.get(snap.selected_account).is_some()
                                    {
                                        pulse_gamepad_vibration(active_slot);
                                    }
                                    dirty = true;
                                }
                            } else {
                                app.prev_pad_nav_mask = 0;
                            }
                        } else {
                            app.prev_pad_nav_mask = 0;
                        }

                        next_poll_ms = choose_poll_interval_ms(PollCadenceInputs {
                            hotkey_capturing: ui_visible && app.hotkey_capture.is_some(),
                            controller_bench: active_controller_bench,
                            working_anim: ui_visible && any_working,
                            active_pad_hotkeys_running: app.engine.has_active_pad_hotkeys()
                                && running_count > 0,
                            window_active: app.window_active,
                            hidden_or_min,
                        });

                        // Suppress background GPUI D3D11 SwapChain presents while hidden/minimized;
                        // defer redraw until the window is restored.
                        if hidden_or_min {
                            if dirty {
                                app.pending_redraw = true;
                            }
                        } else {
                            if app.pending_redraw {
                                app.pending_redraw = false;
                                dirty = true;
                            }
                            if dirty {
                                cx.notify();
                            }
                        }
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
                poll_ms = next_poll_ms;
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_core::gamepad::PAD_B;

    fn mk_pad(slot: u32, connected: bool, buttons_mask: u32) -> GamepadSnapshot {
        GamepadSnapshot {
            connected,
            slot,
            buttons_mask,
            ..Default::default()
        }
    }

    #[core::prelude::v1::test]
    fn hotkey_capture_clears_when_ui_hidden_unfocused_or_obscured() {
        assert!(!should_clear_hotkey_capture(true, true, false, false));
        assert!(should_clear_hotkey_capture(false, true, false, false));
        assert!(should_clear_hotkey_capture(true, false, false, false));
        assert!(should_clear_hotkey_capture(true, true, true, false));
        assert!(should_clear_hotkey_capture(true, true, false, true));
    }

    #[core::prelude::v1::test]
    fn controller_nav_gate_blocks_when_addons_input_is_active() {
        let base = ControllerNavGate {
            hotkey_capturing: false,
            window_active: true,
            hidden_or_min: false,
            launcher_foreground: true,
            sheet_open: false,
            modal_open: false,
            look_focused: false,
            companion_arg_editing: false,
            group_input_active: false,
            group_renaming: false,
            friends_input_active: false,
            addons_input_active: false,
            on_controller_bench: false,
        };
        assert!(controller_nav_allowed(base));
        assert!(!controller_nav_allowed(ControllerNavGate {
            addons_input_active: true,
            ..base
        }));
        assert!(!controller_nav_allowed(ControllerNavGate {
            friends_input_active: true,
            ..base
        }));
        assert!(!controller_nav_allowed(ControllerNavGate {
            window_active: false,
            ..base
        }));
    }

    #[core::prelude::v1::test]
    fn poll_nav_identifies_exact_active_gamepad_slot_for_vibration() {
        // Slot 0 connected & idle, slot 2 presses A -> active slot must be 2 (not hardcoded 0).
        let pads = [mk_pad(0, true, 0), mk_pad(2, true, PAD_A)];
        assert_eq!(
            poll_nav_mask_and_slot(0, &pads),
            (PAD_A, Some((PadNavEvent::PrimaryAction, 2)))
        );
        // Holding A produces no new rising edge.
        assert_eq!(poll_nav_mask_and_slot(PAD_A, &pads), (PAD_A, None));

        // Slot 0 holds unrelated B while slot 3 presses A -> active slot must be 3.
        let held_b = [mk_pad(0, true, PAD_B), mk_pad(3, true, PAD_A)];
        assert_eq!(
            poll_nav_mask_and_slot(PAD_B, &held_b),
            (PAD_B | PAD_A, Some((PadNavEvent::PrimaryAction, 3)))
        );

        // Disconnected pad masks are ignored.
        let disc = [mk_pad(0, false, PAD_A), mk_pad(1, true, PAD_RB)];
        assert_eq!(
            poll_nav_mask_and_slot(0, &disc),
            (PAD_RB, Some((PadNavEvent::NextPage, 1)))
        );
    }
}
