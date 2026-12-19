//! Background telemetry, audio-mute, asset-pool verification, and Ghost RAM-trim worker thread.

use super::{send_event, send_log};
use crate::d3d8::GfxRuntimeState;
use crate::{asset_pool, audio, runtime};
use crystal_ipc::{HostEvent, LogLevel, RuntimeStage};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type TelemFlags = (bool, bool, bool, bool, crystal_ipc::EcoRuntimeState, u16, bool);

fn default_telem_flags() -> TelemFlags {
    (false, false, true, false, crystal_ipc::EcoRuntimeState::Full, 0, false)
}

/// True when the telemetry loop should reset per-game latches (`logged_d3d`, `reported_in_game`,
/// `audio_muter`) after a game session exits back to Keep-Signed-In idle.
///
/// Crucially returns `false` between `CreateDevice` (`has_present_info == true`) and the first
/// `Present` (`cur_frames == 0`, `saw_frames == false`) so `logged_d3d` and `audio_muter` do not
/// reset every 150 ms during initial loading.
pub(crate) const fn should_reset_telemetry_cycle(
    cur_frames: u64,
    saw_frames: bool,
    logged_d3d: bool,
    has_present_info: bool,
) -> bool {
    cur_frames == 0 && (saw_frames || (logged_d3d && !has_present_info))
}

/// Warn once if `FFXiMain` has been launching/running for >= 15 seconds without `CreateDevice`
/// firing our D3D8 hook (e.g. an external wrapper or detour bypassed `Direct3DCreate8`).
const MISSING_D3D_HOOK_WARN_SECS: u64 = 15;

pub(crate) fn should_warn_missing_d3d_hook(
    game_started: bool,
    logged_d3d: bool,
    already_warned: bool,
    elapsed_since_start: Option<Duration>,
) -> bool {
    game_started
        && !logged_d3d
        && !already_warned
        && elapsed_since_start.is_some_and(|d| d >= Duration::from_secs(MISSING_D3D_HOOK_WARN_SECS))
}

/// Format live `PoolVerification` into `(level, message)` reporting Class-0 VA range AND
/// Classes 1/4/5/6 VA range (explicitly confirming `< 0x8000_0000` for signed-32-bit tools).
pub(crate) fn format_pool_verification_log(pool_res: &asset_pool::PoolVerification) -> (LogLevel, String) {
    let va_detail = if pool_res.class0_start_va != 0 && pool_res.class1_start_va != 0 {
        let obj_tag = if pool_res.object_pools_below_2gb() {
            "< 2 GiB OK"
        } else {
            "WARNING: >= 0x80000000!"
        };
        let mode_tag = if pool_res.split_active {
            if pool_res.low_va_fallback {
                "split-fallback"
            } else {
                "split-pool"
            }
        } else {
            "low-va"
        };
        format!(
            " [{mode_tag}: Class0=0x{:08X}..0x{:08X}, Classes1/4/5/6=0x{:08X}..0x{:08X}, Class4/new=0x{:08X}..0x{:08X} ({obj_tag})]",
            pool_res.class0_start_va,
            pool_res.class0_end_va,
            pool_res.class1_start_va,
            pool_res.class6_end_va,
            pool_res.class4_start_va,
            pool_res.class4_end_va,
        )
    } else {
        String::new()
    };

    if pool_res.verified && !pool_res.low_va_fallback && (pool_res.class1_start_va == 0 || pool_res.object_pools_below_2gb()) {
        (
            LogLevel::Info,
            format!(
                "Verified {} FFXI asset pool ({} MiB / {} bytes, boundary-tag chain valid){va_detail}",
                pool_res.requested.short_label(),
                pool_res.measured_mib,
                pool_res.measured_bytes,
            ),
        )
    } else if pool_res.verified {
        (
            LogLevel::Warn,
            format!(
                "Verified {} FFXI asset pool ({} MiB / {} bytes), but Classes 1/4/5/6 fell back or crossed 2 GiB{va_detail}",
                pool_res.requested.short_label(),
                pool_res.measured_mib,
                pool_res.measured_bytes,
            ),
        )
    } else {
        (
            LogLevel::Warn,
            format!(
                "FFXiMain asset pool allocated {} MiB ({} bytes) instead of requested {} — falling back safely{va_detail}",
                pool_res.measured_mib,
                pool_res.measured_bytes,
                pool_res.requested.short_label(),
            ),
        )
    }
}

/// Spawn the background telemetry, audio-mute, asset-pool verification, and Ghost RAM-trim thread.
pub fn spawn_telemetry_thread(
    stop_flag: Arc<AtomicBool>,
    telem_gfx: Arc<GfxRuntimeState>,
    telem_writer: Arc<Mutex<Option<TcpStream>>>,
    telem_game_started: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("crystal-telemetry".into())
        .spawn(move || {
            let mut audio_muter = audio::SessionAudioMuter::new();
            let mut proc_metrics = audio::ProcessMetricsSampler::new();
            let mut last_frames = 0u64;
            let mut last_draw_frames = 0u64;
            let mut saw_frames = false;
            let mut last_fps_sample_at = std::time::Instant::now();
            let mut last_emit_at = std::time::Instant::now();
            let mut last_flags = default_telem_flags();
            let mut last_title: Option<String> = None;
            let mut reported_in_game = false;
            let mut logged_d3d = false;
            let mut game_started_at: Option<std::time::Instant> = None;
            let mut warned_missing_d3d = false;
            while !stop_flag.load(Ordering::Relaxed) {
                let game_started = telem_game_started.load(Ordering::Relaxed);
                let poll_delay = if !game_started && !saw_frames {
                    Duration::from_millis(500)
                } else if logged_d3d {
                    Duration::from_millis(150)
                } else {
                    Duration::from_millis(50)
                };
                std::thread::sleep(poll_delay);

                let cur_frames = telem_gfx.frame_count.load(Ordering::Relaxed);
                let cur_draw_frames = telem_gfx.draw_frame_count.load(Ordering::Relaxed);
                let active = cur_frames > 0;
                if !game_started && !active && !saw_frames {
                    game_started_at = None;
                    warned_missing_d3d = false;
                    continue;
                }
                if game_started && game_started_at.is_none() {
                    game_started_at = Some(std::time::Instant::now());
                }
                if active {
                    saw_frames = true;
                }

                let muted = audio_muter.sync(telem_gfx.eco.should_mute_audio(), active);
                telem_gfx.set_audio_muted(muted);

                if telem_gfx.take_pending_ram_trim() {
                    let _ = audio::trim_process_working_set();
                }

                if telem_gfx.take_divisor_externally_zeroed() {
                    send_log(
                        &telem_writer,
                        LogLevel::Warn,
                        "d3d8",
                        format!(
                            "FFXiMain FrameRateDivisor was externally overwritten back to 0 (uncapped) while NativeFpsMode={} is active — a Windower/Ashita FPS addon (e.g. Config / fps) may be fighting Crystal; disable that addon or set Native FPS to Off",
                            telem_gfx.native_fps().short_label(),
                        ),
                    );
                }

                if let Some(pool_res) = asset_pool::poll_live_verification(active) {
                    telem_gfx.set_asset_pool_status(pool_res.measured_mib, pool_res.verified);
                    let (level, message) = format_pool_verification_log(&pool_res);
                    send_log(&telem_writer, level, "pool", message);
                }

                let present_info = telem_gfx.d3d_present_info();
                if should_reset_telemetry_cycle(
                    cur_frames,
                    saw_frames,
                    logged_d3d,
                    present_info.is_some(),
                ) {
                    saw_frames = false;
                    logged_d3d = false;
                    reported_in_game = false;
                    game_started_at = None;
                    warned_missing_d3d = false;
                    last_frames = 0;
                    last_draw_frames = 0;
                    last_fps_sample_at = std::time::Instant::now();
                    last_flags = default_telem_flags();
                    last_title = None;
                    audio_muter.reset_for_next_game();
                }

                let now = std::time::Instant::now();
                let elapsed_since_start =
                    game_started_at.map(|t| now.saturating_duration_since(t));
                if should_warn_missing_d3d_hook(
                    game_started,
                    logged_d3d,
                    warned_missing_d3d,
                    elapsed_since_start,
                ) {
                    warned_missing_d3d = true;
                    send_log(
                        &telem_writer,
                        LogLevel::Warn,
                        "d3d8",
                        "D3D8 CreateDevice hook has not fired 15s after FFXiMain launch — FPS caps and Eco pacing will remain inactive until D3D8 device creation is intercepted".into(),
                    );
                }
                let sample_elapsed = now.saturating_duration_since(last_fps_sample_at);
                if sample_elapsed >= Duration::from_secs(1) {
                    let dt = sample_elapsed.as_secs_f32().max(0.1);
                    if cur_frames >= last_frames {
                        let game_fps = (cur_frames - last_frames) as f32 / dt;
                        let draw_fps = cur_draw_frames.saturating_sub(last_draw_frames) as f32 / dt;
                        if active {
                            telem_gfx.set_smoothed_fps(game_fps, draw_fps);
                        }
                    }
                    last_frames = cur_frames;
                    last_draw_frames = cur_draw_frames;
                    last_fps_sample_at = now;
                    if active || telem_game_started.load(Ordering::Relaxed) {
                        let (cpu_pct, ram_mb) = proc_metrics.sample();
                        telem_gfx.set_process_metrics(cpu_pct, ram_mb);
                    }
                }

                let snap = telem_gfx.snapshot_telemetry();
                if !logged_d3d
                    && let Some((bb_w, bb_h, windowed)) = present_info
                {
                    logged_d3d = true;
                    let rect_note = match snap.window_rect {
                        Some((x, y, rw, rh)) => format!("window={rw}x{rh}@({x},{y})"),
                        None => "window=pending".into(),
                    };
                    let hook_note = telem_gfx.d3d_hook_summary();
                    send_log(
                        &telem_writer,
                        LogLevel::Info,
                        "d3d8",
                        format!(
                            "D3D8 CreateDevice active: backbuffer={bb_w}x{bb_h}, windowed={windowed}, {rect_note}, {hook_note}"
                        ),
                    );
                }
                if snap.frame_count > 0
                    && !reported_in_game
                    && !telem_gfx.eco.is_auto_login_active()
                    && !runtime::is_auto_login_stalled()
                {
                    reported_in_game = true;
                    send_event(
                        &telem_writer,
                        &HostEvent::Stage(RuntimeStage::InGame { zone: None }),
                    );
                }
                let cur_flags = (
                    snap.gpu_draw_skipped,
                    snap.window_hidden,
                    snap.focused,
                    snap.audio_muted,
                    snap.eco_state,
                    snap.asset_pool_mib,
                    snap.asset_pool_verified,
                );
                let title_changed = snap.window_title != last_title;
                let emit_periodic =
                    active && now.saturating_duration_since(last_emit_at) >= Duration::from_secs(1);
                if emit_periodic
                    || (logged_d3d && (cur_flags != last_flags || title_changed))
                    || (snap.asset_pool_mib != last_flags.5)
                {
                    last_emit_at = now;
                    last_flags = cur_flags;
                    last_title = snap.window_title.clone();
                    send_event(&telem_writer, &HostEvent::Telemetry(snap));
                }
            }
            audio_muter.restore_unmuted();
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_cycle_does_not_reset_between_create_device_and_first_present() {
        // Between CreateDevice (`has_present_info = true`) and first Present (`cur_frames = 0`):
        // must NOT reset `logged_d3d` / `audio_muter`.
        assert!(!should_reset_telemetry_cycle(0, false, true, true));
        assert!(!should_reset_telemetry_cycle(0, false, false, false));

        // While rendering frames: never resets.
        assert!(!should_reset_telemetry_cycle(1, true, true, true));

        // After exiting a rendered game (`reset_for_next_game()` zeroes `frame_count`): resets once.
        assert!(should_reset_telemetry_cycle(0, true, true, false));
        assert!(should_reset_telemetry_cycle(0, true, true, true));

        // Even if game exited after CreateDevice at 0 frames (`has_present_info` cleared): resets cleanly.
        assert!(should_reset_telemetry_cycle(0, false, true, false));
    }

    #[test]
    fn missing_d3d_hook_warning_and_pool_va_log_report_diagnostics_cleanly() {
        assert!(!should_warn_missing_d3d_hook(true, false, false, Some(Duration::from_secs(14))));
        assert!(should_warn_missing_d3d_hook(true, false, false, Some(Duration::from_secs(15))));
        assert!(!should_warn_missing_d3d_hook(true, true, false, Some(Duration::from_secs(30))));
        assert!(!should_warn_missing_d3d_hook(true, false, true, Some(Duration::from_secs(30))));
        assert!(!should_warn_missing_d3d_hook(false, false, false, Some(Duration::from_secs(30))));

        let ok = asset_pool::PoolVerification {
            requested: crystal_ipc::AssetPoolSize::Mb512,
            measured_bytes: crystal_ipc::AssetPoolSize::Mb512.expected_arena_bytes(),
            measured_mib: 512,
            verified: true,
            class0_start_va: 0x9000_0000,
            class0_end_va: 0xB000_0000,
            class1_start_va: 0x7E00_0000,
            class4_start_va: 0x7EA0_1000,
            class4_end_va: 0x7FA0_1000,
            class6_end_va: 0x7FA0_2000,
            split_active: true,
            low_va_fallback: false,
        };
        let (lvl, msg) = format_pool_verification_log(&ok);
        assert_eq!(lvl, LogLevel::Info);
        assert!(msg.contains("Class0=0x90000000..0xB0000000"));
        assert!(msg.contains("Class4/new=0x7EA01000..0x7FA01000"));
        assert!(msg.contains("< 2 GiB OK"));

        let bad_va = asset_pool::PoolVerification {
            class4_start_va: 0x8100_0000,
            class4_end_va: 0x8200_0000,
            class6_end_va: 0x8200_1000,
            ..ok
        };
        let (warn_lvl, warn_msg) = format_pool_verification_log(&bad_va);
        assert_eq!(warn_lvl, LogLevel::Warn);
        assert!(warn_msg.contains(">= 0x80000000"));
    }
}
