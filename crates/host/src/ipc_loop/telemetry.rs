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
                    continue;
                }
                if active {
                    saw_frames = true;
                }

                let muted = audio_muter.sync(telem_gfx.eco.should_mute_audio(), active);
                telem_gfx.set_audio_muted(muted);

                if telem_gfx.take_pending_ram_trim() {
                    let _ = audio::trim_process_working_set();
                }

                if let Some(pool_res) = asset_pool::poll_live_verification(active) {
                    telem_gfx.set_asset_pool_status(pool_res.measured_mib, pool_res.verified);
                    let (level, message) = if pool_res.verified {
                        (
                            LogLevel::Info,
                            format!(
                                "Verified {} FFXI asset pool ({} MiB / {} bytes, boundary-tag chain valid)",
                                pool_res.requested.short_label(),
                                pool_res.measured_mib,
                                pool_res.measured_bytes,
                            ),
                        )
                    } else {
                        (
                            LogLevel::Warn,
                            format!(
                                "FFXiMain asset pool allocated {} MiB ({} bytes) instead of requested {} — falling back safely",
                                pool_res.measured_mib,
                                pool_res.measured_bytes,
                                pool_res.requested.short_label(),
                            ),
                        )
                    };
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
                    last_frames = 0;
                    last_draw_frames = 0;
                    last_fps_sample_at = std::time::Instant::now();
                    last_flags = default_telem_flags();
                    last_title = None;
                    audio_muter.reset_for_next_game();
                }

                let now = std::time::Instant::now();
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
}
