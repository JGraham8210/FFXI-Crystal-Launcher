//! Live per-process Core Audio background muting, Ghost RAM working-set trimming,
//! and process CPU / resident-memory telemetry sampling.
//!
//! Runs strictly on the background telemetry thread (never on `FFXiMain`'s D3D8 render thread)
//! and restores unmuted audio state before process exit so the Windows Audio Session policy
//! store never persists a sticky mute across launches.

/// Tracks the last applied per-process mute state so COM calls only fire on transitions
/// (plus one initial post-audio-init sync after FFXI opens DirectSound).
pub struct SessionAudioMuter {
    applied_muted: Option<bool>,
    post_frame_synced: bool,
    #[cfg(windows)]
    _com_guard: Option<crate::com_util::win::ComInitGuard>,
}

impl Default for SessionAudioMuter {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionAudioMuter {
    pub fn new() -> Self {
        #[cfg(windows)]
        let _com_guard = unsafe { crate::com_util::win::ComInitGuard::init_mta().ok() };
        Self {
            applied_muted: None,
            post_frame_synced: false,
            #[cfg(windows)]
            _com_guard,
        }
    }

    /// Synchronize the process's OS audio session mute flag with `want_muted`.
    /// Returns the currently applied mute state (`true` if muted).
    pub fn sync(&mut self, want_muted: bool, game_active: bool) -> bool {
        // Never spin up a phantom WASAPI session on parked/unmuted pre-game hosts.
        if !game_active && !want_muted && self.applied_muted.is_none() {
            return false;
        }
        let needs_post_init_retry = game_active && !self.post_frame_synced;
        if self.applied_muted == Some(want_muted) && !needs_post_init_retry {
            return want_muted;
        }
        #[cfg(windows)]
        {
            if win32_audio::set_current_process_muted(want_muted) {
                self.applied_muted = Some(want_muted);
                if game_active {
                    self.post_frame_synced = true;
                }
                return want_muted;
            }
            // If DirectSound has not created its session yet, retry on the next tick.
            self.applied_muted.unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            self.applied_muted = Some(want_muted);
            if game_active {
                self.post_frame_synced = true;
            }
            want_muted
        }
    }

    /// Reset post-DirectSound sync state before relaunching FFXI in a Keep-Signed-In host.
    pub fn reset_for_next_game(&mut self) {
        self.post_frame_synced = false;
    }

    /// Ensure the audio session is left unmuted before `pol.exe` exits.
    pub fn restore_unmuted(&mut self) {
        if self.applied_muted == Some(true) {
            #[cfg(windows)]
            let _ = win32_audio::set_current_process_muted(false);
            self.applied_muted = Some(false);
        }
    }
}

/// Synchronously unmute this process on any thread right before `TerminateProcess` so Windows'
/// per-app Volume Mixer policy store never persists a sticky mute across force-terminated launches.
pub fn force_unmute_current_process() {
    #[cfg(windows)]
    unsafe {
        let _com = crate::com_util::win::ComInitGuard::init_mta().ok();
        let _ = win32_audio::set_current_process_muted(false);
    }
}

impl Drop for SessionAudioMuter {
    fn drop(&mut self) {
        self.restore_unmuted();
    }
}

/// Release idle resident pages when a Ghost box hides off-taskbar.
/// Loaded strictly from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
pub fn trim_process_working_set() -> bool {
    #[cfg(windows)]
    {
        unsafe { win32_audio::trim_working_set() }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Low-overhead 1 Hz sampler for process CPU percentage and resident working-set RAM (MiB).
pub struct ProcessMetricsSampler {
    #[cfg(windows)]
    last_proc_100ns: Option<u64>,
    #[cfg(windows)]
    last_wall: Option<std::time::Instant>,
    #[cfg(windows)]
    cpu_count: f32,
}

impl Default for ProcessMetricsSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMetricsSampler {
    pub fn new() -> Self {
        #[cfg(windows)]
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as f32)
            .unwrap_or(1.0)
            .max(1.0);
        Self {
            #[cfg(windows)]
            last_proc_100ns: None,
            #[cfg(windows)]
            last_wall: None,
            #[cfg(windows)]
            cpu_count,
        }
    }

    /// Sample `(cpu_percent_0_to_100, ram_working_set_mib)`.
    pub fn sample(&mut self) -> (f32, u32) {
        #[cfg(windows)]
        {
            let ram_mb = unsafe { win32_audio::query_working_set_mb() };
            let now = std::time::Instant::now();
            let cur_proc = unsafe { crate::win32_util::win::query_process_times().map(|(_, cpu)| cpu) };
            let cpu_pct = match (cur_proc, self.last_proc_100ns, self.last_wall) {
                (Some(cur), Some(prev), Some(prev_wall)) => {
                    let wall_100ns = now.saturating_duration_since(prev_wall).as_nanos() as f64 / 100.0;
                    if wall_100ns > 1_000.0 {
                        let delta_proc = cur.saturating_sub(prev) as f64;
                        ((delta_proc / (wall_100ns * self.cpu_count as f64)) * 100.0)
                            .clamp(0.0, 100.0) as f32
                    } else {
                        0.0
                    }
                }
                _ => 0.0,
            };
            if cur_proc.is_some() {
                self.last_proc_100ns = cur_proc;
                self.last_wall = Some(now);
            }
            (cpu_pct, ram_mb)
        }
        #[cfg(not(windows))]
        {
            (0.0, 0)
        }
    }
}

#[cfg(windows)]
mod win32_audio {
    use crate::com_util::win::{co_create_instance, com_qi, com_release};
    use crate::com_util::{
        com_call, ComGuid, CLSID_MM_DEVICE_ENUMERATOR, IID_IMM_DEVICE_ENUMERATOR,
    };
    use crate::win32_util::win::resolve_system_proc;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{BOOL, HANDLE};
    use windows_sys::Win32::System::Com::CLSCTX_ALL;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};

    const E_RENDER: u32 = 0;
    const E_CONSOLE: u32 = 0;
    const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;

    /// `IID_IAudioSessionManager2` `{77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F}`
    const IID_IAUDIO_SESSION_MANAGER2: ComGuid =
        ComGuid::new(0x77AA_99A0, 0x1BD6, 0x484F, [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F]);
    /// `IID_IAudioSessionManager` `{BFA971F1-4D5E-40BB-935E-967039BFBEE4}`
    const IID_IAUDIO_SESSION_MANAGER: ComGuid =
        ComGuid::new(0xBFA9_71F1, 0x4D5E, 0x40BB, [0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4]);
    /// `IID_IAudioSessionControl2` `{BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D}`
    const IID_IAUDIO_SESSION_CONTROL2: ComGuid =
        ComGuid::new(0xBFB7_FF88, 0x7239, 0x4FC9, [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D]);
    /// `IID_ISimpleAudioVolume` `{87CE5498-68D6-44E5-9215-6DA47EF883D8}`
    const IID_ISIMPLE_AUDIO_VOLUME: ComGuid =
        ComGuid::new(0x87CE_5498, 0x68D6, 0x44E5, [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8]);

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    unsafe fn apply_and_release_volume(vol: *mut c_void, muted: bool) -> bool {
        if vol.is_null() {
            return false;
        }
        unsafe {
            // ISimpleAudioVolume::SetMute (slot 5)
            let ok = com_call!(
                vol,
                5,
                (i32::from(muted) => BOOL, std::ptr::null() => *const ComGuid) -> i32
            ) >= 0;
            com_release(vol);
            ok
        }
    }

    unsafe fn mute_sessions_on_device(
        device: *mut c_void,
        my_pid: u32,
        muted: bool,
        include_default_session: bool,
    ) -> bool {
        unsafe {
            // IMMDevice::Activate (slot 3) -> IAudioSessionManager2 (fallback IAudioSessionManager)
            let mut mgr: *mut c_void = std::ptr::null_mut();
            let mut is_mgr2 = false;
            for (iid, v2) in [(&IID_IAUDIO_SESSION_MANAGER2, true), (&IID_IAUDIO_SESSION_MANAGER, false)] {
                if com_call!(
                    device,
                    3,
                    (iid as *const ComGuid => *const ComGuid, CLSCTX_ALL => u32, std::ptr::null_mut() => *mut c_void, &mut mgr => *mut *mut c_void) -> i32
                ) >= 0 && !mgr.is_null()
                {
                    is_mgr2 = v2;
                    break;
                }
            }
            if mgr.is_null() {
                return false;
            }

            let mut applied_any = false;
            // 1. Enumerate active sessions via IAudioSessionManager2::GetSessionEnumerator (slot 5).
            if is_mgr2 {
                let mut sess_enum: *mut c_void = std::ptr::null_mut();
                if com_call!(mgr, 5, (&mut sess_enum => *mut *mut c_void) -> i32) >= 0
                    && !sess_enum.is_null()
                {
                    let mut count = 0i32;
                    if com_call!(sess_enum, 3, (&mut count => *mut i32) -> i32) >= 0 && count > 0 {
                        for i in 0..count.min(256) {
                            let mut ctrl: *mut c_void = std::ptr::null_mut();
                            if com_call!(sess_enum, 4, (i => i32, &mut ctrl => *mut *mut c_void) -> i32) < 0
                                || ctrl.is_null()
                            {
                                continue;
                            }
                            let mut ctrl2: *mut c_void = std::ptr::null_mut();
                            if com_qi(ctrl, &IID_IAUDIO_SESSION_CONTROL2, &mut ctrl2) >= 0 && !ctrl2.is_null() {
                                // IAudioSessionControl2::GetProcessId (slot 14); require exact S_OK.
                                let mut spid = 0u32;
                                if com_call!(ctrl2, 14, (&mut spid => *mut u32) -> i32) == 0 && spid == my_pid {
                                    let mut vol: *mut c_void = std::ptr::null_mut();
                                    if com_qi(ctrl, &IID_ISIMPLE_AUDIO_VOLUME, &mut vol) >= 0 {
                                        applied_any |= apply_and_release_volume(vol, muted);
                                    }
                                }
                                com_release(ctrl2);
                            }
                            com_release(ctrl);
                        }
                    }
                    com_release(sess_enum);
                }
            }

            // 2. Default endpoint fallback via IAudioSessionManager::GetSimpleAudioVolume (slot 4).
            if include_default_session {
                let mut default_vol: *mut c_void = std::ptr::null_mut();
                if com_call!(
                    mgr,
                    4,
                    (std::ptr::null() => *const ComGuid, 0u32 => u32, &mut default_vol => *mut *mut c_void) -> i32
                ) >= 0
                {
                    applied_any |= apply_and_release_volume(default_vol, muted);
                }
            }

            com_release(mgr);
            applied_any
        }
    }

    /// Mute or unmute all WASAPI audio sessions owned by the current `pol.exe` process across
    /// every active render endpoint plus the default console render endpoint fallback.
    pub fn set_current_process_muted(muted: bool) -> bool {
        unsafe {
            let Some(enumerator) =
                co_create_instance(&CLSID_MM_DEVICE_ENUMERATOR, &IID_IMM_DEVICE_ENUMERATOR)
            else {
                return false;
            };
            let my_pid = GetCurrentProcessId();
            let mut applied_any = false;

            // 1. IMMDeviceEnumerator::EnumAudioEndpoints (slot 3)
            let mut collection: *mut c_void = std::ptr::null_mut();
            if com_call!(
                enumerator,
                3,
                (E_RENDER => u32, DEVICE_STATE_ACTIVE => u32, &mut collection => *mut *mut c_void) -> i32
            ) >= 0
                && !collection.is_null()
            {
                let mut dev_count = 0u32;
                if com_call!(collection, 3, (&mut dev_count => *mut u32) -> i32) >= 0 {
                    for i in 0..dev_count.min(32) {
                        let mut dev: *mut c_void = std::ptr::null_mut();
                        if com_call!(collection, 4, (i => u32, &mut dev => *mut *mut c_void) -> i32)
                            >= 0
                            && !dev.is_null()
                        {
                            if mute_sessions_on_device(dev, my_pid, muted, false) {
                                applied_any = true;
                            }
                            com_release(dev);
                        }
                    }
                }
                com_release(collection);
            }

            // 2. IMMDeviceEnumerator::GetDefaultAudioEndpoint (slot 4)
            let mut default_dev: *mut c_void = std::ptr::null_mut();
            if com_call!(
                enumerator,
                4,
                (E_RENDER => u32, E_CONSOLE => u32, &mut default_dev => *mut *mut c_void) -> i32
            ) >= 0
                && !default_dev.is_null()
            {
                if mute_sessions_on_device(default_dev, my_pid, muted, true) {
                    applied_any = true;
                }
                com_release(default_dev);
            }

            com_release(enumerator);
            applied_any
        }
    }

    pub unsafe fn trim_working_set() -> bool {
        unsafe {
            let proc = GetCurrentProcess();
            if let Some(p) = resolve_system_proc(c"kernel32.dll", c"K32EmptyWorkingSet") {
                let empty_ws: unsafe extern "system" fn(HANDLE) -> BOOL = std::mem::transmute(p);
                if empty_ws(proc) != 0 {
                    return true;
                }
            }
            if let Some(p) = resolve_system_proc(c"kernel32.dll", c"SetProcessWorkingSetSize") {
                let set_ws: unsafe extern "system" fn(HANDLE, usize, usize) -> BOOL =
                    std::mem::transmute(p);
                return set_ws(proc, usize::MAX, usize::MAX) != 0;
            }
            false
        }
    }

    pub unsafe fn query_working_set_mb() -> u32 {
        type FnGetMemInfo = unsafe extern "system" fn(HANDLE, *mut ProcessMemoryCounters, u32) -> BOOL;
        unsafe {
            let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            let proc = GetCurrentProcess();
            for (dll, sym) in [
                (c"kernel32.dll", c"K32GetProcessMemoryInfo"),
                (c"psapi.dll", c"GetProcessMemoryInfo"),
            ] {
                if let Some(p) = resolve_system_proc(dll, sym) {
                    let get_info: FnGetMemInfo = std::mem::transmute(p);
                    if get_info(proc, &mut pmc, pmc.cb) != 0 {
                        return (pmc.working_set_size / (1024 * 1024)) as u32;
                    }
                }
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_audio_muter_tracks_transitions_and_unmutes_on_restore() {
        let mut muter = SessionAudioMuter::new();
        assert!(!muter.sync(false, false));
        assert!(muter.sync(true, false));
        // Transition to game_active triggers one post-DirectSound sync while preserving muted state
        assert!(muter.sync(true, true));
        assert!(muter.post_frame_synced);
        muter.restore_unmuted();
        assert_eq!(muter.applied_muted, Some(false));
    }
}
