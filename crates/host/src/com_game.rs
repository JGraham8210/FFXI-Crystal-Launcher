//! 32-bit x86 game-launch orchestration for `FFXi.dll`, `FFXiMain.dll`, graphics wrappers,
//! Windower 4 / Ashita v4 hook layers, and idle module preloading.

use crate::com::{
    find_d3d8_in_dir, PreloadCacheKey, CLSID_FFXI_ENTRY, ENV_ASHITA_INJECTED, IID_IFFXI_ENTRY,
};
use crate::com_util::com_call;
use crate::com_util::win::{com_create_from_dll, com_release};
use crate::d3d8::GfxRuntimeState;
use crate::iat::module_image_slice;
use crate::layout::FfxiLayout;
use crate::os_hooks::{
    clear_hooked_modules, encode_pool_size, evict_unloaded_module,
    install_loader_hooks_in_module, install_module_hooks, install_xiris_wine_helper_hook,
    try_claim_hooked_module, SessionAssetPoolGuard, ACTIVE_XINPUT_SLOT, PRELOADED_FFXI_MAIN,
    SESSION_POOL_PREPARED, SESSION_POOL_TARGET, SUPPRESS_IDLE_DLL_HOOKS,
};
use crate::polcore_bridge::win32::PolCoreSession;
use crate::win32_util::win::{path_to_wide_nul, resolve_system_proc};
use crate::win32_util::x86::load_dll_altered_search;
use crate::windower_mmf::build_windower_mmf;
use crate::windower_mmf::win32::WindowerMmfGuard;
use crystal_ipc::{GraphicsWrapper, HookLayer, LaunchSpec, LogLevel, RuntimeStage};
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::Com::CoFreeUnusedLibraries;
use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE, WM_QUIT,
};

/// RAII guard calling `kernel32!SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)`
/// while FFXI is running and clearing back to `ES_CONTINUOUS` on exit (matching stock `pol.exe`).
struct ExecutionStateGuard {
    set_state: Option<unsafe extern "system" fn(u32) -> u32>,
}

impl ExecutionStateGuard {
    unsafe fn acquire() -> Self {
        const ES_CONTINUOUS: u32 = 0x8000_0000;
        const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
        unsafe {
            let set_state = resolve_system_proc(c"kernel32.dll", c"SetThreadExecutionState")
                .map(|p| std::mem::transmute::<_, unsafe extern "system" fn(u32) -> u32>(p));
            if let Some(f) = set_state {
                let _ = f(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            }
            Self { set_state }
        }
    }
}

impl Drop for ExecutionStateGuard {
    fn drop(&mut self) {
        const ES_CONTINUOUS: u32 = 0x8000_0000;
        if let Some(f) = self.set_state {
            unsafe {
                let _ = f(ES_CONTINUOUS);
            }
        }
    }
}

/// Preload the exact `d3d8.dll` proxy matching `wrapper` before Windower/Ashita and `FFXiMain.dll` load.
pub(crate) unsafe fn preload_d3d8_proxy<FLog>(
    wrapper: GraphicsWrapper,
    emit_log: &mut FLog,
) -> *mut c_void
where
    FLog: FnMut(LogLevel, &str, String),
{
    unsafe {
        match wrapper {
            GraphicsWrapper::Native | GraphicsWrapper::DxvkD3d8 => {
                crate::d3d8_hooks::set_expected_wrapper_module(std::ptr::null_mut());
                std::ptr::null_mut()
            }
            GraphicsWrapper::DgVoodoo2 | GraphicsWrapper::XIris => {
                let Some(target) = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().and_then(find_d3d8_in_dir))
                else {
                    emit_log(
                        LogLevel::Warn,
                        "d3d8",
                        format!(
                            "{} selected, but managed d3d8.dll was not found beside pol.exe",
                            wrapper.label()
                        ),
                    );
                    crate::d3d8_hooks::set_expected_wrapper_module(std::ptr::null_mut());
                    return std::ptr::null_mut();
                };
                let h = load_dll_altered_search(&target);
                crate::d3d8_hooks::set_expected_wrapper_module(h);
                let (lvl, verb) = if !h.is_null() {
                    (LogLevel::Info, "Preloaded")
                } else {
                    (LogLevel::Warn, "Failed to preload")
                };
                emit_log(
                    lvl,
                    "d3d8",
                    format!("{verb} managed {} d3d8.dll ('{}')", wrapper.label(), target.display()),
                );
                if wrapper == GraphicsWrapper::XIris {
                    install_xiris_wine_helper_hook(h, emit_log);
                }
                h
            }
        }
    }
}

pub(crate) unsafe fn pump_win32_messages() {
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            if msg.message == WM_QUIT {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe fn switch_cwd<FLog>(dir: &Path, label: &str, emit_log: &mut FLog)
where
    FLog: FnMut(LogLevel, &str, String),
{
    unsafe {
        let w_dir = path_to_wide_nul(dir);
        if SetCurrentDirectoryW(w_dir.as_ptr()) != 0 {
            emit_log(
                LogLevel::Info,
                "com",
                format!("Switched process CWD ({label}) -> '{}'", dir.display()),
            );
        } else {
            emit_log(
                LogLevel::Warn,
                "com",
                format!("SetCurrentDirectoryW('{}') failed ({label})", dir.display()),
            );
        }
    }
}

/// Arm registry virtualization, loader hooks, and atomic config guard for a loaded hook module.
unsafe fn arm_loaded_hook_module(h_hook: *mut c_void, patch_config_self: bool) {
    unsafe {
        if !h_hook.is_null() {
            crate::config_guard::win32::register_loaded_hook_module_root(h_hook);
            crate::regvirt::win32_hooks::install_in_module(h_hook);
            if patch_config_self {
                crate::config_guard::win32::install_in_module(h_hook);
            }
            install_loader_hooks_in_module(h_hook);
        }
        crate::config_guard::win32::install_hook_modules();
        crate::regvirt::win32_hooks::install_all();
    }
}

/// Attach Windower 4 or Ashita v4 at most once per `pol.exe` process.
pub(crate) unsafe fn attach_hook_layer_once<FLog>(
    spec: &LaunchSpec,
    windower_guard: &mut Option<WindowerMmfGuard>,
    emit_log: &mut FLog,
) -> Result<(), String>
where
    FLog: FnMut(LogLevel, &str, String),
{
    unsafe {
        match spec.hook {
            HookLayer::Vanilla => {}
            HookLayer::Windower4 => {
                let Some(ref hook_path) = spec.hook_dll_path else {
                    emit_log(
                        LogLevel::Warn,
                        "hook",
                        "Windower 4 selected but Hook.dll path not configured — continuing Vanilla"
                            .into(),
                    );
                    return Ok(());
                };
                let p = Path::new(hook_path);
                if !p.is_file() {
                    emit_log(
                        LogLevel::Warn,
                        "hook",
                        format!("Windower 4 Hook.dll not found at '{}' — continuing Vanilla", p.display()),
                    );
                    return Ok(());
                }
                let windower_dir = p.parent().unwrap_or_else(|| Path::new("."));
                crate::config_guard::win32::init_root(windower_dir);
                let mmf = build_windower_mmf(spec, windower_dir);
                crate::regvirt::sync_windower_display_to_virtual_registry(
                    mmf.width,
                    mmf.height,
                    mmf.ui_width,
                    mmf.ui_height,
                    mmf.fullscreen,
                    mmf.borderless,
                );
                let (guard, h_hook) = WindowerMmfGuard::publish_and_load_hook(p, &mmf)?;
                arm_loaded_hook_module(h_hook, true);
                *windower_guard = Some(guard);
                emit_log(
                    LogLevel::Info,
                    "hook",
                    format!(
                        "Published WindowerMMFSettingsHandler (profile='{}'), synced virtual registry, armed atomic config guard, and attached '{}'",
                        spec.windower_profile.as_deref().unwrap_or("default"),
                        p.display()
                    ),
                );
            }
            HookLayer::Ashita4 => {
                if let Some(ref hook_path) = spec.hook_dll_path {
                    let p = Path::new(hook_path);
                    let ashita_dir = if p.is_file() {
                        p.parent().unwrap_or_else(|| Path::new("."))
                    } else {
                        p
                    };
                    crate::config_guard::win32::init_root(ashita_dir);
                }
                if std::env::var(ENV_ASHITA_INJECTED).is_ok() {
                    arm_loaded_hook_module(GetModuleHandleA(c"Ashita.dll".as_ptr().cast()), false);
                    emit_log(
                        LogLevel::Info,
                        "hook",
                        "Ashita v4 attached via Ashita-cli bootstrapper (atomic config guard & registry hooks armed)".into(),
                    );
                } else if let Some(ref hook_path) = spec.hook_dll_path {
                    let p = Path::new(hook_path);
                    if p.is_file() {
                        let h_hook = load_dll_altered_search(p);
                        if !h_hook.is_null() {
                            arm_loaded_hook_module(h_hook, true);
                            emit_log(
                                LogLevel::Info,
                                "hook",
                                format!(
                                    "Loaded Ashita v4 module '{}' (atomic config guard & registry hooks armed)",
                                    p.display()
                                ),
                            );
                        } else {
                            emit_log(
                                LogLevel::Warn,
                                "hook",
                                format!(
                                    "Failed to load Ashita.dll '{}' directly (configure Ashita-cli.exe directory for full bootstrap)",
                                    p.display()
                                ),
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Modules preloaded while parked in `RuntimeStage::SignedIn` idle so `StartGame` skips cold
/// DLL mapping and `FfxiLayout::scan`. Automatically freed in reverse dependency order on drop.
pub(crate) struct PreloadedGameDlls {
    pub key: PreloadCacheKey,
    pub d3d8_preloaded: bool,
    h_d3d8: *mut c_void,
    h_ffxi: *mut c_void,
    h_main: *mut c_void,
    layout: Option<FfxiLayout>,
}

impl PreloadedGameDlls {
    pub(crate) unsafe fn preload<FLog>(
        spec: &LaunchSpec,
        hooks_attached: bool,
        emit_log: &mut FLog,
    ) -> Self
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        struct SuppressIdleGuard;
        impl Drop for SuppressIdleGuard {
            fn drop(&mut self) {
                SUPPRESS_IDLE_DLL_HOOKS.store(false, Ordering::Release);
            }
        }

        let ffxi_dir = Path::new(&spec.virtual_config.ffxi_dir);
        let key = PreloadCacheKey::new(spec.wrapper, &spec.virtual_config.ffxi_dir);

        unsafe {
            let (d3d8_preloaded, h_d3d8) = if !hooks_attached {
                (true, preload_d3d8_proxy(spec.wrapper, emit_log))
            } else {
                (false, std::ptr::null_mut())
            };

            SUPPRESS_IDLE_DLL_HOOKS.store(true, Ordering::Release);
            let _suppress_guard = SuppressIdleGuard;

            let load_if_exists = |name: &str| {
                let p = ffxi_dir.join(name);
                if p.is_file() {
                    load_dll_altered_search(&p)
                } else {
                    std::ptr::null_mut()
                }
            };
            let h_ffxi = load_if_exists("FFXi.dll");
            let h_main = load_if_exists("FFXiMain.dll");
            let layout = (!h_main.is_null())
                .then(|| module_image_slice(h_main).map(|slice| FfxiLayout::scan(h_main as usize, slice)))
                .flatten();

            emit_log(
                LogLevel::Info,
                "com",
                format!(
                    "Preloaded idle game modules (d3d8={}, ffxi={}, ffximain={}, layout={})",
                    !h_d3d8.is_null() || hooks_attached,
                    !h_ffxi.is_null(),
                    !h_main.is_null(),
                    layout.is_some(),
                ),
            );

            Self {
                key,
                d3d8_preloaded,
                h_d3d8,
                h_ffxi,
                h_main,
                layout,
            }
        }
    }

    pub(crate) fn detach_d3d8_ownership(&mut self) {
        self.h_d3d8 = std::ptr::null_mut();
    }

    fn take_game_modules(&mut self) -> (*mut c_void, *mut c_void, Option<FfxiLayout>) {
        let h_ffxi = std::mem::replace(&mut self.h_ffxi, std::ptr::null_mut());
        let h_main = std::mem::replace(&mut self.h_main, std::ptr::null_mut());
        let layout = self.layout.take();
        self.h_d3d8 = std::ptr::null_mut();
        (h_ffxi, h_main, layout)
    }
}

impl Drop for PreloadedGameDlls {
    fn drop(&mut self) {
        unsafe {
            let mut freed_any = false;
            for slot in [&mut self.h_main, &mut self.h_ffxi] {
                if !slot.is_null() {
                    let _ = FreeLibrary(*slot);
                    evict_unloaded_module(*slot);
                    *slot = std::ptr::null_mut();
                    freed_any = true;
                }
            }
            if !self.h_d3d8.is_null() {
                let _ = FreeLibrary(self.h_d3d8);
                self.h_d3d8 = std::ptr::null_mut();
                crate::d3d8_hooks::set_expected_wrapper_module(std::ptr::null_mut());
                freed_any = true;
            }
            if freed_any {
                CoFreeUnusedLibraries();
            }
        }
    }
}

pub(crate) struct GameExitStatus {
    pub pol_exit_code: i32,
    pub pol_exit_msg: String,
    pub is_error_exit: bool,
}

/// Load (or reuse preloaded) `FFXi.dll` + `FFXiMain.dll`, run one `IFFXiEntry::GameStart`,
/// and unload both modules afterward so Keep-Signed-In relaunches start from fresh static state.
pub(crate) unsafe fn run_single_game<FLog>(
    spec: &LaunchSpec,
    pol_session: &mut PolCoreSession,
    mut preloaded: Option<PreloadedGameDlls>,
    gfx: &Arc<GfxRuntimeState>,
    emit_log: &mut FLog,
    emit_stage: &Arc<dyn Fn(RuntimeStage) + Send + Sync>,
) -> Result<GameExitStatus, String>
where
    FLog: FnMut(LogLevel, &str, String),
{
    struct ModuleCleanup {
        h_main: *mut c_void,
        h_ffxi: *mut c_void,
    }
    impl Drop for ModuleCleanup {
        fn drop(&mut self) {
            PRELOADED_FFXI_MAIN.store(0, Ordering::SeqCst);
            ACTIVE_XINPUT_SLOT.store(u8::MAX, Ordering::Relaxed);
            unsafe {
                if !self.h_main.is_null() {
                    let _ = FreeLibrary(self.h_main);
                }
                if !self.h_ffxi.is_null() {
                    let _ = FreeLibrary(self.h_ffxi);
                }
                CoFreeUnusedLibraries();
            }
            clear_hooked_modules();
        }
    }

    let ffxi_dir = Path::new(&spec.virtual_config.ffxi_dir);
    let ffxi_dll = ffxi_dir.join("FFXi.dll");
    let pol_dir = Path::new(&spec.virtual_config.pol_dir);
    let (pre_ffxi, pre_main, mut pre_layout) = preloaded
        .as_mut()
        .map(PreloadedGameDlls::take_game_modules)
        .unwrap_or((std::ptr::null_mut(), std::ptr::null_mut(), None));
    drop(preloaded);

    unsafe {
        let _exec_state_guard = ExecutionStateGuard::acquire();
        ACTIVE_XINPUT_SLOT.store(u8::MAX, Ordering::Relaxed);
        emit_stage(RuntimeStage::LoadingGame);
        switch_cwd(ffxi_dir, "ffxi", emit_log);

        let h_ffxi = if !pre_ffxi.is_null() {
            pre_ffxi
        } else {
            load_dll_altered_search(&ffxi_dll)
        };
        if h_ffxi.is_null() {
            if !pre_main.is_null() {
                let _ = FreeLibrary(pre_main);
            }
            switch_cwd(pol_dir, "pol-restore", emit_log);
            return Err(format!("LoadLibraryExW('{}') failed", ffxi_dll.display()));
        }
        let mut cleanup = ModuleCleanup {
            h_main: pre_main,
            h_ffxi,
        };
        if try_claim_hooked_module(h_ffxi) {
            install_module_hooks(h_ffxi);
        }

        let mut _auto_login_guard = None;
        let mut _runtime_probe_guard = None;
        SESSION_POOL_TARGET.store(encode_pool_size(spec.asset_pool), Ordering::Release);
        SESSION_POOL_PREPARED.store(false, Ordering::Release);
        let _asset_pool_guard = SessionAssetPoolGuard;
        let ffxi_main_path = ffxi_dir.join("FFXiMain.dll");
        let h_main = if !cleanup.h_main.is_null() {
            cleanup.h_main
        } else if ffxi_main_path.is_file() {
            let h = load_dll_altered_search(&ffxi_main_path);
            cleanup.h_main = h;
            h
        } else {
            std::ptr::null_mut()
        };
        if !h_main.is_null() {
            PRELOADED_FFXI_MAIN.store(h_main as usize, Ordering::SeqCst);
            if try_claim_hooked_module(h_main) {
                install_module_hooks(h_main);
            }
            if crate::private_hooks::is_private_session_active() {
                crate::private_hooks::install_ws2_hooks_in_module(
                    h_main,
                    "FFXiMain.dll",
                    emit_log,
                );
            }
            if let Some(slice) = module_image_slice(h_main) {
                let layout = pre_layout
                    .take()
                    .unwrap_or_else(|| FfxiLayout::scan(h_main as usize, slice));
                emit_log(LogLevel::Info, "layout", layout.summary());

                if spec.asset_pool.is_extended()
                    || crate::asset_pool::win32_pool::was_module_patched(h_main as usize)
                {
                    SESSION_POOL_PREPARED.store(true, Ordering::Release);
                    match crate::asset_pool::win32_pool::prepare(h_main as usize, spec.asset_pool) {
                        Ok(prepared) if spec.asset_pool.is_extended() => {
                            crate::asset_pool::win32_pool::arm_probe(prepared);
                            let reused = if prepared.already_applied { ", reused" } else { "" };
                            emit_log(LogLevel::Info, "pool", format!("Armed {} FFXI asset pool (GnN::MemManager::Init @ +0x{:X}{reused})", spec.asset_pool.short_label(), prepared.init_rva));
                        }
                        Ok(prepared) => emit_log(LogLevel::Info, "pool", format!("Restored stock 192 MiB FFXI asset pool (GnN::MemManager::Init @ +0x{:X})", prepared.init_rva)),
                        Err(err) => emit_log(LogLevel::Warn, "pool", format!("Skipped {} FFXI asset pool ({err}) — launching with stock 192 MiB pool", spec.asset_pool.short_label())),
                    }
                }
                crate::asset_pool::win32_pool::note_session_module(h_main as usize);

                _runtime_probe_guard = Some(crate::d3d8_hooks::arm_ffxi_runtime_probes(layout.runtime_probes));
                if !gfx.is_passthrough_only() {
                    emit_log(LogLevel::Info, "eco", format!(
                        "Eco active (cutscene_probe={}, zone_probe={}, fps_probe={})",
                        layout.runtime_probes.has_cutscene_probe(),
                        layout.runtime_probes.has_zone_probe(),
                        layout.runtime_probes.has_frame_rate_probe(),
                    ));
                }

                if let Some(slot) = spec.auto_login_slot {
                    if layout.menu_ptrs.is_ready() {
                        _auto_login_guard = Some(crate::runtime::win32_input::arm(slot, layout.menu_ptrs, gfx.clone(), emit_stage.clone()));
                        emit_log(LogLevel::Info, "runtime", format!("Auto-Login armed for character slot #{slot} (DirectInput8 + 44-byte menu table)"));
                    } else {
                        emit_log(LogLevel::Warn, "runtime", format!("Auto-Login slot #{slot} skipped: FFXiMain menu table incomplete ({}/7)", layout.menu_ptrs.resolved_count()));
                    }
                }

                if crate::private_hooks::is_private_session_active() {
                    emit_log(
                        LogLevel::Info,
                        "private",
                        format!(
                            "Verified FFXiMain lobby host anchor (present={}); routing via WS2_32 IAT hooks + LsbLobbyProxy",
                            layout.localhost_str.is_some()
                        ),
                    );
                }
            }
        }

        let entry = com_create_from_dll(
            h_ffxi,
            &CLSID_FFXI_ENTRY,
            std::ptr::null_mut(),
            &IID_IFFXI_ENTRY,
        )
        .map_err(|e| e.describe("FFXi.dll", "{989D790D}", "IFFXiEntry"))?;

        let mut msg = [0u32; 128];
        msg[0] = 28;
        msg[1] = 512;
        let iid_bytes: [u8; 16] = std::mem::transmute(pol_session.iid);
        for (i, chunk) in iid_bytes.as_chunks::<4>().0.iter().enumerate() {
            msg[2 + i] = u32::from_le_bytes(*chunk);
        }
        msg[6] = 0;

        if !spec.target.is_private() {
            pol_session.finish_game_status_transition();
        }
        pol_session.prepare_for_game();

        emit_stage(RuntimeStage::Lobby);
        emit_log(
            LogLevel::Info,
            "com",
            format!(
                "Entering IFFXiEntry::GameStart (region={}) — launching FINAL FANTASY XI",
                pol_session.region.label()
            ),
        );

        let rc = com_call!(
            entry,
            3,
            (pol_session.p_polcore => *mut c_void, msg.as_mut_ptr() => *mut u32) -> i32
        );
        let (pol_exit_code, pol_exit_msg) = pol_session.exit_status();
        let frames = gfx.frame_count.load(Ordering::Relaxed);
        let is_error_exit = !pol_exit_msg.is_empty() || !matches!(pol_exit_code, 0 | -14 | -15);

        emit_log(
            if is_error_exit { LogLevel::Warn } else { LogLevel::Info },
            "com",
            format!(
                "Returned from IFFXiEntry::GameStart (rc={rc}, pol_exit={pol_exit_code}, pol_msg='{pol_exit_msg}', frames={frames})"
            ),
        );

        com_release(entry);
        drop(_auto_login_guard);
        drop(_runtime_probe_guard);
        drop(_asset_pool_guard);
        drop(cleanup);
        gfx.reset_for_next_game();
        switch_cwd(pol_dir, "pol-restore", emit_log);
        pump_win32_messages();

        Ok(GameExitStatus {
            pol_exit_code,
            pol_exit_msg,
            is_error_exit,
        })
    }
}
