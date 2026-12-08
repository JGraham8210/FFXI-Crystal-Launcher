//! 32-bit COM and OS hook host for `polcore.dll`, `FFXi.dll`, and `FFXiMain.dll`.
//!
//! Drives headless `polcore.dll` authentication and calls `IFFXiEntry::GameStart(pPolCore, pMsg)`
//! directly without loading PlayOnline Viewer's `app.dll` UI.

use crate::d3d8::GfxRuntimeState;
use crate::input::LatchedPadFilter;
use crate::private::PrivateLaunchPlan;
use crate::regvirt::init_virtual_registry;
use crystal_ipc::{
    EcoMode, GraphicsWrapper, HookLayer, LaunchSpec, LogLevel, ParkSpec, Region, RuntimeStage,
    ServerTarget, VirtualGameConfig,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};

/// Raw 16-byte COM GUID matching Windows binary layout (`Data1`, `Data2`, `Data3`, `Data4`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComGuid {
    pub d1: u32,
    pub d2: u16,
    pub d3: u16,
    pub d4: [u8; 8],
}

impl ComGuid {
    pub const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        Self { d1, d2, d3, d4 }
    }
}

/// `{989D790D-6236-11D4-80E9-00105A81E890}` — `FFXi.dll` entry class.
pub const CLSID_FFXI_ENTRY: ComGuid =
    ComGuid::new(0x989D_790D, 0x6236, 0x11D4, [0x80, 0xE9, 0x00, 0x10, 0x5A, 0x81, 0xE8, 0x90]);

/// `{989D790C-6236-11D4-80E9-00105A81E890}` — `IFFXiEntry` (`GameStart` at vtable slot 3).
pub const IID_IFFXI_ENTRY: ComGuid =
    ComGuid::new(0x989D_790C, 0x6236, 0x11D4, [0x80, 0xE9, 0x00, 0x10, 0x5A, 0x81, 0xE8, 0x90]);

/// `{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}` — `FFXiMain.dll` game application class.
pub const CLSID_FFXI_MAIN: ComGuid =
    ComGuid::new(0x1027_DC46, 0x750D, 0x4B1F, [0x88, 0x34, 0x1D, 0x25, 0xB8, 0xBE, 0xBA, 0xB8]);

/// `{00000001-0000-0000-C000-000000000046}` — standard COM `IClassFactory`.
pub const IID_ICLASS_FACTORY: ComGuid =
    ComGuid::new(0x0000_0001, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);

/// Environment flag set by `crystal-core` when `Ashita-cli.exe` already injected `Ashita.dll`.
pub const ENV_ASHITA_INJECTED: &str = "CRYSTAL_ASHITA_INJECTED";

/// Control commands delivered from the IPC receiver thread to the main COM/STA thread.
pub enum HostControl {
    Park(ParkSpec),
    Launch(LaunchSpec),
    StartGame(LaunchSpec),
    ReadFriendRoster,
    SignOut,
    Shutdown,
}

/// Return `true` when a loaded DLL's filename basename (not parent directory path) is one of
/// FFXI's core modules (`FFXi.dll`, `FFXiMain.dll`, `XInputDll.dll`) requiring host IAT hooks.
pub(crate) fn is_ffxi_hook_target_basename(path: &str) -> bool {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    base.eq_ignore_ascii_case("ffxi.dll")
        || base
            .as_bytes()
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"ffximain"))
        || base
            .as_bytes()
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"xinputdll"))
}

/// Locate a `d3d8.dll` proxy inside `dir` (case-insensitive across Windows and Wine/Linux).
pub(crate) fn find_d3d8_in_dir(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for candidate in ["d3d8.dll", "D3D8.dll"] {
        let p = dir.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    std::fs::read_dir(dir).ok()?.find_map(|entry| {
        let path = entry.ok()?.path();
        let name = path.file_name()?.to_str()?;
        (name.eq_ignore_ascii_case("d3d8.dll") && path.is_file()).then_some(path)
    })
}

/// Extract the leading executable token from a Win32 `lpCommandLine` string (handling quoted and
/// unquoted paths) when `CreateProcessW` is called with `lpApplicationName == NULL`.
pub(crate) fn extract_leading_exe_token(cmd_line: &str) -> Option<&str> {
    let trimmed = cmd_line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let tok = after_quote[..end].trim();
        (!tok.is_empty()).then_some(tok)
    } else {
        let end = trimmed
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(trimmed.len());
        let tok = &trimmed[..end];
        (!tok.is_empty()).then_some(tok)
    }
}

/// Under Wine/Proton, redirect `<xiris_dir>\xiris-helper.exe` (or a bare relative
/// `"xiris-helper.exe"` using `fallback_dir`) to `<xiris_dir>\linux-helper\xiris-helper.exe`
/// when Crystal staged the companion 64-bit `d3d12.dll` (`OpenSharedHandleByName`) shim alongside it.
pub(crate) fn resolve_wine_xiris_helper_redirect_with_base(
    app_name: &str,
    fallback_dir: Option<&Path>,
) -> Option<PathBuf> {
    let trimmed = app_name.trim().trim_matches('"');
    let base = trimmed.rsplit(['\\', '/']).next()?;
    if !base.eq_ignore_ascii_case("xiris-helper.exe") {
        return None;
    }
    let path = Path::new(trimmed);
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => fallback_dir?,
    };
    if parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("linux-helper"))
    {
        return None;
    }
    let helper_dir = parent.join("linux-helper");
    let target_exe = helper_dir.join("xiris-helper.exe");
    let target_shim = helper_dir.join("d3d12.dll");
    (target_exe.is_file() && target_shim.is_file()).then_some(target_exe)
}

#[cfg(test)]
pub(crate) fn resolve_wine_xiris_helper_redirect(app_name: &str) -> Option<PathBuf> {
    resolve_wine_xiris_helper_redirect_with_base(app_name, None)
}

/// Return `true` when the account's virtual `padmode000` explicitly disables gamepad support
/// (first bit is `0`), allowing safe `IDirectInput8::EnumDevices(DI8DEVCLASS_GAMECTRL)` skip.
pub fn pad_config_disabled(cfg: &VirtualGameConfig) -> bool {
    cfg.pad_mode
        .as_deref()
        .and_then(|s| s.chars().find(|&c| c == '0' || c == '1'))
        == Some('0')
}

/// Shared host runtime knobs accessed by IAT hooks.
pub struct HostHookContext {
    pub gfx: Arc<GfxRuntimeState>,
    pub pad_filter: LatchedPadFilter,
    pub block_unfocused_pad: AtomicBool,
}

static HOOK_CTX: OnceLock<Arc<HostHookContext>> = OnceLock::new();

pub fn init_hook_context(gfx: Arc<GfxRuntimeState>, block_unfocused_pad: bool) -> Arc<HostHookContext> {
    let ctx = HOOK_CTX
        .get_or_init(|| {
            Arc::new(HostHookContext {
                gfx,
                pad_filter: LatchedPadFilter::new(),
                block_unfocused_pad: AtomicBool::new(block_unfocused_pad),
            })
        })
        .clone();
    ctx.block_unfocused_pad
        .store(block_unfocused_pad, Ordering::Relaxed);
    ctx
}

/// Latch controller buttons consumed by a global launcher hotkey across all XInput slots.
pub fn consume_pad_buttons(mask: u32) {
    if let Some(ctx) = HOOK_CTX.get() {
        ctx.pad_filter.consume_all_slots((mask & 0xFFFF) as u16);
    }
}

fn spec_region(spec: &LaunchSpec) -> Region {
    match &spec.target {
        ServerTarget::Retail { region } => *region,
        _ => Region::Us,
    }
}

fn apply_spec_runtime<FLog>(
    spec: &LaunchSpec,
    gfx: &Arc<GfxRuntimeState>,
    keep_signed_in: &Arc<AtomicBool>,
    windower_attached: &mut bool,
    emit_log: &mut FLog,
) -> Region
where
    FLog: FnMut(LogLevel, &str, String),
{
    let region = spec_region(spec);
    let is_xiris = spec.wrapper == GraphicsWrapper::XIris;
    gfx.set_passthrough_only(is_xiris);
    let effective_eco = if is_xiris { EcoMode::Full } else { spec.eco };
    gfx.eco.set_mode(effective_eco);
    gfx.eco.set_prevent_idle_priority(spec.prevent_idle_priority);
    gfx.set_desired_window_pos(spec.virtual_config.window_pos);
    gfx.set_desired_window_size(spec.virtual_config.window_size);
    keep_signed_in.store(
        spec.keep_signed_in && !spec.target.is_private(),
        Ordering::Release,
    );
    *windower_attached = spec.hook == HookLayer::Windower4;

    init_virtual_registry(region, &spec.virtual_config);
    let _ctx = init_hook_context(gfx.clone(), spec.block_unfocused_pad);

    let skip_pad_enum = pad_config_disabled(&spec.virtual_config);
    #[cfg(all(windows, target_arch = "x86"))]
    crate::runtime::win32_input::set_skip_gamepad_enum(skip_pad_enum);

    emit_log(
        LogLevel::Info,
        "host",
        format!(
            "Launching '{}' ({}, {}, wrapper={}, {:?}, start_now={}, keep_signed_in={}, skip_pad_enum={})",
            spec.display_name,
            spec.target.short_name(),
            spec.hook.label(),
            spec.wrapper.label(),
            effective_eco,
            spec.start_game_immediately,
            spec.keep_signed_in,
            skip_pad_enum,
        ),
    );
    if is_xiris && spec.eco != EcoMode::Full {
        emit_log(
            LogLevel::Info,
            "d3d8",
            "XIris active: running D3D8 hooks in passthrough mode (Eco draw-skipping disabled)"
                .into(),
        );
    }

    let d = &spec.virtual_config.dwords;
    let dw = |k: &str| d.get(k).map_or_else(|| "-".to_string(), ToString::to_string);
    emit_log(
        LogLevel::Info,
        "regvirt",
        format!(
            "Virtualized {} HKLM PlayOnline/FFXI keys (res={}x{}, bg={}x{}, mode={}, movie={}, ffxi_dir='{}', pol_dir='{}')",
            d.len() + 2,
            dw("0001"),
            dw("0002"),
            dw("0003"),
            dw("0004"),
            dw("0034"),
            dw("0022"),
            spec.virtual_config.ffxi_dir,
            spec.virtual_config.pol_dir,
        ),
    );

    if let Some(plan) = PrivateLaunchPlan::from_target(&spec.target) {
        emit_log(LogLevel::Info, "private", plan.summary());
    }

    region
}

fn wait_for_standby_exit(ctrl_rx: &mpsc::Receiver<HostControl>, shutdown_requested: &AtomicBool) {
    while !shutdown_requested.load(Ordering::Acquire) {
        match ctrl_rx.recv() {
            Ok(HostControl::SignOut | HostControl::Shutdown) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// Drive the full lifecycle of a 32-bit `pol.exe` host process on its COM STA thread.
#[allow(clippy::too_many_arguments)]
pub fn run_host_session<FLog, FOtp>(
    ctrl_rx: &mpsc::Receiver<HostControl>,
    gfx: Arc<GfxRuntimeState>,
    keep_signed_in: Arc<AtomicBool>,
    shutdown_requested: Arc<AtomicBool>,
    windower_attached: &mut bool,
    mut emit_log: FLog,
    emit_stage: Arc<dyn Fn(RuntimeStage) + Send + Sync>,
    emit_roster: impl Fn(Option<Vec<crystal_ipc::RosterEntry>>, Option<u8>),
    mut wait_otp: FOtp,
) -> Result<(), String>
where
    FLog: FnMut(LogLevel, &str, String),
    FOtp: FnMut() -> Option<String>,
{
    let initial = match ctrl_rx.recv() {
        Ok(cmd) => cmd,
        Err(_) => return Ok(()),
    };

    let (initial_park, initial_launch) = match initial {
        HostControl::Park(p) => (Some(p), None),
        HostControl::Launch(s) | HostControl::StartGame(s) => (None, Some(s)),
        HostControl::ReadFriendRoster | HostControl::SignOut | HostControl::Shutdown => {
            return Ok(());
        }
    };

    #[cfg(all(windows, target_arch = "x86"))]
    {
        unsafe {
            win32_boot::run_session_loop(
                initial_park,
                initial_launch,
                ctrl_rx,
                &gfx,
                &keep_signed_in,
                &shutdown_requested,
                windower_attached,
                &mut emit_log,
                &emit_stage,
                &emit_roster,
                &mut wait_otp,
            )
        }
    }

    #[cfg(not(all(windows, target_arch = "x86")))]
    {
        let _ = (&mut wait_otp, &emit_roster);
        let mut spec = if let Some(spec) = initial_launch {
            spec
        } else {
            if let Some(park) = initial_park {
                emit_log(
                    LogLevel::Info,
                    "host",
                    format!("Warm standby parked (non-Win32 stub) for '{}'", park.display_name),
                );
                emit_stage(RuntimeStage::Parked);
            }
            loop {
                match ctrl_rx.recv() {
                    Ok(HostControl::Launch(s) | HostControl::StartGame(s)) => break s,
                    Ok(HostControl::Park(_) | HostControl::ReadFriendRoster) => continue,
                    Ok(HostControl::SignOut | HostControl::Shutdown) | Err(_) => return Ok(()),
                }
            }
        };
        let _ = spec.retail_auth.take();

        let _region = apply_spec_runtime(
            &spec,
            &gfx,
            &keep_signed_in,
            windower_attached,
            &mut emit_log,
        );
        let ffxi_dll = Path::new(&spec.virtual_config.ffxi_dir).join("FFXi.dll");
        if !ffxi_dll.exists() {
            emit_log(
                LogLevel::Warn,
                "com",
                format!(
                    "FFXi.dll not found at '{}' — host standby mode until valid install path is configured",
                    ffxi_dll.display()
                ),
            );
        } else {
            emit_log(
                LogLevel::Warn,
                "com",
                "32-bit COM execution requires i686-pc-windows-gnu build of pol.exe".into(),
            );
        }
        emit_stage(RuntimeStage::HostingPol);
        wait_for_standby_exit(ctrl_rx, &shutdown_requested);
        Ok(())
    }
}

/// Clean end-of-session exit helper: when Windower 4's `Hook.dll` is attached (without Ashita)
/// after POL/FFXI has logged out, terminate with code `0` to avoid Windower's idle `0xC0000409`.
/// When Ashita is loaded on a normal clean exit, use `ExitProcess(0)` so its shutdown hooks run.
pub fn clean_exit(windower_attached: bool) -> ! {
    #[cfg(windows)]
    if windower_attached {
        unsafe {
            use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
            if GetModuleHandleA(c"Ashita.dll".as_ptr().cast()).is_null() {
                TerminateProcess(GetCurrentProcess(), 0);
            }
        }
    }
    let _ = windower_attached;
    std::process::exit(0);
}

/// Unconditional immediate termination used for `HostCommand::ForceTerminate` and the 3.5-second
/// hung-window shutdown watchdog (must NEVER block on `ExitProcess` / loader lock when `FFXiMain`
/// or `Ashita.dll` is wedged on a modal or render thread).
pub fn force_exit() -> ! {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        TerminateProcess(GetCurrentProcess(), 0);
    }
    std::process::exit(0);
}

#[cfg(all(windows, target_arch = "x86"))]
mod win32_boot {
    use super::*;
    use crate::iat::{
        module_image_slice, patch_iat_all_modules, patch_iat_by_target_in_module,
        patch_iat_in_module,
    };
    use crate::layout::FfxiLayout;
    use crate::polcore_bridge::win32::PolCoreSession;
    use crate::windower_mmf::build_windower_mmf;
    use crate::windower_mmf::win32::WindowerMmfGuard;
    use std::ffi::{c_void, CStr, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{FreeLibrary, BOOL, HANDLE};
    use windows_sys::Win32::System::Com::{CoFreeUnusedLibraries, CoInitialize, CoUninitialize};
    use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleA, GetModuleHandleExW, GetProcAddress, LoadLibraryExW,
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::Threading::{IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE, WM_QUIT,
    };

    type FnSetPriorityClass = unsafe extern "system" fn(HANDLE, u32) -> BOOL;
    type FnCreateMutexA = unsafe extern "system" fn(*const c_void, BOOL, *const u8) -> HANDLE;
    type FnLoadLibraryA = unsafe extern "system" fn(*const u8) -> *mut c_void;
    type FnLoadLibraryW = unsafe extern "system" fn(*const u16) -> *mut c_void;
    type FnLoadLibraryExA = unsafe extern "system" fn(*const u8, HANDLE, u32) -> *mut c_void;
    type FnLoadLibraryExW = unsafe extern "system" fn(*const u16, HANDLE, u32) -> *mut c_void;
    type FnFreeLibrary = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnCreateProcessW = unsafe extern "system" fn(
        *const u16,
        *mut u16,
        *const c_void,
        *const c_void,
        BOOL,
        u32,
        *const c_void,
        *const u16,
        *const c_void,
        *mut c_void,
    ) -> BOOL;
    type FnXInputGetState = unsafe extern "system" fn(u32, *mut XInputState) -> u32;
    type FnCoCreateInstance = unsafe extern "system" fn(
        *const ComGuid,
        *mut c_void,
        u32,
        *const ComGuid,
        *mut *mut c_void,
    ) -> i32;
    type FnDllGetClassObject =
        unsafe extern "system" fn(*const ComGuid, *const ComGuid, *mut *mut c_void) -> i32;
    type FnCreateInstance = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const ComGuid,
        *mut *mut c_void,
    ) -> i32;
    type FnGameStart = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32;

    #[repr(C)]
    struct XInputGamepad {
        w_buttons: u16,
        b_left_trigger: u8,
        b_right_trigger: u8,
        s_thumb_lx: i16,
        s_thumb_ly: i16,
        s_thumb_rx: i16,
        s_thumb_ry: i16,
    }

    #[repr(C)]
    struct XInputState {
        dw_packet_number: u32,
        gamepad: XInputGamepad,
    }

    static ORIG_SET_PRIORITY: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_MUTEX_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_LOAD_LIBRARY_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_LOAD_LIBRARY_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_LOAD_LIBRARY_EX_A: AtomicUsize = AtomicUsize::new(0);
    static ORIG_LOAD_LIBRARY_EX_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_FREE_LIBRARY: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CREATE_PROCESS_W: AtomicUsize = AtomicUsize::new(0);
    static ORIG_XINPUT_1_3: AtomicUsize = AtomicUsize::new(0);
    static ORIG_XINPUT_1_4: AtomicUsize = AtomicUsize::new(0);
    static ORIG_XINPUT_9_1_0: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CO_CREATE_INSTANCE: AtomicUsize = AtomicUsize::new(0);
    static PRELOADED_FFXI_MAIN: AtomicUsize = AtomicUsize::new(0);
    static HOOKED_MODULES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    fn is_module_hooked(module: *mut c_void) -> bool {
        let addr = module as usize;
        HOOKED_MODULES.lock().is_ok_and(|list| list.contains(&addr))
    }

    fn try_claim_hooked_module(module: *mut c_void) -> bool {
        let addr = module as usize;
        if let Ok(mut list) = HOOKED_MODULES.lock() {
            if list.contains(&addr) {
                return false;
            }
            list.push(addr);
            true
        } else {
            true
        }
    }

    fn evict_unloaded_module(module: *mut c_void) {
        let addr = module as usize;
        if let Ok(mut list) = HOOKED_MODULES.lock() {
            list.retain(|&m| m != addr);
        }
    }

    fn clear_hooked_modules() {
        if let Ok(mut list) = HOOKED_MODULES.lock() {
            list.clear();
        }
    }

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
                let k32 = GetModuleHandleA(c"kernel32.dll".as_ptr().cast());
                let set_state = (!k32.is_null())
                    .then(|| GetProcAddress(k32, c"SetThreadExecutionState".as_ptr().cast()))
                    .flatten()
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

    unsafe fn is_running_under_wine() -> bool {
        unsafe {
            let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
            !ntdll.is_null() && GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast()).is_some()
        }
    }

    unsafe extern "system" fn hook_create_process_w(
        app_name: *const u16,
        cmd_line: *mut u16,
        proc_attrs: *const c_void,
        thread_attrs: *const c_void,
        inherit_handles: BOOL,
        creation_flags: u32,
        env: *const c_void,
        current_dir: *const u16,
        startup_info: *const c_void,
        proc_info: *mut c_void,
    ) -> BOOL {
        let orig = ORIG_CREATE_PROCESS_W.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnCreateProcessW = std::mem::transmute(orig);
            let candidate = wide_ptr_to_string(app_name).or_else(|| {
                wide_ptr_to_string(cmd_line as *const u16)
                    .and_then(|cl| extract_leading_exe_token(&cl).map(str::to_string))
            });
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf));
            if let Some(raw_app) = candidate
                && let Some(redirected) =
                    resolve_wine_xiris_helper_redirect_with_base(&raw_app, exe_dir.as_deref())
            {
                let wide_app: Vec<u16> = OsStr::new(&redirected)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                return f(
                    wide_app.as_ptr(),
                    cmd_line,
                    proc_attrs,
                    thread_attrs,
                    inherit_handles,
                    creation_flags,
                    env,
                    current_dir,
                    startup_info,
                    proc_info,
                );
            }
            f(
                app_name,
                cmd_line,
                proc_attrs,
                thread_attrs,
                inherit_handles,
                creation_flags,
                env,
                current_dir,
                startup_info,
                proc_info,
            )
        }
    }

    unsafe fn install_xiris_wine_helper_hook<FLog>(d3d8_mod: *mut c_void, emit_log: &mut FLog)
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        if d3d8_mod.is_null() {
            return;
        }
        unsafe {
            if !is_running_under_wine() {
                return;
            }
            if let Some(orig) = patch_iat_in_module(
                d3d8_mod,
                "KERNEL32.dll",
                "CreateProcessW",
                hook_create_process_w as *const c_void,
            ) {
                let _ = ORIG_CREATE_PROCESS_W.compare_exchange(
                    0,
                    orig as usize,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                emit_log(
                    LogLevel::Info,
                    "d3d8",
                    "Armed Wine xiris-helper.exe redirect -> linux-helper/ (64-bit OpenSharedHandleByName d3d12 shim)".into(),
                );
            }
        }
    }

    /// Preload the exact `d3d8.dll` proxy matching `wrapper` before Windower/Ashita and `FFXiMain.dll` load:
    /// - `DgVoodoo2` / `XIris`: always load `<exe_dir>\D3D8.dll` by full path (never trusting an
    ///   early `GetModuleHandleA("d3d8.dll")` hit on `SysWOW64\d3d8.dll`) and register its `HMODULE`
    ///   with `d3d8::win32_hooks::set_expected_wrapper_module`.
    /// - `Native` / `DxvkD3d8`: never preload `<exe_dir>\d3d8.dll` or stale `<pol_dir>\d3d8.dll`.
    unsafe fn preload_d3d8_proxy<FLog>(
        wrapper: GraphicsWrapper,
        pol_dir: &Path,
        emit_log: &mut FLog,
    ) -> *mut c_void
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        let _ = pol_dir;
        unsafe {
            match wrapper {
                GraphicsWrapper::Native | GraphicsWrapper::DxvkD3d8 => {
                    crate::d3d8::win32_hooks::set_expected_wrapper_module(std::ptr::null_mut());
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
                        crate::d3d8::win32_hooks::set_expected_wrapper_module(std::ptr::null_mut());
                        return std::ptr::null_mut();
                    };
                    let wide: Vec<u16> = OsStr::new(&target)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let h = LoadLibraryExW(
                        wide.as_ptr(),
                        std::ptr::null_mut(),
                        LOAD_WITH_ALTERED_SEARCH_PATH,
                    );
                    crate::d3d8::win32_hooks::set_expected_wrapper_module(h);
                    if !h.is_null() {
                        emit_log(
                            LogLevel::Info,
                            "d3d8",
                            format!(
                                "Preloaded managed {} d3d8.dll ('{}')",
                                wrapper.label(),
                                target.display()
                            ),
                        );
                    } else {
                        emit_log(
                            LogLevel::Warn,
                            "d3d8",
                            format!(
                                "Failed to preload managed {} d3d8.dll ('{}')",
                                wrapper.label(),
                                target.display()
                            ),
                        );
                    }
                    h
                }
            }
        }
    }

    unsafe fn ensure_loader_originals() {
        unsafe {
            let kbase = GetModuleHandleA(c"KERNELBASE.dll".as_ptr().cast());
            let k32 = GetModuleHandleA(c"KERNEL32.dll".as_ptr().cast());
            for &(name, slot) in &[
                (c"SetPriorityClass", &ORIG_SET_PRIORITY),
                (c"CreateMutexA", &ORIG_CREATE_MUTEX_A),
                (c"LoadLibraryA", &ORIG_LOAD_LIBRARY_A),
                (c"LoadLibraryW", &ORIG_LOAD_LIBRARY_W),
                (c"LoadLibraryExA", &ORIG_LOAD_LIBRARY_EX_A),
                (c"LoadLibraryExW", &ORIG_LOAD_LIBRARY_EX_W),
                (c"FreeLibrary", &ORIG_FREE_LIBRARY),
            ] {
                if slot.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                let proc = (!kbase.is_null())
                    .then(|| GetProcAddress(kbase, name.as_ptr().cast()))
                    .flatten()
                    .or_else(|| {
                        (!k32.is_null())
                            .then(|| GetProcAddress(k32, name.as_ptr().cast()))
                            .flatten()
                    });
                if let Some(p) = proc {
                    let _ = slot.compare_exchange(0, p as usize, Ordering::SeqCst, Ordering::SeqCst);
                }
            }
        }
    }

    pub unsafe fn install_os_hooks() {
        unsafe {
            ensure_loader_originals();
            let kernel_hooks: &[(&str, *const c_void, &AtomicUsize)] = &[
                (
                    "SetPriorityClass",
                    hook_set_priority_class as *const c_void,
                    &ORIG_SET_PRIORITY,
                ),
                (
                    "CreateMutexA",
                    hook_create_mutex_a as *const c_void,
                    &ORIG_CREATE_MUTEX_A,
                ),
                (
                    "LoadLibraryA",
                    hook_load_library_a as *const c_void,
                    &ORIG_LOAD_LIBRARY_A,
                ),
                (
                    "LoadLibraryW",
                    hook_load_library_w as *const c_void,
                    &ORIG_LOAD_LIBRARY_W,
                ),
                (
                    "LoadLibraryExA",
                    hook_load_library_ex_a as *const c_void,
                    &ORIG_LOAD_LIBRARY_EX_A,
                ),
                (
                    "LoadLibraryExW",
                    hook_load_library_ex_w as *const c_void,
                    &ORIG_LOAD_LIBRARY_EX_W,
                ),
                (
                    "FreeLibrary",
                    hook_free_library as *const c_void,
                    &ORIG_FREE_LIBRARY,
                ),
            ];

            for &(name, hook_fn, slot) in kernel_hooks {
                for dll in ["KERNEL32.dll", "api-ms-win-core-libraryloader-l1-2-0.dll"] {
                    if let Some(orig) = patch_iat_all_modules(dll, name, hook_fn) {
                        let _ = slot.compare_exchange(
                            0,
                            orig as usize,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                    }
                }
            }
        }
    }

    unsafe fn install_loader_hooks_in_module(module: *mut c_void) {
        unsafe {
            ensure_loader_originals();
            crate::crash::install_filter_hook_in_module(module);
            for &(name, hook_fn, slot) in &[
                (
                    "LoadLibraryA",
                    hook_load_library_a as *const c_void,
                    &ORIG_LOAD_LIBRARY_A,
                ),
                (
                    "LoadLibraryW",
                    hook_load_library_w as *const c_void,
                    &ORIG_LOAD_LIBRARY_W,
                ),
                (
                    "LoadLibraryExA",
                    hook_load_library_ex_a as *const c_void,
                    &ORIG_LOAD_LIBRARY_EX_A,
                ),
                (
                    "LoadLibraryExW",
                    hook_load_library_ex_w as *const c_void,
                    &ORIG_LOAD_LIBRARY_EX_W,
                ),
                (
                    "FreeLibrary",
                    hook_free_library as *const c_void,
                    &ORIG_FREE_LIBRARY,
                ),
            ] {
                for dll in ["KERNEL32.dll", "api-ms-win-core-libraryloader-l1-2-0.dll"] {
                    if let Some(orig) = patch_iat_in_module(module, dll, name, hook_fn) {
                        let _ = slot.compare_exchange(
                            0,
                            orig as usize,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                    }
                }
            }
        }
    }

    /// Patch `XInputGetState` across `XINPUT1_3.dll`, `XINPUT1_4.dll`, and `XINPUT9_1_0.dll` by
    /// both resolved target address (catching `xinputdll.dll`'s ordinal `#2` import!) and name.
    unsafe fn install_xinput_hooks_in_module(module: *mut c_void) {
        let targets: &[(&str, &CStr, *const c_void, &AtomicUsize)] = &[
            (
                "XINPUT1_3.dll",
                c"XINPUT1_3.dll",
                hook_xinput_get_state_13 as *const c_void,
                &ORIG_XINPUT_1_3,
            ),
            (
                "XINPUT1_4.dll",
                c"XINPUT1_4.dll",
                hook_xinput_get_state_14 as *const c_void,
                &ORIG_XINPUT_1_4,
            ),
            (
                "XINPUT9_1_0.dll",
                c"XINPUT9_1_0.dll",
                hook_xinput_get_state_910 as *const c_void,
                &ORIG_XINPUT_9_1_0,
            ),
        ];

        unsafe {
            for &(dll_name, c_dll, hook_fn, slot) in targets {
                let xmod = GetModuleHandleA(c_dll.as_ptr().cast());
                if !xmod.is_null() {
                    let proc = GetProcAddress(xmod, c"XInputGetState".as_ptr().cast()).or_else(|| {
                        if !dll_name.eq_ignore_ascii_case("XINPUT9_1_0.dll") {
                            // Ordinal #2 in XINPUT1_3.dll / XINPUT1_4.dll is `XInputGetState`.
                            GetProcAddress(xmod, 2usize as *const u8)
                        } else {
                            None
                        }
                    });
                    if let Some(p) = proc {
                        let _ =
                            slot.compare_exchange(0, p as usize, Ordering::SeqCst, Ordering::SeqCst);
                        let _ = patch_iat_by_target_in_module(
                            module,
                            dll_name,
                            p as *const c_void,
                            hook_fn,
                        );
                    }
                }
                if let Some(orig) =
                    patch_iat_in_module(module, dll_name, "XInputGetState", hook_fn)
                {
                    let _ = slot.compare_exchange(
                        0,
                        orig as usize,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
        }
    }

    unsafe fn install_module_hooks(module: *mut c_void) {
        unsafe {
            crate::regvirt::win32_hooks::install_in_module(module);
            crate::d3d8::win32_hooks::install_in_module(module);
            crate::runtime::win32_input::install_in_module(module);
            install_loader_hooks_in_module(module);
            install_xinput_hooks_in_module(module);
            for &(name, hook_fn, slot) in &[
                (
                    "SetPriorityClass",
                    hook_set_priority_class as *const c_void,
                    &ORIG_SET_PRIORITY,
                ),
                (
                    "CreateMutexA",
                    hook_create_mutex_a as *const c_void,
                    &ORIG_CREATE_MUTEX_A,
                ),
            ] {
                if let Some(orig) = patch_iat_in_module(module, "KERNEL32.dll", name, hook_fn) {
                    let _ = slot.compare_exchange(
                        0,
                        orig as usize,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
            if let Some(orig) = patch_iat_in_module(
                module,
                "ole32.dll",
                "CoCreateInstance",
                hook_co_create_instance as *const c_void,
            ) {
                let _ = ORIG_CO_CREATE_INSTANCE.compare_exchange(
                    0,
                    orig as usize,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }

    /// Route `CoCreateInstance(CLSID_FFXI_MAIN)` directly to our pre-loaded & IAT-hooked
    /// `ffxi_dir\FFXiMain.dll!DllGetClassObject` (works side-by-side and without HKCR registration).
    unsafe extern "system" fn hook_co_create_instance(
        rclsid: *const ComGuid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const ComGuid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        unsafe {
            if !rclsid.is_null() && !riid.is_null() && !ppv.is_null() && *rclsid == CLSID_FFXI_MAIN
            {
                let h_main = PRELOADED_FFXI_MAIN.load(Ordering::Relaxed) as *mut c_void;
                if !h_main.is_null()
                    && let Some(proc_fn) =
                        GetProcAddress(h_main, c"DllGetClassObject".as_ptr().cast())
                {
                    let get_obj: FnDllGetClassObject = std::mem::transmute(proc_fn);
                    let mut factory: *mut c_void = std::ptr::null_mut();
                    let hr = get_obj(rclsid, &IID_ICLASS_FACTORY, &mut factory);
                    if hr >= 0 && !factory.is_null() {
                        let f_vtbl = *(factory as *mut *mut usize);
                        let create_inst: FnCreateInstance =
                            std::mem::transmute(*f_vtbl.add(3));
                        let hr_inst = create_inst(factory, p_unk_outer, riid, ppv);
                        let f_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                            std::mem::transmute(*f_vtbl.add(2));
                        f_release(factory);
                        return hr_inst;
                    }
                }
            }

            let orig = ORIG_CO_CREATE_INSTANCE.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnCoCreateInstance = std::mem::transmute(orig);
                return f(rclsid, p_unk_outer, dw_cls_context, riid, ppv);
            }
            -2147467259 // E_FAIL
        }
    }

    unsafe extern "system" fn hook_set_priority_class(process: HANDLE, priority: u32) -> BOOL {
        if let Some(ctx) = HOOK_CTX.get() {
            if priority == IDLE_PRIORITY_CLASS {
                ctx.gfx.note_wm_focus(false);
                if ctx.gfx.eco.prevent_idle_priority() {
                    return 1;
                }
            } else if priority == NORMAL_PRIORITY_CLASS {
                ctx.gfx.note_wm_focus(true);
            }
        }
        let orig = ORIG_SET_PRIORITY.load(Ordering::Relaxed);
        if orig != 0 {
            unsafe {
                let f: FnSetPriorityClass = std::mem::transmute(orig);
                return f(process, priority);
            }
        }
        1
    }

    unsafe extern "system" fn hook_create_mutex_a(
        attrs: *const c_void,
        initial_owner: BOOL,
        name: *const u8,
    ) -> HANDLE {
        let orig = ORIG_CREATE_MUTEX_A.load(Ordering::Relaxed);
        if orig == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnCreateMutexA = std::mem::transmute(orig);
            if !name.is_null() {
                let s = CStr::from_ptr(name as *const i8).to_string_lossy();
                if s.eq_ignore_ascii_case("Final Fantasy XI") {
                    let unique = format!("Final Fantasy XI::crystal-{}\0", std::process::id());
                    return f(attrs, initial_owner, unique.as_ptr());
                }
            }
            f(attrs, initial_owner, name)
        }
    }

    unsafe fn on_dll_loaded(module: *mut c_void, raw_path: &str) {
        if module.is_null() || (module as usize & 3) != 0 || is_module_hooked(module) {
            return;
        }
        unsafe {
            let mut full_buf = [0u16; 1024];
            let n =
                GetModuleFileNameW(module, full_buf.as_mut_ptr(), full_buf.len() as u32) as usize;
            let resolved = if n > 0 && n < full_buf.len() {
                String::from_utf16_lossy(&full_buf[..n])
            } else {
                raw_path.to_string()
            };
            let is_ffxi = is_ffxi_hook_target_basename(&resolved);
            let is_hook_plugin = crate::config_guard::win32::is_under_hook_root(&resolved);
            if !is_ffxi && !is_hook_plugin {
                return;
            }
            if !try_claim_hooked_module(module) {
                return;
            }
            if is_ffxi {
                install_module_hooks(module);
            }
            if is_hook_plugin {
                crate::regvirt::win32_hooks::install_in_module(module);
                crate::config_guard::win32::install_in_module(module);
                install_loader_hooks_in_module(module);
                // Also hook any newly pulled-in `msvcr1xx.dll` / `ucrtbase.dll` dependency!
                crate::config_guard::win32::install_hook_modules();
            }
        }
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        unsafe {
            let mut len = 0usize;
            while len < 32_768 && *ptr.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)))
        }
    }

    unsafe extern "system" fn hook_load_library_a(path: *const u8) -> *mut c_void {
        let orig = ORIG_LOAD_LIBRARY_A.load(Ordering::Relaxed);
        if orig == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnLoadLibraryA = std::mem::transmute(orig);
            let module = f(path);
            if !module.is_null()
                && (module as usize & 3) == 0
                && !path.is_null()
                && !is_module_hooked(module)
            {
                let name = CStr::from_ptr(path as *const i8).to_string_lossy();
                on_dll_loaded(module, &name);
            }
            module
        }
    }

    unsafe extern "system" fn hook_load_library_w(path: *const u16) -> *mut c_void {
        let orig = ORIG_LOAD_LIBRARY_W.load(Ordering::Relaxed);
        if orig == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnLoadLibraryW = std::mem::transmute(orig);
            let module = f(path);
            if !module.is_null()
                && (module as usize & 3) == 0
                && !is_module_hooked(module)
                && let Some(name) = wide_ptr_to_string(path)
            {
                on_dll_loaded(module, &name);
            }
            module
        }
    }

    unsafe extern "system" fn hook_load_library_ex_a(
        path: *const u8,
        file: HANDLE,
        flags: u32,
    ) -> *mut c_void {
        const DATAFILE_FLAGS: u32 = 0x62;
        let orig = ORIG_LOAD_LIBRARY_EX_A.load(Ordering::Relaxed);
        if orig == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnLoadLibraryExA = std::mem::transmute(orig);
            let module = f(path, file, flags);
            if !module.is_null()
                && (flags & DATAFILE_FLAGS) == 0
                && (module as usize & 3) == 0
                && !path.is_null()
                && !is_module_hooked(module)
            {
                let name = CStr::from_ptr(path as *const i8).to_string_lossy();
                on_dll_loaded(module, &name);
            }
            module
        }
    }

    unsafe extern "system" fn hook_load_library_ex_w(
        path: *const u16,
        file: HANDLE,
        flags: u32,
    ) -> *mut c_void {
        const DATAFILE_FLAGS: u32 = 0x62;
        let orig = ORIG_LOAD_LIBRARY_EX_W.load(Ordering::Relaxed);
        if orig == 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let f: FnLoadLibraryExW = std::mem::transmute(orig);
            let module = f(path, file, flags);
            if !module.is_null()
                && (flags & DATAFILE_FLAGS) == 0
                && (module as usize & 3) == 0
                && !is_module_hooked(module)
                && let Some(name) = wide_ptr_to_string(path)
            {
                on_dll_loaded(module, &name);
            }
            module
        }
    }

    /// Evict unloaded DLLs (such as `FFXiMain!sub_10008D90`'s transient `xinputdll.dll` probe)
    /// from `HOOKED_MODULES` once their reference count actually drops to zero so the real load
    /// at the same base address is re-hooked cleanly.
    unsafe extern "system" fn hook_free_library(module: *mut c_void) -> BOOL {
        let orig = ORIG_FREE_LIBRARY.load(Ordering::Relaxed);
        if orig == 0 {
            return 0;
        }
        unsafe {
            let f: FnFreeLibrary = std::mem::transmute(orig);
            let ok = f(module);
            if ok != 0 && !module.is_null() && (module as usize & 3) == 0 {
                let mut check: *mut c_void = std::ptr::null_mut();
                let still_mapped = GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                        | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    module as *const u16,
                    &mut check,
                ) != 0
                    && check == module;
                if !still_mapped {
                    evict_unloaded_module(module);
                }
            }
            ok
        }
    }

    unsafe fn filter_xinput_call(
        orig: usize,
        user_index: u32,
        state: *mut XInputState,
    ) -> u32 {
        if orig == 0 {
            return 1167; // ERROR_DEVICE_NOT_CONNECTED
        }
        unsafe {
            let f: FnXInputGetState = std::mem::transmute(orig);
            let res = f(user_index, state);
            if res == 0
                && !state.is_null()
                && let Some(ctx) = HOOK_CTX.get()
            {
                let unfocused = !ctx.gfx.eco.is_focused();
                let block_all = unfocused && ctx.block_unfocused_pad.load(Ordering::Relaxed);
                let raw = (*state).gamepad.w_buttons;
                let filtered =
                    ctx.pad_filter
                        .filter_read(user_index as usize, raw, block_all);
                (*state).gamepad.w_buttons = filtered;
                if block_all {
                    (*state).gamepad.b_left_trigger = 0;
                    (*state).gamepad.b_right_trigger = 0;
                    (*state).gamepad.s_thumb_lx = 0;
                    (*state).gamepad.s_thumb_ly = 0;
                    (*state).gamepad.s_thumb_rx = 0;
                    (*state).gamepad.s_thumb_ry = 0;
                }
            }
            res
        }
    }

    unsafe extern "system" fn hook_xinput_get_state_13(
        user_index: u32,
        state: *mut XInputState,
    ) -> u32 {
        unsafe { filter_xinput_call(ORIG_XINPUT_1_3.load(Ordering::Relaxed), user_index, state) }
    }

    unsafe extern "system" fn hook_xinput_get_state_14(
        user_index: u32,
        state: *mut XInputState,
    ) -> u32 {
        unsafe { filter_xinput_call(ORIG_XINPUT_1_4.load(Ordering::Relaxed), user_index, state) }
    }

    unsafe extern "system" fn hook_xinput_get_state_910(
        user_index: u32,
        state: *mut XInputState,
    ) -> u32 {
        unsafe { filter_xinput_call(ORIG_XINPUT_9_1_0.load(Ordering::Relaxed), user_index, state) }
    }

    unsafe fn pump_win32_messages() {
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
            let w_dir: Vec<u16> = OsStr::new(dir)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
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

    /// Attach Windower 4 or Ashita v4 at most once per `pol.exe` process.
    unsafe fn attach_hook_layer_once<FLog>(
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
                    if let Some(ref hook_path) = spec.hook_dll_path {
                        let p = Path::new(hook_path);
                        if p.is_file() {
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
                            let (guard, h_hook) =
                                WindowerMmfGuard::publish_and_load_hook(p, &mmf)?;
                            crate::config_guard::win32::register_loaded_hook_module_root(h_hook);
                            crate::regvirt::win32_hooks::install_in_module(h_hook);
                            crate::config_guard::win32::install_in_module(h_hook);
                            install_loader_hooks_in_module(h_hook);
                            crate::config_guard::win32::install_hook_modules();
                            crate::regvirt::win32_hooks::install_all();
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
                        } else {
                            emit_log(
                                LogLevel::Warn,
                                "hook",
                                format!(
                                    "Windower 4 Hook.dll not found at '{}' — continuing Vanilla",
                                    p.display()
                                ),
                            );
                        }
                    } else {
                        emit_log(
                            LogLevel::Warn,
                            "hook",
                            "Windower 4 selected but Hook.dll path not configured — continuing Vanilla".into(),
                        );
                    }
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
                        let h_ash = GetModuleHandleA(c"Ashita.dll".as_ptr().cast());
                        if !h_ash.is_null() {
                            crate::config_guard::win32::register_loaded_hook_module_root(h_ash);
                            crate::regvirt::win32_hooks::install_in_module(h_ash);
                            install_loader_hooks_in_module(h_ash);
                        }
                        crate::config_guard::win32::install_hook_modules();
                        crate::regvirt::win32_hooks::install_all();
                        emit_log(
                            LogLevel::Info,
                            "hook",
                            "Ashita v4 attached via Ashita-cli bootstrapper (atomic config guard & registry hooks armed)"
                                .into(),
                        );
                    } else if let Some(ref hook_path) = spec.hook_dll_path {
                        let p = Path::new(hook_path);
                        if p.is_file() {
                            let w_hook: Vec<u16> = OsStr::new(p)
                                .encode_wide()
                                .chain(std::iter::once(0))
                                .collect();
                            let h_hook = LoadLibraryExW(
                                w_hook.as_ptr(),
                                std::ptr::null_mut(),
                                LOAD_WITH_ALTERED_SEARCH_PATH,
                            );
                            if !h_hook.is_null() {
                                crate::config_guard::win32::register_loaded_hook_module_root(h_hook);
                                crate::regvirt::win32_hooks::install_in_module(h_hook);
                                crate::config_guard::win32::install_in_module(h_hook);
                                install_loader_hooks_in_module(h_hook);
                                crate::config_guard::win32::install_hook_modules();
                                crate::regvirt::win32_hooks::install_all();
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

    struct GameExitStatus {
        pol_exit_code: i32,
        pol_exit_msg: String,
        is_error_exit: bool,
    }

    /// Load `FFXi.dll` + `FFXiMain.dll`, run one `IFFXiEntry::GameStart`, and unload both
    /// modules afterward so Keep-Signed-In relaunches start from fresh static state.
    unsafe fn run_single_game<FLog>(
        spec: &LaunchSpec,
        pol_session: &PolCoreSession,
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
        let private_plan = PrivateLaunchPlan::from_target(&spec.target);

        unsafe {
            let _exec_state_guard = ExecutionStateGuard::acquire();
            if !spec.target.is_private() {
                pol_session.prepare_for_game();
            }
            emit_stage(RuntimeStage::LoadingGame);
            switch_cwd(ffxi_dir, "ffxi", emit_log);

            let wide_ffxi: Vec<u16> = OsStr::new(&ffxi_dll)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let h_ffxi = LoadLibraryExW(
                wide_ffxi.as_ptr(),
                std::ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            );
            if h_ffxi.is_null() {
                switch_cwd(pol_dir, "pol-restore", emit_log);
                return Err(format!("LoadLibraryExW('{}') failed", ffxi_dll.display()));
            }
            let mut cleanup = ModuleCleanup {
                h_main: std::ptr::null_mut(),
                h_ffxi,
            };
            if try_claim_hooked_module(h_ffxi) {
                install_module_hooks(h_ffxi);
            }

            let mut _auto_login_guard = None;
            let ffxi_main_path = ffxi_dir.join("FFXiMain.dll");
            if ffxi_main_path.is_file() {
                let wide_main: Vec<u16> = OsStr::new(&ffxi_main_path)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let h_main = LoadLibraryExW(
                    wide_main.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                );
                if !h_main.is_null() {
                    cleanup.h_main = h_main;
                    PRELOADED_FFXI_MAIN.store(h_main as usize, Ordering::SeqCst);
                    if try_claim_hooked_module(h_main) {
                        install_module_hooks(h_main);
                    }
                    if let Some(slice) = module_image_slice(h_main) {
                        let layout = FfxiLayout::scan(h_main as usize, slice);
                        emit_log(LogLevel::Info, "layout", layout.summary());

                        if let Some(slot) = spec.auto_login_slot {
                            if layout.menu_ptrs.is_ready() {
                                _auto_login_guard = Some(crate::runtime::win32_input::arm(
                                    slot,
                                    layout.menu_ptrs,
                                    gfx.clone(),
                                    emit_stage.clone(),
                                ));
                                emit_log(
                                    LogLevel::Info,
                                    "runtime",
                                    format!(
                                        "Auto-Login armed for character slot #{slot} (DirectInput8 + 44-byte menu table)"
                                    ),
                                );
                            } else {
                                emit_log(
                                    LogLevel::Warn,
                                    "runtime",
                                    format!(
                                        "Auto-Login slot #{slot} skipped: FFXiMain menu table incomplete ({}/7)",
                                        layout.menu_ptrs.resolved_count()
                                    ),
                                );
                            }
                        }

                        if let Some(ref plan) = private_plan
                            && let Some(off) = layout.localhost_str
                        {
                            if let Err(err) = crate::private::patch_server_string(
                                h_main as *mut u8,
                                slice.len(),
                                off,
                                16,
                                &plan.host,
                            ) {
                                emit_log(LogLevel::Warn, "private", err);
                            } else {
                                emit_log(
                                    LogLevel::Info,
                                    "private",
                                    format!("Patched FFXiMain host target -> {}", plan.host),
                                );
                            }
                        }
                    }
                }
            }

            let proc = GetProcAddress(h_ffxi, c"DllGetClassObject".as_ptr().cast())
                .ok_or_else(|| "FFXi.dll missing DllGetClassObject export".to_string())?;
            let dll_get_class_object: FnDllGetClassObject = std::mem::transmute(proc);

            let mut factory: *mut c_void = std::ptr::null_mut();
            let hr = dll_get_class_object(&CLSID_FFXI_ENTRY, &IID_ICLASS_FACTORY, &mut factory);
            if hr < 0 || factory.is_null() {
                return Err(format!(
                    "FFXi.dll DllGetClassObject({{989D790D}}) failed: 0x{:08X}",
                    hr as u32
                ));
            }

            let f_vtbl = *(factory as *mut *mut usize);
            let create_inst: FnCreateInstance = std::mem::transmute(*f_vtbl.add(3));
            let mut entry: *mut c_void = std::ptr::null_mut();
            let hr_entry = create_inst(factory, std::ptr::null_mut(), &IID_IFFXI_ENTRY, &mut entry);

            let f_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(*f_vtbl.add(2));
            f_release(factory);

            if hr_entry < 0 || entry.is_null() {
                return Err(format!(
                    "FFXi.dll CreateInstance(IFFXiEntry) failed: 0x{:08X}",
                    hr_entry as u32
                ));
            }

            let mut msg = [0u32; 128];
            msg[0] = 28;
            msg[1] = 512;
            let iid_bytes: [u8; 16] = std::mem::transmute(pol_session.iid);
            for i in 0..4 {
                msg[2 + i] = u32::from_le_bytes([
                    iid_bytes[i * 4],
                    iid_bytes[i * 4 + 1],
                    iid_bytes[i * 4 + 2],
                    iid_bytes[i * 4 + 3],
                ]);
            }
            msg[6] = 0;

            emit_stage(RuntimeStage::Lobby);
            emit_log(
                LogLevel::Info,
                "com",
                format!(
                    "Entering IFFXiEntry::GameStart (region={}) — launching FINAL FANTASY XI",
                    pol_session.region.label()
                ),
            );

            let e_vtbl = *(entry as *mut *mut usize);
            let game_start: FnGameStart = std::mem::transmute(*e_vtbl.add(3));
            let rc = game_start(entry, pol_session.p_polcore, msg.as_mut_ptr());
            let (pol_exit_code, pol_exit_msg) = pol_session.exit_status();
            let frames = gfx.frame_count.load(Ordering::Relaxed);
            let is_error_exit = !pol_exit_msg.is_empty() || !matches!(pol_exit_code, 0 | -14 | -15);

            emit_log(
                if is_error_exit {
                    LogLevel::Warn
                } else {
                    LogLevel::Info
                },
                "com",
                format!(
                    "Returned from IFFXiEntry::GameStart (rc={rc}, pol_exit={pol_exit_code}, pol_msg='{pol_exit_msg}', frames={frames})"
                ),
            );

            let e_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(*e_vtbl.add(2));
            e_release(entry);

            drop(_auto_login_guard);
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

    #[allow(clippy::too_many_arguments)]
    pub unsafe fn run_session_loop<FLog, FOtp>(
        initial_park: Option<ParkSpec>,
        initial_launch: Option<LaunchSpec>,
        ctrl_rx: &mpsc::Receiver<HostControl>,
        gfx: &Arc<GfxRuntimeState>,
        keep_signed_in: &Arc<AtomicBool>,
        shutdown_requested: &Arc<AtomicBool>,
        windower_attached: &mut bool,
        emit_log: &mut FLog,
        emit_stage: &Arc<dyn Fn(RuntimeStage) + Send + Sync>,
        emit_roster: &dyn Fn(Option<Vec<crystal_ipc::RosterEntry>>, Option<u8>),
        wait_otp: &mut FOtp,
    ) -> Result<(), String>
    where
        FLog: FnMut(LogLevel, &str, String),
        FOtp: FnMut() -> Option<String>,
    {
        unsafe {
            install_os_hooks();
            crate::crash::install_filter_hook_all();
            crate::regvirt::win32_hooks::install_all();
            crate::d3d8::win32_hooks::install_all();

            let hr_init = CoInitialize(std::ptr::null());
            if hr_init < 0 {
                return Err(format!("CoInitialize failed: 0x{:08X}", hr_init as u32));
            }

            struct ComGuard;
            impl Drop for ComGuard {
                fn drop(&mut self) {
                    unsafe {
                        CoUninitialize();
                    }
                }
            }
            let _com_guard = ComGuard;

            let mut parked_pol: Option<(PathBuf, Region, PolCoreSession)> = None;

            let mut spec = if let Some(spec) = initial_launch {
                spec
            } else {
                if let Some(park) = initial_park {
                    let park_cfg = VirtualGameConfig {
                        ffxi_dir: park.ffxi_dir.clone(),
                        pol_dir: park.pol_dir.clone(),
                        ..Default::default()
                    };
                    init_virtual_registry(park.region, &park_cfg);
                    let _ = init_hook_context(gfx.clone(), false);

                    let pol_dir = PathBuf::from(&park.pol_dir);
                    match PolCoreSession::create(
                        &pol_dir,
                        park.region,
                        "",
                        |h_pol| install_module_hooks(h_pol),
                        emit_log,
                    ) {
                        Ok(sess) => {
                            parked_pol = Some((pol_dir, park.region, sess));
                            emit_log(
                                LogLevel::Info,
                                "host",
                                format!(
                                    "Warm standby host parked for '{}' (polcore.dll preloaded, zero network traffic)",
                                    park.display_name
                                ),
                            );
                        }
                        Err(err) => {
                            emit_log(
                                LogLevel::Warn,
                                "host",
                                format!("Warm standby parked without polcore preload: {err}"),
                            );
                        }
                    }
                    emit_stage(RuntimeStage::Parked);
                }

                loop {
                    pump_win32_messages();
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    match ctrl_rx.recv_timeout(Duration::from_millis(25)) {
                        Ok(HostControl::Launch(s) | HostControl::StartGame(s)) => break s,
                        Ok(HostControl::Park(_) | HostControl::ReadFriendRoster) => continue,
                        Ok(HostControl::SignOut | HostControl::Shutdown)
                        | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    }
                }
            };

            let region = apply_spec_runtime(
                &spec,
                gfx,
                keep_signed_in,
                windower_attached,
                emit_log,
            );

            let ffxi_dll = Path::new(&spec.virtual_config.ffxi_dir).join("FFXi.dll");
            if !ffxi_dll.exists() {
                let _ = spec.retail_auth.take();
                drop(parked_pol);
                emit_log(
                    LogLevel::Warn,
                    "com",
                    format!(
                        "FFXi.dll not found at '{}' — host standby mode until valid install path is configured",
                        ffxi_dll.display()
                    ),
                );
                emit_stage(RuntimeStage::HostingPol);
                wait_for_standby_exit(ctrl_rx, shutdown_requested);
                return Ok(());
            }

            let pol_dir = PathBuf::from(&spec.virtual_config.pol_dir);
            let private_plan = PrivateLaunchPlan::from_target(&spec.target);
            let cmd_line = private_plan
                .as_ref()
                .map(|p| p.polcore_param_string())
                .unwrap_or_default();

            let mut pol_session = if cmd_line.is_empty()
                && parked_pol
                    .as_ref()
                    .is_some_and(|(p, r, _)| p == &pol_dir && *r == region)
            {
                let (_, _, sess) = parked_pol.take().unwrap();
                emit_log(
                    LogLevel::Info,
                    "polcore",
                    "Reused warm-parked POLCoreCom session (0ms local preload)".into(),
                );
                sess
            } else {
                drop(parked_pol);
                PolCoreSession::create(
                    &pol_dir,
                    region,
                    &cmd_line,
                    |h_pol| install_module_hooks(h_pol),
                    emit_log,
                )?
            };

            if !spec.target.is_private() {
                // Take `retail_auth` out of `spec` so its Drop zeroizer scrubs all plaintext
                // passwords/OTPs from process heap memory immediately after `login_headless`!
                let auth = spec.retail_auth.take().ok_or_else(|| {
                    "Retail launch requires PlayOnline + Square Enix credentials in Crystal Vault (edit account to configure credentials)".to_string()
                })?;
                emit_stage(RuntimeStage::Authenticating);
                let login_res = pol_session.login_headless(
                    &auth,
                    !spec.start_game_immediately,
                    shutdown_requested,
                    wait_otp,
                    emit_log,
                );
                drop(auth);
                if let Err(err) = login_res {
                    if shutdown_requested.load(Ordering::Acquire) {
                        pol_session.logout_if_needed();
                        return Ok(());
                    }
                    return Err(err);
                }
            } else {
                let _ = spec.retail_auth.take();
            }

            let mut windower_guard: Option<WindowerMmfGuard> = None;
            let mut hooks_attached = false;
            let mut start_game_now = spec.start_game_immediately || spec.target.is_private();

            loop {
                if shutdown_requested.load(Ordering::Acquire) {
                    emit_stage(RuntimeStage::SigningOut);
                    pol_session.logout_if_needed();
                    return Ok(());
                }

                if !start_game_now {
                    emit_stage(RuntimeStage::SignedIn);
                    let mut should_launch = false;
                    loop {
                        pump_win32_messages();
                        if shutdown_requested.load(Ordering::Acquire) {
                            break;
                        }
                        if let Err(err) = pol_session.pump_idle_session() {
                            emit_log(
                                LogLevel::Warn,
                                "polcore",
                                format!("Idle PlayOnline session disconnected: {err}"),
                            );
                            emit_stage(RuntimeStage::Disconnected);
                            return Ok(());
                        }
                        match ctrl_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(HostControl::StartGame(mut fresh) | HostControl::Launch(mut fresh)) => {
                                let _ = fresh.retail_auth.take();
                                spec = fresh;
                                let _ = apply_spec_runtime(
                                    &spec,
                                    gfx,
                                    keep_signed_in,
                                    windower_attached,
                                    emit_log,
                                );
                                should_launch = true;
                                break;
                            }
                            Ok(HostControl::ReadFriendRoster) => {
                                emit_roster(pol_session.friend_roster(), pol_session.own_status());
                            }
                            Ok(HostControl::SignOut | HostControl::Shutdown)
                            | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            Ok(HostControl::Park(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }

                    if !should_launch || shutdown_requested.load(Ordering::Acquire) {
                        emit_stage(RuntimeStage::SigningOut);
                        pol_session.logout_if_needed();
                        return Ok(());
                    }
                }

                if !hooks_attached {
                    let h_d3d8 = preload_d3d8_proxy(
                        spec.wrapper,
                        Path::new(&spec.virtual_config.pol_dir),
                        emit_log,
                    );
                    if spec.wrapper == GraphicsWrapper::XIris {
                        install_xiris_wine_helper_hook(h_d3d8, emit_log);
                    }
                    attach_hook_layer_once(&spec, &mut windower_guard, emit_log)?;
                    hooks_attached = true;
                }

                if shutdown_requested.load(Ordering::Acquire) {
                    emit_stage(RuntimeStage::SigningOut);
                    pol_session.logout_if_needed();
                    return Ok(());
                }

                let exit = run_single_game(&spec, &pol_session, gfx, emit_log, emit_stage)?;

                let mut exit_queued = shutdown_requested.load(Ordering::Acquire);
                while let Ok(cmd) = ctrl_rx.try_recv() {
                    if matches!(cmd, HostControl::SignOut | HostControl::Shutdown) {
                        exit_queued = true;
                    }
                }

                if !spec.target.is_private()
                    && !exit.is_error_exit
                    && !exit_queued
                    && keep_signed_in.load(Ordering::Acquire)
                {
                    match pol_session.return_from_game(shutdown_requested, emit_log) {
                        Ok(()) => {
                            start_game_now = false;
                            continue;
                        }
                        Err(err) => {
                            emit_log(
                                LogLevel::Warn,
                                "polcore",
                                format!("Keep Signed In ended ({err}) — signing out"),
                            );
                        }
                    }
                }

                emit_stage(RuntimeStage::SigningOut);
                pol_session.logout_if_needed();
                drop(pol_session);
                if exit.pol_exit_code != 0 && !exit.pol_exit_msg.is_empty() {
                    return Err(format!(
                        "FFXI exited ({}): {}",
                        exit.pol_exit_code, exit.pol_exit_msg
                    ));
                }
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_guids_match_ffxi_specification() {
        assert_eq!(CLSID_FFXI_ENTRY.d1, 0x989D_790D);
        assert_eq!(IID_IFFXI_ENTRY.d1, 0x989D_790C);
        assert_eq!(CLSID_FFXI_ENTRY.d4, IID_IFFXI_ENTRY.d4);
        assert_eq!(CLSID_FFXI_MAIN.d1, 0x1027_DC46);
    }

    #[test]
    fn pad_config_disabled_detects_explicit_zero_bit_only() {
        let mut cfg = VirtualGameConfig::default();
        assert!(!pad_config_disabled(&cfg));
        cfg.pad_mode = Some("1,1,1,1,1,1".into());
        assert!(!pad_config_disabled(&cfg));
        cfg.pad_mode = Some("0,0,0,0,0,0".into());
        assert!(pad_config_disabled(&cfg));
        cfg.pad_mode = Some("0,1,1,1,1,1".into());
        assert!(pad_config_disabled(&cfg));
    }

    #[test]
    fn ffxi_hook_target_matches_basename_only() {
        assert!(is_ffxi_hook_target_basename(r"C:\Games\FINAL FANTASY XI\FFXi.dll"));
        assert!(is_ffxi_hook_target_basename(r"C:\Games\FINAL FANTASY XI\FFXiMain.dll"));
        assert!(is_ffxi_hook_target_basename(r"C:\Games\FINAL FANTASY XI\XInputDll.dll"));
        assert!(is_ffxi_hook_target_basename("ffximain.dll"));

        assert!(!is_ffxi_hook_target_basename(r"C:\Games\ffxi-retail-us\d3d8.dll"));
        assert!(!is_ffxi_hook_target_basename(
            r"C:\Games\ffxi-retail-us\Windower4\plugins\FFXIDB.dll"
        ));
        assert!(!is_ffxi_hook_target_basename(r"C:\Games\ffxi-retail-us\polcore.dll"));
    }

    #[test]
    fn find_d3d8_in_dir_detects_proxy_case_insensitively() {
        let dir = std::env::temp_dir().join(format!("crystal-d3d8-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(find_d3d8_in_dir(&dir).is_none());

        let proxy = dir.join("D3D8.dll");
        std::fs::write(&proxy, b"stub").unwrap();
        let found = find_d3d8_in_dir(&dir).expect("should detect D3D8.dll");
        assert!(found.is_file());
        assert_eq!(found.parent(), Some(dir.as_path()));
        assert!(
            found
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("d3d8.dll"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_wine_xiris_helper_redirect_handles_full_relative_and_cmdline_forms() {
        let dir = std::env::temp_dir().join(format!("crystal-xiris-redir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let helper_dir = dir.join("linux-helper");
        std::fs::create_dir_all(&helper_dir).unwrap();

        let orig_exe = dir.join("xiris-helper.exe");
        std::fs::write(&orig_exe, b"MZ").unwrap();
        assert!(resolve_wine_xiris_helper_redirect(&orig_exe.to_string_lossy()).is_none());

        std::fs::write(helper_dir.join("xiris-helper.exe"), b"MZ").unwrap();
        std::fs::write(helper_dir.join("d3d12.dll"), b"MZ").unwrap();
        assert_eq!(
            resolve_wine_xiris_helper_redirect(&orig_exe.to_string_lossy()),
            Some(helper_dir.join("xiris-helper.exe"))
        );
        // Relative executable token with `fallback_dir` (`<xiris_dir>`)
        assert_eq!(
            extract_leading_exe_token("\"xiris-helper.exe\" --pipe 42"),
            Some("xiris-helper.exe")
        );
        assert_eq!(
            resolve_wine_xiris_helper_redirect_with_base("xiris-helper.exe", Some(&dir)),
            Some(helper_dir.join("xiris-helper.exe"))
        );
        assert!(
            resolve_wine_xiris_helper_redirect(&helper_dir.join("xiris-helper.exe").to_string_lossy())
                .is_none()
        );
        assert!(resolve_wine_xiris_helper_redirect(&dir.join("other.exe").to_string_lossy()).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
