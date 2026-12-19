//! 32-bit COM and OS hook host for `polcore.dll`, `FFXi.dll`, and `FFXiMain.dll`.
//!
//! Drives headless `polcore.dll` authentication and calls `IFFXiEntry::GameStart(pPolCore, pMsg)`
//! directly without loading PlayOnline Viewer's `app.dll` UI.

#[cfg(any(test, all(windows, target_arch = "x86")))]
pub use crate::com_util::ComGuid;
use crate::d3d8::GfxRuntimeState;
use crate::input::LatchedPadFilter;
use crate::private::PrivateLaunchPlan;
use crate::regvirt::init_virtual_registry;
use crystal_ipc::{
    EcoMode, GraphicsWrapper, HookLayer, LaunchSpec, LogLevel, ParkSpec, Region, RuntimeStage,
    ServerTarget, VirtualGameConfig,
};
use std::path::Path;
#[cfg(any(test, all(windows, target_arch = "x86")))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};

/// `{989D790D-6236-11D4-80E9-00105A81E890}` — `FFXi.dll` entry class.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const CLSID_FFXI_ENTRY: ComGuid =
    ComGuid::new(0x989D_790D, 0x6236, 0x11D4, [0x80, 0xE9, 0x00, 0x10, 0x5A, 0x81, 0xE8, 0x90]);

/// `{989D790C-6236-11D4-80E9-00105A81E890}` — `IFFXiEntry` (`GameStart` at vtable slot 3).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const IID_IFFXI_ENTRY: ComGuid =
    ComGuid::new(0x989D_790C, 0x6236, 0x11D4, [0x80, 0xE9, 0x00, 0x10, 0x5A, 0x81, 0xE8, 0x90]);

/// `{1027DC46-750D-4B1F-8834-1D25B8BEBAB8}` — `FFXiMain.dll` game application class.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub const CLSID_FFXI_MAIN: ComGuid =
    ComGuid::new(0x1027_DC46, 0x750D, 0x4B1F, [0x88, 0x34, 0x1D, 0x25, 0xB8, 0xBE, 0xBA, 0xB8]);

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

/// Callback bundle passed from `main.rs` into [`run_host_session`].
pub struct HostSessionCallbacks<FLog, FRoster, FOtp, FReady, FDeferred>
where
    FLog: FnMut(LogLevel, &str, String),
    FRoster: Fn(Option<Vec<crystal_ipc::RosterEntry>>, Option<u8>),
    FOtp: FnMut() -> Option<String>,
    FReady: FnMut(),
    FDeferred: FnMut() -> crate::polcore_bridge::DeferredSqexPoll,
{
    pub emit_log: FLog,
    pub emit_stage: Arc<dyn Fn(RuntimeStage) + Send + Sync>,
    pub emit_roster: FRoster,
    pub wait_otp: FOtp,
    pub on_ready_for_sqex: FReady,
    pub poll_deferred_sqex: FDeferred,
}

/// Return `true` when a loaded DLL's filename basename (not parent directory path) is one of
/// FFXI's core modules (`FFXi.dll`, `FFXiMain.dll`, `XInputDll.dll`) requiring host IAT hooks.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn is_ffxi_hook_target_basename(path: &str) -> bool {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    base.eq_ignore_ascii_case("ffxi.dll")
        || crate::win32_util::starts_with_ignore_ascii_case(base, "ffximain")
        || crate::win32_util::starts_with_ignore_ascii_case(base, "xinputdll")
}

/// Return `true` when a `LoadLibraryA/W` path targets FFXI's `xinputdll.dll` shim.
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn is_xinputdll_basename(path: &str) -> bool {
    let base = path
        .trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("");
    base.eq_ignore_ascii_case("xinputdll.dll") || base.eq_ignore_ascii_case("xinputdll")
}

#[cfg(any(test, all(windows, target_arch = "x86")))]
const XINPUT_ERROR_SUCCESS: u32 = 0;
#[cfg(any(test, all(windows, target_arch = "x86")))]
const XINPUT_ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

/// Poll XInput `requested` slot and transparently fail over across slots `0..4` whenever
/// `requested` returns `ERROR_DEVICE_NOT_CONNECTED (1167)` (e.g., Bluetooth reconnect on a new slot).
#[cfg(any(test, all(windows, target_arch = "x86")))]
pub(crate) fn poll_xinput_with_failover<F>(
    requested: u32,
    cached_slot: Option<u32>,
    mut query: F,
) -> (u32, u32, Option<u32>)
where
    F: FnMut(u32) -> u32,
{
    let res = query(requested);
    if res != XINPUT_ERROR_DEVICE_NOT_CONNECTED {
        return (res, requested, None);
    }
    if let Some(cached) = cached_slot
        && cached < 4
        && cached != requested
        && query(cached) == XINPUT_ERROR_SUCCESS
    {
        return (XINPUT_ERROR_SUCCESS, cached, Some(cached));
    }
    for slot in 0..4u32 {
        if slot == requested || Some(slot) == cached_slot {
            continue;
        }
        if query(slot) == XINPUT_ERROR_SUCCESS {
            return (XINPUT_ERROR_SUCCESS, slot, Some(slot));
        }
    }
    (XINPUT_ERROR_DEVICE_NOT_CONNECTED, requested, None)
}

/// Locate a `d3d8.dll` proxy inside `dir` (case-insensitive across Windows and Wine/Linux).
#[cfg(any(test, all(windows, target_arch = "x86")))]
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
#[cfg(any(test, all(windows, target_arch = "x86")))]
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
#[cfg(any(test, all(windows, target_arch = "x86")))]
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
    #[cfg(all(windows, target_arch = "x86"))]
    pub gfx: Arc<GfxRuntimeState>,
    pub pad_filter: LatchedPadFilter,
    pub block_unfocused_pad: AtomicBool,
}

static HOOK_CTX: OnceLock<Arc<HostHookContext>> = OnceLock::new();

#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn hook_context() -> Option<&'static Arc<HostHookContext>> {
    HOOK_CTX.get()
}

pub fn init_hook_context(gfx: Arc<GfxRuntimeState>, block_unfocused_pad: bool) -> Arc<HostHookContext> {
    #[cfg(not(all(windows, target_arch = "x86")))]
    let _ = &gfx;
    let ctx = HOOK_CTX
        .get_or_init(|| {
            Arc::new(HostHookContext {
                #[cfg(all(windows, target_arch = "x86"))]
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

/// Latch controller buttons and triggers (`0..=17`, including `PAD_LT`/`PAD_RT`) consumed by a
/// global launcher hotkey across all XInput slots.
pub fn consume_pad_buttons(mask: u32) {
    if let Some(ctx) = HOOK_CTX.get() {
        ctx.pad_filter.consume_all_slots(mask);
    }
}

/// Update unfocused gamepad blocking live on the active host hook context and virtual registry.
pub fn set_block_unfocused_pad(enabled: bool) {
    if let Some(ctx) = HOOK_CTX.get() {
        ctx.block_unfocused_pad.store(enabled, Ordering::Relaxed);
    }
    crate::regvirt::apply_block_unfocused_pad_policy(enabled);
}

/// Return `true` when this host process is focused for controller input filtering:
/// - On native Windows (`!is_running_under_wine()`), checks live OS foreground process ownership
///   (`GetForegroundWindow()` + `GetWindowThreadProcessId == GetCurrentProcessId()`), eliminating
///   1600 ms `summon_grace` bleed and D3D8 frame-poll lag.
/// - Under Wine/Wayland, retains `ctx.gfx.eco.is_focused()`.
#[cfg(all(windows, target_arch = "x86"))]
pub(crate) fn is_pad_input_focused(ctx: &HostHookContext) -> bool {
    if !crate::win32_util::win::is_running_under_wine() {
        unsafe {
            use windows_sys::Win32::System::Threading::GetCurrentProcessId;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetForegroundWindow, GetWindowThreadProcessId,
            };
            let fg = GetForegroundWindow();
            if fg.is_null() {
                return false;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, &mut pid) != 0 && pid == GetCurrentProcessId()
        }
    } else {
        ctx.gfx.eco.is_focused()
    }
}

fn spec_region(spec: &LaunchSpec) -> Region {
    match &spec.target {
        ServerTarget::Retail { region } => *region,
        _ => Region::Us,
    }
}

pub(crate) fn apply_spec_runtime<FLog>(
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
    gfx.eco.set_policy(spec.eco_policy);
    gfx.eco.set_mute_in_background(spec.mute_in_background);
    gfx.eco.set_prevent_idle_priority(spec.prevent_idle_priority);
    gfx.set_native_fps(spec.native_fps);
    gfx.set_anisotropic_filtering(spec.anisotropic_filtering);
    gfx.set_ultrawide_aspect(spec.ultrawide_aspect);
    crate::dsound_proxy::set_zero_dsp_mute(spec.zero_dsp_mute);
    // Minidumps stay disarmed during PlayOnline login and are armed strictly after auth finishes
    // and credentials have been dropped/zeroized (see `com_session::run_session_loop`).
    gfx.set_desired_window_pos(spec.virtual_config.window_pos);
    gfx.set_desired_window_size(spec.virtual_config.window_size);
    let effective_keep_signed_in = spec.keep_signed_in && !spec.target.is_private();
    keep_signed_in.store(effective_keep_signed_in, Ordering::Release);
    crate::crash::set_keep_signed_in_hint(effective_keep_signed_in);
    *windower_attached |= spec.hook == HookLayer::Windower4;

    init_virtual_registry(region, &spec.virtual_config);
    crate::regvirt::apply_block_unfocused_pad_policy(spec.block_unfocused_pad);
    let _ctx = init_hook_context(gfx.clone(), spec.block_unfocused_pad);

    let skip_pad_enum = pad_config_disabled(&spec.virtual_config);
    #[cfg(all(windows, target_arch = "x86"))]
    {
        crate::runtime::win32_input::set_skip_gamepad_enum(skip_pad_enum);
        crate::runtime::win32_input::set_bypass_poll_gate(is_xiris);
    }

    emit_log(
        LogLevel::Info,
        "host",
        format!(
            "Launching '{}' ({}, {}, wrapper={}, {:?}, pool={}, low_va={}, fps={}, af={}, uw={}, zdsp={}, dumps={}, start_now={}, keep_signed_in={}, skip_pad_enum={})",
            spec.display_name,
            spec.target.short_name(),
            spec.hook.label(),
            spec.wrapper.label(),
            effective_eco,
            spec.asset_pool.short_label(),
            spec.low_va_compat,
            spec.native_fps.short_label(),
            spec.anisotropic_filtering.label(),
            spec.ultrawide_aspect,
            spec.zero_dsp_mute,
            spec.crash_minidumps,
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

pub(crate) fn wait_for_standby_exit(ctrl_rx: &mpsc::Receiver<HostControl>, shutdown_requested: &AtomicBool) {
    while !shutdown_requested.load(Ordering::Acquire) {
        match ctrl_rx.recv() {
            Ok(HostControl::SignOut | HostControl::Shutdown) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

pub(crate) enum InitialSessionCmd {
    Park(ParkSpec),
    Launch(Box<LaunchSpec>),
}

/// Drive the full lifecycle of a 32-bit `pol.exe` host process on its COM STA thread.
pub fn run_host_session<FLog, FRoster, FOtp, FReady, FDeferred>(
    ctrl_rx: &mpsc::Receiver<HostControl>,
    gfx: Arc<GfxRuntimeState>,
    keep_signed_in: Arc<AtomicBool>,
    shutdown_requested: Arc<AtomicBool>,
    windower_attached: &mut bool,
    mut callbacks: HostSessionCallbacks<FLog, FRoster, FOtp, FReady, FDeferred>,
) -> Result<(), String>
where
    FLog: FnMut(LogLevel, &str, String),
    FRoster: Fn(Option<Vec<crystal_ipc::RosterEntry>>, Option<u8>),
    FOtp: FnMut() -> Option<String>,
    FReady: FnMut(),
    FDeferred: FnMut() -> crate::polcore_bridge::DeferredSqexPoll,
{
    let initial = match ctrl_rx.recv() {
        Ok(cmd) => cmd,
        Err(_) => return Ok(()),
    };

    let initial_cmd = match initial {
        HostControl::Park(p) => InitialSessionCmd::Park(p),
        HostControl::Launch(s) | HostControl::StartGame(s) => {
            InitialSessionCmd::Launch(Box::new(s))
        }
        HostControl::ReadFriendRoster | HostControl::SignOut | HostControl::Shutdown => {
            return Ok(());
        }
    };

    #[cfg(all(windows, target_arch = "x86"))]
    {
        unsafe {
            crate::com_session::run_session_loop(
                initial_cmd,
                ctrl_rx,
                &gfx,
                &keep_signed_in,
                &shutdown_requested,
                windower_attached,
                &mut callbacks,
            )
        }
    }

    #[cfg(not(all(windows, target_arch = "x86")))]
    {
        let _ = (
            &mut callbacks.wait_otp,
            &callbacks.emit_roster,
            &mut callbacks.on_ready_for_sqex,
            &mut callbacks.poll_deferred_sqex,
        );
        let mut spec = match initial_cmd {
            InitialSessionCmd::Launch(spec) => *spec,
            InitialSessionCmd::Park(park) => {
                (callbacks.emit_log)(
                    LogLevel::Info,
                    "host",
                    format!("Warm standby parked (non-Win32 stub) for '{}'", park.display_name),
                );
                (callbacks.emit_stage)(RuntimeStage::Parked);
                loop {
                    match ctrl_rx.recv() {
                        Ok(HostControl::Launch(s) | HostControl::StartGame(s)) => break s,
                        Ok(HostControl::Park(_) | HostControl::ReadFriendRoster) => continue,
                        Ok(HostControl::SignOut | HostControl::Shutdown) | Err(_) => return Ok(()),
                    }
                }
            }
        };
        let _ = spec.retail_auth.take();
        let _ = spec.private_session.take();

        let _region = apply_spec_runtime(
            &spec,
            &gfx,
            &keep_signed_in,
            windower_attached,
            &mut callbacks.emit_log,
        );
        crate::crash::configure_minidumps(spec.crash_minidumps, spec.crash_dir.as_deref());
        let ffxi_dll = Path::new(&spec.virtual_config.ffxi_dir).join("FFXi.dll");
        if !ffxi_dll.exists() {
            (callbacks.emit_log)(
                LogLevel::Warn,
                "com",
                format!(
                    "FFXi.dll not found at '{}' — host standby mode until valid install path is configured",
                    ffxi_dll.display()
                ),
            );
        } else {
            (callbacks.emit_log)(
                LogLevel::Warn,
                "com",
                "32-bit COM execution requires i686-pc-windows-gnu build of pol.exe".into(),
            );
        }
        (callbacks.emit_stage)(RuntimeStage::HostingPol);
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

    #[test]
    fn xinputdll_basename_matches_only_xinputdll_shim() {
        assert!(is_xinputdll_basename(r"C:\Games\FINAL FANTASY XI\xinputdll.dll"));
        assert!(is_xinputdll_basename("XInputDll.dll"));
        assert!(is_xinputdll_basename("xinputdll"));
        assert!(!is_xinputdll_basename("XINPUT1_3.dll"));
        assert!(!is_xinputdll_basename(r"C:\xinputdll\FFXiMain.dll"));
    }

    #[test]
    fn xinput_failover_remaps_bluetooth_slot_and_recovers_requested_slot() {
        let mut probed = Vec::new();
        let (rc, active, next) = poll_xinput_with_failover(0, None, |slot| {
            probed.push(slot);
            if slot == 0 { 0 } else { 1167 }
        });
        assert_eq!((rc, active, next), (0, 0, None));
        assert_eq!(probed, vec![0]);

        probed.clear();
        let (rc, active, next) = poll_xinput_with_failover(0, None, |slot| {
            probed.push(slot);
            if slot == 2 { 0 } else { 1167 }
        });
        assert_eq!((rc, active, next), (0, 2, Some(2)));
        assert_eq!(probed, vec![0, 1, 2]);

        probed.clear();
        let (rc, active, next) = poll_xinput_with_failover(0, Some(2), |slot| {
            probed.push(slot);
            if slot == 2 { 0 } else { 1167 }
        });
        assert_eq!((rc, active, next), (0, 2, Some(2)));
        assert_eq!(probed, vec![0, 2]);

        let (rc, active, next) = poll_xinput_with_failover(0, Some(2), |_| 1167);
        assert_eq!((rc, active, next), (1167, 0, None));
    }

    #[test]
    fn apply_spec_runtime_never_clears_windower_attached_once_latched() {
        let eco = Arc::new(crate::eco::EcoController::new());
        let gfx = Arc::new(GfxRuntimeState::new(eco));
        let keep_signed_in = Arc::new(AtomicBool::new(false));
        let mut windower_attached = false;
        let mut spec = LaunchSpec {
            account_id: "acct-w4".into(),
            display_name: "Tester".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Windower4,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: None,
            wrapper: GraphicsWrapper::Native,
            eco: EcoMode::Full,
            eco_policy: Default::default(),
            asset_pool: Default::default(),
            low_va_compat: false,
            native_fps: Default::default(),
            anisotropic_filtering: Default::default(),
            ultrawide_aspect: false,
            zero_dsp_mute: true,
            crash_minidumps: false,
            crash_dir: None,
            auto_login_slot: None,
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            mute_in_background: false,
            start_game_immediately: true,
            keep_signed_in: true,
            virtual_config: VirtualGameConfig::default(),
            retail_auth: None,
            private_session: None,
        };
        apply_spec_runtime(
            &spec,
            &gfx,
            &keep_signed_in,
            &mut windower_attached,
            &mut |_, _, _| {},
        );
        assert!(windower_attached);

        // Switching to Vanilla on a Keep-Signed-In relaunch must keep `windower_attached == true`
        // because `Hook.dll` stays mapped in the process until exit.
        spec.hook = HookLayer::Vanilla;
        spec.crash_minidumps = true;
        spec.crash_dir = Some(r"C:\Crystal\crashes".into());
        crate::crash::configure_minidumps(false, None);
        apply_spec_runtime(
            &spec,
            &gfx,
            &keep_signed_in,
            &mut windower_attached,
            &mut |_, _, _| {},
        );
        assert!(windower_attached);
        assert!(
            !crate::crash::is_minidumps_enabled(),
            "apply_spec_runtime must keep crash minidumps disarmed until PlayOnline login completes"
        );
    }

    #[test]
    fn consume_pad_buttons_preserves_lt_rt_trigger_bits_on_hook_context() {
        let eco = Arc::new(crate::eco::EcoController::new());
        let gfx = Arc::new(GfxRuntimeState::new(eco));
        let ctx = init_hook_context(gfx, false);

        consume_pad_buttons(crate::input::PAD_LT_BIT | crate::input::PAD_RT_BIT | 0x0200);
        assert_eq!(
            ctx.pad_filter.filter_xinput_gamepad(0, 0x0200, 220, 210, false),
            (0, 0, 0)
        );
        // Releasing triggers + button clears latch cleanly for subsequent tests/reads.
        assert_eq!(ctx.pad_filter.filter_xinput_gamepad(0, 0, 0, 0, false), (0, 0, 0));
        assert_eq!(
            ctx.pad_filter.filter_xinput_gamepad(0, 0x0200, 220, 210, false),
            (0x0200, 220, 210)
        );
    }
}
