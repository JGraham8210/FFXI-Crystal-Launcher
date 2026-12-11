//! Process-wide Win32 OS, DLL loader, COM, XInput, and Wine helper IAT hooks for 32-bit `pol.exe`.

use crate::com::{
    extract_leading_exe_token, hook_context, is_ffxi_hook_target_basename, is_xinputdll_basename,
    poll_xinput_with_failover, resolve_wine_xiris_helper_redirect_with_base, CLSID_FFXI_MAIN,
};
use crate::com_util::win::{com_create_from_dll, ComDllError};
use crate::com_util::ComGuid;
use crate::iat::{
    patch_iat_all_modules, patch_iat_by_target_in_module, patch_iat_in_module, store_orig_once,
};
use crate::win32_util::win::{is_running_under_wine, module_path_and_basename, path_to_wide_nul};
use crate::win32_util::x86::{resolve_originals, wide_ptr_to_string};
use crystal_ipc::{AssetPoolSize, LogLevel};
use std::ffi::{c_void, CStr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{BOOL, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleA, GetModuleHandleExW, GetProcAddress, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows_sys::Win32::System::Threading::{IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS};

type FnSetPriorityClass = unsafe extern "system" fn(HANDLE, u32) -> BOOL;
type FnCreateMutexA = unsafe extern "system" fn(*const c_void, BOOL, *const u8) -> HANDLE;
type FnFreeLibrary = unsafe extern "system" fn(*mut c_void) -> BOOL;
type FnCreateProcessW = unsafe extern "system" fn(
    *const u16, *mut u16, *const c_void, *const c_void, BOOL, u32, *const c_void, *const u16,
    *const c_void, *mut c_void,
) -> BOOL;
type FnXInputGetState = unsafe extern "system" fn(u32, *mut XInputState) -> u32;
type FnCoCreateInstance = unsafe extern "system" fn(
    *const ComGuid, *mut c_void, u32, *const ComGuid, *mut *mut c_void,
) -> i32;

const XINPUT_ERROR_SUCCESS: u32 = 0;
const XINPUT_ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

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

pub static PRELOADED_FFXI_MAIN: AtomicUsize = AtomicUsize::new(0);
pub static SESSION_POOL_TARGET: AtomicU8 = AtomicU8::new(0);
pub static SESSION_POOL_PREPARED: AtomicBool = AtomicBool::new(false);
pub static ACTIVE_XINPUT_SLOT: AtomicU8 = AtomicU8::new(u8::MAX);
pub static SUPPRESS_IDLE_DLL_HOOKS: AtomicBool = AtomicBool::new(false);
static HOOKED_MODULES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

pub fn encode_pool_size(pool: AssetPoolSize) -> u8 {
    match pool {
        AssetPoolSize::Stock => 0,
        AssetPoolSize::Mb512 => 1,
        AssetPoolSize::Gb1 => 2,
    }
}

fn decode_pool_size(raw: u8) -> AssetPoolSize {
    match raw {
        1 => AssetPoolSize::Mb512,
        2 => AssetPoolSize::Gb1,
        _ => AssetPoolSize::Stock,
    }
}

pub struct SessionAssetPoolGuard;

impl Drop for SessionAssetPoolGuard {
    fn drop(&mut self) {
        crate::asset_pool::win32_pool::disarm_probe();
        SESSION_POOL_PREPARED.store(false, Ordering::Release);
        SESSION_POOL_TARGET.store(0, Ordering::Release);
    }
}

pub fn is_module_hooked(module: *mut c_void) -> bool {
    let addr = module as usize;
    HOOKED_MODULES.lock().is_ok_and(|list| list.contains(&addr))
}

pub fn try_claim_hooked_module(module: *mut c_void) -> bool {
    let addr = module as usize;
    if let Ok(mut list) = HOOKED_MODULES.lock() {
        if list.contains(&addr) {
            return false;
        }
        list.push(addr);
    }
    true
}

pub fn evict_unloaded_module(module: *mut c_void) {
    let addr = module as usize;
    if let Ok(mut list) = HOOKED_MODULES.lock() {
        list.retain(|&m| m != addr);
    }
}

pub fn clear_hooked_modules() {
    if let Ok(mut list) = HOOKED_MODULES.lock() {
        list.clear();
    }
}

fn loader_hook_entries() -> [(&'static str, *const c_void, &'static AtomicUsize); 5] {
    [
        ("LoadLibraryA", hook_load_library_a as *const c_void, &ORIG_LOAD_LIBRARY_A),
        ("LoadLibraryW", hook_load_library_w as *const c_void, &ORIG_LOAD_LIBRARY_W),
        ("LoadLibraryExA", hook_load_library_ex_a as *const c_void, &ORIG_LOAD_LIBRARY_EX_A),
        ("LoadLibraryExW", hook_load_library_ex_w as *const c_void, &ORIG_LOAD_LIBRARY_EX_W),
        ("FreeLibrary", hook_free_library as *const c_void, &ORIG_FREE_LIBRARY),
    ]
}

unsafe fn ensure_loader_originals() {
    unsafe {
        resolve_originals(
            c"KERNELBASE.dll",
            c"KERNEL32.dll",
            &[
                (c"SetPriorityClass", &ORIG_SET_PRIORITY),
                (c"CreateMutexA", &ORIG_CREATE_MUTEX_A),
                (c"LoadLibraryA", &ORIG_LOAD_LIBRARY_A),
                (c"LoadLibraryW", &ORIG_LOAD_LIBRARY_W),
                (c"LoadLibraryExA", &ORIG_LOAD_LIBRARY_EX_A),
                (c"LoadLibraryExW", &ORIG_LOAD_LIBRARY_EX_W),
                (c"FreeLibrary", &ORIG_FREE_LIBRARY),
            ],
        );
    }
}

unsafe fn patch_kernel_table(
    entries: &[(&str, *const c_void, &AtomicUsize)],
    mut patcher: impl FnMut(&str, &str, *const c_void) -> Option<*const c_void>,
) {
    for &(name, hook_fn, slot) in entries {
        for dll in ["KERNEL32.dll", "api-ms-win-core-libraryloader-l1-2-0.dll"] {
            if let Some(orig) = patcher(dll, name, hook_fn) {
                store_orig_once(slot, orig);
            }
        }
    }
}

pub unsafe fn install_os_hooks() {
    unsafe {
        ensure_loader_originals();
        let extra = [
            ("SetPriorityClass", hook_set_priority_class as *const c_void, &ORIG_SET_PRIORITY),
            ("CreateMutexA", hook_create_mutex_a as *const c_void, &ORIG_CREATE_MUTEX_A),
        ];
        patch_kernel_table(&extra, |d, n, h| patch_iat_all_modules(d, n, h));
        patch_kernel_table(&loader_hook_entries(), |d, n, h| patch_iat_all_modules(d, n, h));
    }
}

pub unsafe fn install_loader_hooks_in_module(module: *mut c_void) {
    unsafe {
        ensure_loader_originals();
        crate::crash::install_filter_hook_in_module(module);
        patch_kernel_table(&loader_hook_entries(), |d, n, h| patch_iat_in_module(module, d, n, h));
    }
}

/// Patch `XInputGetState` across `XINPUT1_3.dll`, `XINPUT1_4.dll`, and `XINPUT9_1_0.dll` by
/// both resolved target address (catching `xinputdll.dll`'s ordinal `#2` import!) and name.
unsafe fn install_xinput_hooks_in_module(module: *mut c_void) {
    let targets: &[(&str, &CStr, *const c_void, &AtomicUsize)] = &[
        ("XINPUT1_3.dll", c"XINPUT1_3.dll", hook_xinput_get_state_13 as *const c_void, &ORIG_XINPUT_1_3),
        ("XINPUT1_4.dll", c"XINPUT1_4.dll", hook_xinput_get_state_14 as *const c_void, &ORIG_XINPUT_1_4),
        ("XINPUT9_1_0.dll", c"XINPUT9_1_0.dll", hook_xinput_get_state_910 as *const c_void, &ORIG_XINPUT_9_1_0),
    ];

    unsafe {
        for &(dll_name, c_dll, hook_fn, slot) in targets {
            let xmod = GetModuleHandleA(c_dll.as_ptr().cast());
            if !xmod.is_null() {
                let proc = GetProcAddress(xmod, c"XInputGetState".as_ptr().cast()).or_else(|| {
                    (!dll_name.eq_ignore_ascii_case("XINPUT9_1_0.dll"))
                        .then(|| GetProcAddress(xmod, 2usize as *const u8))
                        .flatten()
                });
                if let Some(p) = proc {
                    store_orig_once(slot, p as *const c_void);
                    let _ = patch_iat_by_target_in_module(module, dll_name, p as *const c_void, hook_fn);
                }
            }
            if let Some(orig) = patch_iat_in_module(module, dll_name, "XInputGetState", hook_fn) {
                store_orig_once(slot, orig);
            }
        }
    }
}

pub unsafe fn install_module_hooks(module: *mut c_void) {
    unsafe {
        crate::regvirt::win32_hooks::install_in_module(module);
        crate::d3d8_hooks::install_in_module(module);
        crate::runtime::win32_input::install_in_module(module);
        crate::dsound_proxy::win32::install_in_module(module);
        install_loader_hooks_in_module(module);
        install_xinput_hooks_in_module(module);
        for &(dll, name, hook_fn, slot) in &[
            ("KERNEL32.dll", "SetPriorityClass", hook_set_priority_class as *const c_void, &ORIG_SET_PRIORITY),
            ("KERNEL32.dll", "CreateMutexA", hook_create_mutex_a as *const c_void, &ORIG_CREATE_MUTEX_A),
            ("ole32.dll", "CoCreateInstance", hook_co_create_instance as *const c_void, &ORIG_CO_CREATE_INSTANCE),
        ] {
            if let Some(orig) = patch_iat_in_module(module, dll, name, hook_fn) {
                store_orig_once(slot, orig);
            }
        }
    }
}

pub unsafe fn install_xiris_wine_helper_hook<FLog>(d3d8_mod: *mut c_void, emit_log: &mut FLog)
where
    FLog: FnMut(LogLevel, &str, String),
{
    if d3d8_mod.is_null() || !is_running_under_wine() {
        return;
    }
    unsafe {
        if let Some(orig) = patch_iat_in_module(
            d3d8_mod,
            "KERNEL32.dll",
            "CreateProcessW",
            hook_create_process_w as *const c_void,
        ) {
            store_orig_once(&ORIG_CREATE_PROCESS_W, orig);
            emit_log(
                LogLevel::Info,
                "d3d8",
                "Armed Wine xiris-helper.exe redirect -> linux-helper/ (64-bit OpenSharedHandleByName d3d12 shim)".into(),
            );
        }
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
        let redirected_wide = candidate.and_then(|raw_app| {
            resolve_wine_xiris_helper_redirect_with_base(&raw_app, exe_dir.as_deref())
                .map(|p| path_to_wide_nul(&p))
        });
        let effective_app = redirected_wide
            .as_ref()
            .map_or(app_name, |w| w.as_ptr());
        f(
            effective_app,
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
        if !rclsid.is_null() && !riid.is_null() && !ppv.is_null() && *rclsid == CLSID_FFXI_MAIN {
            let h_main = PRELOADED_FFXI_MAIN.load(Ordering::Relaxed) as *mut c_void;
            if !h_main.is_null() {
                match com_create_from_dll(h_main, &*rclsid, p_unk_outer, &*riid) {
                    Ok(obj) => {
                        *ppv = obj;
                        maybe_prepare_pool_on_co_create(h_main as usize);
                        return 0;
                    }
                    Err(ComDllError::CreateInstance(hr)) => {
                        *ppv = std::ptr::null_mut();
                        return hr;
                    }
                    Err(ComDllError::MissingExport | ComDllError::GetClassObject(_)) => {}
                }
            }
        }

        let orig = ORIG_CO_CREATE_INSTANCE.load(Ordering::Relaxed);
        if orig != 0 {
            let f: FnCoCreateInstance = std::mem::transmute(orig);
            let hr = f(rclsid, p_unk_outer, dw_cls_context, riid, ppv);
            if hr >= 0 && !rclsid.is_null() && *rclsid == CLSID_FFXI_MAIN {
                let h_mod = GetModuleHandleA(c"FFXiMain.dll".as_ptr().cast()) as usize;
                if h_mod != 0 {
                    maybe_prepare_pool_on_co_create(h_mod);
                }
            }
            return hr;
        }
        -2147467259 // E_FAIL
    }
}

/// Fallback preparation site if `FFXiMain.dll` was loaded via `CoCreateInstance` rather than
/// our preload path. Runs at most once per `GameStart` session on the game thread before
/// `FFXiMain` initializes `GnN::MemManager`.
fn maybe_prepare_pool_on_co_create(h_main: usize) {
    if h_main == 0 || SESSION_POOL_PREPARED.swap(true, Ordering::AcqRel) {
        return;
    }
    let target = decode_pool_size(SESSION_POOL_TARGET.load(Ordering::Acquire));
    if (target.is_extended() || crate::asset_pool::win32_pool::was_module_patched(h_main))
        && let Ok(prepared) = crate::asset_pool::win32_pool::prepare(h_main, target)
        && target.is_extended()
    {
        crate::asset_pool::win32_pool::arm_probe(prepared);
    }
    crate::asset_pool::win32_pool::note_session_module(h_main);
}

unsafe extern "system" fn hook_set_priority_class(process: HANDLE, priority: u32) -> BOOL {
    if let Some(ctx) = hook_context() {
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
            if let Some(mut namespaced) =
                crate::polcore_bridge::namespace_polcore_sync_name(&s, std::process::id())
            {
                namespaced.push('\0');
                return f(attrs, initial_owner, namespaced.as_ptr());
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
        let resolved = module_path_and_basename(module)
            .map(|(full, _)| full)
            .unwrap_or_else(|| raw_path.to_string());
        let is_ffxi = is_ffxi_hook_target_basename(&resolved);
        let is_hook_plugin = crate::config_guard::win32::is_under_hook_root(&resolved);
        if is_ffxi && SUPPRESS_IDLE_DLL_HOOKS.load(Ordering::Acquire) {
            return;
        }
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

unsafe fn dispatch_load_library(
    name: Option<String>,
    call_orig: impl FnOnce() -> *mut c_void,
) -> *mut c_void {
    if let Some(ref name) = name
        && is_xinputdll_basename(name)
        && !crate::runtime::should_allow_xinput_reload()
    {
        return std::ptr::null_mut();
    }
    let module = call_orig();
    if !module.is_null()
        && (module as usize & 3) == 0
        && !is_module_hooked(module)
        && let Some(ref name) = name
    {
        unsafe {
            on_dll_loaded(module, name);
        }
    }
    module
}

unsafe fn dispatch_load_library_ex(
    flags: u32,
    call_orig: impl FnOnce() -> *mut c_void,
    decode_name: impl FnOnce() -> Option<String>,
) -> *mut c_void {
    const DATAFILE_FLAGS: u32 = 0x62;
    let module = call_orig();
    if !module.is_null()
        && (flags & DATAFILE_FLAGS) == 0
        && (module as usize & 3) == 0
        && !is_module_hooked(module)
        && let Some(name) = decode_name()
    {
        unsafe {
            on_dll_loaded(module, &name);
        }
    }
    module
}

unsafe fn ansi_ptr_opt(path: *const u8) -> Option<String> {
    (!path.is_null()).then(|| unsafe { CStr::from_ptr(path as *const i8).to_string_lossy().into_owned() })
}

macro_rules! def_load_library_hooks {
    ($ch:ty, $dec:ident, $hook:ident, $orig:ident, $hook_ex:ident, $orig_ex:ident) => {
        unsafe extern "system" fn $hook(path: *const $ch) -> *mut c_void {
            let orig = $orig.load(Ordering::Relaxed);
            if orig == 0 {
                return std::ptr::null_mut();
            }
            unsafe {
                dispatch_load_library($dec(path), || {
                    let f: unsafe extern "system" fn(*const $ch) -> *mut c_void =
                        std::mem::transmute(orig);
                    f(path)
                })
            }
        }

        unsafe extern "system" fn $hook_ex(path: *const $ch, file: HANDLE, flags: u32) -> *mut c_void {
            let orig = $orig_ex.load(Ordering::Relaxed);
            if orig == 0 {
                return std::ptr::null_mut();
            }
            unsafe {
                dispatch_load_library_ex(
                    flags,
                    || {
                        let f: unsafe extern "system" fn(*const $ch, HANDLE, u32) -> *mut c_void =
                            std::mem::transmute(orig);
                        f(path, file, flags)
                    },
                    || $dec(path),
                )
            }
        }
    };
}

def_load_library_hooks!(u8, ansi_ptr_opt, hook_load_library_a, ORIG_LOAD_LIBRARY_A, hook_load_library_ex_a, ORIG_LOAD_LIBRARY_EX_A);
def_load_library_hooks!(u16, wide_ptr_to_string, hook_load_library_w, ORIG_LOAD_LIBRARY_W, hook_load_library_ex_w, ORIG_LOAD_LIBRARY_EX_W);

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

unsafe fn filter_xinput_call(orig: usize, user_index: u32, state: *mut XInputState) -> u32 {
    if orig == 0 {
        return XINPUT_ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        let f: FnXInputGetState = std::mem::transmute(orig);
        if state.is_null() {
            return f(user_index, state);
        }
        let raw_cached = ACTIVE_XINPUT_SLOT.load(Ordering::Relaxed);
        let cached_slot = (raw_cached < 4).then_some(raw_cached as u32);
        let (res, active_slot, next_cached) =
            poll_xinput_with_failover(user_index, cached_slot, |slot| f(slot, state));
        ACTIVE_XINPUT_SLOT.store(
            next_cached.map_or(u8::MAX, |s| s as u8),
            Ordering::Relaxed,
        );
        if res == XINPUT_ERROR_SUCCESS
            && let Some(ctx) = hook_context()
        {
            let unfocused = !ctx.gfx.eco.is_focused();
            let block_all = unfocused && ctx.block_unfocused_pad.load(Ordering::Relaxed);
            let raw = (*state).gamepad.w_buttons;
            (*state).gamepad.w_buttons =
                ctx.pad_filter
                    .filter_read(active_slot as usize, raw, block_all);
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

macro_rules! xinput_hook {
    ($fn_name:ident, $orig:ident) => {
        unsafe extern "system" fn $fn_name(user_index: u32, state: *mut XInputState) -> u32 {
            unsafe { filter_xinput_call($orig.load(Ordering::Relaxed), user_index, state) }
        }
    };
}

xinput_hook!(hook_xinput_get_state_13, ORIG_XINPUT_1_3);
xinput_hook!(hook_xinput_get_state_14, ORIG_XINPUT_1_4);
xinput_hook!(hook_xinput_get_state_910, ORIG_XINPUT_9_1_0);
