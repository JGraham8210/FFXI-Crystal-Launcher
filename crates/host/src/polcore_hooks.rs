//! 32-bit x86 `polcore.dll` slot definitions, `pol_call!` macros, home-slot mutex acquisition,
//! `CreateSemaphoreA` namespacing hook, `TCP_NODELAY` socket hooks, and heap allocator callbacks.

use crate::polcore_bridge::namespace_polcore_sync_name;
use crate::win32_util::win::{load_system_dll, to_wide_nul};
use crate::win32_util::x86::OwnerOnlySecurity;
use crystal_ipc::LogLevel;
use std::ffi::{c_void, CStr, CString};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    GetProcessHeap, HeapAlloc, HeapFree, HeapReAlloc, HEAP_ZERO_MEMORY,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};

// `IPOLCoreCom` vtable slots (`0x100AC984`, `stdcall`)
pub(crate) const VTABLE_GET_COMMON_FN_TABLE: usize = 7;
pub(crate) const VTABLE_SET_PARAM_INIT_W: usize = 17;
pub(crate) const VTABLE_SET_AREA_CODE: usize = 27;

// `GetCommonFunctionTable` (`&unk_100C4180`) slots (ALL `extern "C"` / `cdecl`, verified against `app.dll.c`)
pub(crate) const SLOT_START_FRIEND_LIST: usize = 163;
pub(crate) const SLOT_PUMP_FRIEND_LIST: usize = 164;
pub(crate) const SLOT_GET_FRIEND_ROW: usize = 167;
pub(crate) const SLOT_GET_BLOCKED_ROW: usize = 169;
pub(crate) const SLOT_START_HANDLE_LIST: usize = 171;
pub(crate) const SLOT_PUMP_HANDLE_LIST: usize = 172;
pub(crate) const SLOT_START_CONTENT_LIST: usize = 175;
pub(crate) const SLOT_PUMP_CONTENT_LIST: usize = 176;
pub(crate) const SLOT_GET_SELECTED_CHAR: usize = 190;
pub(crate) const SLOT_GET_OWN_STATUS: usize = 206;
pub(crate) const SLOT_GET_CURRENT_APP: usize = 207;
pub(crate) const SLOT_CLEAR_PUSH_CB: usize = 288;
pub(crate) const SLOT_SET_INTERFACE_REG_ROOT: usize = 367;
pub(crate) const SLOT_START_MY_STATUS: usize = 374;
pub(crate) const SLOT_PUMP_MY_STATUS: usize = 375;
pub(crate) const SLOT_START_CHANGE_MY_STATUS: usize = 376;
pub(crate) const SLOT_PUMP_CHANGE_MY_STATUS: usize = 377;
pub(crate) const SLOT_START_GROUP_LIST: usize = 383;
pub(crate) const SLOT_PUMP_GROUP_LIST: usize = 384;
pub(crate) const SLOT_SET_LANGUAGE: usize = 420;
pub(crate) const SLOT_INET_MUTEX: usize = 806;
pub(crate) const SLOT_START_LOGIN: usize = 814;
pub(crate) const SLOT_PUMP_LOGIN: usize = 815;
pub(crate) const SLOT_START_LOGOUT: usize = 816;
pub(crate) const SLOT_PUMP_LOGOUT: usize = 817;
pub(crate) const SLOT_PUMP_BACKGROUND: usize = 818;
pub(crate) const SLOT_SET_STATUS_CB: usize = 819;
pub(crate) const SLOT_SET_ALLOCATORS: usize = 824;
pub(crate) const SLOT_ALLOC_NET_HEADER: usize = 825;
pub(crate) const SLOT_GET_LOGIN_PARAMS: usize = 835;
pub(crate) const SLOT_GET_CONN_LEVEL: usize = 838;
pub(crate) const SLOT_INIT_NET_HEADER: usize = 845;
pub(crate) const SLOT_ADD_NET_PROFILE: usize = 846;
pub(crate) const SLOT_SET_POL_ID: usize = 851;
pub(crate) const SLOT_SET_POL_PASSWORD: usize = 852;
pub(crate) const SLOT_SET_LOGIN_SERVER: usize = 853;
pub(crate) const SLOT_ENCODE_POL_ID: usize = 854;
pub(crate) const SLOT_ENCODE_STR258: usize = 858;
pub(crate) const SLOT_ENCODE_STR258_ALT1: usize = 860;
pub(crate) const SLOT_ENCODE_STR258_ALT2: usize = 864;
pub(crate) const SLOT_ENCODE_HOST65: usize = 868;
pub(crate) const SLOT_SET_MEMBER_SLOT: usize = 870;
pub(crate) const SLOT_SET_NET_PROFILE_NAME: usize = 886;
pub(crate) const SLOT_ACTIVATE_NET_PROFILE: usize = 891;
pub(crate) const SLOT_ENCODE_PROXY_HOST65: usize = 892;
pub(crate) const SLOT_INIT_STORAGE_A: usize = 914;
pub(crate) const SLOT_INIT_STORAGE_B: usize = 919;
pub(crate) const SLOT_FILE_INIT: usize = 932;
pub(crate) const SLOT_SET_NON_JP_FLAG: usize = 965;
pub(crate) const SLOT_CLEAR_EXIT_STATUS: usize = 969;
pub(crate) const SLOT_GET_EXIT_CODE: usize = 970;
pub(crate) const SLOT_GET_EXIT_MESSAGE: usize = 1027;
pub(crate) const SLOT_MESSAGE_NOTICES: usize = 1032;
pub(crate) const SLOT_GET_PUMP_ERROR: usize = 1103;
pub(crate) const SLOT_PRE_GAME_LAUNCH: usize = 1140;
pub(crate) const SLOT_SET_RUNNING_GAME_ID: usize = 1175;
pub(crate) const SLOT_SET_UCS_AREA_KBN: usize = 1309;
pub(crate) const SLOT_SET_INSTALL_FOLDER_W: usize = 1456;
pub(crate) const SLOT_SET_SQEX_AUTH: usize = 1502;
pub(crate) const SLOT_SET_JP_FLAG: usize = 1527;
pub(crate) const SLOT_SET_UI_LANGUAGE: usize = 1528;

pub(crate) const VIEWER_APP_ID: i32 = 1000;
pub(crate) const FFXI_APP_ID: i32 = 1;
const POL_HOME_SLOT_FALLBACK: i32 = 84;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_ABANDONED: u32 = 0x0000_0080;

/// Invoke a `cdecl` slot in `polcore.dll`'s `GetCommonFunctionTable`.
macro_rules! pol_call {
    ($tbl:expr, $slot:expr, () -> $ret:ty) => {{
        let __f: unsafe extern "C" fn() -> $ret =
            ::core::mem::transmute(*($tbl as *const usize).add($slot));
        __f()
    }};
    ($tbl:expr, $slot:expr, ($($arg:expr => $ty:ty),+ $(,)?) -> $ret:ty) => {{
        let __f: unsafe extern "C" fn($($ty),+) -> $ret =
            ::core::mem::transmute(*($tbl as *const usize).add($slot));
        __f($($arg),+)
    }};
}
pub(crate) use pol_call;

/// Invoke an optional `cdecl` slot in `GetCommonFunctionTable` when non-null.
macro_rules! pol_call_if {
    ($tbl:expr, $slot:expr, ($($tt:tt)*) -> $ret:ty) => {{
        let __tbl = $tbl as *const usize;
        if *__tbl.add($slot) != 0 {
            Some($crate::polcore_hooks::pol_call!(__tbl, $slot, ($($tt)*) -> $ret))
        } else {
            None
        }
    }};
}
pub(crate) use pol_call_if;

/// Claim an exclusive per-process PlayOnline home storage slot (`pub\home{10..=99}`) via a
/// named Win32 mutex so zero-stagger multibox launches never race `polcore.dll`'s async file
/// worker threads while keeping stock PlayOnline Viewer slots `01..08` untouched.
pub(crate) unsafe fn acquire_exclusive_home_slot() -> (i32, HANDLE) {
    unsafe {
        let owner_sec = OwnerOnlySecurity::current_user();
        let sec_ptr = owner_sec
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr() as *const _);
        for slot in 10..=99 {
            let wide = to_wide_nul(&format!("Local\\CrystalPolHomeSlot_{slot:02}"));
            let mtx = CreateMutexW(sec_ptr, 0, wide.as_ptr());
            if mtx.is_null() {
                continue;
            }
            let rc = WaitForSingleObject(mtx, 0);
            if rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED {
                return (slot, mtx);
            }
            CloseHandle(mtx);
        }
        (POL_HOME_SLOT_FALLBACK, std::ptr::null_mut())
    }
}

const IPPROTO_TCP: i32 = 6;
const TCP_NODELAY: i32 = 1;

type FnConnect = unsafe extern "system" fn(usize, *const c_void, i32) -> i32;
type FnSetSockOpt = unsafe extern "system" fn(usize, i32, i32, *const u8, i32) -> i32;
type FnCreateSemaphoreA =
    unsafe extern "system" fn(*const c_void, i32, i32, *const u8) -> HANDLE;

static WS_SETSOCKOPT: AtomicUsize = AtomicUsize::new(0);
static ORIG_CONNECT_WS2: AtomicUsize = AtomicUsize::new(0);
static ORIG_CONNECT_WSOCK: AtomicUsize = AtomicUsize::new(0);
static ORIG_POLCORE_CREATE_SEMAPHORE_A: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn hook_polcore_create_semaphore_a(
    attrs: *const c_void,
    initial_count: i32,
    max_count: i32,
    name: *const u8,
) -> HANDLE {
    let orig = ORIG_POLCORE_CREATE_SEMAPHORE_A.load(Ordering::Relaxed);
    if orig == 0 {
        return std::ptr::null_mut();
    }
    unsafe {
        let f: FnCreateSemaphoreA = std::mem::transmute(orig);
        if !name.is_null() {
            let raw = CStr::from_ptr(name as *const i8).to_string_lossy();
            if let Some(namespaced) = namespace_polcore_sync_name(&raw, std::process::id())
                && let Ok(c_name) = CString::new(namespaced)
            {
                return f(
                    attrs,
                    initial_count,
                    max_count,
                    c_name.as_ptr().cast::<u8>(),
                );
            }
        }
        f(attrs, initial_count, max_count, name)
    }
}

/// Hook `polcore.dll`'s `KERNEL32.dll!CreateSemaphoreA` IAT entry so internal semaphores are
/// namespaced with `::crystal-pid-{pid}`. (`CreateMutexA` is already patched once by
/// `os_hooks::install_module_hooks` -> `hook_create_mutex_a` during `on_module_loaded`.)
pub(crate) unsafe fn install_polcore_sync_hooks<FLog>(h_pol: *mut c_void, emit_log: &mut FLog)
where
    FLog: FnMut(LogLevel, &str, String),
{
    unsafe {
        if let Some(prev) = crate::iat::patch_iat_in_module(
            h_pol,
            "KERNEL32.dll",
            "CreateSemaphoreA",
            hook_polcore_create_semaphore_a as *const c_void,
        ) {
            crate::iat::store_orig_once(&ORIG_POLCORE_CREATE_SEMAPHORE_A, prev);
            emit_log(
                LogLevel::Info,
                "polcore",
                format!(
                    "Namespaced polcore.dll CreateSemaphoreA for PID {} (CreateMutexA handled by OS hook)",
                    std::process::id()
                ),
            );
        }
    }
}

#[inline]
pub(crate) unsafe fn apply_tcp_nodelay(s: usize) {
    unsafe {
        let opt_fn = WS_SETSOCKOPT.load(Ordering::Relaxed);
        if opt_fn != 0 {
            let setsockopt: FnSetSockOpt = std::mem::transmute(opt_fn);
            let on: i32 = 1;
            let _ = setsockopt(
                s,
                IPPROTO_TCP,
                TCP_NODELAY,
                (&on as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            );
        }
    }
}

#[inline]
pub(crate) fn connect_ws2_hook_ptr() -> *const c_void {
    hook_connect_ws2 as *const c_void
}

#[inline]
unsafe fn dispatch_connect(
    slot: &AtomicUsize,
    s: usize,
    name: *const c_void,
    namelen: i32,
) -> i32 {
    unsafe {
        apply_tcp_nodelay(s);
        let orig = slot.load(Ordering::Relaxed);
        if orig != 0 {
            let f: FnConnect = std::mem::transmute(orig);
            return f(s, name, namelen);
        }
        -1
    }
}

unsafe extern "system" fn hook_connect_ws2(s: usize, name: *const c_void, namelen: i32) -> i32 {
    unsafe { dispatch_connect(&ORIG_CONNECT_WS2, s, name, namelen) }
}

unsafe extern "system" fn hook_connect_wsock(s: usize, name: *const c_void, namelen: i32) -> i32 {
    unsafe { dispatch_connect(&ORIG_CONNECT_WSOCK, s, name, namelen) }
}

/// Hook `polcore.dll`'s `ws2_32.dll!connect` / `wsock32.dll!connect` imports (whether
/// imported by name or ordinal) so every PlayOnline TCP socket runs with `TCP_NODELAY`.
pub(crate) unsafe fn install_polcore_socket_hooks<FLog>(h_pol: *mut c_void, emit_log: &mut FLog)
where
    FLog: FnMut(LogLevel, &str, String),
{
    unsafe {
        let ws2 = load_system_dll(c"ws2_32.dll");
        if !ws2.is_null()
            && let Some(opt_proc) = GetProcAddress(ws2, c"setsockopt".as_ptr().cast())
        {
            WS_SETSOCKOPT.store(opt_proc as usize, Ordering::Relaxed);
        }

        let targets: &[(&str, &CStr, *const c_void, &AtomicUsize)] = &[
            ("ws2_32.dll", c"ws2_32.dll", hook_connect_ws2 as *const c_void, &ORIG_CONNECT_WS2),
            ("wsock32.dll", c"wsock32.dll", hook_connect_wsock as *const c_void, &ORIG_CONNECT_WSOCK),
        ];
        let mut hooked = 0usize;
        for &(dll_name, c_dll, hook_fn, slot) in targets {
            let m = GetModuleHandleA(c_dll.as_ptr().cast());
            if m.is_null() {
                continue;
            }
            if let Some(target_proc) = GetProcAddress(m, c"connect".as_ptr().cast())
                && let Some(prev) = crate::iat::patch_iat_by_target_in_module(
                    h_pol,
                    dll_name,
                    target_proc as *const c_void,
                    hook_fn,
                )
            {
                crate::iat::store_orig_once(slot, prev);
                hooked += 1;
            }
        }
        if hooked > 0 {
            emit_log(
                LogLevel::Info,
                "polcore",
                "Enabled TCP_NODELAY on polcore.dll sockets (Nagle disabled)".into(),
            );
        }
    }
}

pub(crate) fn ensure_home_msg_dirs(pol_dir: &Path, slot: i32) {
    let base = pol_dir.join("pub").join(format!("home{slot:02}")).join("msg");
    for sub in ["s/a", "s/b", "r/a", "r/b"] {
        let _ = std::fs::create_dir_all(base.join(sub));
    }
}

pub(crate) unsafe extern "C" fn polcore_malloc(size: usize) -> *mut c_void {
    unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size.max(1)) }
}

pub(crate) unsafe extern "C" fn polcore_free(ptr: *mut c_void) {
    if !ptr.is_null() {
        unsafe {
            HeapFree(GetProcessHeap(), 0, ptr);
        }
    }
}

pub(crate) unsafe extern "C" fn polcore_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe {
        let heap = GetProcessHeap();
        if ptr.is_null() {
            HeapAlloc(heap, HEAP_ZERO_MEMORY, size.max(1))
        } else if size == 0 {
            HeapFree(heap, 0, ptr);
            std::ptr::null_mut()
        } else {
            HeapReAlloc(heap, HEAP_ZERO_MEMORY, ptr, size)
        }
    }
}
