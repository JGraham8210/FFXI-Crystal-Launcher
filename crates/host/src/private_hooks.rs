//! 32-bit x86 Windows (`i686`) private-server `polcore.dll` `GetCommonFunctionTable` overrides
//! (`extern "C"` / `cdecl`) and `WS2_32.dll` Winsock IAT hooks (`extern "system"` / `stdcall`).

use crate::iat::{
    is_readable_range, patch_iat_by_target_in_module, patch_iat_in_module, store_orig_once,
};
use crate::polcore_hooks::{apply_tcp_nodelay, connect_ws2_hook_ptr};
use crate::private::{
    classify_pol_hostname, IxffStreamScanner, PolHostDisposition, PrivateRuntimeState,
    CHAR_SLOT_RECORD_BYTES,
};
use crate::win32_util::win::load_system_dll;
use crate::win32_util::x86::ansi_ptr_to_string_bounded;
use crystal_ipc::{zeroize_byte_slice, LogLevel, PrivateSessionSpec};
use std::cell::UnsafeCell;
use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use windows_sys::Win32::System::Memory::{
    VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE,
};

const AF_INET: u16 = 2;
const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: i32 = -1;
const MSG_PEEK: i32 = 0x0002;
const WSAHOST_NOT_FOUND: i32 = 11001;
const LOBBY_VIEW_DEFAULT_PORT: u16 = 54001;
const LOOPBACK_IPV4: [u8; 4] = [127, 0, 0, 1];
const UNSPECIFIED_IPV4: [u8; 4] = [0, 0, 0, 0];
const EXEC_PAGE_MASK: u32 = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

// `polcore.dll` `GetCommonFunctionTable` (`&unk_100C4180`) slot indices overridden offline.
const SLOT_GET_HANDLE_INFO: usize = 173; // +692
const SLOT_START_CONTENT_LIST: usize = 175; // +700
const SLOT_PUMP_CONTENT_LIST: usize = 176; // +704
const SLOT_GET_CHAR_SLOT: usize = 177; // +708 (`sub_1001D8B0`)
const SLOT_START_CHAR_OP_A: usize = 179; // +716
const SLOT_PUMP_CHAR_OP_A: usize = 180; // +720
const SLOT_START_CHAR_OP_B: usize = 181; // +724
const SLOT_PUMP_CHAR_OP_B: usize = 182; // +728
const SLOT_LINK_CHAR_HANDLE_A: usize = 183; // +732
const SLOT_LINK_CHAR_HANDLE_B: usize = 184; // +736
const SLOT_START_GAME_LOGIN_STATUS: usize = 195; // +780
const SLOT_PUMP_GAME_LOGIN_STATUS: usize = 196; // +784
const SLOT_GET_ACCOUNT_BLOB_52: usize = 936; // +3744 (`sub_100188D0`)
const SLOT_GET_SESSION_KEY_16: usize = 1003; // +4012 (`sub_10018C00`)

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: [u8; 2],
    sin_addr: [u8; 4],
    _sin_zero: [u8; 8],
}

#[repr(C)]
struct RawHostent {
    h_name: *mut u8,
    h_aliases: *mut *mut u8,
    h_addrtype: i16,
    h_length: i16,
    h_addr_list: *mut *mut u8,
}

#[repr(C)]
struct LoopbackHostentBlock {
    hostent: RawHostent,
    aliases: [*mut u8; 1],
    addr_list: [*mut u8; 2],
    addr: [u8; 4],
    name: [u8; 15],
}

impl LoopbackHostentBlock {
    const fn zeroed() -> Self {
        Self {
            hostent: RawHostent {
                h_name: std::ptr::null_mut(),
                h_aliases: std::ptr::null_mut(),
                h_addrtype: AF_INET as i16,
                h_length: 4,
                h_addr_list: std::ptr::null_mut(),
            },
            aliases: [std::ptr::null_mut()],
            addr_list: [std::ptr::null_mut(); 2],
            addr: LOOPBACK_IPV4,
            name: *b"ffxi00.pol.com\0",
        }
    }
}

thread_local! {
    static LOOPBACK_HOSTENT: UnsafeCell<LoopbackHostentBlock> =
        const { UnsafeCell::new(LoopbackHostentBlock::zeroed()) };
}

type FnWsaSetLastError = unsafe extern "system" fn(i32);
type FnGetHostByName = unsafe extern "system" fn(*const u8) -> *mut RawHostent;
type FnConnect = unsafe extern "system" fn(usize, *const c_void, i32) -> i32;
type FnRecv = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
type FnSendTo = unsafe extern "system" fn(usize, *const u8, i32, i32, *const c_void, i32) -> i32;
type FnRecvFrom =
    unsafe extern "system" fn(usize, *mut u8, i32, i32, *mut c_void, *mut i32) -> i32;
type FnCloseSocket = unsafe extern "system" fn(usize) -> i32;

macro_rules! atomic_usize_slots {
    ($($name:ident),* $(,)?) => { $(static $name: AtomicUsize = AtomicUsize::new(0);)* };
}
atomic_usize_slots!(
    ORIG_WSA_SET_LAST_ERROR, ORIG_GETHOSTBYNAME, ORIG_CONNECT,
    ORIG_RECV, ORIG_SENDTO, ORIG_RECVFROM, ORIG_CLOSESOCKET,
);

static PRIVATE_ACTIVE: AtomicBool = AtomicBool::new(false);
static HAIRPIN_ENABLED: AtomicBool = AtomicBool::new(false);
static LOCAL_VIEW_PORT_HOST: AtomicU16 = AtomicU16::new(0);
static RESOLVED_SERVER_IP_NET: AtomicU32 = AtomicU32::new(0);
static LAST_ADVERTISED_ZONE_IP_NET: AtomicU32 = AtomicU32::new(0);
static ACTIVE_LOBBY_SOCKET: AtomicUsize = AtomicUsize::new(INVALID_SOCKET);

static PRIVATE_STATE: Mutex<Option<Arc<PrivateRuntimeState>>> = Mutex::new(None);
static LOBBY_SCANNER: Mutex<IxffStreamScanner> = Mutex::new(IxffStreamScanner::new());

/// RAII guard scrubbing and deactivating [`PrivateRuntimeState`] when the host session ends.
pub(crate) struct PrivateSessionGuard {
    _active: (),
}

impl Drop for PrivateSessionGuard {
    fn drop(&mut self) {
        deactivate_private_session();
    }
}

pub(crate) fn is_private_session_active() -> bool {
    PRIVATE_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn activate_private_session(spec: &PrivateSessionSpec) -> PrivateSessionGuard {
    let state = Arc::new(PrivateRuntimeState::from_session_spec(spec));
    LOCAL_VIEW_PORT_HOST.store(state.local_view_port, Ordering::Release);
    RESOLVED_SERVER_IP_NET.store(u32::from_ne_bytes(state.resolved_server_ip), Ordering::Release);
    HAIRPIN_ENABLED.store(state.hairpin, Ordering::Release);
    LAST_ADVERTISED_ZONE_IP_NET.store(0, Ordering::Release);
    ACTIVE_LOBBY_SOCKET.store(INVALID_SOCKET, Ordering::Release);
    reset_lobby_scanner();
    *PRIVATE_STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(state);
    PRIVATE_ACTIVE.store(true, Ordering::Release);
    PrivateSessionGuard { _active: () }
}

fn deactivate_private_session() {
    PRIVATE_ACTIVE.store(false, Ordering::Release);
    HAIRPIN_ENABLED.store(false, Ordering::Release);
    LOCAL_VIEW_PORT_HOST.store(0, Ordering::Release);
    RESOLVED_SERVER_IP_NET.store(0, Ordering::Release);
    LAST_ADVERTISED_ZONE_IP_NET.store(0, Ordering::Release);
    ACTIVE_LOBBY_SOCKET.store(INVALID_SOCKET, Ordering::Release);
    reset_lobby_scanner();
    *PRIVATE_STATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn clone_active_state() -> Option<Arc<PrivateRuntimeState>> {
    PRIVATE_STATE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn reset_lobby_scanner() {
    LOBBY_SCANNER.lock().unwrap_or_else(|e| e.into_inner()).reset();
}

fn ingest_lobby_recv_chunk(chunk: &[u8]) {
    if let Some(state) = clone_active_state() {
        let mut scanner = LOBBY_SCANNER.lock().unwrap_or_else(|e| e.into_inner());
        let _ = state.ingest_lobby_chunk(&mut scanner, chunk);
    }
}

// `polcore.dll` `GetCommonFunctionTable` slot overrides (`extern "C"` / `cdecl`)

unsafe extern "C" fn hook_slot_ret_1() -> i32 { 1 }
unsafe extern "C" fn hook_slot_ret_0() -> i32 { 0 }

unsafe extern "C" fn hook_slot_173_handle_info(idx: u32, out_u32: *mut u32) -> i32 {
    if !out_u32.is_null() {
        unsafe {
            out_u32.write_unaligned(u32::from(idx == 0));
            for i in 1..10 {
                out_u32.add(i).write_unaligned(0);
            }
        }
    }
    0
}

unsafe extern "C" fn hook_slot_177_char_slot(idx: u32, out_104: *mut u8) -> i32 {
    if !out_104.is_null() {
        let mut record = [0u8; CHAR_SLOT_RECORD_BYTES];
        if let Some(state) = clone_active_state() {
            state.copy_char_slot(idx as usize, &mut record);
        }
        unsafe { std::ptr::copy_nonoverlapping(record.as_ptr(), out_104, CHAR_SLOT_RECORD_BYTES) };
        zeroize_byte_slice(&mut record);
    }
    0
}

unsafe extern "C" fn hook_slot_936_account_blob(out_52: *mut u8) -> i32 {
    if !out_52.is_null() {
        unsafe { std::ptr::write_bytes(out_52, 0, 52) };
    }
    0
}

unsafe extern "C" fn hook_slot_1003_session_key(out_16: *mut u8) -> i32 {
    if !out_16.is_null() {
        let mut key = clone_active_state().map_or([0u8; 16], |s| s.copy_slot1003_key());
        unsafe { std::ptr::copy_nonoverlapping(key.as_ptr(), out_16, 16) };
        zeroize_byte_slice(&mut key);
    }
    0
}

unsafe fn write_fn_table_slot(
    fn_table: *const usize,
    slot_idx: usize,
    replacement: *const c_void,
) -> bool {
    if fn_table.is_null() {
        return false;
    }
    unsafe {
        let slot_ptr = (fn_table as *mut usize).add(slot_idx);
        if !is_readable_range(slot_ptr as *const u8, std::mem::size_of::<usize>()) {
            return false;
        }
        let ptr_sz = std::mem::size_of::<usize>();
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let got = VirtualQuery(slot_ptr.cast(), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
        let temp_prot = if got != 0 && (mbi.Protect & EXEC_PAGE_MASK) != 0 {
            PAGE_EXECUTE_READWRITE
        } else {
            PAGE_READWRITE
        };
        let mut old_prot = 0u32;
        if VirtualProtect(slot_ptr.cast(), ptr_sz, temp_prot, &mut old_prot) == 0 {
            return false;
        }
        slot_ptr.write_unaligned(replacement as usize);
        let _ = VirtualProtect(slot_ptr.cast(), ptr_sz, old_prot, &mut old_prot);
        true
    }
}

/// Override all 14 offline-sensitive `GetCommonFunctionTable` slots in `polcore.dll` and arm
/// `WS2_32.dll` IAT hooks on `h_pol`.
pub(crate) unsafe fn install_polcore_private_hooks<FLog>(
    h_pol: *mut c_void,
    fn_table: *const usize,
    emit_log: &mut FLog,
) -> Result<(), String>
where
    FLog: FnMut(LogLevel, &str, String),
{
    let overrides: [(usize, *const c_void); 14] = [
        (SLOT_GET_HANDLE_INFO, hook_slot_173_handle_info as *const c_void),
        (SLOT_START_CONTENT_LIST, hook_slot_ret_1 as *const c_void),
        (SLOT_PUMP_CONTENT_LIST, hook_slot_ret_1 as *const c_void),
        (SLOT_GET_CHAR_SLOT, hook_slot_177_char_slot as *const c_void),
        (SLOT_START_CHAR_OP_A, hook_slot_ret_1 as *const c_void),
        (SLOT_PUMP_CHAR_OP_A, hook_slot_ret_1 as *const c_void),
        (SLOT_START_CHAR_OP_B, hook_slot_ret_1 as *const c_void),
        (SLOT_PUMP_CHAR_OP_B, hook_slot_ret_1 as *const c_void),
        (SLOT_LINK_CHAR_HANDLE_A, hook_slot_ret_0 as *const c_void),
        (SLOT_LINK_CHAR_HANDLE_B, hook_slot_ret_0 as *const c_void),
        (SLOT_START_GAME_LOGIN_STATUS, hook_slot_ret_1 as *const c_void),
        (SLOT_PUMP_GAME_LOGIN_STATUS, hook_slot_ret_1 as *const c_void),
        (SLOT_GET_ACCOUNT_BLOB_52, hook_slot_936_account_blob as *const c_void),
        (SLOT_GET_SESSION_KEY_16, hook_slot_1003_session_key as *const c_void),
    ];

    let mut patched_slots = 0usize;
    unsafe {
        for (slot_idx, func) in overrides {
            if write_fn_table_slot(fn_table, slot_idx, func) {
                patched_slots += 1;
            }
        }
    }
    if patched_slots != overrides.len() {
        return Err(format!(
            "Failed to patch polcore GetCommonFunctionTable slots ({patched_slots}/{} patched)",
            overrides.len()
        ));
    }
    emit_log(
        LogLevel::Info,
        "private",
        format!(
            "Overrode {patched_slots}/{} polcore GetCommonFunctionTable slots for offline LandSandBoat handoff",
            overrides.len()
        ),
    );
    if !h_pol.is_null() {
        unsafe {
            install_ws2_hooks_in_module(h_pol, "polcore.dll", emit_log);
        }
    }
    Ok(())
}

// `WS2_32.dll` Winsock IAT hooks (`extern "system"` / `stdcall`)

#[inline]
unsafe fn wsa_set_last_error(code: i32) {
    let proc = ORIG_WSA_SET_LAST_ERROR.load(Ordering::Relaxed);
    if proc != 0 {
        unsafe {
            let f: FnWsaSetLastError = std::mem::transmute(proc);
            f(code);
        }
    }
}

unsafe extern "system" fn hook_gethostbyname(name: *const u8) -> *mut RawHostent {
    if PRIVATE_ACTIVE.load(Ordering::Acquire) && !name.is_null() {
        let host = unsafe { ansi_ptr_to_string_bounded(name, 260) };
        match classify_pol_hostname(&host) {
            PolHostDisposition::RedirectLoopback => {
                return LOOPBACK_HOSTENT.with(|cell| unsafe {
                    let blk = &mut *cell.get();
                    blk.addr = LOOPBACK_IPV4;
                    blk.name = *b"ffxi00.pol.com\0";
                    blk.aliases = [std::ptr::null_mut()];
                    blk.addr_list = [blk.addr.as_mut_ptr(), std::ptr::null_mut()];
                    blk.hostent.h_name = blk.name.as_mut_ptr();
                    blk.hostent.h_aliases = blk.aliases.as_mut_ptr();
                    blk.hostent.h_addrtype = AF_INET as i16;
                    blk.hostent.h_length = 4;
                    blk.hostent.h_addr_list = blk.addr_list.as_mut_ptr();
                    &mut blk.hostent as *mut RawHostent
                });
            }
            PolHostDisposition::BlockRetail => {
                unsafe {
                    wsa_set_last_error(WSAHOST_NOT_FOUND);
                }
                return std::ptr::null_mut();
            }
            PolHostDisposition::Passthrough => {}
        }
    }

    let orig = ORIG_GETHOSTBYNAME.load(Ordering::Relaxed);
    if orig != 0 {
        unsafe {
            let f: FnGetHostByName = std::mem::transmute(orig);
            return f(name);
        }
    }
    std::ptr::null_mut()
}

unsafe extern "system" fn hook_connect(s: usize, name: *const c_void, namelen: i32) -> i32 {
    unsafe {
        apply_tcp_nodelay(s);
    }
    let orig = ORIG_CONNECT.load(Ordering::Relaxed);
    if orig == 0 {
        return SOCKET_ERROR;
    }
    let f: FnConnect = unsafe { std::mem::transmute(orig) };
    let sin_sz = std::mem::size_of::<SockAddrIn>();

    if PRIVATE_ACTIVE.load(Ordering::Acquire) && !name.is_null() && (namelen as usize) >= sin_sz {
        let mut sin: SockAddrIn = unsafe { (name as *const SockAddrIn).read_unaligned() };
        if sin.sin_family == AF_INET {
            let dst_port = u16::from_be_bytes(sin.sin_port);
            if sin.sin_addr == LOOPBACK_IPV4 && dst_port == LOBBY_VIEW_DEFAULT_PORT {
                let local_port = LOCAL_VIEW_PORT_HOST.load(Ordering::Acquire);
                if local_port != 0 {
                    sin.sin_port = local_port.to_be_bytes();
                    reset_lobby_scanner();
                    LAST_ADVERTISED_ZONE_IP_NET.store(0, Ordering::Release);
                    ACTIVE_LOBBY_SOCKET.store(s, Ordering::Release);
                    return unsafe { f(s, (&sin as *const SockAddrIn).cast(), sin_sz as i32) };
                }
            } else if HAIRPIN_ENABLED.load(Ordering::Acquire)
                && sin.sin_addr != LOOPBACK_IPV4
                && sin.sin_addr != UNSPECIFIED_IPV4
            {
                sin.sin_addr = RESOLVED_SERVER_IP_NET.load(Ordering::Acquire).to_ne_bytes();
                return unsafe { f(s, (&sin as *const SockAddrIn).cast(), sin_sz as i32) };
            }
        }
    }
    unsafe { f(s, name, namelen) }
}

fn untag_lobby_socket_if_matches(s: usize) {
    let _ = ACTIVE_LOBBY_SOCKET.compare_exchange(s, INVALID_SOCKET, Ordering::AcqRel, Ordering::Relaxed);
    reset_lobby_scanner();
}

unsafe extern "system" fn hook_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let orig = ORIG_RECV.load(Ordering::Relaxed);
    if orig == 0 {
        return SOCKET_ERROR;
    }
    let ret = unsafe { (std::mem::transmute::<usize, FnRecv>(orig))(s, buf, len, flags) };
    if PRIVATE_ACTIVE.load(Ordering::Acquire) && s == ACTIVE_LOBBY_SOCKET.load(Ordering::Acquire) {
        if ret > 0 && !buf.is_null() && (flags & MSG_PEEK) == 0 {
            ingest_lobby_recv_chunk(unsafe { std::slice::from_raw_parts(buf, ret as usize) });
        } else if ret == 0 && (flags & MSG_PEEK) == 0 {
            untag_lobby_socket_if_matches(s);
        }
    }
    ret
}

unsafe extern "system" fn hook_sendto(
    s: usize,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const c_void,
    tolen: i32,
) -> i32 {
    let orig = ORIG_SENDTO.load(Ordering::Relaxed);
    if orig == 0 {
        return SOCKET_ERROR;
    }
    let f: FnSendTo = unsafe { std::mem::transmute(orig) };
    let sin_sz = std::mem::size_of::<SockAddrIn>();

    if PRIVATE_ACTIVE.load(Ordering::Acquire)
        && HAIRPIN_ENABLED.load(Ordering::Acquire)
        && !to.is_null()
        && (tolen as usize) >= sin_sz
    {
        let mut dst: SockAddrIn = unsafe { (to as *const SockAddrIn).read_unaligned() };
        if dst.sin_family == AF_INET {
            let server_ip = RESOLVED_SERVER_IP_NET.load(Ordering::Acquire).to_ne_bytes();
            if dst.sin_addr == server_ip {
                LAST_ADVERTISED_ZONE_IP_NET.store(0, Ordering::Release);
            } else if dst.sin_addr != LOOPBACK_IPV4 && dst.sin_addr != UNSPECIFIED_IPV4 {
                LAST_ADVERTISED_ZONE_IP_NET
                    .store(u32::from_ne_bytes(dst.sin_addr), Ordering::Release);
                dst.sin_addr = server_ip;
                return unsafe {
                    f(s, buf, len, flags, (&dst as *const SockAddrIn).cast(), sin_sz as i32)
                };
            }
        }
    }
    unsafe { f(s, buf, len, flags, to, tolen) }
}

unsafe extern "system" fn hook_recvfrom(
    s: usize,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut c_void,
    fromlen: *mut i32,
) -> i32 {
    let orig = ORIG_RECVFROM.load(Ordering::Relaxed);
    if orig == 0 {
        return SOCKET_ERROR;
    }
    let ret = unsafe {
        let f: FnRecvFrom = std::mem::transmute(orig);
        f(s, buf, len, flags, from, fromlen)
    };
    if ret >= 0
        && PRIVATE_ACTIVE.load(Ordering::Acquire)
        && HAIRPIN_ENABLED.load(Ordering::Acquire)
        && !from.is_null()
        && !fromlen.is_null()
    {
        let actual_len = unsafe { fromlen.read_unaligned() };
        if (actual_len as usize) >= std::mem::size_of::<SockAddrIn>() {
            let latched = LAST_ADVERTISED_ZONE_IP_NET.load(Ordering::Acquire);
            if latched != 0 {
                let mut src: SockAddrIn = unsafe { (from as *const SockAddrIn).read_unaligned() };
                let server_ip = RESOLVED_SERVER_IP_NET.load(Ordering::Acquire).to_ne_bytes();
                if src.sin_family == AF_INET && src.sin_addr == server_ip {
                    src.sin_addr = latched.to_ne_bytes();
                    unsafe {
                        (from as *mut SockAddrIn).write_unaligned(src);
                    }
                }
            }
        }
    }
    ret
}

unsafe extern "system" fn hook_closesocket(s: usize) -> i32 {
    if PRIVATE_ACTIVE.load(Ordering::Acquire) && s == ACTIVE_LOBBY_SOCKET.load(Ordering::Acquire) {
        untag_lobby_socket_if_matches(s);
    }
    let orig = ORIG_CLOSESOCKET.load(Ordering::Relaxed);
    if orig == 0 {
        return SOCKET_ERROR;
    }
    unsafe { (std::mem::transmute::<usize, FnCloseSocket>(orig))(s) }
}

/// Install `WS2_32.dll` Winsock IAT hooks (`gethostbyname`, `connect`, `recv`, `sendto`,
/// `recvfrom`, `closesocket`) on `module` across both ordinal and ASCII name imports.
pub(crate) unsafe fn install_ws2_hooks_in_module<FLog>(
    module: *mut c_void,
    module_label: &str,
    emit_log: &mut FLog,
) where
    FLog: FnMut(LogLevel, &str, String),
{
    if module.is_null() {
        return;
    }
    unsafe {
        let ws2 = load_system_dll(c"ws2_32.dll");
        if ws2.is_null() {
            emit_log(
                LogLevel::Warn,
                "private",
                format!("Failed to resolve System32 ws2_32.dll for {module_label} IAT hooks"),
            );
            return;
        }
        if let Some(p) = GetProcAddress(ws2, c"WSASetLastError".as_ptr().cast()) {
            store_orig_once(&ORIG_WSA_SET_LAST_ERROR, p as *const c_void);
        }

        let entries: [(&str, &CStr, *const c_void, &AtomicUsize, bool); 6] = [
            ("gethostbyname", c"gethostbyname", hook_gethostbyname as *const c_void, &ORIG_GETHOSTBYNAME, false),
            ("connect", c"connect", hook_connect as *const c_void, &ORIG_CONNECT, true),
            ("recv", c"recv", hook_recv as *const c_void, &ORIG_RECV, false),
            ("sendto", c"sendto", hook_sendto as *const c_void, &ORIG_SENDTO, false),
            ("recvfrom", c"recvfrom", hook_recvfrom as *const c_void, &ORIG_RECVFROM, false),
            ("closesocket", c"closesocket", hook_closesocket as *const c_void, &ORIG_CLOSESOCKET, false),
        ];

        let pol_connect_hook = connect_ws2_hook_ptr();
        let mut hooked_count = 0usize;
        for (fn_name, c_fn_name, hook_fn, orig_slot, is_connect) in entries {
            let mut patched_this = false;
            if let Some(target_proc) = GetProcAddress(ws2, c_fn_name.as_ptr().cast()) {
                let target_ptr = target_proc as *const c_void;
                store_orig_once(orig_slot, target_ptr);
                if patch_iat_by_target_in_module(module, "ws2_32.dll", target_ptr, hook_fn).is_some() {
                    patched_this = true;
                }
            }
            if is_connect
                && patch_iat_by_target_in_module(module, "ws2_32.dll", pol_connect_hook, hook_fn)
                    .is_some()
            {
                patched_this = true;
            }
            if let Some(prev) = patch_iat_in_module(module, "ws2_32.dll", fn_name, hook_fn) {
                if prev != hook_fn && prev != pol_connect_hook {
                    store_orig_once(orig_slot, prev);
                }
                patched_this = true;
            }
            if patched_this {
                hooked_count += 1;
            }
        }

        emit_log(
            LogLevel::Info,
            "private",
            format!(
                "Installed private WS2_32 IAT hooks on {module_label} ({hooked_count}/6 endpoints, local_view=127.0.0.1:{}, hairpin={})",
                LOCAL_VIEW_PORT_HOST.load(Ordering::Acquire),
                HAIRPIN_ENABLED.load(Ordering::Acquire),
            ),
        );
    }
}
