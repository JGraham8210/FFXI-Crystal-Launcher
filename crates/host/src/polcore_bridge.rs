//! Headless `polcore.dll` COM bridge and PlayOnline + Square Enix auth driver.
//!
//! Instantiates `POLCoreCom` directly from `<pol_dir>\viewer\com\polcore.dll` and drives the
//! Ethernet + PlayOnline + Square Enix (+ TOTP) authentication state machine without
//! loading `app.dll` or creating a PlayOnline Viewer window.
//!
//! COM GUIDs, vtable indices, `GetCommonFunctionTable` slots, Ethernet profile offsets,
//! password encoders, and SHA-1 hashing formulas match `polcore.dll` and `app.dll`.

use crate::com::ComGuid;
use crystal_ipc::{zeroize_byte_slice, Region};

/// Per-region `(CLSID_POLCoreCom, IID_IPOLCoreCom)` verified from `pol.exe` and `polcore.dll`.
pub const CLSID_POLCORE_JP: ComGuid =
    ComGuid::new(0x0797_4581, 0x0DF6, 0x4EF0, [0xBD, 0x05, 0x60, 0x4B, 0x3A, 0xDA, 0x9B, 0xE9]);
pub const IID_POLCORE_JP: ComGuid =
    ComGuid::new(0x9A30_D565, 0xA74C, 0x4B56, [0xB9, 0x71, 0xDC, 0xF0, 0x21, 0x85, 0xB1, 0x0D]);

pub const CLSID_POLCORE_US: ComGuid =
    ComGuid::new(0x3501_F5DD, 0x7894, 0x42DF, [0x86, 0x6A, 0xA2, 0xB6, 0x52, 0x7D, 0x80, 0x49]);
pub const IID_POLCORE_US: ComGuid =
    ComGuid::new(0xE051_6654, 0xEF77, 0x435D, [0xAA, 0x7D, 0x50, 0xD2, 0xC0, 0x69, 0xCE, 0x34]);

pub const CLSID_POLCORE_EU: ComGuid =
    ComGuid::new(0xE596_6FB3, 0xC97B, 0x42EB, [0x84, 0xBF, 0x37, 0xF9, 0x5E, 0xE5, 0x4A, 0x9F]);
pub const IID_POLCORE_EU: ComGuid =
    ComGuid::new(0xDFEC_2E93, 0x4971, 0x4A54, [0xB8, 0xED, 0x63, 0x81, 0x5C, 0x20, 0x8C, 0x5A]);

pub const fn polcore_guids(region: Region) -> (ComGuid, ComGuid) {
    match region {
        Region::Jp => (CLSID_POLCORE_JP, IID_POLCORE_JP),
        Region::Us => (CLSID_POLCORE_US, IID_POLCORE_US),
        Region::Eu => (CLSID_POLCORE_EU, IID_POLCORE_EU),
    }
}

/// FIPS 180-4 / RFC 3174 SHA-1 digest.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());

    zeroize_byte_slice(&mut msg);
    for word in &mut w {
        unsafe {
            std::ptr::write_volatile(word, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    out
}

/// Square Enix PlayOnline password hash (`app.dll!sub_10133960`):
/// `SHA1(hex_lower(SHA1(se_password)) + "playonline")`.
pub fn sqex_password_hash(se_password: &str) -> [u8; 20] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut first = sha1_digest(se_password.as_bytes());
    let mut salted = [0u8; 50];
    for (i, &byte) in first.iter().enumerate() {
        salted[i * 2] = HEX[(byte >> 4) as usize];
        salted[i * 2 + 1] = HEX[(byte & 0x0F) as usize];
    }
    salted[40..50].copy_from_slice(b"playonline");
    let digest = sha1_digest(&salted);
    zeroize_byte_slice(&mut first);
    zeroize_byte_slice(&mut salted);
    digest
}

/// Encode a PlayOnline password into the 17-byte buffer consumed by `SetPolPassword` (slot 852)
/// and decoded by `ActivateNetProfile` (`polcore.dll!sub_10042040(0xFF, ..., 0)`).
///
/// Exact inverse verified against `app.dll!sub_1013D3D4` and `polcore.dll!sub_10041FA0(0xFF, ...)`.
pub fn encode_pol_password_key255(password: &str) -> [u8; 17] {
    let raw = password.as_bytes();
    let len = raw.len().min(15);
    let mut src = [0u8; 16];
    src[..len].copy_from_slice(&raw[..len]);
    src[len] = 0;

    let n = len + 1;
    let mut out = [0u8; 17];
    out[16] = n as u8;
    for i in 0..n {
        let mut b = src[n - i - 1];
        if (i & 1) != 0 {
            b = !b;
        }
        out[i] = b.rotate_left((i & 7) as u32);
    }
    zeroize_byte_slice(&mut src);
    out
}

/// Decode a 17-byte key-255 POL password buffer (`polcore.dll!sub_10042040(0xFF, ..., 0)`).
#[cfg(test)]
fn decode_pol_password_key255(encoded: &[u8; 17]) -> String {
    let n = (encoded[16] as usize).min(16);
    let mut dst = [0u8; 16];
    for i in 0..n {
        let mut b = encoded[i].rotate_right((i & 7) as u32);
        if (i & 1) != 0 {
            b = !b;
        }
        dst[n - i - 1] = b;
    }
    let end = dst[..n].iter().position(|&c| c == 0).unwrap_or(n);
    String::from_utf8_lossy(&dst[..end]).into_owned()
}

/// Map negative PlayOnline / `polcore.dll` error codes to actionable, human-readable messages.
pub fn describe_pol_error(code: i32) -> String {
    match code {
        -1 => "POL-0001: general PlayOnline failure (verify account has an active PlayOnline handle)".into(),
        -11 => "POL-0011: network connection failed or timed out".into(),
        -12 => "POL-0012: network service busy".into(),
        -25 => "POL-0025: PlayOnline server connection closed".into(),
        -34 | -33 => format!("POL-{:04}: network communication timeout", code.unsigned_abs()),
        -202 => "POL-0202: PlayOnline ID or PlayOnline password incorrect (separate from Square Enix password)".into(),
        -203 => "POL-0203: Square Enix ID, password, or One-Time Password rejected".into(),
        -204 => "POL-0204: PlayOnline account login restricted or expired".into(),
        -205 => "POL-0205: PlayOnline login temporarily locked after failed attempts (wait 15-30 min) or account restricted".into(),
        -207 => "POL-0207: PlayOnline authentication session error".into(),
        -250 => "POL-0250: PlayOnline server connection timed out (no response)".into(),
        -252 | -251 | -249..=-221 => format!(
            "POL-{:04}: Square Enix ID, password, or One-Time Password rejected",
            code.unsigned_abs()
        ),
        -256 => "POL-0256: PlayOnline request queue full (no free job slot)".into(),
        -260 => "POL-0260: PlayOnline handle/status record unavailable".into(),
        -261 => "POL-0261: PlayOnline handle list is stale; retry sync".into(),
        -263 => "POL-0263: PlayOnline status update rejected (handle not ready)".into(),
        -512 => "POL-0512: PlayOnline lobby RPC state or parameter error".into(),
        -515 => "POL-0515: PlayOnline lobby session offline/disconnected (check client version or concurrent login)".into(),
        -1024 => "POL-1024: PlayOnline lobby socket closed unexpectedly".into(),
        -1025 => "POL-1025: PlayOnline network interface/link lost".into(),
        -1027 => "POL-1027: PlayOnline authentication or connection rejected".into(),
        -1035..=-1028 | -1026 => format!(
            "POL-{:04}: PlayOnline lobby communication error",
            code.unsigned_abs()
        ),
        -1036 => "POL-1036: PlayOnline login cancelled or aborted".into(),
        -1037 => "POL-1037: PlayOnline server flagged account status or maintenance".into(),
        -1038 => "POL-1038: PlayOnline network link/carrier timeout".into(),
        -1039 => "POL-1039: PlayOnline session kicked (same PlayOnline ID logged in elsewhere)".into(),
        -1041 => "POL-1041: PlayOnline connection/idle timeout".into(),
        -1042 => "POL-1042: PlayOnline connection dropped".into(),
        -1043 => "POL-1043: PlayOnline session idle disconnect".into(),
        -1055 => "POL-1055: PlayOnline chat link unavailable".into(),
        -1186..=-1152 => format!("POL-{:04}: PlayOnline server busy or under maintenance", code.unsigned_abs()),
        -2071 => "POL-2071: PlayOnline network subsystem not initialized".into(),
        -5310 => "POL-5310: Square Enix account authentication service unavailable".into(),
        -5311 => "POL-5311: Square Enix auth/OTP rejected (wait for next 30s TOTP code if just used)".into(),
        -5312 => "POL-5312: Square Enix ID or password incorrect".into(),
        -5365..=-5313 => format!(
            "POL-{:04}: Square Enix account notice or authentication restriction",
            code.unsigned_abs()
        ),
        -7200..=-7168 => format!("POL-{:04}: PlayOnline friend/handle storage error", code.unsigned_abs()),
        -11264 => "POL-11264: network profile table not initialized".into(),
        -11265 => "POL-11265: network allocators not registered".into(),
        -11266 => "POL-11266: network header not allocated".into(),
        -11267 => "POL-11267: named Ethernet profile not found".into(),
        -11268 => "POL-11268: unsupported network transport mode".into(),
        _ => format!("POL-{:04} (raw code {code})", code.unsigned_abs()),
    }
}

/// Whether a negative `PumpLogin()` code indicates Square Enix auth / OTP failure that may succeed
/// after prompting the user for a fresh 6-digit One-Time Password.
pub const fn is_otp_or_sqex_auth_error(code: i32) -> bool {
    matches!(code, -252 | -251 | -249..=-221 | -203 | -5311)
}

/// Locate the region-appropriate `polcore` COM DLL inside a PlayOnline Viewer root directory.
pub fn locate_polcore_dll_for_region(
    pol_dir: &std::path::Path,
    region: Region,
) -> Option<std::path::PathBuf> {
    let names = match region {
        Region::Eu => ["polcoreEU.dll", "polcore.dll"],
        Region::Us | Region::Jp => ["polcore.dll", "polcoreEU.dll"],
    };
    for name in names {
        let nested = pol_dir.join("viewer").join("com").join(name);
        if nested.is_file() {
            return Some(nested);
        }
        let flat = pol_dir.join(name);
        if flat.is_file() {
            return Some(flat);
        }
    }
    None
}


#[cfg(all(windows, target_arch = "x86"))]
pub mod win32 {
    use super::*;
    use crate::com::IID_ICLASS_FACTORY;
    use crate::windower_mmf::win32::OwnerOnlySecurity;
    use crystal_ipc::{zeroize_string_in_place, LogLevel, RetailAuthSpec};
    use std::ffi::{c_void, CStr, CString, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleA, GetModuleHandleW, GetProcAddress, LoadLibraryExA, LoadLibraryExW,
        LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::Memory::{
        GetProcessHeap, HeapAlloc, HeapFree, HeapReAlloc, HEAP_ZERO_MEMORY,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, ReleaseMutex, WaitForSingleObject,
    };

    // `IPOLCoreCom` vtable slots (`0x100AC984`, `stdcall`)
    const VTABLE_RELEASE: usize = 2;
    const VTABLE_GET_COMMON_FN_TABLE: usize = 7;
    const VTABLE_SET_PARAM_INIT_W: usize = 17;
    const VTABLE_SET_AREA_CODE: usize = 27;

    // `GetCommonFunctionTable` (`&unk_100C4180`) slots (ALL `extern "C"` / `cdecl`, verified against `app.dll.c`)
    const SLOT_START_FRIEND_LIST: usize = 163;      // 0x028C / 4 (`app.dll`, KGetFriendList::Start)
    const SLOT_PUMP_FRIEND_LIST: usize = 164;       // 0x0290 / 4 (KGetFriendList::Poll)
    const SLOT_START_HANDLE_LIST: usize = 171;      // 0x02AC / 4 (`app.dll.c:653068`, KGetHandleList::Start)
    const SLOT_PUMP_HANDLE_LIST: usize = 172;       // 0x02B0 / 4 (KGetHandleList::Poll)
    const SLOT_GET_FRIEND_ROW: usize = 167;         // 0x029C / 4 (`polcore.dll!sub_1001B660`, 200 × 176 B)
    const SLOT_GET_BLOCKED_ROW: usize = 169;        // 0x02A4 / 4 (`polcore.dll!sub_1001B850`, 100 × 176 B)
    const SLOT_START_CONTENT_LIST: usize = 175;     // 0x02BC / 4 (`app.dll.c:653039`, KGetChrList::Start)
    const SLOT_PUMP_CONTENT_LIST: usize = 176;      // 0x02C0 / 4 (`app.dll.c:653228`, KGetChrList::Poll)
    const SLOT_GET_SELECTED_CHAR: usize = 190;      // 0x02F8 / 4 (active selected character index, <0 = none)
    const SLOT_GET_OWN_STATUS: usize = 206;         // 0x0338 / 4 (`app.dll.c:656546`, sub_102E1D9F)
    const SLOT_GET_CURRENT_APP: usize = 207;        // 0x033C / 4 (current POL application ID; 1000 = Viewer)
    const SLOT_CLEAR_PUSH_CB: usize = 288;          // 0x0480 / 4 (game push receiver callback; clear to 0 on return)
    const SLOT_SET_INTERFACE_REG_ROOT: usize = 367; // 0x05BC / 4 (`app.dll.c:591037`)
    const SLOT_START_MY_STATUS: usize = 374;        // 0x05D8 / 4 (`app.dll.c:653074`, KGetMyStatus::Start)
    const SLOT_PUMP_MY_STATUS: usize = 375;         // 0x05DC / 4 (KGetMyStatus::Poll)
    const SLOT_START_CHANGE_MY_STATUS: usize = 376; // 0x05E0 / 4 (`app.dll.c:652988`, KChangeMyStatus::Start)
    const SLOT_PUMP_CHANGE_MY_STATUS: usize = 377;  // 0x05E4 / 4 (`app.dll.c:653192`, KChangeMyStatus::Poll)
    const SLOT_START_GROUP_LIST: usize = 383;       // 0x05FC / 4 (`app.dll`, KGetGroupList::Start)
    const SLOT_PUMP_GROUP_LIST: usize = 384;        // 0x0600 / 4 (KGetGroupList::Poll)
    const SLOT_SET_LANGUAGE: usize = 420;           // 0x0690 / 4 (`app.dll.c:591340`)
    const SLOT_START_LOGIN: usize = 814;            // 0x0CB8 / 4
    const SLOT_PUMP_LOGIN: usize = 815;             // 0x0CBC / 4 (`app.dll.c:241676`)
    const SLOT_START_LOGOUT: usize = 816;           // 0x0CC0 / 4 (`app.dll.c:242786`)
    const SLOT_PUMP_LOGOUT: usize = 817;            // 0x0CC4 / 4 (`app.dll.c:242017`)
    const SLOT_PUMP_BACKGROUND: usize = 818;        // 0x0CC8 / 4 (`polcore!sub_10040520`)
    const SLOT_SET_STATUS_CB: usize = 819;          // 0x0CCC / 4 (`app.dll.c:242885`)
    const SLOT_SET_ALLOCATORS: usize = 824;         // 0x0CE0 / 4 (`app.dll.c:242886`)
    const SLOT_ALLOC_NET_HEADER: usize = 825;       // 0x0CE4 / 4 (`app.dll.c:244979`)
    const SLOT_GET_LOGIN_PARAMS: usize = 835;       // 0x0D0C / 4 (`app.dll.c:242603`)
    const SLOT_GET_CONN_LEVEL: usize = 838;         // 0x0D18 / 4 (3 = authenticated member session)
    const SLOT_INIT_NET_HEADER: usize = 845;        // 0x0D34 / 4 (`app.dll.c:244952`)
    const SLOT_ADD_NET_PROFILE: usize = 846;        // 0x0D38 / 4 (`app.dll.c:244955`)
    const SLOT_SET_POL_ID: usize = 851;             // 0x0D4C / 4
    const SLOT_SET_POL_PASSWORD: usize = 852;       // 0x0D50 / 4
    const SLOT_SET_LOGIN_SERVER: usize = 853;       // 0x0D54 / 4
    const SLOT_ENCODE_POL_ID: usize = 854;          // 0x0D58 / 4 (`app.dll.c:258165`)
    const SLOT_ENCODE_STR258: usize = 858;          // 0x0D68 / 4 (`app.dll.c:245030`)
    const SLOT_ENCODE_STR258_ALT1: usize = 860;     // 0x0D70 / 4 (`app.dll.c:245151`)
    const SLOT_ENCODE_STR258_ALT2: usize = 864;     // 0x0D80 / 4 (`app.dll.c:245121`)
    const SLOT_ENCODE_HOST65: usize = 868;          // 0x0D90 / 4 (`app.dll.c:258162`)
    const SLOT_SET_MEMBER_SLOT: usize = 870;        // 0x0D98 / 4
    const SLOT_SET_NET_PROFILE_NAME: usize = 886;   // 0x0DD8 / 4
    const SLOT_ACTIVATE_NET_PROFILE: usize = 891;   // 0x0DEC / 4
    const SLOT_ENCODE_PROXY_HOST65: usize = 892;    // 0x0DF0 / 4 (`app.dll.c:245033`)
    const SLOT_INIT_STORAGE_A: usize = 914;         // 0x0E48 / 4 (`app.dll.c:591042`)
    const SLOT_INIT_STORAGE_B: usize = 919;         // 0x0E5C / 4 (`app.dll.c:591041`)
    const SLOT_FILE_INIT: usize = 932;              // 0x0E90 / 4 (`polcore!sub_10029860`, SV_FILE table init)
    const SLOT_SET_NON_JP_FLAG: usize = 965;        // 0x0F14 / 4 (`app.dll.c:590930`)
    const SLOT_CLEAR_EXIT_STATUS: usize = 969;      // 0x0F24 / 4 (`polcore!sub_10045780`, reset exit code/msg)
    const SLOT_GET_EXIT_CODE: usize = 970;          // 0x0F28 / 4 (`app.dll.c:244682`)
    const SLOT_GET_EXIT_MESSAGE: usize = 1027;      // 0x100C / 4 (`app.dll.c:244681`)
    const SLOT_MESSAGE_NOTICES: usize = 1032;       // 0x1020 / 4 (`app.dll.c:254791`)
    const SLOT_GET_PUMP_ERROR: usize = 1103;        // 0x113C / 4 (< 0 = latched background pump disconnect)
    const SLOT_PRE_GAME_LAUNCH: usize = 1140;       // 0x11D0 / 4 (`app.dll.c:244658`, pre-GameStart reset)
    const SLOT_SET_RUNNING_GAME_ID: usize = 1175;   // 0x125C / 4 (`app.dll.c:244661`)
    const SLOT_SET_UCS_AREA_KBN: usize = 1309;      // 0x1474 / 4 (`app.dll.c:590934`)
    const SLOT_SET_INSTALL_FOLDER_W: usize = 1456;  // 0x16C0 / 4 (`app.dll.c:591549`, `polcore!sub_10043490`)
    const SLOT_SET_SQEX_AUTH: usize = 1502;         // 0x1778 / 4 (`app.dll.c:241306`)
    const SLOT_SET_JP_FLAG: usize = 1527;           // 0x17DC / 4 (`app.dll.c:590931`)
    const SLOT_SET_UI_LANGUAGE: usize = 1528;       // 0x17E0 / 4 (`app.dll.c:700468 -> sub_103148DB`)

    const VIEWER_APP_ID: i32 = 1000;
    const FFXI_APP_ID: i32 = 1;

    const ETHERNET_PROFILE_SIZE: usize = 2476;
    const NET_PROFILE_NAME: &str = "WindowsNetWork";
    const POL_LOGIN_SERVER: &str = "ci000.pol.com";
    const POL_CLIENT_PROTOCOL_VERSION: &[u8] = b"46.49\0";
    /// Fallback home storage slot if all exclusive `10..=99` slot mutexes are somehow busy.
    const POL_HOME_SLOT_FALLBACK: i32 = 84;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;

    /// Claim an exclusive per-process PlayOnline home storage slot (`pub\home{10..=99}`) via a
    /// named Win32 mutex so zero-stagger multibox launches never race `polcore.dll`'s async file
    /// worker threads while keeping stock PlayOnline Viewer slots `01..08` untouched.
    unsafe fn acquire_exclusive_home_slot() -> (i32, HANDLE) {
        unsafe {
            let owner_sec = OwnerOnlySecurity::current_user();
            let sec_ptr = owner_sec
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr() as *const _);
            for slot in 10..=99 {
                let name = format!("Local\\CrystalPolHomeSlot_{slot:02}");
                let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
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

    static WS_SETSOCKOPT: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CONNECT_WS2: AtomicUsize = AtomicUsize::new(0);
    static ORIG_CONNECT_WSOCK: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    unsafe fn enable_tcp_nodelay(sock: usize) {
        let opt_fn = WS_SETSOCKOPT.load(Ordering::Relaxed);
        if opt_fn != 0 {
            unsafe {
                let setsockopt: FnSetSockOpt = std::mem::transmute(opt_fn);
                let on: i32 = 1;
                let _ = setsockopt(
                    sock,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    (&on as *const i32).cast::<u8>(),
                    std::mem::size_of::<i32>() as i32,
                );
            }
        }
    }

    unsafe extern "system" fn hook_connect_ws2(
        s: usize,
        name: *const c_void,
        namelen: i32,
    ) -> i32 {
        unsafe {
            enable_tcp_nodelay(s);
            let orig = ORIG_CONNECT_WS2.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnConnect = std::mem::transmute(orig);
                return f(s, name, namelen);
            }
            -1
        }
    }

    unsafe extern "system" fn hook_connect_wsock(
        s: usize,
        name: *const c_void,
        namelen: i32,
    ) -> i32 {
        unsafe {
            enable_tcp_nodelay(s);
            let orig = ORIG_CONNECT_WSOCK.load(Ordering::Relaxed);
            if orig != 0 {
                let f: FnConnect = std::mem::transmute(orig);
                return f(s, name, namelen);
            }
            -1
        }
    }

    /// Hook `polcore.dll`'s `ws2_32.dll!connect` / `wsock32.dll!connect` imports (whether
    /// imported by name or ordinal) so every PlayOnline TCP socket runs with `TCP_NODELAY`.
    /// Without this, Nagle + delayed ACK stalls every PlayOnline request header/body pair.
    unsafe fn install_polcore_socket_hooks<FLog>(h_pol: *mut c_void, emit_log: &mut FLog)
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        unsafe {
            let mut ws2 = GetModuleHandleA(c"ws2_32.dll".as_ptr().cast());
            if ws2.is_null() {
                ws2 = LoadLibraryExA(
                    c"ws2_32.dll".as_ptr().cast(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                );
            }
            if !ws2.is_null()
                && let Some(opt_proc) = GetProcAddress(ws2, c"setsockopt".as_ptr().cast())
            {
                WS_SETSOCKOPT.store(opt_proc as usize, Ordering::Relaxed);
            }

            let targets: &[(&str, &CStr, *const c_void, &AtomicUsize)] = &[
                (
                    "ws2_32.dll",
                    c"ws2_32.dll",
                    hook_connect_ws2 as *const c_void,
                    &ORIG_CONNECT_WS2,
                ),
                (
                    "wsock32.dll",
                    c"wsock32.dll",
                    hook_connect_wsock as *const c_void,
                    &ORIG_CONNECT_WSOCK,
                ),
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
                    let _ = slot.compare_exchange(
                        0,
                        prev as usize,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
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

    fn ensure_home_msg_dirs(pol_dir: &Path, slot: i32) {
        let base = pol_dir.join("pub").join(format!("home{slot:02}")).join("msg");
        for sub in ["s/a", "s/b", "r/a", "r/b"] {
            let _ = std::fs::create_dir_all(base.join(sub));
        }
    }

    type FnDllGetClassObject =
        unsafe extern "system" fn(*const ComGuid, *const ComGuid, *mut *mut c_void) -> i32;
    type FnCreateInstance = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const ComGuid,
        *mut *mut c_void,
    ) -> i32;

    unsafe extern "C" fn polcore_malloc(size: usize) -> *mut c_void {
        unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size.max(1)) }
    }

    unsafe extern "C" fn polcore_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe {
                HeapFree(GetProcessHeap(), 0, ptr);
            }
        }
    }

    unsafe extern "C" fn polcore_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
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

    /// One asynchronous `polcore` RPC entry scheduled on `polcore.dll`'s 4-slot concurrent RPC table.
    struct ConcurrentRpcJob<'a> {
        label: &'static str,
        start: Box<dyn FnMut() -> i32 + 'a>,
        poll: Box<dyn FnMut(i32) -> i32 + 'a>,
        required: bool,
    }

    /// Live `IPOLCoreCom` COM session ready to be passed to `IFFXiEntry::GameStart`.
    pub struct PolCoreSession {
        pub p_polcore: *mut c_void,
        pub fn_table: *const usize,
        pub region: Region,
        pub iid: ComGuid,
        home_slot: i32,
        slot_mutex: HANDLE,
        logged_in: bool,
        roster_loaded: bool,
    }

    impl PolCoreSession {
        /// Load `<pol_dir>\viewer\com\polcore.dll`, apply host IAT hooks, and instantiate `IPOLCoreCom`.
        pub unsafe fn create<FHook, FLog>(
            pol_dir: &Path,
            preferred_region: Region,
            cmd_line: &str,
            mut on_module_loaded: FHook,
            emit_log: &mut FLog,
        ) -> Result<Self, String>
        where
            FHook: FnMut(*mut c_void),
            FLog: FnMut(LogLevel, &str, String),
        {
            let dll_path = locate_polcore_dll_for_region(pol_dir, preferred_region).ok_or_else(|| {
                format!(
                    "polcore.dll not found under '{}' (expected viewer\\com\\polcore.dll)",
                    pol_dir.display()
                )
            })?;

            unsafe {
                // Ensure relative path probes inside polcore.dll resolve against PlayOnlineViewer.
                let w_pol_dir: Vec<u16> = OsStr::new(pol_dir)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let _ = SetCurrentDirectoryW(w_pol_dir.as_ptr());

                let w_dll: Vec<u16> = OsStr::new(&dll_path)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let h_pol = LoadLibraryExW(
                    w_dll.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                );
                if h_pol.is_null() {
                    return Err(format!("LoadLibraryExW('{}') failed", dll_path.display()));
                }
                on_module_loaded(h_pol);
                install_polcore_socket_hooks(h_pol, emit_log);

                let proc = GetProcAddress(h_pol, c"DllGetClassObject".as_ptr().cast())
                    .ok_or_else(|| "polcore.dll missing DllGetClassObject export".to_string())?;
                let dll_get_class_object: FnDllGetClassObject = std::mem::transmute(proc);

                // Try preferred region first, then auto-probe other regions in case the installed
                // polcore.dll binary belongs to a different territory than the profile setting.
                let mut candidates = [Region::Us, Region::Eu, Region::Jp];
                if let Some(pos) = candidates.iter().position(|&r| r == preferred_region) {
                    candidates.swap(0, pos);
                }

                let mut factory: *mut c_void = std::ptr::null_mut();
                let mut resolved = None;
                let mut last_hr = 0i32;
                for r in candidates {
                    let (clsid, iid) = polcore_guids(r);
                    let hr = dll_get_class_object(&clsid, &IID_ICLASS_FACTORY, &mut factory);
                    if hr >= 0 && !factory.is_null() {
                        resolved = Some((r, iid));
                        break;
                    }
                    last_hr = hr;
                }

                let Some((actual_region, actual_iid)) = resolved else {
                    return Err(format!(
                        "polcore.dll DllGetClassObject failed for all regions (last hr=0x{:08X})",
                        last_hr as u32
                    ));
                };

                if actual_region != preferred_region {
                    emit_log(
                        LogLevel::Warn,
                        "polcore",
                        format!(
                            "Installed polcore.dll matched {} COM class instead of configured {}",
                            actual_region.label(),
                            preferred_region.label()
                        ),
                    );
                }

                let f_vtbl = *(factory as *mut *mut usize);
                let create_inst: FnCreateInstance = std::mem::transmute(*f_vtbl.add(3));
                let mut p_polcore: *mut c_void = std::ptr::null_mut();
                let hr_inst =
                    create_inst(factory, std::ptr::null_mut(), &actual_iid, &mut p_polcore);

                let f_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*f_vtbl.add(VTABLE_RELEASE));
                f_release(factory);

                if hr_inst < 0 || p_polcore.is_null() {
                    return Err(format!(
                        "POLCoreCom CreateInstance failed: 0x{:08X}",
                        hr_inst as u32
                    ));
                }

                let vtbl = *(p_polcore as *mut *mut usize);

                // Initialize process HINSTANCE + command line (slot 17 = SetParamInitW)
                let h_inst = GetModuleHandleW(std::ptr::null());
                let w_cmd: Vec<u16> = OsStr::new(cmd_line)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let set_param_init_w: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    *const u16,
                ) -> i32 = std::mem::transmute(*vtbl.add(VTABLE_SET_PARAM_INIT_W));
                let hr_init = set_param_init_w(p_polcore, h_inst, w_cmd.as_ptr());
                if hr_init < 0 {
                    emit_log(
                        LogLevel::Warn,
                        "polcore",
                        format!("SetParamInitW returned 0x{:08X}", hr_init as u32),
                    );
                }

                // Set territory area code (slot 27 = SetAreaCode: 0=JP, 1=US, 2=EU)
                let set_area_code: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                    std::mem::transmute(*vtbl.add(VTABLE_SET_AREA_CODE));
                let _ = set_area_code(p_polcore, actual_region.area_code());

                // Acquire the 106+ function common table (`&unk_100C4180`, slot 7)
                let get_fn_table: unsafe extern "system" fn(
                    *mut c_void,
                    *mut *const usize,
                ) -> i32 = std::mem::transmute(*vtbl.add(VTABLE_GET_COMMON_FN_TABLE));
                let mut fn_table: *const usize = std::ptr::null();
                let hr_tbl = get_fn_table(p_polcore, &mut fn_table);
                if hr_tbl < 0 || fn_table.is_null() {
                    let rel: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(VTABLE_RELEASE));
                    rel(p_polcore);
                    return Err(format!(
                        "IPOLCoreCom::GetCommonFunctionTable failed: 0x{:08X}",
                        hr_tbl as u32
                    ));
                }

                // Initialize install-folder, language, interface, storage, and region globals
                // in PlayOnline Viewer's exact `CPolWinApp` boot order (`app.dll.c:700433-700490`):
                // `sub_1029EB5E` (1456) -> `sub_103148DB` (1528) -> `sub_1029E222` (367, 919, 914)
                // -> `sub_1029DFBC` (965, 1527, 1309, 420).
                let non_jp: i32 = i32::from(actual_region != Region::Jp);
                let lang_code: u32 = match actual_region {
                    Region::Jp => 0,
                    Region::Us => 1,
                    Region::Eu => 2,
                };
                if *fn_table.add(SLOT_SET_INSTALL_FOLDER_W) != 0 {
                    let set_folder_w: unsafe extern "C" fn(*const u16) =
                        std::mem::transmute(*fn_table.add(SLOT_SET_INSTALL_FOLDER_W));
                    set_folder_w(w_pol_dir.as_ptr());
                }
                if *fn_table.add(SLOT_FILE_INIT) != 0 {
                    let file_init: unsafe extern "C" fn() -> i32 =
                        std::mem::transmute(*fn_table.add(SLOT_FILE_INIT));
                    let _ = file_init();
                }
                if *fn_table.add(SLOT_SET_UI_LANGUAGE) != 0 {
                    let set_ui_lang: unsafe extern "C" fn(u32) -> i32 =
                        std::mem::transmute(*fn_table.add(SLOT_SET_UI_LANGUAGE));
                    let _ = set_ui_lang(lang_code);
                }

                let set_iface_root: unsafe extern "C" fn(*const u8) =
                    std::mem::transmute(*fn_table.add(SLOT_SET_INTERFACE_REG_ROOT));
                if let Ok(c_reg_root) = CString::new(actual_region.reg_root()) {
                    set_iface_root(c_reg_root.as_ptr() as *const u8);
                }
                let (home_slot, slot_mutex) = acquire_exclusive_home_slot();
                ensure_home_msg_dirs(pol_dir, home_slot);
                if *fn_table.add(SLOT_SET_MEMBER_SLOT) != 0 {
                    let set_slot: unsafe extern "C" fn(i32) -> i32 =
                        std::mem::transmute(*fn_table.add(SLOT_SET_MEMBER_SLOT));
                    let _ = set_slot(home_slot);
                }
                let init_storage_b: unsafe extern "C" fn() -> i32 =
                    std::mem::transmute(*fn_table.add(SLOT_INIT_STORAGE_B));
                let init_storage_a: unsafe extern "C" fn() -> i32 =
                    std::mem::transmute(*fn_table.add(SLOT_INIT_STORAGE_A));
                let _ = init_storage_b();
                let _ = init_storage_a();

                let set_non_jp: unsafe extern "C" fn(i32) -> i32 =
                    std::mem::transmute(*fn_table.add(SLOT_SET_NON_JP_FLAG));
                let set_jp: unsafe extern "C" fn(i32) -> i32 =
                    std::mem::transmute(*fn_table.add(SLOT_SET_JP_FLAG));
                let set_ucs: unsafe extern "C" fn(*const u8) -> i8 =
                    std::mem::transmute(*fn_table.add(SLOT_SET_UCS_AREA_KBN));
                let set_language: unsafe extern "C" fn(u32) -> u32 =
                    std::mem::transmute(*fn_table.add(SLOT_SET_LANGUAGE));

                let _ = set_non_jp(non_jp);
                let _ = set_jp(1 - non_jp);
                let ucs_str = format!("{:02}\0", actual_region.area_code());
                let _ = set_ucs(ucs_str.as_ptr());
                let _ = set_language(lang_code);

                emit_log(
                    LogLevel::Info,
                    "polcore",
                    format!(
                        "Instantiated headless POLCoreCom ({}) from '{}' (reg_root='{}', home_slot={home_slot:02})",
                        actual_region.label(),
                        dll_path.display(),
                        actual_region.reg_root(),
                    ),
                );

                Ok(Self {
                    p_polcore,
                    fn_table,
                    region: actual_region,
                    iid: actual_iid,
                    home_slot,
                    slot_mutex,
                    logged_in: false,
                    roster_loaded: false,
                })
            }
        }

        #[inline]
        unsafe fn has_slot(&self, idx: usize) -> bool {
            unsafe { *self.fn_table.add(idx) != 0 }
        }

        #[inline]
        unsafe fn slot<T: Copy>(&self, idx: usize) -> T {
            unsafe {
                let addr = *self.fn_table.add(idx);
                std::mem::transmute_copy(&addr)
            }
        }

        /// Drive `polcore.dll`'s native headless PlayOnline + Square Enix (+ TOTP) auth machine.
        ///
        /// When `pre_sign_in` is `true`, runs stock PlayOnline Viewer's concurrent list loads
        /// (`friends`, `handles`, `content_ids`, `groups`) and publishes Viewer presence (`app = 1000`).
        /// When `pre_sign_in` is `false`, runs `KGetMyStatus` followed by a single parallel batch of
        /// `[handles, content_ids, KChangeMyStatus]` across `polcore`'s 4 concurrent RPC slots.
        pub unsafe fn login_headless<FOtp, FLog>(
            &mut self,
            auth: &RetailAuthSpec,
            pre_sign_in: bool,
            shutdown_requested: &AtomicBool,
            wait_otp: &mut FOtp,
            emit_log: &mut FLog,
        ) -> Result<(), String>
        where
            FOtp: FnMut() -> Option<String>,
            FLog: FnMut(LogLevel, &str, String),
        {
            if shutdown_requested.load(Ordering::Acquire) {
                return Err("PlayOnline login cancelled".into());
            }
            let mut pol_id_norm = auth.pol_id.trim().to_ascii_uppercase();
            if pol_id_norm.len() != 8 {
                let len = pol_id_norm.len();
                zeroize_string_in_place(&mut pol_id_norm);
                return Err(format!(
                    "Invalid PlayOnline ID length ({len}, expected 8 chars like ABCD1234)"
                ));
            }
            if auth.pol_password.is_empty() {
                zeroize_string_in_place(&mut pol_id_norm);
                return Err("Missing PlayOnline password in credential vault".into());
            }
            if auth.pol_password.len() > 15 {
                zeroize_string_in_place(&mut pol_id_norm);
                return Err(format!(
                    "PlayOnline password is {} characters (PlayOnline passwords are at most 15 characters — verify you did not enter your Square Enix password in the PlayOnline password field)",
                    auth.pol_password.len()
                ));
            }
            if auth.se_id.trim().is_empty() || auth.se_password.is_empty() {
                zeroize_string_in_place(&mut pol_id_norm);
                return Err("Missing Square Enix ID or password in credential vault".into());
            }

            let mut pol_id_bytes = pol_id_norm.clone().into_bytes();
            if pol_id_bytes.contains(&0) {
                zeroize_byte_slice(&mut pol_id_bytes);
                zeroize_string_in_place(&mut pol_id_norm);
                return Err("PlayOnline ID contains interior NUL".to_string());
            }
            pol_id_bytes.push(0);

            let mut se_id_bytes = auth.se_id.trim().as_bytes().to_vec();
            if se_id_bytes.contains(&0) {
                zeroize_byte_slice(&mut se_id_bytes);
                zeroize_byte_slice(&mut pol_id_bytes);
                zeroize_string_in_place(&mut pol_id_norm);
                return Err("Square Enix ID contains interior NUL".to_string());
            }
            se_id_bytes.push(0);

            let c_prof_name = CString::new(NET_PROFILE_NAME).unwrap();
            let c_empty = CString::new("").unwrap();
            let c_server = CString::new(POL_LOGIN_SERVER).unwrap();

            unsafe {
                let set_status_cb: unsafe extern "C" fn(*const c_void) =
                    self.slot(SLOT_SET_STATUS_CB);
                let set_allocators: unsafe extern "C" fn(
                    unsafe extern "C" fn(usize) -> *mut c_void,
                    unsafe extern "C" fn(*mut c_void),
                    unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void,
                ) = self.slot(SLOT_SET_ALLOCATORS);
                let alloc_net_header: unsafe extern "C" fn(*mut *mut c_void, *mut u32) -> i32 =
                    self.slot(SLOT_ALLOC_NET_HEADER);
                let init_net_header: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_INIT_NET_HEADER);
                let add_net_profile: unsafe extern "C" fn(*const u8) -> i32 =
                    self.slot(SLOT_ADD_NET_PROFILE);
                let encode_pol_id: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_POL_ID);
                let encode_str258: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_STR258);
                let encode_str258_alt1: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_STR258_ALT1);
                let encode_str258_alt2: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_STR258_ALT2);
                let encode_host65: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_HOST65);
                let encode_proxy65: unsafe extern "C" fn(*mut u8, *const u8) -> i32 =
                    self.slot(SLOT_ENCODE_PROXY_HOST65);
                let set_pol_id: unsafe extern "C" fn(*const u8) -> i32 = self.slot(SLOT_SET_POL_ID);
                let set_pol_pw: unsafe extern "C" fn(*const u8, i32) -> i8 =
                    self.slot(SLOT_SET_POL_PASSWORD);
                let set_net_profile_name: unsafe extern "C" fn(*const u8) =
                    self.slot(SLOT_SET_NET_PROFILE_NAME);
                let set_login_server: unsafe extern "C" fn(*const u8) =
                    self.slot(SLOT_SET_LOGIN_SERVER);
                let set_member_slot: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_SET_MEMBER_SLOT);
                let activate_net_profile: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_ACTIVATE_NET_PROFILE);
                let get_login_params: unsafe extern "C" fn() -> *const c_void =
                    self.slot(SLOT_GET_LOGIN_PARAMS);
                let set_sqex_auth: unsafe extern "C" fn(
                    u32,
                    *const u8,
                    *const u8,
                    *const u8,
                ) -> i32 = self.slot(SLOT_SET_SQEX_AUTH);
                let start_login: unsafe extern "C" fn(i32, *const c_void) -> i32 =
                    self.slot(SLOT_START_LOGIN);
                let pump_login: unsafe extern "C" fn() -> i32 = self.slot(SLOT_PUMP_LOGIN);
                let pump_background: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_PUMP_BACKGROUND);

                // 1. Register neutral status callback and heap allocators, then init header.
                set_status_cb(std::ptr::null());
                set_allocators(polcore_malloc, polcore_free, polcore_realloc);

                let mut hdr_ptr: *mut c_void = std::ptr::null_mut();
                let mut hdr_sz: u32 = 0;
                let rc_alloc = alloc_net_header(&mut hdr_ptr, &mut hdr_sz);
                if rc_alloc < 0 {
                    return Err(format!("AllocNetHeader failed: {}", describe_pol_error(rc_alloc)));
                }
                let rc_init = init_net_header();
                if rc_init < 0 {
                    return Err(format!("InitNetHeader failed: {}", describe_pol_error(rc_init)));
                }

                // 2. Construct exact 2476-byte Ethernet profile (`app.dll!sub_10134F06`).
                let mut profile = vec![0u8; ETHERNET_PROFILE_SIZE];
                encode_str258(profile.as_mut_ptr().add(8), c_prof_name.as_ptr() as *const u8);
                profile[268..272].copy_from_slice(&1u32.to_le_bytes()); // transport = Ethernet
                encode_str258_alt1(profile.as_mut_ptr().add(272), c_empty.as_ptr() as *const u8);
                encode_str258_alt2(profile.as_mut_ptr().add(662), c_empty.as_ptr() as *const u8);
                profile[1368..1372].copy_from_slice(&1u32.to_le_bytes()); // no proxy
                encode_proxy65(profile.as_mut_ptr().add(1372), c_empty.as_ptr() as *const u8);
                encode_proxy65(profile.as_mut_ptr().add(1444), c_empty.as_ptr() as *const u8);
                profile[1516..1516 + POL_CLIENT_PROTOCOL_VERSION.len()]
                    .copy_from_slice(POL_CLIENT_PROTOCOL_VERSION);

                let rc_add = add_net_profile(profile.as_ptr());
                if rc_add < 0 {
                    return Err(format!("AddNetProfile failed: {}", describe_pol_error(rc_add)));
                }

                // 3. Bind PlayOnline member credentials and activate Ethernet profile.
                let mut enc_pol_id = [0u8; 8];
                encode_pol_id(enc_pol_id.as_mut_ptr(), pol_id_bytes.as_ptr());
                let mut enc_pol_pw = encode_pol_password_key255(&auth.pol_password);
                let mut enc_prof_name = [0u8; 260];
                encode_str258(
                    enc_prof_name.as_mut_ptr(),
                    c_prof_name.as_ptr() as *const u8,
                );
                let mut enc_server = [0u8; 68];
                encode_host65(enc_server.as_mut_ptr(), c_server.as_ptr() as *const u8);

                set_member_slot(self.home_slot);
                set_pol_id(enc_pol_id.as_ptr());
                set_pol_pw(enc_pol_pw.as_ptr(), 1);
                zeroize_byte_slice(&mut enc_pol_id);
                zeroize_byte_slice(&mut enc_pol_pw);
                set_net_profile_name(enc_prof_name.as_ptr());
                set_login_server(enc_server.as_ptr());

                // RAII guard ensures `polcore.dll`'s `.data` credential slots (`sub_1001A8E0(0, ...)`
                // -> `0x10103310..0x10103340` and `sub_10041EB0([0;17], 0)` -> `0x100ED858..0x100ED868`)
                // and all local auth buffers are scrubbed on EVERY exit path from `login_headless`.
                let mut pw_hash = sqex_password_hash(&auth.se_password);
                struct PolcoreAuthScrubber<'a> {
                    set_sqex_auth: unsafe extern "C" fn(u32, *const u8, *const u8, *const u8) -> i32,
                    set_pol_pw: unsafe extern "C" fn(*const u8, i32) -> i8,
                    pol_id_norm: &'a mut String,
                    pol_id_bytes: &'a mut [u8],
                    se_id_bytes: &'a mut [u8],
                    pw_hash: &'a mut [u8; 20],
                }
                impl Drop for PolcoreAuthScrubber<'_> {
                    fn drop(&mut self) {
                        unsafe {
                            let zero_pw = [0u8; 17];
                            let _ = (self.set_pol_pw)(zero_pw.as_ptr(), 0);
                            let _ = (self.set_sqex_auth)(
                                0,
                                std::ptr::null(),
                                std::ptr::null(),
                                std::ptr::null(),
                            );
                        }
                        zeroize_string_in_place(self.pol_id_norm);
                        zeroize_byte_slice(self.pol_id_bytes);
                        zeroize_byte_slice(self.se_id_bytes);
                        zeroize_byte_slice(self.pw_hash);
                    }
                }
                let scrubber = PolcoreAuthScrubber {
                    set_sqex_auth,
                    set_pol_pw,
                    pol_id_norm: &mut pol_id_norm,
                    pol_id_bytes: &mut pol_id_bytes,
                    se_id_bytes: &mut se_id_bytes,
                    pw_hash: &mut pw_hash,
                };

                let rc_act = activate_net_profile();
                if rc_act != 1 {
                    return Err(format!(
                        "ActivateNetProfile failed: {}",
                        describe_pol_error(rc_act)
                    ));
                }

                // 4. Square Enix auth (+ optional TOTP / interactive OTP prompt).
                let mut current_otp = auth
                    .initial_otp
                    .as_deref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_digit()));

                if current_otp.is_none() && auth.requires_otp {
                    emit_log(
                        LogLevel::Info,
                        "polcore",
                        "Account requires a 6-digit One-Time Password — waiting for OTP input"
                            .into(),
                    );
                    current_otp = wait_otp().map(|mut s| {
                        let trimmed = s.trim().to_string();
                        zeroize_string_in_place(&mut s);
                        trimmed
                    });
                    if current_otp.as_deref().is_none_or(|s| s.len() != 6) {
                        if let Some(ref mut bad) = current_otp {
                            zeroize_string_in_place(bad);
                        }
                        return Err("One-Time Password entry cancelled or invalid".into());
                    }
                }

                for attempt in 0..3 {
                    if shutdown_requested.load(Ordering::Acquire) {
                        if let Some(ref mut otp) = current_otp {
                            zeroize_string_in_place(otp);
                        }
                        return Err("PlayOnline login cancelled".into());
                    }
                    let mut otp_bytes: Option<Vec<u8>> = current_otp.take().and_then(|mut s| {
                        let out = (!s.as_bytes().contains(&0)).then(|| {
                            let mut b = s.as_bytes().to_vec();
                            b.push(0);
                            b
                        });
                        zeroize_string_in_place(&mut s);
                        out
                    });

                    let (sqex_mode, otp_ptr) = match &otp_bytes {
                        Some(b) => (2u32, b.as_ptr()),
                        None => (1u32, c_empty.as_ptr() as *const u8),
                    };

                    set_sqex_auth(
                        sqex_mode,
                        scrubber.se_id_bytes.as_ptr(),
                        scrubber.pw_hash.as_ptr(),
                        otp_ptr,
                    );
                    if let Some(ref mut b) = otp_bytes {
                        zeroize_byte_slice(b);
                    }

                    emit_log(
                        LogLevel::Info,
                        "polcore",
                        format!(
                            "Connecting headless to {} (POL ID {}, OTP={})",
                            POL_LOGIN_SERVER,
                            scrubber.pol_id_norm,
                            if sqex_mode == 2 { "yes" } else { "no" }
                        ),
                    );

                    let params = get_login_params();
                    start_login(2, params);

                    let deadline = Instant::now() + Duration::from_secs(45);
                    let mut last_state = i32::MIN;

                    let fail_code = loop {
                        if shutdown_requested.load(Ordering::Acquire) {
                            return Err("PlayOnline login cancelled".into());
                        }
                        let mut settled = None;
                        for _ in 0..4 {
                            let st = pump_login();
                            let _ = pump_background();

                            if st != last_state {
                                last_state = st;
                                emit_log(
                                    LogLevel::Debug,
                                    "polcore",
                                    format!("PumpLogin state -> {st}"),
                                );
                            }

                            if st == 30 || st < 0 {
                                settled = Some(st);
                                break;
                            }
                        }

                        if let Some(st) = settled {
                            if st == 30 {
                                // Scrub `polcore.dll` credential globals immediately before post-login sync!
                                drop(scrubber);
                                self.logged_in = true;
                                emit_log(
                                    LogLevel::Info,
                                    "polcore",
                                    "Headless PlayOnline + Square Enix auth succeeded — syncing account lists in parallel..."
                                        .into(),
                                );
                                if let Err(err) = self.bootstrap_online_session(
                                    pre_sign_in,
                                    shutdown_requested,
                                    emit_log,
                                ) {
                                    self.logout_if_needed();
                                    return Err(err);
                                }
                                return Ok(());
                            }
                            break st;
                        }
                        if Instant::now() >= deadline {
                            return Err(format!(
                                "Timed out waiting for PlayOnline login (stuck at state {last_state})"
                            ));
                        }

                        std::thread::sleep(Duration::from_millis(2));
                    };

                    if is_otp_or_sqex_auth_error(fail_code)
                        && attempt < 2
                        && !shutdown_requested.load(Ordering::Acquire)
                    {
                        emit_log(
                            LogLevel::Warn,
                            "polcore",
                            format!(
                                "{} — requesting fresh 6-digit One-Time Password",
                                describe_pol_error(fail_code)
                            ),
                        );
                        if let Some(mut next_otp) = wait_otp() {
                            let trimmed = next_otp.trim().to_string();
                            zeroize_string_in_place(&mut next_otp);
                            if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
                                current_otp = Some(trimmed);
                                continue;
                            }
                            let mut discard = trimmed;
                            zeroize_string_in_place(&mut discard);
                        }
                    }
                    return Err(describe_pol_error(fail_code));
                }

                Err("PlayOnline authentication failed after maximum retries".into())
            }
        }

        /// Run one asynchronous `polcore` start/poll RPC while pumping network keepalive.
        unsafe fn run_async_rpc<FStart, FPoll>(
            &self,
            label: &str,
            shutdown_requested: &AtomicBool,
            mut start: FStart,
            mut poll: FPoll,
        ) -> Result<(), String>
        where
            FStart: FnMut() -> i32,
            FPoll: FnMut(i32) -> i32,
        {
            unsafe {
                let pump_bg: unsafe extern "C" fn() -> i32 = self.slot(SLOT_PUMP_BACKGROUND);

                let start_deadline = Instant::now() + Duration::from_secs(15);
                let handle = loop {
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Err(format!("{label} cancelled"));
                    }
                    let bg = pump_bg();
                    if bg < 0 {
                        return Err(format!(
                            "{label} aborted (lobby disconnected): {}",
                            describe_pol_error(bg)
                        ));
                    }
                    let h = start();
                    if h >= 0 {
                        break h;
                    }
                    if h != -256 && h != -12 && h != -2 {
                        return Err(format!("{label} start failed: {}", describe_pol_error(h)));
                    }
                    if Instant::now() >= start_deadline {
                        return Err(format!("Timed out starting {label} (rc={h})"));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                };

                let poll_deadline = Instant::now() + Duration::from_secs(30);
                loop {
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Err(format!("{label} cancelled"));
                    }
                    for _ in 0..4 {
                        let bg = pump_bg();
                        if bg < 0 {
                            return Err(format!(
                                "{label} aborted (lobby disconnected): {}",
                                describe_pol_error(bg)
                            ));
                        }
                        let rc = poll(handle);
                        if rc > 0 {
                            return Ok(());
                        }
                        if rc < 0 {
                            return Err(format!("{label} failed: {}", describe_pol_error(rc)));
                        }
                    }
                    if Instant::now() >= poll_deadline {
                        return Err(format!("Timed out waiting for {label}"));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }

        /// Run up to 4 asynchronous `polcore` start/poll RPCs concurrently using `polcore.dll`'s
        /// 4-slot RPC table (`sub_100188F0` / `&unk_1045BF90`).
        unsafe fn run_concurrent_rpcs<FLog>(
            &self,
            mut jobs: Vec<ConcurrentRpcJob<'_>>,
            shutdown_requested: &AtomicBool,
            emit_log: &mut FLog,
        ) -> Result<(), String>
        where
            FLog: FnMut(LogLevel, &str, String),
        {
            #[derive(Clone, Copy)]
            enum SlotState {
                Pending,
                InFlight(i32),
                Done(i32),
            }

            unsafe {
                let pump_bg: unsafe extern "C" fn() -> i32 = self.slot(SLOT_PUMP_BACKGROUND);
                let mut states = vec![SlotState::Pending; jobs.len()];
                let deadline = Instant::now() + Duration::from_secs(35);

                loop {
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Err("PlayOnline sync cancelled".into());
                    }
                    let mut all_done = true;
                    for _ in 0..4 {
                        let bg = pump_bg();
                        if bg < 0 {
                            return Err(format!(
                                "PlayOnline sync aborted (lobby disconnected): {}",
                                describe_pol_error(bg)
                            ));
                        }

                        let mut in_flight = states
                            .iter()
                            .filter(|s| matches!(s, SlotState::InFlight(_)))
                            .count();

                        for i in 0..jobs.len() {
                            match states[i] {
                                SlotState::Pending if in_flight < 4 => {
                                    let h = (jobs[i].start)();
                                    if h >= 0 {
                                        states[i] = SlotState::InFlight(h);
                                        in_flight += 1;
                                    } else if h != -256 && h != -12 && h != -2 {
                                        states[i] = SlotState::Done(h);
                                    }
                                }
                                SlotState::InFlight(h) => {
                                    let rc = (jobs[i].poll)(h);
                                    if rc != 0 {
                                        states[i] = SlotState::Done(rc);
                                    }
                                }
                                _ => {}
                            }
                        }

                        all_done = states.iter().all(|s| matches!(s, SlotState::Done(_)));
                        if all_done {
                            break;
                        }
                    }

                    if all_done {
                        break;
                    }
                    if Instant::now() >= deadline {
                        let stuck: Vec<&str> = jobs
                            .iter()
                            .zip(&states)
                            .filter(|(_, s)| !matches!(s, SlotState::Done(_)))
                            .map(|(job, _)| job.label)
                            .collect();
                        return Err(format!(
                            "Timed out waiting for PlayOnline sync ({})",
                            stuck.join(", ")
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }

                for (job, st) in jobs.iter().zip(states) {
                    if let SlotState::Done(rc) = st {
                        // `polcore` returns `> 0` for rows loaded or `-261` for completed-empty.
                        let ok = rc > 0 || rc == -261;
                        if !ok {
                            let msg = format!("{} failed: {}", job.label, describe_pol_error(rc));
                            if job.required {
                                return Err(msg);
                            }
                            emit_log(LogLevel::Warn, "polcore", format!("{msg} (continuing)"));
                        }
                    }
                }
                Ok(())
            }
        }

        /// Complete the post-login PlayOnline account RPCs in stock-faithful order, using
        /// `polcore.dll`'s 4 concurrent RPC slots to eliminate sequential Tokyo RTT stalls:
        /// - Stage 1: `KGetMyStatus` (`374/375`) populates active handle/status globals.
        /// - Stage 2 (parallel):
        ///   - Pre-sign-in mode: all 4 stock Viewer lists (`friends`, `handles`, `content_ids`,
        ///     `groups`) concurrently, then Viewer presence (`KChangeMyStatus` app `1000`).
        ///   - Direct launch mode: `[handles, content_ids, KChangeMyStatus]` in one concurrent
        ///     batch (2 RTT stages total instead of 4 sequential connections).
        unsafe fn bootstrap_online_session<FLog>(
            &mut self,
            pre_sign_in: bool,
            shutdown_requested: &AtomicBool,
            emit_log: &mut FLog,
        ) -> Result<(), String>
        where
            FLog: FnMut(LogLevel, &str, String),
        {
            unsafe {
                let started = Instant::now();
                if self.has_slot(SLOT_MESSAGE_NOTICES) {
                    let set_notices: unsafe extern "C" fn(i32) -> i32 =
                        self.slot(SLOT_MESSAGE_NOTICES);
                    let _ = set_notices(1);
                }

                if self.has_slot(SLOT_START_MY_STATUS) && self.has_slot(SLOT_PUMP_MY_STATUS) {
                    let start_status: unsafe extern "C" fn() -> i32 =
                        self.slot(SLOT_START_MY_STATUS);
                    let pump_status: unsafe extern "C" fn(i32) -> i32 =
                        self.slot(SLOT_PUMP_MY_STATUS);
                    if let Err(err) = self.run_async_rpc(
                        "Account status sync",
                        shutdown_requested,
                        || start_status(),
                        |h| pump_status(h),
                    ) {
                        if shutdown_requested.load(Ordering::Acquire) {
                            return Err(err);
                        }
                        emit_log(LogLevel::Warn, "polcore", format!("{err} (continuing)"));
                    }
                }

                let start_handles: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_START_HANDLE_LIST);
                let pump_handles: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_HANDLE_LIST);
                let start_contents: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_START_CONTENT_LIST);
                let pump_contents: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_CONTENT_LIST);
                let start_change_status: unsafe extern "C" fn(i32, i32, i32, i32, i32, i32) -> i32 =
                    self.slot(SLOT_START_CHANGE_MY_STATUS);
                let pump_change_status: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_CHANGE_MY_STATUS);

                if pre_sign_in {
                    // Stock PlayOnline Viewer (`app.dll 10040650`) loads friends, handles,
                    // characters/content IDs, and groups together in one 4-slot concurrent burst.
                    let roster_ok = std::cell::Cell::new(false);
                    let mut batch: Vec<ConcurrentRpcJob<'_>> = Vec::with_capacity(4);

                    if self.has_slot(SLOT_START_FRIEND_LIST) && self.has_slot(SLOT_PUMP_FRIEND_LIST)
                    {
                        let sf: unsafe extern "C" fn() -> i32 = self.slot(SLOT_START_FRIEND_LIST);
                        let pf: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_PUMP_FRIEND_LIST);
                        batch.push(ConcurrentRpcJob {
                            label: "Friend list sync",
                            start: Box::new(move || sf()),
                            poll: Box::new({
                                let roster_ok = &roster_ok;
                                move |h| {
                                    let res = pf(h);
                                    if res > 0 || res == -261 {
                                        roster_ok.set(true);
                                    }
                                    res
                                }
                            }),
                            required: false,
                        });
                    }
                    batch.push(ConcurrentRpcJob {
                        label: "Handle list sync",
                        start: Box::new(move || start_handles()),
                        poll: Box::new(move |h| pump_handles(h)),
                        required: true,
                    });
                    batch.push(ConcurrentRpcJob {
                        label: "Content ID sync",
                        start: Box::new(move || start_contents()),
                        poll: Box::new(move |h| pump_contents(h)),
                        required: true,
                    });
                    if self.has_slot(SLOT_START_GROUP_LIST) && self.has_slot(SLOT_PUMP_GROUP_LIST) {
                        let sg: unsafe extern "C" fn() -> i32 = self.slot(SLOT_START_GROUP_LIST);
                        let pg: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_PUMP_GROUP_LIST);
                        batch.push(ConcurrentRpcJob {
                            label: "Group list sync",
                            start: Box::new(move || sg()),
                            poll: Box::new(move |h| pg(h)),
                            required: false,
                        });
                    }
                    self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
                    self.roster_loaded = roster_ok.get();
                    self.publish_viewer_presence(shutdown_requested, emit_log)?;
                } else {
                    // Direct cold launch: run handles + content IDs + lobby session registration
                    // concurrently across 3 of polcore's 4 RPC slots in a single RTT wave.
                    let batch = vec![
                        ConcurrentRpcJob {
                            label: "Handle list sync",
                            start: Box::new(move || start_handles()),
                            poll: Box::new(move |h| pump_handles(h)),
                            required: true,
                        },
                        ConcurrentRpcJob {
                            label: "Content ID sync",
                            start: Box::new(move || start_contents()),
                            poll: Box::new(move |h| pump_contents(h)),
                            required: true,
                        },
                        ConcurrentRpcJob {
                            label: "Lobby session registration",
                            start: Box::new(move || start_change_status(-2, -2, 1, -2, -1, -2)),
                            poll: Box::new(move |h| pump_change_status(h)),
                            required: true,
                        },
                    ];
                    self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
                }

                emit_log(
                    LogLevel::Info,
                    "polcore",
                    format!(
                        "PlayOnline session ready in {:.2}s (mode={})",
                        started.elapsed().as_secs_f64(),
                        if pre_sign_in {
                            "pre-sign-in"
                        } else {
                            "parallel-cold"
                        }
                    ),
                );
                Ok(())
            }
        }

        /// Read the active handle's PlayOnline availability status (`app.dll!sub_102E1D9F`, slot 206).
        pub unsafe fn own_status(&self) -> Option<u8> {
            unsafe {
                if !self.has_slot(SLOT_GET_OWN_STATUS) {
                    return None;
                }
                let f: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_OWN_STATUS);
                u8::try_from(f()).ok()
            }
        }

        /// Copy retained friend (200 × 176 B, `sub_1001B660`) and blocked (100 × 176 B, `sub_1001B850`)
        /// catalog entries from the signed-in `polcore.dll` session.
        pub unsafe fn friend_roster(&self) -> Option<Vec<crystal_ipc::RosterEntry>> {
            if !self.roster_loaded {
                return None;
            }
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn MultiByteToWideChar(
                    code_page: u32,
                    flags: u32,
                    src: *const u8,
                    src_len: i32,
                    dst: *mut u16,
                    dst_cap: i32,
                ) -> i32;
            }
            let mut entries = Vec::new();
            for (slot_idx, max_count, blocked) in [
                (SLOT_GET_FRIEND_ROW, 200u32, false),
                (SLOT_GET_BLOCKED_ROW, 100u32, true),
            ] {
                unsafe {
                    if !self.has_slot(slot_idx) {
                        return None;
                    }
                    let copy_row: unsafe extern "C" fn(u32, *mut u8) -> i32 = self.slot(slot_idx);
                    for i in 0..max_count {
                        let mut row = [0u8; 176];
                        if copy_row(i, row.as_mut_ptr()) != 0 {
                            return None;
                        }
                        if row[152] & 1 == 0 {
                            continue;
                        }
                        let raw_name = &row[160..];
                        let name_len = raw_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(raw_name.len());
                        if name_len == 0 {
                            continue;
                        }
                        let mut wide = [0u16; 16];
                        let written = MultiByteToWideChar(
                            932, // Shift-JIS (PlayOnline handle encoding)
                            0,
                            raw_name.as_ptr(),
                            name_len as i32,
                            wide.as_mut_ptr(),
                            wide.len() as i32,
                        );
                        let handle = if written > 0 {
                            String::from_utf16_lossy(&wide[..written as usize])
                        } else {
                            let fallback = String::from_utf8_lossy(&raw_name[..name_len])
                                .trim()
                                .to_string();
                            if fallback.is_empty() {
                                continue;
                            }
                            fallback
                        };
                        let flags = u64::from_le_bytes(row[8..16].try_into().unwrap_or([0; 8]));
                        let online =
                            (!blocked && row[16..24] != [0; 8]).then_some((flags & (1 << 11)) != 0);
                        let application =
                            (online == Some(true)).then_some(((flags >> 33) & 0x3ff) as u16);
                        entries.push(crystal_ipc::RosterEntry {
                            slot: i as u16,
                            handle,
                            blocked,
                            online,
                            application,
                        });
                    }
                }
            }
            Some(entries)
        }

        /// Publish stock PlayOnline Viewer presence (`app = 1000`, clearing any active character slot)
        /// so pre-signed-in and post-game idle sessions match PlayOnline Viewer's main menu state.
        pub unsafe fn publish_viewer_presence<FLog>(
            &self,
            shutdown_requested: &AtomicBool,
            emit_log: &mut FLog,
        ) -> Result<(), String>
        where
            FLog: FnMut(LogLevel, &str, String),
        {
            unsafe {
                let selected_char = if self.has_slot(SLOT_GET_SELECTED_CHAR) {
                    let f: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_SELECTED_CHAR);
                    f()
                } else {
                    -1
                };
                let cur_app = if self.has_slot(SLOT_GET_CURRENT_APP) {
                    let f: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_CURRENT_APP);
                    (f() as u16) as i32
                } else {
                    0
                };
                let char_arg = if selected_char >= 0 { -1 } else { -2 };
                if selected_char < 0 && cur_app == VIEWER_APP_ID {
                    return Ok(());
                }
                let start_change: unsafe extern "C" fn(i32, i32, i32, i32, i32, i32) -> i32 =
                    self.slot(SLOT_START_CHANGE_MY_STATUS);
                let pump_change: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_CHANGE_MY_STATUS);
                if let Err(err) = self.run_async_rpc(
                    "Viewer presence publish",
                    shutdown_requested,
                    || start_change(-2, char_arg, 1, -2, 0, VIEWER_APP_ID),
                    |h| pump_change(h),
                ) {
                    if shutdown_requested.load(Ordering::Acquire) {
                        return Err(err);
                    }
                    emit_log(LogLevel::Warn, "polcore", format!("{err} (continuing)"));
                }
                Ok(())
            }
        }

        /// Mirror PlayOnline Viewer's exact pre-`GameStart` handoff slots (`1032`, `1140`, `969`, `1175`).
        pub unsafe fn prepare_for_game(&self) {
            unsafe {
                if self.has_slot(SLOT_MESSAGE_NOTICES) {
                    let set_notices: unsafe extern "C" fn(i32) -> i32 =
                        self.slot(SLOT_MESSAGE_NOTICES);
                    let _ = set_notices(1);
                }
                if self.has_slot(SLOT_PRE_GAME_LAUNCH) {
                    let pre_launch: unsafe extern "C" fn(i32) = self.slot(SLOT_PRE_GAME_LAUNCH);
                    pre_launch(0);
                }
                if self.has_slot(SLOT_CLEAR_EXIT_STATUS) {
                    let clear_exit: unsafe extern "C" fn(i32) -> i32 =
                        self.slot(SLOT_CLEAR_EXIT_STATUS);
                    let _ = clear_exit(0);
                }
                if self.has_slot(SLOT_SET_RUNNING_GAME_ID) {
                    let set_game_id: unsafe extern "C" fn(i32) =
                        self.slot(SLOT_SET_RUNNING_GAME_ID);
                    set_game_id(FFXI_APP_ID);
                }
            }
        }

        /// Return `true` when the live PlayOnline member session (`:51240`) is still authenticated
        /// and has no latched background pump error (`slot 838 == 3 && slot 1103 >= 0`).
        pub unsafe fn is_session_alive(&self) -> bool {
            if !self.logged_in || self.fn_table.is_null() {
                return false;
            }
            unsafe {
                if self.has_slot(SLOT_GET_CONN_LEVEL) {
                    let get_level: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_CONN_LEVEL);
                    if get_level() != 3 {
                        return false;
                    }
                }
                if self.has_slot(SLOT_GET_PUMP_ERROR) {
                    let get_err: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_PUMP_ERROR);
                    if get_err() < 0 {
                        return false;
                    }
                }
                true
            }
        }

        /// Pump `polcore.dll`'s background network state machine (driving its automatic 20-second
        /// `cmd 29` keepalive on `:51240`) while idling in Pre-Sign-In or Keep-Signed-In state.
        pub unsafe fn pump_idle_session(&mut self) -> Result<(), String> {
            if !self.logged_in || self.fn_table.is_null() {
                return Err("PlayOnline session is not connected".into());
            }
            unsafe {
                let pump_bg: unsafe extern "C" fn() -> i32 = self.slot(SLOT_PUMP_BACKGROUND);
                let bg = pump_bg();
                if bg < 0 {
                    self.logged_in = false;
                    return Err(format!(
                        "PlayOnline connection lost: {}",
                        describe_pol_error(bg)
                    ));
                }
                if self.has_slot(SLOT_GET_PUMP_ERROR) {
                    let get_err: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_PUMP_ERROR);
                    let err = get_err();
                    if err < 0 {
                        self.logged_in = false;
                        return Err(format!(
                            "PlayOnline connection lost: {}",
                            describe_pol_error(err)
                        ));
                    }
                }
                if self.has_slot(SLOT_GET_CONN_LEVEL) {
                    let get_level: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_CONN_LEVEL);
                    let level = get_level();
                    if level != 3 {
                        self.logged_in = false;
                        return Err(format!("PlayOnline session closed (state {level})"));
                    }
                }
                Ok(())
            }
        }

        /// Mirror PlayOnline Viewer's return from `IFFXiEntry::GameStart` when Keep Signed In is
        /// enabled: detach FFXI's push callback, verify the `:51240` session survived, reload
        /// handles + content IDs concurrently, and republish Viewer presence (`app = 1000`).
        pub unsafe fn return_from_game<FLog>(
            &mut self,
            shutdown_requested: &AtomicBool,
            emit_log: &mut FLog,
        ) -> Result<(), String>
        where
            FLog: FnMut(LogLevel, &str, String),
        {
            unsafe {
                if self.has_slot(SLOT_CLEAR_PUSH_CB) {
                    let clear_cb: unsafe extern "C" fn(usize) = self.slot(SLOT_CLEAR_PUSH_CB);
                    clear_cb(0);
                }
                if !self.is_session_alive() {
                    self.logged_in = false;
                    return Err("PlayOnline session ended during gameplay".into());
                }
                if self.has_slot(SLOT_MESSAGE_NOTICES) {
                    let set_notices: unsafe extern "C" fn(i32) -> i32 =
                        self.slot(SLOT_MESSAGE_NOTICES);
                    let _ = set_notices(1);
                }
                let start_handles: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_START_HANDLE_LIST);
                let pump_handles: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_HANDLE_LIST);
                let start_contents: unsafe extern "C" fn() -> i32 =
                    self.slot(SLOT_START_CONTENT_LIST);
                let pump_contents: unsafe extern "C" fn(i32) -> i32 =
                    self.slot(SLOT_PUMP_CONTENT_LIST);

                let roster_ok = std::cell::Cell::new(false);
                let mut batch: Vec<ConcurrentRpcJob<'_>> = Vec::with_capacity(3);
                if self.has_slot(SLOT_START_FRIEND_LIST) && self.has_slot(SLOT_PUMP_FRIEND_LIST) {
                    let sf: unsafe extern "C" fn() -> i32 = self.slot(SLOT_START_FRIEND_LIST);
                    let pf: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_PUMP_FRIEND_LIST);
                    batch.push(ConcurrentRpcJob {
                        label: "Friend list refresh",
                        start: Box::new(move || sf()),
                        poll: Box::new({
                            let roster_ok = &roster_ok;
                            move |h| {
                                let res = pf(h);
                                if res > 0 || res == -261 {
                                    roster_ok.set(true);
                                }
                                res
                            }
                        }),
                        required: false,
                    });
                }
                batch.push(ConcurrentRpcJob {
                    label: "Handle list refresh",
                    start: Box::new(move || start_handles()),
                    poll: Box::new(move |h| pump_handles(h)),
                    required: false,
                });
                batch.push(ConcurrentRpcJob {
                    label: "Content ID refresh",
                    start: Box::new(move || start_contents()),
                    poll: Box::new(move |h| pump_contents(h)),
                    required: false,
                });
                self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
                if roster_ok.get() {
                    self.roster_loaded = true;
                }
                self.publish_viewer_presence(shutdown_requested, emit_log)?;
                emit_log(
                    LogLevel::Info,
                    "polcore",
                    "Returned to live PlayOnline session (Keep Signed In active)".into(),
                );
                Ok(())
            }
        }

        /// Read the exit status code and human-readable error message written by `FFXi.dll`
        /// via `polcore` slots 970 (`GetExitCode`) and 1027 (`GetExitErrorMessage`).
        pub fn exit_status(&self) -> (i32, String) {
            if self.fn_table.is_null() {
                return (0, String::new());
            }
            unsafe {
                let get_code: unsafe extern "C" fn() -> i32 = self.slot(SLOT_GET_EXIT_CODE);
                let get_msg: unsafe extern "C" fn() -> *const std::ffi::c_char =
                    self.slot(SLOT_GET_EXIT_MESSAGE);
                let code = get_code();
                let ptr = get_msg();
                let msg = if !ptr.is_null() {
                    CStr::from_ptr(ptr)
                        .to_string_lossy()
                        .trim()
                        .to_string()
                } else {
                    String::new()
                };
                (code, msg)
            }
        }

        /// Log out of PlayOnline if currently online.
        pub fn logout_if_needed(&mut self) {
            if !self.logged_in || self.fn_table.is_null() {
                return;
            }
            unsafe {
                let start_logout: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_START_LOGOUT);
                let pump_logout: unsafe extern "C" fn() -> i32 = self.slot(SLOT_PUMP_LOGOUT);
                let _ = start_logout(0);
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    let st = pump_logout();
                    if st == 7 || st < 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            self.logged_in = false;
        }
    }

    impl Drop for PolCoreSession {
        fn drop(&mut self) {
            self.logout_if_needed();
            if !self.p_polcore.is_null() {
                unsafe {
                    let vtbl = *(self.p_polcore as *mut *mut usize);
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(VTABLE_RELEASE));
                    release(self.p_polcore);
                }
                self.p_polcore = std::ptr::null_mut();
            }
            if !self.slot_mutex.is_null() {
                unsafe {
                    ReleaseMutex(self.slot_mutex);
                    CloseHandle(self.slot_mutex);
                }
                self.slot_mutex = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        assert_eq!(
            hex_lower(&sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_lower(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_lower(&sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn sqex_password_hash_matches_double_sha1_playonline_formula() {
        // SHA1("abc") = "a9993e364706816aba3e25717850c26c9cd0d89d"
        let expected = sha1_digest(b"a9993e364706816aba3e25717850c26c9cd0d89dplayonline");
        assert_eq!(sqex_password_hash("abc"), expected);
    }

    #[test]
    fn pol_password_key255_round_trips_identically() {
        for sample in ["", "a", "Pass1234", "123456789012345"] {
            let enc = encode_pol_password_key255(sample);
            assert_eq!(enc[16] as usize, sample.len() + 1);
            assert_eq!(decode_pol_password_key255(&enc), sample);
        }
        // Passwords longer than 15 bytes are safely clamped to 15 + NUL = 16
        let long_enc = encode_pol_password_key255("12345678901234567890");
        assert_eq!(long_enc[16], 16);
        assert_eq!(decode_pol_password_key255(&long_enc), "123456789012345");
    }

    #[test]
    fn polcore_guids_differ_by_region() {
        let (jp_c, jp_i) = polcore_guids(Region::Jp);
        let (us_c, us_i) = polcore_guids(Region::Us);
        let (eu_c, eu_i) = polcore_guids(Region::Eu);
        assert_ne!(jp_c, us_c);
        assert_ne!(us_c, eu_c);
        assert_ne!(jp_i, us_i);
        assert_ne!(us_i, eu_i);
    }

    #[test]
    fn describe_pol_error_covers_re_verified_lobby_disconnect_codes() {
        assert!(describe_pol_error(-202).contains("PlayOnline password"));
        assert!(describe_pol_error(-205).contains("locked"));
        assert!(describe_pol_error(-250).contains("timed out"));
        assert!(describe_pol_error(-515).contains("POL-0515"));
        assert!(describe_pol_error(-1039).contains("logged in elsewhere"));
        assert!(describe_pol_error(-1024).contains("POL-1024"));
        assert!(describe_pol_error(-1038).contains("POL-1038"));
        assert!(describe_pol_error(-263).contains("POL-0263"));
        assert!(!is_otp_or_sqex_auth_error(-250));
        assert!(is_otp_or_sqex_auth_error(-221));
        assert!(is_otp_or_sqex_auth_error(-5311));
        assert!(!is_otp_or_sqex_auth_error(-515));
    }
}
