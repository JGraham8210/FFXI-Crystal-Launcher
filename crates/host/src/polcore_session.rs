//! `PolCoreSession` COM lifecycle: instantiating `polcore.dll`, reading friend rosters and exit
//! status, transitioning to/from FFXI gameplay, keepalive pumping, and logout/cleanup.

use crate::com_util::win::{com_create_from_dll, com_release, ComDllError};
use crate::com_util::{com_call, ComGuid};
use crate::polcore_bridge::{describe_pol_error, locate_polcore_dll_for_region, polcore_guids};
use crate::polcore_hooks::{
    acquire_exclusive_home_slot, ensure_home_msg_dirs, install_polcore_socket_hooks,
    install_polcore_sync_hooks, pol_call, pol_call_if, FFXI_APP_ID, SLOT_CLEAR_EXIT_STATUS,
    SLOT_FILE_INIT, SLOT_GET_BLOCKED_ROW, SLOT_GET_CONN_LEVEL, SLOT_GET_EXIT_CODE,
    SLOT_GET_EXIT_MESSAGE, SLOT_GET_FRIEND_ROW, SLOT_GET_OWN_STATUS, SLOT_GET_PUMP_ERROR,
    SLOT_INIT_STORAGE_A, SLOT_INIT_STORAGE_B, SLOT_MESSAGE_NOTICES, SLOT_PRE_GAME_LAUNCH,
    SLOT_PUMP_BACKGROUND, SLOT_PUMP_CHANGE_MY_STATUS, SLOT_PUMP_LOGOUT,
    SLOT_SET_INSTALL_FOLDER_W, SLOT_SET_INTERFACE_REG_ROOT, SLOT_SET_JP_FLAG, SLOT_SET_LANGUAGE,
    SLOT_SET_MEMBER_SLOT, SLOT_SET_NON_JP_FLAG, SLOT_SET_RUNNING_GAME_ID, SLOT_SET_UCS_AREA_KBN,
    SLOT_SET_UI_LANGUAGE, SLOT_START_CHANGE_MY_STATUS, SLOT_START_LOGOUT,
    VTABLE_GET_COMMON_FN_TABLE, VTABLE_SET_AREA_CODE, VTABLE_SET_PARAM_INIT_W,
};
use crate::win32_util::win::{path_to_wide_nul, to_wide_nul};
use crate::win32_util::x86::{load_dll_altered_search, MultiByteToWideChar};
use crystal_ipc::{LogLevel, Region};
use std::ffi::{c_void, CStr, CString};
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::ReleaseMutex;

/// Decode a `polcore.dll` exit error message (`SLOT_GET_EXIT_MESSAGE`) using Shift-JIS (`CP932`)
/// for JP installations and the active ANSI code page (`CP_ACP`) for US/EU installations.
fn decode_pol_exit_bytes(bytes: &[u8], region: Region) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).trim().to_string();
    }
    const CP_ACP: u32 = 0;
    const CP_SHIFT_JIS: u32 = 932;
    let code_page = match region {
        Region::Jp => CP_SHIFT_JIS,
        Region::Us | Region::Eu => CP_ACP,
    };
    if let Ok(src_len) = i32::try_from(bytes.len()) {
        unsafe {
            let needed = MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                src_len,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    code_page,
                    0,
                    bytes.as_ptr(),
                    src_len,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    return String::from_utf16_lossy(&wide[..(written as usize).min(wide.len())])
                        .trim()
                        .to_string();
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).trim().to_string()
}

/// Live `IPOLCoreCom` COM session ready to be passed to `IFFXiEntry::GameStart`.
pub struct PolCoreSession {
    pub p_polcore: *mut c_void,
    pub fn_table: *const usize,
    pub region: Region,
    pub iid: ComGuid,
    pub(crate) home_slot: i32,
    slot_mutex: HANDLE,
    pub(crate) logged_in: bool,
    pub(crate) roster_loaded: bool,
    pub(crate) pending_game_status_handle: Option<i32>,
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
            let w_pol_dir = path_to_wide_nul(pol_dir);
            let _ = SetCurrentDirectoryW(w_pol_dir.as_ptr());

            let h_pol = load_dll_altered_search(&dll_path);
            if h_pol.is_null() {
                return Err(format!("LoadLibraryExW('{}') failed", dll_path.display()));
            }
            on_module_loaded(h_pol);
            install_polcore_sync_hooks(h_pol, emit_log);
            install_polcore_socket_hooks(h_pol, emit_log);

            let mut candidates = [Region::Us, Region::Eu, Region::Jp];
            if let Some(pos) = candidates.iter().position(|&r| r == preferred_region) {
                candidates.swap(0, pos);
            }

            let mut resolved = None;
            let mut last_hr = 0i32;
            for r in candidates {
                let (clsid, iid) = polcore_guids(r);
                match com_create_from_dll(h_pol, &clsid, std::ptr::null_mut(), &iid) {
                    Ok(ptr) => {
                        resolved = Some((r, iid, ptr));
                        break;
                    }
                    Err(e @ (ComDllError::MissingExport | ComDllError::CreateInstance(_))) => {
                        return Err(e.describe("polcore.dll", "POLCoreCom", "IPOLCoreCom"));
                    }
                    Err(ComDllError::GetClassObject(hr)) => last_hr = hr,
                }
            }

            let Some((actual_region, actual_iid, p_polcore)) = resolved else {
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

            let h_inst = GetModuleHandleW(std::ptr::null());
            let w_cmd = to_wide_nul(cmd_line);
            let hr_init = com_call!(
                p_polcore,
                VTABLE_SET_PARAM_INIT_W,
                (h_inst => *mut c_void, w_cmd.as_ptr() => *const u16) -> i32
            );
            if hr_init < 0 {
                emit_log(
                    LogLevel::Warn,
                    "polcore",
                    format!("SetParamInitW returned 0x{:08X}", hr_init as u32),
                );
            }

            let _ = com_call!(
                p_polcore,
                VTABLE_SET_AREA_CODE,
                (actual_region.area_code() => u32) -> i32
            );

            let mut fn_table: *const usize = std::ptr::null();
            let hr_tbl = com_call!(
                p_polcore,
                VTABLE_GET_COMMON_FN_TABLE,
                (&mut fn_table => *mut *const usize) -> i32
            );
            if hr_tbl < 0 || fn_table.is_null() {
                com_release(p_polcore);
                return Err(format!(
                    "IPOLCoreCom::GetCommonFunctionTable failed: 0x{:08X}",
                    hr_tbl as u32
                ));
            }

            // Initialize install-folder, language, interface, storage, and region globals
            // in PlayOnline Viewer's exact `CPolWinApp` boot order.
            let non_jp: i32 = i32::from(actual_region != Region::Jp);
            let lang_code: u32 = match actual_region {
                Region::Jp => 0,
                Region::Us => 1,
                Region::Eu => 2,
            };
            let _ = pol_call_if!(fn_table, SLOT_SET_INSTALL_FOLDER_W, (w_pol_dir.as_ptr() => *const u16) -> ());
            let _ = pol_call_if!(fn_table, SLOT_FILE_INIT, () -> i32);
            let _ = pol_call_if!(fn_table, SLOT_SET_UI_LANGUAGE, (lang_code => u32) -> i32);
            if let Ok(c_reg_root) = CString::new(actual_region.reg_root()) {
                pol_call!(fn_table, SLOT_SET_INTERFACE_REG_ROOT, (c_reg_root.as_ptr() as *const u8 => *const u8) -> ());
            }
            let (home_slot, slot_mutex) = acquire_exclusive_home_slot();
            ensure_home_msg_dirs(pol_dir, home_slot);
            let _ = pol_call_if!(fn_table, SLOT_SET_MEMBER_SLOT, (home_slot => i32) -> i32);
            let _ = pol_call!(fn_table, SLOT_INIT_STORAGE_B, () -> i32);
            let _ = pol_call!(fn_table, SLOT_INIT_STORAGE_A, () -> i32);
            let _ = pol_call!(fn_table, SLOT_SET_NON_JP_FLAG, (non_jp => i32) -> i32);
            let _ = pol_call!(fn_table, SLOT_SET_JP_FLAG, (1 - non_jp => i32) -> i32);
            let ucs_str = format!("{:02}\0", actual_region.area_code());
            let _ = pol_call!(fn_table, SLOT_SET_UCS_AREA_KBN, (ucs_str.as_ptr() => *const u8) -> i8);
            let _ = pol_call!(fn_table, SLOT_SET_LANGUAGE, (lang_code => u32) -> u32);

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
                pending_game_status_handle: None,
            })
        }
    }

    #[inline]
    pub(crate) unsafe fn has_slot(&self, idx: usize) -> bool {
        unsafe { *self.fn_table.add(idx) != 0 }
    }

    #[inline]
    pub(crate) unsafe fn slot<T: Copy>(&self, idx: usize) -> T {
        unsafe {
            let addr = *self.fn_table.add(idx);
            std::mem::transmute_copy(&addr)
        }
    }

    /// Pump `polcore.dll`'s background network state machine and verify no negative pump error.
    pub(crate) unsafe fn pump_background_and_check(&self, err_prefix: &str) -> Result<(), String> {
        unsafe {
            let bg = pol_call!(self.fn_table, SLOT_PUMP_BACKGROUND, () -> i32);
            if bg < 0 {
                return Err(format!("{err_prefix}: {}", describe_pol_error(bg)));
            }
            if let Some(err) = pol_call_if!(self.fn_table, SLOT_GET_PUMP_ERROR, () -> i32)
                && err < 0
            {
                return Err(format!("{err_prefix}: {}", describe_pol_error(err)));
            }
            Ok(())
        }
    }

    /// Non-blocking start of `KChangeMyStatus(-2, -1, 0, -2, -1, 1)` (`app = 1`) for Pre-Sign-In
    /// `StartGame` launches so the TCP RTT overlaps with `d3d8`/`Hook.dll`/`FFXiMain` preload.
    pub(crate) unsafe fn begin_game_status_transition(&mut self) {
        if !self.logged_in
            || self.fn_table.is_null()
            || self.pending_game_status_handle.is_some()
        {
            return;
        }
        unsafe {
            if !self.has_slot(SLOT_START_CHANGE_MY_STATUS)
                || !self.has_slot(SLOT_PUMP_CHANGE_MY_STATUS)
            {
                return;
            }
            let _ = pol_call!(self.fn_table, SLOT_PUMP_BACKGROUND, () -> i32);
            let h = pol_call!(
                self.fn_table,
                SLOT_START_CHANGE_MY_STATUS,
                (-2 => i32, -1 => i32, 0 => i32, -2 => i32, -1 => i32, FFXI_APP_ID => i32) -> i32
            );
            if h >= 0
                && pol_call!(self.fn_table, SLOT_PUMP_CHANGE_MY_STATUS, (h => i32) -> i32) == 0
            {
                self.pending_game_status_handle = Some(h);
            }
        }
    }

    /// Finish an in-flight `begin_game_status_transition` RPC before entering `IFFXiEntry::GameStart`.
    pub(crate) unsafe fn finish_game_status_transition(&mut self) -> Result<(), String> {
        let Some(handle) = self.pending_game_status_handle.take() else {
            return Ok(());
        };
        if !self.logged_in || self.fn_table.is_null() {
            return Ok(());
        }
        unsafe {
            if !self.has_slot(SLOT_PUMP_CHANGE_MY_STATUS) {
                return Ok(());
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                for _ in 0..4 {
                    let bg = pol_call!(self.fn_table, SLOT_PUMP_BACKGROUND, () -> i32);
                    if bg < 0 {
                        self.logged_in = false;
                        return Err(format!(
                            "PlayOnline session lost before GameStart: {}",
                            describe_pol_error(bg)
                        ));
                    }
                    let st = pol_call!(
                        self.fn_table,
                        SLOT_PUMP_CHANGE_MY_STATUS,
                        (handle => i32) -> i32
                    );
                    if st < 0 {
                        return Err(format!(
                            "FFXI game status registration failed: {}",
                            describe_pol_error(st)
                        ));
                    }
                    if st > 0 {
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(())
    }

    /// Read the active handle's PlayOnline availability status (`app.dll!sub_102E1D9F`, slot 206).
    pub unsafe fn own_status(&self) -> Option<u8> {
        unsafe {
            pol_call_if!(self.fn_table, SLOT_GET_OWN_STATUS, () -> i32)
                .and_then(|v| u8::try_from(v).ok())
        }
    }

    /// Copy retained friend (200 × 176 B, `sub_1001B660`) and blocked (100 × 176 B, `sub_1001B850`)
    /// catalog entries from the signed-in `polcore.dll` session.
    pub unsafe fn friend_roster(&self) -> Option<Vec<crystal_ipc::RosterEntry>> {
        if !self.roster_loaded {
            return None;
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
                    let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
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

    /// Mirror PlayOnline Viewer's exact pre-`GameStart` handoff slots (`1032`, `1140`, `969`, `1175`).
    pub unsafe fn prepare_for_game(&self) {
        unsafe {
            let _ = pol_call_if!(self.fn_table, SLOT_MESSAGE_NOTICES, (1 => i32) -> i32);
            let _ = pol_call_if!(self.fn_table, SLOT_PRE_GAME_LAUNCH, (0 => i32) -> ());
            let _ = pol_call_if!(self.fn_table, SLOT_CLEAR_EXIT_STATUS, (0 => i32) -> i32);
            let _ = pol_call_if!(self.fn_table, SLOT_SET_RUNNING_GAME_ID, (FFXI_APP_ID => i32) -> ());
        }
    }

    /// Return `true` when the live PlayOnline member session (`:51240`) is still authenticated
    /// and has no latched background pump error (`slot 838 == 3 && slot 1103 >= 0`).
    pub unsafe fn is_session_alive(&self) -> bool {
        if !self.logged_in || self.fn_table.is_null() {
            return false;
        }
        unsafe {
            if pol_call_if!(self.fn_table, SLOT_GET_CONN_LEVEL, () -> i32)
                .is_some_and(|lvl| lvl != 3)
            {
                return false;
            }
            if pol_call_if!(self.fn_table, SLOT_GET_PUMP_ERROR, () -> i32)
                .is_some_and(|err| err < 0)
            {
                return false;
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
            if let Err(err) = self.pump_background_and_check("PlayOnline connection lost") {
                self.logged_in = false;
                return Err(err);
            }
            if let Some(level) = pol_call_if!(self.fn_table, SLOT_GET_CONN_LEVEL, () -> i32)
                && level != 3
            {
                self.logged_in = false;
                return Err(format!("PlayOnline session closed (state {level})"));
            }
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
            let code = pol_call_if!(self.fn_table, SLOT_GET_EXIT_CODE, () -> i32).unwrap_or(0);
            let ptr = pol_call_if!(self.fn_table, SLOT_GET_EXIT_MESSAGE, () -> *const std::ffi::c_char)
                .unwrap_or(std::ptr::null());
            let msg = if !ptr.is_null() {
                decode_pol_exit_bytes(CStr::from_ptr(ptr).to_bytes(), self.region)
            } else {
                String::new()
            };
            (code, msg)
        }
    }

    /// Log out of PlayOnline if currently online.
    pub fn logout_if_needed(&mut self) {
        self.pending_game_status_handle = None;
        if !self.logged_in || self.fn_table.is_null() {
            return;
        }
        unsafe {
            let _ = pol_call!(self.fn_table, SLOT_START_LOGOUT, (0 => i32) -> i32);
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let st = pol_call!(self.fn_table, SLOT_PUMP_LOGOUT, () -> i32);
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
                com_release(self.p_polcore);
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
