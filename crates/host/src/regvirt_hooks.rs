//! 32-bit x86 `ADVAPI32.dll` / `KERNELBASE.dll` IAT hooks driving in-process PlayOnline/FFXI
//! registry virtualization backed by [`crate::regvirt::VirtualRegistry`].

use crate::iat::{patch_iat_all_modules, patch_iat_in_module, store_orig_once};
use crate::regvirt::{RegValue, VirtualBucket, VirtualRegistry, GLOBAL_REG};
use crate::win32_util::x86::{
    ansi_ptr_to_string_bounded, encode_utf8_to_acp_nul, resolve_originals,
    wide_ptr_to_string_bounded,
};
use std::ffi::{c_void, CString};
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

const MAX_REG_VALUE_BYTES: usize = 65_536;
const KEY_READ_ACCESS: u32 = 0x20019;
const KEY_WOW64_MASK: u32 = 0x0300;

type FnRegOpenKeyExA = unsafe extern "system" fn(HKEY, *const u8, u32, u32, *mut HKEY) -> u32;
type FnRegCloseKey = unsafe extern "system" fn(HKEY) -> u32;

macro_rules! atomic_slots {
    ($($name:ident),* $(,)?) => { $(static $name: AtomicUsize = AtomicUsize::new(0);)* };
}
atomic_slots!(
    ORIG_OPEN_LEG_A, ORIG_OPEN_LEG_W, ORIG_OPEN_A, ORIG_OPEN_W,
    ORIG_CREATE_A, ORIG_CREATE_W, ORIG_QUERY_A, ORIG_QUERY_W,
    ORIG_SET_A, ORIG_SET_W, ORIG_DELETE_A, ORIG_DELETE_W, ORIG_CLOSE,
);

unsafe fn ensure_originals_resolved() {
    unsafe {
        resolve_originals(
            c"KERNELBASE.dll",
            c"ADVAPI32.dll",
            &[
                (c"RegOpenKeyA", &ORIG_OPEN_LEG_A),
                (c"RegOpenKeyW", &ORIG_OPEN_LEG_W),
                (c"RegOpenKeyExA", &ORIG_OPEN_A),
                (c"RegOpenKeyExW", &ORIG_OPEN_W),
                (c"RegCreateKeyExA", &ORIG_CREATE_A),
                (c"RegCreateKeyExW", &ORIG_CREATE_W),
                (c"RegQueryValueExA", &ORIG_QUERY_A),
                (c"RegQueryValueExW", &ORIG_QUERY_W),
                (c"RegSetValueExA", &ORIG_SET_A),
                (c"RegSetValueExW", &ORIG_SET_W),
                (c"RegDeleteValueA", &ORIG_DELETE_A),
                (c"RegDeleteValueW", &ORIG_DELETE_W),
                (c"RegCloseKey", &ORIG_CLOSE),
            ],
        );
    }
}

unsafe fn install_with(
    mut patcher: impl FnMut(&str, &str, *const c_void) -> Option<*const c_void>,
) {
    unsafe {
        ensure_originals_resolved();
        let table: [(&str, *const c_void, &AtomicUsize); 13] = [
            ("RegOpenKeyA", hook_reg_open_key_a as *const c_void, &ORIG_OPEN_LEG_A),
            ("RegOpenKeyW", hook_reg_open_key_w as *const c_void, &ORIG_OPEN_LEG_W),
            ("RegOpenKeyExA", hook_reg_open_key_ex_a as *const c_void, &ORIG_OPEN_A),
            ("RegOpenKeyExW", hook_reg_open_key_ex_w as *const c_void, &ORIG_OPEN_W),
            ("RegCreateKeyExA", hook_reg_create_key_ex_a as *const c_void, &ORIG_CREATE_A),
            ("RegCreateKeyExW", hook_reg_create_key_ex_w as *const c_void, &ORIG_CREATE_W),
            ("RegQueryValueExA", hook_reg_query_value_ex_a as *const c_void, &ORIG_QUERY_A),
            ("RegQueryValueExW", hook_reg_query_value_ex_w as *const c_void, &ORIG_QUERY_W),
            ("RegSetValueExA", hook_reg_set_value_ex_a as *const c_void, &ORIG_SET_A),
            ("RegSetValueExW", hook_reg_set_value_ex_w as *const c_void, &ORIG_SET_W),
            ("RegDeleteValueA", hook_reg_delete_value_a as *const c_void, &ORIG_DELETE_A),
            ("RegDeleteValueW", hook_reg_delete_value_w as *const c_void, &ORIG_DELETE_W),
            ("RegCloseKey", hook_reg_close_key as *const c_void, &ORIG_CLOSE),
        ];
        for (name, hook_fn, slot) in table {
            for dll in ["ADVAPI32.dll", "api-ms-win-core-registry-l1-1-0.dll"] {
                if let Some(orig) = patcher(dll, name, hook_fn) {
                    store_orig_once(slot, orig);
                }
            }
        }
    }
}

pub unsafe fn install_in_module(module: *mut c_void) {
    unsafe {
        install_with(|dll, name, hook_fn| patch_iat_in_module(module, dll, name, hook_fn));
    }
}

pub unsafe fn install_all() {
    unsafe {
        install_with(|dll, name, hook_fn| patch_iat_all_modules(dll, name, hook_fn));
    }
}

unsafe fn open_real_with_sam_str(parent: HKEY, subkey: &str, sam: u32) -> Result<HKEY, u32> {
    let orig = ORIG_OPEN_A.load(Ordering::Relaxed);
    if orig == 0 {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let Ok(c_sub) = CString::new(subkey) else {
        return Err(ERROR_FILE_NOT_FOUND);
    };
    unsafe {
        let f: FnRegOpenKeyExA = std::mem::transmute(orig);
        let mut real: HKEY = std::ptr::null_mut();
        let rc = f(parent, c_sub.as_ptr() as *const u8, 0, sam, &mut real);
        if rc == ERROR_SUCCESS { Ok(real) } else { Err(rc) }
    }
}

pub(crate) unsafe fn close_real_if_nonzero(real: usize) {
    if real != 0 {
        let orig_close = ORIG_CLOSE.load(Ordering::Relaxed);
        if orig_close != 0 {
            unsafe {
                let f: FnRegCloseKey = std::mem::transmute(orig_close);
                let _ = f(real as HKEY);
            }
        }
    }
}

unsafe fn open_virtual_handle_for_path(full_path: &str, sam: u32) -> Option<HKEY> {
    let fallback_sam = KEY_READ_ACCESS | (sam & KEY_WOW64_MASK);
    let real = unsafe { open_real_with_sam_str(HKEY_LOCAL_MACHINE, full_path, sam) }
        .or_else(|_| {
            if sam != fallback_sam {
                unsafe { open_real_with_sam_str(HKEY_LOCAL_MACHINE, full_path, fallback_sam) }
            } else {
                Err(ERROR_FILE_NOT_FOUND)
            }
        })
        .map(|h| h as usize)
        .unwrap_or(0);
    if let Some(lock) = GLOBAL_REG.get()
        && let Ok(mut reg) = lock.lock()
        && let Some(vh) = reg.open_with_fallback(full_path, real)
    {
        return Some(vh as HKEY);
    }
    unsafe {
        close_real_if_nonzero(real);
    }
    None
}

enum VirtualOpenOutcome {
    /// Request resolved to a virtual handle or terminal error (`*result` already populated on success).
    Handled(u32),
    /// `hkey` was a virtual parent handle (`HKLM\SOFTWARE` / `WOW6432Node`) opening/creating an
    /// unvirtualized child key -> forward the original Win32 call with this real parent `HKEY`
    /// so caller's `sam`, WOW64 flags, `options`, `class`, and A/W encoding are preserved.
    ForwardRealParent(HKEY),
}

unsafe fn dispatch_virtual_open(
    hkey: HKEY,
    child_path: &str,
    sam: u32,
    result: *mut HKEY,
    disposition: Option<*mut u32>,
) -> Option<VirtualOpenOutcome> {
    let handle = hkey as usize;
    if result.is_null() || (child_path.is_empty() && !VirtualRegistry::is_virtual_handle(handle)) {
        return None;
    }
    let finish_virtual = |vh: HKEY| -> VirtualOpenOutcome {
        unsafe {
            result.write_unaligned(vh);
            if let Some(disp) = disposition
                && !disp.is_null()
            {
                disp.write_unaligned(2); // REG_OPENED_EXISTING_KEY
            }
        }
        VirtualOpenOutcome::Handled(ERROR_SUCCESS)
    };
    if hkey == HKEY_LOCAL_MACHINE {
        VirtualRegistry::classify_target(child_path)?;
        return unsafe { open_virtual_handle_for_path(child_path, sam) }.map(finish_virtual);
    }
    if !VirtualRegistry::is_virtual_handle(handle) {
        return None;
    }
    let (full_opt, parent_real) = GLOBAL_REG
        .get()
        .and_then(|l| l.lock().ok())
        .map(|reg| {
            let full = reg.resolve_relative_subkey(handle, child_path);
            let real = reg.handle_info(handle).map(|(_, r)| r).unwrap_or(0);
            (full, real)
        })
        .unwrap_or((None, 0));

    let Some(full_path) = full_opt else {
        return Some(VirtualOpenOutcome::Handled(ERROR_FILE_NOT_FOUND));
    };
    if VirtualRegistry::classify_target(&full_path).is_some()
        && let Some(vh) = unsafe { open_virtual_handle_for_path(&full_path, sam) }
    {
        return Some(finish_virtual(vh));
    }
    if parent_real != 0 {
        return Some(VirtualOpenOutcome::ForwardRealParent(parent_real as HKEY));
    }
    Some(VirtualOpenOutcome::Handled(ERROR_FILE_NOT_FOUND))
}

unsafe fn dispatch_virtual_query(
    handle: usize,
    name: &str,
    wide: bool,
    val_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
    fallback_query: impl FnOnce(HKEY) -> Option<u32>,
) -> u32 {
    unsafe {
        if !data.is_null() && cb_data.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut fallback_real: usize = 0;
        let mut ffxi_fallback: Option<RegValue> = None;

        if let Some(lock) = GLOBAL_REG.get()
            && let Ok(reg) = lock.lock()
        {
            if let Some(val) = reg.query(handle, name) {
                return write_reg_value(val, wide, val_type, data, cb_data);
            }
            if let Some((bucket_opt, real)) = reg.handle_info(handle) {
                fallback_real = real;
                if bucket_opt == Some(VirtualBucket::FfxiConfig) {
                    ffxi_fallback = reg.fallback_for_ffxi(name);
                }
            }
        }

        if fallback_real != 0
            && let Some(rc) = fallback_query(fallback_real as HKEY)
            && (rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA)
        {
            return rc;
        }
        if let Some(val) = ffxi_fallback {
            return write_reg_value(&val, wide, val_type, data, cb_data);
        }
        ERROR_FILE_NOT_FOUND
    }
}

unsafe fn dispatch_virtual_set(
    handle: usize,
    name: &str,
    val_type: u32,
    data: *const u8,
    cb_data: u32,
    wide: bool,
) -> u32 {
    unsafe {
        let byte_len = cb_data as usize;
        if byte_len > MAX_REG_VALUE_BYTES {
            return ERROR_INVALID_PARAMETER;
        }
        let parsed = if data.is_null() {
            None
        } else if val_type == REG_DWORD && byte_len >= 4 {
            Some(RegValue::Dword((data as *const u32).read_unaligned()))
        } else if val_type == REG_SZ || val_type == REG_EXPAND_SZ {
            let s = if wide {
                wide_ptr_to_string_bounded(data as *const u16, byte_len / 2)
            } else {
                ansi_ptr_to_string_bounded(data, byte_len)
            };
            Some(RegValue::Sz(s))
        } else {
            Some(RegValue::Binary(
                std::slice::from_raw_parts(data, byte_len).to_vec(),
            ))
        };
        if let (Some(lock), Some(val)) = (GLOBAL_REG.get(), parsed)
            && let Ok(mut reg) = lock.lock()
        {
            let _ = reg.set(handle, name, val);
        }
        ERROR_SUCCESS
    }
}

fn dispatch_virtual_delete(handle: usize, name: &str) -> u32 {
    if !name.is_empty()
        && let Some(lock) = GLOBAL_REG.get()
        && let Ok(mut reg) = lock.lock()
    {
        reg.delete(handle, name);
    }
    ERROR_SUCCESS
}

macro_rules! def_reg_aw_hooks {
    (
        char = $ch:ty, decode = $dec:ident, wide = $wide:expr,
        open_leg = ($open_leg:ident, $orig_open_leg:ident),
        open_ex = ($open_ex:ident, $orig_open_ex:ident),
        create_ex = ($create_ex:ident, $orig_create:ident),
        query_ex = ($query_ex:ident, $orig_query:ident),
        set_ex = ($set_ex:ident, $orig_set:ident),
        delete = ($delete:ident, $orig_delete:ident),
    ) => {
        unsafe extern "system" fn $open_leg(
            hkey: HKEY,
            subkey: *const $ch,
            result: *mut HKEY,
        ) -> u32 {
            unsafe {
                let mut effective_hkey = hkey;
                let path = $dec(subkey, 2048);
                match dispatch_virtual_open(hkey, &path, KEY_READ_ACCESS, result, None) {
                    Some(VirtualOpenOutcome::Handled(rc)) => return rc,
                    Some(VirtualOpenOutcome::ForwardRealParent(real_parent)) => {
                        effective_hkey = real_parent;
                    }
                    None => {}
                }
                let orig = $orig_open_leg.load(Ordering::Relaxed);
                if orig != 0 {
                    let f: unsafe extern "system" fn(HKEY, *const $ch, *mut HKEY) -> u32 =
                        std::mem::transmute(orig);
                    return f(effective_hkey, subkey, result);
                }
                $open_ex(effective_hkey, subkey, 0, KEY_READ_ACCESS, result)
            }
        }

        unsafe extern "system" fn $open_ex(
            hkey: HKEY,
            subkey: *const $ch,
            options: u32,
            sam: u32,
            result: *mut HKEY,
        ) -> u32 {
            unsafe {
                let mut effective_hkey = hkey;
                let path = $dec(subkey, 2048);
                match dispatch_virtual_open(hkey, &path, sam, result, None) {
                    Some(VirtualOpenOutcome::Handled(rc)) => return rc,
                    Some(VirtualOpenOutcome::ForwardRealParent(real_parent)) => {
                        effective_hkey = real_parent;
                    }
                    None => {}
                }
                let orig = $orig_open_ex.load(Ordering::Relaxed);
                if orig != 0 {
                    let f: unsafe extern "system" fn(HKEY, *const $ch, u32, u32, *mut HKEY) -> u32 =
                        std::mem::transmute(orig);
                    return f(effective_hkey, subkey, options, sam, result);
                }
                ERROR_FILE_NOT_FOUND
            }
        }

        unsafe extern "system" fn $create_ex(
            hkey: HKEY,
            subkey: *const $ch,
            reserved: u32,
            class: *const $ch,
            options: u32,
            sam: u32,
            sec: *const c_void,
            result: *mut HKEY,
            disposition: *mut u32,
        ) -> u32 {
            unsafe {
                let mut effective_hkey = hkey;
                let path = $dec(subkey, 2048);
                match dispatch_virtual_open(hkey, &path, sam, result, Some(disposition)) {
                    Some(VirtualOpenOutcome::Handled(rc)) => return rc,
                    Some(VirtualOpenOutcome::ForwardRealParent(real_parent)) => {
                        effective_hkey = real_parent;
                    }
                    None => {}
                }
                let orig = $orig_create.load(Ordering::Relaxed);
                if orig != 0 {
                    let f: unsafe extern "system" fn(
                        HKEY, *const $ch, u32, *const $ch, u32, u32,
                        *const c_void, *mut HKEY, *mut u32,
                    ) -> u32 = std::mem::transmute(orig);
                    return f(
                        effective_hkey,
                        subkey,
                        reserved,
                        class,
                        options,
                        sam,
                        sec,
                        result,
                        disposition,
                    );
                }
                ERROR_FILE_NOT_FOUND
            }
        }

        unsafe extern "system" fn $query_ex(
            hkey: HKEY,
            value_name: *const $ch,
            reserved: *mut u32,
            val_type: *mut u32,
            data: *mut u8,
            cb_data: *mut u32,
        ) -> u32 {
            unsafe {
                let handle = hkey as usize;
                let orig = $orig_query.load(Ordering::Relaxed);
                type FnQuery = unsafe extern "system" fn(
                    HKEY, *const $ch, *mut u32, *mut u32, *mut u8, *mut u32,
                ) -> u32;
                if VirtualRegistry::is_virtual_handle(handle) {
                    let name = $dec(value_name, 512);
                    return dispatch_virtual_query(
                        handle,
                        &name,
                        $wide,
                        val_type,
                        data,
                        cb_data,
                        |real| {
                            (orig != 0).then(|| {
                                let f: FnQuery = std::mem::transmute(orig);
                                f(real, value_name, reserved, val_type, data, cb_data)
                            })
                        },
                    );
                }
                if orig != 0 {
                    let f: FnQuery = std::mem::transmute(orig);
                    return f(hkey, value_name, reserved, val_type, data, cb_data);
                }
                ERROR_FILE_NOT_FOUND
            }
        }

        unsafe extern "system" fn $set_ex(
            hkey: HKEY,
            value_name: *const $ch,
            reserved: u32,
            val_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> u32 {
            unsafe {
                let mut effective_hkey = hkey;
                let handle = hkey as usize;
                if VirtualRegistry::is_virtual_handle(handle) {
                    let info = GLOBAL_REG
                        .get()
                        .and_then(|l| l.lock().ok())
                        .and_then(|reg| reg.handle_info(handle));
                    match info {
                        Some((Some(_), _)) => {
                            let name = $dec(value_name, 512);
                            return dispatch_virtual_set(
                                handle, &name, val_type, data, cb_data, $wide,
                            );
                        }
                        Some((None, parent_real)) if parent_real != 0 => {
                            effective_hkey = parent_real as HKEY;
                        }
                        _ => return ERROR_ACCESS_DENIED,
                    }
                }
                let orig = $orig_set.load(Ordering::Relaxed);
                if orig != 0 {
                    let f: unsafe extern "system" fn(
                        HKEY, *const $ch, u32, u32, *const u8, u32,
                    ) -> u32 = std::mem::transmute(orig);
                    return f(effective_hkey, value_name, reserved, val_type, data, cb_data);
                }
                ERROR_SUCCESS
            }
        }

        unsafe extern "system" fn $delete(hkey: HKEY, value_name: *const $ch) -> u32 {
            unsafe {
                let mut effective_hkey = hkey;
                let handle = hkey as usize;
                if VirtualRegistry::is_virtual_handle(handle) {
                    let info = GLOBAL_REG
                        .get()
                        .and_then(|l| l.lock().ok())
                        .and_then(|reg| reg.handle_info(handle));
                    match info {
                        Some((Some(_), _)) => {
                            let name = $dec(value_name, 512);
                            return dispatch_virtual_delete(handle, &name);
                        }
                        Some((None, parent_real)) if parent_real != 0 => {
                            effective_hkey = parent_real as HKEY;
                        }
                        _ => return ERROR_ACCESS_DENIED,
                    }
                }
                let orig = $orig_delete.load(Ordering::Relaxed);
                if orig != 0 {
                    let f: unsafe extern "system" fn(HKEY, *const $ch) -> u32 =
                        std::mem::transmute(orig);
                    return f(effective_hkey, value_name);
                }
                ERROR_SUCCESS
            }
        }
    };
}

def_reg_aw_hooks!(
    char = u8, decode = ansi_ptr_to_string_bounded, wide = false,
    open_leg = (hook_reg_open_key_a, ORIG_OPEN_LEG_A),
    open_ex = (hook_reg_open_key_ex_a, ORIG_OPEN_A),
    create_ex = (hook_reg_create_key_ex_a, ORIG_CREATE_A),
    query_ex = (hook_reg_query_value_ex_a, ORIG_QUERY_A),
    set_ex = (hook_reg_set_value_ex_a, ORIG_SET_A),
    delete = (hook_reg_delete_value_a, ORIG_DELETE_A),
);

def_reg_aw_hooks!(
    char = u16, decode = wide_ptr_to_string_bounded, wide = true,
    open_leg = (hook_reg_open_key_w, ORIG_OPEN_LEG_W),
    open_ex = (hook_reg_open_key_ex_w, ORIG_OPEN_W),
    create_ex = (hook_reg_create_key_ex_w, ORIG_CREATE_W),
    query_ex = (hook_reg_query_value_ex_w, ORIG_QUERY_W),
    set_ex = (hook_reg_set_value_ex_w, ORIG_SET_W),
    delete = (hook_reg_delete_value_w, ORIG_DELETE_W),
);

unsafe extern "system" fn hook_reg_close_key(hkey: HKEY) -> u32 {
    unsafe {
        let handle = hkey as usize;
        if VirtualRegistry::is_virtual_handle(handle) {
            let mut real_to_close = 0usize;
            if let Some(lock) = GLOBAL_REG.get()
                && let Ok(mut reg) = lock.lock()
                && let Some(real) = reg.close_returning_real(handle)
            {
                real_to_close = real;
            }
            close_real_if_nonzero(real_to_close);
            return ERROR_SUCCESS;
        }
        let orig = ORIG_CLOSE.load(Ordering::Relaxed);
        if orig != 0 {
            let f: FnRegCloseKey = std::mem::transmute(orig);
            return f(hkey);
        }
        ERROR_SUCCESS
    }
}

unsafe fn write_reg_bytes(
    reg_ty: u32,
    src: &[u8],
    val_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    unsafe {
        if !data.is_null() && cb_data.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        if !val_type.is_null() {
            val_type.write_unaligned(reg_ty);
        }
        if !cb_data.is_null() {
            let cap = cb_data.read_unaligned() as usize;
            cb_data.write_unaligned(src.len() as u32);
            if !data.is_null() {
                if cap < src.len() {
                    return ERROR_MORE_DATA;
                }
                if !src.is_empty() {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), data, src.len());
                }
            }
        }
        ERROR_SUCCESS
    }
}

unsafe fn write_reg_value(
    val: &RegValue,
    wide: bool,
    val_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    unsafe {
        match val {
            RegValue::Dword(v) => {
                write_reg_bytes(REG_DWORD, &v.to_le_bytes(), val_type, data, cb_data)
            }
            RegValue::Binary(bytes) => {
                write_reg_bytes(REG_BINARY, bytes, val_type, data, cb_data)
            }
            RegValue::Sz(s) if wide => {
                let mut buf = Vec::with_capacity((s.len() + 1) * 2);
                for cu in s.encode_utf16().chain(std::iter::once(0)) {
                    buf.extend_from_slice(&cu.to_le_bytes());
                }
                write_reg_bytes(REG_SZ, &buf, val_type, data, cb_data)
            }
            RegValue::Sz(s) => {
                let buf = encode_utf8_to_acp_nul(s);
                write_reg_bytes(REG_SZ, &buf, val_type, data, cb_data)
            }
        }
    }
}
