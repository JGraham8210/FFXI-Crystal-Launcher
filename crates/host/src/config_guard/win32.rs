//! 32-bit x86 Win32 IAT hooks for per-file cross-process locking and atomic temp-swap commits
//! protecting Windower 4 & Ashita v4 settings files under zero-stagger multibox launches.

use super::*;
use crate::iat::{loaded_modules, patch_iat_in_module, store_orig_once};
use crate::win32_util::win::{is_running_under_wine, module_path_and_basename, to_wide_nul};
use crate::win32_util::x86::{
    ansi_ptr_to_string_bounded, resolve_originals, wide_ptr_to_string, LockFileEx,
    OwnerOnlySecurity, RawOverlapped, UnlockFileEx,
};
use crystal_ipc::fill_os_random;
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, BOOL, ERROR_FILE_EXISTS, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, DeleteFileW, GetFileAttributesExW, GetFileExInfoStandard,
    GetFinalPathNameByHandleW, MoveFileExW, CREATE_ALWAYS, CREATE_NEW,
    CREATEFILE2_EXTENDED_PARAMETERS, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING,
    TRUNCATE_EXISTING, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::Environment::GetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_ABANDONED: u32 = 0x0000_0080;
/// `FILE_WRITE_DATA` (`0x0002`) — set by UCRT `_wfopen(..., L"w")` (`FILE_GENERIC_WRITE = 0x00120116`),
/// which does NOT set bit 30 (`GENERIC_WRITE = 0x40000000`).
const FILE_WRITE_DATA_BIT: u32 = 0x0000_0002;
/// Backoff delays (ms) between `MoveFileExW` commit attempts (~255 ms total across 8 attempts)
/// to ride out transient AV/indexer/editor locks without losing saved config writes.
const COMMIT_RETRY_DELAYS_MS: [u64; 7] = [5, 10, 15, 25, 40, 60, 100];

type FnCreateFileA = unsafe extern "system" fn(
    *const u8,
    u32,
    u32,
    *const c_void,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
type FnCreateFileW = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *const c_void,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
type FnCreateFile2 =
    unsafe extern "system" fn(*const u16, u32, u32, u32, *mut c_void) -> HANDLE;
type FnCloseHandle = unsafe extern "system" fn(HANDLE) -> BOOL;

struct HookRoot {
    norm: String,
    wide: Vec<u16>,
    ascii: Option<Vec<u8>>,
}

impl HookRoot {
    fn new(norm: String) -> Self {
        let clean = norm.trim_end_matches('\\').to_string();
        let wide: Vec<u16> = clean.encode_utf16().collect();
        let ascii = clean.is_ascii().then(|| clean.as_bytes().to_vec());
        Self {
            norm: clean,
            wide,
            ascii,
        }
    }
}

static HOOK_ROOTS: RwLock<Vec<HookRoot>> = RwLock::new(Vec::new());
static LOCK_FILE_WIDE: OnceLock<Vec<u16>> = OnceLock::new();
static PROC_TMP_SALT: OnceLock<u64> = OnceLock::new();
static GUARD_ENABLED: AtomicBool = AtomicBool::new(false);
static ACTIVE_HANDLES: AtomicUsize = AtomicUsize::new(0);
static TMP_SEQ: AtomicU32 = AtomicU32::new(1);

static ORIG_CREATE_FILE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_FILE_2: AtomicUsize = AtomicUsize::new(0);
static ORIG_CLOSE_HANDLE: AtomicUsize = AtomicUsize::new(0);

struct AtomicCommit {
    tmp_wide: Vec<u16>,
    target_wide: Vec<u16>,
    existed_before: bool,
}

struct GuardedHandle {
    handle: usize,
    mutex: usize,
    posix_lock_file: usize,
    posix_lock_offset: u32,
    commit: Option<AtomicCommit>,
}

static OPEN_GUARDED: Mutex<Vec<GuardedHandle>> = Mutex::new(Vec::new());

thread_local! {
    static IN_GUARD: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;
impl ReentrancyGuard {
    fn enter() -> Option<Self> {
        IN_GUARD.with(|flag| {
            if flag.get() {
                None
            } else {
                flag.set(true);
                Some(Self)
            }
        })
    }
}
impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        IN_GUARD.with(|flag| flag.set(false));
    }
}

fn proc_salt() -> u64 {
    *PROC_TMP_SALT.get_or_init(|| {
        let mut b = [0u8; 8];
        if fill_os_random(&mut b).is_ok() {
            u64::from_le_bytes(b)
        } else {
            0x9E37_79B9_7F4A_7C15 ^ u64::from(std::process::id())
        }
    })
}

fn push_root_alias(norm: String) {
    let trimmed = norm.trim_end_matches('\\').to_string();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut list) = HOOK_ROOTS.write()
        && !list.iter().any(|r| r.norm == trimmed)
    {
        list.push(HookRoot::new(trimmed));
    }
}

/// Resolve the OS/Wine canonical DOS drive path (e.g. `S:\...` or `V:\...` for a `Z:\home\...`
/// path under Proton) via `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)` + `GetFinalPathNameByHandleW`.
unsafe fn canonical_dos_dir(dir: &Path) -> Option<String> {
    unsafe {
        ensure_originals_resolved();
        let orig_w = ORIG_CREATE_FILE_W.load(Ordering::Relaxed);
        if orig_w == 0 {
            return None;
        }
        let create_w: FnCreateFileW = std::mem::transmute(orig_w);
        let wide = to_wide_nul(&dir.to_string_lossy());
        let h = create_w(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let n = GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) as usize;
        raw_close(h);
        if n > 0 && n < buf.len() {
            let s = String::from_utf16_lossy(&buf[..n]);
            let norm = normalize_win_path(&s);
            (!norm.is_empty()).then_some(norm)
        } else {
            None
        }
    }
}

/// Activate the atomic config guard for all config files under `hook_dir`, registering both
/// the raw `LaunchSpec` path (`Z:\home\...`) and any Proton/Wine DOS drive alias (`S:\...` / `V:\...`).
pub fn init_root(hook_dir: &Path) {
    let norm = normalize_root_dir(hook_dir);
    if norm.is_empty() {
        return;
    }
    let _ = LOCK_FILE_WIDE.set(to_wide_nul(&hook_dir.join(".crystal-cfg.lock").to_string_lossy()));
    push_root_alias(norm);
    if let Some(canon) = unsafe { canonical_dos_dir(hook_dir) } {
        push_root_alias(canon);
    }
    GUARD_ENABLED.store(true, Ordering::Release);
}

/// Also register the runtime parent directory reported by `GetModuleFileNameW(h_hook)` on
/// loaded `Hook.dll` / `Ashita.dll` so Wine `S:\`/`V:\` module paths always match.
pub unsafe fn register_loaded_hook_module_root(module: *mut c_void) {
    if let Some((full, _)) = unsafe { module_path_and_basename(module) }
        && let Some(parent) = Path::new(&full).parent()
    {
        push_root_alias(normalize_root_dir(parent));
    }
}

/// True when `dll_path` resides strictly inside any registered Windower/Ashita root alias.
pub fn is_under_hook_root(dll_path: &str) -> bool {
    let norm = normalize_win_path(dll_path);
    if norm.is_empty() {
        return false;
    }
    HOOK_ROOTS
        .read()
        .is_ok_and(|roots| roots.iter().any(|r| is_norm_under_root(&r.norm, &norm)))
}

unsafe fn ensure_originals_resolved() {
    unsafe {
        resolve_originals(
            c"KERNELBASE.dll",
            c"KERNEL32.dll",
            &[
                (c"CreateFileA", &ORIG_CREATE_FILE_A),
                (c"CreateFileW", &ORIG_CREATE_FILE_W),
                (c"CreateFile2", &ORIG_CREATE_FILE_2),
                (c"CloseHandle", &ORIG_CLOSE_HANDLE),
            ],
        );
    }
}

/// Patch file I/O IAT slots in one target module (`Hook.dll`, `LuaCore.dll`, `Ashita.dll`,
/// plugins under `<hook_root>`, or `ucrtbase.dll` / `msvcr*.dll`).
pub unsafe fn install_in_module(module: *mut c_void) {
    unsafe {
        ensure_originals_resolved();
        let hooks: &[(&str, &str, *const c_void, &AtomicUsize)] = &[
            ("KERNEL32.dll", "CreateFileA", hook_create_file_a as *const c_void, &ORIG_CREATE_FILE_A),
            ("KERNEL32.dll", "CreateFileW", hook_create_file_w as *const c_void, &ORIG_CREATE_FILE_W),
            ("KERNEL32.dll", "CreateFile2", hook_create_file_2 as *const c_void, &ORIG_CREATE_FILE_2),
            ("KERNEL32.dll", "CloseHandle", hook_close_handle as *const c_void, &ORIG_CLOSE_HANDLE),
            ("api-ms-win-core-file-l1-1-0.dll", "CreateFileA", hook_create_file_a as *const c_void, &ORIG_CREATE_FILE_A),
            ("api-ms-win-core-file-l1-1-0.dll", "CreateFileW", hook_create_file_w as *const c_void, &ORIG_CREATE_FILE_W),
            ("api-ms-win-core-file-l1-1-0.dll", "CreateFile2", hook_create_file_2 as *const c_void, &ORIG_CREATE_FILE_2),
            ("api-ms-win-core-file-l1-2-0.dll", "CreateFile2", hook_create_file_2 as *const c_void, &ORIG_CREATE_FILE_2),
            ("api-ms-win-core-handle-l1-1-0.dll", "CloseHandle", hook_close_handle as *const c_void, &ORIG_CLOSE_HANDLE),
        ];
        for &(dll, name, hook_fn, slot) in hooks {
            if let Some(orig) = patch_iat_in_module(module, dll, name, hook_fn) {
                store_orig_once(slot, orig);
            }
        }
    }
}

/// Patch file I/O IAT slots ONLY in Windower/Ashita hook modules and CRT runtimes
/// (`ucrtbase.dll` / `msvcr*.dll`), strictly excluding OS kernel DLLs to prevent recursion.
pub unsafe fn install_hook_modules() {
    unsafe {
        ensure_originals_resolved();
        let self_mod = GetModuleHandleA(std::ptr::null());
        for module in loaded_modules() {
            if module.is_null() || module == self_mod {
                continue;
            }
            let Some((full_path, base_name)) = module_path_and_basename(module) else {
                continue;
            };
            if is_under_hook_root(&full_path) || is_hookable_crt_basename(&base_name) {
                install_in_module(module);
            }
        }
    }
}

unsafe fn query_file_size(wide_path: &[u16]) -> Option<u64> {
    unsafe {
        let mut data: WIN32_FILE_ATTRIBUTE_DATA = std::mem::zeroed();
        if GetFileAttributesExW(
            wide_path.as_ptr(),
            GetFileExInfoStandard,
            &mut data as *mut _ as *mut c_void,
        ) == 0
        {
            return None;
        }
        Some((u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow))
    }
}

unsafe fn raw_close(h: HANDLE) {
    let orig = ORIG_CLOSE_HANDLE.load(Ordering::Relaxed);
    if orig != 0 && !h.is_null() && h != INVALID_HANDLE_VALUE {
        unsafe {
            let f: FnCloseHandle = std::mem::transmute(orig);
            let _ = f(h);
        }
    }
}

/// Resolve a CWD-relative path (`addons\...`, `config\...`) against `GetCurrentDirectoryW()`
/// when `raw_path` has no drive or root prefix.
unsafe fn expand_if_relative(raw_path: &str) -> String {
    let trimmed = raw_path.trim();
    let bytes = trimmed.as_bytes();
    let is_abs = trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    if is_abs {
        return trimmed.to_string();
    }
    unsafe {
        let mut cwd_buf = [0u16; 1024];
        let n = GetCurrentDirectoryW(cwd_buf.len() as u32, cwd_buf.as_mut_ptr()) as usize;
        if n > 0 && n < cwd_buf.len() {
            let cwd = String::from_utf16_lossy(&cwd_buf[..n]);
            format!("{}\\{trimmed}", cwd.trim_end_matches(['\\', '/']))
        } else {
            trimmed.to_string()
        }
    }
}

/// Acquire a bounded 500ms POSIX-backed `LockFileEx` byte-range lock on `<hook_root>\.crystal-cfg.lock`
/// under Wine/Proton so even separate Pressure Vessel containers serialize shared config I/O.
unsafe fn acquire_wine_posix_lock(create_w: FnCreateFileW, hash: u64) -> (usize, u32) {
    let lock_offset = (hash & 0x7FFF_FFFF) as u32;
    if !is_running_under_wine() {
        return (0, lock_offset);
    }
    let Some(lock_wide) = LOCK_FILE_WIDE.get() else {
        return (0, lock_offset);
    };
    unsafe {
        let h = create_w(
            lock_wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            4, // OPEN_ALWAYS
            0x80,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return (0, lock_offset);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            let mut ov: RawOverlapped = std::mem::zeroed();
            ov.offset = lock_offset;
            if LockFileEx(
                h,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            ) != 0
            {
                return (h as usize, lock_offset);
            }
            if Instant::now() >= deadline {
                raw_close(h);
                return (0, lock_offset);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

unsafe fn release_guard_locks(posix_lock: usize, lock_offset: u32, mutex: HANDLE) {
    unsafe {
        if posix_lock != 0 {
            let h = posix_lock as HANDLE;
            let mut ov: RawOverlapped = std::mem::zeroed();
            ov.offset = lock_offset;
            let _ = UnlockFileEx(h, 0, 1, 0, &mut ov);
            raw_close(h);
        }
        if !mutex.is_null() {
            ReleaseMutex(mutex);
            raw_close(mutex);
        }
    }
}

/// Core guarded open shared by `CreateFileA`, `CreateFileW`, and `CreateFile2`, carefully
/// preserving the Win32 `GetLastError()` status returned to callers.
unsafe fn open_guarded(
    raw_path: &str,
    desired_access: u32,
    share_mode: u32,
    security_attrs: *const c_void,
    creation_disposition: u32,
    flags_and_attrs: u32,
    template_file: HANDLE,
) -> Option<HANDLE> {
    let orig_w = ORIG_CREATE_FILE_W.load(Ordering::Relaxed);
    if orig_w == 0 {
        return None;
    }
    let _reentry = ReentrancyGuard::enter()?;

    unsafe {
        let saved_err = GetLastError();
        let expanded = expand_if_relative(raw_path);
        let canonical_opt = HOOK_ROOTS.read().ok().and_then(|roots| {
            let norms: Vec<&str> = roots.iter().map(|r| r.norm.as_str()).collect();
            is_guarded_config_path_multi(&norms, &expanded)
        });
        let Some(canonical) = canonical_opt else {
            SetLastError(saved_err);
            return None;
        };

        let create_w: FnCreateFileW = std::mem::transmute(orig_w);

        let owner_sec = OwnerOnlySecurity::current_user();
        let sec_ptr = owner_sec
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr() as *const _);
        let mtx_wide = to_wide_nul(&mutex_name_for_key(&canonical));
        let mut mutex = CreateMutexW(sec_ptr, 0, mtx_wide.as_ptr());
        if !mutex.is_null() {
            let wait_rc = WaitForSingleObject(mutex, 500);
            if wait_rc != WAIT_OBJECT_0 && wait_rc != WAIT_ABANDONED {
                raw_close(mutex);
                mutex = std::ptr::null_mut();
            }
        }
        let (posix_lock, posix_lock_offset) =
            acquire_wine_posix_lock(create_w, fnv1a_64(canonical.as_bytes()));

        let target_clean = clean_os_path(&expanded);
        let target_wide = to_wide_nul(&target_clean);
        let existed_before = query_file_size(&target_wide).is_some();
        let permissive_share = share_mode | FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

        let is_truncating_write = (desired_access & (GENERIC_WRITE | FILE_WRITE_DATA_BIT)) != 0
            && matches!(creation_disposition, CREATE_ALWAYS | TRUNCATE_EXISTING);

        let mut staged = None;
        if is_truncating_write && !(creation_disposition == TRUNCATE_EXISTING && !existed_before) {
            let (salt, pid) = (proc_salt(), std::process::id());
            for retry in 0..3u32 {
                let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let nonce = salt.rotate_left(retry * 13) ^ u64::from(seq);
                let tmp_wide =
                    to_wide_nul(&format!("{target_clean}.crystal.{pid}.{nonce:016x}.{seq}.tmp"));
                let h_tmp = create_w(
                    tmp_wide.as_ptr(),
                    desired_access,
                    FILE_SHARE_READ,
                    security_attrs,
                    CREATE_NEW,
                    flags_and_attrs,
                    template_file,
                );
                if h_tmp != INVALID_HANDLE_VALUE {
                    let err = if creation_disposition == CREATE_ALWAYS && existed_before {
                        183
                    } else {
                        0
                    };
                    staged = Some((
                        h_tmp,
                        Some(AtomicCommit {
                            tmp_wide,
                            target_wide: target_wide.clone(),
                            existed_before,
                        }),
                        err,
                    ));
                    break;
                }
                if GetLastError() != ERROR_FILE_EXISTS {
                    break;
                }
            }
        }
        let (handle, commit, op_last_err) = staged.unwrap_or_else(|| {
            let h = create_w(
                target_wide.as_ptr(),
                desired_access,
                permissive_share,
                security_attrs,
                creation_disposition,
                flags_and_attrs,
                template_file,
            );
            (h, None, GetLastError())
        });

        if handle == INVALID_HANDLE_VALUE {
            release_guard_locks(posix_lock, posix_lock_offset, mutex);
            SetLastError(op_last_err);
            return Some(INVALID_HANDLE_VALUE);
        }

        if let Ok(mut list) = OPEN_GUARDED.lock() {
            list.push(GuardedHandle {
                handle: handle as usize,
                mutex: mutex as usize,
                posix_lock_file: posix_lock,
                posix_lock_offset,
                commit,
            });
            ACTIVE_HANDLES.fetch_add(1, Ordering::Release);
        } else {
            release_guard_locks(posix_lock, posix_lock_offset, mutex);
        }

        SetLastError(op_last_err);
        Some(handle)
    }
}

unsafe fn any_root_fast_matches_ansi(file_name: *const u8) -> bool {
    if unsafe { raw_ptr_matches_relative_guarded(file_name) } {
        return true;
    }
    HOOK_ROOTS.read().is_ok_and(|roots| {
        roots.iter().any(|r| match r.ascii.as_deref() {
            Some(ascii_root) => unsafe { fast_matches_guarded_ansi(ascii_root, file_name) },
            None => true,
        })
    })
}

unsafe fn any_root_fast_matches_wide(file_name: *const u16) -> bool {
    if unsafe { raw_ptr_matches_relative_guarded(file_name) } {
        return true;
    }
    HOOK_ROOTS.read().is_ok_and(|roots| {
        roots
            .iter()
            .any(|r| unsafe { fast_matches_guarded_wide(&r.wide, file_name) })
    })
}

macro_rules! create_file_hook {
    ($fn_name:ident, $char_ty:ty, $fn_ty:ty, $orig:ident, $decode:expr) => {
        unsafe extern "system" fn $fn_name(
            file_name: *const $char_ty,
            desired_access: u32,
            share_mode: u32,
            security_attrs: *const c_void,
            creation_disposition: u32,
            flags_and_attrs: u32,
            template_file: HANDLE,
        ) -> HANDLE {
            unsafe {
                if GUARD_ENABLED.load(Ordering::Acquire) && !file_name.is_null() {
                    let entry_err = GetLastError();
                    let decode_fn: unsafe fn(*const $char_ty) -> Option<String> = $decode;
                    if let Some(raw) = decode_fn(file_name)
                        && let Some(h) = open_guarded(
                            &raw,
                            desired_access,
                            share_mode,
                            security_attrs,
                            creation_disposition,
                            flags_and_attrs,
                            template_file,
                        )
                    {
                        return h;
                    }
                    SetLastError(entry_err);
                }
                let orig = $orig.load(Ordering::Relaxed);
                if orig == 0 {
                    return INVALID_HANDLE_VALUE;
                }
                let f: $fn_ty = std::mem::transmute(orig);
                f(
                    file_name,
                    desired_access,
                    share_mode,
                    security_attrs,
                    creation_disposition,
                    flags_and_attrs,
                    template_file,
                )
            }
        }
    };
}

unsafe fn decode_guarded_ansi(p: *const u8) -> Option<String> {
    unsafe { any_root_fast_matches_ansi(p).then(|| ansi_ptr_to_string_bounded(p, 32_768)) }
}

unsafe fn decode_guarded_wide(p: *const u16) -> Option<String> {
    unsafe { any_root_fast_matches_wide(p).then(|| wide_ptr_to_string(p)).flatten() }
}

create_file_hook!(
    hook_create_file_a,
    u8,
    FnCreateFileA,
    ORIG_CREATE_FILE_A,
    decode_guarded_ansi
);
create_file_hook!(
    hook_create_file_w,
    u16,
    FnCreateFileW,
    ORIG_CREATE_FILE_W,
    decode_guarded_wide
);

unsafe extern "system" fn hook_create_file_2(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    extended_params: *mut c_void,
) -> HANDLE {
    unsafe {
        if GUARD_ENABLED.load(Ordering::Acquire) && !file_name.is_null() {
            let entry_err = GetLastError();
            if any_root_fast_matches_wide(file_name)
                && let Some(raw) = wide_ptr_to_string(file_name)
            {
                let (security_attrs, flags_and_attrs, template_file) = (!extended_params.is_null())
                    .then(|| &*(extended_params as *const CREATEFILE2_EXTENDED_PARAMETERS))
                    .filter(|ep| {
                        (ep.dwSize as usize)
                            >= std::mem::size_of::<CREATEFILE2_EXTENDED_PARAMETERS>()
                    })
                    .map(|ep| {
                        let c = ep.dwFileAttributes | ep.dwFileFlags | ep.dwSecurityQosFlags;
                        (
                            ep.lpSecurityAttributes as *const c_void,
                            if c == 0 { 0x80 } else { c },
                            ep.hTemplateFile,
                        )
                    })
                    .unwrap_or((std::ptr::null(), 0x80, std::ptr::null_mut()));
                if let Some(h) = open_guarded(
                    &raw,
                    desired_access,
                    share_mode,
                    security_attrs,
                    creation_disposition,
                    flags_and_attrs,
                    template_file,
                ) {
                    return h;
                }
            }
            SetLastError(entry_err);
        }
        let orig = ORIG_CREATE_FILE_2.load(Ordering::Relaxed);
        if orig == 0 {
            return INVALID_HANDLE_VALUE;
        }
        let f: FnCreateFile2 = std::mem::transmute(orig);
        f(
            file_name,
            desired_access,
            share_mode,
            creation_disposition,
            extended_params,
        )
    }
}

unsafe extern "system" fn hook_close_handle(handle: HANDLE) -> BOOL {
    let orig = ORIG_CLOSE_HANDLE.load(Ordering::Relaxed);
    if orig == 0 {
        return 0;
    }
    unsafe {
        let f: FnCloseHandle = std::mem::transmute(orig);

        if ACTIVE_HANDLES.load(Ordering::Acquire) == 0
            || handle.is_null()
            || handle == INVALID_HANDLE_VALUE
        {
            return f(handle);
        }

        let saved_err = GetLastError();
        let entry = OPEN_GUARDED.lock().ok().and_then(|mut list| {
            let pos = list.iter().position(|e| e.handle == handle as usize)?;
            Some(list.swap_remove(pos))
        });

        let Some(entry) = entry else {
            SetLastError(saved_err);
            return f(handle);
        };
        ACTIVE_HANDLES.fetch_sub(1, Ordering::Release);

        let closed_ok = f(handle);
        let close_err = GetLastError();
        let mut commit_failed_err: Option<u32> = None;

        let _reentry = ReentrancyGuard::enter();
        if let Some(commit) = entry.commit {
            let tmp_len = query_file_size(&commit.tmp_wide).unwrap_or(0);
            let target_len =
                query_file_size(&commit.target_wide).or(commit.existed_before.then_some(1));

            if should_commit_temp(tmp_len, target_len) {
                let mut swapped = false;
                let mut last_swap_err = 0u32;
                for attempt in 0..=COMMIT_RETRY_DELAYS_MS.len() {
                    if MoveFileExW(
                        commit.tmp_wide.as_ptr(),
                        commit.target_wide.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING,
                    ) != 0
                    {
                        swapped = true;
                        break;
                    }
                    last_swap_err = GetLastError();
                    if let Some(&delay_ms) = COMMIT_RETRY_DELAYS_MS.get(attempt) {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                }
                if !swapped {
                    // Fallback when an external AV/editor holds target without `FILE_SHARE_DELETE`:
                    // copy over target in-place, or preserve `.tmp` and report error rather than
                    // silently deleting saved config data.
                    if CopyFileW(commit.tmp_wide.as_ptr(), commit.target_wide.as_ptr(), 0) != 0 {
                        let _ = DeleteFileW(commit.tmp_wide.as_ptr());
                    } else {
                        let copy_err = GetLastError();
                        commit_failed_err = Some(if copy_err != 0 {
                            copy_err
                        } else if last_swap_err != 0 {
                            last_swap_err
                        } else {
                            32 // ERROR_SHARING_VIOLATION
                        });
                    }
                }
            } else {
                let _ = DeleteFileW(commit.tmp_wide.as_ptr());
            }
        }

        release_guard_locks(
            entry.posix_lock_file,
            entry.posix_lock_offset,
            entry.mutex as HANDLE,
        );

        if let Some(err) = commit_failed_err {
            SetLastError(err);
            0
        } else {
            SetLastError(close_err);
            closed_ok
        }
    }
}
