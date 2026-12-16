//! Optional Windows System32 native accelerators for `FXPK` archive decompression & hashing:
//! - `cabinet.dll` Compression API (`COMPRESS_ALGORITHM_LZMS = 5`) for ~10x faster LZMS decoding
//! - `bcrypt.dll` CNG `SHA256` (hardware SHA-NI) for ~1.5 GB/s archive integrity verification
//!
//! Loaded strictly via `LOAD_LIBRARY_SEARCH_SYSTEM32` (immune to DLL hijacking) with transparent
//! fallback to the pure-Rust `lzms.rs` decoder and `crystal_ipc::Sha256` on non-Windows targets
//! or older runtimes.

use super::lzms::{decompress_ms_lzms_buffer, LzmsScratch};
use super::InstallerError;
use crystal_ipc::Sha256;

/// Reusable per-worker `FXPK` `lzms-block` decompressor.
pub(super) struct FxpkLzmsDecoder {
    #[cfg(target_os = "windows")]
    native: Option<win_cabinet::NativeLzms>,
    scratch: Option<LzmsScratch>,
}

impl FxpkLzmsDecoder {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(target_os = "windows")]
            native: win_cabinet::NativeLzms::new(),
            scratch: None,
        }
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(super) fn is_native(&self) -> bool {
        self.native.is_some()
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(super) fn decompress_native_only(
        &mut self,
        comp: &[u8],
        expected_uncomp_size: usize,
    ) -> Option<Vec<u8>> {
        self.native
            .as_mut()
            .and_then(|n| n.decompress(comp, expected_uncomp_size))
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(super) fn compress_native_for_test(src: &[u8]) -> Option<Vec<u8>> {
        win_cabinet::compress_native_for_test(src)
    }

    pub(super) fn decompress(
        &mut self,
        comp: &[u8],
        expected_uncomp_size: usize,
    ) -> Result<Vec<u8>, InstallerError> {
        #[cfg(target_os = "windows")]
        if let Some(ref mut native) = self.native
            && let Some(out) = native.decompress(comp, expected_uncomp_size)
        {
            return Ok(out);
        }
        let scratch = self.scratch.get_or_insert_with(LzmsScratch::new);
        decompress_ms_lzms_buffer(comp, expected_uncomp_size, scratch)
    }
}

enum ArchiveSha256Inner {
    #[cfg(target_os = "windows")]
    Native(win_bcrypt::NativeSha256),
    Software(Sha256),
}

/// Streaming SHA-256 hasher for large public `FXPK` installer archives.
pub(super) struct ArchiveSha256(ArchiveSha256Inner);

impl ArchiveSha256 {
    pub(super) fn new() -> Self {
        #[cfg(target_os = "windows")]
        if let Some(native) = win_bcrypt::NativeSha256::new() {
            return Self(ArchiveSha256Inner::Native(native));
        }
        Self(ArchiveSha256Inner::Software(Sha256::new()))
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(super) fn is_native(&self) -> bool {
        matches!(self.0, ArchiveSha256Inner::Native(_))
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            #[cfg(target_os = "windows")]
            ArchiveSha256Inner::Native(h) => h.update(data),
            ArchiveSha256Inner::Software(h) => h.update(data),
        }
    }

    pub(super) fn finalize_hex(self) -> String {
        match self.0 {
            #[cfg(target_os = "windows")]
            ArchiveSha256Inner::Native(h) => h.finalize_hex(),
            ArchiveSha256Inner::Software(h) => h.finalize_hex(),
        }
    }
}

#[cfg(target_os = "windows")]
macro_rules! load_sys32_sym {
    ($hmod:expr, $name:expr, $ty:ty) => {{
        let Some(p) =
            (unsafe { windows_sys::Win32::System::LibraryLoader::GetProcAddress($hmod, $name.as_ptr().cast()) })
        else {
            unsafe { windows_sys::Win32::Foundation::FreeLibrary($hmod) };
            return None;
        };
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
    }};
}

#[cfg(target_os = "windows")]
mod win_cabinet {
    use crate::util::wide_nul;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const COMPRESS_ALGORITHM_LZMS: u32 = 5;

    type FnCreateDecompressor = unsafe extern "system" fn(u32, *const c_void, *mut *mut c_void) -> i32;
    type FnDecompress = unsafe extern "system" fn(
        *mut c_void,
        *const u8,
        usize,
        *mut u8,
        usize,
        *mut usize,
    ) -> i32;
    type FnCloseDecompressor = unsafe extern "system" fn(*mut c_void) -> i32;

    struct CabinetApi {
        create: FnCreateDecompressor,
        decompress: FnDecompress,
        close: FnCloseDecompressor,
    }

    fn load_api() -> Option<&'static CabinetApi> {
        static API: OnceLock<Option<CabinetApi>> = OnceLock::new();
        API.get_or_init(|| {
            let dll = wide_nul("cabinet.dll");
            let hmod: HMODULE = unsafe {
                LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if hmod.is_null() {
                return None;
            }
            Some(CabinetApi {
                create: load_sys32_sym!(hmod, c"CreateDecompressor", FnCreateDecompressor),
                decompress: load_sys32_sym!(hmod, c"Decompress", FnDecompress),
                close: load_sys32_sym!(hmod, c"CloseDecompressor", FnCloseDecompressor),
            })
        })
        .as_ref()
    }

    pub(super) struct NativeLzms {
        api: &'static CabinetApi,
        handle: *mut c_void,
    }

    // Each FXPK worker thread creates and owns its own independent decompressor handle.
    unsafe impl Send for NativeLzms {}

    impl NativeLzms {
        pub(super) fn new() -> Option<Self> {
            let api = load_api()?;
            let mut handle: *mut c_void = ptr::null_mut();
            let ok = unsafe { (api.create)(COMPRESS_ALGORITHM_LZMS, ptr::null(), &mut handle) };
            if ok == 0 || handle.is_null() {
                return None;
            }
            Some(Self { api, handle })
        }

        pub(super) fn decompress(&mut self, comp: &[u8], expected_uncomp_size: usize) -> Option<Vec<u8>> {
            if comp.is_empty() || expected_uncomp_size == 0 {
                return None;
            }
            let mut out = vec![0u8; expected_uncomp_size];
            let mut actual: usize = 0;
            let ok = unsafe {
                (self.api.decompress)(
                    self.handle,
                    comp.as_ptr(),
                    comp.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut actual,
                )
            };
            if ok != 0 && actual == expected_uncomp_size {
                Some(out)
            } else {
                None
            }
        }
    }

    impl Drop for NativeLzms {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    (self.api.close)(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn compress_native_for_test(src: &[u8]) -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        type FnCreateCompressor =
            unsafe extern "system" fn(u32, *const c_void, *mut *mut c_void) -> i32;
        type FnCompress = unsafe extern "system" fn(
            *mut c_void,
            *const u8,
            usize,
            *mut u8,
            usize,
            *mut usize,
        ) -> i32;
        type FnCloseCompressor = unsafe extern "system" fn(*mut c_void) -> i32;

        let dll = wide_nul("cabinet.dll");
        let hmod: HMODULE = unsafe {
            LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if hmod.is_null() {
            return None;
        }
        let create = load_sys32_sym!(hmod, c"CreateCompressor", FnCreateCompressor);
        let compress = load_sys32_sym!(hmod, c"Compress", FnCompress);
        let close = load_sys32_sym!(hmod, c"CloseCompressor", FnCloseCompressor);

        let mut h: *mut c_void = ptr::null_mut();
        let ok_c = unsafe { create(COMPRESS_ALGORITHM_LZMS, ptr::null(), &mut h) };
        if ok_c == 0 || h.is_null() {
            unsafe { FreeLibrary(hmod) };
            return None;
        }
        let mut needed: usize = 0;
        let _ = unsafe { compress(h, src.as_ptr(), src.len(), ptr::null_mut(), 0, &mut needed) };
        let mut out = vec![0u8; needed.max(src.len() + 256)];
        let mut actual: usize = 0;
        let ok = unsafe {
            compress(
                h,
                src.as_ptr(),
                src.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut actual,
            )
        };
        unsafe {
            close(h);
            FreeLibrary(hmod);
        }
        if ok != 0 && actual > 0 {
            out.truncate(actual);
            Some(out)
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
mod win_bcrypt {
    use crate::util::{hex_lower, wide_nul};
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const SHA256_ALG_UTF16: [u16; 7] = [
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];

    type FnOpenAlg =
        unsafe extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32;
    type FnCloseAlg = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    type FnCreateHash = unsafe extern "system" fn(
        *mut c_void,
        *mut *mut c_void,
        *mut u8,
        u32,
        *const u8,
        u32,
        u32,
    ) -> i32;
    type FnHashData = unsafe extern "system" fn(*mut c_void, *const u8, u32, u32) -> i32;
    type FnFinishHash = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
    type FnDestroyHash = unsafe extern "system" fn(*mut c_void) -> i32;

    struct BcryptApi {
        open_alg: FnOpenAlg,
        close_alg: FnCloseAlg,
        create_hash: FnCreateHash,
        hash_data: FnHashData,
        finish_hash: FnFinishHash,
        destroy_hash: FnDestroyHash,
    }

    fn load_api() -> Option<&'static BcryptApi> {
        static API: OnceLock<Option<BcryptApi>> = OnceLock::new();
        API.get_or_init(|| {
            let dll = wide_nul("bcrypt.dll");
            let hmod: HMODULE = unsafe {
                LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if hmod.is_null() {
                return None;
            }
            Some(BcryptApi {
                open_alg: load_sys32_sym!(hmod, c"BCryptOpenAlgorithmProvider", FnOpenAlg),
                close_alg: load_sys32_sym!(hmod, c"BCryptCloseAlgorithmProvider", FnCloseAlg),
                create_hash: load_sys32_sym!(hmod, c"BCryptCreateHash", FnCreateHash),
                hash_data: load_sys32_sym!(hmod, c"BCryptHashData", FnHashData),
                finish_hash: load_sys32_sym!(hmod, c"BCryptFinishHash", FnFinishHash),
                destroy_hash: load_sys32_sym!(hmod, c"BCryptDestroyHash", FnDestroyHash),
            })
        })
        .as_ref()
    }

    pub(super) struct NativeSha256 {
        api: &'static BcryptApi,
        alg: *mut c_void,
        hash: *mut c_void,
        failed: bool,
    }

    unsafe impl Send for NativeSha256 {}

    impl NativeSha256 {
        pub(super) fn new() -> Option<Self> {
            let api = load_api()?;
            let mut alg: *mut c_void = ptr::null_mut();
            let st_alg = unsafe {
                (api.open_alg)(&mut alg, SHA256_ALG_UTF16.as_ptr(), ptr::null(), 0)
            };
            if st_alg < 0 || alg.is_null() {
                return None;
            }
            let mut hash: *mut c_void = ptr::null_mut();
            let st_hash = unsafe {
                (api.create_hash)(alg, &mut hash, ptr::null_mut(), 0, ptr::null(), 0, 0)
            };
            if st_hash < 0 || hash.is_null() {
                unsafe { (api.close_alg)(alg, 0) };
                return None;
            }
            Some(Self {
                api,
                alg,
                hash,
                failed: false,
            })
        }

        pub(super) fn update(&mut self, mut data: &[u8]) {
            if self.failed {
                return;
            }
            while !data.is_empty() {
                let take = data.len().min(u32::MAX as usize);
                let st = unsafe { (self.api.hash_data)(self.hash, data.as_ptr(), take as u32, 0) };
                if st < 0 {
                    self.failed = true;
                    return;
                }
                data = &data[take..];
            }
        }

        pub(super) fn finalize_hex(self) -> String {
            if self.failed {
                return String::new();
            }
            let mut out = [0u8; 32];
            let st = unsafe { (self.api.finish_hash)(self.hash, out.as_mut_ptr(), 32, 0) };
            if st < 0 {
                return String::new();
            }
            hex_lower(&out)
        }
    }

    impl Drop for NativeSha256 {
        fn drop(&mut self) {
            if !self.hash.is_null() {
                unsafe { (self.api.destroy_hash)(self.hash) };
                self.hash = ptr::null_mut();
            }
            if !self.alg.is_null() {
                unsafe { (self.api.close_alg)(self.alg, 0) };
                self.alg = ptr::null_mut();
            }
        }
    }
}
