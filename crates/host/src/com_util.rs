//! Shared COM GUID definitions, RAII apartment/pointer guards, vtable call macros, and
//! in-process `DllGetClassObject` instantiation helpers.

/// Raw 16-byte COM GUID matching Windows binary layout (`Data1`, `Data2`, `Data3`, `Data4`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

    #[cfg(windows)]
    #[inline]
    pub const fn as_sys_ptr(&self) -> *const windows_sys::core::GUID {
        (self as *const Self).cast()
    }
}

#[cfg(all(windows, target_arch = "x86"))]
pub const IID_IUNKNOWN: ComGuid =
    ComGuid::new(0x0000_0000, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);

/// `{00000001-0000-0000-C000-000000000046}` — standard COM `IClassFactory`.
#[cfg(all(windows, target_arch = "x86"))]
pub const IID_ICLASS_FACTORY: ComGuid =
    ComGuid::new(0x0000_0001, 0x0000, 0x0000, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);

/// `CLSID_MMDeviceEnumerator` `{BCDE0395-E52F-467C-8E3D-C4579291692E}`.
#[cfg(windows)]
pub const CLSID_MM_DEVICE_ENUMERATOR: ComGuid =
    ComGuid::new(0xBCDE_0395, 0xE52F, 0x467C, [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E]);

/// `IID_IMMDeviceEnumerator` `{A95664D2-9614-4F35-A746-DE8DB63617E6}`.
#[cfg(windows)]
pub const IID_IMM_DEVICE_ENUMERATOR: ComGuid =
    ComGuid::new(0xA956_64D2, 0x9614, 0x4F35, [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6]);

/// Invoke a `stdcall` COM vtable slot on a raw interface pointer without boilerplate transmutes.
///
/// Syntax:
/// - `com_call!(obj, slot, () -> ret_ty)`
/// - `com_call!(obj, slot, (arg1 => ty1, arg2 => ty2) -> ret_ty)`
#[cfg(windows)]
macro_rules! com_call {
    ($obj:expr, $slot:expr, () -> $ret:ty) => {{
        let __obj: *mut ::core::ffi::c_void = $obj;
        let __vtbl = *(__obj as *const *const usize);
        let __f: unsafe extern "system" fn(*mut ::core::ffi::c_void) -> $ret =
            ::core::mem::transmute(*__vtbl.add($slot));
        __f(__obj)
    }};
    ($obj:expr, $slot:expr, ($($arg:expr => $ty:ty),+ $(,)?) -> $ret:ty) => {{
        let __obj: *mut ::core::ffi::c_void = $obj;
        let __vtbl = *(__obj as *const *const usize);
        let __f: unsafe extern "system" fn(*mut ::core::ffi::c_void, $($ty),+) -> $ret =
            ::core::mem::transmute(*__vtbl.add($slot));
        __f(__obj, $($arg),+)
    }};
}

#[cfg(windows)]
pub(crate) use com_call;

#[cfg(windows)]
pub mod win {
    use super::ComGuid;
    use std::ffi::c_void;
    #[cfg(target_arch = "x86")]
    use windows_sys::Win32::System::Com::CoInitialize;
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

    /// RAII COM initializer pairing `CoUninitialize()` strictly when initialization succeeded.
    pub struct ComInitGuard {
        needs_uninit: bool,
    }

    impl ComInitGuard {
        /// Initialize MTA, tolerating `RPC_E_CHANGED_MODE` (caller thread is already STA) without
        /// leaking or unbalancing COM refcounts.
        pub unsafe fn init_mta() -> Result<Self, i32> {
            let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
            match hr {
                0 | 1 => Ok(Self { needs_uninit: true }),
                x if x == RPC_E_CHANGED_MODE => Ok(Self { needs_uninit: false }),
                err => Err(err),
            }
        }

        /// Initialize STA (`CoInitialize(NULL)`), returning `Err(hr)` if `< 0`.
        #[cfg(target_arch = "x86")]
        pub unsafe fn init_sta() -> Result<Self, i32> {
            let hr = unsafe { CoInitialize(std::ptr::null()) };
            if hr < 0 {
                Err(hr)
            } else {
                Ok(Self { needs_uninit: true })
            }
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.needs_uninit {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// Statically linked `CoCreateInstance` wrapper returning `Some(ptr)` on `SUCCEEDED(hr)`.
    pub unsafe fn co_create_instance(clsid: &ComGuid, iid: &ComGuid) -> Option<*mut c_void> {
        let mut out: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            CoCreateInstance(
                clsid.as_sys_ptr(),
                std::ptr::null_mut(),
                CLSCTX_ALL,
                iid.as_sys_ptr(),
                &mut out,
            )
        };
        (hr >= 0 && !out.is_null()).then_some(out)
    }

    #[inline]
    pub unsafe fn com_release(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe {
                let _ = com_call!(ptr, 2, () -> u32);
            }
        }
    }

    #[inline]
    pub unsafe fn com_qi(ptr: *mut c_void, riid: *const ComGuid, ppv: *mut *mut c_void) -> i32 {
        unsafe { com_call!(ptr, 0, (riid => *const ComGuid, ppv => *mut *mut c_void) -> i32) }
    }

    #[cfg(target_arch = "x86")]
    #[inline]
    pub unsafe fn com_add_ref(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe {
                let _ = com_call!(ptr, 1, () -> u32);
            }
        }
    }

    /// RAII COM reference acquired via `AddRef` so concurrent hotplug swaps cannot release a
    /// COM interface while another thread invokes vtable methods through it.
    #[cfg(target_arch = "x86")]
    pub struct OwnedComPtr(*mut c_void);

    #[cfg(target_arch = "x86")]
    impl OwnedComPtr {
        #[inline]
        pub unsafe fn clone_raw(ptr: *mut c_void) -> Self {
            unsafe {
                com_add_ref(ptr);
            }
            Self(ptr)
        }

        #[inline]
        pub fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    #[cfg(target_arch = "x86")]
    impl Drop for OwnedComPtr {
        fn drop(&mut self) {
            unsafe {
                com_release(self.0);
            }
        }
    }

    #[cfg(target_arch = "x86")]
    #[derive(Debug, Clone, Copy)]
    pub enum ComDllError {
        MissingExport,
        GetClassObject(i32),
        CreateInstance(i32),
    }

    #[cfg(target_arch = "x86")]
    impl ComDllError {
        pub fn describe(self, dll: &str, clsid_label: &str, iface_label: &str) -> String {
            match self {
                Self::MissingExport => format!("{dll} missing DllGetClassObject export"),
                Self::GetClassObject(hr) => {
                    format!("{dll} DllGetClassObject({clsid_label}) failed: 0x{:08X}", hr as u32)
                }
                Self::CreateInstance(hr) => {
                    format!("{dll} CreateInstance({iface_label}) failed: 0x{:08X}", hr as u32)
                }
            }
        }
    }

    /// Instantiate a COM object directly from an in-process DLL's `DllGetClassObject` export
    /// (`DllGetClassObject` -> `IClassFactory::CreateInstance` -> `IClassFactory::Release`).
    #[cfg(target_arch = "x86")]
    pub unsafe fn com_create_from_dll(
        hmod: *mut c_void,
        clsid: &ComGuid,
        punk_outer: *mut c_void,
        iid: &ComGuid,
    ) -> Result<*mut c_void, ComDllError> {
        use super::IID_ICLASS_FACTORY;
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

        type FnDllGetClassObject =
            unsafe extern "system" fn(*const ComGuid, *const ComGuid, *mut *mut c_void) -> i32;

        unsafe {
            let proc = GetProcAddress(hmod, c"DllGetClassObject".as_ptr().cast())
                .ok_or(ComDllError::MissingExport)?;
            let get_obj: FnDllGetClassObject = std::mem::transmute(proc);
            let mut factory: *mut c_void = std::ptr::null_mut();
            let hr = get_obj(clsid, &IID_ICLASS_FACTORY, &mut factory);
            if hr < 0 || factory.is_null() {
                return Err(ComDllError::GetClassObject(hr));
            }
            let mut out: *mut c_void = std::ptr::null_mut();
            let hr_inst = com_call!(
                factory,
                3,
                (punk_outer => *mut c_void, iid as *const ComGuid => *const ComGuid, &mut out => *mut *mut c_void) -> i32
            );
            com_release(factory);
            if hr_inst < 0 || out.is_null() {
                return Err(ComDllError::CreateInstance(hr_inst));
            }
            Ok(out)
        }
    }
}
