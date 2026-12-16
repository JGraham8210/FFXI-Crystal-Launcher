//! Dynamic Win32 Schannel SSPI (`secur32.dll` + `crypt32.dll` via `LOAD_LIBRARY_SEARCH_SYSTEM32`)
//! TLS 1.2+ stream with `SECBUFFER_EXTRA` preservation, TLS 1.3 `SEC_I_RENEGOTIATE` ticket handling,
//! and pre-write X.509 DER SHA-256 TOFU verification.

use super::sni_hostname;
use crate::lsb::LsbError;
use crate::util::{sha256_hex, wide_nul, zeroize_bytes};
use std::ffi::{CStr, c_void};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

const SECPKG_CRED_OUTBOUND: u32 = 0x0000_0002;
const SCHANNEL_CRED_VERSION: u32 = 4;
const SCH_CREDENTIALS_VERSION: u32 = 5;
const SCH_CRED_FLAGS: u32 = 0x0000_0008 | 0x0000_0010; // MANUAL_CRED_VALIDATION | NO_DEFAULT_CREDS
const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
// Disable PCT1 | SSL2 | SSL3 | TLS 1.0 | TLS 1.1 client protocols in v5 SCH_CREDENTIALS,
// leaving Windows Schannel free to negotiate TLS 1.2 and TLS 1.3 (required by modern LSB).
const SP_PROT_DISABLED_PRE_TLS1_2_CLIENT: u32 =
    0x0000_0002 | 0x0000_0008 | 0x0000_0020 | 0x0000_0080 | 0x0000_0200;
// REPLAY_DETECT | SEQUENCE_DETECT | CONFIDENTIALITY | USE_SUPPLIED_CREDS |
// ALLOCATE_MEMORY | EXTENDED_ERROR | STREAM | MANUAL_CRED_VALIDATION
const ISC_REQ_FLAGS: u32 = 0x0000_0004
    | 0x0000_0008
    | 0x0000_0010
    | 0x0000_0080
    | 0x0000_0100
    | 0x0000_4000
    | 0x0000_8000
    | 0x0008_0000;
const SECBUFFER_EMPTY: u32 = 0;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_EXTRA: u32 = 5;
const SECBUFFER_STREAM_TRAILER: u32 = 6;
const SECBUFFER_STREAM_HEADER: u32 = 7;
const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
const SECPKG_ATTR_REMOTE_CERT_CONTEXT: u32 = 0x53;
const SEC_E_OK: i32 = 0;
const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
const SEC_I_RENEGOTIATE: i32 = 0x0009_0321;
const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecHandle {
    dw_lower: usize,
    dw_upper: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecurityInteger {
    low_part: u32,
    high_part: i32,
}

#[repr(C)]
struct TlsParameters {
    c_alpn_ids: u32,
    rgstr_alpn_ids: *mut c_void,
    grbit_disabled_protocols: u32,
    c_disabled_crypto: u32,
    p_disabled_crypto: *mut c_void,
    dw_flags: u32,
}

#[repr(C)]
struct SchCredentials {
    dw_version: u32,
    dw_cred_format: u32,
    c_creds: u32,
    pa_cred: *const *const CertContext,
    h_root_store: *mut c_void,
    c_mappers: u32,
    aph_mappers: *mut *mut c_void,
    dw_session_lifespan: u32,
    dw_flags: u32,
    c_tls_parameters: u32,
    p_tls_parameters: *mut TlsParameters,
}

#[repr(C)]
struct SchannelCred {
    dw_version: u32,
    c_creds: u32,
    pa_cred: *const *const CertContext,
    h_root_store: *mut c_void,
    c_mappers: u32,
    aph_mappers: *mut *mut c_void,
    c_supported_algs: u32,
    palg_supported_algs: *const u32,
    grbit_enabled_protocols: u32,
    dw_minimum_cipher_strength: u32,
    dw_maximum_cipher_strength: u32,
    dw_session_lifespan: u32,
    dw_flags: u32,
    dw_cred_format: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SecBuffer {
    cb_buffer: u32,
    buffer_type: u32,
    pv_buffer: *mut c_void,
}

impl SecBuffer {
    const fn empty() -> Self {
        Self {
            cb_buffer: 0,
            buffer_type: SECBUFFER_EMPTY,
            pv_buffer: null_mut(),
        }
    }
    fn new(buffer_type: u32, ptr: *mut u8, len: usize) -> Self {
        Self {
            cb_buffer: len as u32,
            buffer_type,
            pv_buffer: if len == 0 { null_mut() } else { ptr.cast() },
        }
    }
}

#[repr(C)]
struct SecBufferDesc {
    ul_version: u32,
    c_buffers: u32,
    p_buffers: *mut SecBuffer,
}

impl SecBufferDesc {
    fn over(bufs: &mut [SecBuffer]) -> Self {
        Self {
            ul_version: 0,
            c_buffers: bufs.len() as u32,
            p_buffers: bufs.as_mut_ptr(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecPkgContextStreamSizes {
    cb_header: u32,
    cb_trailer: u32,
    cb_maximum_message: u32,
    c_buffers: u32,
    cb_block_size: u32,
}

#[repr(C)]
struct CertContext {
    dw_cert_encoding_type: u32,
    pb_cert_encoded: *mut u8,
    cb_cert_encoded: u32,
    p_cert_info: *mut c_void,
    h_cert_store: *mut c_void,
}

type AcquireCredsFn = unsafe extern "system" fn(
    *const u16,
    *const u16,
    u32,
    *mut c_void,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut SecHandle,
    *mut SecurityInteger,
) -> i32;
type InitSecCtxFn = unsafe extern "system" fn(
    *mut SecHandle,
    *mut SecHandle,
    *const u16,
    u32,
    u32,
    u32,
    *mut SecBufferDesc,
    u32,
    *mut SecHandle,
    *mut SecBufferDesc,
    *mut u32,
    *mut SecurityInteger,
) -> i32;

struct SchannelApi {
    acquire_creds: AcquireCredsFn,
    free_creds: unsafe extern "system" fn(*mut SecHandle) -> i32,
    init_ctx: InitSecCtxFn,
    delete_ctx: unsafe extern "system" fn(*mut SecHandle) -> i32,
    query_attr: unsafe extern "system" fn(*mut SecHandle, u32, *mut c_void) -> i32,
    free_buf: unsafe extern "system" fn(*mut c_void) -> i32,
    encrypt_msg: unsafe extern "system" fn(*mut SecHandle, u32, *mut SecBufferDesc, u32) -> i32,
    decrypt_msg: unsafe extern "system" fn(*mut SecHandle, *mut SecBufferDesc, u32, *mut u32) -> i32,
    cert_free: unsafe extern "system" fn(*const CertContext) -> i32,
}

unsafe fn proc_addr<T: Copy>(module: *mut c_void, name: &CStr) -> Result<T, String> {
    let p = unsafe { GetProcAddress(module, name.as_ptr().cast()) }
        .ok_or_else(|| format!("missing Win32 symbol '{}'", name.to_string_lossy()))?;
    Ok(unsafe { core::mem::transmute_copy(&p) })
}

impl SchannelApi {
    fn get() -> Result<&'static Self, LsbError> {
        static API: OnceLock<Result<SchannelApi, String>> = OnceLock::new();
        API.get_or_init(Self::load).as_ref().map_err(|e| LsbError::Tls(e.clone()))
    }

    fn load() -> Result<Self, String> {
        unsafe {
            let secur32 = LoadLibraryExW(
                wide_nul("secur32.dll").as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            let crypt32 = LoadLibraryExW(
                wide_nul("crypt32.dll").as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if secur32.is_null() || crypt32.is_null() {
                return Err("LoadLibraryExW(secur32.dll / crypt32.dll) failed".into());
            }
            Ok(Self {
                acquire_creds: proc_addr(secur32, c"AcquireCredentialsHandleW")?,
                free_creds: proc_addr(secur32, c"FreeCredentialsHandle")?,
                init_ctx: proc_addr(secur32, c"InitializeSecurityContextW")?,
                delete_ctx: proc_addr(secur32, c"DeleteSecurityContext")?,
                query_attr: proc_addr(secur32, c"QueryContextAttributesW")?,
                free_buf: proc_addr(secur32, c"FreeContextBuffer")?,
                encrypt_msg: proc_addr(secur32, c"EncryptMessage")?,
                decrypt_msg: proc_addr(secur32, c"DecryptMessage")?,
                cert_free: proc_addr(crypt32, c"CertFreeCertificateContext")?,
            })
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    Ready,
    RenegotiateInit,
    RenegotiateRead,
}

pub(crate) struct PlatformTlsStream {
    api: &'static SchannelApi,
    cred: SecHandle,
    has_cred: bool,
    ctxt: SecHandle,
    has_ctxt: bool,
    phase: HandshakePhase,
    sizes: SecPkgContextStreamSizes,
    target_w: Option<Vec<u16>>,
    tcp: TcpStream,
    enc_in: Vec<u8>,
    dec_out: Vec<u8>,
    dec_pos: usize,
    eof: bool,
}

impl PlatformTlsStream {
    pub(super) fn connect<F>(tcp: TcpStream, host: &str, verify_cert: F) -> Result<Self, LsbError>
    where
        F: FnOnce(&str) -> Result<(), LsbError>,
    {
        let api = SchannelApi::get()?;
        let pkg_w = wide_nul("Microsoft Unified Security Protocol Provider");
        let mut cred = SecHandle::default();
        let mut expiry = SecurityInteger::default();
        let mut tls_params = TlsParameters {
            c_alpn_ids: 0,
            rgstr_alpn_ids: null_mut(),
            grbit_disabled_protocols: SP_PROT_DISABLED_PRE_TLS1_2_CLIENT,
            c_disabled_crypto: 0,
            p_disabled_crypto: null_mut(),
            dw_flags: 0,
        };
        let mut sc_v5 = SchCredentials {
            dw_version: SCH_CREDENTIALS_VERSION,
            dw_cred_format: 0,
            c_creds: 0,
            pa_cred: null(),
            h_root_store: null_mut(),
            c_mappers: 0,
            aph_mappers: null_mut(),
            dw_session_lifespan: 0,
            dw_flags: SCH_CRED_FLAGS,
            c_tls_parameters: 1,
            p_tls_parameters: &raw mut tls_params,
        };
        let mut st = unsafe {
            (api.acquire_creds)(
                null(),
                pkg_w.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                null_mut(),
                (&raw mut sc_v5).cast(),
                null(),
                null_mut(),
                &raw mut cred,
                &raw mut expiry,
            )
        };
        if st != SEC_E_OK {
            // Legacy Windows 10 pre-1903 fallback (TLS 1.2 via v4 SCHANNEL_CRED).
            let mut sc_v4 = SchannelCred {
                dw_version: SCHANNEL_CRED_VERSION,
                c_creds: 0,
                pa_cred: null(),
                h_root_store: null_mut(),
                c_mappers: 0,
                aph_mappers: null_mut(),
                c_supported_algs: 0,
                palg_supported_algs: null(),
                grbit_enabled_protocols: SP_PROT_TLS1_2_CLIENT,
                dw_minimum_cipher_strength: 0,
                dw_maximum_cipher_strength: 0,
                dw_session_lifespan: 0,
                dw_flags: SCH_CRED_FLAGS,
                dw_cred_format: 0,
            };
            st = unsafe {
                (api.acquire_creds)(
                    null(),
                    pkg_w.as_ptr(),
                    SECPKG_CRED_OUTBOUND,
                    null_mut(),
                    (&raw mut sc_v4).cast(),
                    null(),
                    null_mut(),
                    &raw mut cred,
                    &raw mut expiry,
                )
            };
        }
        if st != SEC_E_OK {
            return Err(LsbError::Tls(format!(
                "AcquireCredentialsHandleW failed (0x{:08X})",
                st as u32
            )));
        }

        let mut stream = Self {
            api,
            cred,
            has_cred: true,
            ctxt: SecHandle::default(),
            has_ctxt: false,
            phase: HandshakePhase::Ready,
            sizes: SecPkgContextStreamSizes::default(),
            target_w: sni_hostname(host).map(wide_nul),
            tcp,
            enc_in: Vec::with_capacity(16 * 1024),
            dec_out: Vec::new(),
            dec_pos: 0,
            eof: false,
        };
        stream.drive_handshake().map_err(|e| LsbError::Tls(e.to_string()))?;

        unsafe {
            let mut cert_ptr: *const CertContext = null();
            let q_st = (api.query_attr)(
                &raw mut stream.ctxt,
                SECPKG_ATTR_REMOTE_CERT_CONTEXT,
                (&raw mut cert_ptr).cast(),
            );
            if q_st != SEC_E_OK || cert_ptr.is_null() {
                return Err(LsbError::Tls(format!(
                    "SECPKG_ATTR_REMOTE_CERT_CONTEXT failed (0x{:08X})",
                    q_st as u32
                )));
            }
            let der_res = if (*cert_ptr).pb_cert_encoded.is_null() || (*cert_ptr).cb_cert_encoded == 0
            {
                Err(LsbError::Tls("server presented empty X.509 certificate".into()))
            } else {
                Ok(sha256_hex(core::slice::from_raw_parts(
                    (*cert_ptr).pb_cert_encoded,
                    (*cert_ptr).cb_cert_encoded as usize,
                )))
            };
            let _ = (api.cert_free)(cert_ptr);
            verify_cert(&der_res?)?;

            let s_st = (api.query_attr)(
                &raw mut stream.ctxt,
                SECPKG_ATTR_STREAM_SIZES,
                (&raw mut stream.sizes).cast(),
            );
            if s_st != SEC_E_OK || stream.sizes.cb_maximum_message == 0 {
                return Err(LsbError::Tls(format!(
                    "SECPKG_ATTR_STREAM_SIZES failed (0x{:08X})",
                    s_st as u32
                )));
            }
        }
        Ok(stream)
    }

    fn drive_handshake(&mut self) -> io::Result<()> {
        const MAX_HANDSHAKE_ROUNDS: usize = 32;
        for _ in 0..MAX_HANDSHAKE_ROUNDS {
            if self.phase == HandshakePhase::RenegotiateRead && self.enc_in.is_empty() {
                self.read_more_ciphertext(true)?;
            }
            let target_ptr = self.target_w.as_ref().map_or(null(), Vec::as_ptr);
            let mut in_bufs = [
                SecBuffer::new(SECBUFFER_TOKEN, self.enc_in.as_mut_ptr(), self.enc_in.len()),
                SecBuffer::empty(),
            ];
            let mut in_desc = SecBufferDesc::over(&mut in_bufs);
            let mut out_bufs = [SecBuffer::new(SECBUFFER_TOKEN, null_mut(), 0)];
            let mut out_desc = SecBufferDesc::over(&mut out_bufs);
            let mut attrs = 0u32;
            let mut expiry = SecurityInteger::default();
            let in_ctxt = if self.has_ctxt { &raw mut self.ctxt } else { null_mut() };
            let in_ptr = if !self.has_ctxt && self.enc_in.is_empty() {
                null_mut()
            } else {
                &raw mut in_desc
            };

            let status = unsafe {
                (self.api.init_ctx)(
                    &raw mut self.cred,
                    in_ctxt,
                    target_ptr,
                    ISC_REQ_FLAGS,
                    0,
                    0,
                    in_ptr,
                    0,
                    &raw mut self.ctxt,
                    &raw mut out_desc,
                    &raw mut attrs,
                    &raw mut expiry,
                )
            };

            if status == SEC_E_INCOMPLETE_MESSAGE {
                if !out_bufs[0].pv_buffer.is_null() {
                    unsafe {
                        let _ = (self.api.free_buf)(out_bufs[0].pv_buffer);
                    }
                }
                if self.has_ctxt && self.phase != HandshakePhase::Ready {
                    self.phase = HandshakePhase::RenegotiateRead;
                }
                self.read_more_ciphertext(true)?;
                continue;
            }
            if status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED {
                self.has_ctxt = true;
            }
            let mut write_res = Ok(());
            if out_bufs[0].cb_buffer > 0 && !out_bufs[0].pv_buffer.is_null() {
                let slice = unsafe {
                    core::slice::from_raw_parts(
                        out_bufs[0].pv_buffer.cast::<u8>(),
                        out_bufs[0].cb_buffer as usize,
                    )
                };
                write_res = self.tcp.write_all(slice);
            }
            if !out_bufs[0].pv_buffer.is_null() {
                unsafe {
                    let _ = (self.api.free_buf)(out_bufs[0].pv_buffer);
                }
            }
            write_res?;

            if !in_ptr.is_null() {
                if in_bufs[1].buffer_type == SECBUFFER_EXTRA && in_bufs[1].cb_buffer > 0 {
                    let extra = (in_bufs[1].cb_buffer as usize).min(self.enc_in.len());
                    self.enc_in.drain(..self.enc_in.len() - extra);
                } else {
                    self.enc_in.clear();
                }
            }
            match status {
                SEC_E_OK => {
                    if self.phase != HandshakePhase::Ready {
                        self.phase = HandshakePhase::Ready;
                        unsafe {
                            let _ = (self.api.query_attr)(
                                &raw mut self.ctxt,
                                SECPKG_ATTR_STREAM_SIZES,
                                (&raw mut self.sizes).cast(),
                            );
                        }
                    }
                    return Ok(());
                }
                SEC_I_CONTINUE_NEEDED => {
                    if self.phase != HandshakePhase::Ready {
                        self.phase = HandshakePhase::RenegotiateRead;
                    }
                    if self.enc_in.is_empty() {
                        self.read_more_ciphertext(true)?;
                    }
                }
                _ => {
                    return Err(io::Error::other(format!(
                        "InitializeSecurityContextW failed (0x{:08X})",
                        status as u32
                    )));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake exceeded maximum round limit",
        ))
    }

    fn read_more_ciphertext(&mut self, fail_on_eof: bool) -> io::Result<usize> {
        const MAX_ENC_IN_BYTES: usize = 256 * 1024;
        if self.enc_in.len() >= MAX_ENC_IN_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS incoming ciphertext buffer exceeded 256 KiB limit",
            ));
        }
        let mut tmp = [0u8; 8192];
        let max_read = (MAX_ENC_IN_BYTES - self.enc_in.len()).min(tmp.len());
        let n = self.tcp.read(&mut tmp[..max_read])?;
        if n == 0 && fail_on_eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed mid-TLS record",
            ));
        }
        if n > 0 {
            self.enc_in.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    pub(super) fn tcp_ref(&self) -> &TcpStream {
        &self.tcp
    }
}

impl Read for PlatformTlsStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.dec_pos < self.dec_out.len() {
                let avail = &self.dec_out[self.dec_pos..];
                let n = avail.len().min(out.len());
                out[..n].copy_from_slice(&avail[..n]);
                self.dec_pos += n;
                if self.dec_pos >= self.dec_out.len() {
                    zeroize_bytes(&mut self.dec_out);
                    self.dec_out.clear();
                    self.dec_pos = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            if self.phase != HandshakePhase::Ready {
                self.drive_handshake()?;
                continue;
            }
            if self.enc_in.is_empty() && self.read_more_ciphertext(false)? == 0 {
                self.eof = true;
                return Ok(0);
            }

            let mut bufs = [
                SecBuffer::new(SECBUFFER_DATA, self.enc_in.as_mut_ptr(), self.enc_in.len()),
                SecBuffer::empty(),
                SecBuffer::empty(),
                SecBuffer::empty(),
            ];
            let mut desc = SecBufferDesc::over(&mut bufs);
            let status =
                unsafe { (self.api.decrypt_msg)(&raw mut self.ctxt, &raw mut desc, 0, null_mut()) };
            if status == SEC_E_INCOMPLETE_MESSAGE {
                self.read_more_ciphertext(true)?;
                continue;
            }
            for b in &bufs {
                if b.buffer_type == SECBUFFER_DATA && b.cb_buffer > 0 && !b.pv_buffer.is_null() {
                    let s = unsafe {
                        core::slice::from_raw_parts(b.pv_buffer.cast::<u8>(), b.cb_buffer as usize)
                    };
                    self.dec_out.extend_from_slice(s);
                }
            }
            if let Some(eb) = bufs
                .iter()
                .find(|b| b.buffer_type == SECBUFFER_EXTRA && b.cb_buffer > 0)
            {
                let extra = (eb.cb_buffer as usize).min(self.enc_in.len());
                let consumed = self.enc_in.len() - extra;
                zeroize_bytes(&mut self.enc_in[..consumed]);
                self.enc_in.drain(..consumed);
            } else {
                zeroize_bytes(&mut self.enc_in);
                self.enc_in.clear();
            }
            match status {
                SEC_E_OK => {}
                SEC_I_CONTEXT_EXPIRED => self.eof = true,
                SEC_I_RENEGOTIATE => {
                    self.phase = HandshakePhase::RenegotiateInit;
                    if self.dec_pos < self.dec_out.len() {
                        continue;
                    }
                    self.drive_handshake()?;
                }
                _ => {
                    return Err(io::Error::other(format!(
                        "DecryptMessage failed (0x{:08X})",
                        status as u32
                    )));
                }
            }
        }
    }
}

impl Write for PlatformTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.phase != HandshakePhase::Ready {
            let prev_rt = self.tcp.read_timeout().ok().flatten();
            let write_budget = self
                .tcp
                .write_timeout()
                .ok()
                .flatten()
                .unwrap_or(Duration::from_secs(10));
            let raised = prev_rt.is_some_and(|rt| rt < write_budget);
            if raised {
                let _ = self.tcp.set_read_timeout(Some(write_budget));
            }
            let hs_res = self.drive_handshake();
            if raised {
                let _ = self.tcp.set_read_timeout(prev_rt);
            }
            hs_res?;
        }
        let chunk = &buf[..buf.len().min((self.sizes.cb_maximum_message as usize).max(1024))];
        let (hdr_len, trl_len) = (self.sizes.cb_header as usize, self.sizes.cb_trailer as usize);
        let mut scratch = vec![0u8; hdr_len + chunk.len() + trl_len];
        scratch[hdr_len..hdr_len + chunk.len()].copy_from_slice(chunk);

        let mut bufs = [
            SecBuffer::new(SECBUFFER_STREAM_HEADER, scratch.as_mut_ptr(), hdr_len),
            SecBuffer::new(
                SECBUFFER_DATA,
                unsafe { scratch.as_mut_ptr().add(hdr_len) },
                chunk.len(),
            ),
            SecBuffer::new(
                SECBUFFER_STREAM_TRAILER,
                unsafe { scratch.as_mut_ptr().add(hdr_len + chunk.len()) },
                trl_len,
            ),
            SecBuffer::empty(),
        ];
        let mut desc = SecBufferDesc::over(&mut bufs);
        let status = unsafe { (self.api.encrypt_msg)(&raw mut self.ctxt, 0, &raw mut desc, 0) };
        if status != SEC_E_OK {
            zeroize_bytes(&mut scratch);
            return Err(io::Error::other(format!(
                "EncryptMessage failed (0x{:08X})",
                status as u32
            )));
        }
        let wire_len = (bufs[0].cb_buffer + bufs[1].cb_buffer + bufs[2].cb_buffer) as usize;
        let res = self.tcp.write_all(&scratch[..wire_len]);
        zeroize_bytes(&mut scratch);
        res?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Drop for PlatformTlsStream {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.dec_out);
        zeroize_bytes(&mut self.enc_in);
        unsafe {
            if self.has_ctxt {
                let _ = (self.api.delete_ctx)(&raw mut self.ctxt);
            }
            if self.has_cred {
                let _ = (self.api.free_creds)(&raw mut self.cred);
            }
        }
    }
}
