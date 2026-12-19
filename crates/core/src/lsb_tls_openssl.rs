//! Dynamic in-process `dlopen` OpenSSL (`libssl.so.3` / `libssl.so.1.1`) TLS 1.2+ stream
//! for non-Windows hosts with pre-write X.509 DER SHA-256 TOFU verification.

use super::sni_hostname;
use crate::lsb::LsbError;
use crate::util::{sha256_hex, zeroize_bytes};
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_ulong, c_void};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const RTLD_NOW: c_int = 2;
const RTLD_LOCAL: c_int = 0;
const SSL_VERIFY_NONE: c_int = 0;
const SSL_CTRL_MODE: c_int = 33;
const SSL_MODE_FLAGS: c_long = 0x01 | 0x02; // ENABLE_PARTIAL_WRITE | ACCEPT_MOVING_WRITE_BUFFER
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const TLS1_2_VERSION: c_long = 0x0303;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_SYSCALL: c_int = 5;
const SSL_ERROR_ZERO_RETURN: c_int = 6;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

#[derive(Clone, Copy)]
enum PeerCertFn {
    Owned(unsafe extern "C" fn(*const c_void) -> *mut c_void),
    Borrowed(unsafe extern "C" fn(*const c_void) -> *mut c_void),
}

pub(super) struct OpenSslApi {
    #[cfg(test)]
    pub(super) ssl_handle: *mut c_void,
    #[cfg(test)]
    pub(super) crypto_handle: *mut c_void,
    tls_client_method: unsafe extern "C" fn() -> *const c_void,
    pub(super) ssl_ctx_new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    pub(super) ssl_ctx_free: unsafe extern "C" fn(*mut c_void),
    ssl_ctx_ctrl: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    ssl_ctx_set_verify: unsafe extern "C" fn(*mut c_void, c_int, *const c_void),
    pub(super) ssl_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub(super) ssl_free: unsafe extern "C" fn(*mut c_void),
    ssl_ctrl: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    pub(super) ssl_set_fd: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    ssl_connect: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub(super) ssl_read: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int,
    pub(super) ssl_write: unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int,
    pub(super) ssl_shutdown: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_get_error: unsafe extern "C" fn(*const c_void, c_int) -> c_int,
    peer_cert: PeerCertFn,
    i2d_x509: unsafe extern "C" fn(*const c_void, *mut *mut u8) -> c_int,
    x509_free: unsafe extern "C" fn(*mut c_void),
    err_clear_error: unsafe extern "C" fn(),
    err_get_error: unsafe extern "C" fn() -> c_ulong,
    err_error_string_n: unsafe extern "C" fn(c_ulong, *mut c_char, usize),
}

// SAFETY: `OpenSslApi` holds immutable `dlopen` handles and thread-safe OpenSSL C entrypoints.
unsafe impl Send for OpenSslApi {}
unsafe impl Sync for OpenSslApi {}

pub(super) unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &CStr) -> Result<T, String> {
    let raw = unsafe { dlsym(handle, name.as_ptr()) };
    if raw.is_null() {
        return Err(format!("missing OpenSSL symbol '{}'", name.to_string_lossy()));
    }
    Ok(unsafe { core::mem::transmute_copy(&raw) })
}

impl OpenSslApi {
    pub(super) fn get() -> Result<&'static Self, LsbError> {
        static API: OnceLock<Result<OpenSslApi, String>> = OnceLock::new();
        API.get_or_init(Self::load).as_ref().map_err(|m| LsbError::Tls(m.clone()))
    }

    fn load() -> Result<Self, String> {
        let pairs: &[(&CStr, &CStr)] = &[
            (c"libssl.so.3", c"libcrypto.so.3"),
            (c"libssl.so.1.1", c"libcrypto.so.1.1"),
            (c"libssl.so", c"libcrypto.so"),
        ];
        let (ssl, crypto) = pairs
            .iter()
            .find_map(|&(s, c)| unsafe {
                let ch = dlopen(c.as_ptr(), RTLD_NOW | RTLD_LOCAL);
                if ch.is_null() {
                    return None;
                }
                let sh = dlopen(s.as_ptr(), RTLD_NOW | RTLD_LOCAL);
                (!sh.is_null()).then_some((sh, ch))
            })
            .ok_or_else(|| {
                "OpenSSL (libssl.so.3 / libcrypto.so.3) not found for LandSandBoat TLS".to_string()
            })?;

        unsafe {
            if let Ok(init_fn) =
                load_sym::<unsafe extern "C" fn(u64, *const c_void) -> c_int>(ssl, c"OPENSSL_init_ssl")
            {
                let _ = init_fn(0, null());
            }
            type CertGetter = unsafe extern "C" fn(*const c_void) -> *mut c_void;
            let peer_cert = if let Ok(f) = load_sym::<CertGetter>(ssl, c"SSL_get1_peer_certificate") {
                PeerCertFn::Owned(f)
            } else if let Ok(f) = load_sym::<CertGetter>(ssl, c"SSL_get_peer_certificate") {
                PeerCertFn::Owned(f)
            } else {
                PeerCertFn::Borrowed(load_sym(ssl, c"SSL_get0_peer_certificate")?)
            };

            Ok(Self {
                #[cfg(test)]
                ssl_handle: ssl,
                #[cfg(test)]
                crypto_handle: crypto,
                tls_client_method: load_sym(ssl, c"TLS_client_method")?,
                ssl_ctx_new: load_sym(ssl, c"SSL_CTX_new")?,
                ssl_ctx_free: load_sym(ssl, c"SSL_CTX_free")?,
                ssl_ctx_ctrl: load_sym(ssl, c"SSL_CTX_ctrl")?,
                ssl_ctx_set_verify: load_sym(ssl, c"SSL_CTX_set_verify")?,
                ssl_new: load_sym(ssl, c"SSL_new")?,
                ssl_free: load_sym(ssl, c"SSL_free")?,
                ssl_ctrl: load_sym(ssl, c"SSL_ctrl")?,
                ssl_set_fd: load_sym(ssl, c"SSL_set_fd")?,
                ssl_connect: load_sym(ssl, c"SSL_connect")?,
                ssl_read: load_sym(ssl, c"SSL_read")?,
                ssl_write: load_sym(ssl, c"SSL_write")?,
                ssl_shutdown: load_sym(ssl, c"SSL_shutdown")?,
                ssl_get_error: load_sym(ssl, c"SSL_get_error")?,
                peer_cert,
                i2d_x509: load_sym(crypto, c"i2d_X509")?,
                x509_free: load_sym(crypto, c"X509_free")?,
                err_clear_error: load_sym(crypto, c"ERR_clear_error")?,
                err_get_error: load_sym(crypto, c"ERR_get_error")?,
                err_error_string_n: load_sym(crypto, c"ERR_error_string_n")?,
            })
        }
    }

    fn drain_error(&self, prefix: &str) -> String {
        let code = unsafe { (self.err_get_error)() };
        if code == 0 {
            return format!("{prefix} failed");
        }
        let mut buf = [0 as c_char; 256];
        unsafe {
            (self.err_error_string_n)(code, buf.as_mut_ptr(), buf.len());
            while (self.err_get_error)() != 0 {}
            format!("{prefix}: {}", CStr::from_ptr(buf.as_ptr()).to_string_lossy())
        }
    }
}

pub(crate) struct PlatformTlsStream {
    api: &'static OpenSslApi,
    ctx: *mut c_void,
    ssl: *mut c_void,
    tcp: TcpStream,
    connected: bool,
}

// SAFETY: Each `PlatformTlsStream` uniquely owns its `SSL_CTX*`, `SSL*`, and `TcpStream`.
unsafe impl Send for PlatformTlsStream {}

impl PlatformTlsStream {
    pub(super) fn connect<F>(tcp: TcpStream, host: &str, verify_cert: F) -> Result<Self, LsbError>
    where
        F: FnOnce(&str) -> Result<(), LsbError>,
    {
        let api = OpenSslApi::get()?;
        unsafe {
            let method = (api.tls_client_method)();
            if method.is_null() {
                return Err(LsbError::Tls("TLS_client_method returned null".into()));
            }
            let ctx = (api.ssl_ctx_new)(method);
            if ctx.is_null() {
                return Err(LsbError::Tls(api.drain_error("SSL_CTX_new")));
            }
            (api.ssl_ctx_set_verify)(ctx, SSL_VERIFY_NONE, null());
            let _ = (api.ssl_ctx_ctrl)(ctx, SSL_CTRL_MODE, SSL_MODE_FLAGS, null_mut());
            if (api.ssl_ctx_ctrl)(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null_mut()) == 0 {
                (api.ssl_ctx_free)(ctx);
                return Err(LsbError::Tls("failed to set TLS 1.2+ minimum version".into()));
            }
            let ssl = (api.ssl_new)(ctx);
            if ssl.is_null() {
                (api.ssl_ctx_free)(ctx);
                return Err(LsbError::Tls(api.drain_error("SSL_new")));
            }
            let mut stream = Self {
                api,
                ctx,
                ssl,
                tcp,
                connected: false,
            };
            if let Some(sni) = sni_hostname(host)
                && let Ok(c_host) = CString::new(sni)
            {
                let _ = (api.ssl_ctrl)(
                    stream.ssl,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    0,
                    c_host.as_ptr().cast_mut().cast(),
                );
            }
            if (api.ssl_set_fd)(stream.ssl, stream.tcp.as_raw_fd()) != 1 {
                return Err(LsbError::Tls(api.drain_error("SSL_set_fd")));
            }
            (api.err_clear_error)();
            let ret = (api.ssl_connect)(stream.ssl);
            if ret != 1 {
                if (api.ssl_get_error)(stream.ssl, ret) == SSL_ERROR_SYSCALL {
                    let os_err = io::Error::last_os_error();
                    (api.err_clear_error)();
                    if os_err.raw_os_error().unwrap_or(0) != 0 {
                        return Err(LsbError::Io(os_err));
                    }
                }
                return Err(LsbError::Tls(api.drain_error("TLS handshake failed")));
            }
            stream.connected = true;

            // Extract peer X.509 DER and verify TOFU SHA-256 BEFORE returning stream.
            let (cert, owned) = match api.peer_cert {
                PeerCertFn::Owned(f) => (f(stream.ssl), true),
                PeerCertFn::Borrowed(f) => (f(stream.ssl), false),
            };
            if cert.is_null() {
                return Err(LsbError::Tls("server presented no X.509 TLS certificate".into()));
            }
            let der_len = (api.i2d_x509)(cert, null_mut());
            if der_len <= 0 || der_len > 256 * 1024 {
                if owned {
                    (api.x509_free)(cert);
                }
                return Err(LsbError::Tls("invalid peer X.509 DER length".into()));
            }
            let mut der = vec![0u8; der_len as usize];
            let mut out_ptr = der.as_mut_ptr();
            let encoded = (api.i2d_x509)(cert, &raw mut out_ptr);
            if owned {
                (api.x509_free)(cert);
            }
            if encoded != der_len {
                zeroize_bytes(&mut der);
                return Err(LsbError::Tls("failed to encode peer X.509 DER".into()));
            }
            verify_cert(&sha256_hex(&der))?;
            Ok(stream)
        }
    }

    pub(super) fn tcp_ref(&self) -> &TcpStream {
        &self.tcp
    }
}

impl Read for PlatformTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let cap = buf.len().min(i32::MAX as usize) as c_int;
        let ret = unsafe {
            (self.api.err_clear_error)();
            (self.api.ssl_read)(self.ssl, buf.as_mut_ptr().cast(), cap)
        };
        if ret > 0 {
            return Ok(ret as usize);
        }
        match unsafe { (self.api.ssl_get_error)(self.ssl, ret) } {
            SSL_ERROR_ZERO_RETURN => Ok(0),
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "TLS read would block"))
            }
            SSL_ERROR_SYSCALL => {
                let os_err = io::Error::last_os_error();
                if ret == 0 && os_err.raw_os_error().unwrap_or(0) == 0 {
                    Ok(0)
                } else if os_err.raw_os_error().unwrap_or(0) != 0 {
                    Err(os_err)
                } else {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TLS peer closed socket"))
                }
            }
            _ => Err(io::Error::other(self.api.drain_error("SSL_read"))),
        }
    }
}

impl Write for PlatformTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let cap = buf.len().min(i32::MAX as usize) as c_int;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ret = unsafe {
                (self.api.err_clear_error)();
                (self.api.ssl_write)(self.ssl, buf.as_ptr().cast(), cap)
            };
            if ret > 0 {
                return Ok(ret as usize);
            }
            match unsafe { (self.api.ssl_get_error)(self.ssl, ret) } {
                SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                SSL_ERROR_SYSCALL => {
                    let os_err = io::Error::last_os_error();
                    return if os_err.raw_os_error().unwrap_or(0) != 0 {
                        Err(os_err)
                    } else {
                        Err(io::Error::new(io::ErrorKind::WriteZero, "SSL_write EOF"))
                    };
                }
                _ => return Err(io::Error::other(self.api.drain_error("SSL_write"))),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Drop for PlatformTlsStream {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                if self.connected {
                    let _ = (self.api.ssl_shutdown)(self.ssl);
                    (self.api.err_clear_error)();
                }
                (self.api.ssl_free)(self.ssl);
                self.ssl = null_mut();
            }
            if !self.ctx.is_null() {
                (self.api.ssl_ctx_free)(self.ctx);
                self.ctx = null_mut();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn failed_handshake_drop_does_not_poison_openssl_thread_error_queue() {
        let api = OpenSslApi::get().expect("libssl.so.3 available on Linux");
        unsafe { (api.err_clear_error)() };

        // 1. Connect to a plaintext peer that sends non-TLS garbage and closes, forcing
        // `SSL_connect` to fail so `PlatformTlsStream` drops while `connected == false`.
        let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_srv = thread::spawn(move || {
            let (mut s, _) = bad_listener.accept().unwrap();
            let _ = s.write_all(b"NOT_A_TLS_RECORD\r\n");
        });
        let bad_tcp = TcpStream::connect(bad_addr).unwrap();
        let _ = bad_tcp.set_read_timeout(Some(Duration::from_secs(2)));
        assert!(PlatformTlsStream::connect(bad_tcp, "localhost", |_| Ok(())).is_err());
        bad_srv.join().unwrap();

        // Thread error queue MUST be clean after dropping the failed handshake stream
        // (previously `SSL_shutdown` while in init pushed `SSL_R_SHUTDOWN_WHILE_IN_INIT`).
        assert_eq!(
            unsafe { (api.err_get_error)() },
            0,
            "failed SSL_connect drop must not leave stale OpenSSL errors on the thread queue"
        );

        // 2. Subsequent healthy TLS session on the SAME thread with a 2 ms read timeout must
        // report `WouldBlock`/`TimedOut` cleanly on idle read, never spurious `SSL_ERROR_SSL`.
        const CERT_HEX: &str = "3082011b3081cea00302010202143f56571e32e4dc47bc74263190b1549d997835f3\
            300506032b657030143112301006035504030c096c6f63616c686f7374301e170d3236313231313039313732\
            395a170d3336313230383039313732395a30143112301006035504030c096c6f63616c686f7374302a300506\
            032b65700321007147c09fc92c4cf0a04841e73715aba6ad6c4f1d8de86bf190ff915df3544676a332303030\
            1d0603551d0e04160414e914e1ad9e75d07f90e9d2e36be464babb6b8b6c300f0603551d130101ff04053003\
            0101ff300506032b6570034100646a521c63b160a4daede289f5aa4a75d2eabd430dbb3d14ddbae5411f32f6\
            b8fe8c8789baa9fa66bb39171ccc4b4099b5a883ab95f88b232f55ced9cfbca90b";
        const KEY_HEX: &str =
            "302e020100300506032b657004220420c33741c57bd3a661406dceb695d935f02c1cba79c426795e7bd87e5d45e1a957";
        fn hex_bytes(h: &str) -> Vec<u8> {
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        }

        let good_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_srv = thread::spawn(move || unsafe {
            let server_method: unsafe extern "C" fn() -> *const c_void =
                load_sym(api.ssl_handle, c"TLS_server_method").unwrap();
            let use_cert: unsafe extern "C" fn(*mut c_void, c_int, *const u8) -> c_int =
                load_sym(api.ssl_handle, c"SSL_CTX_use_certificate_ASN1").unwrap();
            let use_pkey: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                load_sym(api.ssl_handle, c"SSL_CTX_use_PrivateKey").unwrap();
            let ssl_accept: unsafe extern "C" fn(*mut c_void) -> c_int =
                load_sym(api.ssl_handle, c"SSL_accept").unwrap();
            let d2i_pkey: unsafe extern "C" fn(
                *mut *mut c_void,
                *mut *const u8,
                c_long,
            ) -> *mut c_void = load_sym(api.crypto_handle, c"d2i_AutoPrivateKey").unwrap();
            let pkey_free: unsafe extern "C" fn(*mut c_void) =
                load_sym(api.crypto_handle, c"EVP_PKEY_free").unwrap();

            let (cert_der, key_der) = (hex_bytes(CERT_HEX), hex_bytes(KEY_HEX));
            let ctx = (api.ssl_ctx_new)(server_method());
            assert_eq!(use_cert(ctx, cert_der.len() as c_int, cert_der.as_ptr()), 1);
            let mut key_ptr = key_der.as_ptr();
            let pkey = d2i_pkey(null_mut(), &raw mut key_ptr, key_der.len() as c_long);
            assert_eq!(use_pkey(ctx, pkey), 1);
            pkey_free(pkey);

            let (sock, _) = good_listener.accept().unwrap();
            let ssl = (api.ssl_new)(ctx);
            (api.ssl_set_fd)(ssl, sock.as_raw_fd());
            assert_eq!(ssl_accept(ssl), 1);
            // Delay briefly so the client's 2 ms read hits EAGAIN/WouldBlock before data arrives.
            thread::sleep(Duration::from_millis(30));
            assert_eq!((api.ssl_write)(ssl, b"OK".as_ptr().cast(), 2), 2);
            let _ = (api.ssl_shutdown)(ssl);
            (api.ssl_free)(ssl);
            (api.ssl_ctx_free)(ctx);
        });

        let good_tcp = TcpStream::connect(good_addr).unwrap();
        let _ = good_tcp.set_read_timeout(Some(Duration::from_secs(2)));
        let mut tls = PlatformTlsStream::connect(good_tcp, "localhost", |_| Ok(())).unwrap();
        tls.tcp_ref()
            .set_read_timeout(Some(Duration::from_millis(2)))
            .unwrap();
        let mut buf = [0u8; 8];
        let mut got = Vec::new();
        for _ in 0..100 {
            match tls.read(&mut buf) {
                Ok(n) if n > 0 => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() >= 2 {
                        break;
                    }
                }
                Ok(_) => break,
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("unexpected TLS read error after failed handshake: {e}"),
            }
        }
        assert_eq!(&got, b"OK");
        drop(tls);
        assert_eq!(unsafe { (api.err_get_error)() }, 0);
        good_srv.join().unwrap();
    }
}
