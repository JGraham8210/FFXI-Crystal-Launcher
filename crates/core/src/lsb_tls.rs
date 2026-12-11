//! Zero-new-crate TLS 1.2+ and plain TCP client stream (`LsbStream`) for LandSandBoat `xi_connect`
//! (`54231` auth, `54230` data, `54001` view) with mandatory pre-write X.509 DER SHA-256 TOFU check.

use crate::lsb::LsbError;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

#[cfg(not(windows))]
#[path = "lsb_tls_openssl.rs"]
mod imp;
#[cfg(windows)]
#[path = "lsb_tls_schannel.rs"]
mod imp;

/// Return `Some(hostname)` for TLS SNI when `host` is a non-empty DNS name (excluding IP literals).
pub(crate) fn sni_hostname(host: &str) -> Option<&str> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    (!unbracketed.is_empty() && unbracketed.parse::<IpAddr>().is_err()).then_some(unbracketed)
}

/// Cloneable handle to wake a blocked `LsbStream` read/write cleanly during proxy shutdown.
pub(crate) struct TcpShutdownHandle(TcpStream);

impl TcpShutdownHandle {
    pub(crate) fn shutdown(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

pub(crate) enum LsbStream {
    Plain(TcpStream),
    Tls(Box<imp::PlatformTlsStream>),
}

impl LsbStream {
    pub(crate) fn connect<F>(
        addr: SocketAddr,
        host: &str,
        tls: bool,
        timeout: Duration,
        verify_cert_sha256: F,
    ) -> Result<Self, LsbError>
    where
        F: FnOnce(&str) -> Result<(), LsbError>,
    {
        let tcp = TcpStream::connect_timeout(&addr, timeout)?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        if !tls {
            return Ok(Self::Plain(tcp));
        }
        Ok(Self::Tls(Box::new(imp::PlatformTlsStream::connect(
            tcp,
            host,
            verify_cert_sha256,
        )?)))
    }

    pub(crate) fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.set_read_timeout(dur),
            Self::Tls(tls) => tls.tcp_ref().set_read_timeout(dur),
        }
    }

    pub(crate) fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.set_write_timeout(dur),
            Self::Tls(tls) => tls.tcp_ref().set_write_timeout(dur),
        }
    }

    pub(crate) fn shutdown_handle(&self) -> io::Result<TcpShutdownHandle> {
        let cloned = match self {
            Self::Plain(tcp) => tcp.try_clone()?,
            Self::Tls(tls) => tls.tcp_ref().try_clone()?,
        };
        Ok(TcpShutdownHandle(cloned))
    }
}

impl Read for LsbStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for LsbStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn sni_hostname_excludes_ip_literals_and_accepts_domains() {
        assert_eq!(sni_hostname("play.landsandboat.org"), Some("play.landsandboat.org"));
        assert_eq!(sni_hostname("127.0.0.1"), None);
        assert_eq!(sni_hostname("[::1]"), None);
        assert_eq!(sni_hostname("  "), None);
    }

    #[test]
    fn plain_lsb_stream_skips_tofu_and_roundtrips() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"PING");
            s.write_all(b"PONG").unwrap();
        });
        let mut client = LsbStream::connect(addr, "127.0.0.1", false, Duration::from_secs(3), |_| {
            panic!("TOFU callback must not run for plain TCP");
        })
        .unwrap();
        client.write_all(b"PING").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"PONG");
        srv.join().unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn openssl_loopback_tls13_verifies_tofu_sha256_before_write_and_aborts_on_mismatch() {
        use crate::util::decode_hex;
        use std::ffi::{c_int, c_long, c_void};
        use std::os::fd::AsRawFd;
        use std::ptr::null_mut;

        const CERT_HEX: &str = "3082011b3081cea00302010202143f56571e32e4dc47bc74263190b1549d997835f3\
            300506032b657030143112301006035504030c096c6f63616c686f7374301e170d3236313231313039313732\
            395a170d3336313230383039313732395a30143112301006035504030c096c6f63616c686f7374302a300506\
            032b65700321007147c09fc92c4cf0a04841e73715aba6ad6c4f1d8de86bf190ff915df3544676a332303030\
            1d0603551d0e04160414e914e1ad9e75d07f90e9d2e36be464babb6b8b6c300f0603551d130101ff04053003\
            0101ff300506032b6570034100646a521c63b160a4daede289f5aa4a75d2eabd430dbb3d14ddbae5411f32f6\
            b8fe8c8789baa9fa66bb39171ccc4b4099b5a883ab95f88b232f55ced9cfbca90b";
        const KEY_HEX: &str =
            "302e020100300506032b657004220420c33741c57bd3a661406dceb695d935f02c1cba79c426795e7bd87e5d45e1a957";
        const EXPECTED_SHA256: &str =
            "27f64b63bf961b98bfdfd434e79f3390614b96648374e848fdd41344d8fa7b22";

        let api = imp::OpenSslApi::get().expect("libssl.so.3 available on Linux");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || unsafe {
            let server_method: unsafe extern "C" fn() -> *const c_void =
                imp::load_sym(api.ssl_handle, c"TLS_server_method").unwrap();
            let use_cert: unsafe extern "C" fn(*mut c_void, c_int, *const u8) -> c_int =
                imp::load_sym(api.ssl_handle, c"SSL_CTX_use_certificate_ASN1").unwrap();
            let use_pkey: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                imp::load_sym(api.ssl_handle, c"SSL_CTX_use_PrivateKey").unwrap();
            let ssl_accept: unsafe extern "C" fn(*mut c_void) -> c_int =
                imp::load_sym(api.ssl_handle, c"SSL_accept").unwrap();
            let d2i_pkey: unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, c_long) -> *mut c_void =
                imp::load_sym(api.crypto_handle, c"d2i_AutoPrivateKey").unwrap();
            let pkey_free: unsafe extern "C" fn(*mut c_void) =
                imp::load_sym(api.crypto_handle, c"EVP_PKEY_free").unwrap();

            let (cert_der, key_der) = (decode_hex(CERT_HEX).unwrap(), decode_hex(KEY_HEX).unwrap());
            let ctx = (api.ssl_ctx_new)(server_method());
            assert_eq!(use_cert(ctx, cert_der.len() as c_int, cert_der.as_ptr()), 1);
            let mut key_ptr = key_der.as_ptr();
            let pkey = d2i_pkey(null_mut(), &raw mut key_ptr, key_der.len() as c_long);
            assert_eq!(use_pkey(ctx, pkey), 1);
            pkey_free(pkey);

            let (sock1, _) = listener.accept().unwrap();
            let ssl1 = (api.ssl_new)(ctx);
            (api.ssl_set_fd)(ssl1, sock1.as_raw_fd());
            if ssl_accept(ssl1) == 1 {
                let mut probe = [0u8; 16];
                assert!((api.ssl_read)(ssl1, probe.as_mut_ptr().cast(), 16) <= 0);
            }
            (api.ssl_free)(ssl1);

            let (sock2, _) = listener.accept().unwrap();
            let ssl2 = (api.ssl_new)(ctx);
            (api.ssl_set_fd)(ssl2, sock2.as_raw_fd());
            assert_eq!(ssl_accept(ssl2), 1);
            let mut msg = [0u8; 5];
            assert_eq!((api.ssl_read)(ssl2, msg.as_mut_ptr().cast(), 5), 5);
            assert_eq!(&msg, b"HELLO");
            assert_eq!((api.ssl_write)(ssl2, c"WORLD".as_ptr().cast(), 5), 5);
            let _ = (api.ssl_shutdown)(ssl2);
            (api.ssl_free)(ssl2);
            (api.ssl_ctx_free)(ctx);
        });

        let bad = LsbStream::connect(addr, "localhost", true, Duration::from_secs(3), |fp| {
            assert_eq!(fp, EXPECTED_SHA256);
            Err(LsbError::FingerprintMismatch {
                expected: "00".repeat(32),
                actual: fp.into(),
            })
        });
        assert!(matches!(bad, Err(LsbError::FingerprintMismatch { .. })));

        let mut good = LsbStream::connect(addr, "localhost", true, Duration::from_secs(3), |fp| {
            assert_eq!(fp, EXPECTED_SHA256);
            Ok(())
        })
        .unwrap();
        good.write_all(b"HELLO").unwrap();
        let mut reply = [0u8; 5];
        good.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"WORLD");
        drop(good);
        srv.join().unwrap();
    }
}
