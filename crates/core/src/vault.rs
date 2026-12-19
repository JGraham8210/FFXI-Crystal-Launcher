//! OS-protected Credential Vault (Windows DPAPI / Linux Secret Service) + optional RFC 6238 TOTP.
//!
//! Credentials are NEVER written to plaintext `crystal.toml`.
//! - On Windows, `vault.bin` is sealed with `CryptProtectData` (current-user DPAPI master key).
//! - On Linux, secrets are stored in the desktop keyring (`org.freedesktop.secrets` via `secret-tool`)
//!   with only a 24-byte `CRV2KEY1` reference marker on disk (`0600`), automatically migrating any
//!   legacy `CRV2VLT1` file atomically.

use crate::util::{hex_nibble, unix_now_secs, zeroize_bytes, zeroize_string, Sha1};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Keyring(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("OS encryption error: {0}")]
    Crypto(String),
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCredentials {
    #[serde(default)]
    pub se_id: String,
    #[serde(default)]
    pub se_password: String,
    #[serde(default)]
    pub pol_password: String,
    #[serde(default)]
    pub lsb_username: String,
    #[serde(default)]
    pub lsb_password: String,
    /// Optional Base32 TOTP secret (RFC 6238) for automatic 6-digit OTP generation.
    #[serde(default)]
    pub totp_secret: Option<String>,
}

impl std::fmt::Debug for AccountCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountCredentials([redacted])")
    }
}

impl Drop for AccountCredentials {
    fn drop(&mut self) {
        zeroize_string(&mut self.se_id);
        zeroize_string(&mut self.se_password);
        zeroize_string(&mut self.pol_password);
        zeroize_string(&mut self.lsb_username);
        zeroize_string(&mut self.lsb_password);
        if let Some(ref mut secret) = self.totp_secret {
            zeroize_string(secret);
        }
        self.totp_secret = None;
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CredentialVault {
    entries: BTreeMap<String, AccountCredentials>,
    /// Ephemeral in-memory credentials used when the user chooses session-only storage or while
    /// the desktop keyring is locked (never persisted to disk).
    #[serde(skip)]
    temporary: BTreeMap<String, AccountCredentials>,
    /// Non-fatal OS keyring lock/availability message surfaced in the UI.
    #[serde(skip)]
    pub access_error: Option<String>,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    reference: std::cell::Cell<Option<(u128, u128)>>,
}

impl std::fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialVault")
            .field("saved_accounts", &self.entries.len())
            .field("temporary_accounts", &self.temporary.len())
            .field("access_error", &self.access_error)
            .finish()
    }
}

impl CredentialVault {
    const MAGIC: &'static [u8; 8] = b"CRV2VLT1";

    #[cfg(target_os = "linux")]
    pub fn load_or_default(data_dir: &Path) -> Result<Self, VaultError> {
        linux_keyring::load(data_dir)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load_or_default(data_dir: &Path) -> Result<Self, VaultError> {
        let path = data_dir.join("vault.bin");
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err.into()),
        };
        if raw.len() < Self::MAGIC.len() || &raw[..Self::MAGIC.len()] != Self::MAGIC {
            return Err(VaultError::Crypto("invalid vault header".into()));
        }
        let mut plaintext = unprotect_bytes(&raw[Self::MAGIC.len()..])?;
        let parsed = serde_json::from_slice(&plaintext);
        zeroize_bytes(&mut plaintext);
        Ok(parsed?)
    }

    #[cfg(target_os = "linux")]
    pub fn save(&self, data_dir: &Path) -> Result<(), VaultError> {
        if let Some(ref err) = self.access_error {
            return Err(VaultError::Keyring(err.clone()));
        }
        linux_keyring::save(self, data_dir)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn save(&self, data_dir: &Path) -> Result<(), VaultError> {
        if let Some(ref err) = self.access_error {
            return Err(VaultError::Keyring(err.clone()));
        }
        let mut plaintext = serde_json::to_vec(self)?;
        let sealed = protect_bytes(&plaintext);
        zeroize_bytes(&mut plaintext);
        let sealed = sealed?;
        let mut blob = Vec::with_capacity(Self::MAGIC.len() + sealed.len());
        blob.extend_from_slice(Self::MAGIC);
        blob.extend_from_slice(&sealed);
        crate::util::write_private_atomic(&data_dir.join("vault.bin"), &blob)?;
        Ok(())
    }

    pub fn get(&self, account_id: &str) -> Option<&AccountCredentials> {
        self.temporary
            .get(account_id)
            .or_else(|| self.entries.get(account_id))
    }

    pub fn set(&mut self, account_id: impl Into<String>, mut creds: AccountCredentials) {
        let id = account_id.into();
        normalize_creds_totp(&mut creds);
        self.temporary.remove(&id);
        self.entries.insert(id, creds);
    }

    pub fn set_temporary(&mut self, account_id: impl Into<String>, mut creds: AccountCredentials) {
        normalize_creds_totp(&mut creds);
        self.temporary.insert(account_id.into(), creds);
    }

    pub fn take_temporary(&mut self) -> BTreeMap<String, AccountCredentials> {
        std::mem::take(&mut self.temporary)
    }

    pub fn merge(&mut self, account_id: impl Into<String>, creds: AccountCredentials) {
        let id = account_id.into();
        self.temporary.remove(&id);
        let dst = self.entries.entry(id).or_default();
        merge_creds_into(dst, creds);
    }

    pub fn merge_temporary(&mut self, account_id: impl Into<String>, creds: AccountCredentials) {
        let id = account_id.into();
        if !self.temporary.contains_key(&id) {
            let base = self.entries.get(&id).cloned().unwrap_or_default();
            self.temporary.insert(id.clone(), base);
        }
        let dst = self.temporary.entry(id).or_default();
        merge_creds_into(dst, creds);
    }

    pub fn remove(&mut self, account_id: &str) {
        self.temporary.remove(account_id);
        self.entries.remove(account_id);
    }

    #[cfg(test)]
    pub fn is_session_only(&self, account_id: &str) -> bool {
        self.temporary.contains_key(account_id)
    }

    pub fn has_credentials(&self, account_id: &str) -> bool {
        self.get(account_id).is_some_and(|c| {
            !c.se_password.is_empty() || !c.lsb_password.is_empty() || !c.pol_password.is_empty()
        })
    }
}

/// Domain-separation DPAPI entropy binding Crystal Launcher 2.x/1.3+ vault blobs.
/// Legacy `vault.bin` files sealed with `NULL` entropy still decrypt transparently on load and
/// upgrade automatically on next save.
#[cfg(windows)]
const VAULT_DPAPI_ENTROPY: &[u8] = b"CrystalLauncher.Vault.v2";

/// Decrypt an external DPAPI blob (Crystal Launcher 1.2.x `accounts.dpapi` or Forest `creds.dat`),
/// trying `NULL` entropy first with `VAULT_DPAPI_ENTROPY` fallback.
pub(crate) fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    #[cfg(windows)]
    {
        unprotect_bytes_with_entropy(ciphertext, None)
            .or_else(|_| unprotect_bytes_with_entropy(ciphertext, Some(VAULT_DPAPI_ENTROPY)))
    }
    #[cfg(not(windows))]
    {
        let _ = ciphertext;
        Err(VaultError::Crypto(
            "DPAPI decryption is only supported on Windows".into(),
        ))
    }
}

fn merge_creds_into(dst: &mut AccountCredentials, mut creds: AccountCredentials) {
    if !creds.se_id.is_empty() {
        zeroize_string(&mut dst.se_id);
        dst.se_id = std::mem::take(&mut creds.se_id);
    }
    if !creds.se_password.is_empty() {
        zeroize_string(&mut dst.se_password);
        dst.se_password = std::mem::take(&mut creds.se_password);
    }
    if !creds.pol_password.is_empty() {
        zeroize_string(&mut dst.pol_password);
        dst.pol_password = std::mem::take(&mut creds.pol_password);
    }
    if !creds.lsb_username.is_empty() {
        zeroize_string(&mut dst.lsb_username);
        dst.lsb_username = std::mem::take(&mut creds.lsb_username);
    }
    if !creds.lsb_password.is_empty() {
        zeroize_string(&mut dst.lsb_password);
        dst.lsb_password = std::mem::take(&mut creds.lsb_password);
    }
    if let Some(mut secret) = creds.totp_secret.take() {
        if let Some(ref mut old) = dst.totp_secret {
            zeroize_string(old);
        }
        let normalized = normalize_totp_secret(&secret);
        zeroize_string(&mut secret);
        dst.totp_secret = normalized;
    }
}

#[cfg(all(windows, test))]
pub(crate) fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    protect_bytes(plaintext)
}

#[cfg(windows)]
fn dpapi_transform(
    input_bytes: &[u8],
    entropy: Option<&[u8]>,
    protect: bool,
) -> Result<Vec<u8>, VaultError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: input_bytes.len() as u32,
        pbData: input_bytes.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(std::ptr::null(), |b| b as *const CRYPT_INTEGER_BLOB);
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                std::ptr::null(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 || output.pbData.is_null() {
        let op = if protect {
            "CryptProtectData"
        } else {
            "CryptUnprotectData"
        };
        return Err(VaultError::Crypto(format!("DPAPI {op} failed")));
    }
    let out = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        zeroize_bytes(std::slice::from_raw_parts_mut(
            output.pbData,
            output.cbData as usize,
        ));
        LocalFree(output.pbData as _);
    }
    Ok(out)
}

#[cfg(windows)]
fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    dpapi_transform(plaintext, Some(VAULT_DPAPI_ENTROPY), true)
}

#[cfg(all(windows, test))]
fn protect_bytes_with_entropy(
    plaintext: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, VaultError> {
    dpapi_transform(plaintext, entropy, true)
}

#[cfg(windows)]
fn unprotect_bytes(ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    unprotect_bytes_with_entropy(ciphertext, Some(VAULT_DPAPI_ENTROPY))
        .or_else(|_| unprotect_bytes_with_entropy(ciphertext, None))
}

#[cfg(windows)]
fn unprotect_bytes_with_entropy(
    ciphertext: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, VaultError> {
    dpapi_transform(ciphertext, entropy, false)
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn protect_bytes(_plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::Crypto(
        "Vault encryption is unsupported on this OS".into(),
    ))
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn unprotect_bytes(_ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::Crypto(
        "Vault encryption is unsupported on this OS".into(),
    ))
}

/// Linux Secret Service (`org.freedesktop.secrets`) backend using `secret-tool`
/// over a non-blocking duplex socket with timeout, directory `flock`, optimistic revision
/// concurrency checks, and migration from legacy `CRV2VLT1` files.
#[cfg(target_os = "linux")]
mod linux_keyring {
    use super::{AccountCredentials, CredentialVault, VaultError};
    use serde::{Deserialize, Serialize};
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const KEY_HEADER: &[u8; 8] = b"CRV2KEY1";
    const UNAVAILABLE_MSG: &str =
        "Unlock the desktop keyring or use credentials for this session only.";

    #[derive(Serialize, Deserialize)]
    struct KeyringPayload<'a> {
        revision: u128,
        #[serde(borrow)]
        entries: Cow<'a, BTreeMap<String, AccountCredentials>>,
    }

    fn lock_dir(dir: &Path) -> Result<File, VaultError> {
        let f = File::open(dir)?;
        let deadline = Instant::now() + Duration::from_millis(350);
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(fs::TryLockError::WouldBlock) => {
                    return Err(VaultError::Keyring(
                        "Another Crystal process is updating saved credentials. Retry in a moment."
                            .into(),
                    ));
                }
                Err(fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }

    fn parse_marker(raw: &[u8]) -> Result<u128, VaultError> {
        let id_bytes: [u8; 16] = raw
            .strip_prefix(KEY_HEADER)
            .and_then(|rest| rest.try_into().ok())
            .ok_or_else(|| VaultError::Crypto("invalid Linux vault marker".into()))?;
        Ok(u128::from_be_bytes(id_bytes))
    }

    fn recover_legacy_tmp(tmp: &Path) -> Result<Option<CredentialVault>, VaultError> {
        let meta = match fs::symlink_metadata(tmp) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let my_uid = fs::metadata("/proc/self")?.uid();
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != my_uid {
            return Err(VaultError::Keyring(
                "Preserved unexpected vault.bin.tmp; inspect and remove it before unlocking."
                    .into(),
            ));
        }
        // O_NOFOLLOW differs by Linux arch (0o100_000 on arm/aarch64 vs 0o400_000 on x86/riscv).
        // O_NOFOLLOW | O_NONBLOCK prevents symlink swaps and FIFO hangs.
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        const O_NOFOLLOW: i32 = 0o100_000;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o400_000;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | 0o4_000)
            .open(tmp)?;
        let opened = f.metadata()?;
        if (meta.dev(), meta.ino()) != (opened.dev(), opened.ino()) {
            return Err(VaultError::Keyring(
                "vault.bin.tmp changed while opening; aborting recovery.".into(),
            ));
        }
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        let mut raw = Vec::new();
        f.read_to_end(&mut raw)?;
        let Some(body) = raw.strip_prefix(CredentialVault::MAGIC) else {
            super::zeroize_bytes(&mut raw);
            return Err(VaultError::Keyring(
                "Preserved unrecognized vault.bin.tmp; move it aside before unlocking.".into(),
            ));
        };
        let parsed = serde_json::from_slice::<CredentialVault>(body);
        super::zeroize_bytes(&mut raw);
        Ok(Some(parsed?))
    }

    pub(super) fn load(dir: &Path) -> Result<CredentialVault, VaultError> {
        if !dir.try_exists()? {
            return Ok(CredentialVault::default());
        }
        let _lock = lock_dir(dir)?;
        let path = dir.join("vault.bin");
        let tmp = dir.join("vault.bin.tmp");
        let pending = recover_legacy_tmp(&tmp)?;

        let vault = match fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(recovered) = pending.as_ref() else {
                    return Ok(CredentialVault::default());
                };
                create_entry(recovered, &path)?;
                recovered.clone()
            }
            Err(e) => return Err(e.into()),
            Ok(mut raw) => {
                if let Some(legacy) = raw.strip_prefix(CredentialVault::MAGIC) {
                    let parsed = serde_json::from_slice::<CredentialVault>(legacy);
                    super::zeroize_bytes(&mut raw);
                    let v = parsed?;
                    create_entry(&v, &path)?;
                    v
                } else {
                    let id_res = parse_marker(&raw);
                    super::zeroize_bytes(&mut raw);
                    let id = id_res?;
                    let mut bytes = backend::lookup(id)?;
                    let saved_res: Result<KeyringPayload, _> = serde_json::from_slice(&bytes);
                    let (entries, revision) = match saved_res {
                        Ok(saved) => (saved.entries.into_owned(), saved.revision),
                        Err(err) => {
                            super::zeroize_bytes(&mut bytes);
                            return Err(err.into());
                        }
                    };
                    super::zeroize_bytes(&mut bytes);
                    let v = CredentialVault {
                        entries,
                        ..Default::default()
                    };
                    v.reference.set(Some((id, revision)));
                    v
                }
            }
        };

        if let Some(recovered) = pending {
            if recovered.entries != vault.entries {
                return Err(VaultError::Keyring(
                    "vault.bin.tmp differs from saved vault; resolve manually before unlocking."
                        .into(),
                ));
            }
            let _ = fs::remove_file(&tmp);
        }
        Ok(vault)
    }

    fn encode_payload(vault: &CredentialVault, revision: u128) -> Result<Vec<u8>, VaultError> {
        Ok(serde_json::to_vec(&KeyringPayload {
            revision,
            entries: Cow::Borrowed(&vault.entries),
        })?)
    }

    fn create_entry(vault: &CredentialVault, path: &Path) -> Result<(), VaultError> {
        let id: u128 = rand::random();
        let revision: u128 = rand::random();
        let mut bytes = encode_payload(vault, revision)?;
        let store_res = backend::store(id, &bytes);
        if let Err(err) = store_res {
            super::zeroize_bytes(&mut bytes);
            return Err(err);
        }

        let commit = (|| -> Result<(), VaultError> {
            let mut verify = backend::lookup(id)?;
            let matches = verify == bytes;
            super::zeroize_bytes(&mut verify);
            if !matches {
                return Err(VaultError::Keyring(
                    "Could not verify the saved keyring entry.".into(),
                ));
            }
            let mut marker = Vec::with_capacity(24);
            marker.extend_from_slice(KEY_HEADER);
            marker.extend_from_slice(&id.to_be_bytes());
            crate::util::write_private_atomic(path, &marker)?;
            Ok(())
        })();
        super::zeroize_bytes(&mut bytes);
        if let Err(err) = commit {
            backend::clear(id);
            return Err(err);
        }
        vault.reference.set(Some((id, revision)));
        Ok(())
    }

    pub(super) fn save(vault: &CredentialVault, dir: &Path) -> Result<(), VaultError> {
        fs::create_dir_all(dir)?;
        let _lock = lock_dir(dir)?;
        let path = dir.join("vault.bin");
        if fs::symlink_metadata(dir.join("vault.bin.tmp")).is_ok() {
            return Err(VaultError::Keyring(
                "vault.bin.tmp exists; move or resolve it before saving.".into(),
            ));
        }
        match (vault.reference.get(), fs::read(&path)) {
            (None, Err(e)) if e.kind() == io::ErrorKind::NotFound => create_entry(vault, &path),
            (Some((id, expected_rev)), Ok(raw)) if parse_marker(&raw)? == id => {
                let mut current_bytes = backend::lookup(id)?;
                let current_rev = match serde_json::from_slice::<KeyringPayload>(&current_bytes) {
                    Ok(current) => current.revision,
                    Err(err) => {
                        super::zeroize_bytes(&mut current_bytes);
                        return Err(err.into());
                    }
                };
                super::zeroize_bytes(&mut current_bytes);
                if current_rev != expected_rev {
                    return Err(VaultError::Crypto(
                        "Saved credentials changed elsewhere. Reopen Crystal before saving.".into(),
                    ));
                }
                let next_rev: u128 = rand::random();
                let mut next_bytes = encode_payload(vault, next_rev)?;
                let res = backend::store(id, &next_bytes);
                super::zeroize_bytes(&mut next_bytes);
                res?;
                vault.reference.set(Some((id, next_rev)));
                Ok(())
            }
            (_, Err(e)) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Err(VaultError::Crypto(
                "Saved credentials changed elsewhere. Reopen Crystal before saving.".into(),
            )),
        }
    }

    pub(super) fn run_helper(
        mut cmd: Command,
        input: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Vec<u8>, VaultError> {
        let (mut local, remote) = UnixStream::pair()?;
        local.set_nonblocking(true)?;
        cmd.stdin(if input.is_some() {
            Stdio::from(OwnedFd::from(remote.try_clone()?))
        } else {
            Stdio::null()
        })
        .stdout(Stdio::from(OwnedFd::from(remote)))
        .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|_| VaultError::Keyring(UNAVAILABLE_MSG.into()))?;
        drop(cmd);

        let deadline = Instant::now() + timeout;
        let mut pending = input.unwrap_or_default();
        let mut closed_in = false;
        let mut closed_out = false;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];

        let outcome = (|| loop {
            if Instant::now() >= deadline {
                return Err(VaultError::Keyring(
                    "Desktop keyring timed out. Unlock it and retry, or use session-only sign-in."
                        .into(),
                ));
            }
            let mut progressed = false;
            if !pending.is_empty() {
                match local.write(pending) {
                    Ok(0) => return Err(VaultError::Keyring(UNAVAILABLE_MSG.into())),
                    Ok(n) => {
                        pending = &pending[n..];
                        progressed = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(VaultError::Keyring(UNAVAILABLE_MSG.into())),
                }
            }
            if pending.is_empty() && !closed_in {
                let _ = local.shutdown(Shutdown::Write);
                closed_in = true;
            }
            if !closed_out {
                match local.read(&mut buf) {
                    Ok(0) => closed_out = true,
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        progressed = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(VaultError::Keyring(UNAVAILABLE_MSG.into())),
                }
            }
            if let Some(status) = child.try_wait()? {
                if !status.success() || !pending.is_empty() {
                    return Err(VaultError::Keyring(UNAVAILABLE_MSG.into()));
                }
                if closed_out {
                    return Ok(());
                }
            }
            if !progressed {
                std::thread::sleep(Duration::from_millis(10));
            }
        })();

        super::zeroize_bytes(&mut buf);
        if let Err(err) = outcome {
            super::zeroize_bytes(&mut out);
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok(out)
    }

    pub(super) fn resolve_secret_tool_in_dirs(
        fixed_paths: &[&Path],
        path_var: Option<&std::ffi::OsStr>,
    ) -> Option< std::path::PathBuf > {
        for cand in fixed_paths {
            if cand.is_file() {
                return Some((*cand).to_path_buf());
            }
        }
        let path_os = path_var?;
        for dir in std::env::split_paths(path_os) {
            if !dir.is_absolute() {
                continue;
            }
            let cand = dir.join("secret-tool");
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return Some(cand);
            }
        }
        None
    }

    #[cfg(not(test))]
    mod backend {
        use super::*;

        fn invoke(action: &str, id: u128, input: Option<&[u8]>) -> Result<Vec<u8>, VaultError> {
            let fixed = [
                Path::new("/usr/bin/secret-tool"),
                Path::new("/run/current-system/sw/bin/secret-tool"),
                Path::new("/app/bin/secret-tool"),
                Path::new("/usr/local/bin/secret-tool"),
            ];
            let helper = resolve_secret_tool_in_dirs(&fixed, std::env::var_os("PATH").as_deref())
                .ok_or_else(|| {
                    VaultError::Keyring(format!(
                        "Install libsecret (`secret-tool`) for saved sign-in. {UNAVAILABLE_MSG}"
                    ))
                })?;
            let mut cmd = Command::new(helper);
            cmd.arg(action);
            if input.is_some() {
                cmd.args(["--label", "Crystal Launcher accounts"]);
            }
            cmd.args([
                "application",
                "crystal-launcher",
                "vault",
                &format!("{id:032x}"),
            ]);
            run_helper(cmd, input, Duration::from_secs(5))
        }

        pub(super) fn lookup(id: u128) -> Result<Vec<u8>, VaultError> {
            invoke("lookup", id, None)
        }
        pub(super) fn store(id: u128, bytes: &[u8]) -> Result<(), VaultError> {
            invoke("store", id, Some(bytes)).map(|_| ())
        }
        pub(super) fn clear(id: u128) {
            let _ = invoke("clear", id, None);
        }
    }

    #[cfg(test)]
    mod backend {
        use super::*;
        use std::cell::RefCell;
        use std::collections::HashMap;

        thread_local! {
            static MOCK: RefCell<HashMap<u128, Vec<u8>>> = RefCell::default();
        }
        pub(super) fn lookup(id: u128) -> Result<Vec<u8>, VaultError> {
            MOCK.with_borrow(|m| m.get(&id).cloned())
                .ok_or_else(|| VaultError::Keyring(UNAVAILABLE_MSG.into()))
        }
        pub(super) fn store(id: u128, bytes: &[u8]) -> Result<(), VaultError> {
            MOCK.with_borrow_mut(|m| {
                m.insert(id, bytes.to_vec());
            });
            Ok(())
        }
        pub(super) fn clear(id: u128) {
            MOCK.with_borrow_mut(|m| {
                m.remove(&id);
            });
        }
    }
}

// RFC 6238 TOTP (SHA-1, 6 digits, 30-second step)

fn normalize_creds_totp(creds: &mut AccountCredentials) {
    if let Some(mut raw) = creds.totp_secret.take() {
        let normalized = normalize_totp_secret(&raw);
        zeroize_string(&mut raw);
        creds.totp_secret = normalized;
    }
}

fn percent_decode_query_value(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    zeroize_bytes(&mut out);
                    return None;
                }
                let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                else {
                    zeroize_bytes(&mut out);
                    return None;
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(s) => Some(s),
        Err(err) => {
            let mut invalid = err.into_bytes();
            zeroize_bytes(&mut invalid);
            None
        }
    }
}

fn canonicalize_base32(raw: &str) -> Option<String> {
    let mut canonical = String::with_capacity(raw.len());
    let mut saw_padding = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            zeroize_string(&mut canonical);
            return None;
        }
        let upper = ch.to_ascii_uppercase();
        if matches!(upper, 'A'..='Z' | '2'..='7') {
            canonical.push(upper);
        } else {
            zeroize_string(&mut canonical);
            return None;
        }
    }
    if canonical.is_empty() {
        return None;
    }
    let Some(mut decoded) = decode_base32(&canonical) else {
        zeroize_string(&mut canonical);
        return None;
    };
    let valid = !decoded.is_empty();
    zeroize_bytes(&mut decoded);
    if valid {
        Some(canonical)
    } else {
        zeroize_string(&mut canonical);
        None
    }
}

/// Normalize a user-supplied TOTP secret into canonical uppercase Base32 (no whitespace,
/// hyphens, or `=` padding).
///
/// Accepts both raw Base32 keys (case-insensitive, ignoring whitespace/hyphens/trailing `=`)
/// and `otpauth://totp/...?...&secret=...` authenticator URIs with percent-decoding.
pub fn normalize_totp_secret(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
    {
        let rest = &trimmed[10..];
        let (otp_type, after_type) = rest.split_once('/')?;
        if !otp_type.eq_ignore_ascii_case("totp") {
            return None;
        }
        let (_, query_and_frag) = after_type.split_once('?')?;
        let query = query_and_frag
            .split_once('#')
            .map_or(query_and_frag, |(q, _)| q);
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim().eq_ignore_ascii_case("secret")
            {
                let mut decoded = percent_decode_query_value(v)?;
                let norm = canonicalize_base32(&decoded);
                zeroize_string(&mut decoded);
                return norm;
            }
        }
        return None;
    }
    canonicalize_base32(trimmed)
}

/// Compute a live 6-digit RFC 6238 TOTP preview and seconds remaining (`1..=30`) in the current
/// 30-second step for a raw Base32 secret or `otpauth://totp/...` URI.
pub fn preview_totp(input: &str) -> Option<(String, u64)> {
    preview_totp_at(input, unix_now_secs())
}

/// Deterministic helper for [`preview_totp`] at an explicit Unix timestamp.
pub fn preview_totp_at(input: &str, unix_secs: u64) -> Option<(String, u64)> {
    let code = generate_totp(input, unix_secs)?;
    let remaining = 30 - (unix_secs % 30);
    Some((code, remaining))
}

pub fn generate_totp(base32_secret: &str, unix_secs: u64) -> Option<String> {
    let mut normalized = normalize_totp_secret(base32_secret)?;
    let mut key = match decode_base32(&normalized) {
        Some(k) => k,
        None => {
            zeroize_string(&mut normalized);
            return None;
        }
    };
    zeroize_string(&mut normalized);
    if key.is_empty() {
        return None;
    }
    let counter = (unix_secs / 30).to_be_bytes();
    let mut digest = hmac_sha1(&key, &counter);
    zeroize_bytes(&mut key);
    let offset = (digest[19] & 0x0F) as usize;
    let bin = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    zeroize_bytes(&mut digest);
    Some(format!("{:06}", bin % 1_000_000))
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u8;
    for ch in input.chars() {
        if ch == '=' || ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha1::new();
        h.update(key);
        let mut hashed = h.finalize();
        k_block[..20].copy_from_slice(&hashed);
        zeroize_bytes(&mut hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    zeroize_bytes(&mut k_block);

    let mut inner = Sha1::new();
    inner.update(&ipad);
    inner.update(msg);
    zeroize_bytes(&mut ipad);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_hash);
    outer.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_dpapi_roundtrip_never_writes_plaintext() {
        let dir = std::env::temp_dir().join(format!("crystal-vault-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut vault = CredentialVault::default();
        vault.set(
            "main",
            AccountCredentials {
                se_id: "adventurer".into(),
                se_password: "SuperSecretPassword!".into(),
                pol_password: "PolPass123".into(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            },
        );
        vault.save(&dir).unwrap();

        let raw = std::fs::read(dir.join("vault.bin")).unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(
            !raw_str.contains("SuperSecretPassword!"),
            "OS vault on disk must never contain plaintext passwords"
        );
        let dbg = format!("{vault:?} {:?}", vault.get("main").unwrap());
        assert!(
            !dbg.contains("SuperSecretPassword!") && !dbg.contains("PolPass123"),
            "Debug formatting must never leak credentials"
        );

        let loaded = CredentialVault::load_or_default(&dir).unwrap();
        assert_eq!(loaded.get("main"), vault.get("main"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_vault_migrates_legacy_plaintext_and_enforces_helper_timeout() {
        let dir = std::env::temp_dir().join(format!("crystal-vlt-mig-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = br#"CRV2VLT1{"entries":{"alt":{"pol_password":"OldPassword"}}}"#;
        std::fs::write(dir.join("vault.bin"), legacy).unwrap();

        let loaded = CredentialVault::load_or_default(&dir).unwrap();
        assert_eq!(loaded.get("alt").unwrap().pol_password, "OldPassword");
        let on_disk = std::fs::read(dir.join("vault.bin")).unwrap();
        assert!(on_disk.starts_with(b"CRV2KEY1"));
        assert!(!String::from_utf8_lossy(&on_disk).contains("OldPassword"));

        let mut hang = std::process::Command::new("/bin/sleep");
        hang.arg("15");
        let start = std::time::Instant::now();
        assert!(linux_keyring::run_helper(
            hang,
            Some(b"hello"),
            std::time::Duration::from_millis(80),
        )
        .is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));

        // Verify PATH lookup finds custom secret-tool binary (e.g. Nix/Homebrew/user profile).
        let bin_dir = dir.join("custom-bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_st = bin_dir.join("secret-tool");
        std::fs::write(&fake_st, b"#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_st, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let resolved = linux_keyring::resolve_secret_tool_in_dirs(
            &[Path::new("/nonexistent/secret-tool")],
            Some(bin_dir.as_os_str()),
        );
        assert_eq!(resolved.as_deref(), Some(fake_st.as_path()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_enforces_domain_entropy_and_transparently_reads_legacy_null_entropy() {
        let legacy_sealed = protect_bytes_with_entropy(b"legacy-vault-json", None).unwrap();
        // Domain-separated decrypt alone must reject null-entropy blob...
        assert!(unprotect_bytes_with_entropy(&legacy_sealed, Some(VAULT_DPAPI_ENTROPY)).is_err());
        // ...while `unprotect_bytes` transparently falls back and recovers existing vaults!
        assert_eq!(unprotect_bytes(&legacy_sealed).unwrap(), b"legacy-vault-json");

        // Newly sealed vaults reject null-entropy callers (`CryptUnprotectData(..., NULL, ...)`).
        let v2_sealed = protect_bytes(b"v2-entropy-vault").unwrap();
        assert!(unprotect_bytes_with_entropy(&v2_sealed, None).is_err());
        assert_eq!(unprotect_bytes(&v2_sealed).unwrap(), b"v2-entropy-vault");
    }

    #[test]
    fn rfc6238_totp_matches_known_test_vector() {
        // RFC 6238 / RFC 4226 SHA-1 test secret "12345678901234567890" in Base32 at T=59s -> 287082
        let code = generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287082");
    }

    #[test]
    fn normalize_and_preview_totp_handles_raw_base32_and_otpauth_uris() {
        // Raw Base32 with spaces, hyphens, lowercase, and trailing padding
        assert_eq!(
            normalize_totp_secret("  gezd-gnbv gy3t-qojq gezd-gnbv gy3t-qojq====  ").as_deref(),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );

        // Standard otpauth://totp URI with issuer, percent-encoded secret padding, and fragment
        let uri = "otpauth://totp/Square%20Enix:adventurer?issuer=Square%20Enix&secret=gezd%2Dgnbv%20gy3tqojqgezdgnbvgy3tqojq%3D%3D&digits=6&period=30#frag";
        assert_eq!(
            normalize_totp_secret(uri).as_deref(),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );
        assert_eq!(generate_totp(uri, 59).as_deref(), Some("287082"));

        // Case-insensitive scheme and query key + '+' decoded as space
        let uri_upper = "OTPAUTH://TOTP/FFXI?SECRET=GEZD+GNBV+GY3T+QOJQ+GEZD+GNBV+GY3T+QOJQ";
        assert_eq!(
            normalize_totp_secret(uri_upper).as_deref(),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );

        // preview_totp_at reports exact code and remaining seconds in 1..=30
        assert_eq!(preview_totp_at(uri, 59), Some(("287082".into(), 1)));
        assert_eq!(preview_totp_at(uri, 30), Some(("287082".into(), 30)));
        assert_eq!(preview_totp_at(uri, 45), Some(("287082".into(), 15)));

        // Live preview_totp returns 6 ASCII digits and remaining in 1..=30
        let (live_code, live_rem) = preview_totp(uri).expect("live preview");
        assert_eq!(live_code.len(), 6);
        assert!(live_code.bytes().all(|b| b.is_ascii_digit()));
        assert!((1..=30).contains(&live_rem));

        // Reject invalid inputs: empty, too short (<1 byte), bad Base32 chars, mid padding,
        // HOTP URIs, missing secret param, malformed percent encoding
        assert_eq!(normalize_totp_secret(""), None);
        assert_eq!(normalize_totp_secret("   "), None);
        assert_eq!(normalize_totp_secret("A"), None);
        assert_eq!(normalize_totp_secret("JBSW=Y3DP"), None);
        assert_eq!(normalize_totp_secret("0189INVALID"), None);
        assert_eq!(
            normalize_totp_secret("otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQ"),
            None
        );
        assert_eq!(
            normalize_totp_secret("otpauth://totp/Test?issuer=SquareEnix"),
            None
        );
        assert_eq!(
            normalize_totp_secret("otpauth://totp/Test?secret=GEZD%ZZGNBV"),
            None
        );
        assert_eq!(preview_totp("not-valid-0189"), None);

        // Vault set / set_temporary / merge all persist normalized Base32
        let mut vault = CredentialVault::default();
        vault.set(
            "acct-uri",
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: String::new(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: Some(uri.into()),
            },
        );
        assert_eq!(
            vault.get("acct-uri").and_then(|c| c.totp_secret.as_deref()),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );

        vault.merge(
            "acct-uri",
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: String::new(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: Some("  jbsw-y3dp ehpk-3pxp ".into()),
            },
        );
        assert_eq!(
            vault.get("acct-uri").and_then(|c| c.totp_secret.as_deref()),
            Some("JBSWY3DPEHPK3PXP")
        );

        vault.set_temporary(
            "acct-tmp",
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: String::new(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: Some("otpauth://totp/Tmp?secret=jbswy3dpehpk3pxp".into()),
            },
        );
        assert_eq!(
            vault.get("acct-tmp").and_then(|c| c.totp_secret.as_deref()),
            Some("JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn vault_save_refuses_overwrite_when_access_error_set_and_preserves_existing_file() {
        let dir = crate::util::TestDir::new("vault-access-err");
        let sentinel = b"CRV2VLT1-CORRUPT-OR-UNREADABLE-SENTINEL";
        let vault_path = dir.join("vault.bin");
        std::fs::write(&vault_path, sentinel).unwrap();

        let mut vault = CredentialVault {
            access_error: Some("DPAPI decrypt failed".into()),
            ..Default::default()
        };
        vault.set_temporary(
            "acct-1",
            AccountCredentials {
                se_id: "hero".into(),
                se_password: "secret".into(),
                pol_password: String::new(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: None,
            },
        );
        let err = vault.save(dir.path()).expect_err("save must fail when access_error is set");
        assert!(matches!(err, VaultError::Keyring(_)));
        assert_eq!(
            std::fs::read(&vault_path).unwrap(),
            sentinel,
            "existing vault.bin must never be overwritten while access_error is set"
        );
    }

    #[test]
    fn merge_temporary_preserves_partial_fields_and_unlock_transfers_them() {
        let mut vault = CredentialVault {
            access_error: Some("locked".into()),
            ..Default::default()
        };
        vault.set_temporary(
            "acct-1",
            AccountCredentials {
                se_id: "hero".into(),
                se_password: "SePass!".into(),
                pol_password: String::new(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: None,
            },
        );
        vault.merge_temporary(
            "acct-1",
            AccountCredentials {
                se_id: String::new(),
                se_password: String::new(),
                pol_password: "PolPass!".into(),
                lsb_username: String::new(),
                lsb_password: String::new(),
                totp_secret: None,
            },
        );
        let cur = vault.get("acct-1").unwrap();
        assert_eq!(cur.se_id, "hero");
        assert_eq!(cur.se_password, "SePass!");
        assert_eq!(cur.pol_password, "PolPass!");

        let mut unlocked = CredentialVault::default();
        for (id, creds) in vault.take_temporary() {
            unlocked.merge(id, creds);
        }
        let merged = unlocked.get("acct-1").unwrap();
        assert_eq!(merged.se_password, "SePass!");
        assert_eq!(merged.pol_password, "PolPass!");
    }

    #[cfg(not(windows))]
    #[test]
    fn dpapi_unprotect_returns_error_on_non_windows() {
        assert!(dpapi_unprotect(b"not-plaintext-ciphertext").is_err());
    }

    #[test]
    fn normalize_totp_secret_handles_multibyte_utf8_straddling_byte_10() {
        // Multi-byte UTF-8 characters (2-byte 'é', 3-byte '€', 4-byte '🔑') straddling byte 10.
        for sample in [
            "123456789é",
            "12345678€",
            "1234567🔑",
            "otpauth:/é?secret=JBSWY3DPEHPK3PXP",
            "  123456789é  ",
        ] {
            assert!(!sample.trim().is_char_boundary(10));
            assert_eq!(normalize_totp_secret(sample), None);
            assert_eq!(preview_totp_at(sample, 1_700_000_000), None);
        }
        assert_eq!(
            normalize_totp_secret("OTPAUTH://totp/SquareEnix:hero?secret=JBSWY3DPEHPK3PXP"),
            Some("JBSWY3DPEHPK3PXP".into())
        );
    }
}
