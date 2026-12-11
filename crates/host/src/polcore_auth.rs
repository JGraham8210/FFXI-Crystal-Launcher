//! Headless PlayOnline + Square Enix (+ TOTP / state-27 deferred) authentication state machine
//! driving `polcore.dll`'s `PumpLogin` / `PumpBackground` slots.

use crate::polcore_bridge::win32::{
    pol_call, polcore_free, polcore_malloc, polcore_realloc, PolCoreSession,
    SLOT_ACTIVATE_NET_PROFILE, SLOT_ADD_NET_PROFILE, SLOT_ALLOC_NET_HEADER, SLOT_ENCODE_HOST65,
    SLOT_ENCODE_POL_ID, SLOT_ENCODE_PROXY_HOST65, SLOT_ENCODE_STR258, SLOT_ENCODE_STR258_ALT1,
    SLOT_ENCODE_STR258_ALT2, SLOT_GET_LOGIN_PARAMS, SLOT_INIT_NET_HEADER, SLOT_PUMP_BACKGROUND,
    SLOT_PUMP_LOGIN, SLOT_SET_ALLOCATORS, SLOT_SET_LOGIN_SERVER, SLOT_SET_MEMBER_SLOT,
    SLOT_SET_NET_PROFILE_NAME, SLOT_SET_POL_ID, SLOT_SET_POL_PASSWORD, SLOT_SET_SQEX_AUTH,
    SLOT_SET_STATUS_CB, SLOT_START_LOGIN,
};
use crate::polcore_bridge::{
    describe_pol_error, encode_pol_password_key255, is_otp_or_sqex_auth_error, sqex_password_hash,
    DeferredSqexPoll,
};
use crystal_ipc::{zeroize_byte_slice, zeroize_string_in_place, LogLevel, RetailAuthSpec};
use std::ffi::{c_void, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const ETHERNET_PROFILE_SIZE: usize = 2476;
const NET_PROFILE_NAME: &str = "WindowsNetWork";
const POL_LOGIN_SERVER: &str = "ci000.pol.com";
const POL_CLIENT_PROTOCOL_VERSION: &[u8] = b"46.49\0";

/// Validated, NUL-terminated local auth buffers zeroized automatically on drop.
struct PreparedAuth {
    pol_id_norm: String,
    pol_id_bytes: Vec<u8>,
    se_id_bytes: Vec<u8>,
    pw_hash: [u8; 20],
}

impl Drop for PreparedAuth {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.pol_id_norm);
        zeroize_byte_slice(&mut self.pol_id_bytes);
        zeroize_byte_slice(&mut self.se_id_bytes);
        zeroize_byte_slice(&mut self.pw_hash);
    }
}

/// RAII guard scrubbing `polcore.dll`'s `.data` credential slots (`0x10103310..0x10103340` and
/// `0x100ED858..0x100ED868`) plus all local `PreparedAuth` buffers on EVERY exit path.
struct PolcoreAuthScrubber {
    fn_table: *const usize,
    creds: PreparedAuth,
}

impl Drop for PolcoreAuthScrubber {
    fn drop(&mut self) {
        unsafe {
            let zero_pw = [0u8; 17];
            let _ = pol_call!(
                self.fn_table,
                SLOT_SET_POL_PASSWORD,
                (zero_pw.as_ptr() => *const u8, 0 => i32) -> i8
            );
            let _ = pol_call!(
                self.fn_table,
                SLOT_SET_SQEX_AUTH,
                (0u32 => u32, std::ptr::null() => *const u8, std::ptr::null() => *const u8, std::ptr::null() => *const u8) -> i32
            );
        }
    }
}

enum AttemptOutcome {
    Succeeded,
    Failed(i32),
}

fn clean_six_digit_otp(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_string())
        .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_digit()))
}

fn prompt_six_digit_otp<FOtp: FnMut() -> Option<String>>(wait_otp: &mut FOtp) -> Option<String> {
    let mut raw = wait_otp()?;
    let trimmed = clean_six_digit_otp(Some(&raw));
    zeroize_string_in_place(&mut raw);
    trimmed
}

fn validate_and_prepare_auth(auth: &RetailAuthSpec) -> Result<PreparedAuth, String> {
    let mut creds = PreparedAuth {
        pol_id_norm: auth.pol_id.trim().to_ascii_uppercase(),
        pol_id_bytes: Vec::new(),
        se_id_bytes: Vec::new(),
        pw_hash: [0u8; 20],
    };
    if creds.pol_id_norm.len() != 8 {
        return Err(format!(
            "Invalid PlayOnline ID length ({}, expected 8 chars like ABCD1234)",
            creds.pol_id_norm.len()
        ));
    }
    if auth.pol_password.is_empty() {
        return Err("Missing PlayOnline password in credential vault".into());
    }
    if auth.pol_password.len() > 15 {
        return Err(format!(
            "PlayOnline password is {} characters (PlayOnline passwords are at most 15 characters — verify you did not enter your Square Enix password in the PlayOnline password field)",
            auth.pol_password.len()
        ));
    }
    if !auth.defer_sqex_auth && (auth.se_id.trim().is_empty() || auth.se_password.is_empty()) {
        return Err("Missing Square Enix ID or password in credential vault".into());
    }
    creds.pol_id_bytes = creds.pol_id_norm.as_bytes().to_vec();
    if creds.pol_id_bytes.contains(&0) {
        return Err("PlayOnline ID contains interior NUL".into());
    }
    creds.pol_id_bytes.push(0);

    if !auth.defer_sqex_auth {
        creds.se_id_bytes = auth.se_id.trim().as_bytes().to_vec();
        if creds.se_id_bytes.contains(&0) {
            return Err("Square Enix ID contains interior NUL".into());
        }
        creds.se_id_bytes.push(0);
        creds.pw_hash = sqex_password_hash(&auth.se_password);
    }
    Ok(creds)
}

/// Apply Square Enix ID, password hash, and optional 6-digit OTP to `polcore.dll` (slot 1502),
/// volatile-zeroizing transient OTP bytes immediately after the call. Returns `sqex_mode` (1 or 2).
unsafe fn apply_sqex_auth_with_otp(
    fn_table: *const usize,
    se_id_bytes: &[u8],
    pw_hash: &[u8; 20],
    otp: Option<String>,
) -> u32 {
    let mut otp_bytes: Option<Vec<u8>> = otp.and_then(|mut s| {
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
        None => (1u32, c"".as_ptr().cast::<u8>()),
    };
    unsafe {
        let _ = pol_call!(
            fn_table,
            SLOT_SET_SQEX_AUTH,
            (sqex_mode => u32, se_id_bytes.as_ptr() => *const u8, pw_hash.as_ptr() => *const u8, otp_ptr => *const u8) -> i32
        );
    }
    if let Some(ref mut b) = otp_bytes {
        zeroize_byte_slice(b);
    }
    sqex_mode
}

impl PolCoreSession {
    /// Register heap allocators, build the exact 2476-byte Ethernet profile (`app.dll!sub_10134F06`),
    /// and bind PlayOnline member credentials.
    unsafe fn setup_ethernet_profile_and_pol_creds(
        &self,
        pol_id_bytes: &[u8],
        pol_password: &str,
    ) -> Result<(), String> {
        let c_prof_name = CString::new(NET_PROFILE_NAME).unwrap();
        let c_empty = CString::new("").unwrap();
        let c_server = CString::new(POL_LOGIN_SERVER).unwrap();
        let tbl = self.fn_table;

        unsafe {
            type FnMalloc = unsafe extern "C" fn(usize) -> *mut c_void;
            type FnFree = unsafe extern "C" fn(*mut c_void);
            type FnRealloc = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
            pol_call!(tbl, SLOT_SET_STATUS_CB, (std::ptr::null() => *const c_void) -> ());
            pol_call!(
                tbl,
                SLOT_SET_ALLOCATORS,
                (
                    polcore_malloc as FnMalloc => FnMalloc,
                    polcore_free as FnFree => FnFree,
                    polcore_realloc as FnRealloc => FnRealloc
                ) -> ()
            );

            let mut hdr_ptr: *mut c_void = std::ptr::null_mut();
            let mut hdr_sz: u32 = 0;
            let rc_alloc = pol_call!(
                tbl,
                SLOT_ALLOC_NET_HEADER,
                (&mut hdr_ptr => *mut *mut c_void, &mut hdr_sz => *mut u32) -> i32
            );
            if rc_alloc < 0 {
                return Err(format!("AllocNetHeader failed: {}", describe_pol_error(rc_alloc)));
            }
            let rc_init = pol_call!(tbl, SLOT_INIT_NET_HEADER, () -> i32);
            if rc_init < 0 {
                return Err(format!("InitNetHeader failed: {}", describe_pol_error(rc_init)));
            }

            let mut profile = vec![0u8; ETHERNET_PROFILE_SIZE];
            let p_prof = profile.as_mut_ptr();
            let p_name = c_prof_name.as_ptr() as *const u8;
            let p_empty = c_empty.as_ptr() as *const u8;
            let _ = pol_call!(tbl, SLOT_ENCODE_STR258, (p_prof.add(8) => *mut u8, p_name => *const u8) -> i32);
            profile[268..272].copy_from_slice(&1u32.to_le_bytes()); // transport = Ethernet
            let _ = pol_call!(tbl, SLOT_ENCODE_STR258_ALT1, (p_prof.add(272) => *mut u8, p_empty => *const u8) -> i32);
            let _ = pol_call!(tbl, SLOT_ENCODE_STR258_ALT2, (p_prof.add(662) => *mut u8, p_empty => *const u8) -> i32);
            profile[1368..1372].copy_from_slice(&1u32.to_le_bytes()); // no proxy
            let _ = pol_call!(tbl, SLOT_ENCODE_PROXY_HOST65, (p_prof.add(1372) => *mut u8, p_empty => *const u8) -> i32);
            let _ = pol_call!(tbl, SLOT_ENCODE_PROXY_HOST65, (p_prof.add(1444) => *mut u8, p_empty => *const u8) -> i32);
            profile[1516..1516 + POL_CLIENT_PROTOCOL_VERSION.len()]
                .copy_from_slice(POL_CLIENT_PROTOCOL_VERSION);

            let rc_add = pol_call!(tbl, SLOT_ADD_NET_PROFILE, (profile.as_ptr() => *const u8) -> i32);
            if rc_add < 0 {
                return Err(format!("AddNetProfile failed: {}", describe_pol_error(rc_add)));
            }

            let mut enc_pol_id = [0u8; 8];
            let _ = pol_call!(tbl, SLOT_ENCODE_POL_ID, (enc_pol_id.as_mut_ptr() => *mut u8, pol_id_bytes.as_ptr() => *const u8) -> i32);
            let mut enc_pol_pw = encode_pol_password_key255(pol_password);
            let mut enc_prof_name = [0u8; 260];
            let _ = pol_call!(tbl, SLOT_ENCODE_STR258, (enc_prof_name.as_mut_ptr() => *mut u8, p_name => *const u8) -> i32);
            let mut enc_server = [0u8; 68];
            let _ = pol_call!(tbl, SLOT_ENCODE_HOST65, (enc_server.as_mut_ptr() => *mut u8, c_server.as_ptr() as *const u8 => *const u8) -> i32);

            let _ = pol_call!(tbl, SLOT_SET_MEMBER_SLOT, (self.home_slot => i32) -> i32);
            let _ = pol_call!(tbl, SLOT_SET_POL_ID, (enc_pol_id.as_ptr() => *const u8) -> i32);
            let _ = pol_call!(tbl, SLOT_SET_POL_PASSWORD, (enc_pol_pw.as_ptr() => *const u8, 1 => i32) -> i8);
            zeroize_byte_slice(&mut enc_pol_id);
            zeroize_byte_slice(&mut enc_pol_pw);
            pol_call!(tbl, SLOT_SET_NET_PROFILE_NAME, (enc_prof_name.as_ptr() => *const u8) -> ());
            pol_call!(tbl, SLOT_SET_LOGIN_SERVER, (enc_server.as_ptr() => *const u8) -> ());
            Ok(())
        }
    }

    /// Hold IRC keepalives at `PumpLogin` state 27 until deferred SQEX credentials arrive, then
    /// apply them into `polcore.dll` and zeroize transient buffers.
    unsafe fn wait_for_deferred_sqex_at_state_27<FReady, FDeferred, FLog>(
        &self,
        scrubber: &mut PolcoreAuthScrubber,
        shutdown_requested: &AtomicBool,
        on_ready_for_sqex: &mut FReady,
        poll_deferred_sqex: &mut FDeferred,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FReady: FnMut(),
        FDeferred: FnMut() -> DeferredSqexPoll,
        FLog: FnMut(LogLevel, &str, String),
    {
        emit_log(
            LogLevel::Info,
            "polcore",
            "Reached PumpLogin state 27 — holding IRC keepalive while waiting for deferred SQEX credentials"
                .into(),
        );
        on_ready_for_sqex();

        let wait_deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if shutdown_requested.load(Ordering::Acquire) {
                return Err("PlayOnline login cancelled".into());
            }
            unsafe {
                self.pump_background_and_check("PlayOnline session disconnected while waiting for OTP window")?;
            }

            match poll_deferred_sqex() {
                DeferredSqexPoll::Pending => {
                    if Instant::now() >= wait_deadline {
                        return Err(
                            "Timed out waiting for deferred Square Enix credentials at state 27"
                                .into(),
                        );
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                DeferredSqexPoll::Cancelled => {
                    return Err("Deferred Square Enix authentication cancelled".into());
                }
                mut ready @ DeferredSqexPoll::Ready { .. } => {
                    let (mut se_id_trimmed, mut fresh_pw_hash, fresh_otp) = match &mut ready {
                        DeferredSqexPoll::Ready {
                            se_id,
                            se_password,
                            otp,
                        } => {
                            let mut trimmed_id = se_id.trim().as_bytes().to_vec();
                            if trimmed_id.is_empty()
                                || trimmed_id.contains(&0)
                                || se_password.is_empty()
                            {
                                zeroize_byte_slice(&mut trimmed_id);
                                drop(ready);
                                return Err(
                                    "Deferred Square Enix credentials are empty or invalid".into(),
                                );
                            }
                            let h = sqex_password_hash(se_password);
                            (trimmed_id, h, clean_six_digit_otp(otp.as_deref()))
                        }
                        _ => unreachable!(),
                    };
                    // Drop immediately so `DeferredSqexPoll::drop` volatile-zeroizes raw strings.
                    drop(ready);

                    zeroize_byte_slice(&mut scrubber.creds.se_id_bytes);
                    scrubber.creds.se_id_bytes.clear();
                    scrubber.creds.se_id_bytes.extend_from_slice(&se_id_trimmed);
                    scrubber.creds.se_id_bytes.push(0);
                    zeroize_byte_slice(&mut se_id_trimmed);

                    scrubber.creds.pw_hash = fresh_pw_hash;
                    zeroize_byte_slice(&mut fresh_pw_hash);

                    let sqex_mode = unsafe {
                        apply_sqex_auth_with_otp(
                            self.fn_table,
                            &scrubber.creds.se_id_bytes,
                            &scrubber.creds.pw_hash,
                            fresh_otp,
                        )
                    };
                    emit_log(
                        LogLevel::Info,
                        "polcore",
                        format!(
                            "Applied deferred SQEX auth (OTP={}) — resuming PumpLogin states 27..30",
                            if sqex_mode == 2 { "yes" } else { "no" }
                        ),
                    );
                    return Ok(());
                }
            }
        }
    }

    /// Drive one `StartLogin(2, params)` -> `PumpLogin` attempt until state 30, negative error,
    /// timeout, or cancellation (pausing at state 27 when `defer_pending` is true).
    unsafe fn pump_login_attempt<FReady, FDeferred, FLog>(
        &self,
        scrubber: &mut PolcoreAuthScrubber,
        defer_pending: &mut bool,
        shutdown_requested: &AtomicBool,
        on_ready_for_sqex: &mut FReady,
        poll_deferred_sqex: &mut FDeferred,
        emit_log: &mut FLog,
    ) -> Result<AttemptOutcome, String>
    where
        FReady: FnMut(),
        FDeferred: FnMut() -> DeferredSqexPoll,
        FLog: FnMut(LogLevel, &str, String),
    {
        unsafe {
            let params = pol_call!(self.fn_table, SLOT_GET_LOGIN_PARAMS, () -> *const c_void);
            let _ = pol_call!(self.fn_table, SLOT_START_LOGIN, (2 => i32, params => *const c_void) -> i32);

            let mut deadline = Instant::now() + Duration::from_secs(45);
            let mut last_state = i32::MIN;

            loop {
                if shutdown_requested.load(Ordering::Acquire) {
                    return Err("PlayOnline login cancelled".into());
                }
                let mut settled = None;
                let mut paused_at_27 = false;
                for _ in 0..4 {
                    let st = pol_call!(self.fn_table, SLOT_PUMP_LOGIN, () -> i32);
                    let _ = pol_call!(self.fn_table, SLOT_PUMP_BACKGROUND, () -> i32);

                    if st != last_state {
                        last_state = st;
                        emit_log(LogLevel::Debug, "polcore", format!("PumpLogin state -> {st}"));
                    }

                    // CRITICAL: Break immediately upon transitioning to state 27 before
                    // another `pump_login()` call can invoke `sub_1001A9B0`!
                    if *defer_pending && st == 27 {
                        paused_at_27 = true;
                        break;
                    }

                    if st == 30 || st < 0 {
                        settled = Some(st);
                        break;
                    }
                }

                if paused_at_27 {
                    self.wait_for_deferred_sqex_at_state_27(
                        scrubber,
                        shutdown_requested,
                        on_ready_for_sqex,
                        poll_deferred_sqex,
                        emit_log,
                    )?;
                    *defer_pending = false;
                    deadline = Instant::now() + Duration::from_secs(45);
                    continue;
                }

                if let Some(st) = settled {
                    return Ok(if st == 30 {
                        AttemptOutcome::Succeeded
                    } else {
                        AttemptOutcome::Failed(st)
                    });
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out waiting for PlayOnline login (stuck at state {last_state})"
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    /// Drive `polcore.dll`'s native headless PlayOnline + Square Enix (+ TOTP) auth machine.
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
        unsafe {
            self.login_headless_with_deferred(
                auth,
                pre_sign_in,
                shutdown_requested,
                wait_otp,
                &mut || {},
                &mut || DeferredSqexPoll::Cancelled,
                emit_log,
            )
        }
    }

    /// Drive `polcore.dll`'s headless auth machine with optional state-27 deferred Square Enix
    /// authentication (`auth.defer_sqex_auth == true`).
    #[expect(
        clippy::too_many_arguments,
        reason = "auth state machine requires distinct shutdown, OTP, ready, deferred-poll, and log callbacks"
    )]
    pub unsafe fn login_headless_with_deferred<FOtp, FReady, FDeferred, FLog>(
        &mut self,
        auth: &RetailAuthSpec,
        pre_sign_in: bool,
        shutdown_requested: &AtomicBool,
        wait_otp: &mut FOtp,
        on_ready_for_sqex: &mut FReady,
        poll_deferred_sqex: &mut FDeferred,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FOtp: FnMut() -> Option<String>,
        FReady: FnMut(),
        FDeferred: FnMut() -> DeferredSqexPoll,
        FLog: FnMut(LogLevel, &str, String),
    {
        if shutdown_requested.load(Ordering::Acquire) {
            return Err("PlayOnline login cancelled".into());
        }
        let creds = validate_and_prepare_auth(auth)?;

        unsafe {
            self.setup_ethernet_profile_and_pol_creds(&creds.pol_id_bytes, &auth.pol_password)?;

            let mut scrubber = PolcoreAuthScrubber {
                fn_table: self.fn_table,
                creds,
            };

            let rc_act = pol_call!(self.fn_table, SLOT_ACTIVATE_NET_PROFILE, () -> i32);
            if rc_act != 1 {
                return Err(format!("ActivateNetProfile failed: {}", describe_pol_error(rc_act)));
            }

            let mut defer_pending = auth.defer_sqex_auth;
            let mut current_otp = if defer_pending {
                None
            } else {
                clean_six_digit_otp(auth.initial_otp.as_deref())
            };

            if !defer_pending && current_otp.is_none() && auth.requires_otp {
                emit_log(
                    LogLevel::Info,
                    "polcore",
                    "Account requires a 6-digit One-Time Password — waiting for OTP input".into(),
                );
                current_otp = prompt_six_digit_otp(wait_otp);
                if current_otp.is_none() {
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

                if defer_pending {
                    let _ = pol_call!(
                        self.fn_table,
                        SLOT_SET_SQEX_AUTH,
                        (0u32 => u32, std::ptr::null() => *const u8, std::ptr::null() => *const u8, std::ptr::null() => *const u8) -> i32
                    );
                    emit_log(
                        LogLevel::Info,
                        "polcore",
                        format!(
                            "Pre-staging headless connection to {} (POL ID {}, deferring SQEX auth until state 27)",
                            POL_LOGIN_SERVER, scrubber.creds.pol_id_norm,
                        ),
                    );
                } else {
                    let sqex_mode = apply_sqex_auth_with_otp(
                        self.fn_table,
                        &scrubber.creds.se_id_bytes,
                        &scrubber.creds.pw_hash,
                        current_otp.take(),
                    );
                    emit_log(
                        LogLevel::Info,
                        "polcore",
                        format!(
                            "Connecting headless to {} (POL ID {}, OTP={})",
                            POL_LOGIN_SERVER,
                            scrubber.creds.pol_id_norm,
                            if sqex_mode == 2 { "yes" } else { "no" }
                        ),
                    );
                }

                let fail_code = match self.pump_login_attempt(
                    &mut scrubber,
                    &mut defer_pending,
                    shutdown_requested,
                    on_ready_for_sqex,
                    poll_deferred_sqex,
                    emit_log,
                )? {
                    AttemptOutcome::Succeeded => {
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
                    AttemptOutcome::Failed(code) => code,
                };

                if is_otp_or_sqex_auth_error(fail_code)
                    && attempt < 2
                    && !shutdown_requested.load(Ordering::Acquire)
                    && !scrubber.creds.se_id_bytes.is_empty()
                {
                    emit_log(
                        LogLevel::Warn,
                        "polcore",
                        format!(
                            "{} — requesting fresh 6-digit One-Time Password",
                            describe_pol_error(fail_code)
                        ),
                    );
                    if let Some(otp) = prompt_six_digit_otp(wait_otp) {
                        current_otp = Some(otp);
                        continue;
                    }
                }
                return Err(describe_pol_error(fail_code));
            }

            Err("PlayOnline authentication failed after maximum retries".into())
        }
    }
}
