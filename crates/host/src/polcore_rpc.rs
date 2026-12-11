//! Concurrent PlayOnline lobby RPC scheduler (`polcore.dll`'s 4-slot table) driving
//! post-login session bootstrap, Viewer presence publishing, and Keep-Signed-In game return.

use crate::polcore_bridge::describe_pol_error;
use crate::polcore_hooks::{
    pol_call, pol_call_if, FFXI_APP_ID, SLOT_CLEAR_PUSH_CB, SLOT_GET_CURRENT_APP,
    SLOT_GET_SELECTED_CHAR, SLOT_MESSAGE_NOTICES, SLOT_PUMP_BACKGROUND,
    SLOT_PUMP_CHANGE_MY_STATUS, SLOT_PUMP_CONTENT_LIST, SLOT_PUMP_FRIEND_LIST,
    SLOT_PUMP_GROUP_LIST, SLOT_PUMP_HANDLE_LIST, SLOT_PUMP_MY_STATUS,
    SLOT_START_CHANGE_MY_STATUS, SLOT_START_CONTENT_LIST, SLOT_START_FRIEND_LIST,
    SLOT_START_GROUP_LIST, SLOT_START_HANDLE_LIST, SLOT_START_MY_STATUS, VIEWER_APP_ID,
};
use crate::polcore_session::PolCoreSession;
use crystal_ipc::LogLevel;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// One asynchronous `polcore` RPC entry scheduled on `polcore.dll`'s 4-slot concurrent RPC table.
struct ConcurrentRpcJob<'a> {
    label: &'static str,
    start: Box<dyn FnMut() -> i32 + 'a>,
    poll: Box<dyn FnMut(i32) -> i32 + 'a>,
    required: bool,
    depends_on: Option<usize>,
}

impl PolCoreSession {
    unsafe fn make_simple_rpc<'a>(
        &self,
        label: &'static str,
        start_slot: usize,
        poll_slot: usize,
        required: bool,
    ) -> ConcurrentRpcJob<'a> {
        unsafe {
            let sf: unsafe extern "C" fn() -> i32 = self.slot(start_slot);
            let pf: unsafe extern "C" fn(i32) -> i32 = self.slot(poll_slot);
            ConcurrentRpcJob {
                label,
                start: Box::new(move || sf()),
                poll: Box::new(move |h| pf(h)),
                required,
                depends_on: None,
            }
        }
    }

    unsafe fn make_change_status_rpc<'a>(
        &self,
        label: &'static str,
        required: bool,
        depends_on: Option<usize>,
        start: impl FnMut(unsafe extern "C" fn(i32, i32, i32, i32, i32, i32) -> i32) -> i32 + 'a,
    ) -> ConcurrentRpcJob<'a> {
        unsafe {
            let sf: unsafe extern "C" fn(i32, i32, i32, i32, i32, i32) -> i32 =
                self.slot(SLOT_START_CHANGE_MY_STATUS);
            let pf: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_PUMP_CHANGE_MY_STATUS);
            let mut start = start;
            ConcurrentRpcJob {
                label,
                start: Box::new(move || start(sf)),
                poll: Box::new(move |h| pf(h)),
                required,
                depends_on,
            }
        }
    }

    /// Append friend-list (optional), handle-list, and content-ID RPC jobs shared by
    /// `bootstrap_online_session` and `return_from_game`.
    unsafe fn push_roster_handle_content_jobs<'a>(
        &self,
        batch: &mut Vec<ConcurrentRpcJob<'a>>,
        roster_ok: &'a Cell<bool>,
        include_friends: bool,
        require_core: bool,
        refresh: bool,
    ) {
        unsafe {
            if include_friends
                && self.has_slot(SLOT_START_FRIEND_LIST)
                && self.has_slot(SLOT_PUMP_FRIEND_LIST)
            {
                let sf: unsafe extern "C" fn() -> i32 = self.slot(SLOT_START_FRIEND_LIST);
                let pf: unsafe extern "C" fn(i32) -> i32 = self.slot(SLOT_PUMP_FRIEND_LIST);
                batch.push(ConcurrentRpcJob {
                    label: if refresh { "Friend list refresh" } else { "Friend list sync" },
                    start: Box::new(move || sf()),
                    poll: Box::new(move |h| {
                        let res = pf(h);
                        if res > 0 || res == -261 {
                            roster_ok.set(true);
                        }
                        res
                    }),
                    required: false,
                    depends_on: None,
                });
            }
            batch.push(self.make_simple_rpc(
                if refresh { "Handle list refresh" } else { "Handle list sync" },
                SLOT_START_HANDLE_LIST,
                SLOT_PUMP_HANDLE_LIST,
                require_core,
            ));
            batch.push(self.make_simple_rpc(
                if refresh { "Content ID refresh" } else { "Content ID sync" },
                SLOT_START_CONTENT_LIST,
                SLOT_PUMP_CONTENT_LIST,
                require_core,
            ));
        }
    }

    /// Run up to 4 asynchronous `polcore` start/poll RPCs concurrently using `polcore.dll`'s
    /// 4-slot RPC table (`sub_100188F0` / `&unk_1045BF90`).
    unsafe fn run_concurrent_rpcs<FLog>(
        &self,
        mut jobs: Vec<ConcurrentRpcJob<'_>>,
        shutdown_requested: &AtomicBool,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        #[derive(Clone, Copy)]
        enum SlotState {
            Pending,
            InFlight(i32),
            Done(i32),
        }

        unsafe {
            let mut states = vec![SlotState::Pending; jobs.len()];
            let deadline = Instant::now() + Duration::from_secs(35);

            loop {
                if shutdown_requested.load(Ordering::Acquire) {
                    return Err("PlayOnline sync cancelled".into());
                }
                let mut all_done = true;
                for _ in 0..4 {
                    let bg = pol_call!(self.fn_table, SLOT_PUMP_BACKGROUND, () -> i32);
                    if bg < 0 {
                        return Err(format!(
                            "PlayOnline sync aborted (lobby disconnected): {}",
                            describe_pol_error(bg)
                        ));
                    }

                    let mut in_flight = states
                        .iter()
                        .filter(|s| matches!(s, SlotState::InFlight(_)))
                        .count();

                    for i in 0..jobs.len() {
                        match states[i] {
                            SlotState::Pending if in_flight < 4 => {
                                let dep_ready = jobs[i]
                                    .depends_on
                                    .is_none_or(|dep| matches!(states[dep], SlotState::Done(_)));
                                if !dep_ready {
                                    continue;
                                }
                                let h = (jobs[i].start)();
                                if h >= 0 {
                                    states[i] = SlotState::InFlight(h);
                                    in_flight += 1;
                                } else if h != -256 && h != -12 && h != -2 {
                                    states[i] = SlotState::Done(h);
                                }
                            }
                            SlotState::InFlight(h) => {
                                let rc = (jobs[i].poll)(h);
                                if rc != 0 {
                                    states[i] = SlotState::Done(rc);
                                    in_flight = in_flight.saturating_sub(1);
                                }
                            }
                            _ => {}
                        }
                    }

                    all_done = states.iter().all(|s| matches!(s, SlotState::Done(_)));
                    if all_done {
                        break;
                    }
                }

                if all_done {
                    break;
                }
                if Instant::now() >= deadline {
                    let stuck: Vec<&str> = jobs
                        .iter()
                        .zip(&states)
                        .filter(|(_, s)| !matches!(s, SlotState::Done(_)))
                        .map(|(job, _)| job.label)
                        .collect();
                    return Err(format!(
                        "Timed out waiting for PlayOnline sync ({})",
                        stuck.join(", ")
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }

            for (job, st) in jobs.iter().zip(states) {
                if let SlotState::Done(rc) = st {
                    // `polcore` returns `> 0` for rows loaded or `-261` for completed-empty.
                    let ok = rc > 0 || rc == -261;
                    if !ok {
                        let msg = format!("{} failed: {}", job.label, describe_pol_error(rc));
                        if job.required {
                            return Err(msg);
                        }
                        emit_log(LogLevel::Warn, "polcore", format!("{msg} (continuing)"));
                    }
                }
            }
            Ok(())
        }
    }

    /// Read `(selected_char, current_app)` from `polcore.dll` with safe defaults.
    unsafe fn read_selected_char_and_app(fn_table: *const usize) -> (i32, i32) {
        unsafe {
            let sel = pol_call_if!(fn_table, SLOT_GET_SELECTED_CHAR, () -> i32).unwrap_or(-1);
            let cur_app = pol_call_if!(fn_table, SLOT_GET_CURRENT_APP, () -> i32)
                .map_or(0, |v| (v as u16) as i32);
            (sel, cur_app)
        }
    }

    /// Complete the post-login PlayOnline account RPCs using a pipelined DAG across
    /// `polcore.dll`'s 4 concurrent RPC slots.
    pub(crate) unsafe fn bootstrap_online_session<FLog>(
        &mut self,
        pre_sign_in: bool,
        shutdown_requested: &AtomicBool,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        unsafe {
            let started = Instant::now();
            let _ = pol_call_if!(self.fn_table, SLOT_MESSAGE_NOTICES, (1 => i32) -> i32);

            let roster_ok = Cell::new(false);
            let mut batch: Vec<ConcurrentRpcJob<'_>> = Vec::with_capacity(6);

            let my_status_idx = (self.has_slot(SLOT_START_MY_STATUS)
                && self.has_slot(SLOT_PUMP_MY_STATUS))
            .then(|| {
                let idx = batch.len();
                batch.push(self.make_simple_rpc(
                    "Account status sync",
                    SLOT_START_MY_STATUS,
                    SLOT_PUMP_MY_STATUS,
                    false,
                ));
                idx
            });

            self.push_roster_handle_content_jobs(
                &mut batch,
                &roster_ok,
                pre_sign_in,
                true,
                false,
            );

            if pre_sign_in {
                let fn_table = self.fn_table;
                batch.push(self.make_change_status_rpc(
                    "Viewer presence publish",
                    false,
                    my_status_idx,
                    move |start_change| {
                        let (sel, cur_app) = Self::read_selected_char_and_app(fn_table);
                        if sel < 0 && cur_app == VIEWER_APP_ID {
                            start_change(-2, -2, 1, -2, -1, -2)
                        } else {
                            start_change(
                                -2,
                                if sel >= 0 { -1 } else { -2 },
                                1,
                                -2,
                                -1,
                                VIEWER_APP_ID,
                            )
                        }
                    },
                ));
                if self.has_slot(SLOT_START_GROUP_LIST) && self.has_slot(SLOT_PUMP_GROUP_LIST) {
                    batch.push(self.make_simple_rpc(
                        "Group list sync",
                        SLOT_START_GROUP_LIST,
                        SLOT_PUMP_GROUP_LIST,
                        false,
                    ));
                }
                self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
                self.roster_loaded = roster_ok.get();
            } else {
                batch.push(self.make_change_status_rpc(
                    "FFXI game status registration",
                    true,
                    my_status_idx,
                    |start_change| start_change(-2, -1, 0, -2, -1, FFXI_APP_ID),
                ));
                self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
            }

            emit_log(
                LogLevel::Info,
                "polcore",
                format!(
                    "PlayOnline session ready in {:.2}s (mode={})",
                    started.elapsed().as_secs_f64(),
                    if pre_sign_in { "pipelined-pre-sign-in" } else { "pipelined-cold-app1" }
                ),
            );
            Ok(())
        }
    }

    /// Publish stock PlayOnline Viewer presence (`app = 1000`, clearing any active character slot)
    /// so pre-signed-in and post-game idle sessions match PlayOnline Viewer's main menu state.
    pub unsafe fn publish_viewer_presence<FLog>(
        &self,
        shutdown_requested: &AtomicBool,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        unsafe {
            let (selected_char, cur_app) = Self::read_selected_char_and_app(self.fn_table);
            if selected_char < 0 && cur_app == VIEWER_APP_ID {
                return Ok(());
            }
            let char_arg = if selected_char >= 0 { -1 } else { -2 };
            let jobs = vec![self.make_change_status_rpc(
                "Viewer presence publish",
                false,
                None,
                move |start_change| start_change(-2, char_arg, 1, -2, 0, VIEWER_APP_ID),
            )];
            if let Err(err) = self.run_concurrent_rpcs(jobs, shutdown_requested, emit_log) {
                if shutdown_requested.load(Ordering::Acquire) {
                    return Err(err);
                }
                emit_log(LogLevel::Warn, "polcore", format!("{err} (continuing)"));
            }
            Ok(())
        }
    }

    /// Mirror PlayOnline Viewer's return from `IFFXiEntry::GameStart` when Keep Signed In is
    /// enabled: detach FFXI's push callback, verify the `:51240` session survived, reload
    /// handles + content IDs concurrently, and republish Viewer presence (`app = 1000`).
    pub unsafe fn return_from_game<FLog>(
        &mut self,
        shutdown_requested: &AtomicBool,
        emit_log: &mut FLog,
    ) -> Result<(), String>
    where
        FLog: FnMut(LogLevel, &str, String),
    {
        self.pending_game_status_handle = None;
        unsafe {
            let _ = pol_call_if!(self.fn_table, SLOT_CLEAR_PUSH_CB, (0usize => usize) -> ());
            if !self.is_session_alive() {
                self.logged_in = false;
                return Err("PlayOnline session ended during gameplay".into());
            }
            let _ = pol_call_if!(self.fn_table, SLOT_MESSAGE_NOTICES, (1 => i32) -> i32);

            let roster_ok = Cell::new(false);
            let mut batch: Vec<ConcurrentRpcJob<'_>> = Vec::with_capacity(3);
            self.push_roster_handle_content_jobs(&mut batch, &roster_ok, true, false, true);
            self.run_concurrent_rpcs(batch, shutdown_requested, emit_log)?;
            if roster_ok.get() {
                self.roster_loaded = true;
            }
            self.publish_viewer_presence(shutdown_requested, emit_log)?;
            emit_log(
                LogLevel::Info,
                "polcore",
                "Returned to live PlayOnline session (Keep Signed In active)".into(),
            );
            Ok(())
        }
    }
}
