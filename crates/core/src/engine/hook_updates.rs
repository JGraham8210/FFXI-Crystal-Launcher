#[cfg(not(test))]
use super::types::EngineAction;
use super::types::HookUpdateMsg;
use super::Engine;
use crate::discovery::{discover_ashita_inis, discover_windower_profiles};
use crate::installer::{
    resolve_windower_install_dir,
    ToolInstallProgress,
};
use crate::tool_updates::{self, HookUpdateState};
use crystal_ipc::HookLayer;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self};
use std::sync::Arc;


use super::updates_tools::resolve_custom_tool_path;

impl Engine {
    pub(super) fn is_hook_updating(&self, hook: HookLayer) -> bool {
        match hook {
            HookLayer::Windower4 => matches!(self.windower_update, HookUpdateState::Updating { .. }),
            HookLayer::Ashita4 => matches!(self.ashita_update, HookUpdateState::Updating { .. }),
            HookLayer::Vanilla => false,
        }
    }

    pub(super) fn is_hook_write_busy(&self, hook: HookLayer) -> bool {
        if self.is_hook_updating(hook) || self.hook_mgr.github_batch_busy {
            return true;
        }
        let tool = match hook {
            HookLayer::Windower4 => crate::hook_manager::HookManagerTool::Windower4,
            HookLayer::Ashita4 => crate::hook_manager::HookManagerTool::Ashita4,
            HookLayer::Vanilla => return false,
        };
        self.hook_mgr.busy_item.as_ref().is_some_and(|(t, _, _)| *t == tool)
    }

    pub(super) fn has_active_hook_host(&self, hook: HookLayer) -> bool {
        if self.running_count() > 0 || self.any_working() {
            return true;
        }
        self.config.accounts.iter().any(|acc| {
            if !self.supervisor.has_host(&acc.id) {
                return false;
            }
            let Some(sess) = self.sessions.get(&acc.id) else {
                return false;
            };
            if sess.shutdown_requested || sess.parked {
                return false;
            }
            match hook {
                HookLayer::Ashita4 => sess.bootstrapped_with_ashita || acc.hook == HookLayer::Ashita4,
                HookLayer::Windower4 => acc.hook == HookLayer::Windower4,
                HookLayer::Vanilla => false,
            }
        })
    }

    pub(super) fn take_pending_hook_launches(&mut self, hook: HookLayer) -> Vec<usize> {
        let mut matched = Vec::new();
        let accounts = &self.config.accounts;
        self.pending_hook_update_launches.retain(|&idx| {
            if accounts.get(idx).is_some_and(|a| a.hook == hook) {
                matched.push(idx);
                false
            } else {
                true
            }
        });
        matched
    }

    pub(super) fn resolved_hook_dir(&self, hook: HookLayer) -> Option<PathBuf> {
        let (cfg_raw, disc_path) = match hook {
            HookLayer::Windower4 => (
                self.config.settings.windower_path.as_deref(),
                self.discovered.windower_hook_dll.as_deref(),
            ),
            HookLayer::Ashita4 => (
                self.config.settings.ashita_path.as_deref(),
                self.discovered.ashita_dll.as_deref(),
            ),
            HookLayer::Vanilla => return None,
        };
        let configured = cfg_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .map(|p| {
                if p.is_dir() {
                    p
                } else {
                    p.parent().map(Path::to_path_buf).unwrap_or(p)
                }
            })
            .filter(|p| p.is_dir());
        configured.or_else(|| {
            disc_path
                .and_then(Path::parent)
                .filter(|p| p.is_dir())
                .map(Path::to_path_buf)
        })
    }

    pub(super) fn resolved_windower_update_dir(&self) -> Option<PathBuf> {
        self.resolved_hook_dir(HookLayer::Windower4).or_else(|| {
            self.find_windower_exe()
                .and_then(|exe| exe.parent().map(PathBuf::from))
        })
    }

    pub(super) fn find_windower_exe(&self) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(ref raw) = self.config.settings.windower_path {
            let p = PathBuf::from(raw.trim());
            if p.is_dir() {
                dirs.push(p);
            } else if let Some(parent) = p.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
        if let Some(ref hook) = self.discovered.windower_hook_dll
            && let Some(parent) = hook.parent()
        {
            dirs.push(parent.to_path_buf());
        }
        let (prefix, _) = self.primary_wine_prefix_and_proton();
        dirs.push(resolve_windower_install_dir(prefix.as_deref(), &self.data_dir));
        dirs.into_iter()
            .map(|d| d.join("Windower.exe"))
            .find(|exe| exe.is_file())
    }

    pub(super) fn resolved_hook_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for raw in [
            self.config.settings.windower_path.as_deref(),
            self.config.settings.ashita_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let p = PathBuf::from(raw);
            let dir = if p.is_dir() {
                p
            } else if let Some(parent) = p.parent() {
                parent.to_path_buf()
            } else {
                continue;
            };
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
        for p in [
            self.discovered.windower_hook_dll.as_deref(),
            self.discovered.ashita_dll.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(parent) = p.parent() {
                let d = parent.to_path_buf();
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
        }
        dirs
    }

    pub(super) fn refresh_hook_profiles(&mut self) {
        self.windower_profiles = discover_windower_profiles(
            self.config.settings.windower_path.as_deref(),
            self.discovered.windower_hook_dll.as_deref(),
        );
        self.ashita_inis = discover_ashita_inis(
            self.config.settings.ashita_path.as_deref(),
            self.discovered.ashita_dll.as_deref(),
        );
    }

    pub(super) fn add_windower_path(&mut self, raw: String) {
        let Some(path) = resolve_custom_tool_path(Some(raw), "Hook.dll", "windower.exe") else {
            self.logs.warn(
                "tools",
                "Ignored saved Windower path because neither Hook.dll nor Windower.exe was found there",
            );
            return;
        };
        if !self.config.settings.windower_paths.contains(&path) {
            self.config.settings.windower_paths.push(path.clone());
            self.save_config();
            self.logs.info("tools", format!("Saved Windower 4 path -> {path}"));
        }
    }

    pub(super) fn set_custom_hook_path(&mut self, hook: HookLayer, raw: Option<String>) {
        let (label, dll_name, exe_name, exe_display) = match hook {
            HookLayer::Windower4 => ("Windower 4", "Hook.dll", "windower.exe", "Windower.exe"),
            HookLayer::Ashita4 => ("Ashita v4", "Ashita.dll", "ashita-cli.exe", "Ashita-cli.exe"),
            HookLayer::Vanilla => return,
        };
        let had_input = raw.as_deref().is_some_and(|s| !s.trim().is_empty());
        let resolved = resolve_custom_tool_path(raw, dll_name, exe_name);
        if had_input && resolved.is_none() {
            self.logs.warn(
                "tools",
                format!(
                    "Ignored custom {label} path because neither {dll_name} nor {exe_display} was found there"
                ),
            );
            return;
        }
        match hook {
            HookLayer::Windower4 => {
                self.config.settings.windower_path = resolved.clone();
                self.pending_windower_plan = None;
            }
            HookLayer::Ashita4 => {
                self.config.settings.ashita_path = resolved.clone();
                self.pending_ashita_plan = None;
            }
            HookLayer::Vanilla => {}
        }
        self.refresh_hook_profiles();
        self.save_config();
        self.refresh_fs_probe_cache();
        self.logs.info(
            "tools",
            match resolved {
                Some(p) => format!("Set custom {label} path -> {p}"),
                None => format!("Cleared custom {label} path (using auto-detection)"),
            },
        );
        #[cfg(not(test))]
        self.dispatch(EngineAction::CheckHookUpdates);
    }

    pub(super) fn check_hook_updates(&mut self) {
        match self.resolved_windower_update_dir() {
            None => {
                self.windower_update = HookUpdateState::NotInstalled;
                self.pending_windower_plan = None;
            }
            Some(dir) if !self.windower_update.is_busy() => {
                self.windower_update = HookUpdateState::Checking;
                let tx = self.hook_update_tx.clone();
                std::thread::Builder::new()
                    .name("crystal-windower-check".into())
                    .spawn(move || {
                        let _ = tx.send(HookUpdateMsg::WindowerChecked(
                            tool_updates::check_windower_updates(&dir),
                        ));
                    })
                    .ok();
            }
            _ => {}
        }
        match self.resolved_hook_dir(HookLayer::Ashita4) {
            None => {
                self.ashita_update = HookUpdateState::NotInstalled;
                self.pending_ashita_plan = None;
            }
            Some(dir) if !self.ashita_update.is_busy() => {
                self.ashita_update = HookUpdateState::Checking;
                let tx = self.hook_update_tx.clone();
                std::thread::Builder::new()
                    .name("crystal-ashita-check".into())
                    .spawn(move || {
                        let _ = tx.send(HookUpdateMsg::AshitaChecked(
                            tool_updates::check_ashita_updates(&dir),
                        ));
                    })
                    .ok();
            }
            _ => {}
        }
    }

    pub(super) fn start_hook_update(&mut self, hook: HookLayer) {
        let (busy, label, dll_label) = match hook {
            HookLayer::Windower4 => (self.windower_update.is_busy(), "Windower 4", "Hook.dll"),
            HookLayer::Ashita4 => (self.ashita_update.is_busy(), "Ashita v4", "Ashita.dll"),
            HookLayer::Vanilla => return,
        };
        if busy
            || self.tool_install_job.as_ref().is_some_and(|j| j.active)
            || self.hook_mgr.github_batch_busy
            || self.hook_mgr.busy_item.is_some()
        {
            return;
        }
        if self.has_active_hook_host(hook) {
            self.logs.warn(
                "tools",
                format!(
                    "Close active or signed-in {} sessions before updating {label} so {dll_label} and plugins aren't locked",
                    if hook == HookLayer::Windower4 { "Windower" } else { "Ashita" }
                ),
            );
            return;
        }
        let dir = match hook {
            HookLayer::Windower4 => self.resolved_windower_update_dir(),
            HookLayer::Ashita4 => self.resolved_hook_dir(HookLayer::Ashita4),
            HookLayer::Vanilla => None,
        };
        let Some(dir) = dir else {
            match hook {
                HookLayer::Windower4 => self.windower_update = HookUpdateState::NotInstalled,
                HookLayer::Ashita4 => self.ashita_update = HookUpdateState::NotInstalled,
                HookLayer::Vanilla => {}
            }
            return;
        };

        let tx = self.hook_update_tx.clone();
        self.logs
            .info("tools", format!("Updating {label} in {}…", dir.display()));
        match hook {
            HookLayer::Windower4 => {
                self.windower_update_cancel.store(false, Ordering::Release);
                let cancel = Arc::clone(&self.windower_update_cancel);
                let cached_plan = self.pending_windower_plan.clone();
                self.windower_update = HookUpdateState::Updating {
                    percent: 5,
                    step: "Preparing Windower 4 update…".into(),
                };
                std::thread::Builder::new()
                    .name("crystal-windower-update".into())
                    .spawn(move || {
                        let plan = match cached_plan {
                            Some(p) if p.windower_dir == dir => p,
                            _ => {
                                let _ = tx.send(HookUpdateMsg::Progress {
                                    hook: HookLayer::Windower4,
                                    percent: 5,
                                    step: "Checking Windower 4 manifest…".into(),
                                });
                                match tool_updates::check_windower_updates(&dir) {
                                    Ok(p) => p,
                                    Err(err) => {
                                        let _ = tx.send(HookUpdateMsg::WindowerDone {
                                            result: Err(err),
                                            version_label: String::new(),
                                            windower_dir: dir,
                                        });
                                        return;
                                    }
                                }
                            }
                        };
                        let version_label = plan.version_label();
                        let res = if !plan.has_updates() {
                            Ok(format!("Windower 4 is already up to date ({version_label})"))
                        } else {
                            let tx_prog = tx.clone();
                            tool_updates::apply_windower_updates(&plan, cancel, |percent, step| {
                                let _ = tx_prog.send(HookUpdateMsg::Progress {
                                    hook: HookLayer::Windower4,
                                    percent,
                                    step,
                                });
                            })
                        };
                        let _ = tx.send(HookUpdateMsg::WindowerDone {
                            result: res,
                            version_label,
                            windower_dir: dir,
                        });
                    })
                    .ok();
            }
            HookLayer::Ashita4 => {
                self.ashita_update_cancel.store(false, Ordering::Release);
                let cancel = Arc::clone(&self.ashita_update_cancel);
                let cached_plan = self.pending_ashita_plan.clone();
                self.ashita_update = HookUpdateState::Updating {
                    percent: 5,
                    step: "Preparing Ashita v4 update…".into(),
                };
                std::thread::Builder::new()
                    .name("crystal-ashita-update".into())
                    .spawn(move || {
                        let plan = match cached_plan {
                            Some(p) if p.ashita_dir == dir => p,
                            _ => {
                                let _ = tx.send(HookUpdateMsg::Progress {
                                    hook: HookLayer::Ashita4,
                                    percent: 5,
                                    step: "Checking Ashita v4 repository…".into(),
                                });
                                match tool_updates::check_ashita_updates(&dir) {
                                    Ok(p) => p,
                                    Err(err) => {
                                        let _ = tx.send(HookUpdateMsg::AshitaDone {
                                            result: Err(err),
                                            version_label: String::new(),
                                        });
                                        return;
                                    }
                                }
                            }
                        };
                        let version_label = plan.version_label();
                        if !plan.needs_update {
                            let _ = tx.send(HookUpdateMsg::AshitaDone {
                                result: Ok(dir.join("Ashita.dll")),
                                version_label,
                            });
                            return;
                        }
                        let (prog_tx, prog_rx) = mpsc::channel::<ToolInstallProgress>();
                        let tx_fwd = tx.clone();
                        let fwd = std::thread::Builder::new()
                            .name("crystal-ashita-prog".into())
                            .spawn(move || {
                                while let Ok(p) = prog_rx.recv() {
                                    if p.active {
                                        let _ = tx_fwd.send(HookUpdateMsg::Progress {
                                            hook: HookLayer::Ashita4,
                                            percent: p.percent,
                                            step: p.step,
                                        });
                                    }
                                }
                            })
                            .ok();
                        let res = tool_updates::apply_ashita_updates(&plan, cancel, prog_tx)
                            .map_err(|e| e.to_string());
                        if let Some(h) = fwd {
                            let _ = h.join();
                        }
                        let _ = tx.send(HookUpdateMsg::AshitaDone {
                            result: res,
                            version_label,
                        });
                    })
                    .ok();
            }
            HookLayer::Vanilla => {}
        }
    }

    pub(super) fn cancel_hook_update(&self, hook: HookLayer) {
        match hook {
            HookLayer::Windower4 => {
                self.windower_update_cancel.store(true, Ordering::Release);
                self.logs.info("tools", "Cancelling Windower 4 update...");
            }
            HookLayer::Ashita4 => {
                self.ashita_update_cancel.store(true, Ordering::Release);
                self.logs.info("tools", "Cancelling Ashita v4 update...");
            }
            HookLayer::Vanilla => {}
        }
    }

    pub(super) fn drain_hook_update_msgs(&mut self) -> (bool, Vec<usize>) {
        let mut changed = false;
        let mut auto_apply_windower = false;
        let mut auto_apply_ashita = false;
        let mut launches = Vec::new();
        while let Ok(msg) = self.hook_update_rx.try_recv() {
            match msg {
                HookUpdateMsg::WindowerChecked(Ok(plan)) => {
                    if plan.has_updates() {
                        let (summary, badge) = plan.summary_and_badge();
                        self.logs
                            .info("tools", format!("Windower 4 update available: {summary}"));
                        self.pending_windower_plan = Some(plan);
                        self.windower_update = HookUpdateState::Available { summary, badge };
                        if self.config.settings.auto_update_hooks
                            && !self.tool_install_job.as_ref().is_some_and(|j| j.active)
                            && !self.has_active_hook_host(HookLayer::Windower4)
                        {
                            auto_apply_windower = true;
                        }
                    } else {
                        let version_label = plan.version_label();
                        self.logs
                            .info("tools", format!("Windower 4 is up to date ({version_label})"));
                        self.pending_windower_plan = None;
                        self.windower_update = HookUpdateState::UpToDate { version_label };
                    }
                }
                HookUpdateMsg::WindowerChecked(Err(err)) => {
                    self.logs
                        .warn("tools", format!("Windower 4 update check failed: {err}"));
                    self.windower_update = HookUpdateState::Error(err);
                }
                HookUpdateMsg::AshitaChecked(Ok(plan)) => {
                    if plan.needs_update {
                        let (summary, badge) = plan.summary_and_badge();
                        self.logs
                            .info("tools", format!("Ashita v4 update available: {summary}"));
                        self.pending_ashita_plan = Some(plan);
                        self.ashita_update = HookUpdateState::Available { summary, badge };
                        if self.config.settings.auto_update_hooks
                            && !self.tool_install_job.as_ref().is_some_and(|j| j.active)
                            && !self.has_active_hook_host(HookLayer::Ashita4)
                        {
                            auto_apply_ashita = true;
                        }
                    } else {
                        let version_label = plan.version_label();
                        self.logs
                            .info("tools", format!("Ashita v4 is up to date ({version_label})"));
                        self.pending_ashita_plan = None;
                        self.ashita_update = HookUpdateState::UpToDate { version_label };
                    }
                }
                HookUpdateMsg::AshitaChecked(Err(err)) => {
                    self.logs
                        .warn("tools", format!("Ashita v4 update check failed: {err}"));
                    self.ashita_update = HookUpdateState::Error(err);
                }
                HookUpdateMsg::Progress {
                    hook,
                    percent,
                    step,
                } => {
                    let state = HookUpdateState::Updating { percent, step };
                    match hook {
                        HookLayer::Windower4 => self.windower_update = state,
                        HookLayer::Ashita4 => self.ashita_update = state,
                        HookLayer::Vanilla => {}
                    }
                }
                HookUpdateMsg::WindowerDone {
                    result,
                    version_label,
                    windower_dir,
                } => {
                    let queued = self.take_pending_hook_launches(HookLayer::Windower4);
                    match result {
                        Ok(summary) => {
                            self.logs.info("tools", summary);
                            self.pending_windower_plan = None;
                            self.windower_update = HookUpdateState::UpToDate { version_label };
                            let hook_dll = crate::util::join_case_insensitive(
                                &windower_dir,
                                std::ffi::OsStr::new("Hook.dll"),
                            );
                            if self.discovered.windower_hook_dll.is_none() && hook_dll.is_file() {
                                self.discovered.windower_hook_dll = Some(hook_dll);
                            }
                            self.refresh_hook_profiles();
                            self.refresh_fs_probe_cache();
                            self.reset_session_status_prefix(&queued, "Updating");
                            launches.extend(queued);
                        }
                        Err(err) => {
                            self.reset_session_status_prefix(&queued, "Updating");
                            self.finish_hook_update_err(HookLayer::Windower4, err);
                        }
                    }
                }
                HookUpdateMsg::AshitaDone {
                    result,
                    version_label,
                } => {
                    let queued = self.take_pending_hook_launches(HookLayer::Ashita4);
                    match result {
                        Ok(dll) => {
                            self.logs.info(
                                "tools",
                                format!("Updated Ashita v4 ({version_label}) at {}", dll.display()),
                            );
                            self.pending_ashita_plan = None;
                            self.ashita_update = HookUpdateState::UpToDate { version_label };
                            if self.discovered.ashita_dll.is_none() && dll.is_file() {
                                self.discovered.ashita_dll = Some(dll);
                            }
                            self.refresh_hook_profiles();
                            self.refresh_fs_probe_cache();
                            self.reset_session_status_prefix(&queued, "Updating");
                            launches.extend(queued);
                        }
                        Err(err) => {
                            self.reset_session_status_prefix(&queued, "Updating");
                            self.finish_hook_update_err(HookLayer::Ashita4, err);
                        }
                    }
                }
            }
            changed = true;
        }
        if auto_apply_windower {
            self.start_hook_update(HookLayer::Windower4);
        }
        if auto_apply_ashita {
            self.start_hook_update(HookLayer::Ashita4);
        }
        (changed, launches)
    }

    fn finish_hook_update_err(&mut self, hook: HookLayer, err: String) {
        let label = match hook {
            HookLayer::Windower4 => "Windower 4",
            HookLayer::Ashita4 => "Ashita v4",
            HookLayer::Vanilla => return,
        };
        if err == "Cancelled" {
            self.logs.info("tools", format!("{label} update cancelled"));
            match hook {
                HookLayer::Windower4 => {
                    self.windower_update = self
                        .pending_windower_plan
                        .as_ref()
                        .map(|p| {
                            let (summary, badge) = p.summary_and_badge();
                            HookUpdateState::Available { summary, badge }
                        })
                        .unwrap_or(HookUpdateState::NotInstalled);
                }
                HookLayer::Ashita4 => {
                    self.ashita_update = self
                        .pending_ashita_plan
                        .as_ref()
                        .map(|p| {
                            let (summary, badge) = p.summary_and_badge();
                            HookUpdateState::Available { summary, badge }
                        })
                        .unwrap_or(HookUpdateState::NotInstalled);
                }
                HookLayer::Vanilla => {}
            }
        } else {
            self.logs
                .warn("tools", format!("{label} update failed: {err}"));
            match hook {
                HookLayer::Windower4 => {
                    self.pending_windower_plan = None;
                    self.windower_update = HookUpdateState::Error(err);
                }
                HookLayer::Ashita4 => {
                    self.pending_ashita_plan = None;
                    self.ashita_update = HookUpdateState::Error(err);
                }
                HookLayer::Vanilla => {}
            }
        }
    }

    // ─── Official installer & launch-tool spawners ───────────────────────────

}
