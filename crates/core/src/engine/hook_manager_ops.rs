//! Engine state, background workers, and dispatch handlers for the Windower 4 & Ashita v4
//! Addon, Plugin & Profile Manager.

use super::poll::{ensure_and_open_dir, open_path_in_shell};
use super::Engine;
use crate::discovery::is_valid_ashita_boot_ini;
use crate::hook_manager::{
    self, is_safe_hook_item_name, GithubInspectReport, GithubUpdateCheckReport,
    GithubUpdateOutcome, HookGithubTracking, HookItemKind, HookManagedItem, HookManagerInventory,
    HookManagerTool, TrackedGithubItem, WindowerProfileSummary,
};
use crate::tool_updates::{find_case_insensitive_dir, find_case_insensitive_file};
use crate::util::{canonicalize_with_tail_no_symlink, is_real_dir, is_real_file, reject_if_symlink};
use crystal_ipc::HookLayer;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

pub(super) enum HookManagerWorkerMsg {
    CatalogFetched(Result<(), String>),
    WindowerInstallDone { kind: HookItemKind, name: String, result: Result<(), String> },
    GithubInspected(Result<GithubInspectReport, String>),
    GithubInstallDone {
        tool: HookManagerTool,
        kind: HookItemKind,
        name: String,
        result: Result<TrackedGithubItem, String>,
    },
    GithubUpdatesChecked {
        report: GithubUpdateCheckReport,
        from_startup: bool,
    },
    GithubUpdateDone {
        name: String,
        result: Result<GithubUpdateOutcome, String>,
    },
    GithubBatchUpdateDone {
        items: Vec<TrackedGithubItem>,
        updated: usize,
        unchanged: usize,
        paused: usize,
        failed: Vec<(String, String)>,
        from_startup: bool,
    },
}

pub(super) struct HookManagerEngineState {
    pub(super) cached: HookManagerInventory,
    selected_ashita_ini: Option<String>,
    catalog_busy: bool,
    pub(super) busy_item: Option<(HookManagerTool, HookItemKind, String)>,
    pub(super) status_notice: Option<(bool, String)>,
    pub(super) tracked_github: Vec<TrackedGithubItem>,
    pub(super) github_inspect_busy: bool,
    pub(super) github_inspect_result: Option<Result<GithubInspectReport, String>>,
    pub(super) github_check_busy: bool,
    pub(super) github_batch_busy: bool,
    pub(super) pending_startup_github_auto_update: bool,
    pub(super) tx: Sender<HookManagerWorkerMsg>,
    rx: Receiver<HookManagerWorkerMsg>,
}

impl HookManagerEngineState {
    pub(super) fn new(data_dir: &Path) -> Self {
        let (tx, rx) = mpsc::channel();
        let tracked_github = hook_manager::load_tracked_github_items(data_dir);
        Self {
            cached: HookManagerInventory::default(),
            selected_ashita_ini: None,
            catalog_busy: false,
            busy_item: None,
            status_notice: None,
            tracked_github,
            github_inspect_busy: false,
            github_inspect_result: None,
            github_check_busy: false,
            github_batch_busy: false,
            pending_startup_github_auto_update: false,
            tx,
            rx,
        }
    }

    fn upsert_tracked_in_memory(&mut self, item: TrackedGithubItem) {
        if let Some(existing) = self
            .tracked_github
            .iter_mut()
            .find(|x| x.matches_item(item.tool, item.kind, &item.name))
        {
            *existing = item;
        } else {
            self.tracked_github.push(item);
        }
    }

    fn upsert_tracked(&mut self, data_dir: &Path, item: TrackedGithubItem) {
        self.upsert_tracked_in_memory(item);
        let _ = hook_manager::save_tracked_github_items(data_dir, &self.tracked_github);
    }

    pub(super) fn sync_inspect_installed_flag(
        &mut self,
        tool: HookManagerTool,
        kind: HookItemKind,
        name: &str,
        installed: bool,
    ) {
        if let Some(Ok(ref mut rep)) = self.github_inspect_result {
            for c in &mut rep.candidates {
                if c.tool == tool && c.kind == kind && c.name.eq_ignore_ascii_case(name) {
                    c.already_installed = installed;
                }
            }
        }
    }

    pub(super) fn any_item_op_busy(&self) -> bool {
        self.busy_item.is_some() || self.github_check_busy || self.github_batch_busy
    }

    pub(super) fn remove_tracked(&mut self, data_dir: &Path, tool: HookManagerTool, kind: HookItemKind, name: &str) {
        let before = self.tracked_github.len();
        self.tracked_github.retain(|x| !x.matches_item(tool, kind, name));
        if self.tracked_github.len() != before {
            let _ = hook_manager::save_tracked_github_items(data_dir, &self.tracked_github);
        }
    }

    pub(super) fn sync_transient_flags(&mut self) {
        self.cached.windower_catalog_busy = self.catalog_busy;
        self.cached.busy_item = self.busy_item.clone();
        self.cached.status_notice = self.status_notice.clone();
        self.cached.github_inspect_busy = self.github_inspect_busy;
        self.cached.github_inspect_result = self.github_inspect_result.clone();
        self.cached.github_check_busy = self.github_check_busy || self.github_batch_busy;
        self.cached.github_batch_busy = self.github_batch_busy;
    }

    pub(super) fn set_notice(&mut self, ok: bool, msg: impl Into<String>) {
        self.status_notice = Some((ok, msg.into()));
        self.sync_transient_flags();
    }
}

fn overlay_github_tracking(
    tool: HookManagerTool,
    items: &mut [HookManagedItem],
    tracked: &[TrackedGithubItem],
) -> (usize, usize) {
    let (mut tracked_installed, mut updates_ready) = (0usize, 0usize);
    for item in items.iter_mut() {
        if !item.installed {
            continue;
        }
        if let Some(tr) = tracked.iter().find(|t| t.matches_item(tool, item.kind, &item.name)) {
            tracked_installed += 1;
            let update_sha = tr.has_update().then(|| tr.latest_remote_sha.clone()).flatten();
            if update_sha.is_some() && tr.pending_capability_review.is_empty() {
                updates_ready += 1;
            }
            if item.url.is_none() {
                item.url = Some(tr.repo_url());
            }
            item.github = Some(HookGithubTracking {
                repo_slug: tr.repo_slug(),
                subpath: tr.subpath.clone(),
                installed_sha: tr.installed_sha.clone(),
                update_available_sha: update_sha,
                compare_url: tr.compare_url(),
                capabilities: tr.approved_capabilities.clone(),
                new_capabilities_warning: tr.pending_capability_review.clone(),
            });
        }
    }
    (tracked_installed, updates_ready)
}

impl Engine {
    pub(super) fn ashita_boot_ini_hint(&self) -> Option<String> {
        self.hook_mgr
            .selected_ashita_ini
            .clone()
            .or_else(|| self.config.accounts.get(self.selected_account).and_then(|a| a.ashita_ini.clone()))
            .or_else(|| self.config.accounts.iter().find_map(|a| a.ashita_ini.clone()))
    }

    fn require_windower_dir(&mut self) -> Option<PathBuf> {
        let dir = self.resolved_windower_update_dir().filter(|d| is_real_dir(d));
        if dir.is_none() {
            self.hook_mgr.set_notice(false, "Windower 4 folder was not found.");
        }
        dir
    }

    /// Re-scan Windower 4 and Ashita v4 inventories on disk into `self.hook_mgr.cached`
    /// so `Engine::snapshot()` performs zero disk I/O.
    pub(super) fn refresh_hook_manager_cache(&mut self) {
        let (w_detected, mut w_items, w_profiles, w_catalog_loaded, w_init_count, w_overlap_count) =
            match self.resolved_windower_update_dir().as_deref() {
                Some(dir) if is_real_dir(dir) => {
                    let (items, profiles, loaded) = hook_manager::scan_windower_inventory(dir);
                    let (init_cnt, overlap_cnt) = hook_manager::windower_init_and_overlap_counts(dir);
                    (true, items, profiles, loaded, init_cnt, overlap_cnt)
                }
                _ => (false, Vec::new(), Vec::new(), false, 0, 0),
            };

        let ini_hint = self.ashita_boot_ini_hint();
        let (a_detected, a_inis, a_sel, a_script, mut a_items, a_addons_en) =
            match self.resolved_hook_dir(HookLayer::Ashita4).as_deref() {
                Some(dir) if is_real_dir(dir) => {
                    let (inis, active, script, items, addons_en) =
                        hook_manager::scan_ashita_inventory(dir, ini_hint.as_deref());
                    (true, inis, active, script, items, addons_en)
                }
                _ => (false, Vec::new(), String::new(), String::new(), Vec::new(), false),
            };
        if a_detected && !a_sel.is_empty() {
            self.hook_mgr.selected_ashita_ini = Some(a_sel.clone());
        }

        let (w_gh, w_upd) = overlay_github_tracking(HookManagerTool::Windower4, &mut w_items, &self.hook_mgr.tracked_github);
        let (a_gh, a_upd) = overlay_github_tracking(HookManagerTool::Ashita4, &mut a_items, &self.hook_mgr.tracked_github);

        self.hook_mgr.cached = HookManagerInventory {
            windower_detected: w_detected,
            windower_items: w_items,
            windower_profiles: w_profiles,
            windower_catalog_loaded: w_catalog_loaded,
            windower_catalog_busy: self.hook_mgr.catalog_busy,
            windower_init_txt_count: w_init_count,
            windower_overlap_count: w_overlap_count,
            ashita_detected: a_detected,
            ashita_boot_inis: a_inis,
            ashita_selected_ini: a_sel,
            ashita_script_name: a_script,
            ashita_items: a_items,
            ashita_addons_plugin_enabled: a_addons_en,
            busy_item: self.hook_mgr.busy_item.clone(),
            status_notice: self.hook_mgr.status_notice.clone(),
            github_inspect_busy: self.hook_mgr.github_inspect_busy,
            github_inspect_result: self.hook_mgr.github_inspect_result.clone(),
            github_check_busy: self.hook_mgr.github_check_busy || self.hook_mgr.github_batch_busy,
            github_batch_busy: self.hook_mgr.github_batch_busy,
            github_updates_available: w_upd + a_upd,
            github_tracked_count: w_gh + a_gh,
        };
    }

    pub(super) fn build_hook_manager_snapshot(&self, scrub: &impl Fn(&str) -> String, masked: bool, ja: bool) -> HookManagerInventory {
        let mut inv = self.hook_mgr.cached.clone();
        if (masked || ja) && let Some((ok, ref msg)) = inv.status_notice {
            let cleaned = scrub(msg);
            inv.status_notice = Some((ok, if ja { crate::locale::status::translate_hook_manager_notice(&cleaned) } else { cleaned }));
        }
        if masked && let Some(Err(ref err)) = inv.github_inspect_result {
            inv.github_inspect_result = Some(Err(scrub(err)));
        }
        inv
    }

    fn drain_ready_hook_launches(&mut self) {
        for layer in [HookLayer::Windower4, HookLayer::Ashita4] {
            if !self.is_hook_write_busy(layer) {
                let queued = self.take_pending_hook_launches(layer);
                if !queued.is_empty() {
                    self.reset_session_status_prefix(&queued, "Updating");
                    self.request_launch_indices(queued);
                }
            }
        }
    }

    pub(super) fn poll_hook_manager_events(&mut self) -> bool {
        let mut changed = false;
        while let Ok(msg) = self.hook_mgr.rx.try_recv() {
            match msg {
                HookManagerWorkerMsg::CatalogFetched(Ok(())) => {
                    self.hook_mgr.catalog_busy = false;
                    self.logs.info("hooks", "Synced official Windower 4 plugin & addon catalog");
                    self.hook_mgr.set_notice(true, "Synced official Windower 4 catalog.");
                    self.refresh_fs_probe_cache();
                }
                HookManagerWorkerMsg::CatalogFetched(Err(err)) => {
                    self.hook_mgr.catalog_busy = false;
                    self.logs.warn("hooks", format!("Windower catalog sync failed: {err}"));
                    self.hook_mgr.set_notice(false, format!("Catalog sync failed: {err}"));
                }
                HookManagerWorkerMsg::WindowerInstallDone { kind, name, result } => {
                    self.hook_mgr.busy_item = None;
                    match result {
                        Ok(()) => {
                            self.hook_mgr.sync_inspect_installed_flag(HookManagerTool::Windower4, kind, &name, true);
                            self.logs.info("hooks", format!("Installed Windower {} '{name}'", kind.label()));
                            self.hook_mgr.set_notice(true, format!("Installed and enabled {} '{name}'.", kind.label()));
                        }
                        Err(err) => {
                            self.logs.warn("hooks", format!("Install Windower {} '{name}' failed: {err}", kind.label()));
                            self.hook_mgr.set_notice(false, format!("Install '{name}' failed: {err}"));
                        }
                    }
                    self.refresh_fs_probe_cache();
                    self.drain_ready_hook_launches();
                }
                HookManagerWorkerMsg::GithubInspected(res) => {
                    self.hook_mgr.github_inspect_busy = false;
                    if let Err(ref err) = res {
                        self.logs.warn("hooks", format!("GitHub repository inspection failed: {err}"));
                    }
                    self.hook_mgr.github_inspect_result = Some(res);
                    self.hook_mgr.sync_transient_flags();
                }
                HookManagerWorkerMsg::GithubInstallDone { tool, kind, name, result } => {
                    self.hook_mgr.busy_item = None;
                    match result {
                        Ok(tracked) => {
                            let slug = tracked.repo_slug();
                            self.hook_mgr.upsert_tracked(&self.data_dir, tracked);
                            self.hook_mgr.sync_inspect_installed_flag(tool, kind, &name, true);
                            self.logs.info("hooks", format!("Installed {} {} '{name}' from GitHub ({slug})", tool.label(), kind.label()));
                            self.hook_mgr.set_notice(true, format!("Installed '{name}' from {slug}."));
                        }
                        Err(err) => {
                            self.logs.warn("hooks", format!("GitHub install '{name}' failed: {err}"));
                            self.hook_mgr.set_notice(false, format!("Install '{name}' failed: {err}"));
                        }
                    }
                    self.refresh_fs_probe_cache();
                    self.drain_ready_hook_launches();
                }
                HookManagerWorkerMsg::GithubUpdatesChecked { report, from_startup } => {
                    self.hook_mgr.github_check_busy = false;
                    // Merge checked remote SHAs by item key without overwriting concurrent installs,
                    // uninstalls, or updates to newer installed commits.
                    for checked in report.updated_items {
                        if let Some(existing) = self
                            .hook_mgr
                            .tracked_github
                            .iter_mut()
                            .find(|x| x.matches_item(checked.tool, checked.kind, &checked.name))
                            && existing.installed_sha.eq_ignore_ascii_case(&checked.installed_sha)
                        {
                            existing.last_checked_unix = checked.last_checked_unix;
                            if existing.latest_remote_sha != checked.latest_remote_sha {
                                existing.pending_capability_review = checked.pending_capability_review;
                            }
                            existing.latest_remote_sha = checked.latest_remote_sha;
                        }
                    }
                    let _ = hook_manager::save_tracked_github_items(&self.data_dir, &self.hook_mgr.tracked_github);
                    self.refresh_hook_manager_cache();
                    let ready = self.hook_mgr.cached.github_updates_available;
                    if ready > 0 && from_startup && self.config.settings.auto_update_github_addons {
                        if self.windower_update.is_busy() || self.ashita_update.is_busy() {
                            self.hook_mgr.pending_startup_github_auto_update = true;
                        } else {
                            self.logs.info("hooks", format!("Found {ready} GitHub addon update(s); starting capability-checked auto-update"));
                            self.update_all_github_addons_action(true);
                        }
                    } else if !from_startup {
                        if !report.failed_repos.is_empty() && ready == 0 {
                            self.hook_mgr.set_notice(false, format!("Could not check GitHub updates for {}.", report.failed_repos.join(", ")));
                        } else if ready > 0 {
                            self.hook_mgr.set_notice(true, format!("Found {ready} GitHub addon update(s)."));
                        } else {
                            self.hook_mgr.set_notice(true, "All GitHub addons are up to date.");
                        }
                    }
                }
                HookManagerWorkerMsg::GithubUpdateDone { name, result } => {
                    self.hook_mgr.busy_item = None;
                    match result {
                        Ok(GithubUpdateOutcome::Updated(tracked)) => {
                            let slug = tracked.repo_slug();
                            self.hook_mgr.upsert_tracked(&self.data_dir, tracked);
                            self.logs.info("hooks", format!("Updated GitHub addon '{name}' ({slug})"));
                            self.hook_mgr.set_notice(true, format!("Updated '{name}' from {slug}."));
                        }
                        Ok(GithubUpdateOutcome::UnchangedSubpath(tracked)) => {
                            self.hook_mgr.upsert_tracked(&self.data_dir, tracked);
                            self.hook_mgr.set_notice(true, format!("'{name}' is already up to date."));
                        }
                        Ok(GithubUpdateOutcome::PausedNewCapabilities { item, added }) => {
                            let caps: Vec<&str> = added.iter().map(|c| c.label()).collect();
                            self.hook_mgr.upsert_tracked(&self.data_dir, item);
                            self.logs.warn("hooks", format!("Paused GitHub update for '{name}': new capabilities ({})", caps.join(", ")));
                            self.hook_mgr.set_notice(false, format!("Update for '{name}' paused: new commit adds {}. Review the diff before updating.", caps.join(", ")));
                        }
                        Err(err) => {
                            self.logs.warn("hooks", format!("GitHub update '{name}' failed: {err}"));
                            self.hook_mgr.set_notice(false, format!("Update '{name}' failed: {err}"));
                        }
                    }
                    self.refresh_fs_probe_cache();
                    self.drain_ready_hook_launches();
                }
                HookManagerWorkerMsg::GithubBatchUpdateDone { items, updated, unchanged, paused, failed, from_startup } => {
                    self.hook_mgr.github_batch_busy = false;
                    if !items.is_empty() {
                        for item in items {
                            self.hook_mgr.upsert_tracked_in_memory(item);
                        }
                        let _ = hook_manager::save_tracked_github_items(&self.data_dir, &self.hook_mgr.tracked_github);
                    }
                    for (item_name, err) in &failed {
                        self.logs.warn("hooks", format!("GitHub batch update '{item_name}' failed: {err}"));
                    }
                    let fail_count = failed.len();
                    self.refresh_fs_probe_cache();
                    if paused > 0 {
                        self.hook_mgr.set_notice(false, format!("Updated {updated}, paused {paused} for capability review."));
                    } else if fail_count > 0 {
                        self.hook_mgr.set_notice(false, format!("Updated {updated}, {fail_count} failed."));
                    } else if !from_startup || updated > 0 {
                        if updated > 0 {
                            self.hook_mgr.set_notice(true, format!("Updated {updated} GitHub addon(s)."));
                        } else if unchanged > 0 && !from_startup {
                            self.hook_mgr.set_notice(true, "All GitHub addons are up to date.");
                        }
                    }
                    self.drain_ready_hook_launches();
                }
            }
            changed = true;
        }
        if self.hook_mgr.pending_startup_github_auto_update
            && !self.windower_update.is_busy()
            && !self.ashita_update.is_busy()
        {
            self.hook_mgr.pending_startup_github_auto_update = false;
            if self.config.settings.auto_update_github_addons && self.hook_mgr.cached.github_updates_available > 0 {
                self.update_all_github_addons_action(true);
                changed = true;
            }
        }
        changed
    }

    pub(super) fn refresh_hook_manager_action(&mut self, fetch_catalog: bool) {
        if !fetch_catalog || !self.hook_mgr.catalog_busy {
            self.hook_mgr.status_notice = None;
        }
        self.refresh_hook_profiles();
        self.refresh_fs_probe_cache();
        if !fetch_catalog || self.hook_mgr.catalog_busy {
            return;
        }
        let Some(dir) = self.require_windower_dir() else { return };
        self.hook_mgr.catalog_busy = true;
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-windower-catalog".into())
            .spawn(move || {
                let _ = tx.send(HookManagerWorkerMsg::CatalogFetched(hook_manager::fetch_windower_catalog(&dir)));
            })
        {
            self.hook_mgr.catalog_busy = false;
            self.hook_mgr.set_notice(false, format!("Catalog sync failed: {err}"));
        }
    }

    pub(super) fn toggle_windower_autoload_action(&mut self, kind: HookItemKind, name: String, enable: bool) {
        let Some(dir) = self.require_windower_dir() else { return };
        match hook_manager::toggle_windower_autoload(&dir, kind, &name, enable) {
            Ok(()) => {
                self.hook_mgr.set_notice(true, format!("{} '{name}'.", if enable { "Enabled" } else { "Disabled" }));
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    /// Download missing `plugins/LuaCore.dll` off the UI thread so installing the XIris Lua addon
    /// never blocks the GPUI thread on network I/O.
    pub(super) fn ensure_windower_luacore_async(&mut self, wdir: PathBuf) {
        if self.is_hook_updating(HookLayer::Windower4) || self.hook_mgr.any_item_op_busy() {
            self.logs.warn(
                "graphics",
                "Windower LuaCore.dll is missing — install LuaCore in Features -> Addons once the current hook task finishes",
            );
            return;
        }
        self.hook_mgr.busy_item = Some((
            HookManagerTool::Windower4,
            HookItemKind::Plugin,
            "LuaCore".into(),
        ));
        self.hook_mgr.sync_transient_flags();
        self.logs.info(
            "graphics",
            "Downloading missing Windower LuaCore.dll in background for XIris addon…",
        );
        let tx = self.hook_mgr.tx.clone();
        let prefer_init_txt = self.config.settings.windower_prefer_init_txt;
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-windower-luacore".into())
            .spawn(move || {
                let result = hook_manager::install_windower_plugin_with_opts(
                    &wdir,
                    "LuaCore",
                    prefer_init_txt,
                );
                let _ = tx.send(HookManagerWorkerMsg::WindowerInstallDone {
                    kind: HookItemKind::Plugin,
                    name: "LuaCore".into(),
                    result,
                });
            })
        {
            self.hook_mgr.busy_item = None;
            self.hook_mgr.sync_transient_flags();
            self.logs.warn(
                "graphics",
                format!("Could not start background LuaCore.dll download: {err}"),
            );
        }
    }

    pub(super) fn install_windower_item_action(&mut self, kind: HookItemKind, name: String) {
        if kind == HookItemKind::PolPlugin || !is_safe_hook_item_name(&name) {
            self.hook_mgr.set_notice(false, "Invalid Windower item name.");
            return;
        }
        if self.is_hook_updating(HookLayer::Windower4) {
            self.hook_mgr.set_notice(false, "Wait for Windower 4 update to finish first.");
            return;
        }
        if self.hook_mgr.any_item_op_busy() {
            self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            return;
        }
        let Some(dir) = self.require_windower_dir() else { return };
        self.hook_mgr.busy_item = Some((HookManagerTool::Windower4, kind, name.clone()));
        self.hook_mgr.status_notice = None;
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        let item_name = name.clone();
        let prefer_init_txt = self.config.settings.windower_prefer_init_txt;
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-windower-item-install".into())
            .spawn(move || {
                let result = match kind {
                    HookItemKind::Plugin => hook_manager::install_windower_plugin_with_opts(
                        &dir,
                        &name,
                        prefer_init_txt,
                    ),
                    HookItemKind::Addon => hook_manager::install_windower_addon_with_opts(
                        &dir,
                        &name,
                        prefer_init_txt,
                    ),
                    HookItemKind::PolPlugin => Err("Windower 4 does not use POL plugins.".into()),
                };
                let _ = tx.send(HookManagerWorkerMsg::WindowerInstallDone { kind, name, result });
            })
        {
            self.hook_mgr.busy_item = None;
            self.hook_mgr.set_notice(false, format!("Install '{item_name}' failed: {err}"));
        }
    }

    pub(super) fn uninstall_windower_item_action(&mut self, kind: HookItemKind, name: String) {
        if self.is_hook_updating(HookLayer::Windower4) {
            self.hook_mgr.set_notice(false, "Wait for Windower 4 update to finish first.");
            return;
        }
        if self.hook_mgr.any_item_op_busy() {
            self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            return;
        }
        if kind == HookItemKind::Plugin && self.has_active_hook_host(HookLayer::Windower4) {
            self.hook_mgr.set_notice(false, "Close running Final Fantasy XI sessions before removing a loaded DLL plugin.");
            return;
        }
        let Some(dir) = self.require_windower_dir() else { return };
        match hook_manager::uninstall_windower_item(&dir, kind, &name) {
            Ok(()) => {
                self.hook_mgr.remove_tracked(&self.data_dir, HookManagerTool::Windower4, kind, &name);
                self.hook_mgr.sync_inspect_installed_flag(HookManagerTool::Windower4, kind, &name, false);
                self.logs.info("hooks", format!("Uninstalled Windower {} '{name}'", kind.label()));
                self.hook_mgr.set_notice(true, format!("Uninstalled '{name}'."));
                self.refresh_fs_probe_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn save_windower_profile_action(
        &mut self,
        profile: WindowerProfileSummary,
        rename_from: Option<String>,
    ) {
        let Some(dir) = self.require_windower_dir() else { return };
        let rename_old = rename_from
            .as_deref()
            .map(str::trim)
            .filter(|old| !old.is_empty() && !old.eq_ignore_ascii_case("Default"));
        match hook_manager::save_windower_profile_with_rename(&dir, &profile, rename_old) {
            Ok(()) => {
                let p = profile.name.trim().to_string();
                let notice = if p.is_empty() {
                    "Saved Windower default profile.".into()
                } else {
                    format!("Saved Windower profile '{p}'.")
                };
                if let Some(old) = rename_old
                    && old != p
                {
                    let rebound_val = (!p.is_empty()).then(|| p.clone());
                    let mut rebound = false;
                    for acc in &mut self.config.accounts {
                        if acc
                            .windower_profile
                            .as_deref()
                            .is_some_and(|cur| cur.eq_ignore_ascii_case(old))
                        {
                            acc.windower_profile = rebound_val.clone();
                            rebound = true;
                        }
                    }
                    if rebound {
                        self.save_config();
                    }
                }
                self.hook_mgr.set_notice(true, notice);
                self.refresh_hook_profiles();
                self.refresh_windower_profile_displays();
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn delete_windower_profile_action(&mut self, name: String) {
        let Some(dir) = self.require_windower_dir() else { return };
        let trimmed = name.trim().to_string();
        match hook_manager::delete_windower_profile(&dir, &trimmed) {
            Ok(()) => {
                let mut cleared = false;
                for acc in &mut self.config.accounts {
                    if acc.windower_profile.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(&trimmed)) {
                        acc.windower_profile = None;
                        cleared = true;
                    }
                }
                if cleared { self.save_config(); }
                self.hook_mgr.set_notice(true, format!("Deleted Windower profile '{trimmed}'."));
                self.refresh_hook_profiles();
                self.refresh_windower_profile_displays();
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn select_ashita_boot_ini_action(&mut self, ini_name: String) {
        if !is_valid_ashita_boot_ini(&ini_name) {
            self.hook_mgr.set_notice(false, "Invalid Ashita boot config filename.");
            return;
        }
        self.hook_mgr.selected_ashita_ini = Some(ini_name.trim().to_string());
        self.hook_mgr.status_notice = None;
        self.refresh_hook_manager_cache();
    }

    fn ashita_script_mutation_busy(&self) -> bool {
        self.is_hook_updating(HookLayer::Ashita4)
            || self.hook_mgr.github_batch_busy
            || self
                .hook_mgr
                .busy_item
                .as_ref()
                .is_some_and(|(tool, _, _)| *tool == HookManagerTool::Ashita4)
    }

    pub(super) fn toggle_ashita_item_action(&mut self, kind: HookItemKind, name: String, enable: bool) {
        if self.ashita_script_mutation_busy() {
            self.hook_mgr.set_notice(
                false,
                "Wait for the current Ashita v4 addon or plugin task to finish first.",
            );
            return;
        }
        let Some(dir) = self.resolved_hook_dir(HookLayer::Ashita4).filter(|d| is_real_dir(d)) else {
            self.hook_mgr.set_notice(false, "Ashita v4 folder was not found.");
            return;
        };
        let ini = self.hook_mgr.cached.ashita_selected_ini.clone();
        match hook_manager::toggle_ashita_item(&dir, &ini, kind, &name, enable) {
            Ok(()) => {
                self.hook_mgr.set_notice(true, format!("{} '{name}'.", if enable { "Enabled" } else { "Disabled" }));
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn open_hook_item_data_folder_action(&mut self, tool: HookManagerTool, kind: HookItemKind, name: String) {
        if !is_safe_hook_item_name(&name) {
            self.hook_mgr.set_notice(false, "Invalid Windower item name.");
            return;
        }
        let root = match tool {
            HookManagerTool::Windower4 => self.resolved_windower_update_dir(),
            HookManagerTool::Ashita4 => self.resolved_hook_dir(HookLayer::Ashita4),
        };
        let Some(root) = root.filter(|d| is_real_dir(d)) else {
            self.hook_mgr.set_notice(false, "Data folder was not found.");
            return;
        };
        let target = match (tool, kind) {
            (HookManagerTool::Windower4, HookItemKind::Addon) => find_case_insensitive_dir(&root, "addons")
                .and_then(|a| find_case_insensitive_dir(&a, &name))
                .map(|d| find_case_insensitive_dir(&d, "data").unwrap_or_else(|| d.join("data"))),
            (HookManagerTool::Windower4, HookItemKind::Plugin) => find_case_insensitive_dir(&root, "plugins").map(|p| {
                find_case_insensitive_dir(&p, &name)
                    .or_else(|| find_case_insensitive_dir(&p, "settings"))
                    .unwrap_or(p)
            }),
            (HookManagerTool::Windower4, HookItemKind::PolPlugin) => None,
            (HookManagerTool::Ashita4, HookItemKind::Addon) => {
                let cfg = find_case_insensitive_dir(&root, "config").unwrap_or_else(|| root.join("config"));
                let ca = find_case_insensitive_dir(&cfg, "addons").unwrap_or_else(|| cfg.join("addons"));
                Some(find_case_insensitive_dir(&ca, &name).unwrap_or_else(|| ca.join(&name)))
            }
            (HookManagerTool::Ashita4, HookItemKind::Plugin | HookItemKind::PolPlugin) => {
                let cfg = find_case_insensitive_dir(&root, "config").unwrap_or_else(|| root.join("config"));
                let sub = find_case_insensitive_dir(&cfg, &name)
                    .or_else(|| find_case_insensitive_dir(&cfg, "plugins").and_then(|p| find_case_insensitive_dir(&p, &name)))
                    .or_else(|| (kind == HookItemKind::PolPlugin).then(|| find_case_insensitive_dir(&cfg, "boot")).flatten());
                Some(sub.unwrap_or(cfg))
            }
        };
        if let Some(target) = target
            && reject_if_symlink(&target).is_ok()
            && let (Ok(cr), Ok(ct)) = (canonicalize_with_tail_no_symlink(&root), canonicalize_with_tail_no_symlink(&target))
            && ct.starts_with(&cr)
        {
            ensure_and_open_dir(&target);
        } else {
            self.hook_mgr.set_notice(false, "Data folder was not found.");
        }
    }

    pub(super) fn open_hook_tool_folder_action(&mut self, tool: HookManagerTool) {
        let (dir, missing_msg) = match tool {
            HookManagerTool::Windower4 => (self.resolved_windower_update_dir(), "Windower 4 folder was not found."),
            HookManagerTool::Ashita4 => (self.resolved_hook_dir(HookLayer::Ashita4), "Ashita v4 folder was not found."),
        };
        if let Some(dir) = dir.filter(|d| is_real_dir(d)) && reject_if_symlink(&dir).is_ok() {
            ensure_and_open_dir(&dir);
        } else {
            self.hook_mgr.set_notice(false, missing_msg);
        }
    }

    pub(super) fn reorder_hook_item_action(
        &mut self,
        tool: HookManagerTool,
        kind: HookItemKind,
        name: String,
        move_up: bool,
    ) {
        let res = match tool {
            HookManagerTool::Windower4 => {
                let Some(dir) = self.require_windower_dir() else {
                    return;
                };
                hook_manager::reorder_windower_autoload(&dir, kind, &name, move_up)
            }
            HookManagerTool::Ashita4 => {
                if self.ashita_script_mutation_busy() {
                    self.hook_mgr.set_notice(
                        false,
                        "Wait for the current Ashita v4 addon or plugin task to finish first.",
                    );
                    return;
                }
                let Some(dir) = self
                    .resolved_hook_dir(HookLayer::Ashita4)
                    .filter(|d| is_real_dir(d))
                else {
                    self.hook_mgr
                        .set_notice(false, "Ashita v4 folder was not found.");
                    return;
                };
                let ini = self.hook_mgr.cached.ashita_selected_ini.clone();
                hook_manager::reorder_ashita_item(&dir, &ini, kind, &name, move_up)
            }
        };
        match res {
            Ok(()) => {
                self.hook_mgr.set_notice(
                    true,
                    format!(
                        "Moved '{name}' {} in load order.",
                        if move_up { "up" } else { "down" }
                    ),
                );
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn clean_windower_init_duplicates_action(&mut self) {
        let Some(dir) = self.require_windower_dir() else {
            return;
        };
        match hook_manager::clean_windower_init_duplicates(&dir) {
            Ok(removed) => {
                let msg = if removed == 0 {
                    "No duplicate entries between settings.xml and scripts/init.txt.".into()
                } else {
                    format!("Removed {removed} duplicate <autoload> entry(s) already in init.txt.")
                };
                self.logs.info("hooks", &msg);
                self.hook_mgr.set_notice(true, msg);
                self.refresh_hook_manager_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn open_windower_init_script_action(&mut self) {
        let Some(dir) = self.require_windower_dir() else {
            return;
        };
        if reject_if_symlink(&dir).is_err() {
            self.hook_mgr
                .set_notice(false, "Windower 4 folder was not found.");
            return;
        }
        let scripts_dir =
            find_case_insensitive_dir(&dir, "scripts").unwrap_or_else(|| dir.join("scripts"));
        let init_file = find_case_insensitive_file(&scripts_dir, "init.txt");
        let target = init_file.as_deref().unwrap_or(&scripts_dir);
        if reject_if_symlink(target).is_ok()
            && let (Ok(cr), Ok(ct)) = (
                canonicalize_with_tail_no_symlink(&dir),
                canonicalize_with_tail_no_symlink(target),
            )
            && ct.starts_with(&cr)
        {
            if is_real_file(target) {
                open_path_in_shell(target);
            } else {
                ensure_and_open_dir(&scripts_dir);
            }
        } else {
            self.hook_mgr
                .set_notice(false, "Windower scripts folder could not be opened.");
        }
    }

    pub(super) fn set_windower_prefer_init_txt_action(&mut self, prefer: bool) {
        if self.config.settings.windower_prefer_init_txt != prefer {
            self.config.settings.windower_prefer_init_txt = prefer;
            self.logs.info(
                "hooks",
                if prefer {
                    "Windower init.txt mode enabled (new installs will not modify settings.xml <autoload>)"
                } else {
                    "Windower settings.xml <autoload> mode enabled"
                },
            );
            self.save_config();
        }
    }
}
