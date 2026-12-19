//! Engine action handlers for GitHub addon/plugin inspection, installation, zero-quota update
//! checking, capability-diff-guarded updates, and custom Ashita v4 uninstall.

use super::hook_manager_ops::HookManagerWorkerMsg;
use super::Engine;
use crate::hook_manager::{
    self, GithubInstallRequest, GithubUpdateOutcome, HookItemKind, HookManagerTool,
    TrackedGithubItem,
};
use crate::util::is_real_dir;
use crystal_ipc::HookLayer;
use std::collections::HashSet;
use std::path::PathBuf;

impl Engine {
    fn resolve_tool_dir(&self, tool: HookManagerTool) -> Option<PathBuf> {
        match tool {
            HookManagerTool::Windower4 => self.resolved_windower_update_dir(),
            HookManagerTool::Ashita4 => self.resolved_hook_dir(HookLayer::Ashita4),
        }
        .filter(|d| is_real_dir(d))
    }

    pub(super) fn clear_github_inspect_action(&mut self) {
        self.hook_mgr.github_inspect_result = None;
        self.hook_mgr.sync_transient_flags();
    }

    pub(super) fn inspect_github_addon_repo_action(&mut self, url: String) {
        if self.hook_mgr.github_inspect_busy {
            return;
        }
        let mut installed = HashSet::new();
        for it in &self.hook_mgr.cached.windower_items {
            if it.installed {
                installed.insert((HookManagerTool::Windower4, it.kind, it.id.clone()));
            }
        }
        for it in &self.hook_mgr.cached.ashita_items {
            if it.installed {
                installed.insert((HookManagerTool::Ashita4, it.kind, it.id.clone()));
            }
        }
        let scratch_parent = self.data_dir.clone();
        self.hook_mgr.github_inspect_busy = true;
        self.hook_mgr.github_inspect_result = None;
        self.hook_mgr.status_notice = None;
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-gh-inspect".into())
            .spawn(move || {
                let res = hook_manager::inspect_github_repo(&url, &scratch_parent, &installed);
                let _ = tx.send(HookManagerWorkerMsg::GithubInspected(res));
            })
        {
            self.hook_mgr.github_inspect_busy = false;
            self.hook_mgr.github_inspect_result = Some(Err(format!("Could not start inspection: {err}")));
            self.hook_mgr.sync_transient_flags();
        }
    }

    pub(super) fn install_github_addon_action(&mut self, req: GithubInstallRequest) {
        let layer = match req.tool {
            HookManagerTool::Windower4 => HookLayer::Windower4,
            HookManagerTool::Ashita4 => HookLayer::Ashita4,
        };
        if self.is_hook_updating(layer) {
            self.hook_mgr.set_notice(false, format!("Wait for {} update to finish first.", req.tool.label()));
            return;
        }
        if self.hook_mgr.any_item_op_busy() {
            self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            return;
        }
        if req.kind != HookItemKind::Addon && self.has_active_hook_host(layer) {
            self.hook_mgr.set_notice(false, "Close running Final Fantasy XI sessions before installing a DLL plugin.");
            return;
        }
        let Some(tool_dir) = self.resolve_tool_dir(req.tool) else {
            self.hook_mgr.set_notice(false, format!("{} folder was not found.", req.tool.label()));
            return;
        };
        let ashita_ini = self.hook_mgr.cached.ashita_selected_ini.clone();
        let prefer_init_txt = self.config.settings.windower_prefer_init_txt;
        let (tool, kind, name) = (req.tool, req.kind, req.name.clone());
        self.hook_mgr.busy_item = Some((tool, kind, name.clone()));
        self.hook_mgr.status_notice = None;
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-gh-install".into())
            .spawn(move || {
                let result = hook_manager::install_github_item_with_opts(
                    &tool_dir,
                    &ashita_ini,
                    &req,
                    prefer_init_txt,
                );
                let _ = tx.send(HookManagerWorkerMsg::GithubInstallDone { tool, kind, name, result });
            })
        {
            self.hook_mgr.busy_item = None;
            self.hook_mgr.set_notice(false, format!("Install failed: {err}"));
        }
    }

    pub(super) fn check_github_addon_updates_action(&mut self, from_startup: bool) {
        if self.hook_mgr.any_item_op_busy() {
            return;
        }
        if self.hook_mgr.tracked_github.is_empty() {
            if !from_startup {
                self.hook_mgr.set_notice(true, "No GitHub addons installed yet.");
            }
            return;
        }
        let items = self.hook_mgr.tracked_github.clone();
        self.hook_mgr.github_check_busy = true;
        if !from_startup {
            self.hook_mgr.status_notice = None;
        }
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-gh-check".into())
            .spawn(move || {
                let report = hook_manager::check_tracked_github_updates(&items);
                let _ = tx.send(HookManagerWorkerMsg::GithubUpdatesChecked { report, from_startup });
            })
        {
            self.hook_mgr.github_check_busy = false;
            if !from_startup {
                self.hook_mgr.set_notice(false, format!("Update check failed: {err}"));
            } else {
                self.hook_mgr.sync_transient_flags();
            }
        }
    }

    pub(super) fn update_github_addon_action(
        &mut self,
        tool: HookManagerTool,
        kind: HookItemKind,
        name: String,
        approved_sha: Option<String>,
    ) {
        let layer = match tool {
            HookManagerTool::Windower4 => HookLayer::Windower4,
            HookManagerTool::Ashita4 => HookLayer::Ashita4,
        };
        if self.is_hook_updating(layer) {
            self.hook_mgr.set_notice(false, format!("Wait for {} update to finish first.", tool.label()));
            return;
        }
        if self.hook_mgr.any_item_op_busy() {
            self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            return;
        }
        if kind != HookItemKind::Addon && self.has_active_hook_host(layer) {
            self.hook_mgr.set_notice(false, "Close running Final Fantasy XI sessions before updating a DLL plugin.");
            return;
        }
        let Some(tool_dir) = self.resolve_tool_dir(tool) else {
            self.hook_mgr.set_notice(false, format!("{} folder was not found.", tool.label()));
            return;
        };
        let Some(item) = self
            .hook_mgr
            .tracked_github
            .iter()
            .find(|t| t.matches_item(tool, kind, &name))
            .cloned()
        else {
            self.hook_mgr.set_notice(false, "This addon is not tracked from GitHub.");
            return;
        };
        let ashita_ini = self.hook_mgr.cached.ashita_selected_ini.clone();
        self.hook_mgr.busy_item = Some((tool, kind, name.clone()));
        self.hook_mgr.status_notice = None;
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-gh-update".into())
            .spawn(move || {
                let result = hook_manager::update_tracked_github_item(
                    &tool_dir,
                    &ashita_ini,
                    &item,
                    approved_sha.as_deref(),
                );
                let _ = tx.send(HookManagerWorkerMsg::GithubUpdateDone { name, result });
            })
        {
            self.hook_mgr.busy_item = None;
            self.hook_mgr.set_notice(false, format!("Update failed: {err}"));
        }
    }

    fn is_tracked_item_installed(&self, tr: &TrackedGithubItem) -> bool {
        let list = match tr.tool {
            HookManagerTool::Windower4 => &self.hook_mgr.cached.windower_items,
            HookManagerTool::Ashita4 => &self.hook_mgr.cached.ashita_items,
        };
        list.iter()
            .any(|it| it.installed && it.kind == tr.kind && it.name.eq_ignore_ascii_case(&tr.name))
    }

    pub(super) fn can_batch_update_github_item(&self, tr: &TrackedGithubItem) -> bool {
        if !tr.has_update()
            || !tr.pending_capability_review.is_empty()
            || !self.is_tracked_item_installed(tr)
        {
            return false;
        }
        let (layer, hook_busy) = match tr.tool {
            HookManagerTool::Windower4 => (HookLayer::Windower4, self.windower_update.is_busy()),
            HookManagerTool::Ashita4 => (HookLayer::Ashita4, self.ashita_update.is_busy()),
        };
        !hook_busy && (tr.kind == HookItemKind::Addon || !self.has_active_hook_host(layer))
    }

    pub(super) fn update_all_github_addons_action(&mut self, from_startup: bool) {
        if self.hook_mgr.any_item_op_busy() {
            if !from_startup {
                self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            }
            return;
        }
        let mut jobs: Vec<(PathBuf, String, TrackedGithubItem)> = Vec::new();
        let ashita_ini = self.hook_mgr.cached.ashita_selected_ini.clone();
        for tr in &self.hook_mgr.tracked_github {
            if !self.can_batch_update_github_item(tr) {
                continue;
            }
            if let Some(dir) = self.resolve_tool_dir(tr.tool) {
                jobs.push((dir, ashita_ini.clone(), tr.clone()));
            }
        }
        if jobs.is_empty() {
            if !from_startup {
                self.hook_mgr.set_notice(true, "No GitHub addon updates ready to apply.");
            }
            return;
        }
        self.hook_mgr.github_batch_busy = true;
        if !from_startup {
            self.hook_mgr.status_notice = None;
        }
        self.hook_mgr.sync_transient_flags();
        let tx = self.hook_mgr.tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("crystal-gh-batch-update".into())
            .spawn(move || {
                let (mut updated, mut unchanged, mut paused) = (0, 0, 0);
                let mut failed = Vec::new();
                let mut results = Vec::new();
                for (dir, ini, item) in jobs {
                    let item_name = item.name.clone();
                    match hook_manager::update_tracked_github_item(&dir, &ini, &item, None) {
                        Ok(GithubUpdateOutcome::Updated(next)) => { updated += 1; results.push(next); }
                        Ok(GithubUpdateOutcome::UnchangedSubpath(next)) => { unchanged += 1; results.push(next); }
                        Ok(GithubUpdateOutcome::PausedNewCapabilities { item: next, .. }) => { paused += 1; results.push(next); }
                        Err(err) => { failed.push((item_name, err)); }
                    }
                }
                let _ = tx.send(HookManagerWorkerMsg::GithubBatchUpdateDone {
                    items: results, updated, unchanged, paused, failed, from_startup,
                });
            })
        {
            self.hook_mgr.github_batch_busy = false;
            if !from_startup {
                self.hook_mgr.set_notice(false, format!("Batch update failed: {err}"));
            } else {
                self.hook_mgr.sync_transient_flags();
            }
        }
    }

    pub(super) fn uninstall_ashita_item_action(&mut self, kind: HookItemKind, name: String) {
        if self.is_hook_updating(HookLayer::Ashita4) {
            self.hook_mgr.set_notice(false, "Wait for Ashita v4 update to finish first.");
            return;
        }
        if self.hook_mgr.any_item_op_busy() {
            self.hook_mgr.set_notice(false, "Another addon or plugin task is already running.");
            return;
        }
        if kind != HookItemKind::Addon && self.has_active_hook_host(HookLayer::Ashita4) {
            self.hook_mgr.set_notice(false, "Close running Final Fantasy XI sessions before removing a loaded DLL plugin.");
            return;
        }
        let Some(dir) = self.resolve_tool_dir(HookManagerTool::Ashita4) else {
            self.hook_mgr.set_notice(false, "Ashita v4 folder was not found.");
            return;
        };
        let ini = self.hook_mgr.cached.ashita_selected_ini.clone();
        match hook_manager::uninstall_ashita_item(&dir, &ini, kind, &name) {
            Ok(()) => {
                self.hook_mgr.remove_tracked(&self.data_dir, HookManagerTool::Ashita4, kind, &name);
                self.hook_mgr.sync_inspect_installed_flag(HookManagerTool::Ashita4, kind, &name, false);
                self.logs.info("hooks", format!("Uninstalled Ashita {} '{name}'", kind.label()));
                self.hook_mgr.set_notice(true, format!("Uninstalled '{name}'."));
                self.refresh_fs_probe_cache();
            }
            Err(err) => self.hook_mgr.set_notice(false, err),
        }
    }

    pub(super) fn toggle_auto_update_github_addons_action(&mut self) {
        let next = !self.config.settings.auto_update_github_addons;
        self.config.settings.auto_update_github_addons = next;
        self.save_config();
        self.logs.info(
            "hooks",
            if next {
                "Auto-update GitHub addons enabled (with capability-diff safety gate)"
            } else {
                "Auto-update GitHub addons disabled"
            },
        );
        if next && self.hook_mgr.cached.github_updates_available > 0 {
            self.update_all_github_addons_action(false);
        }
    }
}
