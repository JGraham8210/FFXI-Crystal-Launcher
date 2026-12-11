//! Windower 4 native HTTPS update checker and parallel updater (core, plugins, resources, Lua).

use super::ashita::parse_iso_date_to_epoch;
use super::{
    curl_https_get_with_headers, fetch_github_commit, find_case_insensitive_dir,
    find_case_insensitive_file, format_dotted_version, is_safe_manifest_token, parse_windower_manifest,
    parse_dotted_version, parse_windower_resources_manifest, read_pe_file_version,
    read_windower_stamp, write_windower_stamp, WindowerStamp,
    WindowerUpdatePlan, MAX_MANIFEST_BYTES,
    WINDOWER_FILES_BASE, WINDOWER_LUA_ARCHIVE_URL, WINDOWER_LUA_COMMIT_API, WINDOWER_MANIFEST_URL,
    WINDOWER_RES_LUA_BASE, WINDOWER_RES_MANIFEST_URL,
};
use crate::installer::{download_file_resumable, extract_zip_archive};
use crate::util::{
    copy_tree_with, inspect_pe32_file, rename_with_retry, write_private_atomic, TreeCopyAction,
    TreeCopyOpts,
};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub fn check_windower_updates(windower_dir: &Path) -> Result<WindowerUpdatePlan, String> {
    let (_, manifest_bytes) =
        curl_https_get_with_headers(WINDOWER_MANIFEST_URL, &[], MAX_MANIFEST_BYTES, false)?;
    let raw_manifest_xml = String::from_utf8(manifest_bytes)
        .map_err(|e| format!("Non-UTF-8 Windower manifest.xml: {e}"))?;
    let manifest = parse_windower_manifest(&raw_manifest_xml)?;

    let (res_hdrs, res_bytes) =
        curl_https_get_with_headers(WINDOWER_RES_MANIFEST_URL, &[], 512 * 1024, false)?;
    let res_manifest_xml = String::from_utf8(res_bytes)
        .map_err(|e| format!("Non-UTF-8 Windower resources manifest: {e}"))?;
    let resource_files = parse_windower_resources_manifest(&res_manifest_xml);
    let res_etag = res_hdrs.get("etag").cloned().unwrap_or_default();
    let res_last_modified = res_hdrs.get("last-modified").cloned().unwrap_or_default();

    // Probe `res/lua/items.lua` length via lightweight HEAD so pre-existing Windower installs
    // without a Crystal stamp file don't trigger a false-positive first-run resource download.
    let res_items_size = curl_https_get_with_headers(
        &format!("{WINDOWER_RES_LUA_BASE}/items.lua"),
        &[],
        0,
        true,
    )
    .ok()
    .and_then(|(h, _)| h.get("content-length").and_then(|v| v.parse::<u64>().ok()))
    .unwrap_or(0);

    // Query Windower/Lua `live` commit (best-effort; never fail core/resource check on GitHub rate limit).
    let (lua_commit_sha, lua_tree_sha, lua_commit_date) = match fetch_github_commit(WINDOWER_LUA_COMMIT_API)
    {
        Ok((sha, tree, date, _)) => (sha, tree, date),
        Err(_) => (String::new(), String::new(), String::new()),
    };

    let stamp = read_windower_stamp(windower_dir);

    // 1. Hook.dll version comparison via PE VS_FIXEDFILEINFO
    let hook_path = find_case_insensitive_file(windower_dir, "Hook.dll")
        .unwrap_or_else(|| windower_dir.join("Hook.dll"));
    let local_hook_ver = read_pe_file_version(&hook_path);
    let remote_hook_ver = parse_dotted_version(&manifest.hook_version);
    let update_hook = !hook_path.is_file()
        || match (local_hook_ver, remote_hook_ver) {
            (Some(loc), Some(rem)) => loc < rem,
            (None, Some(_)) => true,
            _ => false,
        };

    // 2. Windower.exe version comparison (against stamp or local updates/manifest.xml)
    let launcher_path = find_case_insensitive_file(windower_dir, "Windower.exe")
        .unwrap_or_else(|| windower_dir.join("Windower.exe"));
    let updates_dir = find_case_insensitive_dir(windower_dir, "updates")
        .unwrap_or_else(|| windower_dir.join("updates"));
    let local_manifest_path = find_case_insensitive_file(&updates_dir, "manifest.xml")
        .unwrap_or_else(|| updates_dir.join("manifest.xml"));
    let local_manifest_launcher_ver = fs::read_to_string(&local_manifest_path)
        .ok()
        .and_then(|s| parse_windower_manifest(&s).ok())
        .map(|m| m.launcher_version);
    let known_launcher_ver = stamp
        .as_ref()
        .map(|s| s.launcher_version.as_str())
        .filter(|s| !s.is_empty())
        .or(local_manifest_launcher_ver.as_deref());
    let update_launcher = !manifest.launcher_version.is_empty()
        && (!launcher_path.is_file()
            || known_launcher_ver.is_some_and(|loc| {
                match (
                    parse_dotted_version(loc),
                    parse_dotted_version(&manifest.launcher_version),
                ) {
                    (Some(lv), Some(rv)) => lv < rv,
                    _ => loc != manifest.launcher_version,
                }
            }));

    // 3. Installed or required plugins (`plugins/<Name>.dll`, case-insensitive on Linux)
    let plugins_dir = find_case_insensitive_dir(windower_dir, "plugins")
        .unwrap_or_else(|| windower_dir.join("plugins"));
    let mut plugins_to_update = Vec::new();
    for spec in &manifest.plugins {
        let filename = format!("{}.dll", spec.name);
        let existing = find_case_insensitive_file(&plugins_dir, &filename);
        if existing.is_none() && !spec.required {
            continue;
        }
        let needs = match (
            existing.as_deref().and_then(read_pe_file_version),
            parse_dotted_version(&spec.version),
        ) {
            (Some(loc), Some(rem)) => loc < rem,
            (None, _) => true,
            _ => false,
        };
        if needs {
            plugins_to_update.push(spec.clone());
        }
    }

    // 4. Lua resources (`res/*.lua`, case-insensitive on Linux)
    let res_dir =
        find_case_insensitive_dir(windower_dir, "res").unwrap_or_else(|| windower_dir.join("res"));
    let any_res_missing = !res_dir.is_dir()
        || resource_files.iter().any(|stem| {
            let fname = format!("{stem}.lua");
            find_case_insensitive_file(&res_dir, &fname).is_none()
        });
    let update_resources = if any_res_missing {
        true
    } else if let Some(ref st) = stamp {
        (!res_etag.is_empty() && st.res_etag != res_etag)
            || (!res_last_modified.is_empty() && st.res_last_modified != res_last_modified)
            || (res_items_size > 0 && st.res_items_size > 0 && st.res_items_size != res_items_size)
    } else {
        // Pre-existing Windower install with no Crystal stamp: compare local `res/items.lua` size
        // AND `updates/resources.xml` content directly so freshly-updated installs stay Up to Date.
        let items_path = find_case_insensitive_file(&res_dir, "items.lua")
            .unwrap_or_else(|| res_dir.join("items.lua"));
        let local_items_size = fs::metadata(&items_path).map(|m| m.len()).unwrap_or(0);
        let res_xml_path = find_case_insensitive_file(&updates_dir, "resources.xml")
            .unwrap_or_else(|| updates_dir.join("resources.xml"));
        let local_res_xml = fs::read_to_string(&res_xml_path).ok();
        let size_mismatch = res_items_size > 0 && local_items_size != res_items_size;
        let xml_mismatch = local_res_xml
            .as_deref()
            .is_some_and(|local| local.trim() != res_manifest_xml.trim());
        size_mismatch || xml_mismatch
    };

    // 5. Lua addons & libs (`addons/libs/*` + already-installed addons, case-insensitive)
    let addons_dir = find_case_insensitive_dir(windower_dir, "addons")
        .unwrap_or_else(|| windower_dir.join("addons"));
    let addons_libs_dir =
        find_case_insensitive_dir(&addons_dir, "libs").unwrap_or_else(|| addons_dir.join("libs"));
    let update_lua_addons = if !addons_libs_dir.is_dir() {
        true
    } else if lua_commit_sha.is_empty() {
        false
    } else if let Some(ref st) = stamp
        && !st.lua_commit_sha.is_empty()
    {
        st.lua_commit_sha != lua_commit_sha
    } else {
        // First-run check without stamp: if Windower already updated `addons/libs` after the
        // remote `live` commit date (or `updates/addons.json` matches tree), treat as current.
        let addons_json_path = find_case_insensitive_file(&updates_dir, "addons.json")
            .unwrap_or_else(|| updates_dir.join("addons.json"));
        let local_addons_tree = fs::read_to_string(&addons_json_path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.get("sha").and_then(|s| s.as_str()).map(str::to_string));
        if local_addons_tree.as_deref() == Some(lua_tree_sha.as_str()) && !lua_tree_sha.is_empty() {
            false
        } else if let Some(commit_ts) = parse_iso_date_to_epoch(&lua_commit_date) {
            let libs_mtime = fs::metadata(&addons_libs_dir)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            libs_mtime < commit_ts
        } else {
            false
        }
    };

    let plan = WindowerUpdatePlan {
        windower_dir: windower_dir.to_path_buf(),
        hook_version_local: local_hook_ver.map(format_dotted_version),
        hook_version_remote: manifest.hook_version,
        update_hook,
        launcher_version_remote: manifest.launcher_version,
        update_launcher,
        plugins_to_update,
        update_resources,
        resource_files,
        res_manifest_xml,
        res_etag,
        res_last_modified,
        res_items_size,
        update_lua_addons,
        lua_commit_sha,
        lua_tree_sha,
        raw_manifest_xml,
    };

    // If everything is already up to date and no stamp existed yet (or an earlier stamp lacked
    // the Lua SHA due to a GitHub rate limit), seed/backfill the stamp cleanly.
    let needs_seed = stamp.is_none()
        || stamp
            .as_ref()
            .is_some_and(|st| st.lua_commit_sha.is_empty() && !plan.lua_commit_sha.is_empty());
    if !plan.has_updates() && needs_seed {
        let prev = stamp.unwrap_or_default();
        let _ = write_windower_stamp(windower_dir, &WindowerStamp::merged_from_plan(prev, &plan));
    }

    Ok(plan)
}

/// Apply all pending Windower 4 updates natively (core PE binaries, plugins, parallel `res/*.lua`,
/// and non-destructive `addons/libs` + installed addons preserving `data/` and `settings.xml`).
pub fn apply_windower_updates<F>(
    plan: &WindowerUpdatePlan,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(u8, String),
{
    let root = &plan.windower_dir;
    fs::create_dir_all(root).map_err(|e| format!("Create Windower dir failed: {e}"))?;
    let mut updated_notes: Vec<String> = Vec::new();

    // 1. Hook.dll
    if plan.update_hook {
        if cancel.load(Ordering::Acquire) {
            return Err("Cancelled".into());
        }
        on_progress(10, format!("Updating Hook.dll ({})…", plan.hook_version_remote));
        let url = format!("{WINDOWER_FILES_BASE}/Hook.dll");
        let dst = find_case_insensitive_file(root, "Hook.dll")
            .unwrap_or_else(|| root.join("Hook.dll"));
        download_pe_atomic(&url, &dst, &cancel)?;
        updated_notes.push(format!("Hook {}", plan.hook_version_remote));
    }

    // 2. Windower.exe
    if plan.update_launcher {
        if cancel.load(Ordering::Acquire) {
            return Err("Cancelled".into());
        }
        on_progress(
            20,
            format!("Updating Windower.exe ({})…", plan.launcher_version_remote),
        );
        let url = format!("{WINDOWER_FILES_BASE}/Windower.exe");
        let dst = find_case_insensitive_file(root, "Windower.exe")
            .unwrap_or_else(|| root.join("Windower.exe"));
        download_pe_atomic(&url, &dst, &cancel)?;
        updated_notes.push(format!("Windower {}", plan.launcher_version_remote));
    }

    // 3. Installed / required plugins
    if !plan.plugins_to_update.is_empty() {
        let plugins_dir = find_case_insensitive_dir(root, "plugins")
            .unwrap_or_else(|| root.join("plugins"));
        fs::create_dir_all(&plugins_dir).map_err(|e| format!("Create plugins dir failed: {e}"))?;
        let total = plan.plugins_to_update.len();
        for (idx, plugin) in plan.plugins_to_update.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                return Err("Cancelled".into());
            }
            if !is_safe_manifest_token(&plugin.name) {
                continue;
            }
            let pct = 25 + (((idx + 1) * 20) / total.max(1)) as u8;
            on_progress(pct, format!("Updating plugin {} ({})…", plugin.name, plugin.version));
            let filename = format!("{}.dll", plugin.name);
            let url = format!("{WINDOWER_FILES_BASE}/plugins/{filename}");
            let dst = find_case_insensitive_file(&plugins_dir, &filename)
                .unwrap_or_else(|| plugins_dir.join(&filename));
            download_pe_atomic(&url, &dst, &cancel)?;
        }
        updated_notes.push(format!("{} plugin(s)", total));
    }

    // 4. Parallel Lua resources (`res/*.lua`)
    if plan.update_resources && !plan.resource_files.is_empty() {
        let res_dir =
            find_case_insensitive_dir(root, "res").unwrap_or_else(|| root.join("res"));
        fs::create_dir_all(&res_dir).map_err(|e| format!("Create res dir failed: {e}"))?;
        on_progress(
            50,
            format!("Updating {} Windower resource files…", plan.resource_files.len()),
        );
        let total = plan.resource_files.len();
        let next_idx = AtomicUsize::new(0);
        let done_count = AtomicUsize::new(0);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        let worker_count = 6usize.min(total.max(1));

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let next_idx = &next_idx;
                let done_count = &done_count;
                let first_err = &first_err;
                let cancel = &cancel;
                let res_dir = &res_dir;
                let files = &plan.resource_files;
                scope.spawn(move || loop {
                    if cancel.load(Ordering::Acquire)
                        || first_err.lock().ok().is_some_and(|e| e.is_some())
                    {
                        break;
                    }
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        break;
                    }
                    let stem = &files[i];
                    if !is_safe_manifest_token(stem) {
                        continue;
                    }
                    let url = format!("{WINDOWER_RES_LUA_BASE}/{stem}.lua");
                    let part = res_dir.join(format!(".crystal-{stem}.lua.part"));
                    let fname = format!("{stem}.lua");
                    let dst = find_case_insensitive_file(res_dir, &fname)
                        .unwrap_or_else(|| res_dir.join(&fname));
                    let _ = fs::remove_file(&part);
                    match download_file_resumable(&url, &part, None, cancel, |_, _| {}) {
                        Ok(_) => {
                            if let Err(err) = rename_with_retry(&part, &dst) {
                                let _ = fs::remove_file(&part);
                                if let Ok(mut g) = first_err.lock() {
                                    *g = Some(format!("Failed to replace {stem}.lua: {err}"));
                                }
                                break;
                            }
                            done_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            let _ = fs::remove_file(&part);
                            if let Ok(mut g) = first_err.lock() {
                                *g = Some(format!("Failed to download {stem}.lua: {err}"));
                            }
                            break;
                        }
                    }
                });
            }
        });

        if cancel.load(Ordering::Acquire) {
            return Err("Cancelled".into());
        }
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
        let updates_dir =
            find_case_insensitive_dir(root, "updates").unwrap_or_else(|| root.join("updates"));
        let _ = fs::create_dir_all(&updates_dir);
        let res_xml_dst = find_case_insensitive_file(&updates_dir, "resources.xml")
            .unwrap_or_else(|| updates_dir.join("resources.xml"));
        let _ = write_private_atomic(&res_xml_dst, plan.res_manifest_xml.as_bytes());
        updated_notes.push(format!("{} resources", done_count.load(Ordering::Relaxed)));
        on_progress(75, "Windower resources updated".into());
    }

    // 5. Lua addons & libs (`addons/libs/*` + installed official addons, preserving `data/` & `settings.xml`)
    if plan.update_lua_addons {
        if cancel.load(Ordering::Acquire) {
            return Err("Cancelled".into());
        }
        on_progress(80, "Downloading Windower Lua addons & libs…".into());
        // Keep `.zip` suffix so Windows PowerShell `Expand-Archive` fallback accepts the archive.
        let staging_zip = root.join(".crystal-windower-lua.part.zip");
        let staging_dir = root.join(".crystal-windower-lua-staging");
        let _ = fs::remove_file(&staging_zip);
        let _ = fs::remove_file(root.join(".crystal-windower-lua.zip.part"));
        let _ = fs::remove_dir_all(&staging_dir);

        if let Err(err) =
            download_file_resumable(WINDOWER_LUA_ARCHIVE_URL, &staging_zip, None, &cancel, |_, _| {})
        {
            let _ = fs::remove_file(&staging_zip);
            if matches!(err, crate::installer::InstallerError::Cancelled)
                || cancel.load(Ordering::Acquire)
            {
                return Err("Cancelled".into());
            }
            return Err(format!("Failed to download Windower Lua archive: {err}"));
        }

        on_progress(90, "Updating Windower addons & libs (preserving user data/)…".into());
        fs::create_dir_all(&staging_dir).map_err(|e| format!("Create staging dir failed: {e}"))?;
        if let Err(err) = extract_zip_archive(&staging_zip, &staging_dir) {
            let _ = fs::remove_file(&staging_zip);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(format!("Failed to extract Windower Lua archive: {err}"));
        }

        let addons_dst =
            find_case_insensitive_dir(root, "addons").unwrap_or_else(|| root.join("addons"));
        let merge_res = find_lua_archive_addons_dir(&staging_dir)
            .ok_or_else(|| "Downloaded Windower Lua archive is missing addons/ folder".to_string())
            .and_then(|src_addons| {
                merge_windower_addons_preserving_user_data(&src_addons, &addons_dst)
                    .map_err(|e| format!("Failed to merge Windower addons: {e}"))
            });

        let _ = fs::remove_file(&staging_zip);
        let _ = fs::remove_dir_all(&staging_dir);
        let synced = merge_res?;
        updated_notes.push(format!("libs + {synced} addon(s)"));
    }

    // Persist manifests & Crystal state stamp atomically, preserving prior valid Lua/resource
    // fields when a transient GitHub rate limit or HEAD failure produced empty values.
    let updates_dir =
        find_case_insensitive_dir(root, "updates").unwrap_or_else(|| root.join("updates"));
    let _ = fs::create_dir_all(&updates_dir);
    let manifest_dst = find_case_insensitive_file(&updates_dir, "manifest.xml")
        .unwrap_or_else(|| updates_dir.join("manifest.xml"));
    let _ = write_private_atomic(&manifest_dst, plan.raw_manifest_xml.as_bytes());
    let prev = read_windower_stamp(root).unwrap_or_default();
    let _ = write_windower_stamp(root, &WindowerStamp::merged_from_plan(prev, plan));

    let summary = if updated_notes.is_empty() {
        "Windower 4 is already up to date".into()
    } else {
        format!("Updated Windower 4: {}", updated_notes.join(", "))
    };
    on_progress(100, summary.clone());
    Ok(summary)
}

pub(crate) fn download_pe_atomic(url: &str, dst: &Path, cancel: &Arc<AtomicBool>) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.file_type().is_symlink()
    {
        return Err(format!("Refusing to overwrite symlink {}", dst.display()));
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("binary.dll");
    let part = parent.join(format!(".crystal-{fname}.part"));
    let _ = fs::remove_file(&part);
    if let Err(e) = download_file_resumable(url, &part, None, cancel, |_, _| {}) {
        let _ = fs::remove_file(&part);
        if matches!(e, crate::installer::InstallerError::Cancelled)
            || cancel.load(Ordering::Acquire)
        {
            return Err("Cancelled".into());
        }
        return Err(format!("Download {fname} failed: {e}"));
    }
    if inspect_pe32_file(&part).is_none() {
        let _ = fs::remove_file(&part);
        return Err(format!("Downloaded {fname} is not a valid 32-bit Windows PE binary"));
    }
    rename_with_retry(&part, dst).map_err(|e| {
        let _ = fs::remove_file(&part);
        format!("Replace {fname} failed (close FFXI/Windower first): {e}")
    })
}

pub(crate) fn find_lua_archive_addons_dir(staging_dir: &Path) -> Option<PathBuf> {
    if staging_dir.join("addons").is_dir() {
        return Some(staging_dir.join("addons"));
    }
    for entry in fs::read_dir(staging_dir).ok()?.flatten() {
        let p = entry.path().join("addons");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

/// Update `addons/libs/*` and ONLY already-installed official Windower addons, strictly skipping
/// user `data/` directories, `settings.xml` files, and custom third-party addons (such as `xiris`).
pub fn merge_windower_addons_preserving_user_data(
    src_addons: &Path,
    dst_addons: &Path,
) -> io::Result<usize> {
    fs::create_dir_all(dst_addons)?;

    // Always keep `addons/libs/` up to date.
    if let Some(src_libs) = find_case_insensitive_dir(src_addons, "libs") {
        let dst_libs = find_case_insensitive_dir(dst_addons, "libs")
            .unwrap_or_else(|| dst_addons.join("libs"));
        copy_tree_preserving_user_data(&src_libs, &dst_libs)?;
    }

    // Collect case-insensitive set of existing installed addon folders.
    let mut installed: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(dst_addons)?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let low = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if low != "libs" {
                installed.insert(low, p);
            }
        }
    }

    let mut synced = 0usize;
    for entry in fs::read_dir(src_addons)?.flatten() {
        let src_dir = entry.path();
        if !src_dir.is_dir() {
            continue;
        }
        let low = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if low == "libs" {
            continue;
        }
        if let Some(dst_dir) = installed.get(&low) {
            copy_tree_preserving_user_data(&src_dir, dst_dir)?;
            synced += 1;
        }
    }
    Ok(synced)
}

pub(crate) fn copy_tree_preserving_user_data(src: &Path, dst: &Path) -> io::Result<()> {
    let opts = TreeCopyOpts {
        case_insensitive_dest: true,
        atomic_files: true,
        reject_src_symlinks: false,
        reject_dst_symlinks: true,
        ..Default::default()
    };
    if fs::symlink_metadata(src)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Refusing symlink inside archive",
        ));
    }
    copy_tree_with(src, dst, &opts, |rel, dst_path, is_dir| {
        let leaf = rel.last().map(String::as_str).unwrap_or("");
        if ((is_dir && leaf == "data") || (!is_dir && leaf == "settings.xml"))
            && fs::symlink_metadata(dst_path).is_ok()
        {
            TreeCopyAction::Skip
        } else {
            TreeCopyAction::Copy
        }
    })
}

