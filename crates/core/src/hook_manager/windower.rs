//! Windower 4 catalog scanning, profile CRUD, and plugin/addon install & uninstall.

use super::windower_scripts::{
    extract_default_init_command, is_safe_profile_name, load_or_seed_settings_xml,
    parse_autoload_ordered, parse_windower_init_scripts, rename_profile_in_place,
    toggle_windower_autoload, upsert_profile_fields, windower_init_loads_item, MAX_SETTINGS_BYTES,
    SETTINGS_LOCK,
};
use super::xml::{
    decode_xml_entities, ensure_one_time_orig_backup, escape_xml, extract_attr_value,
    extract_tag_value, find_uncommented_tag, read_bounded_utf8, strip_xml_comments,
};
use super::{
    is_safe_hook_item_name, is_safe_http_url, order_of, read_lua_addon_meta_file, HookItemKind,
    HookItemSource, HookManagedItem, WindowerProfileSummary,
};
use crate::http::{host_matches_domain, parse_https_host_and_path};
use crate::installer::{download_file_resumable, extract_zip_archive};
use crate::tool_updates::{
    copy_tree_preserving_user_data, curl_https_get_with_headers, download_pe_atomic,
    find_case_insensitive_dir, find_case_insensitive_file, find_lua_archive_addons_dir,
    format_dotted_version, is_safe_manifest_token, parse_windower_manifest, read_pe_file_version,
    WINDOWER_FILES_BASE, WINDOWER_LUA_ARCHIVE_URL, WINDOWER_MANIFEST_URL,
};
use crate::util::{
    canonicalize_with_tail_no_symlink, copy_tree_with, is_real_dir, is_real_file,
    reject_if_symlink, reject_symlinks_in_tree, write_private_atomic, ScratchDir, TreeCopyAction,
    TreeCopyOpts,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{atomic::AtomicBool, Arc};

pub const WINDOWER_ADDONS_XML_URL: &str =
    "https://raw.githubusercontent.com/Windower/Lua/live/addons/addons.xml";
const MAX_CATALOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
struct AddonCatalogSpec {
    name: String,
    author: String,
    description: String,
    url: Option<String>,
}

fn parse_windower_addons_xml(raw_xml: &str) -> Vec<AddonCatalogSpec> {
    let (clean, mut out, mut cur) = (strip_xml_comments(raw_xml), Vec::new(), 0usize);
    while let Some(sp) = find_uncommented_tag(&clean, cur, "addon") {
        cur = sp.close_end;
        if sp.self_closing {
            continue;
        }
        let body = &clean[sp.header_end..sp.inner_end];
        let Some(name) = extract_tag_value(body, "name").filter(|n| is_safe_hook_item_name(n))
        else {
            continue;
        };
        let dec_tag = |t: &str| extract_tag_value(body, t).map(|s| decode_xml_entities(&s));
        let url = dec_tag("support")
            .filter(|u| is_safe_http_url(u))
            .or_else(|| dec_tag("bugtracker").filter(|u| is_safe_http_url(u)));
        out.push(AddonCatalogSpec {
            name,
            author: dec_tag("author").unwrap_or_default(),
            description: dec_tag("description").unwrap_or_default(),
            url,
        });
    }
    out
}

fn parse_profiles_from_xml(xml: &str) -> Vec<WindowerProfileSummary> {
    let apply_body = |base: &mut WindowerProfileSummary, body: &str| {
        if let Some(v) = extract_tag_value(body, "consolekey")
            .map(|s| decode_xml_entities(&s))
            .filter(|s| !s.is_empty())
        {
            base.console_key = v;
        }
        if let Some(v) = extract_tag_value(body, "uiscale")
            .and_then(|s| s.parse::<f32>().ok())
            .filter(|v| v.is_finite())
        {
            base.ui_scale = v.clamp(0.5, 4.0);
        }
        if let Some(v) = extract_tag_value(body, "alwaysenablegamepad") {
            base.always_enable_gamepad = v.eq_ignore_ascii_case("true");
        }
        if let Some(v) = extract_tag_value(body, "allowwinkey") {
            base.allow_win_key = v.eq_ignore_ascii_case("true");
        }
    };
    let (mut default_prof, mut raw_named, mut cur) = (
        WindowerProfileSummary::default(),
        Vec::<(String, String)>::new(),
        0usize,
    );
    while let Some(sp) = find_uncommented_tag(xml, cur, "profile") {
        cur = sp.close_end;
        let name = decode_xml_entities(
            extract_attr_value(&xml[sp.open_start..sp.header_end], "name").unwrap_or(""),
        );
        let body = if sp.self_closing {
            ""
        } else {
            &xml[sp.header_end..sp.inner_end]
        };
        if name.is_empty() {
            apply_body(&mut default_prof, body);
        } else if !raw_named.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            raw_named.push((name, body.to_string()));
        }
    }
    raw_named.sort_by_key(|(n, _)| n.to_ascii_lowercase());
    let mut out = Vec::with_capacity(1 + raw_named.len());
    out.push(default_prof.clone());
    for (name, body) in raw_named {
        let mut p = WindowerProfileSummary {
            name,
            ..default_prof.clone()
        };
        apply_body(&mut p, &body);
        out.push(p);
    }
    out
}

/// Scan Windower 4's `settings.xml`, `scripts/init.txt`, `updates/{manifest,addons}.xml`,
/// `plugins/*.dll`, and `addons/<dir>/<dir>.lua`.
pub fn scan_windower_inventory(
    windower_dir: &Path,
) -> (Vec<HookManagedItem>, Vec<WindowerProfileSummary>, bool) {
    let raw_settings = find_case_insensitive_file(windower_dir, "settings.xml")
        .and_then(|p| read_bounded_utf8(&p, MAX_SETTINGS_BYTES))
        .unwrap_or_default();
    let (auto_plugins, auto_addons) = parse_autoload_ordered(&raw_settings);
    let profiles = parse_profiles_from_xml(&raw_settings);
    let init_cmd = extract_default_init_command(&raw_settings);
    let (init_plugins, init_addons) = parse_windower_init_scripts(windower_dir, init_cmd.as_deref());

    let updates_dir = find_case_insensitive_dir(windower_dir, "updates");
    let manifest_plugins = updates_dir
        .as_ref()
        .and_then(|d| find_case_insensitive_file(d, "manifest.xml"))
        .and_then(|p| read_bounded_utf8(&p, MAX_CATALOG_BYTES))
        .and_then(|s| parse_windower_manifest(&strip_xml_comments(&s)).ok())
        .map(|m| m.plugins)
        .unwrap_or_default();
    let catalog_addons = updates_dir
        .as_ref()
        .and_then(|d| find_case_insensitive_file(d, "addons.xml"))
        .and_then(|p| read_bounded_utf8(&p, MAX_CATALOG_BYTES))
        .map(|s| parse_windower_addons_xml(&s))
        .unwrap_or_default();
    let catalog_loaded = !manifest_plugins.is_empty() && !catalog_addons.is_empty();

    let mut disk_plugins: BTreeMap<String, (String, String, bool)> = BTreeMap::new();
    if let Some(pdir) = find_case_insensitive_dir(windower_dir, "plugins") {
        let settings_sub = find_case_insensitive_dir(&pdir, "settings");
        if let Ok(entries) = fs::read_dir(&pdir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().into_owned();
                if !is_real_file(&p)
                    || fname.len() <= 4
                    || !fname[fname.len() - 4..].eq_ignore_ascii_case(".dll")
                {
                    continue;
                }
                let stem = &fname[..fname.len() - 4];
                if !is_safe_hook_item_name(stem) {
                    continue;
                }
                let ver = read_pe_file_version(&p)
                    .map(format_dotted_version)
                    .unwrap_or_default();
                let has_data = find_case_insensitive_dir(&pdir, stem).is_some()
                    || settings_sub
                        .as_ref()
                        .is_some_and(|s| find_case_insensitive_file(s, &format!("{stem}.xml")).is_some());
                disk_plugins.insert(stem.to_ascii_lowercase(), (stem.to_string(), ver, has_data));
            }
        }
    }

    let mut disk_addons: BTreeMap<String, (String, bool, bool, super::LuaAddonMeta)> = BTreeMap::new();
    if let Some(adir) = find_case_insensitive_dir(windower_dir, "addons")
        && let Ok(entries) = fs::read_dir(&adir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let dname = entry.file_name().to_string_lossy().into_owned();
            if !is_real_dir(&p) || dname.eq_ignore_ascii_case("libs") || !is_safe_hook_item_name(&dname)
            {
                continue;
            }
            let lua_file = find_case_insensitive_file(&p, &format!("{dname}.lua"));
            let has_data = find_case_insensitive_dir(&p, "data").is_some();
            let meta = lua_file
                .as_deref()
                .map(read_lua_addon_meta_file)
                .unwrap_or_default();
            disk_addons.insert(
                dname.to_ascii_lowercase(),
                (dname, lua_file.is_some(), has_data, meta),
            );
        }
    }

    let (mut items, mut seen_plugins, mut seen_addons) =
        (Vec::new(), HashSet::new(), HashSet::new());
    for spec in &manifest_plugins {
        if !is_safe_hook_item_name(&spec.name) {
            continue;
        }
        let id = spec.name.to_ascii_lowercase();
        let disk = disk_plugins.get(&id);
        if spec.hidden && disk.is_none() {
            continue;
        }
        seen_plugins.insert(id.clone());
        let desc = decode_xml_entities(&spec.description);
        let autoload_order = order_of(&auto_plugins, &id);
        let init_txt_order = order_of(&init_plugins, &id);
        items.push(HookManagedItem {
            id: id.clone(),
            name: spec.name.clone(),
            kind: HookItemKind::Plugin,
            source: if spec.required {
                HookItemSource::Required
            } else {
                HookItemSource::Official
            },
            installed: disk.is_some(),
            enabled: autoload_order.is_some(),
            via_init_txt: init_txt_order.is_some(),
            autoload_order,
            init_txt_order,
            version: disk
                .map(|(_, v, _)| v.as_str())
                .filter(|v| !v.is_empty())
                .unwrap_or(&spec.version)
                .to_string(),
            author: "Windower".into(),
            description: if desc.is_empty() && spec.name.eq_ignore_ascii_case("LuaCore") {
                "Core Lua runtime required by all Windower 4 addons.".into()
            } else {
                desc
            },
            has_data_dir: disk.is_some_and(|(_, _, hd)| *hd),
            url: None,
            github: None,
        });
    }
    for (id, (stem, ver, has_data)) in disk_plugins {
        if !seen_plugins.contains(&id) {
            let autoload_order = order_of(&auto_plugins, &id);
            let init_txt_order = order_of(&init_plugins, &id);
            items.push(HookManagedItem {
                id: id.clone(),
                name: stem,
                kind: HookItemKind::Plugin,
                source: HookItemSource::Custom,
                installed: true,
                enabled: autoload_order.is_some(),
                via_init_txt: init_txt_order.is_some(),
                autoload_order,
                init_txt_order,
                version: ver,
                author: String::new(),
                description: String::new(),
                has_data_dir: has_data,
                url: None,
                github: None,
            });
        }
    }
    for spec in &catalog_addons {
        let id = spec.name.to_ascii_lowercase();
        let disk = disk_addons.get(&id);
        let installed = disk.is_some_and(|(_, inst, _, _)| *inst);
        if spec.name.eq_ignore_ascii_case("Example") && !installed {
            continue;
        }
        seen_addons.insert(id.clone());
        let meta = disk.map(|(_, _, _, m)| m);
        let autoload_order = order_of(&auto_addons, &id);
        let init_txt_order = order_of(&init_addons, &id);
        items.push(HookManagedItem {
            id: id.clone(),
            name: spec.name.clone(),
            kind: HookItemKind::Addon,
            source: HookItemSource::Official,
            installed,
            enabled: autoload_order.is_some(),
            via_init_txt: init_txt_order.is_some(),
            autoload_order,
            init_txt_order,
            version: meta.map(|m| m.version.clone()).unwrap_or_default(),
            author: if !spec.author.is_empty() {
                spec.author.clone()
            } else {
                meta.map(|m| m.author.clone()).unwrap_or_default()
            },
            description: if !spec.description.is_empty() {
                spec.description.clone()
            } else {
                meta.map(|m| m.description.clone()).unwrap_or_default()
            },
            has_data_dir: disk.is_some_and(|(_, _, hd, _)| *hd),
            url: spec.url.clone().or_else(|| meta.and_then(|m| m.url.clone())),
            github: None,
        });
    }
    for (id, (dname, installed, has_data, meta)) in disk_addons {
        if !seen_addons.contains(&id) && installed {
            let name = if meta.name.eq_ignore_ascii_case(&dname)
                && is_safe_hook_item_name(&meta.name)
            {
                meta.name
            } else {
                dname
            };
            let autoload_order = order_of(&auto_addons, &id);
            let init_txt_order = order_of(&init_addons, &id);
            items.push(HookManagedItem {
                id: id.clone(),
                name,
                kind: HookItemKind::Addon,
                source: HookItemSource::Custom,
                installed: true,
                enabled: autoload_order.is_some(),
                via_init_txt: init_txt_order.is_some(),
                autoload_order,
                init_txt_order,
                version: meta.version,
                author: meta.author,
                description: meta.description,
                has_data_dir: has_data,
                url: meta.url,
                github: None,
            });
        }
    }
    items.sort_by(|a, b| {
        (usize::from(a.kind != HookItemKind::Plugin), &a.id)
            .cmp(&(usize::from(b.kind != HookItemKind::Plugin), &b.id))
    });
    (items, profiles, catalog_loaded)
}

/// Fetch official Windower 4 `manifest.xml` and `addons.xml` over HTTPS (max 2 MiB each)
/// and persist them atomically into `<windower_dir>/updates/`.
pub fn fetch_windower_catalog(windower_dir: &Path) -> Result<(), String> {
    if !is_real_dir(windower_dir) {
        return Err("Windower 4 folder was not found.".into());
    }
    let ok_m = parse_https_host_and_path(WINDOWER_MANIFEST_URL)
        .is_some_and(|(h, _)| host_matches_domain(&h, "windower.net"));
    let ok_a = parse_https_host_and_path(WINDOWER_ADDONS_XML_URL).is_some_and(|(h, p)| {
        h == "raw.githubusercontent.com" && p.to_ascii_lowercase().starts_with("/windower/lua/")
    });
    if !ok_m || !ok_a {
        return Err("Refused non-allowlisted Windower catalog URL.".into());
    }

    let (_, m_bytes) = curl_https_get_with_headers(WINDOWER_MANIFEST_URL, &[], MAX_CATALOG_BYTES, false)?;
    let m_xml = String::from_utf8(m_bytes).map_err(|e| format!("Invalid manifest.xml UTF-8: {e}"))?;
    let _ = parse_windower_manifest(&strip_xml_comments(&m_xml))?;

    let (_, a_bytes) =
        curl_https_get_with_headers(WINDOWER_ADDONS_XML_URL, &[], MAX_CATALOG_BYTES, false)?;
    let a_xml = String::from_utf8(a_bytes).map_err(|e| format!("Invalid addons.xml UTF-8: {e}"))?;
    if parse_windower_addons_xml(&a_xml).is_empty() {
        return Err("Windower addons.xml contained no valid addon entries.".into());
    }

    let updates_dir = find_case_insensitive_dir(windower_dir, "updates")
        .unwrap_or_else(|| windower_dir.join("updates"));
    reject_if_symlink(&updates_dir)
        .map_err(|_| "Refused symbolic link for updates dir.".to_string())?;
    fs::create_dir_all(&updates_dir).map_err(|e| format!("Create updates dir failed: {e}"))?;
    for (fname, payload) in [("manifest.xml", m_xml.as_bytes()), ("addons.xml", a_xml.as_bytes())] {
        let dst = find_case_insensitive_file(&updates_dir, fname)
            .unwrap_or_else(|| updates_dir.join(fname));
        reject_if_symlink(&dst).map_err(|_| format!("Refused symbolic link for {fname}."))?;
        write_private_atomic(&dst, payload).map_err(|e| format!("Save {fname} failed: {e}"))?;
    }
    Ok(())
}

fn read_or_fetch_catalog_file(windower_dir: &Path, fname: &str) -> Result<String, String> {
    let probe = || {
        find_case_insensitive_dir(windower_dir, "updates")
            .and_then(|d| find_case_insensitive_file(&d, fname))
            .and_then(|p| read_bounded_utf8(&p, MAX_CATALOG_BYTES))
    };
    if let Some(xml) = probe() {
        return Ok(xml);
    }
    fetch_windower_catalog(windower_dir)?;
    probe().ok_or_else(|| format!("Missing Windower {fname}."))
}

/// Download, PE32-verify, and optionally enable an official Windower 4 plugin from `files.windower.net`.
pub fn install_windower_plugin(windower_dir: &Path, name: &str) -> Result<(), String> {
    install_windower_plugin_with_opts(windower_dir, name, false)
}

/// Variant of `install_windower_plugin` that skips editing `settings.xml` `<autoload>` when
/// `prefer_init_txt` is `true` or the plugin is already loaded in `scripts/init.txt`.
pub fn install_windower_plugin_with_opts(
    windower_dir: &Path,
    name: &str,
    prefer_init_txt: bool,
) -> Result<(), String> {
    if !is_safe_hook_item_name(name) || !is_real_dir(windower_dir) {
        return Err("Invalid Windower plugin or folder.".into());
    }
    let manifest = parse_windower_manifest(&strip_xml_comments(&read_or_fetch_catalog_file(
        windower_dir,
        "manifest.xml",
    )?))?;
    let spec = manifest
        .plugins
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name) && is_safe_manifest_token(&p.name))
        .ok_or_else(|| format!("Plugin '{name}' is not in the official Windower 4 manifest."))?;

    let plugins_dir = find_case_insensitive_dir(windower_dir, "plugins")
        .unwrap_or_else(|| windower_dir.join("plugins"));
    reject_if_symlink(&plugins_dir)
        .map_err(|_| "Refused symbolic link for plugins dir.".to_string())?;
    fs::create_dir_all(&plugins_dir).map_err(|e| format!("Create plugins dir failed: {e}"))?;

    let fname = format!("{}.dll", spec.name);
    let dst = find_case_insensitive_file(&plugins_dir, &fname)
        .unwrap_or_else(|| plugins_dir.join(&fname));
    download_pe_atomic(
        &format!("{WINDOWER_FILES_BASE}/plugins/{fname}"),
        &dst,
        &Arc::new(AtomicBool::new(false)),
    )?;
    if !prefer_init_txt && !windower_init_loads_item(windower_dir, HookItemKind::Plugin, &spec.name)
    {
        toggle_windower_autoload(windower_dir, HookItemKind::Plugin, &spec.name, true)?;
    }
    Ok(())
}

/// Download, extract, and optionally enable an official Windower 4 Lua addon (preserving `data/`).
pub fn install_windower_addon(windower_dir: &Path, name: &str) -> Result<(), String> {
    install_windower_addon_with_opts(windower_dir, name, false)
}

/// Variant of `install_windower_addon` that skips editing `settings.xml` `<autoload>` when
/// `prefer_init_txt` is `true` or the addon is already loaded in `scripts/init.txt`.
pub fn install_windower_addon_with_opts(
    windower_dir: &Path,
    name: &str,
    prefer_init_txt: bool,
) -> Result<(), String> {
    if !is_safe_hook_item_name(name) || !is_real_dir(windower_dir) {
        return Err("Invalid Windower addon or folder.".into());
    }
    let catalog = parse_windower_addons_xml(&read_or_fetch_catalog_file(windower_dir, "addons.xml")?);
    let spec = catalog
        .iter()
        .find(|a| !a.name.eq_ignore_ascii_case("Example") && a.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| format!("Addon '{name}' is not in the official Windower 4 catalog."))?;

    if find_case_insensitive_dir(windower_dir, "plugins")
        .and_then(|d| find_case_insensitive_file(&d, "LuaCore.dll"))
        .is_none()
    {
        install_windower_plugin_with_opts(windower_dir, "LuaCore", prefer_init_txt)?;
    }

    let stage = ScratchDir::new_in(windower_dir, ".crystal-addon-stage")
        .map_err(|e| format!("Create staging dir failed: {e}"))?;
    let (zip_path, unpacked) = (stage.path().join("lua-live.zip"), stage.path().join("unpacked"));
    download_file_resumable(
        WINDOWER_LUA_ARCHIVE_URL,
        &zip_path,
        None,
        &AtomicBool::new(false),
        |_, _| {},
    )
    .map_err(|e| format!("Download Windower Lua archive failed: {e}"))?;
    fs::create_dir_all(&unpacked).map_err(|e| format!("Create unpack dir failed: {e}"))?;
    extract_zip_archive(&zip_path, &unpacked)
        .map_err(|e| format!("Extract Windower Lua archive failed: {e}"))?;

    let src_addons = find_lua_archive_addons_dir(&unpacked)
        .ok_or_else(|| "Windower Lua archive is missing addons/ folder.".to_string())?;
    let dst_addons = find_case_insensitive_dir(windower_dir, "addons")
        .unwrap_or_else(|| windower_dir.join("addons"));
    reject_if_symlink(&dst_addons)
        .map_err(|_| "Refused symbolic link for addons dir.".to_string())?;
    fs::create_dir_all(&dst_addons).map_err(|e| format!("Create addons dir failed: {e}"))?;

    if let Some(src_libs) = find_case_insensitive_dir(&src_addons, "libs") {
        let dst_libs = find_case_insensitive_dir(&dst_addons, "libs")
            .unwrap_or_else(|| dst_addons.join("libs"));
        let opts = TreeCopyOpts {
            case_insensitive_dest: true,
            atomic_files: true,
            ..Default::default()
        };
        copy_tree_with(&src_libs, &dst_libs, &opts, |_, dst_p, is_dir| {
            if !is_dir && fs::symlink_metadata(dst_p).is_ok() {
                TreeCopyAction::Skip
            } else {
                TreeCopyAction::Copy
            }
        })
        .map_err(|e| format!("Install Windower libs failed: {e}"))?;
    }

    let src_dir = find_case_insensitive_dir(&src_addons, &spec.name)
        .ok_or_else(|| format!("Addon '{}' was not found inside Windower Lua archive.", spec.name))?;
    let matched = src_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| is_safe_hook_item_name(s))
        .unwrap_or(&spec.name);
    let dst_dir = find_case_insensitive_dir(&dst_addons, matched)
        .unwrap_or_else(|| dst_addons.join(matched));
    copy_tree_preserving_user_data(&src_dir, &dst_dir)
        .map_err(|e| format!("Install addon '{}' failed: {e}", spec.name))?;
    if !prefer_init_txt && !windower_init_loads_item(windower_dir, HookItemKind::Addon, matched) {
        toggle_windower_autoload(windower_dir, HookItemKind::Addon, matched, true)?;
    }
    Ok(())
}

/// Disable and uninstall a Windower 4 plugin or addon, strictly preserving `addons/<name>/data/`.
pub fn uninstall_windower_item(
    windower_dir: &Path,
    kind: HookItemKind,
    name: &str,
) -> Result<(), String> {
    if kind == HookItemKind::PolPlugin {
        return Err("Windower 4 does not use POL plugins.".into());
    }
    if !is_safe_hook_item_name(name)
        || name.eq_ignore_ascii_case("libs")
        || !is_real_dir(windower_dir)
    {
        return Err("Invalid Windower item name.".into());
    }
    if find_case_insensitive_file(windower_dir, "settings.xml").is_some() {
        toggle_windower_autoload(windower_dir, kind, name, false)?;
    }
    let canon_root = canonicalize_with_tail_no_symlink(windower_dir)?;
    match kind {
        HookItemKind::Plugin => {
            if let Some(dll) = find_case_insensitive_dir(windower_dir, "plugins")
                .and_then(|d| find_case_insensitive_file(&d, &format!("{name}.dll")))
            {
                if !canonicalize_with_tail_no_symlink(&dll)?.starts_with(&canon_root)
                    || !is_real_file(&dll)
                {
                    return Err("Refused unconfined plugin path.".into());
                }
                let fname = dll.file_name().and_then(|s| s.to_str()).unwrap_or(name);
                fs::remove_file(&dll).map_err(|e| format!("Remove '{fname}' failed: {e}"))?;
            }
        }
        HookItemKind::Addon => {
            if let Some(adir) = find_case_insensitive_dir(windower_dir, "addons")
                && let Some(target) = find_case_insensitive_dir(&adir, name)
            {
                let (canon_adir, canon_target) = (
                    canonicalize_with_tail_no_symlink(&adir)?,
                    canonicalize_with_tail_no_symlink(&target)?,
                );
                if !canon_adir.starts_with(&canon_root)
                    || !canon_target.starts_with(&canon_adir)
                    || canon_target == canon_adir
                    || !is_real_dir(&target)
                {
                    return Err("Refused unconfined addon folder.".into());
                }
                for entry in
                    fs::read_dir(&target).map_err(|e| format!("Read addon folder failed: {e}"))?
                {
                    let entry = entry.map_err(|e| format!("Read addon entry failed: {e}"))?;
                    let ft = entry
                        .file_type()
                        .map_err(|e| format!("Inspect addon entry failed: {e}"))?;
                    let efname = entry.file_name();
                    let efname = efname.to_string_lossy();
                    if ft.is_dir() && efname.eq_ignore_ascii_case("data") {
                        continue;
                    }
                    let ep = entry.path();
                    if ft.is_symlink() || ft.is_file() {
                        fs::remove_file(&ep)
                            .map_err(|e| format!("Remove '{efname}' failed: {e}"))?;
                    } else if ft.is_dir() {
                        reject_symlinks_in_tree(&ep)
                            .map_err(|_| format!("Refused symbolic link inside '{efname}'."))?;
                        fs::remove_dir_all(&ep)
                            .map_err(|e| format!("Remove '{efname}' failed: {e}"))?;
                    }
                }
                if find_case_insensitive_dir(&target, "data").is_none() {
                    let _ = fs::remove_dir(&target);
                }
            }
        }
        HookItemKind::PolPlugin => {}
    }
    Ok(())
}

fn format_ui_scale(scale: f32) -> String {
    let clamped = if scale.is_finite() {
        scale.clamp(0.5, 4.0)
    } else {
        1.0
    };
    let s = format!("{clamped:.2}");
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t.is_empty() {
        "1".into()
    } else {
        t.into()
    }
}

/// Update or insert `<profile name="...">` inside Windower's `settings.xml`.
pub fn save_windower_profile(
    windower_dir: &Path,
    profile: &WindowerProfileSummary,
) -> Result<(), String> {
    save_windower_profile_with_rename(windower_dir, profile, None)
}

/// Update or insert `<profile name="...">` inside Windower's `settings.xml`, renaming an existing
/// `<profile name="old">` attribute in place first when `rename_from` is supplied so all non-summary
/// tags (`<width>`, `<height>`, `<windowmode>`, `<initcommand>`, `<uiwidth>`, `<supersampling>`,
/// etc.) and comments are preserved intact.
pub fn save_windower_profile_with_rename(
    windower_dir: &Path,
    profile: &WindowerProfileSummary,
    rename_from: Option<&str>,
) -> Result<(), String> {
    let pname = profile.name.trim();
    if !is_safe_profile_name(pname) {
        return Err("Invalid Windower profile name.".into());
    }
    let old_name = rename_from
        .map(str::trim)
        .filter(|old| !old.is_empty() && !old.eq_ignore_ascii_case("Default") && *old != pname);
    if let Some(old) = old_name
        && !is_safe_profile_name(old)
    {
        return Err("Invalid Windower profile name.".into());
    }
    let ckey = if profile.console_key.trim().is_empty() {
        "Insert"
    } else {
        profile.console_key.trim()
    };
    if ckey.len() > 24 || !is_safe_profile_name(ckey) {
        return Err("Invalid Windower console key.".into());
    }
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (settings_path, raw_xml) = load_or_seed_settings_xml(windower_dir)?;
    let working_xml = match old_name {
        Some(old) => rename_profile_in_place(&raw_xml, old, pname)?,
        None => raw_xml,
    };
    let nl = if working_xml.contains("\r\n") { "\r\n" } else { "\n" };
    let fields = [
        ("consolekey", escape_xml(ckey)),
        ("uiscale", format_ui_scale(profile.ui_scale)),
        (
            "alwaysenablegamepad",
            if profile.always_enable_gamepad {
                "true"
            } else {
                "false"
            }
            .into(),
        ),
        (
            "allowwinkey",
            if profile.allow_win_key {
                "true"
            } else {
                "false"
            }
            .into(),
        ),
    ];
    let updated = upsert_profile_fields(&working_xml, pname, &fields, nl)?;
    write_private_atomic(&settings_path, updated.as_bytes())
        .map_err(|e| format!("Save Windower profile failed: {e}"))
}

/// Delete a named `<profile name="...">` from Windower's `settings.xml` (never deletes `""`).
pub fn delete_windower_profile(windower_dir: &Path, name: &str) -> Result<(), String> {
    let wanted = name.trim();
    if wanted.is_empty() {
        return Err("Cannot delete Windower's default profile.".into());
    }
    if !is_safe_profile_name(wanted) || !is_real_dir(windower_dir) {
        return Err("Invalid Windower profile name.".into());
    }
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = find_case_insensitive_file(windower_dir, "settings.xml")
        .ok_or_else(|| "Windower settings.xml was not found.".to_string())?;
    ensure_one_time_orig_backup(&path)?;
    let raw_xml = read_bounded_utf8(&path, MAX_SETTINGS_BYTES)
        .ok_or_else(|| "Could not read Windower settings.xml.".to_string())?;

    let (mut cur, mut target) = (0usize, None);
    while let Some(sp) = find_uncommented_tag(&raw_xml, cur, "profile") {
        let attr = decode_xml_entities(
            extract_attr_value(&raw_xml[sp.open_start..sp.header_end], "name").unwrap_or(""),
        );
        if !attr.is_empty() && attr.eq_ignore_ascii_case(wanted) {
            target = Some(sp);
            break;
        }
        cur = sp.close_end;
    }
    let sp = target.ok_or_else(|| format!("Windower profile '{wanted}' was not found."))?;
    let mut start = sp.open_start;
    while start > 0 && matches!(raw_xml.as_bytes()[start - 1], b' ' | b'\t') {
        start -= 1;
    }
    let mut end = sp.close_end;
    if raw_xml[end..].starts_with("\r\n") {
        end += 2;
    } else if raw_xml[end..].starts_with('\n') {
        end += 1;
    }
    write_private_atomic(&path, format!("{}{}", &raw_xml[..start], &raw_xml[end..]).as_bytes())
        .map_err(|e| format!("Save Windower settings.xml failed: {e}"))
}
