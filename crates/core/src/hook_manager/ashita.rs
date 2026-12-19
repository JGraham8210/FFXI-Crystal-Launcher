//! Ashita v4 boot `.ini` (`[ashita.polplugins]`), startup script (`/load`, `/addon load`),
//! plugin/polplugin PE scanning, and Lua addon metadata scanning.

use super::xml::ensure_one_time_orig_backup;
use super::{
    first_script_arg, is_reserved_windows_device_stem, is_safe_hook_item_name, order_of,
    read_lua_addon_meta_file, resolve_confined_script, strip_dll_suffix_ci, HookItemKind,
    HookItemSource, HookManagedItem,
};
use crate::discovery::{discover_ashita_inis, is_valid_ashita_boot_ini};
use crate::tool_updates::{
    find_case_insensitive_dir, find_case_insensitive_file, format_dotted_version,
    read_pe_file_version,
};
use crate::util::{
    canonicalize_with_tail_no_symlink, is_real_dir, is_real_file, join_case_insensitive,
    reject_if_symlink, write_private_atomic,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const MAX_ASHITA_TEXT_BYTES: u64 = 1024 * 1024;
const MAX_ASHITA_EXEC_DEPTH: usize = 8;
static ASHITA_SCRIPT_LOCK: Mutex<()> = Mutex::new(());

fn stock_ashita_plugin_info(id_lower: &str) -> Option<(HookItemSource, &'static str)> {
    use HookItemSource::{Official, Required};
    match id_lower {
        "addons" => Some((Required, "Core Lua addon runtime required to load and run Ashita v4 addons.")),
        "hardwaremouse" => Some((Official, "Enables a smooth OS hardware mouse cursor independent of game frame rate.")),
        "minimap" => Some((Official, "Displays a customizable in-game radar and zone minimap overlay.")),
        "screenshot" => Some((Official, "Captures clean high-resolution screenshots to disk.")),
        "thirdparty" => Some((Official, "Provides legacy Windower third-party memory interfaces for external tools.")),
        "toon" => Some((Official, "Applies cel-shaded cartoon post-processing outlines and shading.")),
        "winefix" => Some((Official, "Improves Ashita compatibility under Linux Wine and Proton.")),
        "sandbox" => Some((Official, "Isolates Final Fantasy XI registry, paths, and mutexes for multiboxing.")),
        "quicky" => Some((Official, "Quick launcher and command palette overlay inside Final Fantasy XI.")),
        "extraslots" => Some((Official, "Unlocks display and selection of additional character slots on login.")),
        _ => None,
    }
}

fn read_bounded_text(path: &Path) -> Option<String> {
    if !is_real_file(path) {
        return None;
    }
    let mut raw = Vec::new();
    File::open(path).ok()?.take(MAX_ASHITA_TEXT_BYTES + 1).read_to_end(&mut raw).ok()?;
    if raw.len() as u64 > MAX_ASHITA_TEXT_BYTES || raw.contains(&0) {
        return None;
    }
    Some(String::from_utf8(raw).unwrap_or_else(|e| e.as_bytes().iter().map(|&b| char::from(b)).collect()))
}

/// Strictly validate `[ashita.boot] script = <name>.txt` as a single confined `.txt` filename.
pub(crate) fn sanitize_ashita_script_name(raw: &str) -> Option<String> {
    let unquoted = raw.split(';').next().unwrap_or("").trim().trim_matches(['"', '\'']).trim();
    if unquoted.is_empty()
        || unquoted.len() > 64
        || unquoted.starts_with(['.', '-'])
        || unquoted.contains("..")
        || unquoted.contains(['/', '\\', ':', '\0'])
        || unquoted.chars().any(char::is_control)
        || !unquoted.to_ascii_lowercase().ends_with(".txt")
        || is_reserved_windows_device_stem(unquoted)
    {
        return None;
    }
    let mut comps = Path::new(unquoted).components();
    (matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none())
        .then(|| unquoted.to_string())
}

fn parse_ashita_boot_ini(ini_text: &str) -> (String, Vec<String>) {
    let ini_text = ini_text.strip_prefix('\u{FEFF}').unwrap_or(ini_text);
    let mut script_name = "default.txt".to_string();
    let mut polplugins = Vec::new();
    let mut section = String::new();
    for line in ini_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with([';', '#']) {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else { continue };
        let key = k.trim();
        if section == "ashita.boot" && key.eq_ignore_ascii_case("script") {
            script_name = sanitize_ashita_script_name(v).unwrap_or_else(|| "default.txt".into());
        } else if section == "ashita.polplugins" && is_safe_hook_item_name(key) {
            let val = v.split(';').next().unwrap_or("").trim();
            let low = key.to_ascii_lowercase();
            if val == "1" || val.eq_ignore_ascii_case("true") {
                if !polplugins.contains(&low) {
                    polplugins.push(low);
                }
            } else {
                polplugins.retain(|p| p != &low);
            }
        }
    }
    (script_name, polplugins)
}

fn parse_ashita_script(script_text: &str) -> (Vec<String>, Vec<String>) {
    let script_text = script_text.strip_prefix('\u{FEFF}').unwrap_or(script_text);
    let (mut plugins, mut addons) = (Vec::new(), Vec::new());
    for line in script_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut toks = trimmed.split_ascii_whitespace();
        match (toks.next(), toks.next(), toks.next()) {
            (Some(c), Some(name), _) if c.eq_ignore_ascii_case("/load") => {
                let id = strip_dll_suffix_ci(name).to_ascii_lowercase();
                if !plugins.contains(&id) {
                    plugins.push(id);
                }
            }
            (Some(c), Some(sub), Some(name))
                if c.eq_ignore_ascii_case("/addon") && sub.eq_ignore_ascii_case("load") =>
            {
                let id = name.to_ascii_lowercase();
                if !addons.contains(&id) {
                    addons.push(id);
                }
            }
            _ => {}
        }
    }
    (plugins, addons)
}

struct AshitaExecWalkState {
    visited: HashSet<PathBuf>,
    bytes_read: usize,
    sub_plugins: Vec<String>,
    sub_addons: Vec<String>,
}

fn scan_ashita_exec_subscripts_rec(
    script_text: &str,
    scripts_dir: &Path,
    canon_scripts: &Path,
    depth: usize,
    state: &mut AshitaExecWalkState,
) {
    if depth >= MAX_ASHITA_EXEC_DEPTH {
        return;
    }
    let text = script_text.strip_prefix('\u{FEFF}').unwrap_or(script_text);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut toks = trimmed.split_ascii_whitespace();
        let Some(cmd) = toks.next() else { continue };
        if !cmd.eq_ignore_ascii_case("/exec") {
            continue;
        }
        let Some(target) = first_script_arg(&trimmed[cmd.len()..], &['#', ';']) else {
            continue;
        };
        let Some(canon_sub) = resolve_confined_script(scripts_dir, canon_scripts, &target) else {
            continue;
        };
        if !state.visited.insert(canon_sub.clone()) {
            continue;
        }
        let remaining = (MAX_ASHITA_TEXT_BYTES as usize).saturating_sub(state.bytes_read);
        if remaining == 0 {
            continue;
        }
        if let Some(sub_text) = read_bounded_text(&canon_sub) {
            if sub_text.len() > remaining {
                continue;
            }
            state.bytes_read = state.bytes_read.saturating_add(sub_text.len());
            let (ps, ads) = parse_ashita_script(&sub_text);
            for p in ps {
                if !state.sub_plugins.contains(&p) {
                    state.sub_plugins.push(p);
                }
            }
            for a in ads {
                if !state.sub_addons.contains(&a) {
                    state.sub_addons.push(a);
                }
            }
            scan_ashita_exec_subscripts_rec(
                &sub_text,
                scripts_dir,
                canon_scripts,
                depth + 1,
                state,
            );
        }
    }
}

fn parse_ashita_exec_subscripts(
    scripts_dir: &Path,
    main_script_path: &Path,
    main_script_text: &str,
) -> (Vec<String>, Vec<String>) {
    let Ok(canon_scripts) = canonicalize_with_tail_no_symlink(scripts_dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut visited = HashSet::new();
    if let Ok(canon_main) = canonicalize_with_tail_no_symlink(main_script_path) {
        visited.insert(canon_main);
    }
    let mut state = AshitaExecWalkState {
        visited,
        bytes_read: 0,
        sub_plugins: Vec::new(),
        sub_addons: Vec::new(),
    };
    scan_ashita_exec_subscripts_rec(
        main_script_text,
        scripts_dir,
        &canon_scripts,
        0,
        &mut state,
    );
    (state.sub_plugins, state.sub_addons)
}

fn select_active_boot_ini(boot_inis: &[String], requested: Option<&str>) -> String {
    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = boot_inis.iter().find(|b| b.eq_ignore_ascii_case(req)) {
            return found.clone();
        }
        if boot_inis.is_empty() && is_valid_ashita_boot_ini(req) {
            return req.to_string();
        }
    }
    boot_inis
        .iter()
        .find(|b| !b.to_ascii_lowercase().starts_with("example"))
        .or_else(|| {
            boot_inis
                .iter()
                .find(|b| b.eq_ignore_ascii_case("example-retail.ini"))
        })
        .or_else(|| boot_inis.first())
        .cloned()
        .unwrap_or_else(|| "default.ini".into())
}

/// Scan Ashita v4 boot `.ini` files, resolved startup script, `polplugins/*.dll`, `plugins/*.dll`,
/// and `addons/<dir>/<dir>.lua`.
pub fn scan_ashita_inventory(
    ashita_dir: &Path,
    selected_ini: Option<&str>,
) -> (Vec<String>, String, String, Vec<HookManagedItem>, bool) {
    let boot_inis = discover_ashita_inis(Some(&ashita_dir.to_string_lossy()), None);
    let active_ini = select_active_boot_ini(&boot_inis, selected_ini);

    let cfg_dir = join_case_insensitive(ashita_dir, OsStr::new("config"));
    let boot_dir = join_case_insensitive(&cfg_dir, OsStr::new("boot"));
    let ini_path = join_case_insensitive(&boot_dir, OsStr::new(&active_ini));
    let (script_name, enabled_pol) = read_bounded_text(&ini_path)
        .map(|s| parse_ashita_boot_ini(&s))
        .unwrap_or_else(|| ("default.txt".into(), Vec::new()));

    let scripts_dir = join_case_insensitive(ashita_dir, OsStr::new("scripts"));
    let script_path = join_case_insensitive(&scripts_dir, OsStr::new(&script_name));
    let main_script_text = read_bounded_text(&script_path).unwrap_or_default();
    let (enabled_plugins, enabled_addons) = parse_ashita_script(&main_script_text);
    let (exec_plugins, exec_addons) =
        parse_ashita_exec_subscripts(&scripts_dir, &script_path, &main_script_text);
    let addons_plugin_enabled = enabled_plugins.iter().any(|p| p == "addons")
        || exec_plugins.iter().any(|p| p == "addons");

    let empty_vec: Vec<String> = Vec::new();
    let mut items = Vec::new();
    for (folder, kind, enabled_list, exec_list) in [
        ("plugins", HookItemKind::Plugin, &enabled_plugins, &exec_plugins),
        ("polplugins", HookItemKind::PolPlugin, &enabled_pol, &empty_vec),
    ] {
        if let Some(dir) = find_case_insensitive_dir(ashita_dir, folder)
            && let Ok(entries) = fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().into_owned();
                if !is_real_file(&p) || fname.len() <= 4 || !fname[fname.len() - 4..].eq_ignore_ascii_case(".dll") {
                    continue;
                }
                let stem = &fname[..fname.len() - 4];
                if !is_safe_hook_item_name(stem) {
                    continue;
                }
                let id = stem.to_ascii_lowercase();
                let ver = read_pe_file_version(&p).map(format_dotted_version).unwrap_or_default();
                let (source, author, desc) = match stock_ashita_plugin_info(&id) {
                    Some((src, d)) => (
                        if kind == HookItemKind::PolPlugin && src == HookItemSource::Required {
                            HookItemSource::Official
                        } else {
                            src
                        },
                        "Ashita Development Team".into(),
                        d.into(),
                    ),
                    None => (HookItemSource::Custom, String::new(), String::new()),
                };
                let has_data = find_case_insensitive_dir(&cfg_dir, stem).is_some()
                    || find_case_insensitive_dir(&cfg_dir, "plugins")
                        .is_some_and(|pd| find_case_insensitive_dir(&pd, stem).is_some());
                let autoload_order = order_of(enabled_list, &id);
                let init_txt_order = order_of(exec_list, &id);
                items.push(HookManagedItem {
                    id: id.clone(),
                    name: stem.to_string(),
                    kind,
                    source,
                    installed: true,
                    enabled: autoload_order.is_some(),
                    via_init_txt: init_txt_order.is_some(),
                    autoload_order,
                    init_txt_order,
                    version: ver,
                    author,
                    description: desc,
                    has_data_dir: has_data,
                    url: None,
                    github: None,
                });
            }
        }
    }

    let cfg_addons_dir = find_case_insensitive_dir(&cfg_dir, "addons");
    if let Some(adir) = find_case_insensitive_dir(ashita_dir, "addons")
        && let Ok(entries) = fs::read_dir(&adir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let dname = entry.file_name().to_string_lossy().into_owned();
            if !is_real_dir(&p) || dname.eq_ignore_ascii_case("libs") || !is_safe_hook_item_name(&dname) {
                continue;
            }
            let Some(lua_file) = find_case_insensitive_file(&p, &format!("{dname}.lua")) else {
                continue;
            };
            let meta = read_lua_addon_meta_file(&lua_file);
            let id = dname.to_ascii_lowercase();
            let is_official = meta.author.eq_ignore_ascii_case("atom0s")
                || meta.author.to_ascii_lowercase().contains("ashita")
                || meta.url.as_deref().is_some_and(|u| u.to_ascii_lowercase().contains("ashitaxi.com"));
            let display_name = if meta.name.eq_ignore_ascii_case(&dname) && is_safe_hook_item_name(&meta.name) {
                meta.name
            } else {
                dname.clone()
            };
            let has_data = cfg_addons_dir
                .as_ref()
                .is_some_and(|ca| find_case_insensitive_dir(ca, &dname).is_some());
            let autoload_order = order_of(&enabled_addons, &id);
            let init_txt_order = order_of(&exec_addons, &id);
            items.push(HookManagedItem {
                id: id.clone(),
                name: display_name,
                kind: HookItemKind::Addon,
                source: if is_official { HookItemSource::Official } else { HookItemSource::Custom },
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
        let rank = |k: HookItemKind| match k {
            HookItemKind::Plugin => 0usize,
            HookItemKind::Addon => 1,
            HookItemKind::PolPlugin => 2,
        };
        (rank(a.kind), &a.id).cmp(&(rank(b.kind), &b.id))
    });
    (boot_inis, active_ini, script_name, items, addons_plugin_enabled)
}

/// Toggle an Ashita v4 `PolPlugin` (in `config/boot/<ini_name>`) or `Plugin` / `Addon`
/// (in `scripts/<script_name>`), creating a one-time `.crystal-orig` backup and writing atomically.
pub fn toggle_ashita_item(
    ashita_dir: &Path,
    ini_name: &str,
    kind: HookItemKind,
    name: &str,
    enable: bool,
) -> Result<(), String> {
    if !is_real_dir(ashita_dir) {
        return Err("Ashita v4 folder was not found.".into());
    }
    if !is_safe_hook_item_name(name) {
        return Err("Invalid Ashita item name.".into());
    }
    let effective_ini = if ini_name.trim().is_empty() {
        let inis = discover_ashita_inis(Some(&ashita_dir.to_string_lossy()), None);
        select_active_boot_ini(&inis, None)
    } else if is_valid_ashita_boot_ini(ini_name) {
        ini_name.trim().to_string()
    } else {
        return Err("Invalid Ashita boot config filename.".into());
    };

    let _guard = ASHITA_SCRIPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg_dir = join_case_insensitive(ashita_dir, OsStr::new("config"));
    let boot_dir = join_case_insensitive(&cfg_dir, OsStr::new("boot"));
    reject_if_symlink(&cfg_dir).map_err(|_| "Refused symbolic link for Ashita config dir.".to_string())?;
    reject_if_symlink(&boot_dir).map_err(|_| "Refused symbolic link for Ashita boot dir.".to_string())?;
    let ini_path = join_case_insensitive(&boot_dir, OsStr::new(&effective_ini));
    reject_if_symlink(&ini_path).map_err(|_| format!("Refused symbolic link for '{effective_ini}'."))?;

    if kind == HookItemKind::PolPlugin {
        if !is_real_file(&ini_path) {
            return Err(format!("Ashita boot config '{effective_ini}' was not found."));
        }
        ensure_one_time_orig_backup(&ini_path)?;
        let raw_ini = read_bounded_text(&ini_path)
            .ok_or_else(|| format!("Could not read Ashita boot config '{effective_ini}'."))?;
        let updated = edit_ashita_polplugins_ini(&raw_ini, name, enable);
        return write_private_atomic(&ini_path, updated.as_bytes())
            .map_err(|e| format!("Save Ashita boot config failed: {e}"));
    }

    let script_name = read_bounded_text(&ini_path)
        .map(|s| parse_ashita_boot_ini(&s).0)
        .unwrap_or_else(|| "default.txt".into());
    let scripts_dir = join_case_insensitive(ashita_dir, OsStr::new("scripts"));
    reject_if_symlink(&scripts_dir).map_err(|_| "Refused symbolic link for Ashita scripts dir.".to_string())?;
    fs::create_dir_all(&scripts_dir).map_err(|e| format!("Create Ashita scripts dir failed: {e}"))?;
    let script_path = join_case_insensitive(&scripts_dir, OsStr::new(&script_name));
    ensure_one_time_orig_backup(&script_path)?;

    let raw_script = if is_real_file(&script_path) {
        read_bounded_text(&script_path)
            .ok_or_else(|| format!("Could not read Ashita script '{script_name}'."))?
    } else {
        "# Ashita v4 Startup Script\r\n\r\n/wait 3\r\n".to_string()
    };
    let updated = edit_ashita_script(&raw_script, kind, name, enable);
    write_private_atomic(&script_path, updated.as_bytes())
        .map_err(|e| format!("Save Ashita script '{script_name}' failed: {e}"))
}

fn edit_ashita_polplugins_ini(raw_ini: &str, target: &str, enable: bool) -> String {
    let raw_ini = raw_ini.strip_prefix('\u{FEFF}').unwrap_or(raw_ini);
    let nl = if raw_ini.contains("\r\n") { "\r\n" } else { "\n" };
    let val_str = if enable { "1" } else { "0" };
    let mut lines: Vec<String> = if raw_ini.is_empty() {
        Vec::new()
    } else {
        raw_ini.split_inclusive('\n').map(str::to_string).collect()
    };
    let mut section = String::new();
    let mut saw_polplugins_sec = false;
    let mut updated_in_place = false;
    let mut sec_end_idx = lines.len();

    for (idx, line) in lines.iter_mut().enumerate() {
        let trimmed = line.trim();
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if section == "ashita.polplugins" && sec_end_idx == usize::MAX {
                sec_end_idx = idx;
            }
            section = sec.trim().to_ascii_lowercase();
            if section == "ashita.polplugins" {
                saw_polplugins_sec = true;
                sec_end_idx = usize::MAX;
            }
            continue;
        }
        if section == "ashita.polplugins"
            && !trimmed.starts_with([';', '#'])
            && let Some((head, rest)) = line.split_once('=')
            && head.trim().eq_ignore_ascii_case(target)
        {
            let eol = if rest.ends_with("\r\n") { "\r\n" } else if rest.ends_with('\n') { "\n" } else { "" };
            let body = &rest[..rest.len() - eol.len()];
            let pad = &body[..body.len() - body.trim_start().len()];
            let pad = if pad.is_empty() && head.ends_with(' ') { " " } else { pad };
            *line = format!("{head}={pad}{val_str}{eol}");
            updated_in_place = true;
        }
    }
    if sec_end_idx == usize::MAX {
        sec_end_idx = lines.len();
    }

    if !updated_in_place {
        if saw_polplugins_sec {
            let mut ins = sec_end_idx;
            while ins > 0 && lines[ins - 1].trim().is_empty() {
                ins -= 1;
            }
            if ins > 0 && !lines[ins - 1].ends_with('\n') {
                lines[ins - 1].push_str(nl);
            }
            lines.insert(ins, format!("{target} = {val_str}{nl}"));
        } else {
            if let Some(last) = lines.last_mut() && !last.ends_with('\n') {
                last.push_str(nl);
            }
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(nl.to_string());
            }
            lines.push(format!("[ashita.polplugins]{nl}"));
            lines.push(format!("{target} = {val_str}{nl}"));
        }
    }
    lines.concat()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptLineKind<'a> {
    PluginLoad(&'a str),
    AddonLoad(&'a str),
    BindOrAlias,
    Wait,
    Other,
}

fn classify_script_line(line: &str) -> ScriptLineKind<'_> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return ScriptLineKind::Other;
    }
    let mut toks = t.split_ascii_whitespace();
    match (toks.next(), toks.next(), toks.next()) {
        (Some(c), Some(n), _) if c.eq_ignore_ascii_case("/load") => {
            ScriptLineKind::PluginLoad(strip_dll_suffix_ci(n))
        }
        (Some(c), Some(s), Some(n)) if c.eq_ignore_ascii_case("/addon") && s.eq_ignore_ascii_case("load") => {
            ScriptLineKind::AddonLoad(n)
        }
        (Some(c), _, _) if c.eq_ignore_ascii_case("/wait") => ScriptLineKind::Wait,
        (Some(c), _, _) if c.eq_ignore_ascii_case("/bind") || c.eq_ignore_ascii_case("/alias") => {
            ScriptLineKind::BindOrAlias
        }
        _ => ScriptLineKind::Other,
    }
}

fn insert_line_at(lines: &mut Vec<String>, idx: usize, text: &str, nl: &str) {
    if idx > 0 && idx == lines.len() && !lines[idx - 1].ends_with('\n') {
        lines[idx - 1].push_str(nl);
    }
    lines.insert(idx, format!("{text}{nl}"));
}

fn edit_ashita_script(raw_script: &str, kind: HookItemKind, name: &str, enable: bool) -> String {
    let raw_script = raw_script.strip_prefix('\u{FEFF}').unwrap_or(raw_script);
    let nl = if raw_script.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = if raw_script.is_empty() {
        Vec::new()
    } else {
        raw_script.split_inclusive('\n').map(str::to_string).collect()
    };

    let matches_target = |line: &str| match (kind, classify_script_line(line)) {
        (HookItemKind::Plugin, ScriptLineKind::PluginLoad(p)) => p.eq_ignore_ascii_case(name),
        (HookItemKind::Addon, ScriptLineKind::AddonLoad(a)) => a.eq_ignore_ascii_case(name),
        _ => false,
    };

    if !enable {
        lines.retain(|l| !matches_target(l));
        return lines.concat();
    }

    // When enabling any addon, ensure `/load addons` exists somewhere in the script;
    // NEVER delete and relocate an existing `/load addons` placed after `/wait`.
    if kind == HookItemKind::Addon {
        let has_addons_anywhere = lines
            .iter()
            .any(|l| matches!(classify_script_line(l), ScriptLineKind::PluginLoad(p) if p.eq_ignore_ascii_case("addons")));
        if !has_addons_anywhere {
            let ins = plugin_insert_index(&lines);
            insert_line_at(&mut lines, ins, "/load addons", nl);
        }
    }

    // Never delete and relocate a plugin or addon intentionally placed after `/wait`.
    if !lines.iter().any(|l| matches_target(l)) {
        let (ins, cmd) = match kind {
            HookItemKind::Plugin => (plugin_insert_index(&lines), format!("/load {name}")),
            HookItemKind::Addon => (addon_insert_index(&lines), format!("/addon load {name}")),
            HookItemKind::PolPlugin => return lines.concat(),
        };
        insert_line_at(&mut lines, ins, &cmd, nl);
    }
    lines.concat()
}

/// Swap an Ashita plugin/addon line up or down one slot in-place inside `scripts/<script_name>`,
/// preserving comments, `/wait`, `/bind`, `/alias`, and `/exec` lines untouched.
/// (`HookItemKind::PolPlugin` is a no-op because `[ashita.polplugins]` in `boot.ini` is unordered.)
pub fn reorder_ashita_item(
    ashita_dir: &Path,
    ini_name: &str,
    kind: HookItemKind,
    name: &str,
    move_up: bool,
) -> Result<(), String> {
    if !is_real_dir(ashita_dir) {
        return Err("Ashita v4 folder was not found.".into());
    }
    if !is_safe_hook_item_name(name) {
        return Err("Invalid Ashita item name.".into());
    }
    let effective_ini = if ini_name.trim().is_empty() {
        let inis = discover_ashita_inis(Some(&ashita_dir.to_string_lossy()), None);
        select_active_boot_ini(&inis, None)
    } else if is_valid_ashita_boot_ini(ini_name) {
        ini_name.trim().to_string()
    } else {
        return Err("Invalid Ashita boot config filename.".into());
    };

    if kind == HookItemKind::PolPlugin {
        return Ok(());
    }

    let _guard = ASHITA_SCRIPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg_dir = join_case_insensitive(ashita_dir, OsStr::new("config"));
    let boot_dir = join_case_insensitive(&cfg_dir, OsStr::new("boot"));
    reject_if_symlink(&cfg_dir).map_err(|_| "Refused symbolic link for Ashita config dir.".to_string())?;
    reject_if_symlink(&boot_dir).map_err(|_| "Refused symbolic link for Ashita boot dir.".to_string())?;
    let ini_path = join_case_insensitive(&boot_dir, OsStr::new(&effective_ini));
    reject_if_symlink(&ini_path).map_err(|_| format!("Refused symbolic link for '{effective_ini}'."))?;

    let script_name = read_bounded_text(&ini_path)
        .map(|s| parse_ashita_boot_ini(&s).0)
        .unwrap_or_else(|| "default.txt".into());
    let scripts_dir = join_case_insensitive(ashita_dir, OsStr::new("scripts"));
    reject_if_symlink(&scripts_dir).map_err(|_| "Refused symbolic link for Ashita scripts dir.".to_string())?;
    let script_path = join_case_insensitive(&scripts_dir, OsStr::new(&script_name));
    if !is_real_file(&script_path) {
        return Ok(());
    }
    ensure_one_time_orig_backup(&script_path)?;
    let raw_script = read_bounded_text(&script_path)
        .ok_or_else(|| format!("Could not read Ashita script '{script_name}'."))?;
    let (exec_plugins, exec_addons) =
        parse_ashita_exec_subscripts(&scripts_dir, &script_path, &raw_script);
    let exec_set = match kind {
        HookItemKind::Plugin => &exec_plugins,
        HookItemKind::Addon => &exec_addons,
        HookItemKind::PolPlugin => unreachable!(),
    };
    let nl = if raw_script.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = raw_script
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw_script)
        .split_inclusive('\n')
        .map(str::to_string)
        .collect();
    let mut seen = HashSet::new();
    let matching: Vec<(usize, String)> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, line)| {
            let id = match (kind, classify_script_line(line)) {
                (HookItemKind::Plugin, ScriptLineKind::PluginLoad(p)) => p.to_ascii_lowercase(),
                (HookItemKind::Addon, ScriptLineKind::AddonLoad(a)) => a.to_ascii_lowercase(),
                _ => return None,
            };
            if exec_set.iter().any(|x| x.eq_ignore_ascii_case(&id)) {
                return None;
            }
            seen.insert(id.clone()).then_some((i, id))
        })
        .collect();
    let Some(pos) = matching.iter().position(|(_, n)| n.eq_ignore_ascii_case(name)) else {
        return Ok(());
    };
    let other = if move_up {
        pos.checked_sub(1)
    } else if pos + 1 < matching.len() {
        Some(pos + 1)
    } else {
        None
    };
    let Some(other_pos) = other else { return Ok(()) };
    let (a, b) = (matching[pos].0, matching[other_pos].0);
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if lines[lo + 1..hi]
        .iter()
        .any(|l| classify_script_line(l) == ScriptLineKind::Wait)
    {
        return Err(format!(
            "Cannot reorder '{name}' across a /wait barrier in '{script_name}'."
        ));
    }
    if kind == HookItemKind::Plugin
        && matches!(
            classify_script_line(&lines[lo]),
            ScriptLineKind::PluginLoad(p) if p.eq_ignore_ascii_case("addons")
        )
    {
        let first_addon_dep = lines.iter().position(|l| {
            matches!(classify_script_line(l), ScriptLineKind::AddonLoad(_))
                || (!exec_addons.is_empty() && line_is_ashita_exec(l))
        });
        if first_addon_dep.is_some_and(|fa| hi >= fa) {
            return Err(format!(
                "Cannot move '/load addons' below '/addon load' commands in '{script_name}'."
            ));
        }
    }
    if !lines[a].ends_with('\n') { lines[a].push_str(nl); }
    if !lines[b].ends_with('\n') { lines[b].push_str(nl); }
    lines.swap(a, b);
    write_private_atomic(&script_path, lines.concat().as_bytes())
        .map_err(|e| format!("Save Ashita script '{script_name}' failed: {e}"))
}

fn line_is_ashita_exec(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty()
        && !t.starts_with('#')
        && t.split_ascii_whitespace()
            .next()
            .is_some_and(|c| c.eq_ignore_ascii_case("/exec"))
}

fn plugin_insert_index(lines: &[String]) -> usize {
    let w = lines.iter().position(|l| classify_script_line(l) == ScriptLineKind::Wait).unwrap_or(lines.len());
    let first_addon = lines[..w].iter().position(|l| matches!(classify_script_line(l), ScriptLineKind::AddonLoad(_)));
    let ceiling = first_addon.unwrap_or(w);
    if let Some(last_load) = lines[..ceiling].iter().rposition(|l| matches!(classify_script_line(l), ScriptLineKind::PluginLoad(_))) {
        last_load + 1
    } else if let Some(fa) = first_addon {
        fa
    } else if let Some(fb) = lines[..w].iter().position(|l| classify_script_line(l) == ScriptLineKind::BindOrAlias) {
        fb
    } else {
        w
    }
}

fn addon_insert_index(lines: &[String]) -> usize {
    let addons_plugin_pos = lines.iter().position(|l| {
        matches!(
            classify_script_line(l),
            ScriptLineKind::PluginLoad(p) if p.eq_ignore_ascii_case("addons")
        )
    });
    let w = lines
        .iter()
        .position(|l| classify_script_line(l) == ScriptLineKind::Wait)
        .unwrap_or(lines.len());
    if let Some(ap) = addons_plugin_pos
        && ap >= w
    {
        let seg_end = lines[ap + 1..]
            .iter()
            .position(|l| {
                matches!(
                    classify_script_line(l),
                    ScriptLineKind::Wait | ScriptLineKind::BindOrAlias
                )
            })
            .map(|rel| ap + 1 + rel)
            .unwrap_or(lines.len());
        return lines[ap + 1..seg_end]
            .iter()
            .rposition(|l| matches!(classify_script_line(l), ScriptLineKind::AddonLoad(_)))
            .map(|rel| ap + 1 + rel + 1)
            .unwrap_or(ap + 1);
    }
    if let Some(last_addon) = lines[..w]
        .iter()
        .rposition(|l| matches!(classify_script_line(l), ScriptLineKind::AddonLoad(_)))
    {
        last_addon + 1
    } else if let Some(last_load) = lines[..w]
        .iter()
        .rposition(|l| matches!(classify_script_line(l), ScriptLineKind::PluginLoad(_)))
    {
        last_load + 1
    } else if let Some(fb) = lines[..w]
        .iter()
        .position(|l| classify_script_line(l) == ScriptLineKind::BindOrAlias)
    {
        fb
    } else {
        w
    }
}
