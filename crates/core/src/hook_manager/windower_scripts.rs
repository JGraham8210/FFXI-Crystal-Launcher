//! Windower 4 `settings.xml` (`<autoload>`, `<profile>` display sync) and recursive
//! `scripts/init.txt` / `<initcommand>` order-preserving parser & editor.

use super::xml::{
    decode_xml_entities, ensure_one_time_orig_backup, escape_xml, extract_all_tag_values,
    extract_attr_value, extract_tag_value, find_uncommented_tag, read_bounded_utf8,
    replace_attr_value, TagSpan,
};
use super::{
    first_script_arg, is_safe_hook_item_name, resolve_confined_script, strip_dll_suffix_ci,
    HookItemKind, WindowerProfileDisplay,
};
use crate::tool_updates::{find_case_insensitive_dir, find_case_insensitive_file};
use crate::util::{
    canonicalize_with_tail_no_symlink, is_real_dir, is_real_file, write_private_atomic,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub(super) const MAX_SETTINGS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INIT_SCRIPT_BYTES: usize = 1024 * 1024;
const MAX_INIT_SCRIPT_DEPTH: usize = 8;
pub(super) static SETTINGS_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn is_safe_profile_name(name: &str) -> bool {
    name.len() <= 64
        && !name.contains(['<', '>', '"', '\'', '&', '/', '\\', '\0'])
        && !name.chars().any(char::is_control)
}

pub(super) fn load_or_seed_settings_xml(windower_dir: &Path) -> Result<(PathBuf, String), String> {
    if !is_real_dir(windower_dir) {
        return Err("Windower 4 folder was not found.".into());
    }
    let path = find_case_insensitive_file(windower_dir, "settings.xml")
        .unwrap_or_else(|| windower_dir.join("settings.xml"));
    ensure_one_time_orig_backup(&path)?;
    if is_real_file(&path) {
        let xml = read_bounded_utf8(&path, MAX_SETTINGS_BYTES)
            .ok_or_else(|| "Could not read Windower settings.xml.".to_string())?;
        Ok((path, xml))
    } else {
        Ok((
            path,
            concat!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<settings>\r\n",
                "  <launcher>\r\n    <branch>stable</branch>\r\n  </launcher>\r\n  <autoload>\r\n  </autoload>\r\n",
                "  <profile name=\"\">\r\n    <consolekey>Insert</consolekey>\r\n    <uiscale>1</uiscale>\r\n  </profile>\r\n</settings>\r\n"
            )
            .to_string(),
        ))
    }
}

/// Parse Windower 4 `<profile>` display override fields (`width`, `height`, `windowmode`,
/// `uiscale`, `uiwidth`, `uiheight`) with default-profile inheritance for cached diagnostics.
pub fn parse_windower_profile_displays(windower_dir: &Path) -> Vec<WindowerProfileDisplay> {
    let Some(xml) = find_case_insensitive_file(windower_dir, "settings.xml")
        .and_then(|p| read_bounded_utf8(&p, MAX_SETTINGS_BYTES))
    else {
        return Vec::new();
    };
    let apply_body = |base: &mut WindowerProfileDisplay, body: &str| {
        if let Some(v) = extract_tag_value(body, "width")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
        {
            base.width = Some(v);
        }
        if let Some(v) = extract_tag_value(body, "height")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
        {
            base.height = Some(v);
        }
        if let Some(v) = extract_tag_value(body, "uiwidth")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
        {
            base.ui_width = Some(v);
        }
        if let Some(v) = extract_tag_value(body, "uiheight")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
        {
            base.ui_height = Some(v);
        }
        if let Some(v) = extract_tag_value(body, "uiscale")
            .and_then(|s| s.parse::<f32>().ok())
            .filter(|v| v.is_finite())
        {
            base.ui_scale = v.clamp(0.5, 4.0);
        }
        if let Some(mode) = extract_tag_value(body, "windowmode").filter(|s| !s.is_empty()) {
            let canonical = match mode.to_ascii_lowercase().as_str() {
                "fullscreen" => "Fullscreen",
                "borderless" | "borderlesswindowed" => "Borderless",
                _ => "Windowed",
            };
            base.window_mode = Some(canonical.into());
        }
    };
    let (mut default_prof, mut raw_named, mut cur) = (
        WindowerProfileDisplay::default(),
        Vec::<(String, String)>::new(),
        0usize,
    );
    while let Some(sp) = find_uncommented_tag(&xml, cur, "profile") {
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
    let mut out = Vec::with_capacity(1 + raw_named.len());
    out.push(default_prof.clone());
    for (name, body) in raw_named {
        let mut p = WindowerProfileDisplay {
            name,
            ..default_prof.clone()
        };
        apply_body(&mut p, &body);
        out.push(p);
    }
    out
}

pub(super) fn extract_default_init_command(raw_xml: &str) -> Option<String> {
    let mut cur = 0usize;
    while let Some(sp) = find_uncommented_tag(raw_xml, cur, "profile") {
        cur = sp.close_end;
        if sp.self_closing {
            continue;
        }
        let name = decode_xml_entities(
            extract_attr_value(&raw_xml[sp.open_start..sp.header_end], "name").unwrap_or(""),
        );
        if !name.is_empty() {
            continue;
        }
        let body = &raw_xml[sp.header_end..sp.inner_end];
        if let Some(cmd) = extract_tag_value(body, "initcommand")
            .map(|s| decode_xml_entities(&s))
            .filter(|s| !s.is_empty())
        {
            return Some(cmd);
        }
    }
    None
}

/// Strip Windower `//` comments outside double-quoted strings, treating `//` as a comment only at
/// line start or immediately after ASCII whitespace (so URLs like `https://...` and quoted
/// commands like `bind ^t "input //gs c toggle"` stay intact, matching host `windower_init.rs`).
fn strip_windower_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes
            && bytes[i] == b'/'
            && bytes.get(i + 1) == Some(&b'/')
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Split a Windower script line on `;` separators strictly outside double-quoted strings so
/// `bind ^r "lua unload gearswap; lua load gearswap"` remains a single statement.
fn split_windower_statements(code: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (i, &b) in code.as_bytes().iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b';' && !in_quotes {
            out.push(&code[start..i]);
            start = i + 1;
        }
    }
    out.push(&code[start..]);
    out
}

fn parse_windower_script_text(
    text: &str,
    scripts_ctx: Option<(&Path, &Path)>,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    bytes_read: &mut usize,
    plugins: &mut Vec<String>,
    addons: &mut Vec<String>,
) {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for line in text.lines() {
        let code = strip_windower_line_comment(line).trim();
        for stmt in split_windower_statements(code) {
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            let mut toks = stmt.split_ascii_whitespace();
            match (toks.next(), toks.next(), toks.next()) {
                (Some(c), Some(n), _) if c.eq_ignore_ascii_case("load") => {
                    let clean = strip_dll_suffix_ci(n.trim_matches(['"', '\'']))
                        .to_ascii_lowercase();
                    if is_safe_hook_item_name(&clean) && !plugins.contains(&clean) {
                        plugins.push(clean);
                    }
                }
                (Some(c), Some(s), Some(n))
                    if c.eq_ignore_ascii_case("lua")
                        && (s.eq_ignore_ascii_case("l")
                            || s.eq_ignore_ascii_case("load")
                            || s.eq_ignore_ascii_case("r")
                            || s.eq_ignore_ascii_case("reload")) =>
                {
                    let clean = n.trim_matches(['"', '\'']).to_ascii_lowercase();
                    if is_safe_hook_item_name(&clean) && !addons.contains(&clean) {
                        addons.push(clean);
                    }
                }
                (Some(c), Some(s), _)
                    if depth < MAX_INIT_SCRIPT_DEPTH
                        && (c.eq_ignore_ascii_case("exec")
                            || (c.eq_ignore_ascii_case("input")
                                && s.eq_ignore_ascii_case("/exec"))) =>
                {
                    let Some((sdir, cdir)) = scripts_ctx else {
                        continue;
                    };
                    let after_cmd = if c.eq_ignore_ascii_case("exec") {
                        &stmt[c.len()..]
                    } else {
                        let tail = stmt[c.len()..].trim_start();
                        &tail[s.len()..]
                    };
                    let Some(target) = first_script_arg(after_cmd, &[]) else {
                        continue;
                    };
                    let Some(canon_file) = resolve_confined_script(sdir, cdir, &target) else {
                        continue;
                    };
                    if !visited.insert(canon_file.clone()) {
                        continue;
                    }
                    let remaining = MAX_INIT_SCRIPT_BYTES.saturating_sub(*bytes_read);
                    if remaining == 0 {
                        continue;
                    }
                    if let Some(sub_text) = read_bounded_utf8(&canon_file, remaining as u64) {
                        *bytes_read = bytes_read.saturating_add(sub_text.len());
                        parse_windower_script_text(
                            &sub_text,
                            scripts_ctx,
                            depth + 1,
                            visited,
                            bytes_read,
                            plugins,
                            addons,
                        );
                    }
                }
                _ => {}
            }
        }
    }
}

/// Parse Windower `<initcommand>` + `scripts/init.txt` + confined recursive `exec <sub.txt>`
/// (max depth 8, cycle-checked, 1 MiB cap), returning ordered deduplicated `(plugins, addons)`.
pub fn parse_windower_init_scripts(
    windower_dir: &Path,
    init_command: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let (mut plugins, mut addons) = (Vec::new(), Vec::new());
    let (mut visited, mut bytes_read) = (HashSet::new(), 0usize);
    let scripts_dir = find_case_insensitive_dir(windower_dir, "scripts");
    let canon_scripts = scripts_dir
        .as_deref()
        .and_then(|d| canonicalize_with_tail_no_symlink(d).ok());
    let ctx = scripts_dir.as_deref().zip(canon_scripts.as_deref());

    if let Some(cmd) = init_command.map(str::trim).filter(|s| !s.is_empty()) {
        parse_windower_script_text(
            cmd,
            ctx,
            0,
            &mut visited,
            &mut bytes_read,
            &mut plugins,
            &mut addons,
        );
    }
    if let Some((sdir, cdir)) = ctx
        && let Some(init_file) = find_case_insensitive_file(sdir, "init.txt")
        && let Ok(canon_init) = canonicalize_with_tail_no_symlink(&init_file)
        && canon_init.starts_with(cdir)
        && visited.insert(canon_init.clone())
    {
        let remaining = MAX_INIT_SCRIPT_BYTES.saturating_sub(bytes_read);
        if remaining > 0
            && let Some(text) = read_bounded_utf8(&canon_init, remaining as u64)
        {
            bytes_read = bytes_read.saturating_add(text.len());
            parse_windower_script_text(
                &text,
                Some((sdir, cdir)),
                0,
                &mut visited,
                &mut bytes_read,
                &mut plugins,
                &mut addons,
            );
        }
    }
    (plugins, addons)
}

/// Returns `true` if Windower's `<initcommand>` or `scripts/init.txt` (including `exec` sub-scripts)
/// already loads `name` of `kind`.
pub fn windower_init_loads_item(windower_dir: &Path, kind: HookItemKind, name: &str) -> bool {
    let raw_settings = find_case_insensitive_file(windower_dir, "settings.xml")
        .and_then(|p| read_bounded_utf8(&p, MAX_SETTINGS_BYTES))
        .unwrap_or_default();
    let init_cmd = extract_default_init_command(&raw_settings);
    let (init_plugins, init_addons) = parse_windower_init_scripts(windower_dir, init_cmd.as_deref());
    let target = name.to_ascii_lowercase();
    match kind {
        HookItemKind::Plugin => init_plugins.iter().any(|p| p == &target),
        HookItemKind::Addon => init_addons.iter().any(|a| a == &target),
        HookItemKind::PolPlugin => false,
    }
}

pub(super) fn parse_autoload_ordered(raw_settings: &str) -> (Vec<String>, Vec<String>) {
    let (mut auto_plugins, mut auto_addons) = (Vec::new(), Vec::new());
    if let Some(sp) = find_uncommented_tag(raw_settings, 0, "autoload").filter(|s| !s.self_closing)
    {
        let body = &raw_settings[sp.header_end..sp.inner_end];
        for p in extract_all_tag_values(body, "plugin") {
            let low = p.to_ascii_lowercase();
            if !auto_plugins.contains(&low) {
                auto_plugins.push(low);
            }
        }
        for a in extract_all_tag_values(body, "addon") {
            let low = a.to_ascii_lowercase();
            if !auto_addons.contains(&low) {
                auto_addons.push(low);
            }
        }
    }
    (auto_plugins, auto_addons)
}

/// Return `(init_txt_count, removable_overlap_count)` across Windower's `settings.xml` + `scripts/init.txt`.
pub fn windower_init_and_overlap_counts(windower_dir: &Path) -> (usize, usize) {
    let raw_settings = find_case_insensitive_file(windower_dir, "settings.xml")
        .and_then(|p| read_bounded_utf8(&p, MAX_SETTINGS_BYTES))
        .unwrap_or_default();
    let (auto_plugins, auto_addons) = parse_autoload_ordered(&raw_settings);
    let init_cmd = extract_default_init_command(&raw_settings);
    let (init_plugins, init_addons) = parse_windower_init_scripts(windower_dir, init_cmd.as_deref());
    let init_count = init_plugins.len() + init_addons.len();
    let remaining_addons = auto_addons.iter().filter(|a| !init_addons.contains(a)).count();
    let overlap_addons = auto_addons.len() - remaining_addons;
    let overlap_plugins = auto_plugins
        .iter()
        .filter(|p| init_plugins.contains(p) && !(remaining_addons > 0 && p.as_str() == "luacore"))
        .count();
    (init_count, overlap_plugins + overlap_addons)
}

#[derive(Debug, Clone)]
enum AutoloadNode {
    Plugin(String),
    Addon(String),
    Comment(String),
}

fn parse_autoload_nodes(body: &str) -> Vec<AutoloadNode> {
    let mut nodes = Vec::new();
    let (mut seen_p, mut seen_a) = (HashSet::new(), HashSet::new());
    let mut cur = 0usize;
    while cur < body.len() {
        let next_comment = body[cur..].find("<!--").map(|rel| cur + rel);
        let next_plugin = find_uncommented_tag(body, cur, "plugin");
        let next_addon = find_uncommented_tag(body, cur, "addon");
        let min_tag = [
            next_plugin.map(|s| s.open_start),
            next_addon.map(|s| s.open_start),
        ]
        .into_iter()
        .flatten()
        .min();
        if let Some(cs) = next_comment
            && min_tag.is_none_or(|ts| cs < ts)
        {
            let Some(ce) = body[cs + 4..].find("-->") else {
                break;
            };
            let end = cs + 7 + ce;
            nodes.push(AutoloadNode::Comment(body[cs..end].trim().to_string()));
            cur = end;
            continue;
        }
        match (next_plugin, next_addon) {
            (Some(ps), Some(as_)) if ps.open_start <= as_.open_start => {
                if !ps.self_closing {
                    let v = body[ps.header_end..ps.inner_end].trim();
                    if is_safe_hook_item_name(v) && seen_p.insert(v.to_ascii_lowercase()) {
                        nodes.push(AutoloadNode::Plugin(v.to_string()));
                    }
                }
                cur = ps.close_end;
            }
            (_, Some(as_)) => {
                if !as_.self_closing {
                    let v = body[as_.header_end..as_.inner_end].trim();
                    if is_safe_hook_item_name(v) && seen_a.insert(v.to_ascii_lowercase()) {
                        nodes.push(AutoloadNode::Addon(v.to_string()));
                    }
                }
                cur = as_.close_end;
            }
            (Some(ps), None) => {
                if !ps.self_closing {
                    let v = body[ps.header_end..ps.inner_end].trim();
                    if is_safe_hook_item_name(v) && seen_p.insert(v.to_ascii_lowercase()) {
                        nodes.push(AutoloadNode::Plugin(v.to_string()));
                    }
                }
                cur = ps.close_end;
            }
            (None, None) => break,
        }
    }
    nodes
}

fn serialize_autoload_nodes(nodes: &[AutoloadNode], nl: &str) -> String {
    let mut block = format!("<autoload>{nl}");
    for node in nodes {
        match node {
            AutoloadNode::Comment(c) => block.push_str(&format!("    {c}{nl}")),
            AutoloadNode::Plugin(p) => {
                block.push_str(&format!("    <plugin>{}</plugin>{nl}", escape_xml(p)));
            }
            AutoloadNode::Addon(a) => {
                block.push_str(&format!("    <addon>{}</addon>{nl}", escape_xml(a)));
            }
        }
    }
    block.push_str("  </autoload>");
    block
}

fn splice_autoload_block(
    raw_xml: &str,
    auto_span: Option<TagSpan>,
    block: &str,
    nl: &str,
) -> Result<String, String> {
    if let Some(sp) = auto_span {
        Ok(format!(
            "{}{block}{}",
            &raw_xml[..sp.open_start],
            &raw_xml[sp.close_end..]
        ))
    } else if let Some(l) = find_uncommented_tag(raw_xml, 0, "launcher") {
        Ok(format!(
            "{}{nl}  {block}{}",
            &raw_xml[..l.close_end],
            &raw_xml[l.close_end..]
        ))
    } else if let Some(s) = find_uncommented_tag(raw_xml, 0, "settings").filter(|s| !s.self_closing)
    {
        Ok(format!(
            "{}{nl}  {block}{}",
            &raw_xml[..s.header_end],
            &raw_xml[s.header_end..]
        ))
    } else {
        Err("Malformed Windower settings.xml (missing <settings>).".into())
    }
}

/// Toggle `<plugin>` or `<addon>` inside `<autoload>` in Windower's `settings.xml`,
/// preserving inline `<!-- ... -->` comments and existing entry order in place.
pub fn toggle_windower_autoload(
    windower_dir: &Path,
    kind: HookItemKind,
    name: &str,
    enable: bool,
) -> Result<(), String> {
    if kind == HookItemKind::PolPlugin {
        return Err("Windower 4 does not use POL plugins.".into());
    }
    if !is_safe_hook_item_name(name) {
        return Err("Invalid Windower item name.".into());
    }
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (settings_path, raw_xml) = load_or_seed_settings_xml(windower_dir)?;
    let nl = if raw_xml.contains("\r\n") { "\r\n" } else { "\n" };

    let auto_span = find_uncommented_tag(&raw_xml, 0, "autoload");
    let mut nodes = auto_span
        .filter(|s| !s.self_closing)
        .map(|sp| parse_autoload_nodes(&raw_xml[sp.header_end..sp.inner_end]))
        .unwrap_or_default();

    let has_any_addon = nodes.iter().any(|n| matches!(n, AutoloadNode::Addon(_)));
    if kind == HookItemKind::Plugin && name.eq_ignore_ascii_case("LuaCore") && !enable && has_any_addon
    {
        return Err("Cannot disable LuaCore while Windower addons are enabled.".into());
    }
    match (kind, enable) {
        (HookItemKind::Plugin, true) => {
            if !nodes
                .iter()
                .any(|n| matches!(n, AutoloadNode::Plugin(p) if p.eq_ignore_ascii_case(name)))
            {
                let ins = nodes
                    .iter()
                    .rposition(|n| matches!(n, AutoloadNode::Plugin(_)))
                    .map(|i| i + 1)
                    .or_else(|| nodes.iter().position(|n| matches!(n, AutoloadNode::Addon(_))))
                    .unwrap_or(nodes.len());
                nodes.insert(ins, AutoloadNode::Plugin(name.to_string()));
            }
        }
        (HookItemKind::Plugin, false) => {
            nodes.retain(|n| !matches!(n, AutoloadNode::Plugin(p) if p.eq_ignore_ascii_case(name)));
        }
        (HookItemKind::Addon, true) => {
            if !nodes
                .iter()
                .any(|n| matches!(n, AutoloadNode::Plugin(p) if p.eq_ignore_ascii_case("LuaCore")))
            {
                let ins = nodes
                    .iter()
                    .position(|n| matches!(n, AutoloadNode::Plugin(_) | AutoloadNode::Addon(_)))
                    .unwrap_or(0);
                nodes.insert(ins, AutoloadNode::Plugin("LuaCore".into()));
            }
            if !nodes
                .iter()
                .any(|n| matches!(n, AutoloadNode::Addon(a) if a.eq_ignore_ascii_case(name)))
            {
                nodes.push(AutoloadNode::Addon(name.to_string()));
            }
        }
        (HookItemKind::Addon, false) => {
            nodes.retain(|n| !matches!(n, AutoloadNode::Addon(a) if a.eq_ignore_ascii_case(name)));
        }
        _ => {}
    }

    let block = serialize_autoload_nodes(&nodes, nl);
    let updated = splice_autoload_block(&raw_xml, auto_span, &block, nl)?;
    write_private_atomic(&settings_path, updated.as_bytes())
        .map_err(|e| format!("Save Windower settings.xml failed: {e}"))
}

/// Move a `<plugin>` or `<addon>` up or down one slot within Windower `<autoload>`, preserving
/// inline comments and all other tags in place.
pub fn reorder_windower_autoload(
    windower_dir: &Path,
    kind: HookItemKind,
    name: &str,
    move_up: bool,
) -> Result<(), String> {
    if kind == HookItemKind::PolPlugin {
        return Err("Windower 4 does not use POL plugins.".into());
    }
    if !is_safe_hook_item_name(name) {
        return Err("Invalid Windower item name.".into());
    }
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (settings_path, raw_xml) = load_or_seed_settings_xml(windower_dir)?;
    let nl = if raw_xml.contains("\r\n") { "\r\n" } else { "\n" };

    let Some(sp) = find_uncommented_tag(&raw_xml, 0, "autoload").filter(|s| !s.self_closing) else {
        return Ok(());
    };
    let init_cmd = extract_default_init_command(&raw_xml);
    let (init_plugins, init_addons) = parse_windower_init_scripts(windower_dir, init_cmd.as_deref());
    let init_set = match kind {
        HookItemKind::Plugin => &init_plugins,
        HookItemKind::Addon => &init_addons,
        HookItemKind::PolPlugin => unreachable!(),
    };
    let mut nodes = parse_autoload_nodes(&raw_xml[sp.header_end..sp.inner_end]);
    let same_kind: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| match (kind, n) {
            (HookItemKind::Plugin, AutoloadNode::Plugin(s))
            | (HookItemKind::Addon, AutoloadNode::Addon(s)) => {
                !init_set.iter().any(|x| x.eq_ignore_ascii_case(s))
            }
            _ => false,
        })
        .map(|(i, _)| i)
        .collect();
    let Some(pos) = same_kind.iter().position(|&idx| match &nodes[idx] {
        AutoloadNode::Plugin(s) | AutoloadNode::Addon(s) => s.eq_ignore_ascii_case(name),
        AutoloadNode::Comment(_) => false,
    }) else {
        return Ok(());
    };
    let swap_with = if move_up {
        pos.checked_sub(1)
    } else if pos + 1 < same_kind.len() {
        Some(pos + 1)
    } else {
        None
    };
    let Some(other_pos) = swap_with else {
        return Ok(());
    };
    nodes.swap(same_kind[pos], same_kind[other_pos]);
    let block = serialize_autoload_nodes(&nodes, nl);
    let updated = splice_autoload_block(&raw_xml, Some(sp), &block, nl)?;
    write_private_atomic(&settings_path, updated.as_bytes())
        .map_err(|e| format!("Save Windower settings.xml failed: {e}"))
}

/// Remove `<plugin>` / `<addon>` entries from `<autoload>` that are already loaded by
/// `<initcommand>` or `scripts/init.txt`, keeping `LuaCore` if any non-`init.txt` addon remains
/// in `<autoload>`. Returns the number of duplicate entries removed.
pub fn clean_windower_init_duplicates(windower_dir: &Path) -> Result<usize, String> {
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (settings_path, raw_xml) = load_or_seed_settings_xml(windower_dir)?;
    let nl = if raw_xml.contains("\r\n") { "\r\n" } else { "\n" };
    let Some(sp) = find_uncommented_tag(&raw_xml, 0, "autoload").filter(|s| !s.self_closing) else {
        return Ok(0);
    };
    let init_cmd = extract_default_init_command(&raw_xml);
    let (init_plugins, init_addons) = parse_windower_init_scripts(windower_dir, init_cmd.as_deref());
    let mut nodes = parse_autoload_nodes(&raw_xml[sp.header_end..sp.inner_end]);
    let remaining_addons = nodes
        .iter()
        .filter(|n| matches!(n, AutoloadNode::Addon(a) if !init_addons.contains(&a.to_ascii_lowercase())))
        .count();
    let keep_luacore = remaining_addons > 0;
    let before = nodes.len();
    nodes.retain(|n| match n {
        AutoloadNode::Addon(a) => !init_addons.contains(&a.to_ascii_lowercase()),
        AutoloadNode::Plugin(p) => {
            let low = p.to_ascii_lowercase();
            !init_plugins.contains(&low) || (keep_luacore && low == "luacore")
        }
        AutoloadNode::Comment(_) => true,
    });
    let removed = before.saturating_sub(nodes.len());
    if removed == 0 {
        return Ok(0);
    }
    let block = serialize_autoload_nodes(&nodes, nl);
    let updated = splice_autoload_block(&raw_xml, Some(sp), &block, nl)?;
    write_private_atomic(&settings_path, updated.as_bytes())
        .map_err(|e| format!("Save Windower settings.xml failed: {e}"))?;
    Ok(removed)
}

/// Rename `<profile name="old_name">` in place to `new_name`, preserving all child tags
/// (`<width>`, `<height>`, `<windowmode>`, `<initcommand>`, `<uiwidth>`, `<supersampling>`, etc.)
/// and comments. Rejects renaming onto the default profile or colliding with another existing name.
pub(super) fn rename_profile_in_place(
    raw_xml: &str,
    old_name: &str,
    new_name: &str,
) -> Result<String, String> {
    if old_name.is_empty() {
        return Err("Cannot rename Windower's default profile.".into());
    }
    if new_name.is_empty() {
        return Err("Cannot rename a Windower profile to the default profile.".into());
    }
    let (mut cur, mut old_span) = (0usize, None);
    let case_only = old_name.eq_ignore_ascii_case(new_name);
    while let Some(sp) = find_uncommented_tag(raw_xml, cur, "profile") {
        let attr = decode_xml_entities(
            extract_attr_value(&raw_xml[sp.open_start..sp.header_end], "name").unwrap_or(""),
        );
        if !attr.is_empty() && attr.eq_ignore_ascii_case(old_name) && old_span.is_none() {
            old_span = Some(sp);
        } else if !case_only && !attr.is_empty() && attr.eq_ignore_ascii_case(new_name) {
            return Err(format!("Windower profile '{new_name}' already exists."));
        }
        cur = sp.close_end;
    }
    let sp = old_span.ok_or_else(|| format!("Windower profile '{old_name}' was not found."))?;
    let header = &raw_xml[sp.open_start..sp.header_end];
    let new_header = replace_attr_value(header, "name", &escape_xml(new_name))
        .ok_or_else(|| format!("Windower profile '{old_name}' has no editable name attribute."))?;
    Ok(format!(
        "{}{new_header}{}",
        &raw_xml[..sp.open_start],
        &raw_xml[sp.header_end..]
    ))
}

pub(super) fn upsert_profile_fields(
    raw_xml: &str,
    pname: &str,
    fields: &[(&str, String)],
    nl: &str,
) -> Result<String, String> {
    let (mut cur, mut matched) = (0usize, None);
    while let Some(sp) = find_uncommented_tag(raw_xml, cur, "profile") {
        let attr = decode_xml_entities(
            extract_attr_value(&raw_xml[sp.open_start..sp.header_end], "name").unwrap_or(""),
        );
        if (pname.is_empty() && attr.is_empty())
            || (!pname.is_empty() && attr.eq_ignore_ascii_case(pname))
        {
            matched = Some(sp);
            break;
        }
        cur = sp.close_end;
    }
    if let Some(sp) = matched {
        if sp.self_closing {
            let mut b = format!("<profile name=\"{}\">{nl}", escape_xml(pname));
            for (k, v) in fields {
                b.push_str(&format!("    <{k}>{v}</{k}>{nl}"));
            }
            b.push_str("  </profile>");
            Ok(format!(
                "{}{b}{}",
                &raw_xml[..sp.open_start],
                &raw_xml[sp.close_end..]
            ))
        } else {
            let mut body = raw_xml[sp.header_end..sp.inner_end].to_string();
            for (k, v) in fields {
                let rep = format!("<{k}>{v}</{k}>");
                if let Some(tsp) = find_uncommented_tag(&body, 0, k) {
                    body = format!("{}{rep}{}", &body[..tsp.open_start], &body[tsp.close_end..]);
                } else {
                    let trail = body.trim_end_matches([' ', '\t']);
                    let indent = &body[trail.len()..];
                    body = if trail.ends_with('\n') {
                        format!("{trail}    {rep}{nl}{indent}")
                    } else {
                        format!("{body}{nl}    {rep}{nl}  ")
                    };
                }
            }
            Ok(format!(
                "{}{body}{}",
                &raw_xml[..sp.header_end],
                &raw_xml[sp.inner_end..]
            ))
        }
    } else {
        let in_profs = find_uncommented_tag(raw_xml, 0, "profiles").filter(|p| !p.self_closing);
        let ind = if in_profs.is_some() { "    " } else { "  " };
        let mut b = format!("{ind}<profile name=\"{}\">{nl}", escape_xml(pname));
        for (k, v) in fields {
            b.push_str(&format!("{ind}  <{k}>{v}</{k}>{nl}"));
        }
        b.push_str(&format!("{ind}</profile>"));
        if let Some(ps) = in_profs {
            Ok(format!(
                "{}{b}{nl}  {}",
                raw_xml[..ps.inner_end].trim_end_matches([' ', '\t']),
                &raw_xml[ps.inner_end..]
            ))
        } else if let Some(ss) =
            find_uncommented_tag(raw_xml, 0, "settings").filter(|s| !s.self_closing)
        {
            Ok(format!(
                "{}{b}{nl}{}",
                raw_xml[..ss.inner_end].trim_end_matches([' ', '\t']),
                &raw_xml[ss.inner_end..]
            ))
        } else {
            Err("Malformed Windower settings.xml.".into())
        }
    }
}

/// Sync Crystal's display resolution (`0001`/`0002`) and window mode (`0034`) into a Windower 4
/// `<profile name="...">` inside `settings.xml`, preserving all other profile tags & comments.
pub fn sync_windower_profile_display(
    windower_dir: &Path,
    profile_name: &str,
    width: u32,
    height: u32,
    mode_0034: u32,
) -> Result<(), String> {
    let pname = profile_name.trim();
    if !is_safe_profile_name(pname) {
        return Err("Invalid Windower profile name.".into());
    }
    let _guard = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (settings_path, raw_xml) = load_or_seed_settings_xml(windower_dir)?;
    let nl = if raw_xml.contains("\r\n") { "\r\n" } else { "\n" };
    let wmode = match mode_0034 {
        0 => "Fullscreen",
        2 | 3 => "Borderless",
        _ => "Windowed",
    };
    let fields = [
        ("width", width.max(640).to_string()),
        ("height", height.max(480).to_string()),
        ("windowmode", wmode.to_string()),
    ];
    let updated = upsert_profile_fields(&raw_xml, pname, &fields, nl)?;
    write_private_atomic(&settings_path, updated.as_bytes())
        .map_err(|e| format!("Save Windower settings.xml failed: {e}"))
}
