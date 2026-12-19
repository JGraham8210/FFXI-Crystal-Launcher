//! Automatic read-only discovery of installed FFXI / PlayOnline clients, Windower 4, Ashita v4,
//! attached displays, multi-monitor layouts, and Wayland/Win32 window state.
//!
//! Uses `KEY_READ` only (zero UAC elevation required) and never mutates the Windows Registry.

mod compat;
mod layout;
mod monitor_parsers;
mod monitors;
#[cfg(test)]
mod tests;
mod wayland_actions;
mod wayland_wm;
mod window_probes;

pub use compat::*;
pub use layout::*;
pub use monitors::*;
pub use wayland_actions::*;
pub use wayland_wm::*;
pub use window_probes::*;

use crate::config::Installation;
use crate::util::join_case_insensitive;
use crystal_ipc::{GraphicsWrapper, Region};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct DiscoveredEnvironment {
    pub installations: Vec<Installation>,
    pub windower_hook_dll: Option<PathBuf>,
    pub ashita_dll: Option<PathBuf>,
}

/// Probe the host machine while also scanning user-configured Linux prefix directories.
pub fn discover_environment_with_hints(extra_prefix_dirs: &[PathBuf]) -> DiscoveredEnvironment {
    let mut env = DiscoveredEnvironment::default();

    #[cfg(windows)]
    {
        let _ = extra_prefix_dirs;
        for region in [Region::Us, Region::Eu, Region::Jp] {
            if let Some(inst) = probe_registry_region(region) {
                env.installations.push(inst);
            }
        }
    }

    // Fallback filesystem scan for common Retail / Steam / Private directories
    let common_roots = [
        (
            "retail-us-fs",
            "PlayOnline US (Detected)",
            Region::Us,
            false,
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer",
        ),
        (
            "retail-jp-fs",
            "PlayOnline JP (Detected)",
            Region::Jp,
            false,
            r"C:\Program Files (x86)\PlayOnline\SQUARE\FINAL FANTASY XI",
            r"C:\Program Files (x86)\PlayOnline\SQUARE\PlayOnlineViewer",
        ),
        (
            "retail-steam",
            "FFXI Steam (Detected)",
            Region::Us,
            false,
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\PlayOnlineViewer",
        ),
        (
            "retail-steam-jp",
            "FFXI Steam JP (Detected)",
            Region::Jp,
            false,
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXIJP\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXIJP\SquareEnix\PlayOnlineViewer",
        ),
        (
            "retail-steam-eu",
            "FFXI Steam EU (Detected)",
            Region::Eu,
            false,
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXIEU\SquareEnix\FINAL FANTASY XI",
            r"C:\Program Files (x86)\Steam\steamapps\common\FFXIEU\SquareEnix\PlayOnlineViewer",
        ),
    ];

    for (id, name, region, patch_locked, ffxi, pol) in common_roots {
        let ffxi_path = Path::new(ffxi);
        if ffxi_path.join("FFXi.dll").exists()
            && !env
                .installations
                .iter()
                .any(|i| i.ffxi_dir.eq_ignore_ascii_case(ffxi))
        {
            let unique_id = unique_install_id(id, &env.installations);
            env.installations.push(Installation {
                id: unique_id,
                name: name.into(),
                region,
                ffxi_dir: ffxi.into(),
                pol_dir: pol.into(),
                patch_locked,
                wrapper: GraphicsWrapper::default(),
                wine_prefix: None,
                proton_path: None,
            });
        }
    }

    let default_data = crate::config::LauncherConfig::default_data_dir();
    let managed_windower = default_data.join("Windower4").join("Hook.dll");
    let managed_ashita = default_data.join("Ashita4").join("Ashita.dll");

    env.windower_hook_dll = if managed_windower.is_file() {
        Some(managed_windower)
    } else {
        find_first_existing(&[
            r"C:\Program Files (x86)\Windower4\Hook.dll",
            r"C:\Windower4\Hook.dll",
            r"C:\Windower\Hook.dll",
            r"C:\Games\Windower4\Hook.dll",
            r"C:\Games\Final Fantasy XI Programs\Windower 4\Hook.dll",
        ])
    };

    env.ashita_dll = if managed_ashita.is_file() {
        Some(managed_ashita)
    } else {
        find_first_existing(&[
            r"C:\Ashita4\Ashita.dll",
            r"C:\Ashita\Ashita.dll",
            r"C:\Games\Ashita4\Ashita.dll",
            r"C:\Games\Ashita\Ashita.dll",
            r"C:\Games\Final Fantasy XI Programs\AshitaV4\Ashita.dll",
        ])
    };

    #[cfg(not(windows))]
    {
        discover_linux_environment(&mut env, extra_prefix_dirs);
    }

    env
}

/// Parse `"path"` entries from Steam's `libraryfolders.vdf` so installs on secondary drives are found.
#[cfg(any(not(windows), test))]
pub(crate) fn parse_steam_library_vdf(vdf: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in vdf.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"path\"") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(quoted) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            let unescaped = quoted.replace("\\\\", "\\");
            if !unescaped.is_empty() {
                let p = PathBuf::from(unescaped);
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Canonicalize and deduplicate candidate Steam client roots and secondary `libraryfolders.vdf`
/// libraries, returning `(all_roots, primary_roots)`.
#[cfg(any(not(windows), test))]
fn collect_canonical_steam_roots(base_candidates: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut steam_roots: Vec<PathBuf> = Vec::new();
    let mut primary_roots: Vec<PathBuf> = Vec::new();
    let push_unique = |list: &mut Vec<PathBuf>, dir: &Path| {
        if !dir.is_dir() {
            return;
        }
        let canon = std::fs::canonicalize(dir)
            .unwrap_or_else(|_| crate::util::canonicalize_with_tail(dir));
        if !list.contains(&canon) {
            list.push(canon);
        }
    };
    for base in base_candidates {
        if !base.is_dir() {
            continue;
        }
        let canon_base = std::fs::canonicalize(base)
            .unwrap_or_else(|_| crate::util::canonicalize_with_tail(base));
        if primary_roots.contains(&canon_base) {
            continue;
        }
        primary_roots.push(canon_base.clone());
        push_unique(&mut steam_roots, &canon_base);
        let vdf = canon_base.join("steamapps/libraryfolders.vdf");
        if let Ok(text) = std::fs::read_to_string(&vdf) {
            for lib in parse_steam_library_vdf(&text) {
                push_unique(&mut steam_roots, &lib);
            }
        }
    }
    (steam_roots, primary_roots)
}

/// Resolve the matching Steam `compatdata/<appid>/pfx` for `region`, prioritizing the region's
/// AppID (`230350` for EU, `230330` for US) across `library_root` first and then `primary_roots`.
#[cfg(any(not(windows), test))]
fn find_steam_compatdata_prefix(
    library_root: &Path,
    primary_roots: &[PathBuf],
    region: Region,
) -> Option<String> {
    let appids = match region {
        Region::Eu => ["230350", "230330", "39250"],
        Region::Us | Region::Jp => ["230330", "230350", "39250"],
    };
    for appid in appids {
        let local = library_root.join("steamapps/compatdata").join(appid).join("pfx");
        if local.join("drive_c").is_dir() {
            let canon = std::fs::canonicalize(&local)
                .unwrap_or_else(|_| crate::util::canonicalize_with_tail(&local));
            return Some(canon.to_string_lossy().into_owned());
        }
        for primary in primary_roots {
            if primary == library_root {
                continue;
            }
            let cand = primary.join("steamapps/compatdata").join(appid).join("pfx");
            if cand.join("drive_c").is_dir() {
                let canon = std::fs::canonicalize(&cand)
                    .unwrap_or_else(|_| crate::util::canonicalize_with_tail(&cand));
                return Some(canon.to_string_lossy().into_owned());
            }
        }
    }
    None
}

#[cfg(any(not(windows), test))]
fn discover_steam_installs_from_roots(
    env: &mut DiscoveredEnvironment,
    steam_roots: &[PathBuf],
    primary_roots: &[PathBuf],
    prefixes: &mut Vec<(String, PathBuf)>,
) {
    // Known Steam FFXI AppIDs: 230330 (Ultimate Collection US), 230350 (EU), 39250 (Legacy)
    for root in steam_roots {
        for appid in ["230330", "230350", "39250"] {
            let pfx = root.join("steamapps/compatdata").join(appid).join("pfx");
            if pfx.join("drive_c").is_dir() {
                let canon_pfx = std::fs::canonicalize(&pfx)
                    .unwrap_or_else(|_| crate::util::canonicalize_with_tail(&pfx));
                if !prefixes.iter().any(|(_, existing)| existing == &canon_pfx) {
                    prefixes.push((format!("Steam Proton ({appid})"), canon_pfx));
                }
            }
        }
        // Direct Steam steamapps/common FFXI install folder
        for folder in ["FFXINA", "FFXIEU", "FFXIJP", "FINAL FANTASY XI"] {
            let ffxi = root
                .join("steamapps/common")
                .join(folder)
                .join("SquareEnix/FINAL FANTASY XI");
            let pol = root
                .join("steamapps/common")
                .join(folder)
                .join("SquareEnix/PlayOnlineViewer");
            if ffxi.join("FFXi.dll").exists() {
                let region = if folder.ends_with("EU") {
                    Region::Eu
                } else if folder.ends_with("JP") {
                    Region::Jp
                } else {
                    Region::Us
                };
                let pfx = find_steam_compatdata_prefix(root, primary_roots, region);
                push_linux_install(
                    env,
                    &format!("steam-{}", folder.to_ascii_lowercase()),
                    &format!("FFXI Steam {} (Detected)", region.label()),
                    region,
                    &ffxi,
                    &pol,
                    pfx,
                );
            }
        }
    }
}

#[cfg(not(windows))]
fn discover_linux_environment(env: &mut DiscoveredEnvironment, extra_prefix_dirs: &[PathBuf]) {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };

    // 1. Collect canonicalized Steam roots + secondary library folders from `libraryfolders.vdf`
    let (steam_roots, primary_roots) = collect_canonical_steam_roots(&[
        home.join(".local/share/Steam"),
        home.join(".steam/steam"),
        home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
    ]);

    // 2. Collect candidate Wine/Proton prefixes (Crystal managed, Steam FFXI AppIDs, Lutris, ~/.wine)
    let mut prefixes: Vec<(String, PathBuf)> = Vec::new();
    let scan_prefix_container =
        |out: &mut Vec<(String, PathBuf)>, dir: &Path, tag_prefix: &str| {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if crate::winreg::prefix_drive_c(&p).is_some() {
                        let tag = entry.file_name().to_string_lossy().into_owned();
                        out.push((format!("{tag_prefix} ({tag})"), p));
                    }
                }
            }
        };

    let xdg_data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));
    scan_prefix_container(&mut prefixes, &xdg_data.join("crystal-launcher/prefixes"), "Crystal");

    discover_steam_installs_from_roots(env, &steam_roots, &primary_roots, &mut prefixes);

    // User-configured custom install/prefix hints (supports both direct prefixes and container folders)
    for hint in extra_prefix_dirs {
        if crate::winreg::prefix_drive_c(hint).is_some() {
            let tag = hint
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Custom".into());
            prefixes.push((format!("Custom ({tag})"), hint.clone()));
        } else {
            scan_prefix_container(&mut prefixes, hint, "Custom");
        }
    }

    let default_wine = home.join(".wine");
    if default_wine.join("drive_c").is_dir() {
        prefixes.push(("Wine Default".into(), default_wine));
    }

    scan_prefix_container(&mut prefixes, &home.join("Games"), "Games");

    // 3. Scan every discovered prefix's `drive_c` for FFXI, PlayOnline, Windower 4, and Ashita v4
    for (label, raw_pfx) in prefixes {
        let Some(drive_c) = crate::winreg::prefix_drive_c(&raw_pfx) else {
            continue;
        };
        let pfx = drive_c.parent().unwrap_or(&raw_pfx);
        let pfx_str = pfx.to_string_lossy().into_owned();

        for rel_base in [
            "Program Files (x86)/PlayOnline/SquareEnix",
            "Program Files/PlayOnline/SquareEnix",
            "Program Files (x86)/PlayOnline/SQUARE",
            "Program Files/PlayOnline/SQUARE",
            "Program Files (x86)/SquareEnix",
            "PlayOnline/SquareEnix",
            "PlayOnline/SQUARE",
            "Games/PlayOnline/SquareEnix",
            "Games/PlayOnline/SQUARE",
            "Program Files (x86)/Steam/steamapps/common/FFXINA/SquareEnix",
            "Program Files (x86)/Steam/steamapps/common/FFXIEU/SquareEnix",
            "Program Files (x86)/Steam/steamapps/common/FFXIJP/SquareEnix",
        ] {
            let sq = drive_c.join(rel_base);
            let ffxi = sq.join("FINAL FANTASY XI");
            let pol = sq.join("PlayOnlineViewer");
            if has_file_ci(&ffxi, "ffxi.dll") {
                let region = infer_linux_install_region(&pol, rel_base, pfx, &label);
                let base_id = linux_install_base_id(&label, region);
                push_linux_install(
                    env,
                    &base_id,
                    &format!("PlayOnline {} · {label}", region.label()),
                    region,
                    &ffxi,
                    &pol,
                    Some(pfx_str.clone()),
                );
            }
        }

        if env.windower_hook_dll.is_none() {
            env.windower_hook_dll = [
                "Program Files (x86)/Windower4/Hook.dll",
                "Windower4/Hook.dll",
                "Games/Windower4/Hook.dll",
            ]
            .iter()
            .map(|rel| drive_c.join(rel))
            .find(|p| p.is_file());
        }
        if env.ashita_dll.is_none() {
            env.ashita_dll = [
                "Ashita/Ashita.dll",
                "Ashita4/Ashita.dll",
                "Games/Ashita/Ashita.dll",
                "Games/Ashita4/Ashita.dll",
                "Program Files (x86)/Ashita/Ashita.dll",
            ]
            .iter()
            .map(|rel| drive_c.join(rel))
            .find(|p| p.is_file());
        }
    }
}

#[cfg(any(not(windows), test))]
fn infer_linux_install_region(
    pol_dir: &Path,
    rel_base: &str,
    pfx: &Path,
    label: &str,
) -> Region {
    if let Some(env_reg) = crate::pol_codecs::read_pol_env_region(pol_dir) {
        return env_reg;
    }
    if has_file_ci(&pol_dir.join("viewer/com"), "polcoreeu.dll")
        || has_file_ci(pol_dir, "polcoreeu.dll")
        || rel_base.contains("FFXIEU")
    {
        return Region::Eu;
    }
    if rel_base.ends_with("/SQUARE") || rel_base.contains("FFXIJP") {
        return Region::Jp;
    }
    let pfx_low = format!("{} {}", pfx.to_string_lossy(), label).to_ascii_lowercase();
    if pfx_low.contains("230350")
        || pfx_low.contains("retail-eu")
        || pfx_low.ends_with("-eu")
        || pfx_low.contains("(eu)")
    {
        Region::Eu
    } else if pfx_low.contains("retail-jp")
        || pfx_low.ends_with("-jp")
        || pfx_low.contains("(jp)")
    {
        Region::Jp
    } else {
        Region::Us
    }
}

/// Deduplicate an `Installation.id` against `existing` by appending `-2`, `-3`, ... on collision.
pub(crate) fn unique_install_id(base_id: &str, existing: &[Installation]) -> String {
    let mut candidate = base_id.to_string();
    let mut suffix = 2usize;
    while existing
        .iter()
        .any(|i| i.id.eq_ignore_ascii_case(&candidate))
    {
        candidate = format!("{base_id}-{suffix}");
        suffix += 1;
    }
    candidate
}

#[cfg(any(not(windows), test))]
fn linux_install_base_id(label: &str, region: Region) -> String {
    let mut slug = String::with_capacity(label.len());
    let mut prev_dash = true;
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_end_matches('-');
    let region_tag = region.label().to_ascii_lowercase();
    if trimmed.is_empty() {
        format!("linux-{region_tag}")
    } else {
        format!("linux-{trimmed}-{region_tag}")
    }
}

fn has_file_ci(dir: &Path, needle: &str) -> bool {
    join_case_insensitive(dir, OsStr::new(needle)).is_file()
}

#[cfg(any(not(windows), test))]
fn push_linux_install(
    env: &mut DiscoveredEnvironment,
    id: &str,
    name: &str,
    region: Region,
    ffxi: &Path,
    pol: &Path,
    wine_prefix: Option<String>,
) {
    let ffxi_canon = crate::util::canonicalize_with_tail(ffxi);
    let ffxi_str = ffxi_canon.to_string_lossy().into_owned();
    if env.installations.iter().any(|i| {
        i.ffxi_dir.eq_ignore_ascii_case(&ffxi_str)
            || crate::util::canonicalize_with_tail(Path::new(&i.ffxi_dir)) == ffxi_canon
    }) {
        return;
    }
    let pol_str = if pol.exists() {
        crate::util::canonicalize_with_tail(pol)
            .to_string_lossy()
            .into_owned()
    } else {
        ffxi_str.clone()
    };
    let unique_id = unique_install_id(id, &env.installations);
    env.installations.push(Installation {
        id: unique_id,
        name: name.into(),
        region,
        ffxi_dir: ffxi_str,
        pol_dir: pol_str,
        patch_locked: false,
        wrapper: GraphicsWrapper::default(),
        wine_prefix,
        proton_path: None,
    });
}

/// Returns `true` if `dir` contains PlayOnline Viewer's `polcore.dll` or EU `polcoreEU.dll`
/// (either under `viewer/com/` or directly in `dir`, matched case-insensitively).
pub fn has_polcore_dll(dir: &str) -> bool {
    let p = Path::new(dir.trim());
    let com = p.join("viewer").join("com");
    has_file_ci(&com, "polcore.dll")
        || has_file_ci(&com, "polcoreeu.dll")
        || has_file_ci(p, "polcore.dll")
        || has_file_ci(p, "polcoreeu.dll")
}

/// Resolve a valid `PlayOnlineViewer` root folder for `region` from the registry or nearby directories.
pub fn probe_pol_dir(region: Region, ffxi_dir_hint: Option<&str>) -> Option<String> {
    if let Some(hint) = ffxi_dir_hint {
        let base = Path::new(hint.trim().trim_end_matches('\\'));
        let candidates = [
            base.parent().map(|p| p.join("PlayOnlineViewer")),
            base.parent()
                .and_then(|p| p.parent())
                .map(|gp| gp.join("PlayOnline").join("SquareEnix").join("PlayOnlineViewer")),
            base.parent()
                .and_then(|p| p.parent())
                .map(|gp| gp.join("PlayOnlineViewer")),
        ];
        for cand in candidates.into_iter().flatten() {
            let s = cand.to_string_lossy().into_owned();
            if has_polcore_dll(&s) {
                return Some(s);
            }
        }
    }

    #[cfg(windows)]
    {
        for r in [region, Region::Us, Region::Eu, Region::Jp] {
            let subkeys = [
                format!(
                    r"SOFTWARE\WOW6432Node\{}\InstallFolder",
                    r.reg_root().trim_start_matches(r"SOFTWARE\")
                ),
                format!(r"{}\InstallFolder", r.reg_root()),
            ];
            for subkey in &subkeys {
                if let Some(pol) = crate::winreg::read_hklm_string_trimmed(subkey, "1000", false) {
                    let clean = pol.trim_end_matches('\\').to_string();
                    if has_polcore_dll(&clean) {
                        return Some(clean);
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = region;
    }

    for fallback in [
        r"C:\Program Files (x86)\PlayOnline\SquareEnix\PlayOnlineViewer",
        r"C:\Program Files (x86)\Steam\steamapps\common\FFXINA\SquareEnix\PlayOnlineViewer",
        r"C:\Games\SquareEnix\PlayOnline\SquareEnix\PlayOnlineViewer",
    ] {
        if has_polcore_dll(fallback) {
            return Some(fallback.to_string());
        }
    }
    None
}

fn find_first_existing(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

/// Resolve the parent installation folder from a configured path (either directory or DLL file)
/// or an auto-discovered DLL path.
pub(crate) fn resolve_tool_dir(
    configured: Option<&str>,
    discovered_dll: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(raw) = configured {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = Path::new(trimmed);
            if p.is_dir() {
                return Some(p.to_path_buf());
            }
            if let Some(parent) = p.parent()
                && parent.is_dir()
            {
                return Some(parent.to_path_buf());
            }
        }
    }
    discovered_dll.and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Parse named `<profile name="...">` entries from Windower 4's `settings.xml`.
pub fn parse_windower_profile_names(xml: &str) -> Vec<String> {
    let clean = crate::hook_manager::strip_xml_comments(xml);
    let xml = clean.as_str();
    let mut profiles = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = xml[cursor..].find("<profile") {
        let tag_start = cursor + rel;
        let Some(gt_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let header = &xml[tag_start..tag_start + gt_rel + 1];
        if let Some(name_pos) = header.find("name=\"") {
            let rest = &header[name_pos + 6..];
            if let Some(end) = rest.find('"') {
                let name = rest[..end].trim();
                if !name.is_empty()
                    && !profiles.iter().any(|p: &String| p.eq_ignore_ascii_case(name))
                {
                    profiles.push(name.to_string());
                }
            }
        }
        cursor = tag_start + gt_rel + 1;
    }
    profiles.sort_by_key(|a| a.to_ascii_lowercase());
    profiles
}

/// Discover all named Windower 4 profiles from `<windower_dir>\settings.xml`.
pub fn discover_windower_profiles(
    windower_path: Option<&str>,
    discovered_hook: Option<&Path>,
) -> Vec<String> {
    let Some(dir) = resolve_tool_dir(windower_path, discovered_hook) else {
        return Vec::new();
    };
    let settings_path = join_case_insensitive(&dir, OsStr::new("settings.xml"));
    let Ok(xml) = std::fs::read_to_string(settings_path) else {
        return Vec::new();
    };
    parse_windower_profile_names(&xml)
}

/// Returns true for auto-generated launcher temporary boot INIs that should stay hidden from user pickers.
fn is_generated_launcher_ini(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower.starts_with("crystal-v2-") {
        return true;
    }
    if let Some(rest) = lower
        .strip_prefix("crystal-")
        .and_then(|s| s.strip_suffix(".ini"))
        && rest.len() == 40
        && rest.chars().all(|c| c.is_ascii_hexdigit())
    {
        return true;
    }
    false
}

/// Validate that `filename` is a safe single-component user Ashita v4 boot `.ini` filename
/// (rejecting path separators, `..`, control bytes, non-`.ini` files, and temporary launcher INIs).
pub fn is_valid_ashita_boot_ini(filename: &str) -> bool {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains(['/', '\\', '\0', ':'])
        || trimmed.chars().any(|c| c.is_control())
        || !trimmed.to_ascii_lowercase().ends_with(".ini")
        || crate::hook_manager::is_reserved_windows_device_stem(trimmed)
        || is_generated_launcher_ini(trimmed)
    {
        return false;
    }
    let mut comps = Path::new(trimmed).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

/// Discover user Ashita v4 boot `.ini` files under `<ashita_dir>\config\boot\`.
pub fn discover_ashita_inis(
    ashita_path: Option<&str>,
    discovered_dll: Option<&Path>,
) -> Vec<String> {
    let Some(dir) = resolve_tool_dir(ashita_path, discovered_dll) else {
        return Vec::new();
    };
    let cfg_dir = join_case_insensitive(&dir, OsStr::new("config"));
    let boot_dir = join_case_insensitive(&cfg_dir, OsStr::new("boot"));
    let Ok(entries) = std::fs::read_dir(boot_dir) else {
        return Vec::new();
    };
    let mut inis: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_file() {
                return None;
            }
            let name = p.file_name()?.to_string_lossy().into_owned();
            is_valid_ashita_boot_ini(&name).then_some(name)
        })
        .collect();
    inis.sort_by_key(|a| a.to_ascii_lowercase());
    inis
}

#[cfg(windows)]
fn probe_registry_region(region: Region) -> Option<Installation> {
    let subkeys = [
        format!(
            r"SOFTWARE\WOW6432Node\{}\InstallFolder",
            region.reg_root().trim_start_matches(r"SOFTWARE\")
        ),
        format!(r"{}\InstallFolder", region.reg_root()),
    ];

    for subkey in &subkeys {
        if let (Some(ffxi), pol_opt) = (
            crate::winreg::read_hklm_string_trimmed(subkey, "0001", false),
            crate::winreg::read_hklm_string_trimmed(subkey, "1000", false),
        ) {
            let ffxi_clean = ffxi.trim_end_matches('\\').to_string();
            let pol_clean = pol_opt
                .unwrap_or_else(|| ffxi_clean.clone())
                .trim_end_matches('\\')
                .to_string();
            if Path::new(&ffxi_clean).exists() {
                return Some(Installation {
                    id: format!("retail-{}", region.label().to_ascii_lowercase()),
                    name: format!("PlayOnline {} (Retail)", region.label()),
                    region,
                    ffxi_dir: ffxi_clean,
                    pol_dir: pol_clean,
                    patch_locked: false,
                    wrapper: GraphicsWrapper::default(),
                    wine_prefix: None,
                    proton_path: None,
                });
            }
        }
    }
    None
}

