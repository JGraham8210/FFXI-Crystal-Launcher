use super::{is_linux_wayland_session, RunnerError, ENV_ASHITA_INJECTED};
use crate::config::Installation;
use crystal_ipc::{
    LaunchSpec, Region, ServerTarget, ENV_IPC_ADDR, ENV_IPC_TOKEN,
};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::process::{Child, Stdio};

/// Prepared Ashita v4 CLI bootstrap inputs (boot INI staged on disk alongside `Ashita-cli.exe`).
pub(super) struct PreparedAshitaCli {
    pub cli_path: PathBuf,
    pub ashita_dir: PathBuf,
    pub ini_filename: String,
}

/// Resolve `Ashita-cli.exe` beside the configured Ashita v4 DLL/folder (case-insensitively on Linux).
pub fn resolve_ashita_cli_exe(hook_dll_path: Option<&str>) -> Option<PathBuf> {
    let hook_path = Path::new(hook_dll_path?);
    let ashita_dir = if hook_path.is_file() {
        hook_path.parent()?
    } else {
        hook_path
    };
    let cli =
        crate::util::join_case_insensitive(ashita_dir, std::ffi::OsStr::new("Ashita-cli.exe"));
    cli.is_file().then_some(cli)
}

pub(super) fn prepare_ashita_cli_boot_ini(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
) -> Result<Option<PreparedAshitaCli>, RunnerError> {
    let Some(cli) = resolve_ashita_cli_exe(spec.hook_dll_path.as_deref()) else {
        return Ok(None);
    };
    let Some(ashita_dir) = cli.parent().map(Path::to_path_buf) else {
        return Ok(None);
    };

    let cfg_dir = crate::util::join_case_insensitive(&ashita_dir, std::ffi::OsStr::new("config"));
    let boot_dir = crate::util::join_case_insensitive(&cfg_dir, std::ffi::OsStr::new("boot"));
    let _ = std::fs::create_dir_all(&boot_dir);

    let safe_id: String = spec
        .account_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    let ini_filename = format!("crystal-v2-{safe_id}.ini");
    let ini_path = boot_dir.join(&ini_filename);

    let base_ini_text = spec
        .ashita_ini
        .as_deref()
        .and_then(|name| read_confined_ashita_boot_ini(&boot_dir, name))
        .or_else(|| {
            if !spec.target.is_private() {
                let sample = crate::util::join_case_insensitive(
                    &boot_dir,
                    std::ffi::OsStr::new("example-retail.ini"),
                );
                read_non_symlink_ini(&sample)
            } else {
                None
            }
        })
        .unwrap_or_else(|| default_ashita_ini(spec));

    #[cfg(target_os = "windows")]
    let host_exe_for_ini = {
        let _ = install;
        host_exe.to_string_lossy().into_owned()
    };
    #[cfg(not(target_os = "windows"))]
    let host_exe_for_ini = {
        let resolved_prefix = super::linux::resolve_install_wine_prefix(install);
        let pfx_str = resolved_prefix
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        resolve_ashita_wine_host_path(host_exe, &ashita_dir, &safe_id, pfx_str.as_deref())
    };

    let patched_ini = patch_ashita_boot_ini(&base_ini_text, &host_exe_for_ini, spec);
    std::fs::write(&ini_path, patched_ini)?;

    Ok(Some(PreparedAshitaCli {
        cli_path: cli,
        ashita_dir,
        ini_filename,
    }))
}

pub(super) fn try_spawn_via_ashita_cli(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
    data_dir: Option<&Path>,
) -> Result<Option<Child>, RunnerError> {
    let Some(prepared) = prepare_ashita_cli_boot_ini(host_exe, spec, install)? else {
        return Ok(None);
    };

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = (install, existing_prefix_active, data_dir);
        let mut cmd = Command::new(&prepared.cli_path);
        cmd.current_dir(&prepared.ashita_dir)
            .arg(&prepared.ini_filename)
            .env("__COMPAT_LAYER", "RunAsInvoker")
            .env(ENV_IPC_ADDR, ipc_addr)
            .env(ENV_IPC_TOKEN, ipc_token_hex)
            .env(ENV_ASHITA_INJECTED, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(Some(cmd.spawn()?))
    }

    #[cfg(not(target_os = "windows"))]
    {
        // Route `Ashita-cli.exe` (a Windows CUI binary) through our GUI `pol.exe` trampoline
        // with `CREATE_NO_WINDOW` so Wine/Proton never pops up a visible `conhost.exe` console.
        let resolved_prefix = super::linux::resolve_install_wine_prefix(install);
        let prefix = resolved_prefix.as_deref();
        let prefix_owned = resolved_prefix
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let effective_prefix_str = install
            .wine_prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(prefix_owned.as_deref());
        let cli_wine = super::linux_path_to_wine(
            &prepared.cli_path.to_string_lossy(),
            effective_prefix_str,
        );
        let dir_wine = super::linux_path_to_wine(
            &prepared.ashita_dir.to_string_lossy(),
            effective_prefix_str,
        );
        let mut cmd = super::build_linux_compat_command_with_data_dir(
            host_exe,
            prefix,
            install.proton_path.as_deref(),
            install.wrapper,
            existing_prefix_active,
            data_dir,
        )?;
        cmd.current_dir(&prepared.ashita_dir)
            .env("CRYSTAL_EXEC_HIDDEN_EXE", cli_wine)
            .env("CRYSTAL_EXEC_HIDDEN_ARG", &prepared.ini_filename)
            .env("CRYSTAL_EXEC_HIDDEN_DIR", dir_wine)
            .env(ENV_IPC_ADDR, ipc_addr)
            .env(ENV_IPC_TOKEN, ipc_token_hex)
            .env(ENV_ASHITA_INJECTED, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(Some(cmd.spawn()?))
    }
}

pub(super) fn is_single_safe_ini_filename(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '\\', '\0', ':'])
        || trimmed.chars().any(|c| c.is_control())
        || !trimmed.to_ascii_lowercase().ends_with(".ini")
    {
        return false;
    }
    let mut comps = Path::new(trimmed).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn read_non_symlink_ini(path: &Path) -> Option<String> {
    use std::io::Read;
    const MAX_BOOT_INI_BYTES: u64 = 1024 * 1024;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_BOOT_INI_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_BOOT_INI_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= MAX_BOOT_INI_BYTES && !text.contains('\0')).then_some(text)
}

fn read_confined_ashita_boot_ini(boot_dir: &Path, name: &str) -> Option<String> {
    if !is_single_safe_ini_filename(name) {
        return None;
    }
    read_non_symlink_ini(&boot_dir.join(name.trim()))
}

/// Resolve the Win32 `file = ...` path written into Ashita's boot INI on Linux.
///
/// `Ashita-cli.exe` parses `file = ...` via narrow ANSI Win32 APIs (`MAX_PATH = 260`), so when the
/// translated Wine path contains non-ASCII characters or approaches `MAX_PATH`, create a short
/// ASCII directory symlink `<ashita_dir>/.crystal-host/<safe_id>` -> `host_exe.parent()` and emit
/// the compact relative Win32 path `.\.crystal-host\<safe_id>\<pol.exe>`.
#[cfg(not(target_os = "windows"))]
fn resolve_ashita_wine_host_path(
    host_exe: &Path,
    ashita_dir: &Path,
    safe_id: &str,
    wine_prefix: Option<&str>,
) -> String {
    let direct = super::linux_path_to_wine(&host_exe.to_string_lossy(), wine_prefix);
    if direct.is_ascii() && direct.len() < 230 {
        return direct;
    }
    #[cfg(unix)]
    if let (Some(host_dir), Some(exe_name)) = (
        host_exe.parent(),
        host_exe.file_name().and_then(|n| n.to_str()),
    ) && exe_name.is_ascii()
        && !safe_id.is_empty()
    {
        let bridge_root = ashita_dir.join(".crystal-host");
        if std::fs::create_dir_all(&bridge_root).is_ok() {
            let link_path = bridge_root.join(safe_id);
            if let Ok(meta) = std::fs::symlink_metadata(&link_path)
                && meta.file_type().is_symlink()
            {
                let _ = std::fs::remove_file(&link_path);
            }
            if !link_path.exists()
                && std::os::unix::fs::symlink(host_dir, &link_path).is_ok()
            {
                return format!(r".\.crystal-host\{safe_id}\{exe_name}");
            }
        }
    }
    direct
}

fn retail_ashita_language(target: &ServerTarget) -> Option<u8> {
    match target {
        ServerTarget::Retail { region: Region::Jp } => Some(1),
        ServerTarget::Retail { region: Region::Us } => Some(2),
        ServerTarget::Retail { region: Region::Eu } => Some(3),
        _ => None,
    }
}

fn default_ashita_ini(spec: &LaunchSpec) -> String {
    let lang = retail_ashita_language(&spec.target).unwrap_or(2);
    let w = spec.virtual_config.dwords.get("0001").copied().unwrap_or(1920);
    let h = spec.virtual_config.dwords.get("0002").copied().unwrap_or(1080);
    let mode = spec.virtual_config.dwords.get("0034").copied().unwrap_or(3);
    format!(
        "[ashita.launcher]\nautoclose = 1\nname = Crystal Launcher\n\n\
         [ashita.boot]\nfile = pol.exe\ncommand = \ngamemodule = ffximain.dll\nscript = default.txt\nargs = \n\n\
         [ashita.language]\nplayonline = {lang}\nashita = {lang}\n\n\
         [ffxi.registry]\n0001 = {w}\n0002 = {h}\n0034 = {mode}\n"
    )
}

pub(super) fn desired_ashita_registry_map(
    spec: &LaunchSpec,
) -> std::collections::BTreeMap<&'static str, u32> {
    let mut map = std::collections::BTreeMap::new();
    for &(key, _) in crate::config::MANAGED_FFXI_DWORD_DEFAULTS {
        if let Some(&val) = spec.virtual_config.dwords.get(key) {
            map.insert(key, val);
        }
    }
    if let Some((rw, rh)) = spec.virtual_config.window_size {
        map.entry("0001").or_insert(rw);
        map.entry("0002").or_insert(rh);
    }
    map
}

pub(super) fn patch_ashita_boot_ini(base: &str, host_exe_str: &str, spec: &LaunchSpec) -> String {
    let base = base.trim_start_matches('\u{FEFF}');
    let safe_host = crate::util::sanitize_ini_single_line(host_exe_str);
    let safe_display_name = crate::util::sanitize_ini_single_line(&spec.display_name);
    let effective_window_pos = if is_linux_wayland_session() {
        None
    } else {
        spec.virtual_config.window_pos
    };
    let desired_lang = if spec
        .ashita_ini
        .as_deref()
        .is_none_or(|name| name.trim().is_empty())
    {
        retail_ashita_language(&spec.target)
    } else {
        None
    };
    let desired_reg = desired_ashita_registry_map(spec);
    let mut written_reg: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
    let mut out = String::with_capacity(base.len() + 384);
    let mut section = String::new();
    let mut wrote_file = false;
    let mut wrote_autoclose = false;
    let mut wrote_pos_x = false;
    let mut wrote_pos_y = false;
    let mut wrote_lang_pol = false;
    let mut wrote_lang_ashita = false;
    let mut saw_ffxi_registry_section = false;

    let flush_missing_reg = |out: &mut String,
                             desired: &std::collections::BTreeMap<&'static str, u32>,
                             written: &mut std::collections::HashSet<&'static str>| {
        for (&k, &v) in desired {
            if written.insert(k) {
                out.push_str(&format!("{k} = {v}\n"));
            }
        }
    };
    struct FlushState<'a> {
        wrote_file: &'a mut bool,
        wrote_autoclose: &'a mut bool,
        wrote_pos_x: &'a mut bool,
        wrote_pos_y: &'a mut bool,
        wrote_lang_pol: &'a mut bool,
        wrote_lang_ashita: &'a mut bool,
        written_reg: &'a mut std::collections::HashSet<&'static str>,
    }
    let flush_section = |section: &str, out: &mut String, st: &mut FlushState<'_>| {
        if section.eq_ignore_ascii_case("ashita.boot") && !*st.wrote_file {
            out.push_str(&format!("file = {safe_host}\n"));
            *st.wrote_file = true;
        }
        if section.eq_ignore_ascii_case("ashita.launcher") && !*st.wrote_autoclose {
            out.push_str("autoclose = 1\n");
            *st.wrote_autoclose = true;
        }
        if section.eq_ignore_ascii_case("ashita.language")
            && let Some(lang) = desired_lang
        {
            if !*st.wrote_lang_pol {
                out.push_str(&format!("playonline = {lang}\n"));
                *st.wrote_lang_pol = true;
            }
            if !*st.wrote_lang_ashita {
                out.push_str(&format!("ashita = {lang}\n"));
                *st.wrote_lang_ashita = true;
            }
        }
        if section.eq_ignore_ascii_case("ashita.window.startpos")
            && let Some((wx, wy)) = effective_window_pos
        {
            if !*st.wrote_pos_x {
                out.push_str(&format!("x = {wx}\n"));
                *st.wrote_pos_x = true;
            }
            if !*st.wrote_pos_y {
                out.push_str(&format!("y = {wy}\n"));
                *st.wrote_pos_y = true;
            }
        }
        if section.eq_ignore_ascii_case("ffxi.registry") {
            flush_missing_reg(out, &desired_reg, st.written_reg);
        }
    };

    for line in base.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            flush_section(
                &section,
                &mut out,
                &mut FlushState {
                    wrote_file: &mut wrote_file,
                    wrote_autoclose: &mut wrote_autoclose,
                    wrote_pos_x: &mut wrote_pos_x,
                    wrote_pos_y: &mut wrote_pos_y,
                    wrote_lang_pol: &mut wrote_lang_pol,
                    wrote_lang_ashita: &mut wrote_lang_ashita,
                    written_reg: &mut written_reg,
                },
            );
            section = trimmed[1..trimmed.len() - 1].trim().to_string();
            if section.eq_ignore_ascii_case("ffxi.registry") {
                saw_ffxi_registry_section = true;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim();
            if section.eq_ignore_ascii_case("ashita.boot") && key.eq_ignore_ascii_case("file") {
                out.push_str(&format!("file = {safe_host}\n"));
                wrote_file = true;
                continue;
            }
            if section.eq_ignore_ascii_case("ashita.boot") && key.eq_ignore_ascii_case("command") {
                out.push_str("command = \n");
                continue;
            }
            if section.eq_ignore_ascii_case("ashita.launcher")
                && key.eq_ignore_ascii_case("autoclose")
            {
                out.push_str("autoclose = 1\n");
                wrote_autoclose = true;
                continue;
            }
            if section.eq_ignore_ascii_case("ashita.language")
                && let Some(lang) = desired_lang
            {
                if key.eq_ignore_ascii_case("playonline") {
                    out.push_str(&format!("playonline = {lang}\n"));
                    wrote_lang_pol = true;
                    continue;
                }
                if key.eq_ignore_ascii_case("ashita") {
                    out.push_str(&format!("ashita = {lang}\n"));
                    wrote_lang_ashita = true;
                    continue;
                }
            }
            if section.eq_ignore_ascii_case("ashita.window.startpos") {
                if key.eq_ignore_ascii_case("x") {
                    if let Some((wx, _)) = effective_window_pos {
                        out.push_str(&format!("x = {wx}\n"));
                        wrote_pos_x = true;
                    }
                    continue;
                }
                if key.eq_ignore_ascii_case("y") {
                    if let Some((_, wy)) = effective_window_pos {
                        out.push_str(&format!("y = {wy}\n"));
                        wrote_pos_y = true;
                    }
                    continue;
                }
            }
            if section.eq_ignore_ascii_case("ffxi.registry")
                && let Some((&canon_key, &val)) = desired_reg.get_key_value(key)
            {
                out.push_str(&format!("{canon_key} = {val}\n"));
                written_reg.insert(canon_key);
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    flush_section(
        &section,
        &mut out,
        &mut FlushState {
            wrote_file: &mut wrote_file,
            wrote_autoclose: &mut wrote_autoclose,
            wrote_pos_x: &mut wrote_pos_x,
            wrote_pos_y: &mut wrote_pos_y,
            wrote_lang_pol: &mut wrote_lang_pol,
            wrote_lang_ashita: &mut wrote_lang_ashita,
            written_reg: &mut written_reg,
        },
    );

    if !wrote_file {
        out.push_str(&format!(
            "\n[ashita.boot]\nfile = {safe_host}\ncommand = \ngamemodule = ffximain.dll\n"
        ));
    }
    if !wrote_autoclose {
        out.push_str(&format!(
            "\n[ashita.launcher]\nautoclose = 1\nname = Crystal Launcher ({safe_display_name})\n"
        ));
    }
    if let Some(lang) = desired_lang
        && (!wrote_lang_pol || !wrote_lang_ashita)
    {
        out.push_str(&format!(
            "\n[ashita.language]\nplayonline = {lang}\nashita = {lang}\n"
        ));
    }
    if let Some((wx, wy)) = effective_window_pos
        && (!wrote_pos_x || !wrote_pos_y)
    {
        out.push_str(&format!("\n[ashita.window.startpos]\nx = {wx}\ny = {wy}\n"));
    }
    if !saw_ffxi_registry_section && !desired_reg.is_empty() {
        out.push_str("\n[ffxi.registry]\n");
        flush_missing_reg(&mut out, &desired_reg, &mut written_reg);
    }
    out
}
