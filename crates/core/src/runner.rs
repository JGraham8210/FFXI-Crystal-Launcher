use crate::config::Installation;
#[cfg(any(not(target_os = "windows"), test))]
use crystal_ipc::GraphicsWrapper;
#[cfg(any(not(target_os = "windows"), test))]
use crystal_ipc::ParkSpec;
use crystal_ipc::{
    HookLayer, LaunchSpec, Region, ServerTarget, ENV_IPC_ADDR, ENV_IPC_TOKEN,
};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use thiserror::Error;

/// Environment flag set when Ashita v4 `Ashita-cli.exe` already injected `Ashita.dll` into `pol.exe`.
pub const ENV_ASHITA_INJECTED: &str = "CRYSTAL_ASHITA_INJECTED";

/// Result of spawning a 32-bit `pol.exe` host (directly or through `Ashita-cli.exe`).
pub struct SpawnedHost {
    pub child: Child,
    pub used_ashita_cli: bool,
}

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("host binary not found at {0}")]
    HostBinaryMissing(PathBuf),
    #[error("no Linux Wine/Proton/umu-run runner found on system")]
    LinuxRunnerNotFound,
    #[error("failed to spawn host process: {0}")]
    Spawn(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxCompatRunner {
    UmuRun { umu_bin: PathBuf, proton_path: Option<PathBuf> },
    Proton { proton_script: PathBuf },
    Wine { wine_bin: PathBuf },
}

/// Spawn our 32-bit `pol.exe` host on Windows or Linux/SteamOS (directly or via
/// `Ashita-cli.exe` when Ashita v4 is selected).
pub fn spawn_host(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
) -> Result<SpawnedHost, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }

    // If Ashita v4 is selected and `Ashita-cli.exe` sits beside `Ashita.dll`, let Ashita's own
    // official CLI bootstrapper spawn our 32-bit `pol.exe` suspended, inject `Ashita.dll`,
    // invoke `InstallAshita`, and resume `pol.exe` with our IPC environment inherited.
    if spec.hook == HookLayer::Ashita4
        && let Some(child) = try_spawn_via_ashita_cli(
            host_exe,
            spec,
            install,
            ipc_addr,
            ipc_token_hex,
            existing_prefix_active,
        )?
    {
        return Ok(SpawnedHost {
            child,
            used_ashita_cli: true,
        });
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (install, existing_prefix_active);
        let mut cmd = Command::new(host_exe);
        if let Some(dir) = host_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.env(ENV_IPC_ADDR, ipc_addr)
            .env(ENV_IPC_TOKEN, ipc_token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(SpawnedHost {
            child: cmd.spawn()?,
            used_ashita_cli: false,
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        Ok(SpawnedHost {
            child: spawn_linux_compat(
                host_exe,
                install,
                ipc_addr,
                ipc_token_hex,
                existing_prefix_active,
            )?,
            used_ashita_cli: false,
        })
    }
}

/// Spawn a warm-standby 32-bit `pol.exe` host directly (zero credentials, zero Ashita bootstrapper)
/// so the OS / Wine / Proton process and `polcore.dll` are already preloaded before the user clicks Play.
pub fn spawn_parked_host(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
) -> Result<Child, RunnerError> {
    if !host_exe.exists() {
        return Err(RunnerError::HostBinaryMissing(host_exe.to_path_buf()));
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (install, existing_prefix_active);
        let mut cmd = Command::new(host_exe);
        if let Some(dir) = host_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.env(ENV_IPC_ADDR, ipc_addr)
            .env(ENV_IPC_TOKEN, ipc_token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(cmd.spawn()?)
    }

    #[cfg(not(target_os = "windows"))]
    {
        spawn_linux_compat(host_exe, install, ipc_addr, ipc_token_hex, existing_prefix_active)
    }
}

fn try_spawn_via_ashita_cli(
    host_exe: &Path,
    spec: &LaunchSpec,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
) -> Result<Option<Child>, RunnerError> {
    let Some(ref hook_dll) = spec.hook_dll_path else {
        return Ok(None);
    };
    let hook_path = Path::new(hook_dll);
    let ashita_dir = if hook_path.is_file() {
        hook_path.parent()
    } else {
        Some(hook_path)
    };
    let Some(ashita_dir) = ashita_dir else {
        return Ok(None);
    };
    let cli = ashita_dir.join("Ashita-cli.exe");
    if !cli.is_file() {
        return Ok(None);
    }

    let boot_dir = ashita_dir.join("config").join("boot");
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
                read_non_symlink_ini(&boot_dir.join("example-retail.ini"))
            } else {
                None
            }
        })
        .unwrap_or_else(|| default_ashita_ini(spec));

    #[cfg(target_os = "windows")]
    let host_exe_for_ini = host_exe.to_string_lossy().into_owned();
    #[cfg(not(target_os = "windows"))]
    let host_exe_for_ini =
        resolve_ashita_wine_host_path(host_exe, ashita_dir, &safe_id, install.wine_prefix.as_deref());

    let patched_ini = patch_ashita_boot_ini(&base_ini_text, &host_exe_for_ini, spec);
    std::fs::write(&ini_path, patched_ini)?;

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = (install, existing_prefix_active);
        let mut cmd = Command::new(&cli);
        cmd.current_dir(ashita_dir)
            .arg(&ini_filename)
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
        let prefix = install.wine_prefix.as_deref().map(Path::new);
        let cli_wine = linux_path_to_wine(&cli.to_string_lossy(), install.wine_prefix.as_deref());
        let dir_wine =
            linux_path_to_wine(&ashita_dir.to_string_lossy(), install.wine_prefix.as_deref());
        let mut cmd = build_linux_compat_command(
            host_exe,
            prefix,
            install.proton_path.as_deref(),
            install.wrapper,
            existing_prefix_active,
        )?;
        cmd.current_dir(ashita_dir)
            .env("CRYSTAL_EXEC_HIDDEN_EXE", cli_wine)
            .env("CRYSTAL_EXEC_HIDDEN_ARG", &ini_filename)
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

fn sanitize_ini_single_line(raw: &str) -> String {
    raw.split(['\r', '\n', '\0'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|&c| !c.is_control())
        .collect()
}

fn is_single_safe_ini_filename(name: &str) -> bool {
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
    let direct = linux_path_to_wine(&host_exe.to_string_lossy(), wine_prefix);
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

fn default_ashita_ini(spec: &LaunchSpec) -> String {
    let lang = match spec.target {
        ServerTarget::Retail { region: Region::Jp } => 1,
        ServerTarget::Retail { region: Region::Eu } => 3,
        _ => 2,
    };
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

/// FFXI registry DWORD keys synced from Crystal's per-account virtual config into Ashita's
/// generated `[ffxi.registry]` section so Ashita honors Crystal's display/audio/intro choices.
const ASHITA_SYNC_REGISTRY_KEYS: [&str; 23] = [
    "0000", "0001", "0002", "0003", "0004", "0007", "0011", "0017", "0018", "0019", "0021",
    "0022", "0023", "0028", "0029", "0034", "0035", "0036", "0037", "0038", "0040", "0043",
    "0044",
];

fn desired_ashita_registry_map(spec: &LaunchSpec) -> std::collections::BTreeMap<&'static str, u32> {
    let mut map = std::collections::BTreeMap::new();
    for key in ASHITA_SYNC_REGISTRY_KEYS {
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

fn is_linux_wayland_session() -> bool {
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
}

fn patch_ashita_boot_ini(base: &str, host_exe_str: &str, spec: &LaunchSpec) -> String {
    let safe_host = sanitize_ini_single_line(host_exe_str);
    let safe_display_name = sanitize_ini_single_line(&spec.display_name);
    let effective_window_pos = if is_linux_wayland_session() {
        None
    } else {
        spec.virtual_config.window_pos
    };
    let desired_reg = desired_ashita_registry_map(spec);
    let mut written_reg: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
    let mut out = String::with_capacity(base.len() + 384);
    let mut section = String::new();
    let mut wrote_file = false;
    let mut wrote_autoclose = false;
    let mut wrote_pos_x = false;
    let mut wrote_pos_y = false;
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

    for line in base.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if section.eq_ignore_ascii_case("ashita.boot") && !wrote_file {
                out.push_str(&format!("file = {safe_host}\n"));
                wrote_file = true;
            }
            if section.eq_ignore_ascii_case("ashita.launcher") && !wrote_autoclose {
                out.push_str("autoclose = 1\n");
                wrote_autoclose = true;
            }
            if section.eq_ignore_ascii_case("ashita.window.startpos")
                && let Some((wx, wy)) = effective_window_pos
            {
                if !wrote_pos_x {
                    out.push_str(&format!("x = {wx}\n"));
                    wrote_pos_x = true;
                }
                if !wrote_pos_y {
                    out.push_str(&format!("y = {wy}\n"));
                    wrote_pos_y = true;
                }
            }
            if section.eq_ignore_ascii_case("ffxi.registry") {
                flush_missing_reg(&mut out, &desired_reg, &mut written_reg);
            }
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
            if section.eq_ignore_ascii_case("ashita.window.startpos")
                && let Some((wx, wy)) = effective_window_pos
            {
                if key.eq_ignore_ascii_case("x") {
                    out.push_str(&format!("x = {wx}\n"));
                    wrote_pos_x = true;
                    continue;
                }
                if key.eq_ignore_ascii_case("y") {
                    out.push_str(&format!("y = {wy}\n"));
                    wrote_pos_y = true;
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

    if section.eq_ignore_ascii_case("ffxi.registry") {
        flush_missing_reg(&mut out, &desired_reg, &mut written_reg);
    }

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

/// Canonicalize the longest existing prefix of `path` and re-append any non-existent tail
/// segments lexically, so symlinked Wine prefixes (`~/.wine -> /mnt/nvme/ffxi` or `pfx -> .`)
/// match reliably even when translating paths to files not created yet.
fn normalize_existing_ancestors(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                if seg == "." {
                    continue;
                } else if seg == ".." {
                    let _ = out.pop();
                } else {
                    out.push(seg);
                }
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }

    let mut lexical = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => lexical.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = lexical.pop();
            }
            Component::Normal(seg) => lexical.push(seg),
            Component::Prefix(p) => lexical.push(p.as_os_str()),
        }
    }
    lexical
}

fn format_wine_drive_c_subpath(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        r"C:\".into()
    } else {
        format!("C:\\{}", parts.join("\\"))
    }
}

/// Translate a Linux host path into a Wine/Proton Win32 path (`C:\...` or `Z:\...`).
///
/// Paths already using a Windows drive letter (`C:\...`, `C:/...`) or UNC (`\\...`) are normalized.
/// Linux paths inside `<prefix>/drive_c/` (or `<compatdata>/pfx/drive_c/`) map to `C:\...`;
/// all other absolute Linux paths map to `Z:\...` (never hijacking `C:\` across unrelated prefixes).
pub fn linux_path_to_wine(raw: &str, wine_prefix: Option<&str>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    if (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || trimmed.starts_with(r"\\")
    {
        return trimmed.replace('/', "\\");
    }
    if !trimmed.starts_with('/') {
        return trimmed.to_string();
    }

    if let Some(pfx_raw) = wine_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let pfx = pfx_raw.trim_end_matches('/');
        for drive_c in [format!("{pfx}/drive_c"), format!("{pfx}/pfx/drive_c")] {
            if let Some(rest) = trimmed.strip_prefix(&drive_c)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                let sub = rest.trim_start_matches('/').replace('/', "\\");
                return if sub.is_empty() {
                    r"C:\".into()
                } else {
                    format!("C:\\{sub}")
                };
            }
        }

        let norm_target = normalize_existing_ancestors(Path::new(trimmed));
        let pfx_path = Path::new(pfx);
        for cand in [pfx_path.join("drive_c"), pfx_path.join("pfx").join("drive_c")] {
            let norm_drive_c = normalize_existing_ancestors(&cand);
            if let Ok(rel) = norm_target.strip_prefix(&norm_drive_c) {
                return format_wine_drive_c_subpath(rel);
            }
        }

        // `wine_prefix` was explicitly specified and `trimmed` is outside its `drive_c`: map via
        // `Z:\...` rather than matching `/drive_c/` from a different prefix!
        return format!("Z:{}", trimmed.replace('/', "\\"));
    }

    if let Some(idx) = trimmed.find("/drive_c/") {
        let sub = trimmed[idx + "/drive_c/".len()..].replace('/', "\\");
        return format!("C:\\{sub}");
    }
    if trimmed.ends_with("/drive_c") {
        return r"C:\".into();
    }

    format!("Z:{}", trimmed.replace('/', "\\"))
}

/// Convert Linux host paths (and Wayland logical window geometry) inside a `LaunchSpec` into
/// Win32 paths and physical pixel sizes for 32-bit `pol.exe` under Wine/Proton.
#[cfg(any(not(target_os = "windows"), test))]
pub fn prepare_spec_for_wine(spec: &mut LaunchSpec, install: &Installation) {
    let pfx = install.wine_prefix.as_deref();
    if !spec.virtual_config.ffxi_dir.is_empty() {
        spec.virtual_config.ffxi_dir = linux_path_to_wine(&spec.virtual_config.ffxi_dir, pfx);
    }
    if !spec.virtual_config.pol_dir.is_empty() {
        spec.virtual_config.pol_dir = linux_path_to_wine(&spec.virtual_config.pol_dir, pfx);
    }
    if let Some(ref dll) = spec.hook_dll_path {
        spec.hook_dll_path = Some(linux_path_to_wine(dll, pfx));
    }
    if let Some(ref shot_dir) = spec.virtual_config.screenshot_dir {
        spec.virtual_config.screenshot_dir = Some(linux_path_to_wine(shot_dir, pfx));
    }

    #[cfg(not(target_os = "windows"))]
    if is_linux_wayland_session() {
        if let Some((w, h)) = spec.virtual_config.window_size {
            let monitors = crate::discovery::discover_monitors();
            let (ox, oy) = spec.virtual_config.window_pos.unwrap_or((0, 0));
            let target_mon = crate::discovery::monitor_for_point(
                &monitors,
                ox.saturating_add((w as i32) / 2),
                oy.saturating_add((h as i32) / 2),
            );
            if let Some(mon) = target_mon
                && mon.scale_percent != 100
            {
                spec.virtual_config.window_size = Some(mon.scale_to_physical(w as i32, h as i32));
            }
        }
        // Compositor IPC owns Wayland window coordinates; strip logical `(x, y)` before sending to
        // `pol.exe` so XWayland never receives bogus virtual root `SetWindowPos` moves.
        spec.virtual_config.window_pos = None;
    }
}

/// Convert Linux host paths inside a `ParkSpec` into Win32 paths for 32-bit `pol.exe` under Wine/Proton.
#[cfg(any(not(target_os = "windows"), test))]
pub fn prepare_park_for_wine(spec: &mut ParkSpec, install: &Installation) {
    let pfx = install.wine_prefix.as_deref();
    if !spec.ffxi_dir.is_empty() {
        spec.ffxi_dir = linux_path_to_wine(&spec.ffxi_dir, pfx);
    }
    if !spec.pol_dir.is_empty() {
        spec.pol_dir = linux_path_to_wine(&spec.pol_dir, pfx);
    }
}

/// Resolve `(STEAM_COMPAT_DATA_PATH, WINEPREFIX)` whether `prefix` points at
/// `.../compatdata/230330` or `.../compatdata/230330/pfx`.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn resolve_linux_prefix_dirs(prefix: &Path) -> (PathBuf, PathBuf) {
    if prefix.file_name().is_some_and(|n| n == "pfx") {
        let compat = prefix
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| prefix.to_path_buf());
        (compat, prefix.to_path_buf())
    } else {
        (prefix.to_path_buf(), prefix.join("pfx"))
    }
}

#[cfg(any(not(target_os = "windows"), test))]
fn merge_winedlloverrides(existing: Option<&str>, required: &[(&str, &str)]) -> String {
    let norm_dll_key = |raw: &str| -> String {
        let lower = raw.trim().to_ascii_lowercase();
        lower
            .strip_suffix(".dll")
            .unwrap_or(&lower)
            .to_string()
    };

    let mut out: Vec<String> = Vec::new();
    if let Some(raw) = existing {
        for item in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let key = item
                .split_once('=')
                .map_or(item, |(k, _)| k)
                .trim();
            let key_norm = norm_dll_key(key);
            let overridden = required
                .iter()
                .any(|(req_k, _)| norm_dll_key(req_k) == key_norm);
            if !overridden {
                out.push(item.to_string());
            }
        }
    }
    for &(dll, mode) in required {
        out.push(format!("{dll}={mode}"));
    }
    out.join(";")
}

/// Compute Wine/Proton environment overrides required by the active graphics wrapper on Linux,
/// preserving unrelated user `WINEDLLOVERRIDES` and `VKD3D_CONFIG` tokens.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn linux_wrapper_env(
    wrapper: GraphicsWrapper,
    existing_winedlloverrides: Option<&str>,
    existing_vkd3d_config: Option<&str>,
) -> Vec<(&'static str, String)> {
    match wrapper {
        GraphicsWrapper::Native => vec![
            ("PROTON_DXVK_D3D8", "0".into()),
            (
                "WINEDLLOVERRIDES",
                merge_winedlloverrides(existing_winedlloverrides, &[("d3d8", "b")]),
            ),
        ],
        GraphicsWrapper::DxvkD3d8 => vec![
            ("PROTON_DXVK_D3D8", "1".into()),
            (
                "WINEDLLOVERRIDES",
                merge_winedlloverrides(existing_winedlloverrides, &[("d3d8", "n,b")]),
            ),
        ],
        GraphicsWrapper::DgVoodoo2 => vec![(
            "WINEDLLOVERRIDES",
            merge_winedlloverrides(
                existing_winedlloverrides,
                &[("d3d8", "n,b"), ("dxgi", "n,b")],
            ),
        )],
        GraphicsWrapper::XIris => {
            let mut tokens: Vec<String> = existing_vkd3d_config
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            for req in ["dxr", "dxr11"] {
                if !tokens.iter().any(|t| t.eq_ignore_ascii_case(req)) {
                    tokens.push(req.to_string());
                }
            }
            vec![
                (
                    "WINEDLLOVERRIDES",
                    merge_winedlloverrides(
                        existing_winedlloverrides,
                        &[
                            ("d3d8", "n,b"),
                            ("d3d12", "n,b"),
                            ("d3d12core", "n,b"),
                            ("dxgi", "n,b"),
                            ("d3dcompiler_47", "n,b"),
                        ],
                    ),
                ),
                ("VKD3D_CONFIG", tokens.join(",")),
            ]
        }
    }
}

/// Detect legacy or incomplete Proton builds whose `win32u.so` prints `"d3d12 fence from other
/// process"` (or lacks `x86_64-unix/win32u.so`) and faults when a 64-bit helper imports a 32-bit
/// process's shared D3D12 timeline fence.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn proton_has_broken_xiris_fences(proton_dir: &Path) -> bool {
    const MARKER: &[u8] = b"d3d12 fence from other process";
    let base = if proton_dir.is_file() {
        proton_dir.parent().unwrap_or(proton_dir)
    } else {
        proton_dir
    };
    for rel in [
        "files/lib/wine/x86_64-unix/win32u.so",
        "files/lib64/wine/x86_64-unix/win32u.so",
        "dist/lib/wine/x86_64-unix/win32u.so",
        "dist/lib64/wine/x86_64-unix/win32u.so",
    ] {
        let p = base.join(rel);
        if let Ok(bytes) = std::fs::read(&p) {
            return bytes.windows(MARKER.len()).any(|w| w == MARKER);
        }
    }
    true
}

#[cfg(unix)]
fn current_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Some(meta.uid());
    }
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            let eff = cols.next()?;
            return eff.parse::<u32>().ok();
        }
    }
    None
}

/// Verify that a candidate Proton directory (and its `proton` entrypoint script) is owned by
/// `root` (`0`) or the current effective UID and is neither group- nor world-writable.
fn is_trusted_proton_dir(dir: &Path) -> bool {
    let script = dir.join("proton");
    #[cfg(not(unix))]
    {
        script.is_file()
    }
    #[cfg(unix)]
    {
        if !script.is_file() {
            return false;
        }
        use std::os::unix::fs::MetadataExt;
        let Ok(canon_dir) = std::fs::canonicalize(dir) else {
            return false;
        };
        let Ok(canon_script) = std::fs::canonicalize(&script) else {
            return false;
        };
        let (Ok(dir_meta), Ok(script_meta)) = (
            std::fs::metadata(&canon_dir),
            std::fs::metadata(&canon_script),
        ) else {
            return false;
        };
        if (dir_meta.mode() & 0o022) != 0 || (script_meta.mode() & 0o022) != 0 {
            return false;
        }
        let euid = current_effective_uid();
        let owner_ok = |uid: u32| uid == 0 || Some(uid) == euid;
        owner_ok(dir_meta.uid()) && owner_ok(script_meta.uid())
    }
}

/// Normalize a user-supplied `proton_path` (accepting either a Proton root directory or a direct
/// `.../proton` file path) and verify ownership/permissions.
fn normalize_and_validate_proton_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    let dir = if p.is_file()
        && p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "proton")
    {
        p.parent()?.to_path_buf()
    } else {
        p
    };
    is_trusted_proton_dir(&dir).then_some(dir)
}

/// Numeric + flavor ranking key for sorting Proton directories ascending (best = `.last()`).
fn proton_sort_key(dir: &Path) -> (u64, u8, Vec<u64>, String) {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let lower = name.to_ascii_lowercase();
    let mut nums = Vec::new();
    let mut cur: Option<u64> = None;
    for b in lower.bytes() {
        if b.is_ascii_digit() {
            let d = u64::from(b - b'0');
            cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(d));
        } else if let Some(n) = cur.take() {
            nums.push(n);
        }
    }
    if let Some(n) = cur {
        nums.push(n);
    }
    if nums.is_empty() && (lower.contains("experimental") || lower.contains("hotfix")) {
        nums.push(10);
        nums.push(0);
    }
    let major = nums.first().copied().unwrap_or(0);
    let flavor_rank = if lower.starts_with("umu-proton") {
        3
    } else if lower.starts_with("ge-proton")
        || lower.contains("cachyos")
        || lower.starts_with("proton-em")
    {
        2
    } else if lower.contains("experimental") {
        1
    } else {
        0
    };
    (major, flavor_rank, nums, lower)
}

fn list_all_proton_dirs() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for steam_base in [
            home.join(".local/share/Steam"),
            home.join(".steam/steam"),
            home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
            home.join("snap/steam/common/.local/share/Steam"),
        ] {
            roots.push(steam_base.join("compatibilitytools.d"));
            roots.push(steam_base.join("steamapps/common"));
        }
    }
    roots.push(PathBuf::from("/usr/share/steam/compatibilitytools.d"));

    let mut seen_canon = std::collections::BTreeSet::new();
    let mut matches = Vec::new();
    for root in roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !is_trusted_proton_dir(&p) {
                    continue;
                }
                let dedup_key = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if seen_canon.insert(dedup_key) {
                    matches.push(p);
                }
            }
        }
    }
    matches.sort_by_cached_key(|p| proton_sort_key(p));
    matches
}

#[cfg(not(target_os = "windows"))]
fn pick_xiris_proton_override(preferred_proton: Option<&str>) -> Option<String> {
    let preferred = preferred_proton.and_then(normalize_and_validate_proton_dir);
    if let Some(ref p) = preferred
        && !proton_has_broken_xiris_fences(p)
    {
        return Some(p.to_string_lossy().into_owned());
    }
    // Preferred Proton lacks cross-process D3D12 fence sharing (or none set): prefer a newer
    // Proton 11+ build (e.g. UMU-Proton-11.0+) that supports cross-process syncobj fences.
    let all = list_all_proton_dirs();
    if let Some(compat) = all
        .into_iter()
        .rev()
        .find(|p| !proton_has_broken_xiris_fences(p))
    {
        return Some(compat.to_string_lossy().into_owned());
    }
    preferred.map(|p| p.to_string_lossy().into_owned())
}

/// Ensure a flat Wine prefix (`<compat_data>/drive_c`) exposes a `pfx -> "."` symlink when
/// launched under Proton or `umu-run`, which look for `$STEAM_COMPAT_DATA_PATH/pfx/drive_c`.
#[cfg(not(target_os = "windows"))]
fn prepare_proton_compat_data_dir(prefix: &Path) -> PathBuf {
    let (compat_data, _) = resolve_linux_prefix_dirs(prefix);
    let _ = std::fs::create_dir_all(&compat_data);
    #[cfg(unix)]
    if compat_data.join("drive_c").is_dir() {
        let pfx_link = compat_data.join("pfx");
        if std::fs::symlink_metadata(&pfx_link).is_err() {
            let _ = std::os::unix::fs::symlink(".", &pfx_link);
        }
    }
    compat_data
}

/// Resolve the direct `WINEPREFIX` directory containing `drive_c` for standalone `wine`.
#[cfg(not(target_os = "windows"))]
fn prepare_direct_wine_prefix_dir(prefix: &Path) -> PathBuf {
    let (compat_data, wine_pfx) = resolve_linux_prefix_dirs(prefix);
    let chosen = if compat_data.join("drive_c").is_dir() {
        compat_data
    } else if wine_pfx.join("drive_c").is_dir()
        || prefix.file_name().is_some_and(|n| n == "pfx")
    {
        wine_pfx
    } else {
        prefix.to_path_buf()
    };
    let _ = std::fs::create_dir_all(&chosen);
    chosen
}

/// Under standalone system `wine` + `GraphicsWrapper::DxvkD3d8`, seed 32-bit DXVK `d3d8.dll`
/// (and `d3d9.dll` if needed) into `<wine_pfx>/drive_c/windows/syswow64` when `syswow64/d3d8.dll`
/// is missing or still a `"Wine builtin DLL"` stub.
#[cfg(not(target_os = "windows"))]
fn maybe_seed_wine_dxvk_d3d8(wine_pfx: &Path) {
    use std::io::Read;
    let drive_c = crate::util::join_case_insensitive(wine_pfx, std::ffi::OsStr::new("drive_c"));
    if !drive_c.is_dir() {
        return;
    }
    let windows_dir = crate::util::join_case_insensitive(&drive_c, std::ffi::OsStr::new("windows"));
    let sys32_dir = if crate::util::join_case_insensitive(&windows_dir, std::ffi::OsStr::new("syswow64")).is_dir() {
        crate::util::join_case_insensitive(&windows_dir, std::ffi::OsStr::new("syswow64"))
    } else {
        crate::util::join_case_insensitive(&windows_dir, std::ffi::OsStr::new("system32"))
    };
    if !sys32_dir.is_dir() {
        return;
    }
    let is_missing_or_wine_builtin = |p: &Path| -> bool {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return true;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let Ok(mut f) = std::fs::File::open(p) else {
            return true;
        };
        let mut head = [0u8; 128];
        let n = f.read(&mut head).unwrap_or(0);
        head[..n].windows(16).any(|w| w == b"Wine builtin DLL")
    };

    let dst_d3d8 = crate::util::join_case_insensitive(&sys32_dir, std::ffi::OsStr::new("d3d8.dll"));
    if !is_missing_or_wine_builtin(&dst_d3d8) {
        return;
    }

    let mut dxvk_32_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/usr/share/dxvk/x32"),
        PathBuf::from("/usr/lib32/dxvk"),
    ];
    for pdir in list_all_proton_dirs().into_iter().rev() {
        dxvk_32_dirs.push(pdir.join("files/lib/wine/dxvk/i386-windows"));
        dxvk_32_dirs.push(pdir.join("dist/lib/wine/dxvk/i386-windows"));
    }
    let Some(src_dir) = dxvk_32_dirs.into_iter().find(|d| d.join("d3d8.dll").is_file()) else {
        return;
    };
    for dll in ["d3d8.dll", "d3d9.dll"] {
        let src = src_dir.join(dll);
        let dst = crate::util::join_case_insensitive(&sys32_dir, std::ffi::OsStr::new(dll));
        if src.is_file() && is_missing_or_wine_builtin(&dst) {
            let _ = std::fs::copy(&src, &dst);
        }
    }
}

/// Build a ready-to-spawn Linux Wine / Proton / `umu-run` `Command` for any Windows `.exe`
/// (used by both the 32-bit `pol.exe` game host and the official FFXI setup bootstrapper).
#[cfg(not(target_os = "windows"))]
pub fn build_linux_compat_command(
    exe: &Path,
    wine_prefix: Option<&Path>,
    preferred_proton: Option<&str>,
    wrapper: GraphicsWrapper,
    existing_prefix_active: bool,
) -> Result<Command, RunnerError> {
    let effective_proton = if wrapper == GraphicsWrapper::XIris {
        pick_xiris_proton_override(preferred_proton)
    } else {
        preferred_proton
            .and_then(normalize_and_validate_proton_dir)
            .map(|p| p.to_string_lossy().into_owned())
    };
    let runner =
        detect_linux_runner(effective_proton.as_deref()).ok_or(RunnerError::LinuxRunnerNotFound)?;

    let mut cmd = match runner {
        LinuxCompatRunner::UmuRun {
            umu_bin,
            proton_path,
        } => {
            let mut c = Command::new(umu_bin);
            if let Some(p) = proton_path {
                c.env("PROTONPATH", p);
            }
            c.env("GAMEID", "umu-default");
            // `UMU_CONTAINER_NSENTER=1` + `waitforexitandrun` tells `umu-run` to enter an existing
            // active `pressure-vessel` container on the same prefix instead of spawning a second
            // container + second `wineserver`, while starting cleanly when none is running yet.
            c.env("UMU_CONTAINER_NSENTER", "1");
            c.env("PROTON_VERB", "waitforexitandrun");
            if let Some(prefix) = wine_prefix {
                let compat_data = prepare_proton_compat_data_dir(prefix);
                c.env("WINEPREFIX", compat_data);
            }
            c.arg(exe);
            c
        }
        LinuxCompatRunner::Proton { proton_script } => {
            let mut c = Command::new(proton_script);
            let mut pfx_initialized = false;
            if let Some(prefix) = wine_prefix {
                let compat_data = prepare_proton_compat_data_dir(prefix);
                pfx_initialized = compat_data.join("pfx").join("drive_c").is_dir();
                c.env("STEAM_COMPAT_DATA_PATH", &compat_data);
            }
            if let Some(steam_root) = detect_steam_client_root() {
                c.env("STEAM_COMPAT_CLIENT_INSTALL_PATH", steam_root);
            }
            c.arg(if existing_prefix_active && pfx_initialized {
                "runinprefix"
            } else {
                "run"
            });
            c.arg(exe);
            c
        }
        LinuxCompatRunner::Wine { wine_bin } => {
            let mut c = Command::new(wine_bin);
            if let Some(prefix) = wine_prefix {
                let direct_pfx = prepare_direct_wine_prefix_dir(prefix);
                if wrapper == GraphicsWrapper::DxvkD3d8 {
                    maybe_seed_wine_dxvk_d3d8(&direct_pfx);
                }
                c.env("WINEPREFIX", direct_pfx);
            }
            c.arg(exe);
            c
        }
    };

    let existing_overrides = std::env::var("WINEDLLOVERRIDES").ok();
    let existing_vkd3d = std::env::var("VKD3D_CONFIG").ok();
    for (k, v) in linux_wrapper_env(
        wrapper,
        existing_overrides.as_deref(),
        existing_vkd3d.as_deref(),
    ) {
        cmd.env(k, v);
    }
    Ok(cmd)
}

#[cfg(not(target_os = "windows"))]
fn detect_steam_client_root() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    [
        home.join(".local/share/Steam"),
        home.join(".steam/steam"),
        home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
        home.join("snap/steam/common/.local/share/Steam"),
    ]
    .into_iter()
    .find(|p| p.is_dir())
}

#[cfg(not(target_os = "windows"))]
fn spawn_linux_compat(
    host_exe: &Path,
    install: &Installation,
    ipc_addr: &str,
    ipc_token_hex: &str,
    existing_prefix_active: bool,
) -> Result<Child, RunnerError> {
    let prefix = install.wine_prefix.as_deref().map(Path::new);
    let mut cmd = build_linux_compat_command(
        host_exe,
        prefix,
        install.proton_path.as_deref(),
        install.wrapper,
        existing_prefix_active,
    )?;
    if let Some(dir) = host_exe.parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(dir);
    }
    cmd.env(ENV_IPC_ADDR, ipc_addr)
        .env(ENV_IPC_TOKEN, ipc_token_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    Ok(cmd.spawn()?)
}

/// Discover `umu-run` (when a trusted local Proton directory is available), GE-Proton/Proton,
/// or system `wine` on Linux / SteamOS.
pub fn detect_linux_runner(preferred_proton: Option<&str>) -> Option<LinuxCompatRunner> {
    let proton = preferred_proton
        .and_then(normalize_and_validate_proton_dir)
        .or_else(find_best_proton_dir);

    if let (Some(umu), Some(proton_dir)) = (find_in_path("umu-run"), proton.clone()) {
        return Some(LinuxCompatRunner::UmuRun {
            umu_bin: umu,
            proton_path: Some(proton_dir),
        });
    }

    if let Some(proton_dir) = proton {
        let script = proton_dir.join("proton");
        if script.is_file() {
            return Some(LinuxCompatRunner::Proton {
                proton_script: script,
            });
        }
    }

    find_in_path("wine").map(|wine_bin| LinuxCompatRunner::Wine { wine_bin })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_best_proton_dir() -> Option<PathBuf> {
    list_all_proton_dirs().pop()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crystal_ipc::{EcoMode, VirtualGameConfig};

    #[test]
    fn patches_real_ashita_v4_boot_ini_cleanly() {
        let base = "[ashita.launcher]\nautoclose   = 0\nname        = Retail Main\n\n\
                    [ashita.boot]\nfile        =\ncommand     = /game eAZcFcB\n\
                    gamemodule  = ffximain.dll\nscript      = retail.txt\n\n\
                    [ashita.polplugins]\npivot = 1\n\n\
                    [ffxi.registry]\n0001 = 1920\n0002 = 1080\n0034 = 1\n";
        let mut vc = VirtualGameConfig::default();
        vc.dwords.insert("0001".into(), 3840);
        vc.dwords.insert("0002".into(), 2160);
        vc.dwords.insert("0034".into(), 3);
        vc.dwords.insert("0022".into(), 0);
        let spec = LaunchSpec {
            account_id: "main".into(),
            display_name: "Main".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Ashita4,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: Some("retailmain.ini".into()),
            wrapper: crystal_ipc::GraphicsWrapper::DxvkD3d8,
            eco: EcoMode::Full,
            auto_login_slot: Some(1),
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            mute_in_background: false,
            virtual_config: vc,
            retail_auth: None,
            start_game_immediately: true,
            keep_signed_in: false,
        };
        let patched = patch_ashita_boot_ini(base, r"C:\Crystal\pol.exe", &spec);
        assert!(patched.contains("file = C:\\Crystal\\pol.exe\n"));
        assert!(patched.contains("command = \n"));
        assert!(patched.contains("autoclose = 1\n"));
        assert!(patched.contains("script      = retail.txt\n"));
        assert!(patched.contains("pivot = 1\n"));
        assert!(patched.contains("0001 = 3840\n"));
        assert!(patched.contains("0002 = 2160\n"));
        assert!(patched.contains("0034 = 3\n"));
        assert!(patched.contains("0022 = 0\n"));
        assert!(!patched.contains("[ashita.window.startpos]"));

        // Verify explicit window_pos appends `[ashita.window.startpos]` on non-Wayland sessions,
        // and omits XWayland `(x, y)` coordinates when `WAYLAND_DISPLAY` is active.
        let mut positioned = spec;
        positioned.virtual_config.window_pos = Some((1920, 0));
        let patched_pos =
            patch_ashita_boot_ini(base, r"C:\Crystal\pol.exe", &positioned);
        if is_linux_wayland_session() {
            assert!(!patched_pos.contains("[ashita.window.startpos]"));
        } else {
            assert!(patched_pos.contains("[ashita.window.startpos]\nx = 1920\ny = 0\n"));

            let with_existing = format!("{base}\n[ashita.window.startpos]\nx = -1\ny = -1\n");
            let patched_replace =
                patch_ashita_boot_ini(&with_existing, r"C:\Crystal\pol.exe", &positioned);
            assert_eq!(patched_replace.matches("[ashita.window.startpos]").count(), 1);
            assert!(patched_replace.contains("x = 1920\n"));
            assert!(patched_replace.contains("y = 0\n"));
        }

        // Strips CR/LF/NUL injection from Ashita display_name and host_exe_str,
        // and confines `ashita_ini` strictly to a single normal `.ini` filename.
        positioned.display_name = "Main\r\n[ashita.boot]\ncommand = /evil\0".into();
        let sanitized = patch_ashita_boot_ini(
            "",
            "C:\\Crystal\\pol.exe\r\ncommand = /pwn\0",
            &positioned,
        );
        assert!(!sanitized.contains("command = /evil"));
        assert!(!sanitized.contains("command = /pwn"));
        assert!(!sanitized.contains('\0'));
        assert!(is_single_safe_ini_filename("retailmain.ini"));
        assert!(!is_single_safe_ini_filename("../retailmain.ini"));
        assert!(!is_single_safe_ini_filename("/etc/passwd"));
        assert!(!is_single_safe_ini_filename("sub/retailmain.ini"));
        assert!(!is_single_safe_ini_filename("retailmain.txt"));
    }

    #[test]
    fn ashita_registry_syncs_0000_0028_0044_and_preserves_client_resolution_over_outer_window_size() {
        let mut vc = VirtualGameConfig::default();
        vc.dwords.insert("0000".into(), 6);
        vc.dwords.insert("0001".into(), 1920);
        vc.dwords.insert("0002".into(), 1080);
        vc.dwords.insert("0028".into(), 0.2f32.to_bits());
        vc.dwords.insert("0044".into(), 1);
        // Outer window frame size (e.g. with titlebar/borders) must NOT clobber configured 0001/0002.
        vc.window_size = Some((1936, 1119));

        let mut spec = LaunchSpec {
            account_id: "main".into(),
            display_name: "Main".into(),
            target: ServerTarget::Retail { region: Region::Us },
            hook: HookLayer::Ashita4,
            hook_dll_path: None,
            windower_profile: None,
            ashita_ini: None,
            wrapper: crystal_ipc::GraphicsWrapper::default(),
            eco: EcoMode::Full,
            auto_login_slot: Some(1),
            prevent_idle_priority: true,
            block_unfocused_pad: false,
            mute_in_background: false,
            virtual_config: vc,
            retail_auth: None,
            start_game_immediately: true,
            keep_signed_in: false,
        };

        let map = desired_ashita_registry_map(&spec);
        assert_eq!(map.get("0000"), Some(&6));
        assert_eq!(map.get("0001"), Some(&1920));
        assert_eq!(map.get("0002"), Some(&1080));
        assert_eq!(map.get("0028"), Some(&0.2f32.to_bits()));
        assert_eq!(map.get("0044"), Some(&1));

        // When 0001/0002 are absent from dwords, window_size acts as fallback.
        spec.virtual_config.dwords.remove("0001");
        spec.virtual_config.dwords.remove("0002");
        let fallback = desired_ashita_registry_map(&spec);
        assert_eq!(fallback.get("0001"), Some(&1936));
        assert_eq!(fallback.get("0002"), Some(&1119));
    }
}

#[cfg(test)]
mod linux_path_tests {
    use super::*;

    #[test]
    fn translates_linux_prefix_and_host_paths_to_wine_win32_paths() {
        let pfx = "/home/user/.local/share/Steam/steamapps/compatdata/230330/pfx";
        assert_eq!(
            linux_path_to_wine(
                "/home/user/.local/share/Steam/steamapps/compatdata/230330/pfx/drive_c/Program Files (x86)/PlayOnline/SquareEnix/FINAL FANTASY XI",
                Some(pfx),
            ),
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
        );
        assert_eq!(
            linux_path_to_wine("/mnt/games/FFXI/Windower4/Hook.dll", Some(pfx)),
            r"Z:\mnt\games\FFXI\Windower4\Hook.dll"
        );
        // A path inside a DIFFERENT Wine prefix's `drive_c` must map to `Z:\...`,
        // never falsely hijacking `C:\` inside `pfx`!
        assert_eq!(
            linux_path_to_wine("/home/user/other-prefix/drive_c/Windower4/Hook.dll", Some(pfx)),
            r"Z:\home\user\other-prefix\drive_c\Windower4\Hook.dll"
        );
        // When `wine_prefix` is None, `/drive_c/` heuristic still translates cleanly.
        assert_eq!(
            linux_path_to_wine("/home/user/any-prefix/drive_c/Windower4/Hook.dll", None),
            r"C:\Windower4\Hook.dll"
        );
        assert_eq!(
            linux_path_to_wine(r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI", None),
            r"C:\Program Files (x86)\PlayOnline\SquareEnix\FINAL FANTASY XI"
        );
        let (compat, pfx_out) = resolve_linux_prefix_dirs(Path::new(pfx));
        assert_eq!(
            compat,
            PathBuf::from("/home/user/.local/share/Steam/steamapps/compatdata/230330")
        );
        assert_eq!(pfx_out, PathBuf::from(pfx));
    }

    #[test]
    fn linux_wrapper_env_sets_proton_dxvk_d3d8_merges_overrides_and_vkd3d_dxr11() {
        assert_eq!(
            linux_wrapper_env(GraphicsWrapper::Native, None, None),
            vec![
                ("PROTON_DXVK_D3D8", "0".into()),
                ("WINEDLLOVERRIDES", "d3d8=b".into()),
            ]
        );
        assert_eq!(
            linux_wrapper_env(
                GraphicsWrapper::DxvkD3d8,
                Some("winemenubuilder.exe=d;d3d8=b"),
                None,
            ),
            vec![
                ("PROTON_DXVK_D3D8", "1".into()),
                ("WINEDLLOVERRIDES", "winemenubuilder.exe=d;d3d8=n,b".into()),
            ]
        );
        assert_eq!(
            linux_wrapper_env(GraphicsWrapper::DgVoodoo2, Some("mscoree=n"), None),
            vec![("WINEDLLOVERRIDES", "mscoree=n;d3d8=n,b;dxgi=n,b".into())]
        );
        assert_eq!(
            linux_wrapper_env(GraphicsWrapper::XIris, None, None),
            vec![
                (
                    "WINEDLLOVERRIDES",
                    "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
                ),
                ("VKD3D_CONFIG", "dxr,dxr11".into()),
            ]
        );
        assert_eq!(
            linux_wrapper_env(GraphicsWrapper::XIris, None, Some("no_upload_hvv")),
            vec![
                (
                    "WINEDLLOVERRIDES",
                    "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
                ),
                ("VKD3D_CONFIG", "no_upload_hvv,dxr,dxr11".into()),
            ]
        );
        assert_eq!(
            linux_wrapper_env(GraphicsWrapper::XIris, None, Some("dxr,dxr11,no_upload_hvv")),
            vec![
                (
                    "WINEDLLOVERRIDES",
                    "d3d8=n,b;d3d12=n,b;d3d12core=n,b;dxgi=n,b;d3dcompiler_47=n,b".into()
                ),
                ("VKD3D_CONFIG", "dxr,dxr11,no_upload_hvv".into()),
            ]
        );
    }

    #[test]
    fn detects_legacy_proton_broken_cross_process_d3d12_fences_and_sorts_versions_numerically() {
        let root =
            std::env::temp_dir().join(format!("crystal-proton-fence-{}", rand::random::<u64>()));
        let bad = root.join("old-proton");
        let good = root.join("new-proton");
        let missing = root.join("incomplete-proton");
        let bad_so = bad.join("files/lib/wine/x86_64-unix/win32u.so");
        let good_so = good.join("files/lib64/wine/x86_64-unix/win32u.so");
        std::fs::create_dir_all(bad_so.parent().unwrap()).unwrap();
        std::fs::create_dir_all(good_so.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&missing).unwrap();
        std::fs::write(&bad_so, b"\x7fELF...d3d12 fence from other process...").unwrap();
        std::fs::write(&good_so, b"\x7fELF...import_semaphore_from_d3dkmt_sync...").unwrap();

        assert!(proton_has_broken_xiris_fences(&bad));
        assert!(!proton_has_broken_xiris_fences(&good));
        assert!(
            proton_has_broken_xiris_fences(&missing),
            "Proton build missing win32u.so must be treated as unsupported for XIris fences"
        );

        // Numeric version ordering (`GE-Proton10-4` > `GE-Proton9-27`, `UMU-Proton-11.0` > `GE-Proton10-25`).
        assert!(proton_sort_key(Path::new("GE-Proton10-4")) > proton_sort_key(Path::new("GE-Proton9-27")));
        assert!(proton_sort_key(Path::new("UMU-Proton-11.0-1")) > proton_sort_key(Path::new("GE-Proton10-25")));
        assert!(proton_sort_key(Path::new("Proton - Experimental")) > proton_sort_key(Path::new("Proton 9.0")));

        // World-writable Proton directory must be rejected by `normalize_and_validate_proton_dir`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let trusted = root.join("GE-Proton10-25");
            std::fs::create_dir_all(&trusted).unwrap();
            std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o755)).unwrap();
            let script = trusted.join("proton");
            std::fs::write(&script, b"#!/usr/bin/env python3\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Passing either the directory or `.../proton` file normalizes to `trusted`.
            assert_eq!(
                normalize_and_validate_proton_dir(script.to_str().unwrap()),
                Some(trusted.clone())
            );

            // Making the directory world-writable (`0o777`) causes validation to reject it.
            std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(normalize_and_validate_proton_dir(trusted.to_str().unwrap()), None);
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
