#[cfg(not(target_os = "windows"))]
use super::linux::prepare_direct_wine_prefix_dir;
use super::LinuxCompatRunner;
#[cfg(not(target_os = "windows"))]
use crate::config::Installation;
use std::path::{Path, PathBuf};

#[cfg(not(target_os = "windows"))]
const SYSTEM_DXVK_32_DIRS: &[&str] = &["/usr/share/dxvk/x32", "/usr/lib32/dxvk"];

#[cfg(not(target_os = "windows"))]
fn append_proton_dxvk_32_dirs(out: &mut Vec<PathBuf>, proton_dir: &Path) {
    out.push(proton_dir.join("files/lib/wine/dxvk/i386-windows"));
    out.push(proton_dir.join("dist/lib/wine/dxvk/i386-windows"));
}

/// Best-effort lookup of the active 32-bit DXVK `d3d8.dll` binary on Linux for startup page-cache
/// prefetching.
#[cfg(not(target_os = "windows"))]
pub(crate) fn find_linux_dxvk_d3d8_dll(install: &Installation) -> Option<PathBuf> {
    if let Some(ref pfx) = install.wine_prefix {
        let direct = prepare_direct_wine_prefix_dir(Path::new(pfx));
        let drive_c = crate::util::join_case_insensitive(&direct, std::ffi::OsStr::new("drive_c"));
        let windows = crate::util::join_case_insensitive(&drive_c, std::ffi::OsStr::new("windows"));
        for sys in ["syswow64", "system32"] {
            let dll = crate::util::join_case_insensitive(
                &crate::util::join_case_insensitive(&windows, std::ffi::OsStr::new(sys)),
                std::ffi::OsStr::new("d3d8.dll"),
            );
            if dll.is_file() {
                return Some(dll);
            }
        }
    }
    let mut dirs = Vec::new();
    if let Some(p) = install
        .proton_path
        .as_deref()
        .and_then(normalize_and_validate_proton_dir)
    {
        append_proton_dxvk_32_dirs(&mut dirs, &p);
    }
    for p in list_all_proton_dirs().into_iter().rev() {
        append_proton_dxvk_32_dirs(&mut dirs, &p);
    }
    dirs.extend(SYSTEM_DXVK_32_DIRS.iter().map(PathBuf::from));
    dirs.into_iter()
        .map(|d| d.join("d3d8.dll"))
        .find(|p| p.is_file())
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

#[cfg(unix)]
fn current_effective_gid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Some(meta.gid());
    }
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Gid:") {
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            let eff = cols.next()?;
            return eff.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(unix)]
pub(super) fn is_trusted_proton_metadata(
    mode: u32,
    uid: u32,
    gid: u32,
    euid: Option<u32>,
    egid: Option<u32>,
) -> bool {
    if (mode & 0o002) != 0 {
        return false;
    }
    let owner_ok = uid == 0 || Some(uid) == euid;
    if !owner_ok {
        return false;
    }
    if (mode & 0o020) != 0 && (uid == 0 || Some(gid) != egid) {
        return false;
    }
    true
}

/// Verify that a candidate Proton directory (and its `proton` entrypoint script) is owned by
/// `root` (`0`) or the current effective UID, is never world-writable (`0o002`), and is only
/// group-writable (`0o020`) when owned by the current user with their own primary effective GID.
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
        let euid = current_effective_uid();
        let egid = current_effective_gid();
        is_trusted_proton_metadata(dir_meta.mode(), dir_meta.uid(), dir_meta.gid(), euid, egid)
            && is_trusted_proton_metadata(
                script_meta.mode(),
                script_meta.uid(),
                script_meta.gid(),
                euid,
                egid,
            )
    }
}

/// Normalize a user-supplied `proton_path` (accepting either a Proton root directory or a direct
/// `.../proton` file path) and verify ownership/permissions.
pub(super) fn normalize_and_validate_proton_dir(raw: &str) -> Option<PathBuf> {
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
pub(super) fn proton_sort_key(dir: &Path) -> (u64, u8, Vec<u64>, String) {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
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

fn steam_base_dirs() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    vec![
        home.join(".local/share/Steam"),
        home.join(".steam/steam"),
        home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
        home.join("snap/steam/common/.local/share/Steam"),
    ]
}

fn list_all_proton_dirs() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for steam_base in steam_base_dirs() {
        roots.push(steam_base.join("compatibilitytools.d"));
        roots.push(steam_base.join("steamapps/common"));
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
pub(super) fn pick_xiris_proton_override(preferred_proton: Option<&str>) -> Option<String> {
    let preferred = preferred_proton.and_then(normalize_and_validate_proton_dir);
    if let Some(ref p) = preferred
        && !proton_has_broken_xiris_fences(p)
    {
        return Some(p.to_string_lossy().into_owned());
    }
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

/// Under standalone system `wine` + `GraphicsWrapper::DxvkD3d8`, seed 32-bit DXVK `d3d8.dll`
/// (and `d3d9.dll` if needed) into `<wine_pfx>/drive_c/windows/syswow64` when `syswow64/d3d8.dll`
/// is missing or still a `"Wine builtin DLL"` stub.
#[cfg(not(target_os = "windows"))]
pub(super) fn maybe_seed_wine_dxvk_d3d8(wine_pfx: &Path) {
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

    let mut dxvk_32_dirs: Vec<PathBuf> = SYSTEM_DXVK_32_DIRS.iter().map(PathBuf::from).collect();
    for pdir in list_all_proton_dirs().into_iter().rev() {
        append_proton_dxvk_32_dirs(&mut dxvk_32_dirs, &pdir);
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

#[cfg(not(target_os = "windows"))]
pub(super) fn detect_steam_client_root() -> Option<PathBuf> {
    steam_base_dirs().into_iter().find(|p| p.is_dir())
}

/// Discover `umu-run` (when a trusted local Proton directory is available), GE-Proton/Proton,
/// or system `wine` on Linux / SteamOS.
pub fn detect_linux_runner(preferred_proton: Option<&str>) -> Option<LinuxCompatRunner> {
    let proton = preferred_proton
        .and_then(normalize_and_validate_proton_dir)
        .or_else(find_best_proton_dir);

    if let (Some(umu), Some(proton_dir)) = (crate::util::find_on_path("umu-run"), proton.clone()) {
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

    crate::util::find_on_path("wine").map(|wine_bin| LinuxCompatRunner::Wine { wine_bin })
}

fn find_best_proton_dir() -> Option<PathBuf> {
    list_all_proton_dirs().pop()
}
