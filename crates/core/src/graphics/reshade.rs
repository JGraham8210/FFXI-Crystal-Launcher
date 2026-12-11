//! ReShade toggling/preset staging and Crystal Launcher v1.2.x dgVoodoo2/ReShade migration.

use super::{
    baseline, dgvoodoo_dir, dgvoodoo_installed, write_host_exe_resilient, is_untouched_stock_conf, read_text_ini, DG_CPL_SHA256, DG_D3D8_SHA256, FALLBACK_TUNED_DG_DEFAULT_CONF,
    MAX_COPY_DEPTH, PORTABLE_RESHADE_PRESET_PATH,
};
use crate::util::{
    copy_tree_with, is_real_file, sha256_hex, sanitize_ini_single_line,
    write_private_atomic, TreeCopyAction, TreeCopyOpts,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub fn set_reshade_enabled(data_dir: &Path, enabled: bool) -> io::Result<()> {
    let dir = dgvoodoo_dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    for base in ["dxgi.dll", "d3d11.dll"] {
        let active = dir.join(base);
        let disabled = dir.join(format!("{base}.disabled"));
        if enabled && !active.exists() && is_real_file(&disabled) {
            fs::rename(&disabled, &active)?;
        } else if !enabled && is_real_file(&active) {
            if is_real_file(&disabled) {
                let _ = fs::remove_file(&disabled);
            }
            fs::rename(&active, &disabled)?;
        }
    }
    Ok(())
}


pub(super) fn set_reshade_preset_path(ini_text: &str, preset_value: &str) -> String {
    let safe_preset = sanitize_ini_single_line(preset_value);
    let target_line = format!("PresetPath={safe_preset}");
    let cleaned = ini_text.trim_start_matches('\u{feff}');
    let mut lines: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut general_header_idx: Option<usize> = None;
    let mut general_last_content_idx: Option<usize> = None;
    let mut preset_idx_in_general: Option<usize> = None;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if let Some((name, _)) = trimmed.strip_prefix('[').and_then(|l| l.split_once(']')) {
            section = name.trim().to_owned();
            if section.eq_ignore_ascii_case("GENERAL") && general_header_idx.is_none() {
                general_header_idx = Some(lines.len());
                general_last_content_idx = Some(lines.len());
            }
            lines.push(raw_line.to_string());
            continue;
        }
        let is_preset_key = trimmed
            .split_once('=')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("PresetPath"));
        if is_preset_key {
            if section.eq_ignore_ascii_case("GENERAL") {
                if preset_idx_in_general.is_none() {
                    preset_idx_in_general = Some(lines.len());
                    general_last_content_idx = Some(lines.len());
                    lines.push(target_line.clone());
                }
                continue;
            }
            // Drop any stray `PresetPath=` written under `[INPUT]`/`[OVERLAY]` by earlier builds.
            continue;
        }
        if section.eq_ignore_ascii_case("GENERAL") && !trimmed.is_empty() {
            general_last_content_idx = Some(lines.len());
        }
        lines.push(raw_line.to_string());
    }

    if preset_idx_in_general.is_none() {
        if let Some(after_idx) = general_last_content_idx {
            lines.insert(after_idx + 1, target_line);
        } else {
            let mut prefix = vec!["[GENERAL]".to_string(), target_line];
            if !lines.is_empty() {
                prefix.push(String::new());
            }
            prefix.extend(lines);
            lines = prefix;
        }
    }

    format!("{}\n", lines.join("\n"))
}

/// Copy a ReShade `.ini` preset into the managed wrapper directory and point `ReShade.ini`
/// (`[GENERAL] PresetPath=...`) at it.
pub fn apply_reshade_preset(data_dir: &Path, preset_src: &Path) -> io::Result<PathBuf> {
    let dir = dgvoodoo_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let text = read_text_ini(preset_src)?;
    let preset_dst = dir.join("CrystalPreset.ini");
    write_private_atomic(&preset_dst, text.as_bytes())?;

    let reshade_ini = dir.join("ReShade.ini");
    let existing = match read_text_ini(&reshade_ini) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let updated = set_reshade_preset_path(&existing, PORTABLE_RESHADE_PRESET_PATH);
    write_private_atomic(&reshade_ini, updated.as_bytes())?;
    Ok(preset_dst)
}

/// Migrate cached `dgVoodoo2` 2.87.6 and ReShade files read-only from a Crystal Launcher 1.2.x
/// root directory (`<v1_root>/Runtime/dgvoodoo/2.87.6` or `<v1_root>/Data/crystal/dgvoodoo/2.87.6`
/// and `<v1_root>/Runtime/reshade`) into `<data_dir>/graphics/dgVoodoo2-2.87.6`.
///
/// Returns `true` if `dgVoodoo2` was newly migrated and is now installed.
pub fn migrate_v1_dgvoodoo_and_reshade(
    v1_root: &Path,
    data_dir: &Path,
    host_exe: &Path,
    reshade_enabled: bool,
) -> bool {
    migrate_v1_dgvoodoo_and_reshade_inner(
        v1_root,
        data_dir,
        host_exe,
        reshade_enabled,
        DG_D3D8_SHA256,
        DG_CPL_SHA256,
    )
}

pub(super) fn migrate_v1_dgvoodoo_and_reshade_inner(
    v1_root: &Path,
    data_dir: &Path,
    host_exe: &Path,
    reshade_enabled: bool,
    expected_d3d8_sha256: &str,
    expected_cpl_sha256: &str,
) -> bool {
    let dst = dgvoodoo_dir(data_dir);
    let already_installed = dgvoodoo_installed(&dst);

    if !already_installed {
        let candidates = [
            v1_root.join("Runtime").join("dgvoodoo").join("2.87.6"),
            v1_root
                .join("Data")
                .join("crystal")
                .join("dgvoodoo")
                .join("2.87.6"),
        ];
        for src in candidates {
            let Ok(src_meta) = fs::symlink_metadata(&src) else {
                continue;
            };
            if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
                continue;
            }
            let src_dll = src.join("D3D8.dll");
            let src_conf = src.join("dgVoodoo.conf");
            if !is_real_file(&src_dll) || !is_real_file(&src_conf) || !is_real_file(host_exe) {
                continue;
            }
            let Ok(dll_bytes) = fs::read(&src_dll) else {
                continue;
            };
            if !sha256_hex(&dll_bytes).eq_ignore_ascii_case(expected_d3d8_sha256) {
                continue;
            }
            let Ok(conf_bytes) = fs::read(&src_conf) else {
                continue;
            };
            let Ok(host_bytes) = fs::read(host_exe) else {
                continue;
            };
            if fs::create_dir_all(&dst).is_err() {
                continue;
            }
            if write_private_atomic(&dst.join("D3D8.dll"), &dll_bytes).is_err() {
                continue;
            }
            let src_cpl = src.join("dgVoodooCpl.exe");
            if is_real_file(&src_cpl)
                && let Ok(cpl_bytes) = fs::read(&src_cpl)
                && sha256_hex(&cpl_bytes).eq_ignore_ascii_case(expected_cpl_sha256)
            {
                let _ = write_private_atomic(&dst.join("dgVoodooCpl.exe"), &cpl_bytes);
            }
            let src_stock = src.join("dgVoodoo.conf.stock");
            let stock_ref = if is_real_file(&src_stock) {
                fs::read_to_string(&src_stock).ok()
            } else {
                None
            };
            let (conf_out, default_out) = {
                let conf_text = String::from_utf8_lossy(&conf_bytes);
                let untouched = is_untouched_stock_conf(&conf_bytes, stock_ref.as_deref());
                let default_out = match stock_ref.as_deref() {
                    Some(stock) => baseline(stock),
                    None if untouched => baseline(&conf_text),
                    None => FALLBACK_TUNED_DG_DEFAULT_CONF.to_string(),
                };
                let conf_out = if untouched {
                    baseline(&conf_text).into_bytes()
                } else {
                    conf_bytes.clone()
                };
                (conf_out, default_out)
            };
            if write_private_atomic(&dst.join("dgVoodoo.conf"), &conf_out).is_err() {
                continue;
            }
            let _ = write_private_atomic(&dst.join("dgVoodoo.default.conf"), default_out.as_bytes());
            let dst_host = dst.join("pol.exe");
            if write_host_exe_resilient(&dst_host, &host_bytes).is_err() {
                continue;
            }
            break;
        }
    }

    let v1_reshade = v1_root.join("Runtime").join("reshade");
    if v1_reshade.is_dir() {
        let src_dxgi = v1_reshade.join("dxgi.dll");
        let src_ini = v1_reshade.join("ReShade.ini");
        let src_shaders = v1_reshade.join("reshade-shaders");
        let has_any = src_dxgi.is_file() || src_ini.is_file() || src_shaders.is_dir();
        if has_any && fs::create_dir_all(&dst).is_ok() {
            if is_real_file(&src_dxgi)
                && !dst.join("dxgi.dll").exists()
                && !dst.join("dxgi.dll.disabled").exists()
            {
                let _ = fs::copy(&src_dxgi, dst.join("dxgi.dll"));
            }
            if is_real_file(&src_ini) && !dst.join("ReShade.ini").exists() {
                let _ = fs::copy(&src_ini, dst.join("ReShade.ini"));
            }
            if src_shaders.is_dir() && !dst.join("reshade-shaders").exists() {
                let opts = TreeCopyOpts {
                    max_depth: MAX_COPY_DEPTH,
                    reject_src_symlinks: false,
                    reject_dst_symlinks: false,
                    ignore_io_errors: true,
                    ..TreeCopyOpts::default()
                };
                let _ = copy_tree_with(
                    &src_shaders,
                    &dst.join("reshade-shaders"),
                    &opts,
                    |_, dst_path, is_dir| {
                        if is_dir || !dst_path.exists() {
                            TreeCopyAction::Copy
                        } else {
                            TreeCopyAction::Skip
                        }
                    },
                );
            }
            let _ = set_reshade_enabled(data_dir, reshade_enabled);
        }
    }

    !already_installed && dgvoodoo_installed(&dst)
}

