//! Direct clean-room FFXI & PlayOnline installer bypassing `FFXISetup.exe` / `msiexec.exe`.
//!
//! Combines:
//! 1. Pure-Rust CFB/MSI metadata parsing (`cfb.rs`, `msi_cfb.rs`) for US/EU/JP.
//! 2. Patch-aware CAB skipping: fetches live `POLP` `patch.cfg` *before* CAB extraction, skips
//!    outdated base files via `MsiFileHash` MD5 comparison, and streams ONLY changed/new files
//!    from Square Enix's official 16-connection `POLP` pool concurrently with parallel `LZX:21`
//!    CAB extraction (`cab_lzx.rs`, `lzx.rs`).
//! 3. Zero-duplication `FXPK` streaming: extracts & deletes each `data1..7.cab` immediately when
//!    starting from `.p01..p0N` parts, keeping peak disk well under 20 GiB.
//! 4. Post-join `sync_viewer_boot_copies`, 32-bit registry/COM/ARP/DirectPlay/DirectX apply,
//!    encrypted `patch.ver`, and verified `VerifyCache` seeding.

use super::cab_lzx::{CabExtractTarget, ExtractedFileStamp};
use super::direct_cli::{
    find_official_msis, validate_direct_install_spec, write_progress_step, DirectInstallSpec,
    DirectProgressWire,
};
use super::direct_pipelines::install_from_extracted_msis;
use super::direct_stream_sink::{install_streaming_from_fxpk, install_streaming_online};
use super::direct_reg::build_registration_plan_from_msis;
use super::fxpk_tar::{detect_fxpk_archive, OfficialManifest};
use super::http_fxpk_stream::fetch_online_fxpk_manifest;
use super::msi_cfb::ParsedMsiPackage;
use super::InstallerError;
use crate::config::Installation;
use crate::updater::manifest::{resolve_safe_path, PatchBlockAttr};
use crate::updater::scan_cache::{normalize_cache_key, system_time_to_pair, VerifyCache};
use crate::updater::{
    fetch_polp_manifest_for_install, sync_viewer_boot_copies, DirectManifestSnapshot,
};
use crate::util::reject_if_symlink;
use crystal_ipc::GraphicsWrapper;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(super) use super::direct_cli::try_run_direct_official_setup;
#[cfg(target_os = "windows")]
pub use super::direct_cli::run_apply_install_reg_cli_from_file;
pub use super::direct_cli::{repair_installation_registration, run_direct_install_cli_from_file};

/// Strictly confine an MSI relative file path under `root` (rejecting traversal, NUL, `:`, and
/// reserved `.tmp`/`.state` suffixes without performing 66k redundant `read_dir` probes).
fn confine_msi_rel_path(root: &Path, rel: &str) -> Result<PathBuf, InstallerError> {
    let (dir_segs, file_name) =
        crate::util::split_safe_rel_path(rel, false).map_err(InstallerError::Extract)?;
    let mut out = root.to_path_buf();
    for seg in dir_segs {
        out.push(seg);
    }
    out.push(file_name);
    Ok(out)
}

/// Pre-create every unique parent directory referenced by `targets` while verifying symlink
/// confinement on each component BEFORE spawning concurrent `POLP` downloads, preventing
/// case-sensitive Linux races between CAB extraction and `join_case_insensitive`.
pub(super) fn precreate_confined_target_dirs(
    root: &Path,
    targets: &HashMap<String, CabExtractTarget>,
) -> Result<(), InstallerError> {
    reject_if_symlink(root).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let mut unique_dirs: HashSet<PathBuf> = HashSet::new();
    for t in targets.values() {
        if let Some(parent) = t.dest_path.parent()
            && parent != root
        {
            unique_dirs.insert(parent.to_path_buf());
        }
    }
    let mut sorted: Vec<PathBuf> = unique_dirs.into_iter().collect();
    sorted.sort();
    for dir in sorted {
        crate::util::create_dirs_confined(root, &dir)
            .map_err(|e| InstallerError::Extract(e.to_string()))?;
    }
    Ok(())
}

/// Match MSI file entries against a live `POLP` `patch.cfg` snapshot:
/// - Up-to-date base files are extracted from the CAB and MD5-verified.
/// - Outdated base files are marked `skip = true` in the CAB target map and queued for `POLP`.
/// - Newly added non-`Option` files in `patch.cfg` are queued for `POLP`.
pub(crate) fn plan_msi_vs_polp(
    pkg: &ParsedMsiPackage,
    dest_dir: &Path,
    snap: Option<&DirectManifestSnapshot>,
) -> Result<(HashMap<String, CabExtractTarget>, Vec<usize>), InstallerError> {
    reject_if_symlink(dest_dir).map_err(|e| InstallerError::Extract(e.to_string()))?;
    let mut snap_by_key: HashMap<String, usize> = HashMap::new();
    if let Some(s) = snap {
        snap_by_key.reserve(s.manifest.len());
        for (idx, block) in s.manifest.iter().enumerate() {
            snap_by_key.insert(normalize_cache_key(&block.name), idx);
        }
    }

    let mut targets = HashMap::with_capacity(pkg.files.len());
    let mut polp_indices = Vec::new();
    let mut seen_snap = HashSet::new();

    for rec in &pkg.files {
        let dest_path = confine_msi_rel_path(dest_dir, &rec.rel_path)?;
        let cache_key = normalize_cache_key(&rec.rel_path);
        let mut skip = false;

        if let Some(s) = snap
            && let Some(&idx) = snap_by_key.get(&cache_key)
        {
            let first_seen = seen_snap.insert(idx);
            let latest = s.manifest[idx].latest();
            let md5_matches = rec.file_size == latest.sig.len
                && rec.md5.is_some_and(|m| {
                    i32::from_le_bytes([m[0], m[1], m[2], m[3]]) == latest.sig.md5_word
                });
            if !md5_matches {
                skip = true;
                if first_seen {
                    polp_indices.push(idx);
                }
            }
        }

        targets.insert(
            rec.cab_key.clone(),
            CabExtractTarget {
                dest_path,
                cache_key,
                skip,
                expected_md5: rec.md5,
            },
        );
    }

    if let Some(s) = snap {
        for (idx, block) in s.manifest.iter().enumerate() {
            if !seen_snap.contains(&idx) && block.attr != PatchBlockAttr::Option {
                polp_indices.push(idx);
            }
        }
    }

    Ok((targets, polp_indices))
}

pub(super) struct DirectExtractOutput {
    pub(super) pol_pkg: ParsedMsiPackage,
    pub(super) ffxi_pkg: ParsedMsiPackage,
    pub(super) dx_redist_dir: Option<PathBuf>,
    pub(super) stage_dir_cleanup: Option<PathBuf>,
    pub(super) pol_stamps: Vec<ExtractedFileStamp>,
    pub(super) ffxi_stamps: Vec<ExtractedFileStamp>,
    pub(super) pol_polp_applied_indices: Vec<usize>,
    pub(super) ffxi_polp_applied_indices: Vec<usize>,
    pub(super) pol_polp_ok: bool,
    pub(super) ffxi_polp_ok: bool,
    pub(super) polp_files_applied: usize,
}

pub(super) fn plan_win_dirs_for_spec(spec: &DirectInstallSpec) -> (String, String) {
    #[cfg(target_os = "windows")]
    {
        (
            spec.pol_dir.to_string_lossy().replace('/', "\\"),
            spec.ffxi_dir.to_string_lossy().replace('/', "\\"),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let pfx = spec.wine_prefix.as_deref().map(|p| p.to_string_lossy());
        (
            crate::runner::linux_path_to_wine(&spec.pol_dir.to_string_lossy(), pfx.as_deref()),
            crate::runner::linux_path_to_wine(&spec.ffxi_dir.to_string_lossy(), pfx.as_deref()),
        )
    }
}

pub(super) fn effective_dx_redist_dir(dx_dir: Option<PathBuf>) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        dx_dir.map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = dx_dir;
        None
    }
}

/// Run the entire direct install pipeline in-process (runs directly on Linux/Proton, or inside
/// the single elevated `Crystal-Launcher.exe --direct-install <spec.json>` helper on Windows).
pub fn execute_direct_install_in_process<F>(
    spec: &DirectInstallSpec,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<String, InstallerError>
where
    F: FnMut(u8, &str, &str, u64, u64) + Send,
{
    let emit = |cb: &mut F, pct: u8, step: &str, detail: &str, done: u64, total: u64| {
        cb(pct, step, detail, done, total);
        write_progress_step(
            spec.progress_file.as_deref(),
            pct,
            step,
            detail,
            done,
            total,
        );
    };

    validate_direct_install_spec(spec, false)?;

    fs::create_dir_all(&spec.pol_dir)?;
    fs::create_dir_all(&spec.ffxi_dir)?;

    let temp_install = Installation {
        id: "direct-install".into(),
        name: format!("Retail {}", spec.region.label()),
        region: spec.region,
        ffxi_dir: spec.ffxi_dir.to_string_lossy().into_owned(),
        pol_dir: spec.pol_dir.to_string_lossy().into_owned(),
        patch_locked: false,
        wrapper: GraphicsWrapper::DxvkD3d8,
        wine_prefix: spec
            .wine_prefix
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        proton_path: None,
    };

    // Detect any complete local installation source upfront so online manifest fetching only runs
    // when needed (and overlaps concurrently with live POLP manifest checks!).
    let local_msis = spec.setup_dir.as_deref().and_then(find_official_msis);
    let local_fxpk = if local_msis.is_none() {
        detect_fxpk_archive(&spec.installer_dir, spec.region).filter(|(manifest, parts)| {
            fxpk_parts_complete(manifest.as_ref(), parts)
        })
    } else {
        None
    };
    let need_online_stream = local_msis.is_none() && local_fxpk.is_none() && spec.stream_online;

    // Phase 1: Fetch live POLP manifests (and online FXPK manifest if streaming) in parallel!
    emit(
        &mut on_progress,
        4,
        "Checking latest Square Enix manifests…",
        "Comparing official installer baseline against live PlayOnline & FFXI servers",
        0,
        0,
    );
    let (pol_snap, ffxi_snap, online_manifest_res) = std::thread::scope(|s| {
        let h_pol = s.spawn(|| fetch_polp_manifest_for_install(&temp_install, true, cancel).ok());
        let h_ffxi = s.spawn(|| fetch_polp_manifest_for_install(&temp_install, false, cancel).ok());
        let h_manifest = need_online_stream
            .then(|| s.spawn(|| fetch_online_fxpk_manifest(spec.region)));
        (
            h_pol.join().ok().flatten(),
            h_ffxi.join().ok().flatten(),
            h_manifest.map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(InstallerError::Network(
                        "manifest fetch worker panicked".into(),
                    ))
                })
            }),
        )
    });
    if cancel.load(Ordering::Relaxed) {
        return Err(InstallerError::Cancelled);
    }

    // Phase 2: Stream/unpack MSIs & CABs in parallel while concurrently downloading live POLP diffs.
    let extracted = if let Some((pol_msi, ffxi_msi, dx_dir)) = local_msis {
        install_from_extracted_msis(
            spec,
            &pol_msi,
            &ffxi_msi,
            dx_dir,
            pol_snap.as_ref(),
            ffxi_snap.as_ref(),
            cancel,
            &mut on_progress,
        )?
    } else if let Some((manifest, fxpk_parts)) = local_fxpk {
        install_streaming_from_fxpk(
            spec,
            manifest.as_ref(),
            &fxpk_parts,
            pol_snap.as_ref(),
            ffxi_snap.as_ref(),
            cancel,
            &mut on_progress,
        )?
    } else if let Some(manifest_res) = online_manifest_res {
        let manifest = manifest_res?;
        install_streaming_online(
            spec,
            &manifest,
            pol_snap.as_ref(),
            ffxi_snap.as_ref(),
            cancel,
            &mut on_progress,
        )?
    } else {
        return Err(InstallerError::MissingSetupExe(
            spec.installer_dir.display().to_string(),
        ));
    };

    // Sync Viewer `patchfiles/` boot copies once BOTH CAB and POLP threads have finished.
    let _ = sync_viewer_boot_copies(&spec.pol_dir);

    // Phase 3: Apply 32-bit HKLM / COM / ProgId / TypeLib / ARP / DirectPlay / DX9 registration.
    emit(
        &mut on_progress,
        92,
        "Registering PlayOnline & FINAL FANTASY XI…",
        "Writing 32-bit registry, COM classes, TypeLibs, and verifying DirectPlay / DirectX",
        0,
        0,
    );

    let (pol_win_dir, ffxi_win_dir) = plan_win_dirs_for_spec(spec);
    #[cfg(target_os = "windows")]
    let grant_acl_dirs = {
        let mut acl = Vec::new();
        if let Some(parent) = spec.pol_dir.parent().and_then(|d| d.parent()) {
            let parent_str = parent.to_string_lossy().replace('/', "\\");
            if super::direct_reg::is_allowed_acl_dir(&parent_str) {
                acl.push(parent_str);
            }
        }
        acl
    };
    #[cfg(not(target_os = "windows"))]
    let grant_acl_dirs: Vec<String> = Vec::new();

    let dx_redist_dir = effective_dx_redist_dir(extracted.dx_redist_dir);

    let reg_plan = build_registration_plan_from_msis(
        spec.region,
        &extracted.pol_pkg,
        &extracted.ffxi_pkg,
        &pol_win_dir,
        &ffxi_win_dir,
        grant_acl_dirs,
        dx_redist_dir,
    );

    let reg_res: Result<(), InstallerError> = {
        #[cfg(target_os = "windows")]
        {
            super::direct_reg::apply_registration_plan_windows(&reg_plan)
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Some(ref prefix) = spec.wine_prefix {
                super::direct_reg::apply_registration_plan_linux(&reg_plan, prefix, None)
            } else {
                Ok(())
            }
        }
    };
    if let Some(ref stage_dir) = extracted.stage_dir_cleanup {
        let _ = fs::remove_dir_all(stage_dir);
    }
    reg_res?;

    // Phase 4: Write encrypted `patch.ver` (AFTER `Interface\1000` is registered!) + VerifyCache.
    let mut pol_cache = VerifyCache::default();
    for st in extracted.pol_stamps {
        pol_cache.insert_entry(st.cache_key, st.mtime, st.metrics);
    }
    let mut ffxi_cache = VerifyCache::default();
    for st in extracted.ffxi_stamps {
        ffxi_cache.insert_entry(st.cache_key, st.mtime, st.metrics);
    }

    let seed_verified_polp =
        |snap: &DirectManifestSnapshot, indices: &[usize], cache: &mut VerifyCache| {
            for &idx in indices {
                let Some(block) = snap.manifest.get(idx) else {
                    continue;
                };
                if let Ok(target) = resolve_safe_path(&snap.product.folder, &block.name)
                    && let Ok(meta) = fs::metadata(&target)
                    && let Ok(mt) = meta.modified()
                    && meta.len() == block.latest().sig.len
                {
                    cache.insert_entry(
                        normalize_cache_key(&block.name),
                        system_time_to_pair(mt),
                        block.latest().sig,
                    );
                }
            }
        };

    if extracted.pol_polp_ok
        && let Some(ref ps) = pol_snap
    {
        seed_verified_polp(ps, &extracted.pol_polp_applied_indices, &mut pol_cache);
        ps.product
            .write_patch_ver_with_interface_fallback(
                &ps.server_version,
                reg_plan.interface_value("1000"),
            )
            .map_err(|e| InstallerError::Setup(e.to_string()))?;
    }
    if extracted.ffxi_polp_ok
        && let Some(ref fs_snap) = ffxi_snap
    {
        seed_verified_polp(fs_snap, &extracted.ffxi_polp_applied_indices, &mut ffxi_cache);
        fs_snap
            .product
            .write_patch_ver_with_interface_fallback(
                &fs_snap.server_version,
                reg_plan.interface_value("0001"),
            )
            .map_err(|e| InstallerError::Setup(e.to_string()))?;
    }

    let summary = if extracted.pol_polp_ok
        && extracted.ffxi_polp_ok
        && let (Some(ps), Some(fs_snap)) = (&pol_snap, &ffxi_snap)
    {
        format!(
            "Installed & patched to POL {} · FFXI {} ({} live updates applied)",
            ps.server_version, fs_snap.server_version, extracted.polp_files_applied
        )
    } else {
        "Installed official PlayOnline & FINAL FANTASY XI — run Update to sync latest patch".into()
    };

    pol_cache.save_for_root(&spec.pol_dir);
    ffxi_cache.save_for_root(&spec.ffxi_dir);

    emit(&mut on_progress, 100, "Install complete", &summary, 0, 0);
    DirectProgressWire {
        percent: 100,
        step: "Install complete".into(),
        detail: summary.clone(),
        bytes_done: 0,
        bytes_total: 0,
        error: None,
        done: true,
    }
    .write_to(spec.progress_file.as_deref());
    Ok(summary)
}

pub(super) fn fxpk_parts_complete(manifest: Option<&OfficialManifest>, parts: &[PathBuf]) -> bool {
    if parts.is_empty() {
        return false;
    }
    if let Some(m) = manifest {
        if m.parts.len() != parts.len() {
            return false;
        }
        m.parts.iter().zip(parts.iter()).all(|(meta, path)| {
            fs::metadata(path).is_ok_and(|st| st.is_file() && st.len() == meta.size)
        })
    } else {
        parts.iter().all(|p| p.is_file())
    }
}
