//! Ashita v4 native HTTPS update checker, Git blob SHA-1 verifier, and updater.

use super::{
    curl_https_get_with_headers, fetch_github_commit, find_case_insensitive_dir,
    find_case_insensitive_file, git_blob_sha1_file, read_ashita_stamp, write_ashita_stamp,
    AshitaStamp, AshitaUpdatePlan, ASHITA_COMMIT_API, ASHITA_TREE_API, MAX_MANIFEST_BYTES,
};
use crate::installer::{run_install_ashita_v4, InstallerError, ToolInstallProgress};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::sync::Arc;

pub fn check_ashita_updates(ashita_dir: &Path) -> Result<AshitaUpdatePlan, String> {
    let (remote_sha, _, remote_date, remote_subject) = fetch_github_commit(ASHITA_COMMIT_API)?;
    let dll_path = find_case_insensitive_file(ashita_dir, "Ashita.dll")
        .unwrap_or_else(|| ashita_dir.join("Ashita.dll"));
    let stamp = read_ashita_stamp(ashita_dir);

    if dll_path.is_file()
        && let Some(ref st) = stamp
        && st.commit_sha == remote_sha
    {
        return Ok(AshitaUpdatePlan {
            ashita_dir: ashita_dir.to_path_buf(),
            remote_sha,
            remote_date,
            remote_subject,
            changed_files: 0,
            needs_update: false,
        });
    }

    // Compare local Ashita.dll, Ashita-cli.exe, and installed stock plugins/*.dll against the
    // GitHub `main` tree Git blob SHA-1s so pre-existing installs get exact zero-false-positive checks.
    let mut changed_files = 0usize;
    let needs_update = if !dll_path.is_file() {
        changed_files = 1;
        true
    } else if stamp.is_some() {
        // Stamp exists with an older commit SHA -> update available!
        true
    } else {
        let tree_blobs = fetch_ashita_tree_blob_shas()?;
        let mut candidates: Vec<(String, PathBuf)> = vec![
            ("ashita.dll".into(), dll_path.clone()),
            (
                "ashita-cli.exe".into(),
                find_case_insensitive_file(ashita_dir, "Ashita-cli.exe")
                    .unwrap_or_else(|| ashita_dir.join("Ashita-cli.exe")),
            ),
        ];
        // Also check Ashita-owned core FFXI patch offset/pointer/DAT-map INIs.
        let cfg_dir = find_case_insensitive_dir(ashita_dir, "config")
            .unwrap_or_else(|| ashita_dir.join("config"));
        let ashita_cfg_dir = find_case_insensitive_dir(&cfg_dir, "ashita")
            .unwrap_or_else(|| cfg_dir.join("ashita"));
        for core_ini in ["ashita.datmap.ini", "ashita.offsets.ini", "ashita.pointers.ini"] {
            let rel = format!("config/ashita/{core_ini}");
            if tree_blobs.contains_key(&rel) {
                let local = find_case_insensitive_file(&ashita_cfg_dir, core_ini)
                    .unwrap_or_else(|| ashita_cfg_dir.join(core_ini));
                candidates.push((rel, local));
            }
        }
        for folder in ["plugins", "polplugins"] {
            let sub_dir = find_case_insensitive_dir(ashita_dir, folder)
                .unwrap_or_else(|| ashita_dir.join(folder));
            if let Ok(entries) = fs::read_dir(&sub_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let rel = format!(
                            "{folder}/{}",
                            entry.file_name().to_string_lossy().to_ascii_lowercase()
                        );
                        if tree_blobs.contains_key(&rel) {
                            candidates.push((rel, p));
                        }
                    }
                }
            }
        }
        let mut seen = HashSet::new();
        for (rel_low, local_path) in candidates {
            if !seen.insert(rel_low.clone()) {
                continue;
            }
            if let Some(remote_blob) = tree_blobs.get(&rel_low) {
                let local_blob = git_blob_sha1_file(&local_path).ok();
                if local_blob.as_deref() != Some(remote_blob.as_str()) {
                    changed_files += 1;
                }
            }
        }
        if changed_files == 0 {
            // Seed stamp cleanly so future startup checks only need 1 tiny commit API call.
            let dll_sha1 = git_blob_sha1_file(&dll_path).unwrap_or_default();
            let _ = write_ashita_stamp(
                ashita_dir,
                &AshitaStamp {
                    commit_sha: remote_sha.clone(),
                    commit_date: remote_date.clone(),
                    ashita_dll_sha1: dll_sha1,
                },
            );
        }
        changed_files > 0
    };

    Ok(AshitaUpdatePlan {
        ashita_dir: ashita_dir.to_path_buf(),
        remote_sha,
        remote_date,
        remote_subject,
        changed_files,
        needs_update,
    })
}

fn fetch_ashita_tree_blob_shas() -> Result<BTreeMap<String, String>, String> {
    let (_, body) = curl_https_get_with_headers(
        ASHITA_TREE_API,
        &["Accept: application/vnd.github+json"],
        MAX_MANIFEST_BYTES,
        false,
    )?;
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("Invalid GitHub tree JSON: {e}"))?;
    let mut map = BTreeMap::new();
    if let Some(arr) = v.get("tree").and_then(|t| t.as_array()) {
        for item in arr {
            if item.get("type").and_then(|t| t.as_str()) == Some("blob")
                && let (Some(path), Some(sha)) = (
                    item.get("path").and_then(|p| p.as_str()),
                    item.get("sha").and_then(|s| s.as_str()),
                )
            {
                map.insert(path.to_ascii_lowercase(), sha.to_string());
            }
        }
    }
    Ok(map)
}

/// Apply an Ashita v4 update non-destructively (preserving `config/`, `scripts/`, and custom addons)
/// and record the installed commit SHA stamp.
pub fn apply_ashita_updates(
    plan: &AshitaUpdatePlan,
    cancel: Arc<AtomicBool>,
    tx: Sender<ToolInstallProgress>,
) -> Result<PathBuf, InstallerError> {
    let dll = run_install_ashita_v4(&plan.ashita_dir, cancel, tx)?;
    let dll_sha1 = git_blob_sha1_file(&dll).unwrap_or_default();
    // `run_install_ashita_v4` already fetches and writes the live commit stamp before emitting
    // `rescan_tools: true`. Only fall back to `plan.remote_sha` if that live stamp is missing
    // or does not match the freshly installed `Ashita.dll`.
    let has_fresh_stamp = read_ashita_stamp(&plan.ashita_dir)
        .is_some_and(|st| !st.commit_sha.is_empty() && st.ashita_dll_sha1 == dll_sha1);
    if !has_fresh_stamp {
        let _ = write_ashita_stamp(
            &plan.ashita_dir,
            &AshitaStamp {
                commit_sha: plan.remote_sha.clone(),
                commit_date: plan.remote_date.clone(),
                ashita_dll_sha1: dll_sha1,
            },
        );
    }
    Ok(dll)
}

/// Record the current upstream Ashita v4 commit stamp right after a fresh Ashita v4 install.
pub fn stamp_ashita_after_install(ashita_dir: &Path) {
    if let Ok((sha, _, date, _)) = fetch_github_commit(ASHITA_COMMIT_API) {
        let dll_sha1 = find_case_insensitive_file(ashita_dir, "Ashita.dll")
            .and_then(|p| git_blob_sha1_file(&p).ok())
            .unwrap_or_default();
        let _ = write_ashita_stamp(
            ashita_dir,
            &AshitaStamp {
                commit_sha: sha,
                commit_date: date,
                ashita_dll_sha1: dll_sha1,
            },
        );
    }
}

pub(super) fn parse_iso_date_to_epoch(date: &str) -> Option<u64> {
    let naive = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    let dt = naive.and_hms_opt(0, 0, 0)?.and_utc();
    u64::try_from(dt.timestamp()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_updates::*;

    #[test]
    fn parses_windower_manifests_and_rejects_path_traversal_tokens() {
        let xml = r#"<update>
  <launcher><version>4.7.9.3</version></launcher>
  <hook><version>4.7.9.8</version></hook>
  <plugins>
    <plugin><name>LuaCore</name><version>2.6.9.11</version><required>true</required></plugin>
    <plugin><name>../Evil</name><version>9.9.9.9</version></plugin>
    <plugin><name>Timers</name><version>3.8.3.7</version></plugin>
  </plugins>
</update>"#;
        let parsed = parse_windower_manifest(xml).unwrap();
        assert_eq!(parsed.launcher_version, "4.7.9.3");
        assert_eq!(parsed.hook_version, "4.7.9.8");
        assert_eq!(parsed.plugins.len(), 2);
        assert_eq!(parsed.plugins[0].name, "LuaCore");
        assert!(parsed.plugins[0].required);
        assert_eq!(parsed.plugins[1].name, "Timers");
        assert!(!parsed.plugins[1].required);

        let res_xml = "<manifest><file>items</file><file>../evil</file><file>job_abilities</file></manifest>";
        let files = parse_windower_resources_manifest(res_xml);
        assert_eq!(files, vec!["items".to_string(), "job_abilities".to_string()]);
    }

    #[test]
    fn pe_version_and_git_blob_sha1_match_known_vectors() {
        // Synthetic MZ buffer containing VS_FIXEDFILEINFO for 4.7.9.8
        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[128..132].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
        pe[132..136].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        pe[136..140].copy_from_slice(&((4u32 << 16) | 7u32).to_le_bytes());
        pe[140..144].copy_from_slice(&((9u32 << 16) | 8u32).to_le_bytes());
        assert_eq!(parse_pe_file_version_bytes(&pe), Some((4, 7, 9, 8)));

        // Standard Git blob SHA-1 for "what is up, doc?" == bd9dbf5aae1a3862dd1526723246b20206e5fc37
        assert_eq!(
            git_blob_sha1_bytes(b"what is up, doc?"),
            "bd9dbf5aae1a3862dd1526723246b20206e5fc37"
        );
    }

    #[test]
    fn windower_addon_merge_updates_installed_addons_and_preserves_data_settings_and_custom_addons() {
        let root = std::env::temp_dir().join(format!(
            "crystal-windower-merge-{}",
            rand::random::<u64>()
        ));
        let src = root.join("src_addons");
        let dst = root.join("dst_addons");
        let _ = fs::remove_dir_all(&root);

        // Remote archive has libs, GearSwap (with stock data/settings), and UninstalledAddon
        fs::create_dir_all(src.join("libs")).unwrap();
        fs::write(src.join("libs/resources.lua"), "new-libs").unwrap();
        fs::create_dir_all(src.join("GearSwap/data")).unwrap();
        fs::write(src.join("GearSwap/GearSwap.lua"), "new-gearswap").unwrap();
        fs::write(src.join("GearSwap/settings.xml"), "stock-settings").unwrap();
        fs::write(src.join("GearSwap/data/example.lua"), "stock-data").unwrap();
        fs::create_dir_all(src.join("UninstalledAddon")).unwrap();
        fs::write(src.join("UninstalledAddon/UninstalledAddon.lua"), "unused").unwrap();

        // Local user install has GearSwap (with custom data + settings) and third-party xiris
        fs::create_dir_all(dst.join("GearSwap/data")).unwrap();
        fs::write(dst.join("GearSwap/GearSwap.lua"), "old-gearswap").unwrap();
        fs::write(dst.join("GearSwap/settings.xml"), "user-settings").unwrap();
        fs::write(dst.join("GearSwap/data/PLD.lua"), "user-pld-lua").unwrap();
        fs::create_dir_all(dst.join("xiris")).unwrap();
        fs::write(dst.join("xiris/xiris.lua"), "xiris-addon").unwrap();

        let synced = merge_windower_addons_preserving_user_data(&src, &dst).unwrap();
        assert_eq!(synced, 1);
        assert_eq!(
            fs::read_to_string(dst.join("libs/resources.lua")).unwrap(),
            "new-libs"
        );
        assert_eq!(
            fs::read_to_string(dst.join("GearSwap/GearSwap.lua")).unwrap(),
            "new-gearswap"
        );
        assert_eq!(
            fs::read_to_string(dst.join("GearSwap/settings.xml")).unwrap(),
            "user-settings"
        );
        assert_eq!(
            fs::read_to_string(dst.join("GearSwap/data/PLD.lua")).unwrap(),
            "user-pld-lua"
        );
        assert_eq!(
            fs::read_to_string(dst.join("xiris/xiris.lua")).unwrap(),
            "xiris-addon"
        );
        assert!(!dst.join("UninstalledAddon").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
