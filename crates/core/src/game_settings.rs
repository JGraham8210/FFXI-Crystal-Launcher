//! Portable per-account FFXI graphics & sound/interface configuration snapshots.

use crate::config::{is_managed_ffxi_dword, MANAGED_FFXI_DWORD_DEFAULTS};
use crate::util::write_private_atomic;
use crystal_ipc::VirtualGameConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameSettingsBackup {
    #[serde(skip)]
    pub id: String,
    pub account_id: String,
    pub timestamp: String,
    pub dwords: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_dir: Option<String>,
}

impl GameSettingsBackup {
    pub fn from_config(account_id: &str, cfg: &VirtualGameConfig) -> Self {
        let now = chrono::Local::now();
        let dwords = cfg
            .dwords
            .iter()
            .filter(|(k, _)| is_managed_ffxi_dword(k))
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        Self {
            id: format!(
                "{}-{:08x}",
                now.format("%Y%m%d-%H%M%S"),
                rand::random::<u32>()
            ),
            account_id: account_id.to_string(),
            timestamp: now.format("%Y-%m-%d %H:%M").to_string(),
            dwords,
            screenshot_dir: cfg.screenshot_dir.clone(),
        }
    }

    pub fn restore_into(&self, cfg: &mut VirtualGameConfig) {
        for &(key, _) in MANAGED_FFXI_DWORD_DEFAULTS {
            cfg.dwords.remove(key);
        }
        for (k, &v) in &self.dwords {
            if is_managed_ffxi_dword(k) {
                cfg.dwords.insert(k.clone(), v);
            }
        }
        cfg.screenshot_dir.clone_from(&self.screenshot_dir);
    }
}

pub fn save_backup(data_dir: &Path, backup: &GameSettingsBackup) -> io::Result<()> {
    let dir = data_dir.join("game-settings-backups");
    let text = toml::to_string_pretty(backup)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_private_atomic(&dir.join(format!("{}.toml", backup.id)), text.as_bytes())
}

pub fn list_backups(data_dir: &Path) -> Vec<GameSettingsBackup> {
    let dir = data_dir.join("game-settings-backups");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut b) = toml::from_str::<GameSettingsBackup>(&raw)
        {
            b.id = stem.to_string();
            out.push(b);
        }
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_settings_snapshot_roundtrips_and_restores_cleanly() {
        let dir = std::env::temp_dir().join(format!("crystal-gs-{}", rand::random::<u64>()));
        let mut cfg = VirtualGameConfig::default();
        cfg.dwords.insert("0001".into(), 2560);
        cfg.dwords.insert("0002".into(), 1440);
        cfg.dwords.insert("0034".into(), 3);
        cfg.dwords.insert("0044".into(), 1);
        cfg.screenshot_dir = Some(r"C:\Shots".into());

        let snap = GameSettingsBackup::from_config("main", &cfg);
        save_backup(&dir, &snap).unwrap();
        let listed = list_backups(&dir);
        assert_eq!(listed.len(), 1);

        let mut target = VirtualGameConfig::default();
        target.dwords.insert("0001".into(), 1280);
        target.dwords.insert("0044".into(), 0);
        listed[0].restore_into(&mut target);
        assert_eq!(target.dwords.get("0001"), Some(&2560));
        assert_eq!(target.dwords.get("0002"), Some(&1440));
        assert_eq!(target.dwords.get("0044"), Some(&1));
        assert_eq!(target.screenshot_dir.as_deref(), Some(r"C:\Shots"));
        let _ = fs::remove_dir_all(&dir);
    }
}
