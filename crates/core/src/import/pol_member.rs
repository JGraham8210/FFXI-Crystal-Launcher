//! Read-only PlayOnline Viewer member file discovery (`usr/all/login_w.bin` + `noramim.bin`)
//! and binary/crypto parser (`app.dll`-verified).

use super::{slugify, ImportBundle, ImportError, ImportedAccount};
use crate::config::{AccountProfile, Installation};
use crate::util::{join_case_insensitive, zeroize_bytes, zeroize_string};
use crate::vault::AccountCredentials;
use crystal_ipc::{EcoMode, HookLayer, Region, ServerTarget, VirtualGameConfig};
use std::path::{Path, PathBuf};

pub(super) const HEADER: usize = 0x74;
pub(super) const RECORD: usize = 0x5370;
pub(super) const CHECKSUM: usize = 0x52F4;
pub(super) const PASSWORD_SUM: usize = 0x52F8;
pub(super) const MAGIC: &[u8] = b"PlayOnline Login Setting File Ver 1.2\0";
const MAX_RECORDS: usize = 21;
pub(super) const KEY_SEED: u32 = 0xEF81_ED75;
pub(super) const KEY_ALPHABET: &[u8; 32] = b"aiueohklmnpwAIUEOHKLMNPW01234567";
pub(super) const KEY_PATH_BYTES: usize = 0x744;

pub(super) struct ParsedMember {
    pub(super) label: String,
    pub(super) pol_id: String,
    pub(super) se_id: String,
    pub(super) pol_password: String,
}

impl Drop for ParsedMember {
    fn drop(&mut self) {
        zeroize_string(&mut self.label);
        zeroize_string(&mut self.pol_id);
        zeroize_string(&mut self.se_id);
        zeroize_string(&mut self.pol_password);
    }
}

fn infer_pol_viewer_region(pol_dir: &Path, default_region: Region) -> Region {
    if default_region == Region::Jp {
        return Region::Jp;
    }
    let com = join_case_insensitive(
        &join_case_insensitive(pol_dir, std::ffi::OsStr::new("viewer")),
        std::ffi::OsStr::new("com"),
    );
    if join_case_insensitive(&com, std::ffi::OsStr::new("polcoreEU.dll")).is_file()
        || join_case_insensitive(pol_dir, std::ffi::OsStr::new("EU")).is_dir()
    {
        Region::Eu
    } else {
        default_region
    }
}

fn resolve_login_w_under_pol_dir(pol_dir: &Path) -> PathBuf {
    let usr = join_case_insensitive(pol_dir, std::ffi::OsStr::new("usr"));
    let all = join_case_insensitive(&usr, std::ffi::OsStr::new("all"));
    join_case_insensitive(&all, std::ffi::OsStr::new("login_w.bin"))
}

fn virtualstore_mirror(local_appdata: &Path, pol_dir: &Path) -> Option<PathBuf> {
    let mut comps = pol_dir.components();
    while let Some(c) = comps.next() {
        if let std::path::Component::Normal(name) = c
            && let Some(s) = name.to_str()
            && (s.eq_ignore_ascii_case("Program Files (x86)")
                || s.eq_ignore_ascii_case("Program Files"))
        {
            let mut mirrored = local_appdata.join("VirtualStore").join(name);
            for rest in comps {
                mirrored.push(rest);
            }
            return Some(mirrored);
        }
    }
    None
}

pub(super) fn collect_pol_member_candidates_from_roots(
    configured: &[(Region, PathBuf)],
    hklm_pol_dirs: &[(Region, PathBuf)],
    local_appdata: Option<&Path>,
    program_files_dirs: &[PathBuf],
) -> Vec<(Region, PathBuf)> {
    let mut found: Vec<(Region, PathBuf)> = Vec::new();
    let mut push_login_w = |inferred: Region, pol_dir: &Path| {
        let candidate = resolve_login_w_under_pol_dir(pol_dir);
        if candidate.is_file() && !found.iter().any(|(_, p)| p == &candidate) {
            found.push((inferred, candidate));
        }
    };
    let mut push_pol_root_prefer_vs = |region: Region, pol_dir: &Path| {
        let inferred = infer_pol_viewer_region(pol_dir, region);
        // Check the UAC VirtualStore mirror of any Program Files install first so a user-written
        // non-elevated `login_w.bin` wins over an empty install-time stub under Program Files.
        if let Some(vs_pol) = local_appdata.and_then(|la| virtualstore_mirror(la, pol_dir)) {
            push_login_w(inferred, &vs_pol);
        }
        push_login_w(inferred, pol_dir);
    };

    for (region, pol_dir) in configured.iter().chain(hklm_pol_dirs.iter()) {
        push_pol_root_prefer_vs(*region, pol_dir);
    }
    let default_roots = [("SquareEnix", Region::Us), ("SQUARE", Region::Jp)];
    if let Some(local) = local_appdata {
        let vs = local.join("VirtualStore");
        for pf_sub in ["Program Files (x86)", "Program Files"] {
            for (publisher, def_reg) in default_roots {
                let pol = vs.join(pf_sub).join("PlayOnline").join(publisher).join("PlayOnlineViewer");
                let real_pol = program_files_dirs
                    .iter()
                    .find(|d| {
                        d.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.eq_ignore_ascii_case(pf_sub))
                    })
                    .map(|base| base.join("PlayOnline").join(publisher).join("PlayOnlineViewer"));
                let reg = real_pol
                    .as_deref()
                    .map(|rp| infer_pol_viewer_region(rp, def_reg))
                    .unwrap_or_else(|| infer_pol_viewer_region(&pol, def_reg));
                push_login_w(reg, &pol);
            }
        }
    }
    for base in program_files_dirs {
        for (publisher, def_reg) in default_roots {
            let pol = base.join("PlayOnline").join(publisher).join("PlayOnlineViewer");
            push_login_w(infer_pol_viewer_region(&pol, def_reg), &pol);
        }
    }
    found
}

#[cfg(windows)]
fn read_hklm_pol_install_dirs() -> Vec<(Region, PathBuf)> {
    let mut out = Vec::new();
    for (region, subkey) in [
        (Region::Us, r"SOFTWARE\PlayOnlineUS\InstallFolder"),
        (Region::Eu, r"SOFTWARE\PlayOnlineEU\InstallFolder"),
        (Region::Jp, r"SOFTWARE\PlayOnline\InstallFolder"),
    ] {
        if let Some(val) = crate::winreg::read_hklm_string_trimmed(subkey, "1000", true) {
            out.push((region, PathBuf::from(val)));
        }
    }
    out
}

/// Discover native PlayOnline Viewer member files (`usr/all/login_w.bin`) across configured
/// installations, HKLM `InstallFolder\1000`, UAC `VirtualStore`, and US/EU/JP PlayOnline roots.
pub fn discover_playonline_member_files(installations: &[Installation]) -> Vec<(Region, PathBuf)> {
    let configured: Vec<(Region, PathBuf)> = installations
        .iter()
        .filter(|i| !i.pol_dir.trim().is_empty())
        .map(|i| (i.region, PathBuf::from(i.pol_dir.trim())))
        .collect();

    #[cfg(windows)]
    {
        let hklm = read_hklm_pol_install_dirs();
        let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let mut pf_dirs = Vec::new();
        for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(env_var) {
                let p = PathBuf::from(base);
                if !pf_dirs.contains(&p) {
                    pf_dirs.push(p);
                }
            }
        }
        collect_pol_member_candidates_from_roots(
            &configured,
            &hklm,
            local_appdata.as_deref(),
            &pf_dirs,
        )
    }
    #[cfg(not(windows))]
    {
        collect_pol_member_candidates_from_roots(&configured, &[], None, &[])
    }
}

fn split_virtualstore_program_files(dir: &Path) -> Option<(Option<PathBuf>, String, PathBuf)> {
    let mut comps = dir.components();
    let mut before_vs = PathBuf::new();
    let mut drive_c_root: Option<PathBuf> = None;
    let mut saw_vs = false;
    for c in comps.by_ref() {
        match c {
            std::path::Component::Normal(name)
                if name
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("VirtualStore")) =>
            {
                saw_vs = true;
                break;
            }
            other => {
                before_vs.push(other.as_os_str());
                if let std::path::Component::Normal(name) = other
                    && name
                        .to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("drive_c"))
                {
                    drive_c_root = Some(before_vs.clone());
                }
            }
        }
    }
    if !saw_vs {
        return None;
    }
    let pf_name = match comps.next()? {
        std::path::Component::Normal(name) => {
            let s = name.to_str()?;
            if s.eq_ignore_ascii_case("Program Files (x86)")
                || s.eq_ignore_ascii_case("Program Files")
            {
                s.to_string()
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mut rel = PathBuf::new();
    for rest in comps {
        if let std::path::Component::Normal(n) = rest {
            rel.push(n);
        } else {
            return None;
        }
    }
    Some((drive_c_root, pf_name, rel))
}

fn join_rel_ci(base: &Path, rel: &Path) -> PathBuf {
    let mut cur = base.to_path_buf();
    for c in rel.components() {
        if let std::path::Component::Normal(n) = c {
            cur = join_case_insensitive(&cur, n);
        }
    }
    cur
}

/// Resolve `noramim.bin` beside `login_w.bin`, falling back to the mirrored real
/// `Program Files (x86)` / `Program Files` directory when `login_w.bin` lives under
/// Windows UAC `VirtualStore` (which only virtualizes modified files, leaving read-only
/// `noramim.bin` in the real Program Files folder).
pub(super) fn resolve_noramim_path_with_roots(
    parent_dir: &Path,
    program_files_dirs: &[PathBuf],
    system_drive: Option<&Path>,
) -> Option<PathBuf> {
    let direct = join_case_insensitive(parent_dir, std::ffi::OsStr::new("noramim.bin"));
    if direct.is_file() {
        return Some(direct);
    }
    let (drive_c_root, pf_name, rel) = split_virtualstore_program_files(parent_dir)?;
    let mut candidate_pf_roots: Vec<PathBuf> = Vec::new();
    for pf_dir in program_files_dirs {
        if pf_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(&pf_name))
            && !candidate_pf_roots.contains(pf_dir)
        {
            candidate_pf_roots.push(pf_dir.clone());
        }
    }
    if let Some(drive_c) = drive_c_root {
        let p = join_case_insensitive(&drive_c, std::ffi::OsStr::new(&pf_name));
        if !candidate_pf_roots.contains(&p) {
            candidate_pf_roots.push(p);
        }
    }
    if let Some(sys_drive) = system_drive {
        let p = join_case_insensitive(sys_drive, std::ffi::OsStr::new(&pf_name));
        if !candidate_pf_roots.contains(&p) {
            candidate_pf_roots.push(p);
        }
    }
    let mut comps = parent_dir.components();
    if let (Some(std::path::Component::Prefix(pfx)), Some(std::path::Component::RootDir)) =
        (comps.next(), comps.next())
    {
        let mut drive_root = PathBuf::from(pfx.as_os_str());
        drive_root.push(std::path::MAIN_SEPARATOR_STR);
        let p = join_case_insensitive(&drive_root, std::ffi::OsStr::new(&pf_name));
        if !candidate_pf_roots.contains(&p) {
            candidate_pf_roots.push(p);
        }
    }
    for pf_root in candidate_pf_roots {
        let real_dir = join_rel_ci(&pf_root, &rel);
        let mirrored = join_case_insensitive(&real_dir, std::ffi::OsStr::new("noramim.bin"));
        if mirrored.is_file() {
            return Some(mirrored);
        }
    }
    None
}

#[cfg(windows)]
fn windows_system_drive_root() -> Option<PathBuf> {
    let raw = std::env::var("SystemDrive").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with(['\\', '/']) {
        Some(PathBuf::from(trimmed))
    } else {
        Some(PathBuf::from(format!(r"{trimmed}\")))
    }
}

fn resolve_noramim_path(parent_dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut pf_dirs = Vec::new();
        for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(env_var) {
                let p = PathBuf::from(base);
                if !pf_dirs.contains(&p) {
                    pf_dirs.push(p);
                }
            }
        }
        let sys_drive = windows_system_drive_root();
        resolve_noramim_path_with_roots(parent_dir, &pf_dirs, sys_drive.as_deref())
    }
    #[cfg(not(windows))]
    {
        resolve_noramim_path_with_roots(parent_dir, &[], None)
    }
}

/// Read-only native PlayOnline Viewer member importer (`login_w.bin` + optional `noramim.bin`).
///
/// Format & crypto verified against PlayOnline Viewer `app.dll`:
/// - Magic `"PlayOnline Login Setting File Ver 1.2\0"`, header `0x74`, record `0x5370`, checksums `0x52F4`/`0x52F8`.
/// - `SPS000` password key envelope (`KEY_SEED = 0xEF81_ED75`) read from Windows HKLM (`WOW6432Node`)
///   or Wine prefix `system.reg` on Linux.
/// - Deleted records on the free list are strictly excluded and never imported.
pub fn import_from_playonline(
    login_w_path: &Path,
    region: Region,
    install_id: Option<&str>,
) -> Result<ImportBundle, ImportError> {
    const MAX_LOGIN_FILE: u64 = 1024 * 1024;
    let meta = std::fs::symlink_metadata(login_w_path)?;
    if !meta.is_file() || meta.len() > MAX_LOGIN_FILE {
        return Err(ImportError::Format(
            "PlayOnline login_w.bin is missing or invalid".into(),
        ));
    }
    let mut data = std::fs::read(login_w_path)?;
    let parent_dir = login_w_path.parent().unwrap_or_else(|| Path::new("."));
    let mut noramim = if let Some(key_path) = resolve_noramim_path(parent_dir) {
        let km = std::fs::symlink_metadata(&key_path)?;
        if !km.is_file() || km.len() != 512 {
            zeroize_bytes(&mut data);
            return Err(ImportError::Format("noramim.bin has unexpected size".into()));
        }
        Some(std::fs::read(&key_path)?)
    } else {
        None
    };

    let mut pw_keys = resolve_password_keys(login_w_path, region);
    let parsed_res = parse_login_w(&data, noramim.as_deref(), &pw_keys);
    zeroize_bytes(&mut data);
    if let Some(ref mut n) = noramim {
        zeroize_bytes(n);
    }
    for k in &mut pw_keys {
        zeroize_bytes(k);
    }
    let parsed = parsed_res?;
    let target_install_id = install_id
        .map(str::to_string)
        .unwrap_or_else(|| match region {
            Region::Us => "retail-us".into(),
            Region::Eu => "retail-eu".into(),
            Region::Jp => "retail-jp".into(),
        });

    let mut accounts = Vec::with_capacity(parsed.len());
    for (idx, mut member) in parsed.into_iter().enumerate() {
        let pol_id = std::mem::take(&mut member.pol_id);
        let profile = AccountProfile {
            id: format!("pol-{}", slugify(&pol_id, idx)),
            name: std::mem::take(&mut member.label),
            pol_id,
            install_id: target_install_id.clone(),
            target: ServerTarget::Retail { region },
            hook: HookLayer::Vanilla,
            eco: EcoMode::Full,
            checked: idx == 0,
            auto_login_slot: Some(1),
            pre_sign_in: None,
            prevent_idle_priority: true,
            block_unfocused_pad: true,
            playtime_secs: 0,
            sessions_count: 0,
            last_played: None,
            mute_in_background: false,
            virtual_config: VirtualGameConfig::default(),
            windower_profile: None,
            windower_path: None,
            ashita_ini: None,
            portrait: None,
            asset_pool: None,
        };
        let credentials = AccountCredentials {
            se_id: std::mem::take(&mut member.se_id),
            se_password: String::new(), // PlayOnline never stores Square Enix passwords on disk
            pol_password: std::mem::take(&mut member.pol_password),
            lsb_username: String::new(),
            lsb_password: String::new(),
            totp_secret: None,
        };
        accounts.push(ImportedAccount {
            profile,
            credentials,
        });
    }

    Ok(ImportBundle {
        source_name: "PlayOnline Viewer",
        accounts,
        ..Default::default()
    })
}

fn fmt_err(msg: &str) -> ImportError {
    ImportError::Format(msg.into())
}

pub(super) fn word(bytes: &[u8], offset: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(b)
}

pub(super) fn set_word(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(super) fn byte_sum(bytes: &[u8]) -> u32 {
    bytes.iter().map(|&b| u32::from(b)).sum()
}

pub(super) fn parse_login_w(
    data: &[u8],
    noramim: Option<&[u8]>,
    password_keys: &[[u8; 8]],
) -> Result<Vec<ParsedMember>, ImportError> {
    if data.len() < HEADER
        || !data.starts_with(MAGIC)
        || word(data, 0x40) as usize != HEADER
        || word(data, 0x44) as usize != RECORD
        || word(data, 0x48) != !word(data, 0x4C)
    {
        return Err(fmt_err("PlayOnline member file is damaged or unsupported"));
    }
    let capacity = word(data, 0x60) as usize;
    let count = word(data, 0x50) as usize;
    if capacity > MAX_RECORDS || count > capacity || data.len() != HEADER + capacity * RECORD {
        return Err(fmt_err("PlayOnline member file header counts are invalid"));
    }

    let mut prepared_key = noramim.map(prepare_key).transpose()?;
    let mut records: Vec<Vec<u8>> = Vec::with_capacity(capacity);
    let mut restored_sum = byte_sum(&data[..HEADER]);
    for chunk in data[HEADER..].as_chunks::<RECORD>().0 {
        let mut rec = chunk.to_vec();
        match &prepared_key {
            Some(k) => decode_record(&mut rec, k),
            None => decode_legacy_record(&mut rec),
        }
        let sum = byte_sum(&rec);
        if sum.wrapping_sub(byte_sum(&rec[CHECKSUM..CHECKSUM + 4])) != word(&rec, CHECKSUM) {
            zeroize_bytes(&mut rec);
            if let Some(ref mut k) = prepared_key {
                zeroize_bytes(k);
            }
            return Err(fmt_err(
                "Could not decode PlayOnline member file (ensure noramim.bin is beside login_w.bin)",
            ));
        }
        let pw_sum = word(&rec, PASSWORD_SUM);
        if pw_sum > 16 * 255 {
            zeroize_bytes(&mut rec);
            return Err(fmt_err("Invalid PlayOnline password checksum"));
        }
        restored_sum = restored_sum
            .wrapping_add(sum)
            .wrapping_sub(byte_sum(&rec[0x10..0x20]))
            .wrapping_add(pw_sum);
        records.push(rec);
    }
    if let Some(ref mut k) = prepared_key {
        zeroize_bytes(k);
    }
    if restored_sum != word(data, 0x48) {
        for r in &mut records {
            zeroize_bytes(r);
        }
        return Err(fmt_err("PlayOnline member file global checksum mismatch"));
    }

    // Validate active doubly-linked chain + disjoint free list so deleted slots are never read.
    let mut chain = Vec::with_capacity(count);
    let mut visited = vec![false; capacity];
    let mut current = word(data, 0x54) as i32;
    let mut previous = -1i32;
    for _ in 0..count {
        if current < 0 || current as usize >= capacity || visited[current as usize] {
            return Err(fmt_err("Invalid active PlayOnline member list"));
        }
        let idx = current as usize;
        if word(&records[idx], 0) as i32 != previous {
            return Err(fmt_err("Broken active PlayOnline member link"));
        }
        visited[idx] = true;
        chain.push(idx);
        previous = current;
        current = word(&records[idx], 4) as i32;
    }
    if current != -1 || word(data, 0x58) as i32 != previous {
        return Err(fmt_err("Active PlayOnline member chain tail mismatch"));
    }
    current = word(data, 0x5C) as i32;
    while current != -1 {
        if current < 0 || current as usize >= capacity || visited[current as usize] {
            return Err(fmt_err("Corrupt PlayOnline free list"));
        }
        visited[current as usize] = true;
        current = word(&records[current as usize], 4) as i32;
    }
    if visited.iter().any(|&v| !v) {
        return Err(fmt_err("Unreferenced PlayOnline member slot"));
    }

    let mut out = Vec::new();
    for (position, idx) in chain.into_iter().enumerate() {
        let rec = &records[idx];
        let id_bytes = decode_field(&rec[8..16]);
        // Position 0 is the built-in Guest slot (leading NUL).
        if id_bytes.first() == Some(&0) {
            continue;
        }
        if position == 0 || !id_bytes.iter().all(u8::is_ascii_alphanumeric) {
            return Err(fmt_err("Invalid PlayOnline ID in member record"));
        }
        let pol_id =
            String::from_utf8(id_bytes).map_err(|_| fmt_err("Non-UTF8 PlayOnline ID"))?;
        let label_raw = nul_field(&rec[0x38..0x4D], rec[0x4D] as usize)?;
        let label = decode_display_name(&label_raw, &pol_id);
        let se_id = if rec[0x536A] != 0 && rec[0x5369] != 0 {
            let se_raw = nul_field(&rec[0x5358..0x5369], rec[0x5369] as usize)?;
            if se_raw.is_ascii()
                && !se_raw.iter().any(u8::is_ascii_control)
                && se_raw.len() <= 16
            {
                String::from_utf8(se_raw).unwrap_or_default()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let pol_password = recover_password(rec, password_keys).unwrap_or_default();
        out.push(ParsedMember {
            label,
            pol_id,
            se_id,
            pol_password,
        });
    }
    for r in &mut records {
        zeroize_bytes(r);
    }
    Ok(out)
}

pub(super) fn prepare_key(raw: &[u8]) -> Result<[u8; 512], ImportError> {
    let mut key: [u8; 512] = raw
        .try_into()
        .map_err(|_| fmt_err("noramim.bin must be 512 bytes"))?;
    for i in 0..256 {
        key[i] ^= [0xCD, 0xCE, 0xD1, 0xC0][i % 4];
        key[i + 256] ^= [0xCC, 0xC8, 0xCC, 0xC8][i % 4];
    }
    let mut seen = [false; 256];
    for &b in &key[256..] {
        if seen[b as usize] {
            zeroize_bytes(&mut key);
            return Err(fmt_err("noramim.bin substitution table is invalid"));
        }
        seen[b as usize] = true;
    }
    Ok(key)
}

fn decode_record(record: &mut [u8], key: &[u8; 512]) {
    let mut block = [0u8; 256];
    for _ in 0..3 {
        let mut feedback = [0u8; 256];
        feedback.copy_from_slice(&key[..256]);
        for (i, byte) in record.iter_mut().enumerate() {
            let enc = *byte;
            *byte ^= feedback[i & 255];
            feedback[(i + 1) & 255] ^= enc;
        }
        for first in [128usize, record.len() % 256, 0] {
            for start in (first..record.len().saturating_sub(255)).step_by(256) {
                block.copy_from_slice(&record[start..start + 256]);
                for i in 0..256 {
                    record[start + i] = block[key[256 + i] as usize];
                }
            }
        }
        zeroize_bytes(&mut feedback);
    }
    zeroize_bytes(&mut block);
}

fn decode_legacy_record(record: &mut [u8]) {
    const KEY: [u8; 8] = 0x8324_A3D9_4FF1_377Bu64.to_le_bytes();
    unmask(record, &KEY);
}

fn unmask(bytes: &mut [u8], key: &[u8; 8]) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = byte.wrapping_sub(key[i % 8] ^ i as u8) ^ key[i % 8];
    }
}

fn decode_field(encoded: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; encoded.len()];
    for (i, &byte) in encoded.iter().enumerate() {
        out[encoded.len() - 1 - i] =
            byte.rotate_right((i % 8) as u32) ^ if i % 2 == 1 { 0xFF } else { 0 };
    }
    out
}

fn nul_field(block: &[u8], len: usize) -> Result<Vec<u8>, ImportError> {
    if len == 0 || len > block.len() {
        return Err(fmt_err("Invalid PlayOnline string length"));
    }
    let mut bytes = decode_field(&block[..len]);
    if bytes.last() != Some(&0) || bytes[..len - 1].contains(&0) {
        zeroize_bytes(&mut bytes);
        return Err(fmt_err("Invalid NUL-terminated PlayOnline string"));
    }
    bytes.pop();
    Ok(bytes)
}

fn decode_display_name(bytes: &[u8], fallback_pol_id: &str) -> String {
    if bytes.is_ascii() && !bytes.iter().any(u8::is_ascii_control) {
        let s = String::from_utf8_lossy(bytes).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                flags: u32,
                multi_byte_str: *const u8,
                multi_byte_len: i32,
                wide_char_str: *mut u16,
                wide_char_len: i32,
            ) -> i32;
        }
        let mut wide = [0u16; 64];
        let written = unsafe {
            MultiByteToWideChar(
                932,
                0x0000_0008, // MB_ERR_INVALID_CHARS
                bytes.as_ptr(),
                bytes.len() as i32,
                wide.as_mut_ptr(),
                wide.len() as i32,
            )
        };
        if written > 0
            && let Ok(s) = String::from_utf16(&wide[..written as usize])
            && !s.chars().any(char::is_control)
            && !s.trim().is_empty()
        {
            return s.trim().to_string();
        }
    }
    format!("PlayOnline {fallback_pol_id}")
}

fn recover_password(record: &[u8], keys: &[[u8; 8]]) -> Option<String> {
    let len = record[0x20] as usize;
    if word(record, 0x24) != 1 || !(2..=16).contains(&len) {
        return None;
    }
    let mut recovered: Option<String> = None;
    for (index, key) in keys.iter().enumerate() {
        if keys[..index].contains(key) {
            continue;
        }
        let mut field: [u8; 16] = record[0x10..0x20].try_into().ok()?;
        unmask(&mut field, key);
        let sum_ok = byte_sum(&field) == word(record, PASSWORD_SUM);
        if !sum_ok {
            zeroize_bytes(&mut field);
            continue;
        }
        let Ok(mut plain) = nul_field(&field, len) else {
            zeroize_bytes(&mut field);
            continue;
        };
        zeroize_bytes(&mut field);
        if !plain.iter().all(|b| (32..=126).contains(b)) {
            zeroize_bytes(&mut plain);
            continue;
        }
        if recovered.is_some() {
            zeroize_bytes(&mut plain);
            return None;
        }
        recovered = String::from_utf8(plain).ok();
    }
    recovered
}

pub(super) fn rotate_path_words(bytes: &mut [u8]) {
    let first = word(bytes, 0);
    for i in 0..256 {
        let next = if i == 255 {
            first
        } else {
            word(bytes, (i + 1) * 4)
        };
        let val = (word(bytes, i * 4) << 1) | (next >> 31);
        set_word(bytes, i * 4, val);
    }
}

/// Decode `SPS000` registry binary envelope (`app.dll` `0x101B0037`) into the local key-file path.
pub(super) fn decode_sps000_key_path(raw: &[u8]) -> Option<String> {
    if raw.len() != KEY_PATH_BYTES {
        return None;
    }
    let mut decoded = raw.to_vec();
    let (mut seed, mut feedback) = (KEY_SEED, KEY_SEED);
    for offset in (0..KEY_PATH_BYTES).step_by(4) {
        let enc = word(&decoded, offset);
        set_word(&mut decoded, offset, enc ^ feedback);
        feedback ^= enc.wrapping_add(seed);
        seed = seed.rotate_right(1);
    }
    let mut perm = [0usize; 512];
    let mut seen = [false; 512];
    for (i, slot) in perm.iter_mut().enumerate() {
        let bit = i * 9;
        let off = 0x104 + bit / 8;
        let pair = u16::from_be_bytes([decoded[off], decoded[off + 1]]);
        let index = ((pair >> (7 - bit % 8)) & 511) as usize;
        if seen[index] {
            zeroize_bytes(&mut decoded);
            return None;
        }
        seen[index] = true;
        *slot = index;
    }
    let mut payload = decoded[0x344..].to_vec();
    let orig = payload.clone();
    for (i, &index) in perm.iter().enumerate() {
        payload[i * 2..i * 2 + 2].copy_from_slice(&orig[index * 2..index * 2 + 2]);
    }
    rotate_path_words(&mut payload);
    for half in 0..2 {
        let half_orig = payload[half * 512..(half + 1) * 512].to_vec();
        for (i, &index) in perm.iter().enumerate() {
            payload[half * 512 + i] = half_orig[index];
        }
    }
    rotate_path_words(&mut payload);
    let mut fb = [0u32; 64];
    for (i, slot) in fb.iter_mut().enumerate() {
        *slot = word(&decoded, 4 + i * 4);
    }
    let mut checksum = KEY_SEED;
    for i in 0..256 {
        let enc = word(&payload, i * 4);
        let val = enc ^ fb[i % 64];
        fb[(i + 1) % 64] ^= enc;
        let val = ((val >> 4) & 0x00F0_00F0) | ((val & 0x00F0_00F0) << 4) | (val & 0xF00F_F00F);
        set_word(&mut payload, i * 4, val);
        checksum = checksum.wrapping_add(val);
    }
    let expected_sum = word(&decoded, 0);
    zeroize_bytes(&mut decoded);
    if checksum != expected_sum {
        zeroize_bytes(&mut payload);
        return None;
    }
    let wide: Vec<u16> = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    zeroize_bytes(&mut payload);
    let end = wide.iter().position(|&u| u == 0)?;
    let path = String::from_utf16(&wide[..end]).ok()?;
    let b = path.as_bytes();
    if b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || !matches!(b[2], b'\\' | b'/')
        || path.chars().any(char::is_control)
    {
        return None;
    }
    Some(path)
}

/// Decode the 26-byte base32+CRLF password key file bound to `path` (`app.dll` `0x101B02DF`).
pub(super) fn decode_password_key_file(raw: &[u8], path: &str) -> Option<[u8; 8]> {
    if raw.len() != 26 || &raw[24..] != b"\r\n" {
        return None;
    }
    let mut decoded = [0u8; 15];
    for (group, input) in raw[..24].as_chunks::<8>().0.iter().enumerate() {
        let mut bits = 0u64;
        for byte in input {
            bits = (bits << 5) | KEY_ALPHABET.iter().position(|v| v == byte)? as u64;
        }
        decoded[group * 5..group * 5 + 5].copy_from_slice(&bits.to_be_bytes()[3..]);
    }
    if u16::from_le_bytes([decoded[2], decoded[3]]) != 8 {
        return None;
    }
    let initial = path.encode_utf16().fold(KEY_SEED, |sum, unit| {
        sum.rotate_left(1).wrapping_add(u32::from(unit))
    });
    let mut seed = initial;
    let mut key = [0u8; 8];
    for i in 0..8 {
        key[i] = decoded[i + 4] ^ seed as u8;
        seed = seed.rotate_left(1).wrapping_add(8);
    }
    let checksum = initial.wrapping_add(byte_sum(&key)) as u16;
    if checksum != u16::from_le_bytes([decoded[0], decoded[1]]) {
        zeroize_bytes(&mut key);
        return None;
    }
    for i in 12..15 {
        if decoded[i] != decoded[i - 1] ^ seed as u8 {
            zeroize_bytes(&mut key);
            return None;
        }
        seed = seed.rotate_left(1).wrapping_add(8);
    }
    Some(key)
}

pub(super) fn resolve_password_keys(login_w_path: &Path, region: Region) -> Vec<[u8; 8]> {
    #[cfg(windows)]
    {
        let _ = login_w_path;
        let subkey = match region {
            Region::Us => r"SOFTWARE\PlayOnlineUS\SquareEnix\PlayOnlineViewer",
            Region::Eu => r"SOFTWARE\PlayOnlineEU\SquareEnix\PlayOnlineViewer",
            Region::Jp => r"SOFTWARE\PlayOnline\SQUARE\PlayOnlineViewer",
        };
        let Some(mut blob) = crate::winreg::read_hklm_binary(subkey, "SPS000", true, KEY_PATH_BYTES)
        else {
            return Vec::new();
        };
        let path = (blob.len() == KEY_PATH_BYTES)
            .then(|| decode_sps000_key_path(&blob))
            .flatten();
        zeroize_bytes(&mut blob);
        let Some(win_path) = path else {
            return Vec::new();
        };
        if let Ok(mut raw) = std::fs::read(&win_path) {
            let decoded = decode_password_key_file(&raw, &win_path);
            zeroize_bytes(&mut raw);
            if let Some(key) = decoded {
                return vec![key];
            }
        }
        Vec::new()
    }
    #[cfg(not(windows))]
    {
        let Some(prefix) = crate::winreg::find_wine_prefix_root(login_w_path) else {
            return Vec::new();
        };
        let reg_path = join_case_insensitive(&prefix, std::ffi::OsStr::new("system.reg"));
        let Ok(reg_bytes) = std::fs::read(reg_path) else {
            return Vec::new();
        };
        let reg_text = String::from_utf8_lossy(&reg_bytes);
        let parts: &[&str] = match region {
            Region::Us => &["PlayOnlineUS", "SquareEnix", "PlayOnlineViewer"],
            Region::Eu => &["PlayOnlineEU", "SquareEnix", "PlayOnlineViewer"],
            Region::Jp => &["PlayOnline", "SQUARE", "PlayOnlineViewer"],
        };
        let Some(mut blob) = crate::winreg::parse_wine_reg_hex_from_text(&reg_text, parts, "SPS000")
        else {
            return Vec::new();
        };
        let path = (blob.len() == KEY_PATH_BYTES)
            .then(|| decode_sps000_key_path(&blob))
            .flatten();
        zeroize_bytes(&mut blob);
        let Some(win_path) = path else {
            return Vec::new();
        };
        let Some(host_path) = crate::winreg::resolve_wine_drive_c_path(&prefix, &win_path) else {
            return Vec::new();
        };
        if let Ok(mut raw) = std::fs::read(&host_path) {
            let decoded = decode_password_key_file(&raw, &win_path);
            zeroize_bytes(&mut raw);
            if let Some(key) = decoded {
                return vec![key];
            }
        }
        Vec::new()
    }
}

#[cfg(test)]
mod b2_tests {
    use super::*;

    #[test]
    fn program_files_install_prefers_uac_virtualstore_login_w_and_keeps_region() {
        let root = crate::util::TestDir::new("pol-vs-prio");
        let la = root.join("LocalAppData");
        let pf_pol = root.join("Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer");
        let vs_pol = la.join("VirtualStore/Program Files (x86)/PlayOnline/SquareEnix/PlayOnlineViewer");
        for d in [pf_pol.join("usr/all"), pf_pol.join("viewer/com"), vs_pol.join("usr/all")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(pf_pol.join("usr/all/login_w.bin"), b"stub").unwrap();
        std::fs::write(pf_pol.join("viewer/com/polcoreEU.dll"), b"MZ").unwrap();
        std::fs::write(vs_pol.join("usr/all/login_w.bin"), b"real").unwrap();
        let found = collect_pol_member_candidates_from_roots(&[(Region::Us, pf_pol.clone())], &[], Some(&la), &[]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], (Region::Eu, vs_pol.join("usr/all/login_w.bin")));
        assert_eq!(found[1], (Region::Eu, pf_pol.join("usr/all/login_w.bin")));
    }
}

