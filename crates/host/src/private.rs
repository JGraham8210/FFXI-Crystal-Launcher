//! Native LandSandBoat (`xi_connect` / private server) in-process boot helper.
//!
//! Eliminates the need for an external `xiloader.exe`:
//! 1. Builds the exact `polcore.dll` parameter string (`" /game eAZcFcB -net 3"` + optional `-hairpin`).
//! 2. Locates and patches `FFXiMain.dll`'s server address / hairpin target via `layout.rs`
//!    after `FFXiMain.dll` loads, validating image bounds, in-place NUL-padded slot capacity,
//!    and hostname characters.

use crystal_ipc::ServerTarget;

/// Command-line parameter block passed to `polcore.dll` for direct FFXI launch
/// (title token `eAZcFcB` = FFXI, `-net 3` = live TCP session).
pub const POLCORE_DIRECT_GAME_PARAM: &str = " /game eAZcFcB -net 3";

/// Private-server launch parameters distilled from `ServerTarget::LandSandBoat`.
#[derive(Debug, Clone)]
pub struct PrivateLaunchPlan {
    pub server_name: String,
    pub host: String,
    pub auth_port: u16,
    pub data_port: u16,
    pub view_port: u16,
    pub tls: bool,
    pub hairpin: bool,
}

impl PrivateLaunchPlan {
    pub fn from_target(target: &ServerTarget) -> Option<Self> {
        match target {
            ServerTarget::LandSandBoat {
                name,
                host,
                auth_port,
                data_port,
                view_port,
                tls,
                hairpin,
                ..
            } => Some(Self {
                server_name: name.clone(),
                host: host.clone(),
                auth_port: *auth_port,
                data_port: *data_port,
                view_port: *view_port,
                tls: *tls,
                hairpin: *hairpin,
            }),
            _ => None,
        }
    }

    pub fn polcore_param_string(&self) -> String {
        if self.hairpin {
            format!("{POLCORE_DIRECT_GAME_PARAM} -hairpin")
        } else {
            POLCORE_DIRECT_GAME_PARAM.to_string()
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "Native LandSandBoat '{}' ({}:auth={}, data={}, view={}, tls={}, hairpin={}, params='{}')",
            self.server_name,
            self.host,
            self.auth_port,
            self.data_port,
            self.view_port,
            self.tls,
            self.hairpin,
            self.polcore_param_string(),
        )
    }
}

/// Return `true` iff `host` is a non-empty ASCII hostname or IPv4/IPv6 literal free of control
/// characters, NULs, or whitespace.
pub fn is_valid_server_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Measure the safe in-place NUL-terminated ASCII slot capacity starting at `slot` (the existing
/// ASCII literal bytes plus its contiguous trailing `0x00` padding bytes, capped at `slot.len()`).
pub fn measure_cstr_slot_capacity(slot: &[u8]) -> usize {
    let str_end = slot
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(0);
    if str_end == 0 {
        return 0;
    }
    let mut cap = str_end;
    while cap < slot.len() && slot[cap] == 0 {
        cap += 1;
    }
    cap
}

/// Patch a null-terminated ASCII server address inside `FFXiMain.dll` without writing past the
/// image or clobbering adjacent `.rdata` constants beyond the existing literal's NUL padding.
#[cfg(all(windows, target_arch = "x86"))]
pub unsafe fn patch_server_string(
    image_base: *mut u8,
    image_size: usize,
    offset: usize,
    max_len: usize,
    replacement: &str,
) -> Result<(), String> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};

    if image_base.is_null() || max_len == 0 {
        return Err("invalid FFXiMain server patch target".into());
    }
    if !is_valid_server_host(replacement) {
        return Err(format!(
            "replacement host '{}' contains invalid hostname characters",
            replacement
        ));
    }
    let scan_end = offset
        .checked_add(max_len)
        .filter(|&end| end <= image_size)
        .ok_or_else(|| "FFXiMain server patch offset exceeds readable image bounds".to_string())?;

    let bytes = replacement.as_bytes();
    unsafe {
        let dst = image_base.add(offset);
        let max_window = scan_end - offset;
        let existing = std::slice::from_raw_parts(dst as *const u8, max_window);
        let safe_cap = measure_cstr_slot_capacity(existing);
        if safe_cap == 0 || bytes.len() >= safe_cap {
            return Err(format!(
                "replacement host '{}' ({} B + NUL) exceeds FFXiMain literal slot ({} B)",
                replacement,
                bytes.len(),
                safe_cap
            ));
        }

        let mut old_prot = 0u32;
        if VirtualProtect(dst as *const c_void, safe_cap, PAGE_READWRITE, &mut old_prot) == 0 {
            return Err("VirtualProtect failed for FFXiMain server patch".into());
        }
        std::ptr::write_bytes(dst, 0, safe_cap);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        let _ = VirtualProtect(dst as *const c_void, safe_cap, old_prot, &mut old_prot);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_private_launch_plan_with_hairpin_flag() {
        let target = ServerTarget::LandSandBoat {
            name: "LocalLSB".into(),
            host: "127.0.0.1".into(),
            auth_port: 54231,
            data_port: 54230,
            view_port: 54001,
            tls: true,
            hairpin: true,
            fingerprint_sha256: None,
        };
        let plan = PrivateLaunchPlan::from_target(&target).expect("should parse LSB target");
        assert_eq!(plan.server_name, "LocalLSB");
        assert!(plan.polcore_param_string().contains("eAZcFcB"));
        assert!(plan.polcore_param_string().contains("-hairpin"));
        assert!(plan.summary().contains("data=54230"));
    }

    #[test]
    fn validates_server_hosts_and_measures_nul_padded_slot_without_clobbering_neighbor() {
        assert!(is_valid_server_host("127.0.0.1"));
        assert!(is_valid_server_host("play.example-ffxi.org"));
        assert!(!is_valid_server_host(""));
        assert!(!is_valid_server_host("bad host\n"));
        assert!(!is_valid_server_host("evil/path"));

        // "ffxi00.pol.com\0\0NEXT_CONST" -> safe capacity is 16 bytes (14 chars + 2 NULs), never touching 'N'
        let rdata = b"ffxi00.pol.com\0\0NEXT_CONST";
        assert_eq!(measure_cstr_slot_capacity(&rdata[..24]), 16);
    }
}
