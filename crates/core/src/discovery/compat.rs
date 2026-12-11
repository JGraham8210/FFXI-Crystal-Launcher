//! Read-only Windows runtime component health and FFXI game compatibility probes.

use super::has_polcore_dll;
use crate::config::Installation;
use crate::util::{join_case_insensitive, parse_pe32_header, pe32_imports_dll_symbol};
use std::ffi::OsStr;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

/// Read-only Windows runtime component health check (zero admin, zero mutations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentHealth {
    pub name: &'static str,
    pub installed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemHealth {
    pub directplay: ComponentHealth,
    pub directx9: ComponentHealth,
    pub vcredist_x86: ComponentHealth,
    pub checked_at: String,
}

impl SystemHealth {
    pub fn has_missing_critical(&self) -> bool {
        !self.directplay.installed || !self.directx9.installed
    }

    pub fn summary_warning(&self) -> Option<String> {
        match (self.directplay.installed, self.directx9.installed) {
            (false, false) => Some(
                crate::locale::phrase(
                    "DirectPlay and DirectX 9.0c runtime are missing — FINAL FANTASY XI needs DirectPlay.",
                    "DirectPlay と DirectX 9.0c ランタイムが未導入です — FFXI の起動には DirectPlay が必要です。",
                )
                .into(),
            ),
            (false, true) => Some(
                crate::locale::phrase(
                    "DirectPlay is disabled — FINAL FANTASY XI needs DirectPlay enabled.",
                    "DirectPlay が無効です — FFXI の起動には DirectPlay の有効化が必要です。",
                )
                .into(),
            ),
            (true, false) => Some(
                crate::locale::phrase(
                    "DirectX 9.0c / XInput 1.3 runtime is missing for FFXI controller support.",
                    "FFXI のコントローラー対応に必要な DirectX 9.0c / XInput 1.3 ランタイムが未導入です。",
                )
                .into(),
            ),
            (true, true) => None,
        }
    }
}

/// Probe Windows runtime prerequisites read-only (`SysWOW64` DLL presence).
pub fn probe_system_health() -> SystemHealth {
    let checked_at = chrono::Local::now().format("%H:%M:%S").to_string();
    #[cfg(windows)]
    {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let syswow = PathBuf::from(&windir).join("SysWOW64");
        let sys32 = PathBuf::from(&windir).join("System32");
        // FFXI, PlayOnline, Windower, and Ashita are 32-bit x86 processes: on 64-bit Windows
        // (`SysWOW64` present), probe 32-bit `SysWOW64` exclusively so 64-bit `System32` DLLs
        // never mask missing x86 runtimes.
        let runtime_dir = if syswow.is_dir() { &syswow } else { &sys32 };
        let has_dll = |name: &str| runtime_dir.join(name).is_file();

        let dp_ok = has_dll("dpnhpast.dll") && has_dll("dpnet.dll") && has_dll("dplayx.dll");
        let dx9_ok = has_dll("xinput1_3.dll") && has_dll("d3dx9_43.dll");
        let vc_ok = has_dll("vcruntime140.dll") && has_dll("msvcp140.dll");

        SystemHealth {
            directplay: ComponentHealth {
                name: "DirectPlay",
                installed: dp_ok,
                detail: if dp_ok {
                    "dpnhpast.dll, dplayx.dll & dpnet.dll present in SysWOW64".into()
                } else {
                    "Enable Legacy Components -> DirectPlay in Windows Features".into()
                },
            },
            directx9: ComponentHealth {
                name: "DirectX 9.0c runtime",
                installed: dx9_ok,
                detail: if dx9_ok {
                    "XInput 1.3 / D3DX9 runtime files present in SysWOW64".into()
                } else {
                    "Install Microsoft DirectX End-User Runtimes (June 2010)".into()
                },
            },
            vcredist_x86: ComponentHealth {
                name: "Visual C++ runtime (x86)",
                installed: vc_ok,
                detail: if vc_ok {
                    "vcruntime140.dll & msvcp140.dll present in SysWOW64".into()
                } else {
                    "Install Microsoft Visual C++ 2015–2022 Redistributable (x86)".into()
                },
            },
            checked_at,
        }
    }
    #[cfg(not(windows))]
    {
        SystemHealth {
            directplay: ComponentHealth {
                name: "DirectPlay",
                installed: true,
                detail: "Managed by Proton / Wine prefix".into(),
            },
            directx9: ComponentHealth {
                name: "DirectX 9.0c runtime",
                installed: true,
                detail: "Managed by DXVK / Proton".into(),
            },
            vcredist_x86: ComponentHealth {
                name: "Visual C++ runtime (x86)",
                installed: true,
                detail: "Managed by Proton / Wine prefix".into(),
            },
            checked_at,
        }
    }
}

/// Pre-launch binary compatibility summary for the active FFXI / PlayOnline installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameCompatReport {
    pub install_name: String,
    pub polcore_ok: bool,
    pub ffximain_ok: bool,
    pub d3d8_eco_ok: bool,
    pub auto_login_ok: bool,
    pub menus_found: u8,
    pub checked_at: String,
    pub detail: String,
}

impl GameCompatReport {
    pub fn all_ok(&self) -> bool {
        self.polcore_ok && self.ffximain_ok && self.d3d8_eco_ok && self.auto_login_ok
    }
}

/// Inspect a specific (`preferred_install_id`) or primary FFXI installation's on-disk
/// `polcore.dll`/`polcoreEU.dll` and `FFXiMain.dll` signatures.
pub fn probe_game_compat_for_install(
    installations: &[Installation],
    preferred_install_id: Option<&str>,
) -> Option<GameCompatReport> {
    let inst = preferred_install_id
        .and_then(|id| {
            installations
                .iter()
                .find(|i| i.id == id && Path::new(&i.ffxi_dir).is_dir())
        })
        .or_else(|| {
            installations
                .iter()
                .find(|i| !i.patch_locked && Path::new(&i.ffxi_dir).is_dir())
        })
        .or_else(|| installations.iter().find(|i| Path::new(&i.ffxi_dir).is_dir()))?;

    let checked_at = chrono::Local::now().format("%H:%M").to_string();
    let polcore_ok = has_polcore_dll(&inst.pol_dir);
    let ffximain_path = join_case_insensitive(Path::new(&inst.ffxi_dir), OsStr::new("FFXiMain.dll"));
    let Ok(bytes) = std::fs::read(&ffximain_path) else {
        return Some(GameCompatReport {
            install_name: inst.name.clone(),
            polcore_ok,
            ffximain_ok: false,
            d3d8_eco_ok: false,
            auto_login_ok: false,
            menus_found: 0,
            checked_at,
            detail: "FFXiMain.dll not found in installation folder.".into(),
        });
    };

    let (img_base, img_size) = parse_pe32_header(&bytes)
        .filter(|h| h.size_of_image >= 0x1000)
        .map(|h| (h.image_base, h.size_of_image))
        .unwrap_or((0x1000_0000, bytes.len()));
    let img_end = img_base.saturating_add(img_size);
    let in_image = |va: usize| va >= img_base && va.saturating_add(4) <= img_end;
    let has_ascii = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    let read_u32 = |off: usize| -> Option<usize> {
        let s = bytes.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
    };

    let ffximain_ok = has_ascii(b"FFXiClass\0");
    // Retail on-disk `FFXiMain.dll` is `POL1`-packed (`.text` RawSize = 0), so verify the
    // unpacked PE32 Import Directory entry `d3d8.dll!Direct3DCreate8` (which `d3d8.rs` hooks),
    // with raw `push 0xDC; call Direct3DCreate8` bytecode fallback for unpacked builds/tests.
    let d3d8_eco_ok = pe32_imports_dll_symbol(&bytes, "d3d8.dll", "Direct3DCreate8")
        || bytes.windows(7).any(|w| {
            w[..5] == [0x68, 0xDC, 0x00, 0x00, 0x00] && (w[5..7] == [0xFF, 0x15] || w[5] == 0xE8)
        });

    // Scan 44-byte `CTkMenuCtrl` table anchored at `"menu    menuwind"`.
    let mut menus_found = 0u8;
    const ENTRY: usize = 44;
    const ANCHOR: &[u8; 16] = b"menu    menuwind";
    let mut cursor = 0usize;
    while cursor + ENTRY * 2 <= bytes.len() {
        let Some(rel) = bytes[cursor..].windows(ANCHOR.len()).position(|w| w == ANCHOR) else {
            break;
        };
        let pos = cursor + rel;
        let Some(ptr0) = read_u32(pos + 32) else {
            break;
        };
        if pos + ENTRY * 2 <= bytes.len()
            && in_image(ptr0)
            && bytes.get(pos + ENTRY..pos + ENTRY + 8) == Some(b"menu    ")
        {
            let mut seen = [false; 7];
            for i in 0..768 {
                let off = pos + i * ENTRY;
                if off + ENTRY > bytes.len() || bytes[off] == 0 {
                    break;
                }
                let Some(p) = read_u32(off + 32) else {
                    break;
                };
                if !in_image(p) {
                    continue;
                }
                let slot = match &bytes[off..off + 16] {
                    b"menu    logwindo" => Some(0),
                    b"menu    loby1win" => Some(1),
                    b"menu    loby2win" => Some(2),
                    b"menu    dbnamese" => Some(3),
                    b"menu    ptc6yesn" => Some(4),
                    b"menu    ptc8lice" => Some(5),
                    b"menu    ok      " => Some(6),
                    _ => None,
                };
                if let Some(s) = slot {
                    seen[s] = true;
                }
            }
            menus_found = seen.iter().filter(|&&b| b).count() as u8;
            break;
        }
        cursor = pos + 1;
    }

    let auto_login_ok = menus_found >= 6;
    let detail = if polcore_ok && ffximain_ok && d3d8_eco_ok && auto_login_ok {
        format!("All signatures matched ({menus_found}/7 login menus, D3D8 Eco, polcore.dll).")
    } else {
        let mut missing = Vec::new();
        if !polcore_ok {
            missing.push("polcore.dll");
        }
        if !ffximain_ok {
            missing.push("FFXiMain");
        }
        if !d3d8_eco_ok {
            missing.push("D3D8 hook");
        }
        if !auto_login_ok {
            missing.push("Auto-Login menus");
        }
        format!("Needs attention: {} ({menus_found}/7 menus).", missing.join(", "))
    };

    Some(GameCompatReport {
        install_name: inst.name.clone(),
        polcore_ok,
        ffximain_ok,
        d3d8_eco_ok,
        auto_login_ok,
        menus_found,
        checked_at,
        detail,
    })
}

