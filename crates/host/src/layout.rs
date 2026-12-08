//! Instruction-signature and descriptor-table scanner for `FFXiMain.dll`.
//!
//! Resolves capabilities from byte patterns and FFXI's 44-byte `CTkMenuCtrl` table
//! instead of hardcoded version offsets.

/// One byte in a pattern: exact match or wildcard (`??`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatByte {
    Exact(u8),
    Any,
}

/// Compiled IDA-style byte pattern (e.g. `"8B 44 24 04 ?? ?? 68"`).
#[derive(Debug, Clone)]
pub struct Pattern {
    bytes: Vec<PatByte>,
}

impl Pattern {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut bytes = Vec::new();
        for tok in spec.split_whitespace() {
            if tok == "?" || tok == "??" {
                bytes.push(PatByte::Any);
            } else {
                let val = u8::from_str_radix(tok, 16)
                    .map_err(|_| format!("invalid hex token '{tok}' in pattern"))?;
                bytes.push(PatByte::Exact(val));
            }
        }
        if bytes.is_empty() {
            return Err("empty pattern".into());
        }
        Ok(Self { bytes })
    }

    /// Find the first offset in `haystack` matching this pattern.
    pub fn find_in(&self, haystack: &[u8]) -> Option<usize> {
        let pat_len = self.bytes.len();
        if pat_len == 0 || haystack.len() < pat_len {
            return None;
        }
        let first_exact = self.bytes.iter().position(|b| matches!(b, PatByte::Exact(_)));

        let limit = haystack.len() - pat_len;
        let mut i = 0usize;
        while i <= limit {
            if let Some(fe_idx) = first_exact
                && let PatByte::Exact(expected) = self.bytes[fe_idx]
                    && haystack[i + fe_idx] != expected {
                        i += 1;
                        continue;
                    }
            let mut matched = true;
            for (j, pb) in self.bytes.iter().enumerate() {
                if let PatByte::Exact(b) = *pb
                    && haystack[i + j] != b {
                        matched = false;
                        break;
                    }
            }
            if matched {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Relocated global pointer addresses resolved directly from `FFXiMain.dll`'s 44-byte menu table.
///
/// Each non-zero value is the virtual address of a global `CTkMenuCtrl*` pointer inside `FFXiMain.dll`
/// (e.g. `&dword_1066A238` for `dbnamese`). Dereferencing `*addr` yields the menu controller object,
/// and `*(obj + 8)` is its active `CTkMenuPrimitive*` (`NULL` when closed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MenuPointers {
    /// `menu    logwindo` — in-game chat log window (`sub_10162E80`: open => InGame).
    pub logwindo: usize,
    /// `menu    loby1win` — lobby primary menu.
    pub loby1win: usize,
    /// `menu    loby2win` — lobby character-select action menu.
    pub loby2win: usize,
    /// `menu    dbnamese` — character list (`*(obj + 36)` = count, `*(prim + 76) - 1` = cursor).
    pub dbnamese: usize,
    /// `menu    ptc6yesn` — Yes/No confirmation modal (`*(prim + 76) - 1`: 0 = Yes, 1 = No).
    pub ptc6yesn: usize,
    /// `menu    ptc8lice` — Accept/Decline terms modal (`*(prim + 76) - 1`: 0 = Accept, 1 = Decline).
    pub ptc8lice: usize,
    /// `menu    ok      ` — OK modal (errors / "still logged in" retry prompt).
    pub ok_dialog: usize,
}

impl MenuPointers {
    /// True when the core menus required for deterministic hands-free Auto-Login resolved.
    pub const fn is_ready(&self) -> bool {
        self.logwindo != 0 && self.dbnamese != 0 && self.ptc6yesn != 0
    }

    pub const fn resolved_count(&self) -> usize {
        (self.logwindo != 0) as usize
            + (self.loby1win != 0) as usize
            + (self.loby2win != 0) as usize
            + (self.dbnamese != 0) as usize
            + (self.ptc6yesn != 0) as usize
            + (self.ptc8lice != 0) as usize
            + (self.ok_dialog != 0) as usize
    }
}

/// Capabilities independently resolved inside a loaded `FFXiMain.dll` image.
#[derive(Debug, Clone, Default)]
pub struct FfxiLayout {
    pub image_base: usize,
    pub image_size: usize,
    /// Offset of the `"FFXiClass"` string literal in `.rdata` (sanity anchor).
    pub ffxi_class_str: Option<usize>,
    /// Offset of the `"!!!! DEVICE LOST !!!!"` string anchor.
    pub device_lost_str: Option<usize>,
    /// Offset of the `"127.0.0.1"` server redirect target in `.rdata` (for private servers).
    pub localhost_str: Option<usize>,
    /// Offset of the `Direct3DCreate8(220)` (`68 DC 00 00 00`) call site.
    pub d3d8_create_site: Option<usize>,
    /// Relocated global pointers from `FFXiMain`'s 44-byte menu descriptor table.
    pub menu_ptrs: MenuPointers,
}

impl FfxiLayout {
    /// Scan raw `FFXiMain.dll` bytes (either live mapped memory or an on-disk image).
    pub fn scan(base_addr: usize, image: &[u8]) -> Self {
        let find_ascii = |needle: &[u8]| -> Option<usize> {
            image.windows(needle.len()).position(|w| w == needle)
        };

        // Direct3DCreate8(0xDC = 220): `push 0DC` followed by IAT call (`FF 15`) or thunk (`E8`)
        let d3d8_iat_pat = Pattern::parse("68 DC 00 00 00 FF 15 ?? ?? ?? ??").ok();
        let d3d8_thunk_pat = Pattern::parse("68 DC 00 00 00 E8 ?? ?? ?? ??").ok();

        Self {
            image_base: base_addr,
            image_size: image.len(),
            ffxi_class_str: find_ascii(b"FFXiClass\0"),
            device_lost_str: find_ascii(b"!!!! DEVICE LOST !!!!"),
            localhost_str: find_ascii(b"ffxi00.pol.com\0")
                .or_else(|| find_ascii(b"127.0.0.1\0")),
            d3d8_create_site: d3d8_iat_pat
                .and_then(|p| p.find_in(image))
                .or_else(|| d3d8_thunk_pat.and_then(|p| p.find_in(image))),
            menu_ptrs: scan_menu_table(base_addr, image),
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "FFXiMain @ 0x{:08X} ({} KB): class={}, d3d8={}, devlost={}, menus={}/7 (auto_login={})",
            self.image_base,
            self.image_size / 1024,
            self.ffxi_class_str.is_some(),
            self.d3d8_create_site.is_some(),
            self.device_lost_str.is_some(),
            self.menu_ptrs.resolved_count(),
            self.menu_ptrs.is_ready(),
        )
    }
}

/// Locate `FFXiMain.dll`'s 44-byte menu descriptor table (`sub_1015FF20`) and extract the
/// relocated global controller pointer (`+0x20`) for every login/in-game menu.
fn scan_menu_table(base_addr: usize, image: &[u8]) -> MenuPointers {
    const ENTRY_SIZE: usize = 44;
    const ANCHOR: &[u8; 16] = b"menu    menuwind";
    const MAX_ENTRIES: usize = 768;

    let img_end = base_addr.saturating_add(image.len());
    let in_image = |va: usize| -> bool { va >= base_addr && va.saturating_add(4) <= img_end };

    // Find the real 44-byte table: `"menu    menuwind"` whose `+32` pointer lies inside the image
    // AND whose immediately following 44-byte entry also starts with `"menu    "`.
    let mut table_start = None;
    let mut cursor = 0usize;
    while cursor + ENTRY_SIZE * 2 <= image.len() {
        let Some(rel) = image[cursor..]
            .windows(ANCHOR.len())
            .position(|w| w == ANCHOR)
        else {
            break;
        };
        let pos = cursor + rel;
        if pos + ENTRY_SIZE * 2 <= image.len() {
            let ptr0 = u32::from_le_bytes(image[pos + 32..pos + 36].try_into().unwrap()) as usize;
            let next_prefix = &image[pos + ENTRY_SIZE..pos + ENTRY_SIZE + 8];
            if in_image(ptr0) && next_prefix == b"menu    " {
                table_start = Some(pos);
                break;
            }
        }
        cursor = pos + 1;
    }

    let Some(start) = table_start else {
        return MenuPointers::default();
    };

    let mut out = MenuPointers::default();
    for i in 0..MAX_ENTRIES {
        let off = start + i * ENTRY_SIZE;
        if off + ENTRY_SIZE > image.len() || image[off] == 0 {
            break;
        }
        let name = &image[off..off + 16];
        let ptr = u32::from_le_bytes(image[off + 32..off + 36].try_into().unwrap()) as usize;
        if !in_image(ptr) {
            continue;
        }
        match name {
            b"menu    logwindo" => out.logwindo = ptr,
            b"menu    loby1win" => out.loby1win = ptr,
            b"menu    loby2win" => out.loby2win = ptr,
            b"menu    dbnamese" => out.dbnamese = ptr,
            b"menu    ptc6yesn" => out.ptc6yesn = ptr,
            b"menu    ptc8lice" => out.ptc8lice = ptr,
            b"menu    ok      " => out.ok_dialog = ptr,
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_matches_with_wildcards() {
        let buf = [
            0x90, 0x90, 0x68, 0xDC, 0x00, 0x00, 0x00, 0xFF, 0x15, 0x12, 0x34, 0x56, 0x10,
        ];
        let pat = Pattern::parse("68 DC 00 00 00 FF 15 ?? ?? ?? ??").unwrap();
        assert_eq!(pat.find_in(&buf), Some(2));
    }

    #[test]
    fn layout_scans_synthetic_image_and_menu_table() {
        const BASE: usize = 0x1000_0000;
        let mut img = vec![0u8; 4096];
        img[16..26].copy_from_slice(b"FFXiClass\0");
        img[64..85].copy_from_slice(b"!!!! DEVICE LOST !!!!");
        img[96..111].copy_from_slice(b"ffxi00.pol.com\0");
        img[160..171].copy_from_slice(&[0x68, 0xDC, 0x00, 0x00, 0x00, 0xFF, 0x15, 1, 2, 3, 4]);

        // Decoy anchor with invalid pointer (skipped).
        img[200..216].copy_from_slice(b"menu    menuwind");
        img[232..236].copy_from_slice(&0x0122_0121u32.to_le_bytes());

        // Real 44-byte menu descriptor table
        let entries: &[(&[u8; 16], u32)] = &[
            (b"menu    menuwind", (BASE + 0x800) as u32),
            (b"menu    socialme", (BASE + 0x804) as u32),
            (b"menu    logwindo", (BASE + 0x808) as u32),
            (b"menu    loby1win", (BASE + 0x80C) as u32),
            (b"menu    loby2win", (BASE + 0x810) as u32),
            (b"menu    dbnamese", (BASE + 0x814) as u32),
            (b"menu    ptc6yesn", (BASE + 0x818) as u32),
            (b"menu    ptc8lice", (BASE + 0x81C) as u32),
            (b"menu    ok      ", (BASE + 0x820) as u32),
        ];
        let start = 512usize;
        for (i, (name, ptr)) in entries.iter().enumerate() {
            let off = start + i * 44;
            img[off..off + 16].copy_from_slice(*name);
            img[off + 32..off + 36].copy_from_slice(&ptr.to_le_bytes());
        }

        let layout = FfxiLayout::scan(BASE, &img);
        assert_eq!(layout.ffxi_class_str, Some(16));
        assert_eq!(layout.device_lost_str, Some(64));
        assert_eq!(layout.localhost_str, Some(96));
        assert_eq!(layout.d3d8_create_site, Some(160));
        assert!(layout.menu_ptrs.is_ready());
        assert_eq!(layout.menu_ptrs.resolved_count(), 7);
        assert_eq!(layout.menu_ptrs.logwindo, BASE + 0x808);
        assert_eq!(layout.menu_ptrs.dbnamese, BASE + 0x814);
        assert_eq!(layout.menu_ptrs.ptc6yesn, BASE + 0x818);
        assert_eq!(layout.menu_ptrs.ptc8lice, BASE + 0x81C);
        assert_eq!(layout.menu_ptrs.ok_dialog, BASE + 0x820);
    }

    /// Offline signature verifier against a real on-disk `FFXiMain.dll`.
    /// Run with: `FFXI_MAIN_PATH="C:\...\FFXiMain.dll" cargo test -p crystal-host -- --ignored`
    #[test]
    #[ignore]
    fn verify_ffximain_on_disk() {
        let path = std::env::var("FFXI_MAIN_PATH").unwrap_or_else(|_| {
            r"C:\Games\SquareEnix\SquareEnix\FINAL FANTASY XI\FFXiMain.dll".into()
        });
        let bytes = std::fs::read(&path).expect("failed to read FFXiMain.dll");
        // On-disk PE file is slightly smaller than live SizeOfImage (~0xC17000); pass a padded slice
        // matching the PE header's SizeOfImage so in-image VA validation matches runtime memory.
        let pe_off = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
        let img_base = u32::from_le_bytes(bytes[pe_off + 24 + 28..pe_off + 24 + 32].try_into().unwrap()) as usize;
        let img_size = u32::from_le_bytes(bytes[pe_off + 24 + 56..pe_off + 24 + 60].try_into().unwrap()) as usize;
        let mut padded = bytes;
        if padded.len() < img_size {
            padded.resize(img_size, 0);
        }
        let layout = FfxiLayout::scan(img_base, &padded);
        println!("{}", layout.summary());
        assert!(layout.ffxi_class_str.is_some());
        assert!(layout.localhost_str.is_some());
        assert!(layout.device_lost_str.is_some());
        assert!(layout.menu_ptrs.is_ready());
        assert_eq!(layout.menu_ptrs.resolved_count(), 7);
    }
}
