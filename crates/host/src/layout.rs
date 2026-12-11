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
    /// `menu    chdummy ` — zone transition dummy menu (open during zone loads).
    pub chdummy: usize,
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

/// Optional read-only runtime state probes resolved inside `FFXiMain.dll`.
///
/// Every address is validated against the loaded `FFXiMain.dll` image bounds and cross-checked
/// across matching instruction patterns. If a future FFXI patch shifts any pattern, the probe
/// stays `0` and `crystal-host` degrades cleanly without modifying `FFXiMain.dll` code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FfxiRuntimeProbes {
    /// Global event / cutscene / NPC-dialog lock flag (`byte` != 0 while in event).
    pub event_lock_byte: usize,
    /// Global local player entity index (`u16`, `0` when outside zone).
    pub player_idx_ptr: usize,
    /// Global entity pointer table (`[*const c_void; 2304]`).
    pub entity_table_ptr: usize,
    /// Global pointer-to-word holding active world mode (`64`=lobby, `96`=in-zone, `112`=zoning).
    pub world_mode_ptr: usize,
    /// `menu    chdummy ` controller pointer (open while zone-loading).
    pub chdummy_menu_ptr: usize,
    /// Global pointer VA (`dword_10457AAC`) whose dereferenced object holds the live
    /// `FrameRateDivisor` `u32` at byte offset `+48` (`+0x30`: `2` = 30 FPS, `1` = 60 FPS).
    pub frame_rate_divisor_va: usize,
}

impl FfxiRuntimeProbes {
    pub const fn has_cutscene_probe(&self) -> bool {
        self.event_lock_byte != 0
            || (self.player_idx_ptr != 0 && self.entity_table_ptr != 0)
    }

    pub const fn has_zone_probe(&self) -> bool {
        self.world_mode_ptr != 0 || self.chdummy_menu_ptr != 0
    }

    pub const fn has_frame_rate_probe(&self) -> bool {
        self.frame_rate_divisor_va != 0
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
    /// Optional cutscene, zoning, and 3D render-pass probes (graceful D3D8 fallback if absent).
    pub runtime_probes: FfxiRuntimeProbes,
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

        let menu_ptrs = scan_menu_table(base_addr, image);
        let runtime_probes = scan_runtime_probes(base_addr, image, menu_ptrs.chdummy);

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
            menu_ptrs,
            runtime_probes,
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "FFXiMain @ 0x{:08X} ({} KB): class={}, d3d8={}, devlost={}, menus={}/7 (auto_login={}), probes(cs={}, zone={}, fps={})",
            self.image_base,
            self.image_size / 1024,
            self.ffxi_class_str.is_some(),
            self.d3d8_create_site.is_some(),
            self.device_lost_str.is_some(),
            self.menu_ptrs.resolved_count(),
            self.menu_ptrs.is_ready(),
            self.runtime_probes.has_cutscene_probe(),
            self.runtime_probes.has_zone_probe(),
            self.runtime_probes.has_frame_rate_probe(),
        )
    }
}

/// Find the unique occurrence of `pat` in `image` (returns `None` if 0 or >1 matches so an
/// ambiguous signature never patches or reads the wrong address).
fn find_unique(pat: &Pattern, image: &[u8]) -> Option<usize> {
    let first = pat.find_in(image)?;
    if first + 1 < image.len() && pat.find_in(&image[first + 1..]).is_some() {
        return None;
    }
    Some(first)
}

fn read_u32_le(image: &[u8], off: usize) -> Option<usize> {
    let bytes: [u8; 4] = image.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes) as usize)
}

/// Scan unpacked `FFXiMain.dll` code for read-only cutscene and zone-loading state pointers.
fn scan_runtime_probes(base_addr: usize, image: &[u8], chdummy_menu_ptr: usize) -> FfxiRuntimeProbes {
    let img_end = base_addr.saturating_add(image.len());
    let in_image = |va: usize, len: usize| -> bool {
        va >= base_addr && va.checked_add(len).is_some_and(|e| e <= img_end)
    };

    let mut out = FfxiRuntimeProbes {
        chdummy_menu_ptr: if in_image(chdummy_menu_ptr, 4) {
            chdummy_menu_ptr
        } else {
            0
        },
        ..Default::default()
    };

    // 1. Local player entity getter: `mov ax, [player_idx]; test ax, ax; jz +14; movsx eax, ax; mov eax, [entity_table + eax*4]; ...`
    if let Ok(pat) = Pattern::parse(
        "66 A1 ?? ?? ?? ?? 66 85 C0 74 0E 0F BF C0 8B 04 85 ?? ?? ?? ?? 85 C0 75 02 33 C0 C3",
    ) && let Some(off) = find_unique(&pat, image)
        && let (Some(pidx), Some(etbl)) = (read_u32_le(image, off + 2), read_u32_le(image, off + 17))
        && in_image(pidx, 2)
        && in_image(etbl, 4 * 2304)
    {
        out.player_idx_ptr = pidx;
        out.entity_table_ptr = etbl;
    }

    // 2. Event / cutscene lock predicate: `mov al, [event_lock]; test al, al; jz +3; mov al, 1; ret; cmp word [player_idx], 0; ...`
    if let Ok(pat) = Pattern::parse(
        "A0 ?? ?? ?? ?? 84 C0 74 03 B0 01 C3 66 83 3D ?? ?? ?? ?? 00 74 ?? E8 ?? ?? ?? ?? 85 C0 74 ?? 8A 4C 24 04 F6 C1 04 75 ?? 8B 90 28 01 00 00",
    ) && let Some(off) = find_unique(&pat, image)
        && let (Some(ev_byte), Some(ev_pidx)) =
            (read_u32_le(image, off + 1), read_u32_le(image, off + 15))
        && in_image(ev_byte, 1)
        && (out.player_idx_ptr == 0 || out.player_idx_ptr == ev_pidx)
    {
        out.event_lock_byte = ev_byte;
    }

    // 3. Zone-in completion (`*world_mode = 96` right before gameplay activation):
    //    `mov eax, [world_mode_ptr]; mov dword ptr [eax], 0x60; call ...; push 0; push 4; push 0x34`
    if let Ok(pat) = Pattern::parse("A1 ?? ?? ?? ?? C7 00 60 00 00 00 E8 ?? ?? ?? ?? 6A 00 6A 04 6A 34")
        && let Some(off) = find_unique(&pat, image)
        && let Some(wm_ptr) = read_u32_le(image, off + 1)
        && in_image(wm_ptr, 4)
    {
        out.world_mode_ptr = wm_ptr;
    }

    // 4. FrameRateDivisor setter (`sub_1008A0E0`):
    //    `mov eax, [esp+4]; mov ecx, [cached_div]; sub esp, 0x100; cmp eax, ecx; je +0x21;
    //     mov ecx, [main_obj_ptr]; push eax; lea edx, [esp+4]; push aFps; mov [cached_div], eax;
    //     push edx; mov [ecx+0x30], eax`
    //    Dereferencing `*main_obj_ptr + 0x30` (+48) yields the live `FrameRateDivisor` `u32` (`2`=30, `1`=60).
    if let Ok(pat) = Pattern::parse(
        "8B 44 24 04 8B 0D ?? ?? ?? ?? 81 EC 00 01 00 00 3B C1 74 21 8B 0D ?? ?? ?? ?? 50 8D 54 24 04 68 ?? ?? ?? ?? A3 ?? ?? ?? ?? 52 89 41 30",
    ) && let Some(off) = find_unique(&pat, image)
        && let (Some(cached_a), Some(obj_ptr_va), Some(fmt_str_va), Some(cached_b)) = (
            read_u32_le(image, off + 6),
            read_u32_le(image, off + 22),
            read_u32_le(image, off + 32),
            read_u32_le(image, off + 37),
        )
        && cached_a == cached_b
        && in_image(cached_a, 4)
        && in_image(obj_ptr_va, 4)
        && in_image(fmt_str_va, 1)
    {
        out.frame_rate_divisor_va = obj_ptr_va;
    }

    out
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
            b"menu    chdummy " => out.chdummy = ptr,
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
            (b"menu    chdummy ", (BASE + 0x824) as u32),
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
        assert_eq!(layout.menu_ptrs.chdummy, BASE + 0x824);
        assert!(layout.runtime_probes.has_zone_probe());
    }

    #[test]
    fn runtime_probes_resolve_cutscene_and_zone_pointers_on_synthetic_image() {
        const BASE: usize = 0x1000_0000;
        let mut img = vec![0u8; 0x10000];
        let ev_byte_va = (BASE + 0x9000) as u32;
        let pidx_va = (BASE + 0x9010) as u32;
        let etbl_va = (BASE + 0xA000) as u32;
        let wm_va = (BASE + 0x9020) as u32;

        // Place player_entity_getter at 0x1000
        let mut p1 = vec![
            0x66, 0xA1, 0, 0, 0, 0, 0x66, 0x85, 0xC0, 0x74, 0x0E, 0x0F, 0xBF, 0xC0, 0x8B, 0x04,
            0x85, 0, 0, 0, 0, 0x85, 0xC0, 0x75, 0x02, 0x33, 0xC0, 0xC3,
        ];
        p1[2..6].copy_from_slice(&pidx_va.to_le_bytes());
        p1[17..21].copy_from_slice(&etbl_va.to_le_bytes());
        img[0x1000..0x1000 + p1.len()].copy_from_slice(&p1);

        // Place event_lock_check at 0x1100
        let mut p2 = vec![
            0xA0, 0, 0, 0, 0, 0x84, 0xC0, 0x74, 0x03, 0xB0, 0x01, 0xC3, 0x66, 0x83, 0x3D, 0, 0, 0,
            0, 0x00, 0x74, 0x57, 0xE8, 0, 0, 0, 0, 0x85, 0xC0, 0x74, 0x4E, 0x8A, 0x4C, 0x24, 0x04,
            0xF6, 0xC1, 0x04, 0x75, 0x14, 0x8B, 0x90, 0x28, 0x01, 0x00, 0x00,
        ];
        p2[1..5].copy_from_slice(&ev_byte_va.to_le_bytes());
        p2[15..19].copy_from_slice(&pidx_va.to_le_bytes());
        img[0x1100..0x1100 + p2.len()].copy_from_slice(&p2);

        // Place world_mode_set_96 at 0x1200
        let mut p3 = vec![
            0xA1, 0, 0, 0, 0, 0xC7, 0x00, 0x60, 0x00, 0x00, 0x00, 0xE8, 0, 0, 0, 0, 0x6A, 0x00,
            0x6A, 0x04, 0x6A, 0x34,
        ];
        p3[1..5].copy_from_slice(&wm_va.to_le_bytes());
        img[0x1200..0x1200 + p3.len()].copy_from_slice(&p3);

        let layout = FfxiLayout::scan(BASE, &img);
        assert_eq!(layout.runtime_probes.event_lock_byte, ev_byte_va as usize);
        assert_eq!(layout.runtime_probes.player_idx_ptr, pidx_va as usize);
        assert_eq!(layout.runtime_probes.entity_table_ptr, etbl_va as usize);
        assert_eq!(layout.runtime_probes.world_mode_ptr, wm_va as usize);
        assert!(layout.runtime_probes.has_cutscene_probe());
        assert!(layout.runtime_probes.has_zone_probe());
    }

    #[test]
    fn frame_rate_divisor_probe_resolves_unique_signature_and_rejects_mismatched_cache() {
        const BASE: usize = 0x1000_0000;
        let mut img = vec![0u8; 0x10000];
        let cached_va = (BASE + 0x8000) as u32;
        let obj_ptr_va = (BASE + 0x9040) as u32;
        let fmt_str_va = (BASE + 0x8100) as u32;

        let mut setter = vec![
            0x8B, 0x44, 0x24, 0x04, // mov eax, [esp+4]
            0x8B, 0x0D, 0, 0, 0, 0, // mov ecx, [cached_div]
            0x81, 0xEC, 0x00, 0x01, 0x00, 0x00, // sub esp, 0x100
            0x3B, 0xC1, // cmp eax, ecx
            0x74, 0x21, // je +0x21
            0x8B, 0x0D, 0, 0, 0, 0, // mov ecx, [main_obj_ptr]
            0x50, // push eax
            0x8D, 0x54, 0x24, 0x04, // lea edx, [esp+4]
            0x68, 0, 0, 0, 0, // push aFps
            0xA3, 0, 0, 0, 0, // mov [cached_div], eax
            0x52, // push edx
            0x89, 0x41, 0x30, // mov [ecx+0x30], eax
        ];
        setter[6..10].copy_from_slice(&cached_va.to_le_bytes());
        setter[22..26].copy_from_slice(&obj_ptr_va.to_le_bytes());
        setter[32..36].copy_from_slice(&fmt_str_va.to_le_bytes());
        setter[37..41].copy_from_slice(&cached_va.to_le_bytes());
        img[0x2000..0x2000 + setter.len()].copy_from_slice(&setter);

        let layout = FfxiLayout::scan(BASE, &img);
        assert_eq!(layout.runtime_probes.frame_rate_divisor_va, obj_ptr_va as usize);
        assert!(layout.runtime_probes.has_frame_rate_probe());

        // Corrupt second cached_div reference -> cross-check must reject cleanly.
        let bad_cached = (BASE + 0x8004) as u32;
        img[0x2000 + 37..0x2000 + 41].copy_from_slice(&bad_cached.to_le_bytes());
        let rejected = FfxiLayout::scan(BASE, &img);
        assert_eq!(rejected.runtime_probes.frame_rate_divisor_va, 0);
        assert!(!rejected.runtime_probes.has_frame_rate_probe());

        // Restore and duplicate pattern -> ambiguity check must reject cleanly.
        img[0x2000 + 37..0x2000 + 41].copy_from_slice(&cached_va.to_le_bytes());
        img[0x3000..0x3000 + setter.len()].copy_from_slice(&setter);
        let ambiguous = FfxiLayout::scan(BASE, &img);
        assert_eq!(ambiguous.runtime_probes.frame_rate_divisor_va, 0);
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
        assert!(layout.runtime_probes.has_frame_rate_probe());
    }
}
