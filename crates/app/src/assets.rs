use gpui_kit::{AssetSource, Result, SharedString};
use image::{ImageFormat, RgbaImage};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

mod embedded_assets {
    include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));
}

/// Lazily decodes and caches PlayOnline 64×96 character portraits (`hnf*.png`).
#[derive(Clone, Default)]
pub struct PolPortraitSource {
    dir: Arc<RwLock<Option<PathBuf>>>,
    sheet_slots: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    tiles: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl PolPortraitSource {
    pub fn set_dir(&self, dir: Option<PathBuf>) {
        if let Ok(guard) = self.dir.read()
            && *guard == dir
        {
            return;
        }
        if let Ok(mut guard) = self.dir.write() {
            *guard = dir;
        }
        if let Ok(mut guard) = self.sheet_slots.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.tiles.write() {
            guard.clear();
        }
    }

    /// Returns the non-blank `64×96` slot indices (`0..8`) for a PlayOnline sprite sheet,
    /// decoding the sheet at most once and caching every valid tile in memory.
    pub fn non_empty_slots(&self, sheet: &str) -> Vec<u8> {
        if let Ok(guard) = self.sheet_slots.read()
            && let Some(slots) = guard.get(sheet)
        {
            return slots.clone();
        }
        let Some(dir) = self.dir.read().ok().and_then(|g| g.clone()) else {
            return Vec::new();
        };
        let path = dir.join(format!("{sheet}.png"));
        let Ok(raw) = std::fs::read(&path) else {
            return Vec::new();
        };
        let decoded = crystal_core::decode_pol_png(&raw);
        let Ok(dyn_img) = image::load_from_memory_with_format(&decoded, ImageFormat::Png) else {
            return Vec::new();
        };
        let rgba = dyn_img.to_rgba8();
        let (w, h) = rgba.dimensions();
        if w < 64 || h < 96 {
            return Vec::new();
        }
        let cols = (w / 64).min(4);
        let rows = (h / 96).min(2);
        let mut slots = Vec::new();
        let mut built_tiles: Vec<(String, Vec<u8>)> = Vec::new();
        for row in 0..rows {
            for col in 0..cols {
                let slot = (row * 4 + col) as u8;
                let tile =
                    image::imageops::crop_imm(&rgba, col * 64, row * 96, 64, 96).to_image();
                let first = *tile.get_pixel(0, 0);
                if !tile.pixels().any(|p| *p != first) {
                    continue;
                }
                if let Some(png) = encode_png(&tile) {
                    slots.push(slot);
                    built_tiles.push((format!("{sheet}/{slot}"), png));
                }
            }
        }
        if let Ok(mut guard) = self.tiles.write() {
            for (k, v) in built_tiles {
                guard.insert(k, v);
            }
        }
        if let Ok(mut guard) = self.sheet_slots.write() {
            guard.insert(sheet.to_string(), slots.clone());
        }
        slots
    }

    pub fn load_tile(&self, key: &str) -> Option<Vec<u8>> {
        if let Ok(guard) = self.tiles.read()
            && let Some(bytes) = guard.get(key)
        {
            return Some(bytes.clone());
        }
        let (sheet, _) = key.split_once('/')?;
        self.non_empty_slots(sheet);
        self.tiles.read().ok()?.get(key).cloned()
    }
}

/// Loads bundled art, fonts, and generated sprite/SVG textures.
pub struct CrystalAssets {
    root: PathBuf,
    has_disk_assets: bool,
    cache: RwLock<HashMap<String, Vec<u8>>>,
    pol_portraits: PolPortraitSource,
}

impl CrystalAssets {
    pub fn discover() -> Self {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent() {
                candidates.push(dir.join("assets"));
                if let Some(parent) = dir.parent() {
                    candidates.push(parent.join("assets"));
                    if let Some(grand) = parent.parent() {
                        candidates.push(grand.join("assets"));
                    }
                }
            }
        #[cfg(debug_assertions)]
        candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets"));
        candidates.push(PathBuf::from("assets"));

        let (root, has_disk_assets) = match candidates
            .into_iter()
            .find(|p| p.join("fonts").is_dir() && p.join("sky").is_dir())
        {
            Some(dir) => (dir, true),
            None => (PathBuf::from("assets"), false),
        };

        Self {
            root,
            has_disk_assets,
            cache: RwLock::new(HashMap::new()),
            pol_portraits: PolPortraitSource::default(),
        }
    }

    pub fn pol_portraits(&self) -> PolPortraitSource {
        self.pol_portraits.clone()
    }

    fn read_raw(&self, rel: &str) -> Option<Cow<'static, [u8]>> {
        if self.has_disk_assets
            && let Ok(bytes) = std::fs::read(self.root.join(rel))
        {
            return Some(Cow::Owned(bytes));
        }
        embedded_assets::get(rel).map(Cow::Borrowed)
    }

    fn load_rgba(&self, rel: &str) -> Option<RgbaImage> {
        let bytes = self.read_raw(rel)?;
        image::load_from_memory(&bytes).ok().map(|i| i.to_rgba8())
    }

    pub fn load_bundled_fonts(&self) -> Vec<Cow<'static, [u8]>> {
        let font_files = [
            "fonts/SourceSans3-Regular.ttf",
            "fonts/SourceSans3-Medium.ttf",
            "fonts/SourceSans3-Semibold.ttf",
            "fonts/SourceSans3-Bold.ttf",
            "fonts/SourceSerif4-It.ttf",
            "fonts/JetBrainsMono-Medium.ttf",
        ];
        font_files
            .iter()
            .filter_map(|rel| self.read_raw(rel))
            .collect()
    }

    fn build_virtual(&self, path: &str) -> Option<Vec<u8>> {
        if let Some(rest) = path.strip_prefix("icons/") {
            let name = rest.strip_suffix(".svg").unwrap_or(rest);
            return build_icon_svg(name).map(String::into_bytes);
        }
        if let Some(rest) = path.strip_prefix("ui/") {
            if let Some(png) = build_ui_png(rest) {
                return Some(png);
            }
            return build_ui_svg(rest).map(String::into_bytes);
        }
        if let Some(rest) = path.strip_prefix("crystal-cell/") {
            return self.slice_crystal_cell(rest);
        }
        if let Some(rest) = path.strip_prefix("sky-tinted/") {
            return self.tint_sky_mask(rest);
        }
        if let Some(rest) = path.strip_prefix("pol-portrait/") {
            return self.pol_portraits.load_tile(rest);
        }
        None
    }

    /// Slices exact cells from `assets/crystal/mark-48.png` (1x2) and `assets/crystal/lamps-132.png` (5x2).
    fn slice_crystal_cell(&self, key: &str) -> Option<Vec<u8>> {
        let parts: Vec<&str> = key.split('/').collect();
        match parts.as_slice() {
            ["mark", mode] => {
                let row = if *mode == "light" { 1 } else { 0 };
                let img = self.load_rgba("crystal/mark-48.png")?;
                let w = img.width();
                let cell_h = img.height() / 2;
                let sub = image::imageops::crop_imm(&img, 0, row * cell_h, w, cell_h).to_image();
                encode_png(&sub)
            }
            ["lamp", mode, state] => {
                let row = if *mode == "light" { 1 } else { 0 };
                let col = match *state {
                    "off" => 0,
                    "ready" => 1,
                    "game" => 2,
                    "code" => 3,
                    "error" => 4,
                    _ => 1,
                };
                let img = self.load_rgba("crystal/lamps-132.png")?;
                let cell_w = img.width() / 5;
                let cell_h = img.height() / 2;
                let sub =
                    image::imageops::crop_imm(&img, col * cell_w, row * cell_h, cell_w, cell_h)
                        .to_image();
                encode_png(&sub)
            }
            _ => None,
        }
    }

    /// Applies Crystal's RGB tint + optional left-edge fade mask to alpha-mask PNGs.
    fn tint_sky_mask(&self, key: &str) -> Option<Vec<u8>> {
        let parts: Vec<&str> = key.split('/').collect();
        let [phase, kind] = parts.as_slice() else {
            return None;
        };

        if (*phase == "chronicle-dark" || *phase == "chronicle-light") && *kind == "crowd" {
            let mut img = self.load_rgba("sky/crowd-1290.png")?;
            let (w, h) = img.dimensions();
            let wf = w.max(1) as f32;
            let hf = h.max(1) as f32;
            let tint: [u8; 3] = if *phase == "chronicle-light" {
                [0x24, 0x1F, 0x1A]
            } else {
                [0xE4, 0xE0, 0xD8]
            };
            for (x, y, px) in img.enumerate_pixels_mut() {
                px[0] = tint[0];
                px[1] = tint[1];
                px[2] = tint[2];
                // Horizontal fade over left 22% and bottom dissolve.
                let fx = ((x as f32 / wf) / 0.22).clamp(0.0, 1.0);
                let sx = fx * fx * (3.0 - 2.0 * fx);
                let fy = ((1.0 - (y as f32 / hf)) / 0.28).clamp(0.0, 1.0);
                let sy = fy * fy * (3.0 - 2.0 * fy);
                px[3] = ((px[3] as f32) * sx * sy).round() as u8;
            }
            return encode_png(&img);
        }

        let (file, rgb_tint): (String, [u8; 3]) = match *kind {
            "crowd" => {
                let solid = matches!(*phase, "dawn" | "day" | "dusk");
                let fname = if solid {
                    "sky/crowd-solid-1720.png"
                } else {
                    "sky/crowd-1720.png"
                };
                let tint = match *phase {
                    "night" => [0x04, 0x07, 0x0D],
                    "dawn" => [0x0B, 0x0A, 0x16],
                    "day" => [0x06, 0x10, 0x1F],
                    "dusk" => [0x0A, 0x0A, 0x1C],
                    _ => [0x23, 0x4B, 0x69], // light
                };
                (fname.to_string(), tint)
            }
            "soft" => {
                let tint = if *phase == "light" {
                    [0xF2, 0xEC, 0xE0]
                } else {
                    [0x0D, 0x0F, 0x14]
                };
                (format!("sky/soft-{phase}.png"), tint)
            }
            "fade" => {
                let tint = if *phase == "light" {
                    [0xF2, 0xEC, 0xE0]
                } else {
                    [0x0D, 0x0F, 0x14]
                };
                (format!("sky/fade-{phase}.png"), tint)
            }
            _ => return None,
        };

        let mut img = self.load_rgba(&file)?;
        for px in img.pixels_mut() {
            px[0] = rgb_tint[0];
            px[1] = rgb_tint[1];
            px[2] = rgb_tint[2];
        }
        encode_png(&img)
    }
}

fn encode_png(img: &RgbaImage) -> Option<Vec<u8>> {
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, ImageFormat::Png).ok()?;
    Some(buf.into_inner())
}

impl AssetSource for CrystalAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Ok(guard) = self.cache.read()
            && let Some(bytes) = guard.get(path) {
                return Ok(Some(Cow::Owned(bytes.clone())));
            }

        if let Some(bytes) = self.build_virtual(path) {
            if let Ok(mut guard) = self.cache.write() {
                guard.insert(path.to_string(), bytes.clone());
            }
            return Ok(Some(Cow::Owned(bytes)));
        }

        if !self.has_disk_assets {
            return Ok(embedded_assets::get(path).map(Cow::Borrowed));
        }

        let full = self.root.join(path);
        match std::fs::read(&full) {
            Ok(bytes) => {
                if let Ok(mut guard) = self.cache.write() {
                    guard.insert(path.to_string(), bytes.clone());
                }
                Ok(Some(Cow::Owned(bytes)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(embedded_assets::get(path).map(Cow::Borrowed))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut names = BTreeSet::new();
        if self.has_disk_assets {
            let dir = self.root.join(path);
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        let prefix = path.trim_matches('/');
        for &entry in embedded_assets::ALL_PATHS {
            let rest = if prefix.is_empty() {
                Some(entry)
            } else {
                entry
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_prefix('/'))
            };
            if let Some(rest) = rest
                && let Some(child) = rest.split('/').next()
                && !child.is_empty()
            {
                names.insert(child.to_string());
            }
        }
        Ok(names.into_iter().map(SharedString::from).collect())
    }
}

/// 24-unit monochrome SVG icon set.
fn build_icon_svg(name: &str) -> Option<String> {
    if name == "discord" {
        return Some(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 127.14 96.36"><path fill="#FFFFFF" fill-rule="evenodd" d="M107.7,8.07A105.15,105.15,0,0,0,81.47,0a72.06,72.06,0,0,0-3.36,6.83A97.68,97.68,0,0,0,49,6.83,72.37,72.37,0,0,0,45.64,0,105.89,105.89,0,0,0,19.39,8.09C2.79,32.65-1.71,56.6.54,80.21h0A105.73,105.73,0,0,0,32.71,96.36,77.7,77.7,0,0,0,39.6,85.25a68.42,68.42,0,0,1-10.85-5.18c.91-.66,1.8-1.34,2.66-2a75.57,75.57,0,0,0,64.32,0c.87.71,1.76,1.39,2.66,2a68.68,68.68,0,0,1-10.87,5.19,77,77,0,0,0,6.89,11.1A105.25,105.25,0,0,0,126.6,80.22h0C129.24,52.84,122.09,29.11,107.7,8.07ZM42.45,65.69C36.18,65.69,31,60,31,53s5-12.74,11.43-12.74S54,46,53.89,53,48.84,65.69,42.45,65.69Zm42.24,0C78.41,65.69,73.25,60,73.25,53s5-12.74,11.44-12.74S96.23,46,96.12,53,91.08,65.69,84.69,65.69Z"/></svg>"##.to_string());
    }
    if name == "play-tri" {
        return Some(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 16"><path fill="#FFFFFF" d="M1 1.2C1 0.4 1.8 0 2.5 0.4L13.2 7.2C13.8 7.6 13.8 8.4 13.2 8.8L2.5 15.6C1.8 16 1 15.6 1 14.8Z"/></svg>"##.to_string());
    }
    if name == "more" {
        return Some(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M5.5 10.5 7 12 5.5 13.5 4 12ZM12 10.5 13.5 12 12 13.5 10.5 12ZM18.5 10.5 20 12 18.5 13.5 17 12Z"/></svg>"##.to_string());
    }

    let stroke_d = match name {
        "sun" => "M10 8H14L16 10V14L14 16H10L8 14V10Z M12 3V5.5M12 18.5V21M3 12H5.5M18.5 12H21M5.5 5.5 7 7M17 17 18.5 18.5M5.5 18.5 7 17M17 7 18.5 5.5",
        "moon" => "M15.5 3.5C9.5 2.5 4 7 4 12.5C4 18 9 21.5 14 20C17 19.5 19.5 17 20 14C16 15.5 11.5 12.5 11.5 8.5C11.5 6.5 13 4.5 15.5 3.5Z",
        "eye" => "M3 12 7 7H17L21 12 17 17H7ZM12 9 15 12 12 15 9 12Z",
        "eye-off" => "M3 12 6.5 7.5M9 7H17L21 12 18.5 15M16 17H7L3 12M11 10 9 12 12 15 13.5 13.5M4 4 20 20",
        "plus" => "M7 12H17M12 7V17",
        "search" => "M8 4H13L17 8V13L13 17H8L4 13V8ZM16 16 20.5 20.5",
        "external-link" => "M11 5H6L4.5 6.5V18L6 19.5H17.5L19 18V13M13 4.5H19.5V11M19.5 4.5 10.5 13.5",
        "refresh" => "M19.5 9 17 5.5H9L5.5 9V11M19.5 4.5V9H15M4.5 15 7 18.5H15L18.5 15V13M4.5 19.5V15H9",
        "power" => "M12 3V12M7.5 5.5 4.5 8.5V16L8 19.5H16L19.5 16V8.5L16.5 5.5",
        "check" => "M4.4 12.6 9.6 17.8 19.8 7.6",
        "minus" => "M6 12H18",
        "chevron-down" => "M6.5 9.5 12 15 17.5 9.5",
        "chevron-right" => "M9.5 6.5 15 12 9.5 17.5",
        "window" => "M4 5.5H20V18.5H4ZM4 9.5H20",
        "grid" => "M4 4H10.5V10.5H4ZM13.5 4H20V10.5H13.5ZM4 13.5H10.5V20H4ZM13.5 13.5H20V20H13.5Z",
        "keyboard" => "M3.5 6.5H20.5V17.5H3.5ZM7 10H8M11 10H13M16 10H17M8 14H16",
        "shield" => "M12 3.5 19 6.5V12C19 16.5 15.8 19.6 12 20.8 8.2 19.6 5 16.5 5 12V6.5Z",
        "archive" => "M4 5H20V9H4ZM5.5 9V19H18.5V9M10 13H14",
        "chip" => "M7 7H17V17H7ZM9.5 3.5V7M14.5 3.5V7M9.5 17V20.5M14.5 17V20.5M3.5 9.5H7M3.5 14.5H7M17 9.5H20.5M17 14.5H20.5",
        "clock" => "M12 4A8 8 0 1 0 12 20A8 8 0 1 0 12 4ZM12 8V12L15 14",
        "monitor" => "M3.5 5H20.5V16H3.5ZM9 19.5H15M12 16V19.5",
        "volume" => "M4.5 9.5H8.5L13.5 5.5V18.5L8.5 14.5H4.5ZM16.5 9.5C18 10.8 18 13.2 16.5 14.5M19 7C21.5 9.8 21.5 14.2 19 17",
        "gamepad" => "M6.5 8H17.5L20 15.5C20.3 16.8 19.3 18 18 18L15 15H9L6 18C4.7 18 3.7 16.8 4 15.5ZM8.5 10.5V13.5M7 12H10M15.5 11H15.6M17 12.5H17.1",
        "folder" => "M3.5 6.5H9.5L11.5 8.5H20.5V18H3.5Z",
        "download" => "M12 4V15M7.5 11 12 15.5 16.5 11M4.5 19H19.5",
        "alert" => "M12 4 20.5 19H3.5ZM12 9.5V13.5M12 16.5H12.01",
        "mail" => "M3.5 6.5H20.5V17.5H3.5ZM3.5 7 12 13 20.5 7",
        "ban" => "M12 4A8 8 0 1 0 12 20A8 8 0 1 0 12 4ZM6.5 6.5 17.5 17.5",
        "send" => "M20.5 4 10.5 14M20.5 4 14 20.5 10.5 14 4 10.5Z",
        "users" => "M9 11A3.5 3.5 0 1 0 9 4A3.5 3.5 0 1 0 9 11ZM3.5 19.5C3.5 16.2 6 14 9 14C12 14 14.5 16.2 14.5 19.5M16 11A2.8 2.8 0 1 0 16 5.4M16 14.2C18.4 14.5 20.5 16.4 20.5 19.5",
        "user-minus" => "M9.5 11A3.5 3.5 0 1 0 9.5 4A3.5 3.5 0 1 0 9.5 11ZM3.5 19.5C3.5 16.2 6.2 14 9.5 14C12.8 14 15.5 16.2 15.5 19.5M16 11H21",
        "user-plus" => "M9.5 11A3.5 3.5 0 1 0 9.5 4A3.5 3.5 0 1 0 9.5 11ZM3.5 19.5C3.5 16.2 6.2 14 9.5 14C12.8 14 15.5 16.2 15.5 19.5M18.5 8.5V13.5M16 11H21",
        "sliders" => "M4 7H20M4 12H20M4 17H20M9 5V9M15 10V14M11 15V19",
        "edit" => "M4.5 19.5H8.5L19 9 15 5 4.5 15.5ZM13 7 17 11",
        "trash" => "M4.5 6.5H19.5M9 6.5V4.5H15V6.5M6.5 6.5V19.5H17.5V6.5M10 10.5V15.5M14 10.5V15.5",
        "win-min" => "M6 12H18",
        "win-max" => "M6.5 6.5H17.5V17.5H6.5Z",
        "win-close" => "M7 7 17 17M7 17 17 7",
        _ => return None,
    };

    Some(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{stroke_d}" fill="none" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>"##
    ))
}

/// Generates virtual UI textures:
/// - 112-degree faceted Play button (`play-facet-{dark,light}.png`)
/// - Dithered atmospheric wash (`chronicle-wash-{dark,light}.png`)
/// - Bottom dissolve strip (`chronicle-fade-{dark,light}.png`)
fn build_ui_png(rest: &str) -> Option<Vec<u8>> {
    if rest == "chronicle-wash-dark.png" || rest == "chronicle-wash-light.png" {
        let light = rest.contains("light");
        let (w, h) = (1120u32, 420u32);
        let mut img = RgbaImage::new(w, h);
        let wf = w as f32;
        let hf = h as f32;
        for y in 0..h {
            let yn = y as f32 / hf;
            let base: [f32; 3] = if light {
                if yn < 0.62 {
                    let t = yn / 0.62;
                    [236.0 + 5.0 * t, 228.0 + 6.0 * t, 213.0 + 11.0 * t]
                } else {
                    let t = (yn - 0.62) / 0.38;
                    [241.0 + 1.0 * t, 234.0 + 2.0 * t, 224.0]
                }
            } else if yn < 0.58 {
                let t = yn / 0.58;
                [18.0 - 4.0 * t, 23.0 - 6.0 * t, 34.0 - 10.0 * t]
            } else {
                let t = (yn - 0.58) / 0.42;
                [14.0 - 1.0 * t, 17.0 - 2.0 * t, 24.0 - 4.0 * t]
            };
            let end_fade = ((1.0 - yn) / 0.34).clamp(0.0, 1.0);
            let end_smooth = end_fade * end_fade * (3.0 - 2.0 * end_fade);

            for x in 0..w {
                let xn = x as f32 / wf;
                let dx1 = (xn - 0.68) / 0.56;
                let dy1 = (yn - 0.22) / 0.72;
                let d1 = (dx1 * dx1 + dy1 * dy1).sqrt();
                let a1 = (1.0 - (d1 / 0.78).clamp(0.0, 1.0)).powf(1.55)
                    * if light { 0.25 } else { 0.34 }
                    * end_smooth;

                let dx2 = (xn - 0.84) / 0.42;
                let dy2 = (yn - 0.58) / 0.54;
                let d2 = (dx2 * dx2 + dy2 * dy2).sqrt();
                let a2 = (1.0 - (d2 / 0.72).clamp(0.0, 1.0)).powf(1.65)
                    * if light { 0.22 } else { 0.20 }
                    * end_smooth;

                let (c1, c2): ([f32; 3], [f32; 3]) = if light {
                    ([68.0, 138.0, 204.0], [198.0, 150.0, 70.0])
                } else {
                    ([62.0, 136.0, 206.0], [218.0, 184.0, 118.0])
                };

                let hash = (((x.wrapping_mul(374761393) ^ y.wrapping_mul(668265263)) >> 16) & 255)
                    as f32
                    / 255.0
                    - 0.5;
                let mut rgb_out = base;
                for i in 0..3 {
                    rgb_out[i] = rgb_out[i] * (1.0 - a1) + c1[i] * a1;
                    rgb_out[i] = rgb_out[i] * (1.0 - a2) + c2[i] * a2;
                    rgb_out[i] = (rgb_out[i] + hash * 0.75).clamp(0.0, 255.0);
                }
                img.put_pixel(
                    x,
                    y,
                    image::Rgba([
                        rgb_out[0].round() as u8,
                        rgb_out[1].round() as u8,
                        rgb_out[2].round() as u8,
                        255,
                    ]),
                );
            }
        }

        // Two anti-aliased Bezier ribbon arcs (gold + ice).
        let draw_arc = |img: &mut RgbaImage,
                        p0: (f32, f32),
                        p1: (f32, f32),
                        p2: (f32, f32),
                        p3: (f32, f32),
                        col: [f32; 3],
                        alpha_max: f32| {
            let steps = 1600usize;
            for i in 0..=steps {
                let t = i as f32 / steps as f32;
                let u = 1.0 - t;
                let bx = u * u * u * p0.0
                    + 3.0 * u * u * t * p1.0
                    + 3.0 * u * t * t * p2.0
                    + t * t * t * p3.0;
                let by = u * u * u * p0.1
                    + 3.0 * u * u * t * p1.1
                    + 3.0 * u * t * t * p2.1
                    + t * t * t * p3.1;
                let x_min = (bx - 2.0).floor() as i32;
                let x_max = (bx + 2.0).ceil() as i32;
                let y_min = (by - 2.0).floor() as i32;
                let y_max = (by + 2.0).ceil() as i32;
                for py in y_min..=y_max {
                    if py < 0 || py >= h as i32 {
                        continue;
                    }
                    let yn = py as f32 / hf;
                    let fade_b = ((1.0 - yn) / 0.22).clamp(0.0, 1.0);
                    for px in x_min..=x_max {
                        if px < 0 || px >= w as i32 {
                            continue;
                        }
                        let dist = ((px as f32 - bx).powi(2) + (py as f32 - by).powi(2)).sqrt();
                        let cov = (1.0 - (dist / 1.15)).clamp(0.0, 1.0);
                        if cov <= 0.0 {
                            continue;
                        }
                        let a = (cov * alpha_max * fade_b * 0.45).clamp(0.0, 1.0);
                        let p = img.get_pixel_mut(px as u32, py as u32);
                        for c in 0..3 {
                            p[c] = (p[c] as f32 * (1.0 - a) + col[c] * a).round() as u8;
                        }
                    }
                }
            }
        };

        let (gold_rgb, ice_rgb, g_a, i_a) = if light {
            ([130.0, 90.0, 24.0], [22.0, 104.0, 176.0], 0.26, 0.18)
        } else {
            ([223.0, 193.0, 132.0], [98.0, 194.0, 250.0], 0.24, 0.16)
        };
        draw_arc(
            &mut img,
            (-40.0, 305.0),
            (240.0, 265.0),
            (520.0, 105.0),
            (1160.0, 55.0),
            gold_rgb,
            g_a,
        );
        draw_arc(
            &mut img,
            (-20.0, 332.0),
            (300.0, 290.0),
            (580.0, 150.0),
            (1160.0, 118.0),
            ice_rgb,
            i_a,
        );

        return encode_png(&img);
    }

    if rest == "gold-rule-dark.png" || rest == "gold-rule-light.png" {
        let light = rest.contains("light");
        let col: [u8; 3] = if light {
            [0x82, 0x5A, 0x18]
        } else {
            [0xDF, 0xC1, 0x84]
        };
        let (w, h) = (320u32, 2u32);
        let mut img = RgbaImage::new(w, h);
        for x in 0..w {
            let t = 1.0 - (x as f32 / (w - 1) as f32);
            let s = t * t * (3.0 - 2.0 * t);
            let a = (s * if light { 148.0 } else { 140.0 }).round() as u8;
            for y in 0..h {
                img.put_pixel(x, y, image::Rgba([col[0], col[1], col[2], a]));
            }
        }
        return encode_png(&img);
    }

    let (c0, c1, c2, c3): ([f32; 3], [f32; 3], [f32; 3], [f32; 3]) = match rest {
        "play-facet-dark.png" => (
            [0x72 as f32, 0xCE as f32, 0xFC as f32],
            [0x56 as f32, 0xBC as f32, 0xF8 as f32],
            [0x2F as f32, 0x89 as f32, 0xD0 as f32],
            [0x25 as f32, 0x76 as f32, 0xBA as f32],
        ),
        "play-facet-light.png" => (
            [0x23 as f32, 0x7E as f32, 0xC8 as f32],
            [0x1A as f32, 0x6F as f32, 0xB8 as f32],
            [0x14 as f32, 0x5B as f32, 0x98 as f32],
            [0x10 as f32, 0x4E as f32, 0x85 as f32],
        ),
        _ => return None,
    };

    let (w, h) = (640u32, 112u32);
    let mut img = RgbaImage::new(w, h);
    let wf = w as f32;
    let hf = h as f32;
    // 112-degree 34% diagonal facet cut.
    let split = wf * 0.5 - 0.16 * (0.927 * wf + 0.375 * hf) / 0.927;
    let lean = 0.4045 * hf * 0.5;

    for y in 0..h {
        let yf = y as f32 + 0.5;
        let cut_x = split + lean * (1.0 - 2.0 * (yf / hf));
        for x in 0..w {
            let xf = x as f32 + 0.5;
            let t = ((xf * 0.927 + yf * 0.375) / (wf * 0.927 + hf * 0.375)).clamp(0.0, 1.0);
            let left_col = [
                c0[0] + (c1[0] - c0[0]) * t,
                c0[1] + (c1[1] - c0[1]) * t,
                c0[2] + (c1[2] - c0[2]) * t,
            ];
            let right_col = [
                c2[0] + (c3[0] - c2[0]) * t,
                c2[1] + (c3[1] - c2[1]) * t,
                c2[2] + (c3[2] - c2[2]) * t,
            ];
            let mix = (xf - cut_x + 0.5).clamp(0.0, 1.0);
            let r = (left_col[0] * (1.0 - mix) + right_col[0] * mix).round() as u8;
            let g = (left_col[1] * (1.0 - mix) + right_col[1] * mix).round() as u8;
            let b = (left_col[2] * (1.0 - mix) + right_col[2] * mix).round() as u8;
            img.put_pixel(x, y, image::Rgba([r, g, b, 255]));
        }
    }
    encode_png(&img)
}

/// Generates lunar phase disc SVGs.
fn build_ui_svg(rest: &str) -> Option<String> {
    let inner = rest.strip_prefix("moon/")?.strip_suffix(".svg")?;
    let mut it = inner.split('/');
    let pct: f32 = it.next()?.parse().ok()?;
    let waxing = it.next()? == "1";
    Some(build_moon_svg(pct, waxing))
}

/// Builds a 28x28 SVG path of the lit lunar hemisphere for a phase percentage (0..100).
fn build_moon_svg(pct: f32, waxing: bool) -> String {
    let frac = (pct / 100.0).clamp(0.0, 1.0);
    let r = 14.0_f32;
    let rx = (r * (1.0 - 2.0 * frac).abs()).max(0.15);
    let outer_sweep = if waxing { 1 } else { 0 };
    let inner_sweep = if (waxing && frac >= 0.5) || (!waxing && frac < 0.5) {
        1
    } else {
        0
    };
    let d = if frac <= 0.01 {
        String::new()
    } else if frac >= 0.99 {
        "M14 0 A14 14 0 1 1 13.99 0 Z".to_string()
    } else {
        format!(
            "M14 0 A14 14 0 0 {outer_sweep} 14 28 A{rx:.2} 14 0 0 {inner_sweep} 14 0 Z"
        )
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28"><path d="{d}" fill="#FFFFFF"/></svg>"##
    )
}
