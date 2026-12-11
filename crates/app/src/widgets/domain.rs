use crate::theme::SkylineTheme;
use crate::{CrystalApp, Page};
use crystal_core::locale::{fmt, status};
use crystal_core::{
    is_japanese, monitor_for_point, t, AccountView, AppSnapshot, EngineAction, HookUpdateState,
    MonitorInfo,
};
use crystal_ipc::{EcoMode, Telemetry};
use gpui_kit::*;

/// Async native OS file/folder picker (with Linux `zenity`/`kdialog` fallback when
/// `xdg-desktop-portal` FileChooser is absent on minimal Wayland/X11 compositors).
pub fn spawn_path_picker(
    files: bool,
    directories: bool,
    prompt: &'static str,
    cx: &mut Context<CrystalApp>,
    on_pick: impl FnOnce(&mut CrystalApp, std::path::PathBuf, &mut Context<CrystalApp>) + 'static,
) {
    let localized_prompt = t(prompt);
    let accept_prompt = if cfg!(target_os = "windows") {
        localized_prompt
    } else {
        t("Select")
    };
    let rx = cx.prompt_for_paths(PathPromptOptions {
        files,
        directories,
        multiple: false,
        prompt: Some(accept_prompt.into()),
    });
    cx.spawn(async move |this, cx| match rx.await {
        Ok(Ok(Some(paths))) => {
            if let Some(path) = paths.into_iter().next() {
                let _ = this.update(cx, |app, cx| on_pick(app, path, cx));
            }
        }
        Ok(Ok(None)) => {}
        #[cfg(not(target_os = "windows"))]
        portal_fail => {
            let portal_err = match portal_fail {
                Ok(Err(e)) => e.to_string(),
                Err(e) => e.to_string(),
                Ok(Ok(_)) => String::new(),
            };
            let fallback = cx
                .background_executor()
                .spawn(async move { linux_fallback_path_dialog(files, directories, localized_prompt) })
                .await;
            match fallback {
                Ok(Some(path)) => {
                    let _ = this.update(cx, |app, cx| on_pick(app, path, cx));
                }
                Ok(None) => {}
                Err(fb_err) => {
                    let _ = this.update(cx, |app, cx| {
                        let msg = if is_japanese() {
                            format!(
                                "ファイル選択ダイアログを開けませんでした ({portal_err}; {fb_err})。xdg-desktop-portal-gtk、xdg-desktop-portal-kde、zenity、または kdialog を導入してください。"
                            )
                        } else {
                            format!(
                                "File picker unavailable ({portal_err}; {fb_err}). Install xdg-desktop-portal-gtk, xdg-desktop-portal-kde, zenity, or kdialog."
                            )
                        };
                        app.push_ui_warn("system", msg);
                        cx.notify();
                    });
                }
            }
        }
        #[cfg(target_os = "windows")]
        Ok(Err(err)) => {
            let _ = this.update(cx, |app, cx| {
                let msg = if is_japanese() {
                    format!("ファイル選択ダイアログを開けませんでした: {err}")
                } else {
                    format!("Could not open file picker: {err}")
                };
                app.push_ui_warn("system", msg);
                cx.notify();
            });
        }
        #[cfg(target_os = "windows")]
        Err(_) => {}
    })
    .detach();
}

#[cfg(not(target_os = "windows"))]
fn linux_fallback_path_dialog(
    files: bool,
    directories: bool,
    title: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    use std::process::{Command, Stdio};

    let dir_only = directories && !files;
    let mut zenity = Command::new("zenity");
    zenity
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .arg("--file-selection")
        .arg(format!("--title={title}"));
    if dir_only {
        zenity.arg("--directory");
    }
    match zenity.output() {
        Ok(out) if out.status.success() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            let trimmed = raw.trim();
            return Ok((!trimmed.is_empty()).then(|| std::path::PathBuf::from(trimmed)));
        }
        Ok(_) => return Ok(None),
        Err(_) => {}
    }

    let mut kdialog = Command::new("kdialog");
    kdialog
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .arg(if dir_only {
            "--getexistingdirectory"
        } else {
            "--getopenfilename"
        })
        .arg(".")
        .args(["--title", title]);
    match kdialog.output() {
        Ok(out) if out.status.success() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| std::path::PathBuf::from(trimmed)))
        }
        Ok(_) => Ok(None),
        Err(e) => Err(if is_japanese() {
            format!("zenity / kdialog が見つかりません: {e}")
        } else {
            format!("zenity/kdialog not found: {e}")
        }),
    }
}


/// Shared 4-option EcoMode selector builder used across Features → Clients and Account Sheet.
pub fn eco_mode_options(eco: EcoMode) -> [(&'static str, EcoMode, bool); 4] {
    let cur_bg_fps = eco.target_fps();
    let eco_fps = EcoMode::EcoFps {
        target_fps: cur_bg_fps.unwrap_or(15),
    };
    let zero_gpu = EcoMode::ZeroGpu {
        target_fps: cur_bg_fps.unwrap_or(12),
    };
    let ghost = EcoMode::Ghost {
        target_fps: cur_bg_fps.unwrap_or(10),
    };
    [
        (status::eco_mode_label(EcoMode::Full), EcoMode::Full, matches!(eco, EcoMode::Full)),
        (status::eco_mode_label(eco_fps), eco_fps, matches!(eco, EcoMode::EcoFps { .. })),
        (status::eco_mode_label(zero_gpu), zero_gpu, matches!(eco, EcoMode::ZeroGpu { .. })),
        (status::eco_mode_label(ghost), ghost, matches!(eco, EcoMode::Ghost { .. })),
    ]
}

/// Resolves verified/fallback asset memory pool badge text and status for an active game account.
pub fn asset_pool_badge(
    acc: &AccountView,
    verified_suffix: &'static str,
    fallback_suffix: &'static str,
) -> Option<(String, bool)> {
    let mib = acc.telemetry.asset_pool_mib;
    if mib == 0 {
        return None;
    }
    if acc.telemetry.asset_pool_verified && mib >= 512 {
        Some((fmt::pool_badge_label(mib, true, verified_suffix), true))
    } else if !acc.telemetry.asset_pool_verified && acc.effective_asset_pool.is_extended() {
        Some((fmt::pool_badge_label(mib, false, fallback_suffix), false))
    } else {
        None
    }
}

/// Formats core live host telemetry metrics (`fps`, `draw`, `CPU`, `MB`) into display fragments.
pub fn format_live_telemetry_parts(telem: &Telemetry, include_eco_label: bool) -> Vec<String> {
    let mut parts = Vec::new();
    if include_eco_label {
        parts.push(status::eco_state_short_label(telem.eco_state).to_string());
    }
    if telem.fps > 0.05 {
        if include_eco_label {
            parts.push(format!("{:.1} fps", telem.fps));
        } else {
            parts.push(format!("{:.0} fps", telem.fps));
        }
        if is_japanese() {
            parts.push(format!("描画 {:.1}", telem.draw_fps));
        } else {
            parts.push(format!("{:.1} draw", telem.draw_fps));
        }
    }
    if telem.cpu_percent > 0.05 {
        parts.push(format!("{:.1}% CPU", telem.cpu_percent));
    }
    if telem.ram_mb > 0 {
        parts.push(format!("{} MB", telem.ram_mb));
    }
    parts
}

/// Resolves an account's logical window dimensions on the monitor containing `(x, y)`.
pub fn resolve_account_window_logical_size(
    acc: &AccountView,
    monitors: &[MonitorInfo],
    x: i32,
    y: i32,
) -> (u32, u32) {
    acc.window_size.unwrap_or_else(|| {
        let (rw, rh) = acc.resolution;
        if let Some(m) = monitor_for_point(monitors, x + 64, y + 64) {
            let (lw, lh) = m.physical_to_logical(rw, rh);
            (lw.min(m.width as u32), lh.min(m.height as u32))
        } else {
            (rw, rh)
        }
    })
}

/// Shared launch state for "Open Windower 4" / "Needs .NET 4.8" buttons across rail, sheet, and clients.
#[derive(Debug, Clone, Copy)]
pub struct WindowerLaunchState {
    pub running: bool,
    pub updating: bool,
    pub needs_dotnet: bool,
}

impl WindowerLaunchState {
    pub fn from_snapshot(snap: &AppSnapshot) -> Self {
        Self {
            running: snap
                .tool_install_job
                .as_ref()
                .is_some_and(|j| j.active && j.tool_name == "Windower 4"),
            updating: matches!(snap.windower_update, HookUpdateState::Updating { .. }),
            needs_dotnet: cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready,
        }
    }

    pub fn is_busy(self) -> bool {
        self.running || self.updating
    }

    pub fn button_label(self) -> &'static str {
        if self.updating {
            t("Updating Windower…")
        } else if self.running {
            t("Windower running…")
        } else if self.needs_dotnet {
            t("Install .NET 4.8")
        } else {
            t("Open Windower 4")
        }
    }

    pub fn dispatch(self, this: &mut CrystalApp, close_sheet: bool, cx: &mut Context<CrystalApp>) {
        if self.is_busy() {
            return;
        }
        if self.needs_dotnet {
            if close_sheet {
                this.close_sheet(cx);
            }
            this.clear_transient_inputs();
            this.page = Page::Settings;
            this.settings_tab = crate::settings_page::SettingsTab::System;
            cx.notify();
        } else {
            this.dispatch(EngineAction::RunWindowerSetup, cx);
        }
    }
}

const PORTRAIT_EMBLEMS_EN: &[(&str, &str, u16)] = &[
    ("WAR", "Warrior", 8),
    ("MNK", "Monk", 26),
    ("WHM", "White Mage", 195),
    ("BLM", "Black Mage", 265),
    ("RDM", "Red Mage", 352),
    ("THF", "Thief", 142),
    ("PLD", "Paladin", 212),
    ("DRK", "Dark Knight", 285),
    ("BST", "Beastmaster", 38),
    ("BRD", "Bard", 174),
    ("RNG", "Ranger", 112),
    ("SAM", "Samurai", 340),
    ("NIN", "Ninja", 232),
    ("DRG", "Dragoon", 204),
    ("SMN", "Summoner", 158),
    ("BLU", "Blue Mage", 208),
    ("COR", "Corsair", 22),
    ("PUP", "Puppetmaster", 315),
    ("DNC", "Dancer", 332),
    ("SCH", "Scholar", 190),
    ("GEO", "Geomancer", 136),
    ("RUN", "Rune Fencer", 184),
    ("CRF", "Crafter / Mule", 46),
];

const PORTRAIT_EMBLEMS_JA: &[(&str, &str, u16)] = &[
    ("WAR", "戦士", 8),
    ("MNK", "モンク", 26),
    ("WHM", "白魔道士", 195),
    ("BLM", "黒魔道士", 265),
    ("RDM", "赤魔道士", 352),
    ("THF", "シーフ", 142),
    ("PLD", "ナイト", 212),
    ("DRK", "暗黒騎士", 285),
    ("BST", "獣使い", 38),
    ("BRD", "吟遊詩人", 174),
    ("RNG", "狩人", 112),
    ("SAM", "侍", 340),
    ("NIN", "忍者", 232),
    ("DRG", "竜騎士", 204),
    ("SMN", "召喚士", 158),
    ("BLU", "青魔道士", 208),
    ("COR", "コルセア", 22),
    ("PUP", "からくり士", 315),
    ("DNC", "踊り子", 332),
    ("SCH", "学者", 190),
    ("GEO", "風水士", 136),
    ("RUN", "魔導剣士", 184),
    ("CRF", "合成・倉庫", 46),
];

/// Locale-aware FFXI job and craft emblems table (derefs transparently to `&[(&str, &str, u16)]`).
#[derive(Clone, Copy)]
pub struct PortraitEmblems;

impl PortraitEmblems {
    #[inline]
    fn as_slice(self) -> &'static [(&'static str, &'static str, u16)] {
        if is_japanese() {
            PORTRAIT_EMBLEMS_JA
        } else {
            PORTRAIT_EMBLEMS_EN
        }
    }
}

impl std::ops::Deref for PortraitEmblems {
    type Target = [(&'static str, &'static str, u16)];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl IntoIterator for PortraitEmblems {
    type Item = &'static (&'static str, &'static str, u16);
    type IntoIter = std::slice::Iter<'static, (&'static str, &'static str, u16)>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

pub const PORTRAIT_EMBLEMS: PortraitEmblems = PortraitEmblems;

pub fn portrait_badge(code: &str, size: f32, theme: SkylineTheme) -> Div {
    if let Some(rest) = code.strip_prefix("pol:")
        && let Some((sheet, slot)) = rest.split_once(':')
    {
        let radius = (size * 0.24).max(5.0);
        return div()
            .w(px(size))
            .h(px(size))
            .flex_shrink_0()
            .rounded(px(radius))
            .overflow_hidden()
            .border_1()
            .border_color(theme.ice.opacity(0.45))
            .bg(theme.field)
            .child(
                img(SharedString::from(format!("pol-portrait/{sheet}/{slot}")))
                    .w(px(size))
                    .h(px(size))
                    .rounded(px((radius - 1.0).max(0.0)))
                    .object_fit(ObjectFit::Cover),
            );
    }
    let hue = PORTRAIT_EMBLEMS
        .iter()
        .find(|(c, _, _)| c.eq_ignore_ascii_case(code))
        .map(|&(_, _, h)| h)
        .unwrap_or(204);
    let bg = hsla(
        (hue as f32) / 360.0,
        0.52,
        if theme.light { 0.44 } else { 0.34 },
        1.0,
    );
    let border = hsla(
        (hue as f32) / 360.0,
        0.60,
        if theme.light { 0.34 } else { 0.56 },
        0.65,
    );
    div()
        .w(px(size))
        .h(px(size))
        .flex_shrink_0()
        .rounded(px(size * 0.5))
        .border_1()
        .border_color(border)
        .bg(bg)
        .flex()
        .items_center()
        .justify_center()
        .font_family(SkylineTheme::FONT_MONO)
        .text_size(px((size * 0.34).max(8.0)))
        .font_weight(FontWeight::BOLD)
        .text_color(rgb(0xFFFFFF))
        .child(code.to_ascii_uppercase())
}
