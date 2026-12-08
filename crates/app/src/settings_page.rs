use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, danger_btn, hbetween, hstack, icon, left_toggle_row, mono_txt,
    progress_bar, redact_sensitive_text, redact_user_path, spawn_path_picker, subnav_item,
    toggle_row, toggle_switch, txt, vstack,
};
use crate::{open_url_in_browser, CrystalApp};
use crystal_core::gamepad::{
    PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_GUIDE,
    PAD_LB, PAD_LT, PAD_LTHUMB, PAD_RB, PAD_RT, PAD_RTHUMB, PAD_START, PAD_X, PAD_Y,
};
use crystal_core::{
    ffxi_code_to_pad_bit, ffxi_slot_label, format_ffxi_code_for_family, prereq_plan,
    pulse_gamepad_vibration, AppSnapshot, ComponentHealth, EngineAction, GamepadSnapshot,
    PadPreset, PrereqComponent, PrereqJobProgress, ReleaseUpdateState, UiLanguage,
    XIrisUpdateState, ASHITA_OFFICIAL_URL, FFXI_XINPUT_DEFAULT_PADSIN, RESHADE_OFFICIAL_URL,
    WINDOWER_OFFICIAL_URL, XIRIS_OFFICIAL_URL,
};
use crystal_ipc::GraphicsWrapper;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Synthetic bit for DualSense Touchpad / Xbox Share mashing inside the interactive bench.
pub const PAD_TOUCH: u32 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControllerFamily {
    #[default]
    DualSense,
    Xbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickDragKind {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy)]
pub struct StickDrag {
    pub kind: StickDragKind,
    pub origin_x: f32,
    pub origin_y: f32,
    pub moved: bool,
}

#[derive(Debug, Clone)]
pub struct PadBenchState {
    pub family: ControllerFamily,
    pub sim_mask: u32,
    pub sim_ls: (f32, f32),
    pub sim_rs: (f32, f32),
    pub sim_lt: f32,
    pub sim_rt: f32,
    pub stick_drag: Option<StickDrag>,
    pub mash_count: u32,
    pub last_event: String,
    /// Active FFXI `padsin000` action slot waiting for a physical button press or stage click.
    pub remap_slot: Option<usize>,
    /// Selected controller slot when 2+ gamepads are connected simultaneously.
    pub selected_pad_slot: Option<u32>,
    /// Live connected controllers `(slot, label, is_playstation)` (only shown when >= 2 connected).
    pub connected_pads: Vec<(u32, &'static str, bool)>,
}

impl Default for PadBenchState {
    fn default() -> Self {
        Self {
            family: ControllerFamily::DualSense,
            sim_mask: 0,
            sim_ls: (0.0, 0.0),
            sim_rs: (0.0, 0.0),
            sim_lt: 0.0,
            sim_rt: 0.0,
            stick_drag: None,
            mash_count: 0,
            last_event: "Click any button to mash, drag sticks 360°, or plug in a gamepad".into(),
            remap_slot: None,
            selected_pad_slot: None,
            connected_pads: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    Graphics,
    SoundInterface,
    Controller,
    #[default]
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsDropdown {
    Language,
    AccountProfile,
    Wrapper,
    WindowMode,
    Resolution,
    MenuResolution,
    BgResolution,
    MipMapping,
    TextureComp,
    MapComp,
    EnvAnim,
    FontType,
}

/// Transient UI-only Settings page state passed into `render_settings_page`.
pub struct SettingsUiState<'a> {
    pub active_tab: SettingsTab,
    pub open_dropdown: Option<SettingsDropdown>,
    pub prereq_confirm: Option<PrereqComponent>,
    pub confirm_remove_wrapper: Option<GraphicsWrapper>,
    pub companion_arg_edit: Option<&'a (std::path::PathBuf, String)>,
    pub live_gamepad: GamepadSnapshot,
    pub pad_bench: &'a PadBenchState,
    pub window_width: f32,
}

/// Two-column Settings workspace (Graphics, Sound & interface, Controller, System).
pub fn render_settings_page(
    snap: &AppSnapshot,
    ui: SettingsUiState<'_>,
    theme: SkylineTheme,
    page_x: Pixels,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let SettingsUiState {
        active_tab,
        open_dropdown,
        prereq_confirm,
        confirm_remove_wrapper,
        companion_arg_edit,
        live_gamepad,
        pad_bench,
        window_width,
    } = ui;
    let nav_items = [
        (SettingsTab::Graphics, "icons/monitor.svg", "Graphics"),
        (SettingsTab::SoundInterface, "icons/volume.svg", "Sound & interface"),
        (SettingsTab::Controller, "icons/gamepad.svg", "Controller"),
        (SettingsTab::System, "icons/chip.svg", "System"),
    ];

    vstack(20.0)
        .id("settings-page-root")
        .flex_1()
        .min_h_0()
        .px(page_x)
        .pt(px(28.0))
        .pb(px(24.0))
        .child(
            hbetween(16.0)
                .child(bold_txt(24.0, theme.ink, "Settings"))
                .child(
                    hstack(18.0)
                        .child(
                            hstack(10.0)
                                .id("settings-header-privacy")
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| this.dispatch(EngineAction::TogglePrivacy, cx)))
                                .child(toggle_switch(snap.settings.privacy_mode, theme))
                                .child(txt(13.0, theme.sub, "Privacy mode")),
                        )
                        .child({
                            let lang_open = open_dropdown == Some(SettingsDropdown::Language);
                            let langs = [
                                (UiLanguage::System, "System"),
                                (UiLanguage::English, "English"),
                                (UiLanguage::Japanese, "日本語 (Beta)"),
                            ];
                            let lang_label = langs.iter().find(|(l, _)| *l == snap.settings.language).map(|(_, s)| *s).unwrap_or("System");
                            hstack(8.0)
                                .relative()
                                .child(txt(12.5, theme.sub, "Language"))
                                .child(
                                    hbetween(6.0)
                                        .id("settings-header-language")
                                        .w(px(154.0))
                                        .h(px(34.0))
                                        .px(px(12.0))
                                        .rounded(px(8.0))
                                        .border_1()
                                        .border_color(if lang_open { theme.ice } else { theme.line })
                                        .bg(theme.field)
                                        .hover(|s| s.bg(theme.fill))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::Language, cx)))
                                        .child(txt(13.0, theme.ink, lang_label))
                                        .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.sub)),
                                )
                                .when(lang_open, |el| {
                                    el.child(
                                        deferred(
                                            vstack(2.0)
                                                .id("settings-lang-popover")
                                                .occlude()
                                                .absolute()
                                                .top(px(38.0))
                                                .right_0()
                                                .w(px(164.0))
                                                .p(px(4.0))
                                                .rounded(px(8.0))
                                                .border_1()
                                                .border_color(theme.line)
                                                .bg(theme.rail)
                                                .children(langs.into_iter().enumerate().map(|(i, (lang, label))| {
                                                    dropdown_item(
                                                        SharedString::from(format!("hdr-lang-{i}")),
                                                        label,
                                                        snap.settings.language == lang,
                                                        theme,
                                                        cx.listener(move |this, _, _, cx| {
                                                            this.settings_dropdown = None;
                                                            this.dispatch(EngineAction::SetLanguage(lang), cx);
                                                        }),
                                                    )
                                                })),
                                        )
                                        .with_priority(20),
                                    )
                                })
                        }),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .gap(px(28.0))
                .child(
                    vstack(6.0)
                        .w(px(220.0))
                        .flex_shrink_0()
                        .children(nav_items.into_iter().map(|(tab, ico, title)| {
                            subnav_item(
                                SharedString::from(format!("set-nav-{title}")),
                                ico,
                                title,
                                None,
                                active_tab == tab,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    this.clear_transient_inputs();
                                    this.settings_tab = tab;
                                    cx.notify();
                                }),
                            )
                        })),
                )
                .child(
                    div()
                        .id("settings-content-scroll")
                        .flex_1()
                        .min_w_0()
                        .overflow_y_scroll()
                        .pr(px(8.0))
                        .child(
                            div().w_full().max_w(px(1220.0)).child(match active_tab {
                                SettingsTab::Graphics => render_graphics_pane(snap, open_dropdown, confirm_remove_wrapper, theme, cx).into_any_element(),
                                SettingsTab::SoundInterface => render_sound_pane(snap, open_dropdown, theme, cx).into_any_element(),
                                SettingsTab::Controller => render_controller_pane(snap, open_dropdown, live_gamepad, pad_bench, window_width, theme, cx).into_any_element(),
                                SettingsTab::System => render_system_pane(snap, prereq_confirm, companion_arg_edit, theme, cx).into_any_element(),
                            }),
                        ),
                ),
        )
}

fn toggle_dd(this: &mut CrystalApp, dd: SettingsDropdown, cx: &mut Context<CrystalApp>) {
    this.settings_dropdown = (this.settings_dropdown != Some(dd)).then_some(dd);
    cx.notify();
}

#[inline]
fn hairline(theme: SkylineTheme) -> Div {
    div().h(px(1.0)).w_full().bg(theme.hairline)
}

fn render_settings_for_bar(
    snap: &AppSnapshot,
    acc: &crystal_core::AccountView,
    open_dd: Option<SettingsDropdown>,
    reset_action: Option<EngineAction>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let can_switch = snap.accounts.len() > 1;
    let picker_open = can_switch && open_dd == Some(SettingsDropdown::AccountProfile);
    let badge_text = format!("Virtual profile · {}", acc.display_name);
    card(16.0, 12.0, theme)
        .child(
            hbetween(12.0)
                .child(
                    hstack(10.0)
                        .relative()
                        .child(txt(12.5, theme.sub, "Settings for"))
                        .child(if can_switch {
                            hstack(6.0)
                                .id("set-bar-acc-trigger")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(if picker_open { theme.ice } else { theme.line })
                                .bg(theme.field)
                                .hover(move |s| s.bg(theme.fill2))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    toggle_dd(this, SettingsDropdown::AccountProfile, cx);
                                }))
                                .child(bold_txt(12.5, theme.ink, badge_text))
                                .child(icon("icons/chevron-down.svg", 11.0, 11.0, theme.sub))
                                .into_any_element()
                        } else {
                            bold_txt(12.5, theme.ink, badge_text)
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(7.0))
                                .border_1()
                                .border_color(theme.line)
                                .bg(theme.field)
                                .into_any_element()
                        })
                        .when(picker_open, |el| {
                            el.child(
                                deferred(
                                    vstack(2.0)
                                        .id("set-bar-acc-popover")
                                        .occlude()
                                        .absolute()
                                        .top(px(34.0))
                                        .left(px(78.0))
                                        .min_w(px(220.0))
                                        .p(px(4.0))
                                        .rounded(px(8.0))
                                        .border_1()
                                        .border_color(theme.line)
                                        .bg(theme.rail)
                                        .children(snap.accounts.iter().map(|candidate| {
                                            let c_idx = candidate.index;
                                            dropdown_item(
                                                SharedString::from(format!("set-bar-acc-{c_idx}")),
                                                candidate.display_name.clone(),
                                                c_idx == acc.index,
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.settings_dropdown = None;
                                                    this.dispatch(EngineAction::SelectAccount(c_idx), cx);
                                                }),
                                            )
                                        })),
                                )
                                .with_priority(20),
                            )
                        }),
                )
                .child(
                    hstack(14.0)
                        .when_some(reset_action, |r, action| {
                            r.child(
                                bold_txt(12.5, theme.sub, "Restore defaults")
                                    .id("set-bar-reset")
                                    .hover(|s| s.text_color(theme.ink))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.settings_dropdown = None;
                                        this.dispatch(action.clone(), cx);
                                    })),
                            )
                        })
                        .child(action_btn("set-bar-backup", "Back up now", false, theme, cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::CreateBackupNow, cx);
                        }))),
                ),
        )
        .child(txt(11.5, theme.faint, "Applied in-process by 32-bit pol.exe — zero HKLM registry writes or UAC prompts. Saved automatically."))
}

fn decode_gamma_step(raw_opt: Option<u32>) -> u32 {
    match raw_opt {
        None | Some(0) => 5,
        Some(v) if v <= 10 => v, // migrate legacy raw 1..=10 integer step
        Some(bits) => {
            let f = f32::from_bits(bits);
            if f.is_finite() {
                ((f.clamp(-1.0, 1.0) / 0.2) + 5.0).round().clamp(0.0, 10.0) as u32
            } else {
                5
            }
        }
    }
}

fn encode_gamma_step(step: u32) -> u32 {
    let clamped = step.min(10);
    if clamped == 5 {
        0u32
    } else {
        ((clamped as f32 - 5.0) * 0.2).to_bits()
    }
}

fn render_graphics_pane(
    snap: &AppSnapshot,
    open_dd: Option<SettingsDropdown>,
    confirm_remove_wrapper: Option<GraphicsWrapper>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let active_inst = acc
        .and_then(|a| snap.installations.iter().find(|i| i.id == a.install_id))
        .or_else(|| snap.installations.first());

    let res_presets = [
        ("1280 × 720", 1280u32, 720u32),
        ("1280 × 800", 1280, 800),
        ("1600 × 900", 1600, 900),
        ("1920 × 1080", 1920, 1080),
        ("2560 × 1440", 2560, 1440),
        ("3440 × 1440", 3440, 1440),
        ("3840 × 2160", 3840, 2160),
    ];
    let menu_res_presets: [(&str, Option<(u32, u32)>); 4] = [
        ("Auto (match display)", None),
        ("1280 × 720", Some((1280, 720))),
        ("1920 × 1080", Some((1920, 1080))),
        ("2560 × 1440", Some((2560, 1440))),
    ];
    let win_modes = [
        (3u32, "Borderless fullscreen"),
        (2, "Borderless windowed"),
        (1, "Windowed"),
        (0, "Fullscreen"),
    ];
    let bg_presets = [
        (1024u32, "1024 × 1024"),
        (2048, "2048 × 2048"),
        (4096, "4096 × 4096 · recommended"),
    ];
    let mip_presets = [
        (6u32, "Level 6 (best)"),
        (5, "Level 5"),
        (4, "Level 4"),
        (3, "Level 3"),
        (2, "Level 2"),
        (1, "Level 1"),
        (0, "Off"),
    ];
    let tex_presets = [
        (2u32, "Uncompressed (best)"),
        (1, "High"),
        (0, "Low"),
    ];
    let map_presets = [(1u32, "Uncompressed (sharper)"), (0, "Compressed")];
    let env_presets = [(0u32, "Off"), (1, "Normal"), (2, "Smooth")];

    #[cfg(target_os = "windows")]
    let empty_gfx_desc = "Graphics wrapper (dgVoodoo2 / XIris / Native DirectX 8) and per-account resolution settings appear once an account or installation is configured.";
    #[cfg(not(target_os = "windows"))]
    let empty_gfx_desc = "Graphics wrapper (DXVK / dgVoodoo2 / XIris) and per-account resolution settings appear once an account or installation is configured.";

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(pane_title("Graphics", theme))
        .when(active_inst.is_none() && acc.is_none(), |el| {
            el.child(empty_account_settings_card(
                "Add an account or install FINAL FANTASY XI first",
                empty_gfx_desc,
                theme,
                cx,
            ))
        })
        // Wrapper selector (Windows: dgVoodoo2 / XIris / Native D3D8; Linux/other: DXVK / dgVoodoo2 / XIris / Native D3D8)
        .when_some(active_inst, |el, inst| {
            let inst_id = inst.id.clone();
            #[cfg(target_os = "windows")]
            let (wrappers, wrapper_desc, default_wrapper_label) = (
                [
                    (
                        GraphicsWrapper::DgVoodoo2,
                        "dgVoodoo2 (DirectX 8 → D3D11 · Recommended)",
                    ),
                    (
                        GraphicsWrapper::XIris,
                        "XIris (DirectX 8 → D3D12 · Experimental)",
                    ),
                    (GraphicsWrapper::Native, "Native DirectX 8"),
                ],
                "Translates DirectX 8 via dgVoodoo2 (D3D11), XIris (experimental D3D12 engine), or Native DirectX 8.",
                "Native DirectX 8",
            );
            #[cfg(not(target_os = "windows"))]
            let (wrappers, wrapper_desc, default_wrapper_label) = (
                [
                    (GraphicsWrapper::DxvkD3d8, "DXVK (DirectX 8 → Vulkan)"),
                    (GraphicsWrapper::DgVoodoo2, "dgVoodoo2 (DirectX 8 → D3D11)"),
                    (
                        GraphicsWrapper::XIris,
                        "XIris (DirectX 8 → D3D12 · Experimental)",
                    ),
                    (GraphicsWrapper::Native, "Native DirectX 8"),
                ],
                "Draws DirectX 8 through Vulkan (DXVK), Direct3D 11 (dgVoodoo2), or experimental Direct3D 12 (XIris).",
                "DXVK",
            );
            let cur_label = wrappers
                .iter()
                .find(|(w, _)| *w == inst.wrapper)
                .map(|(_, l)| *l)
                .unwrap_or(default_wrapper_label);
            let open = open_dd == Some(SettingsDropdown::Wrapper);
            el.child(
                div()
                    .p(px(16.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.hairline)
                    .bg(theme.fill)
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(dropdown_setting_row(
                        "set-wrap-dd",
                        &format!("Graphics wrapper ({})", inst.name),
                        wrapper_desc,
                        cur_label,
                        open,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.settings_dropdown =
                                if this.settings_dropdown == Some(SettingsDropdown::Wrapper) {
                                    None
                                } else {
                                    Some(SettingsDropdown::Wrapper)
                                };
                            cx.notify();
                        }),
                    ))
                    .when(open, |card| {
                        card.child(dropdown_list_box(
                            wrappers.into_iter().enumerate().map(|(i, (w, label))| {
                                let iid = inst_id.clone();
                                dropdown_item(
                                    SharedString::from(format!("set-wrap-{i}")),
                                    label,
                                    inst.wrapper == w,
                                    theme,
                                    cx.listener(move |this, _, _, cx| {
                                        this.settings_dropdown = None;
                                        this.dispatch(
                                            EngineAction::SetInstallWrapper {
                                                install_id: iid.clone(),
                                                wrapper: w,
                                            },
                                            cx,
                                        );
                                    }),
                                )
                            }),
                            theme,
                        ))
                    })
                    .when(inst.wrapper == GraphicsWrapper::DgVoodoo2, |el| {
                        let dg_job = snap.dg_job.as_ref();
                        let dg_busy = dg_job.is_some_and(|j| j.active);
                        let reshade_label = snap
                            .settings
                            .reshade_preset_name
                            .clone()
                            .or_else(|| snap.reshade_preset_staged.then(|| "CrystalPreset.ini".into()))
                            .unwrap_or_else(|| "No preset staged".into());
                        el.child(
                            vstack(10.0)
                                .pt(px(10.0))
                                .border_t_1()
                                .border_color(theme.hairline)
                                .child(
                                    hstack(8.0)
                                        .flex_wrap()
                                        .child(action_btn(
                                            "set-dgvoodoo-install",
                                            if dg_busy {
                                                "Installing dgVoodoo2…"
                                            } else if snap.dgvoodoo_installed {
                                                "Re-sync dgVoodoo2"
                                            } else {
                                                "Install dgVoodoo2"
                                            },
                                            !snap.dgvoodoo_installed && !dg_busy,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                if !dg_busy {
                                                    this.dispatch(EngineAction::InstallDgVoodoo, cx);
                                                }
                                            }),
                                        ))
                                        .when(snap.dgvoodoo_installed && !dg_busy, |r| {
                                            r.child(action_btn("set-dgvoodoo-cpl", "Open dgVoodooCpl.exe", false, theme, cx.listener(|this, _, _, cx| {
                                                this.dispatch(EngineAction::OpenDgVoodooCpl, cx);
                                            })))
                                        })
                                        .child(action_btn("set-dgvoodoo-conf", "Import dgVoodoo.conf…", false, theme, cx.listener(|_, _, _, cx| {
                                            spawn_path_picker(true, false, "Select dgVoodoo.conf", cx, |app, p, cx| {
                                                app.dispatch(EngineAction::SetDgVoodooConfig(Some(p)), cx);
                                            });
                                        })))
                                        .when(snap.dgvoodoo_installed, |r| {
                                            let r = r.child(action_btn("set-dgvoodoo-reset", "Reset config", false, theme, cx.listener(|this, _, _, cx| {
                                                this.dispatch(EngineAction::SetDgVoodooConfig(None), cx);
                                            })));
                                            if confirm_remove_wrapper == Some(GraphicsWrapper::DgVoodoo2) {
                                                r.child(danger_btn("set-dgvoodoo-remove-yes", "Confirm remove", theme, cx.listener(|this, _, _, cx| {
                                                    this.confirm_remove_wrapper = None;
                                                    this.dispatch(EngineAction::RemoveDgVoodoo, cx);
                                                })))
                                                .child(action_btn("set-dgvoodoo-remove-no", "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                                    this.confirm_remove_wrapper = None;
                                                    cx.notify();
                                                })))
                                            } else {
                                                r.child(action_btn("set-dgvoodoo-remove", "Remove", false, theme, cx.listener(|this, _, _, cx| {
                                                    this.confirm_remove_wrapper = Some(GraphicsWrapper::DgVoodoo2);
                                                    cx.notify();
                                                })))
                                            }
                                        }),
                                )
                                .when_some(dg_job, |col, job| {
                                    let accent = if job.error.is_some() { theme.warn } else { theme.ice };
                                    col.child(
                                        vstack(6.0)
                                            .p(px(10.0))
                                            .rounded(px(8.0))
                                            .border_1()
                                            .border_color(accent.opacity(0.35))
                                            .bg(theme.field)
                                            .child(
                                                hbetween(8.0)
                                                    .child(bold_txt(12.0, accent, job.error.clone().unwrap_or_else(|| job.step.clone())))
                                                    .when(job.active, |r| r.child(mono_txt(11.0, theme.sub, format!("{}%", job.percent)))),
                                            )
                                            .when(job.active, |b| b.child(progress_bar(job.percent, 4.0, theme.ice, theme.seg))),
                                    )
                                })
                                .child(
                                    vstack(8.0)
                                        .pt(px(10.0))
                                        .border_t_1()
                                        .border_color(theme.hairline)
                                        .child(
                                            hbetween(12.0)
                                                .child(
                                                    vstack(1.5)
                                                        .child(bold_txt(13.0, theme.ink, "ReShade"))
                                                        .child(txt(11.5, theme.sub, format!("Preset: {reshade_label}"))),
                                                )
                                                .child(
                                                    div()
                                                        .id("set-reshade-toggle")
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.dispatch(EngineAction::ToggleReShade, cx);
                                                        }))
                                                        .child(toggle_switch(snap.settings.reshade_enabled, theme)),
                                                ),
                                        )
                                        .child(
                                            hstack(8.0)
                                                .flex_wrap()
                                                .child(action_btn("set-reshade-preset", "Choose preset…", false, theme, cx.listener(|_, _, _, cx| {
                                                    spawn_path_picker(true, false, "Select ReShade .ini preset", cx, |app, p, cx| {
                                                        app.dispatch(EngineAction::SetReShadePreset(p), cx);
                                                    });
                                                })))
                                                .child(action_btn("set-reshade-folder", "Open wrapper folder", false, theme, cx.listener(|this, _, _, cx| {
                                                    this.dispatch(EngineAction::OpenDgVoodooFolder, cx);
                                                })))
                                                .child(action_btn("set-reshade-site", "ReShade.me ↗", false, theme, |_, _, cx| {
                                                    open_url_in_browser(RESHADE_OFFICIAL_URL, cx);
                                                })),
                                        ),
                                ),
                        )
                    })
                    .when(inst.wrapper == GraphicsWrapper::XIris, |el| {
                        let xi_job = snap.xiris_job.as_ref();
                        let xi_busy = xi_job.is_some_and(|j| j.active);
                        let xi_checking = snap.xiris_update == XIrisUpdateState::Checking;
                        let installed_ver = snap
                            .xiris_version
                            .clone()
                            .unwrap_or_else(|| "installed".into());
                        let (available_tag, release_notes_url) = match &snap.xiris_update {
                            XIrisUpdateState::Available(rel) => {
                                (Some(rel.tag.clone()), Some(rel.html_url.clone()))
                            }
                            _ => (None, None),
                        };
                        let (status_line, status_color) = if !snap.xiris_installed {
                            (
                                "Not installed · downloads the latest official release from KraturLabs/XIris (SHA-256 verified).".to_string(),
                                theme.sub,
                            )
                        } else {
                            match &snap.xiris_update {
                                XIrisUpdateState::Available(rel) => (
                                    format!("Installed {installed_ver} · Update available: {}", rel.tag),
                                    theme.ice,
                                ),
                                XIrisUpdateState::UpToDate { version } => (
                                    format!("Installed {version} · Up to date with KraturLabs/XIris"),
                                    theme.sub,
                                ),
                                XIrisUpdateState::Checking => (
                                    format!("Installed {installed_ver} · Checking GitHub releases…"),
                                    theme.sub,
                                ),
                                XIrisUpdateState::Failed(err) => (
                                    format!("Installed {installed_ver} · Update check failed: {err}"),
                                    theme.warn,
                                ),
                                XIrisUpdateState::Idle => (
                                    format!("Installed {installed_ver} · Auto-checks GitHub releases on launch"),
                                    theme.sub,
                                ),
                            }
                        };
                        let primary_label = if xi_busy {
                            "Installing XIris…".to_string()
                        } else if let Some(ref tag) = available_tag {
                            if snap.xiris_installed {
                                format!("Update to {tag}")
                            } else {
                                format!("Install XIris {tag}")
                            }
                        } else if snap.xiris_installed {
                            "Re-sync XIris".to_string()
                        } else {
                            "Install XIris (latest)".to_string()
                        };
                        let primary_accent =
                            !xi_busy && (!snap.xiris_installed || available_tag.is_some());
                        let addon_status_text = {
                            let mut parts = Vec::new();
                            if snap.windower_detected {
                                parts.push(if snap.xiris_addons.windower_installed {
                                    "Windower 4: installed (//xiris)"
                                } else {
                                    "Windower 4: not installed"
                                });
                            }
                            if snap.ashita_detected {
                                parts.push(if snap.xiris_addons.ashita_installed {
                                    "Ashita v4: installed (/xiris)"
                                } else {
                                    "Ashita v4: not installed"
                                });
                            }
                            if parts.is_empty() {
                                "Optional in-game panel for RT lighting, GI, DLSS/FSR — configure Windower 4 or Ashita v4 to install.".to_string()
                            } else {
                                format!("{} · auto-updates with XIris", parts.join(" · "))
                            }
                        };
                        let any_addon_installed = snap.xiris_addons.windower_installed
                            || snap.xiris_addons.ashita_installed;
                        let can_install_addons = snap.xiris_installed
                            && (snap.windower_detected || snap.ashita_detected);
                        #[cfg(target_os = "windows")]
                        let platform_note = "Experimental Direct3D 12 engine by KraturLabs (GPL-3.0). Crystal runs D3D8 hooks in passthrough mode (Eco draw-skipping bypassed) so XIris owns frame pacing and xiris-helper.exe. Multiboxing may have upstream issues.";
                        #[cfg(not(target_os = "windows"))]
                        let platform_note = "Experimental Direct3D 12 engine by KraturLabs (GPL-3.0) via VKD3D-Proton (VKD3D_CONFIG=dxr,dxr11). Crystal stages 32/64-bit cross-process D3D12 shims (named handles + shared DXR geometry buffers) and prefers Proton 11+ so RT shadows, GI bounce lighting, and AMD FSR can run on Linux.";

                        el.child(
                            vstack(10.0)
                                .pt(px(10.0))
                                .border_t_1()
                                .border_color(theme.hairline)
                                .child(
                                    hbetween(12.0)
                                        .child(
                                            vstack(1.5)
                                                .child(bold_txt(13.0, theme.ink, "XIris by KraturLabs"))
                                                .child(txt(11.5, status_color, status_line)),
                                        )
                                        .when_some(release_notes_url, |row, url| {
                                            row.child(action_btn(
                                                "set-xiris-notes",
                                                "Release notes ↗",
                                                false,
                                                theme,
                                                move |_, _, cx| {
                                                    open_url_in_browser(&url, cx);
                                                },
                                            ))
                                        }),
                                )
                                .child(
                                    hstack(8.0)
                                        .flex_wrap()
                                        .child(action_btn(
                                            "set-xiris-install",
                                            &primary_label,
                                            primary_accent,
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                if !xi_busy {
                                                    this.dispatch(EngineAction::InstallXIris, cx);
                                                }
                                            }),
                                        ))
                                        .when(snap.xiris_installed && !xi_busy, |r| {
                                            let r = r.child(action_btn(
                                                "set-xiris-check",
                                                if xi_checking {
                                                    "Checking…"
                                                } else {
                                                    "Check updates"
                                                },
                                                false,
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    if !xi_checking {
                                                        this.dispatch(
                                                            EngineAction::CheckXIrisUpdate,
                                                            cx,
                                                        );
                                                    }
                                                }),
                                            ));
                                            let r = r.child(action_btn(
                                                "set-xiris-folder",
                                                "Open folder",
                                                false,
                                                theme,
                                                cx.listener(|this, _, _, cx| {
                                                    this.dispatch(
                                                        EngineAction::OpenXIrisFolder,
                                                        cx,
                                                    );
                                                }),
                                            ));
                                            if confirm_remove_wrapper == Some(GraphicsWrapper::XIris) {
                                                r.child(danger_btn(
                                                    "set-xiris-remove-yes",
                                                    "Confirm remove",
                                                    theme,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.confirm_remove_wrapper = None;
                                                        this.dispatch(EngineAction::RemoveXIris, cx);
                                                    }),
                                                ))
                                                .child(action_btn(
                                                    "set-xiris-remove-no",
                                                    "Cancel",
                                                    false,
                                                    theme,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.confirm_remove_wrapper = None;
                                                        cx.notify();
                                                    }),
                                                ))
                                            } else {
                                                r.child(action_btn(
                                                    "set-xiris-remove",
                                                    "Remove",
                                                    false,
                                                    theme,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.confirm_remove_wrapper = Some(GraphicsWrapper::XIris);
                                                        cx.notify();
                                                    }),
                                                ))
                                            }
                                        })
                                        .child(action_btn(
                                            "set-xiris-site",
                                            "KraturLabs/XIris ↗",
                                            false,
                                            theme,
                                            |_, _, cx| {
                                                open_url_in_browser(XIRIS_OFFICIAL_URL, cx);
                                            },
                                        )),
                                )
                                .when_some(xi_job, |col, job| {
                                    let accent = if job.error.is_some() {
                                        theme.warn
                                    } else {
                                        theme.ice
                                    };
                                    col.child(
                                        vstack(6.0)
                                            .p(px(10.0))
                                            .rounded(px(8.0))
                                            .border_1()
                                            .border_color(accent.opacity(0.35))
                                            .bg(theme.field)
                                            .child(
                                                hbetween(8.0)
                                                    .child(bold_txt(
                                                        12.0,
                                                        accent,
                                                        job.error
                                                            .clone()
                                                            .unwrap_or_else(|| job.step.clone()),
                                                    ))
                                                    .when(job.active, |r| {
                                                        r.child(mono_txt(
                                                            11.0,
                                                            theme.sub,
                                                            format!("{}%", job.percent),
                                                        ))
                                                    }),
                                            )
                                            .when(job.active, |b| {
                                                b.child(progress_bar(
                                                    job.percent,
                                                    4.0,
                                                    theme.ice,
                                                    theme.seg,
                                                ))
                                            }),
                                    )
                                })
                                .child(
                                    vstack(8.0)
                                        .pt(px(10.0))
                                        .border_t_1()
                                        .border_color(theme.hairline)
                                        .child(
                                            hbetween(12.0)
                                                .child(
                                                    vstack(1.5)
                                                        .child(bold_txt(
                                                            13.0,
                                                            theme.ink,
                                                            "In-game settings addon (/xiris · //xiris)",
                                                        ))
                                                        .child(txt(
                                                            11.5,
                                                            theme.sub,
                                                            addon_status_text,
                                                        )),
                                                )
                                                .when(can_install_addons, |row| {
                                                    row.child(action_btn(
                                                        "set-xiris-addons",
                                                        if any_addon_installed {
                                                            "Refresh addon"
                                                        } else {
                                                            "Install addon"
                                                        },
                                                        !any_addon_installed,
                                                        theme,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.dispatch(
                                                                EngineAction::InstallXIrisAddons,
                                                                cx,
                                                            );
                                                        }),
                                                    ))
                                                }),
                                        )
                                        .child(txt(11.0, theme.sub, platform_note)),
                                ),
                        )
                    }),
            )
        })
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let bg_res = acc.virtual_dwords.get("0003").copied().unwrap_or(2048);
            // `0000` = Mip mapping (0 = Off, 1..=6 = Level 1..6; default 6)
            let mip = acc.virtual_dwords.get("0000").copied().unwrap_or(6);
            // `0017` = Bump mapping (0 = Off, 1 = On)
            let bump = acc.virtual_dwords.get("0017").copied().unwrap_or(1) != 0;
            // `0018` = Texture compression (0 = Low, 1 = High, 2 = Uncompressed)
            let tex = acc.virtual_dwords.get("0018").copied().unwrap_or(2);
            // `0019` = On-screen maps compression (0 = Compressed, 1 = Uncompressed)
            let map_comp = acc.virtual_dwords.get("0019").copied().unwrap_or(1);
            // `0011` = Environment animation (0 = Off, 1 = Normal, 2 = Smooth)
            let env = acc.virtual_dwords.get("0011").copied().unwrap_or(2);
            // `0028` = Gamma base (IEEE-754 f32 bits in [-1.0, +1.0], 0.0f = 0x00000000)
            let gamma_step = decode_gamma_step(acc.virtual_dwords.get("0028").copied());
            let gamma_val = (gamma_step as f32 - 5.0) * 0.2;
            // `0040` = Graphics stabilization (0 = Off, 1 = On)
            let gfx_stab = acc.virtual_dwords.get("0040").copied().unwrap_or(0) != 0;
            let cur_menu_res = match (
                acc.virtual_dwords.get("0037").copied(),
                acc.virtual_dwords.get("0038").copied(),
            ) {
                (Some(mw), Some(mh)) if mw > 0 && mh > 0 => Some((mw, mh)),
                _ => None,
            };

            let wm_label = win_modes
                .iter()
                .find(|(m, _)| *m == acc.window_mode)
                .map(|(_, l)| *l)
                .unwrap_or("Borderless fullscreen");
            let res_label = format!("{} × {}", acc.resolution.0, acc.resolution.1);
            let menu_label = menu_res_presets
                .iter()
                .find(|(_, sz)| *sz == cur_menu_res)
                .map(|(l, _)| l.to_string())
                .unwrap_or_else(|| match cur_menu_res {
                    Some((w, h)) => format!("{w} × {h}"),
                    None => "Auto (match display)".into(),
                });

            el
            .child(render_settings_for_bar(
                snap,
                acc,
                open_dd,
                Some(EngineAction::ResetAccountGraphicsDefaults(idx)),
                theme,
                cx,
            ))
            .child(
                card(16.0, 14.0, theme)
                    .child(card_heading("Display", "The game window and how large the interface is drawn.", theme))
                    .child(dropdown_setting_row("set-dd-wm", "Window mode", "How the game window sits on your desktop.", wm_label, open_dd == Some(SettingsDropdown::WindowMode), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::WindowMode, cx))))
                    .when(open_dd == Some(SettingsDropdown::WindowMode), |c| {
                        c.child(dropdown_list_box(win_modes.into_iter().map(|(mode, label)| {
                            dropdown_item(SharedString::from(format!("set-wm-{mode}")), label, acc.window_mode == mode, theme, cx.listener(move |this, _, _, cx| {
                                this.settings_dropdown = None;
                                this.dispatch(EngineAction::SetAccountWindowMode { idx, mode }, cx);
                            }))
                        }), theme))
                    })
                    .child(hairline(theme))
                    .child(dropdown_setting_row("set-dd-res", "Window resolution", "The size the game renders at.", &res_label, open_dd == Some(SettingsDropdown::Resolution), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::Resolution, cx))))
                    .when(open_dd == Some(SettingsDropdown::Resolution), |c| {
                        c.child(dropdown_list_box(res_presets.into_iter().enumerate().map(|(i, (label, width, height))| {
                            dropdown_item(SharedString::from(format!("set-res-{i}")), label, acc.resolution == (width, height), theme, cx.listener(move |this, _, _, cx| {
                                this.settings_dropdown = None;
                                this.dispatch(EngineAction::SetAccountResolution { idx, width, height }, cx);
                            }))
                        }), theme))
                    })
                    .child(hairline(theme))
                    .child(dropdown_setting_row("set-dd-mres", "Menu resolution", "The size menus are laid out at (Vanilla & Ashita UI scale).", &menu_label, open_dd == Some(SettingsDropdown::MenuResolution), theme, cx.listener(|this, _, _, cx| toggle_dd(this, SettingsDropdown::MenuResolution, cx))))
                    .when(open_dd == Some(SettingsDropdown::MenuResolution), |c| {
                        c.child(dropdown_list_box(menu_res_presets.into_iter().enumerate().map(|(i, (label, size))| {
                            dropdown_item(SharedString::from(format!("set-mres-{i}")), label, cur_menu_res == size, theme, cx.listener(move |this, _, _, cx| {
                                this.settings_dropdown = None;
                                this.dispatch(EngineAction::SetAccountMenuResolution { idx, size }, cx);
                            }))
                        }), theme))
                    }),
            )
            .child(
                card(16.0, 14.0, theme)
                    .child(card_heading("Brightness & performance", "Picture brightness and options for smoother play.", theme))
                    .child(
                        hbetween(16.0)
                            .child(
                                vstack(2.0)
                                    .child(txt(13.5, theme.ink, "Gamma").font_weight(FontWeight::MEDIUM))
                                    .child(txt(12.0, theme.sub, "Overall brightness. Click the value to reset to +0.00.")),
                            )
                            .child(
                                hstack(10.0)
                                    .child(stepped_slider("gamma-step", 0..=10, gamma_step, 16.0, theme, move |step, this, cx| {
                                        this.dispatch(EngineAction::SetAccountDword { idx, key: "0028".into(), value: encode_gamma_step(step) }, cx);
                                    }, cx))
                                    .child(
                                        mono_txt(12.5, theme.ink, format!("{gamma_val:+.2}"))
                                            .id("gamma-reset-val")
                                            .w(px(44.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .hover(|s| s.text_color(theme.ice))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.dispatch(EngineAction::SetAccountDword { idx, key: "0028".into(), value: 0 }, cx);
                                            })),
                                    ),
                            ),
                    )
                    .child(hairline(theme))
                    .child(dword_left_toggle("set-gfx-stab", "Graphics stabilization", "A compatibility option for drivers that flicker or stutter. Usually off.", idx, "0040", gfx_stab, theme, cx))
                    .child(hairline(theme))
                    .child(
                        vstack(2.0)
                            .child(txt(13.5, theme.ink, "Frame rate").font_weight(FontWeight::MEDIUM))
                            .child(txt(12.0, theme.sub, "Set by Windower, Ashita, or per-account Eco mode in Features → Clients.")),
                    ),
            )
            .child(
                card(16.0, 14.0, theme)
                    .child(card_heading("Image quality", "Texture and scenery detail. Higher settings use more video memory.", theme))
                    .child(dword_dropdown("Background resolution", "Detail of the surrounding scenery. 4096 suits most modern graphics cards.", "0003", bg_res, &bg_presets, SettingsDropdown::BgResolution, open_dd, idx, theme, cx))
                    .child(hairline(theme))
                    .child(dword_dropdown("Mip mapping", "Smooths textures in the distance to reduce shimmering.", "0000", mip, &mip_presets, SettingsDropdown::MipMapping, open_dd, idx, theme, cx))
                    .child(hairline(theme))
                    .child(dword_dropdown("Texture compression", "Uncompressed textures are the sharpest.", "0018", tex, &tex_presets, SettingsDropdown::TextureComp, open_dd, idx, theme, cx))
                    .child(hairline(theme))
                    .child(dword_dropdown("Map compression", "Uncompressed maps are easier to read.", "0019", map_comp, &map_presets, SettingsDropdown::MapComp, open_dd, idx, theme, cx))
                    .child(hairline(theme))
                    .child(dword_dropdown("Environment animation", "Moving water, foliage and other scenery.", "0011", env, &env_presets, SettingsDropdown::EnvAnim, open_dd, idx, theme, cx))
                    .child(hairline(theme))
                    .child(dword_left_toggle("set-bump-map", "Bump mapping", "Adds surface depth and lighting detail to terrain and stone.", idx, "0017", bump, theme, cx)),
            )
        })
}

fn render_sound_pane(
    snap: &AppSnapshot,
    open_dd: Option<SettingsDropdown>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let acc = snap.accounts.get(snap.selected_account);
    let font_presets = [(2u32, "Uncompressed (best)"), (1, "High"), (0, "Compressed")];
    vstack(16.0)
        .child(pane_title("Sound & interface", theme))
        .when(acc.is_none(), |el| {
            el.child(empty_account_settings_card(
                "Add an account to configure sound & interface",
                "Per-account audio channels, background sound, font compression, and opening movie preferences are stored per account.",
                theme,
                cx,
            ))
        })
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let dw = |k: &str, def: u32| acc.virtual_dwords.get(k).copied().unwrap_or(def);
            let max_snd = dw("0029", 20).clamp(12, 20);
            let bg_snd = dw("0035", 1) != 0;
            let full_res_shot = dw("0043", 1) != 0;
            let hw_mouse = dw("0021", 1) != 0;
            let font_type = dw("0036", 2);
            let intro_movie = dw("0022", 0) != 0;
            let simple_char = dw("0023", 0) != 0;

            el.child(render_settings_for_bar(
                snap,
                acc,
                open_dd,
                Some(EngineAction::ResetAccountSoundDefaults(idx)),
                theme,
                cx,
            ))
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading("Sound", "Music, effects and when the game plays them.", theme)))
                        .child(toggle_row("set-snd-en", "Sound", "All game music and sound effects.", acc.sound_enabled, theme, cx.listener(move |this, _, _, cx| {
                            this.dispatch(EngineAction::ToggleAccountSound(idx), cx);
                        })))
                        .child(
                            hbetween(16.0)
                                .px(px(16.0))
                                .py(px(14.0))
                                .border_b_1()
                                .border_color(theme.hairline)
                                .child(
                                    vstack(2.0)
                                        .child(bold_txt(14.0, theme.ink, "Maximum sounds"))
                                        .child(txt(12.0, theme.sub, "How many effects can play at once, from 12 to 20.")),
                                )
                                .child(
                                    hstack(12.0)
                                        .child(stepped_slider("snd-step", 12..=20, max_snd, 18.0, theme, move |v, this, cx| {
                                            this.dispatch(EngineAction::SetAccountDword { idx, key: "0029".into(), value: v }, cx);
                                        }, cx))
                                        .child(mono_txt(13.0, theme.ink, max_snd.to_string()).w(px(24.0)).font_weight(FontWeight::SEMIBOLD)),
                                ),
                        )
                        .child(dword_toggle("set-snd-bg", "Play sound in the background", "Keep the audio on while another window is in front.", idx, "0035", bg_snd, theme, cx)),
                )
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading("Screenshots", "Screenshot capture resolution.", theme)))
                        .child(dword_toggle("set-shot-fullres", "Save at display resolution", "Capture at the window's full size rather than the game's base size.", idx, "0043", full_res_shot, theme, cx)),
                )
                .child(
                    card(0.0, 0.0, theme)
                        .child(div().px(px(16.0)).pt(px(16.0)).pb(px(6.0)).child(card_heading("Interface", "The cursor, text and what you see as the game starts.", theme)))
                        .child(dword_toggle("set-hw-mouse", "Hardware mouse cursor", "Use the Windows cursor, which stays smooth at any frame rate.", idx, "0021", hw_mouse, theme, cx))
                        .child(div().px(px(16.0)).py(px(14.0)).border_b_1().border_color(theme.hairline).child(dword_dropdown("Font type", "How on-screen text is drawn. Uncompressed is the sharpest.", "0036", font_type, &font_presets, SettingsDropdown::FontType, open_dd, idx, theme, cx)))
                        .child(dword_toggle("set-opening-movie", "Opening movie", "Play the introduction movie when the game starts.", idx, "0022", intro_movie, theme, cx))
                        .child(dword_toggle("set-simple-char", "Simplified character creation", "Lighter visuals on the character creation screen.", idx, "0023", simple_char, theme, cx)),
                )
        })
}

struct PadPartSpec {
    id: &'static str,
    file: &'static str,
    lit_file: &'static str,
    label_ds: &'static str,
    label_xb: &'static str,
    bit: u32,
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
}

const DS_BUTTON_PARTS: &[PadPartSpec] = &[
    PadPartSpec { id: "y", file: "y.png", lit_file: "y_lit.png", label_ds: "Triangle (△)", label_xb: "Y", bit: PAD_Y, cx: 76.212, cy: 24.262, w: 5.278, h: 7.661 },
    PadPartSpec { id: "b", file: "b.png", lit_file: "b_lit.png", label_ds: "Circle (○)", label_xb: "B", bit: PAD_B, cx: 82.576, cy: 33.279, w: 5.278, h: 7.661 },
    PadPartSpec { id: "a", file: "a.png", lit_file: "a_lit.png", label_ds: "Cross (×)", label_xb: "A", bit: PAD_A, cx: 76.212, cy: 42.295, w: 5.278, h: 7.661 },
    PadPartSpec { id: "x", file: "x.png", lit_file: "x_lit.png", label_ds: "Square (□)", label_xb: "X", bit: PAD_X, cx: 70.000, cy: 33.279, w: 5.278, h: 7.661 },
    PadPartSpec { id: "touch", file: "touch.png", lit_file: "touch_lit.png", label_ds: "Touchpad", label_xb: "Share", bit: PAD_TOUCH, cx: 50.000, cy: 24.918, w: 21.944, h: 18.145 },
    PadPartSpec { id: "create", file: "create.png", lit_file: "create_lit.png", label_ds: "Create", label_xb: "View", bit: PAD_BACK, cx: 30.303, cy: 19.344, w: 2.222, h: 5.645 },
    PadPartSpec { id: "options", file: "options.png", lit_file: "options_lit.png", label_ds: "Options", label_xb: "Menu", bit: PAD_START, cx: 69.697, cy: 19.344, w: 2.222, h: 5.645 },
    PadPartSpec { id: "guide", file: "guide.png", lit_file: "guide_lit.png", label_ds: "PS Button", label_xb: "Xbox Guide", bit: PAD_GUIDE, cx: 50.000, cy: 50.820, w: 3.889, h: 5.645 },
    PadPartSpec { id: "l1", file: "l1.png", lit_file: "l1_lit.png", label_ds: "L1", label_xb: "LB", bit: PAD_LB, cx: 23.030, cy: 13.934, w: 8.889, h: 2.419 },
    PadPartSpec { id: "r1", file: "r1.png", lit_file: "r1_lit.png", label_ds: "R1", label_xb: "RB", bit: PAD_RB, cx: 76.970, cy: 13.934, w: 8.889, h: 2.419 },
];

const XB_BUTTON_PARTS: &[PadPartSpec] = &[
    PadPartSpec { id: "y", file: "y.png", lit_file: "y_lit.png", label_ds: "Triangle (△)", label_xb: "Y", bit: PAD_Y, cx: 73.478, cy: 24.848, w: 5.833, h: 8.140 },
    PadPartSpec { id: "b", file: "b.png", lit_file: "b_lit.png", label_ds: "Circle (○)", label_xb: "B", bit: PAD_B, cx: 79.674, cy: 33.333, w: 5.833, h: 8.140 },
    PadPartSpec { id: "a", file: "a.png", lit_file: "a_lit.png", label_ds: "Cross (×)", label_xb: "A", bit: PAD_A, cx: 73.478, cy: 41.970, w: 5.833, h: 8.140 },
    PadPartSpec { id: "x", file: "x.png", lit_file: "x_lit.png", label_ds: "Square (□)", label_xb: "X", bit: PAD_X, cx: 67.391, cy: 33.333, w: 5.833, h: 8.140 },
    PadPartSpec { id: "guide", file: "guide.png", lit_file: "guide_lit.png", label_ds: "PS Button", label_xb: "Xbox Guide", bit: PAD_GUIDE, cx: 50.000, cy: 20.606, w: 6.944, h: 9.690 },
    PadPartSpec { id: "create", file: "create.png", lit_file: "create_lit.png", label_ds: "Create", label_xb: "View", bit: PAD_BACK, cx: 43.261, cy: 32.879, w: 3.889, h: 5.426 },
    PadPartSpec { id: "options", file: "options.png", lit_file: "options_lit.png", label_ds: "Options", label_xb: "Menu", bit: PAD_START, cx: 56.739, cy: 32.879, w: 3.889, h: 5.426 },
    PadPartSpec { id: "touch", file: "touch.png", lit_file: "touch_lit.png", label_ds: "Touchpad", label_xb: "Share", bit: PAD_TOUCH, cx: 50.000, cy: 40.303, w: 4.722, h: 4.264 },
    PadPartSpec { id: "l1", file: "l1.png", lit_file: "l1_lit.png", label_ds: "L1", label_xb: "LB", bit: PAD_LB, cx: 28.043, cy: 15.000, w: 10.278, h: 2.713 },
    PadPartSpec { id: "r1", file: "r1.png", lit_file: "r1_lit.png", label_ds: "R1", label_xb: "RB", bit: PAD_RB, cx: 71.957, cy: 15.000, w: 10.278, h: 2.713 },
];

fn render_controller_pane(
    snap: &AppSnapshot,
    open_dd: Option<SettingsDropdown>,
    gp: GamepadSnapshot,
    bench: &PadBenchState,
    window_width: f32,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let compact_stage = window_width < 1420.0;
    let stack_columns = window_width < 1080.0;
    let acc = snap.accounts.get(snap.selected_account);
    let is_ds = bench.family == ControllerFamily::DualSense;
    let fam_dir = if is_ds { "dualsense" } else { "xbox" };
    let studio_bg: Hsla = if is_ds {
        rgb(0x17212D).into()
    } else {
        rgb(0x141A26).into()
    };

    // Combine physical XInput/evdev state with simulated mouse bench state.
    let live_mask = gp.buttons_mask | bench.sim_mask;
    let has = |bit: u32| (live_mask & bit) != 0;
    let (ls_x, ls_y) = if gp.connected && (gp.lx.abs() > 0.04 || gp.ly.abs() > 0.04) {
        (gp.lx.clamp(-1.0, 1.0), gp.ly.clamp(-1.0, 1.0))
    } else {
        bench.sim_ls
    };
    let (rs_x, rs_y) = if gp.connected && (gp.rx.abs() > 0.04 || gp.ry.abs() > 0.04) {
        (gp.rx.clamp(-1.0, 1.0), gp.ry.clamp(-1.0, 1.0))
    } else {
        bench.sim_rs
    };
    let lt_val = gp
        .lt
        .max(bench.sim_lt)
        .max(if has(PAD_LT) { 1.0 } else { 0.0 })
        .clamp(0.0, 1.0);
    let rt_val = gp
        .rt
        .max(bench.sim_rt)
        .max(if has(PAD_RT) { 1.0 } else { 0.0 })
        .clamp(0.0, 1.0);

    // Stage dimensions matching assets/controller/{dualsense,xbox}/ aspect ratios.
    let (stage_w, stage_h, base_w, base_h) = match (is_ds, compact_stage) {
        (true, true) => (320.0_f32, 220.44_f32, 720.0_f32, 496.0_f32),
        (true, false) => (468.0_f32, 322.4_f32, 720.0_f32, 496.0_f32),
        (false, true) => (312.0_f32, 223.6_f32, 720.0_f32, 516.0_f32),
        (false, false) => (456.0_f32, 326.8_f32, 720.0_f32, 516.0_f32),
    };
    let telemetry_w = if compact_stage { px(214.0) } else { px(236.0) };
    // 20 px glow padding in source image coordinates.
    let halo_pad_x = stage_w * (20.0 / base_w);
    let halo_pad_y = stage_h * (20.0 / base_h);
    let (lt_cx, lt_cy, lt_w_pct, lt_h_pct, rt_cx) = if is_ds {
        (22.5_f32, 10.8_f32, 14.5_f32, 6.8_f32, 77.5_f32)
    } else {
        (29.0_f32, 11.2_f32, 15.5_f32, 6.8_f32, 71.0_f32)
    };
    let (dpad_cx, dpad_cy, dpad_w_pct, dpad_h_pct) = if is_ds {
        (23.485_f32, 33.279_f32, 13.333_f32, 19.355_f32)
    } else {
        (37.826_f32, 53.788_f32, 13.889_f32, 19.380_f32)
    };
    let (ls_cx, ls_cy, ls_w_pct, ls_h_pct) = if is_ds {
        (36.212_f32, 50.492_f32, 10.000_f32, 14.516_f32)
    } else {
        (26.413_f32, 32.576_f32, 10.556_f32, 14.729_f32)
    };
    let (rs_cx, rs_cy, rs_w_pct, rs_h_pct) = if is_ds {
        (63.485_f32, 50.492_f32, 10.000_f32, 14.516_f32)
    } else {
        (62.174_f32, 52.576_f32, 10.556_f32, 14.729_f32)
    };
    let parts = if is_ds {
        DS_BUTTON_PARTS
    } else {
        XB_BUTTON_PARTS
    };

    let dpad_up = has(PAD_DPAD_UP);
    let dpad_dn = has(PAD_DPAD_DOWN);
    let dpad_lf = has(PAD_DPAD_LEFT);
    let dpad_rt = has(PAD_DPAD_RIGHT);
    let dpad_pw = stage_w * dpad_w_pct / 100.0;
    let dpad_ph = stage_h * dpad_h_pct / 100.0;
    let dpad_left = stage_w * dpad_cx / 100.0 - dpad_pw * 0.5;
    let dpad_top = stage_h * dpad_cy / 100.0 - dpad_ph * 0.5;

    let stick_max_px = 13.0_f32;
    let ls_pw = stage_w * ls_w_pct / 100.0;
    let ls_ph = stage_h * ls_h_pct / 100.0;
    let ls_base_left = stage_w * ls_cx / 100.0 - ls_pw * 0.5;
    let ls_base_top = stage_h * ls_cy / 100.0 - ls_ph * 0.5;
    let ls_clicked = has(PAD_LTHUMB);
    let ls_moved = ls_x.abs() > 0.08 || ls_y.abs() > 0.08;

    let rs_pw = stage_w * rs_w_pct / 100.0;
    let rs_ph = stage_h * rs_h_pct / 100.0;
    let rs_base_left = stage_w * rs_cx / 100.0 - rs_pw * 0.5;
    let rs_base_top = stage_h * rs_cy / 100.0 - rs_ph * 0.5;
    let rs_clicked = has(PAD_RTHUMB);
    let rs_moved = rs_x.abs() > 0.08 || rs_y.abs() > 0.08;

    let slot_rumble = gp.slot;
    let hw_connected = gp.connected;
    let active_pad_slot = gp.slot;
    let remap_slot = bench.remap_slot;

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(pane_title("Hardware controller bench", theme))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.sub)
                                .child("Mash buttons into the shell, drag sticks 360°, or plug in a gamepad."),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .id("ctrl-fam-dualsense")
                                .px(px(13.0))
                                .py(px(6.0))
                                .rounded(px(999.0))
                                .border_1()
                                .border_color(if is_ds { theme.ice } else { theme.line })
                                .bg(if is_ds { theme.badge } else { theme.fill })
                                .text_size(px(12.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if is_ds { theme.ice_hi } else { theme.ink2 })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.pad_bench.family = ControllerFamily::DualSense;
                                    this.pad_bench.last_event = "Switched to Sony DualSense".into();
                                    cx.notify();
                                }))
                                .child("Sony DualSense"),
                        )
                        .child(
                            div()
                                .id("ctrl-fam-xbox")
                                .px(px(13.0))
                                .py(px(6.0))
                                .rounded(px(999.0))
                                .border_1()
                                .border_color(if !is_ds { theme.ice } else { theme.line })
                                .bg(if !is_ds { theme.badge } else { theme.fill })
                                .text_size(px(12.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if !is_ds { theme.ice_hi } else { theme.ink2 })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.pad_bench.family = ControllerFamily::Xbox;
                                    this.pad_bench.last_event = "Switched to Xbox Series X".into();
                                    cx.notify();
                                }))
                                .child("Xbox Series X"),
                        ),
                ),
        )
        .child(
            div()
                .rounded(px(12.0))
                .overflow_hidden()
                .bg(studio_bg)
                .border_1()
                .border_color(theme.line)
                .flex()
                .flex_col()
                .child(
                    div()
                        .px(px(16.0))
                        .py(px(10.0))
                        .bg(rgba(0x070A107A))
                        .border_b_1()
                        .border_color(rgba(0xFFFFFF14))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .w(px(8.0))
                                        .h(px(8.0))
                                        .rounded(px(4.0))
                                        .bg(if hw_connected {
                                            rgb(0x5ED49A)
                                        } else {
                                            rgb(0xDFC184)
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(0xF2EDE4))
                                        .child(if hw_connected {
                                            let label = gp.kind_label.unwrap_or("Controller");
                                            format!("{label} (Slot {})", gp.slot + 1)
                                        } else if is_ds {
                                            "Sony DualSense".to_string()
                                        } else {
                                            "Xbox Series X".to_string()
                                        }),
                                )
                                .child(
                                    div()
                                        .font_family(SkylineTheme::FONT_MONO)
                                        .text_size(px(11.5))
                                        .text_color(rgb(0xB7C2D0))
                                        .child(format!("· Inputs: {}", bench.mash_count)),
                                )
                                .when(bench.connected_pads.len() >= 2, |el| {
                                    el.child(
                                        div()
                                            .ml(px(4.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(4.0))
                                            .children(bench.connected_pads.iter().map(
                                                |&(slot, label, is_ps)| {
                                                    let active = slot == active_pad_slot;
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "ctrl-pad-slot-{slot}"
                                                        )))
                                                        .px(px(8.0))
                                                        .py(px(2.5))
                                                        .rounded(px(999.0))
                                                        .border_1()
                                                        .border_color(if active {
                                                            rgb(0x62C2FA)
                                                        } else {
                                                            rgba(0xFFFFFF24)
                                                        })
                                                        .bg(if active {
                                                            rgba(0x62C2FA28)
                                                        } else {
                                                            rgba(0xFFFFFF0A)
                                                        })
                                                        .font_family(SkylineTheme::FONT_MONO)
                                                        .text_size(px(10.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(if active {
                                                            rgb(0xE8F6FF)
                                                        } else {
                                                            rgb(0xB7C2D0)
                                                        })
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.pad_bench.selected_pad_slot =
                                                                    Some(slot);
                                                                this.pad_bench.family = if is_ps {
                                                                    ControllerFamily::DualSense
                                                                } else {
                                                                    ControllerFamily::Xbox
                                                                };
                                                                this.pad_bench.last_event = format!(
                                                                    "Switched to {label} (Slot {})",
                                                                    slot + 1
                                                                );
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(format!("Pad {}", slot + 1))
                                                },
                                            )),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id("ctrl-live-rumble")
                                .px(px(11.0))
                                .py(px(4.5))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(rgba(0xFFFFFF2E))
                                .bg(rgba(0xFFFFFF0D))
                                .hover(|s| s.bg(rgba(0xFFFFFF1F)))
                                .text_size(px(11.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xF2EDE4))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if hw_connected {
                                        pulse_gamepad_vibration(slot_rumble);
                                        this.pad_bench.last_event =
                                            "Dual-motor haptic rumble pulse sent".into();
                                    } else {
                                        this.pad_bench.last_event =
                                            "Connect a USB/BT controller to feel physical rumble".into();
                                    }
                                    cx.notify();
                                }))
                                .child("Test Rumble"),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_stretch()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .py(px(12.0))
                                .px(if compact_stage { px(8.0) } else { px(16.0) })
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .id("photo-pad-rig")
                                        .relative()
                                        .w(px(stage_w))
                                        .h(px(stage_h))
                                        .child(
                                            img(SharedString::from(format!(
                                                "controller/{fam_dir}/base.jpg"
                                            )))
                                            .w(px(stage_w))
                                            .h(px(stage_h))
                                            .object_fit(ObjectFit::Fill),
                                        )
                                        .children(
                                            [
                                                ("pad-trig-zone-lt", lt_cx, PAD_LT, if is_ds { "L2" } else { "LT" }, lt_val, "lt_lit.png"),
                                                ("pad-trig-zone-rt", rt_cx, PAD_RT, if is_ds { "R2" } else { "RT" }, rt_val, "rt_lit.png"),
                                            ]
                                            .into_iter()
                                            .map(|(id, cx_pct, bit, lbl, val, lit)| {
                                                let tw = stage_w * lt_w_pct / 100.0;
                                                let th = stage_h * lt_h_pct / 100.0;
                                                div()
                                                    .id(id)
                                                    .absolute()
                                                    .left(px(stage_w * cx_pct / 100.0 - tw * 0.5))
                                                    .top(px(stage_h * lt_cy / 100.0 - th * 0.5))
                                                    .w(px(tw))
                                                    .h(px(th))
                                                    .cursor_pointer()
                                                    .on_mouse_down(MouseButton::Left, cx.listener(move |this, _, _, cx| {
                                                        this.pad_bench.sim_mask |= bit;
                                                        this.pad_bench.mash_count = this.pad_bench.mash_count.saturating_add(1);
                                                        if !this.commit_pad_remap_bit(bit, cx) {
                                                            this.pad_bench.last_event = format!("Pressed {lbl}");
                                                            cx.notify();
                                                        }
                                                    }))
                                                    .when(val > 0.02, |el| {
                                                        el.child(
                                                            img(SharedString::from(format!("controller/{fam_dir}/{lit}")))
                                                                .w_full()
                                                                .h_full()
                                                                .opacity(val.clamp(0.15, 1.0))
                                                                .object_fit(ObjectFit::Fill),
                                                        )
                                                    })
                                            }),
                                        )
                                        .child(
                                            div()
                                                .absolute()
                                                .left(px(dpad_left))
                                                .top(px(dpad_top))
                                                .w(px(dpad_pw))
                                                .h(px(dpad_ph))
                                                .child(
                                                    img(SharedString::from(format!("controller/{fam_dir}/dpad.png")))
                                                        .w_full()
                                                        .h_full()
                                                        .object_fit(ObjectFit::Fill),
                                                )
                                                .children(
                                                    [
                                                        (dpad_up, "dpad_up.png"),
                                                        (dpad_dn, "dpad_down.png"),
                                                        (dpad_lf, "dpad_left.png"),
                                                        (dpad_rt, "dpad_right.png"),
                                                    ]
                                                    .into_iter()
                                                    .filter(|(lit, _)| *lit)
                                                    .map(|(_, file)| {
                                                        img(SharedString::from(format!("controller/{fam_dir}/{file}")))
                                                            .absolute()
                                                            .left(px(-halo_pad_x))
                                                            .top(px(-halo_pad_y))
                                                            .w(px(dpad_pw + halo_pad_x * 2.0))
                                                            .h(px(dpad_ph + halo_pad_y * 2.0))
                                                            .object_fit(ObjectFit::Fill)
                                                    }),
                                                )
                                                .children(
                                                    [
                                                        ("pad-dpad-up", dpad_pw * 0.28, 0.0, dpad_pw * 0.44, dpad_ph * 0.36, PAD_DPAD_UP, "D-Up"),
                                                        ("pad-dpad-down", dpad_pw * 0.28, dpad_ph * 0.64, dpad_pw * 0.44, dpad_ph * 0.36, PAD_DPAD_DOWN, "D-Down"),
                                                        ("pad-dpad-left", 0.0, dpad_ph * 0.28, dpad_pw * 0.36, dpad_ph * 0.44, PAD_DPAD_LEFT, "D-Left"),
                                                        ("pad-dpad-right", dpad_pw * 0.64, dpad_ph * 0.28, dpad_pw * 0.36, dpad_ph * 0.44, PAD_DPAD_RIGHT, "D-Right"),
                                                    ]
                                                    .into_iter()
                                                    .map(|(id, x, y, w, h, bit, lbl)| {
                                                        div()
                                                            .id(id)
                                                            .absolute()
                                                            .left(px(x))
                                                            .top(px(y))
                                                            .w(px(w))
                                                            .h(px(h))
                                                            .cursor_pointer()
                                                            .on_mouse_down(MouseButton::Left, cx.listener(move |this, _, _, cx| {
                                                                this.pad_bench.sim_mask |= bit;
                                                                this.pad_bench.mash_count = this.pad_bench.mash_count.saturating_add(1);
                                                                if !this.commit_pad_remap_bit(bit, cx) {
                                                                    this.pad_bench.last_event = format!("Pressed {lbl}");
                                                                    cx.notify();
                                                                }
                                                            }))
                                                    }),
                                                ),
                                        )
                                        .children(parts.iter().map(|spec| {
                                            let pressed = has(spec.bit);
                                            let pw = stage_w * spec.w / 100.0;
                                            let ph = stage_h * spec.h / 100.0;
                                            let bit = spec.bit;
                                            let lbl = if is_ds { spec.label_ds } else { spec.label_xb };
                                            div()
                                                .id(SharedString::from(format!("pad-btn-{fam_dir}-{}", spec.id)))
                                                .absolute()
                                                .left(px(stage_w * spec.cx / 100.0 - pw * 0.5))
                                                .top(px(stage_h * spec.cy / 100.0 - ph * 0.5))
                                                .w(px(pw))
                                                .h(px(ph))
                                                .cursor_pointer()
                                                .on_mouse_down(MouseButton::Left, cx.listener(move |this, _, _, cx| {
                                                    this.pad_bench.sim_mask |= bit;
                                                    this.pad_bench.mash_count = this.pad_bench.mash_count.saturating_add(1);
                                                    if !this.commit_pad_remap_bit(bit, cx) {
                                                        this.pad_bench.last_event = format!("Pressed {lbl}");
                                                        cx.notify();
                                                    }
                                                }))
                                                .child(img(SharedString::from(format!("controller/{fam_dir}/{}", spec.file))).w_full().h_full().object_fit(ObjectFit::Fill))
                                                .when(pressed, |el| {
                                                    el.child(
                                                        img(SharedString::from(format!("controller/{fam_dir}/{}", spec.lit_file)))
                                                            .absolute()
                                                            .left(px(-halo_pad_x))
                                                            .top(px(-halo_pad_y + 0.6))
                                                            .w(px(pw + halo_pad_x * 2.0))
                                                            .h(px(ph + halo_pad_y * 2.0))
                                                            .object_fit(ObjectFit::Fill),
                                                    )
                                                })
                                        }))
                                        .children(
                                            [
                                                ("pad-stick-left", StickDragKind::Left, "ls.png", ls_base_left, ls_base_top, ls_pw, ls_ph, ls_x, ls_y, ls_moved, ls_clicked),
                                                ("pad-stick-right", StickDragKind::Right, "rs.png", rs_base_left, rs_base_top, rs_pw, rs_ph, rs_x, rs_y, rs_moved, rs_clicked),
                                            ]
                                            .into_iter()
                                            .map(|(id, kind, file, bx, by, pw, ph, sx, sy, moved, clicked)| {
                                                let halo = if clicked {
                                                    Some("stick_click.png")
                                                } else if moved {
                                                    Some("stick_ring.png")
                                                } else {
                                                    None
                                                };
                                                div()
                                                    .id(id)
                                                    .absolute()
                                                    .left(px(bx + sx * stick_max_px))
                                                    .top(px(by - sy * stick_max_px))
                                                    .w(px(pw))
                                                    .h(px(ph))
                                                    .cursor_pointer()
                                                    .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                                        this.pad_bench.stick_drag = Some(StickDrag {
                                                            kind,
                                                            origin_x: ev.position.x.into(),
                                                            origin_y: ev.position.y.into(),
                                                            moved: false,
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(img(SharedString::from(format!("controller/{fam_dir}/{file}"))).w_full().h_full().object_fit(ObjectFit::Fill))
                                                    .when_some(halo, |el, hfile| {
                                                        el.child(
                                                            img(SharedString::from(format!("controller/{fam_dir}/{hfile}")))
                                                                .absolute()
                                                                .left(px(-halo_pad_x))
                                                                .top(px(-halo_pad_y))
                                                                .w(px(pw + halo_pad_x * 2.0))
                                                                .h(px(ph + halo_pad_y * 2.0))
                                                                .object_fit(ObjectFit::Fill),
                                                        )
                                                    })
                                            }),
                                        ),
                                ),
                        )
                        .child(
                            vstack(14.0)
                                .w(telemetry_w)
                                .flex_shrink_0()
                                .p(if compact_stage { px(12.0) } else { px(16.0) })
                                .bg(rgba(0x070A1060))
                                .border_l_1()
                                .border_color(rgba(0xFFFFFF14))
                                .justify_center()
                                .child(bold_txt(10.5, rgb(0xDFC184).into(), "LIVE ANALOG TELEMETRY"))
                                .child(render_analog_trigger_row("lt", if is_ds { "L2 Trigger" } else { "LT Trigger" }, lt_val, cx))
                                .child(render_analog_trigger_row("rt", if is_ds { "R2 Trigger" } else { "RT Trigger" }, rt_val, cx))
                                .child(
                                    div().flex().gap(px(8.0)).children(
                                        [
                                            ("Left Stick", ls_x, ls_y, rgb(0x62C2FA)),
                                            ("Right Stick", rs_x, rs_y, rgb(0x5ED49A)),
                                        ]
                                        .into_iter()
                                        .map(|(lbl, x, y, col)| {
                                            vstack(2.0)
                                                .flex_1()
                                                .p(px(8.0))
                                                .rounded(px(7.0))
                                                .bg(rgba(0xFFFFFF0D))
                                                .border_1()
                                                .border_color(rgba(0xFFFFFF14))
                                                .child(txt(10.0, rgb(0x9BA8BA).into(), lbl))
                                                .child(mono_txt(11.0, col.into(), format!("{x:+.2}, {y:+.2}")).font_weight(FontWeight::SEMIBOLD))
                                        }),
                                    ),
                                )
                                .child(
                                    txt(11.5, rgb(0xD4DEE9).into(), bench.last_event.clone())
                                        .pt(px(8.0))
                                        .border_t_1()
                                        .border_color(rgba(0xFFFFFF14))
                                        .line_height(px(16.0)),
                                ),
                        ),
                ),
        )
        // Per-account FFXI XInput button bindings (`padsin000`).
        .when_some(acc, |el, acc| {
            let idx = acc.index;
            let padsin = acc.padsin;
            let is_custom = padsin != FFXI_XINPUT_DEFAULT_PADSIN;
            let swap_label = if is_ds { "Swap ×/○" } else { "Swap A/B" };
            let subtitle = if let Some(slot) = remap_slot {
                format!(
                    "Listening for {} — press any controller button, click one above, or press Esc / Backspace.",
                    ffxi_slot_label(slot)
                )
            } else {
                "Click any action to remap · per-account XInput · auto-swaps duplicates."
                    .to_string()
            };
            let left_slots: [usize; 8] = [7, 5, 6, 8, 4, 28, 30, 31];
            let right_slots: [usize; 7] = [1, 3, 2, 9, 0, 25, 12];
            let dpad_lit = dpad_up || dpad_dn || dpad_lf || dpad_rt;

            el.child(render_settings_for_bar(snap, acc, open_dd, None, theme, cx))
                .child(
                card(18.0, 12.0, theme)
                    .border_color(if remap_slot.is_some() { theme.ice.opacity(0.55) } else { theme.hairline })
                    .child(
                        vstack(4.0)
                            .child(
                                hbetween(10.0)
                                    .flex_wrap()
                                    .child(
                                        hstack(8.0)
                                            .child(bold_txt(14.5, theme.ink, "Button bindings").whitespace_nowrap())
                                            .when(is_custom, |r| {
                                                r.child(
                                                    bold_txt(10.0, theme.ice_hi, "Custom")
                                                        .px(px(6.5))
                                                        .py(px(1.5))
                                                        .rounded(px(999.0))
                                                        .bg(theme.badge)
                                                        .border_1()
                                                        .border_color(theme.ice.opacity(0.45))
                                                        .whitespace_nowrap(),
                                                )
                                            }),
                                    )
                                    .child(
                                        hstack(12.0)
                                            .flex_wrap()
                                            .child(
                                                bold_txt(12.0, theme.sub, swap_label)
                                                    .id("ctrl-swap-confirm-cancel")
                                                    .hover(|s| s.text_color(theme.ice_hi))
                                                    .whitespace_nowrap()
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.pad_bench.remap_slot = None;
                                                        this.pad_bench.last_event = "Swapped Confirm & Cancel".into();
                                                        this.dispatch(EngineAction::SwapAccountPadConfirmCancel(idx), cx);
                                                    })),
                                            )
                                            .child(
                                                bold_txt(12.0, theme.sub, "Steam Deck")
                                                    .id("ctrl-preset-deck")
                                                    .hover(|s| s.text_color(theme.gold))
                                                    .whitespace_nowrap()
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.pad_bench.remap_slot = None;
                                                        this.dispatch(EngineAction::ApplyPadPreset { idx, preset: PadPreset::SteamDeck }, cx);
                                                    })),
                                            )
                                            .child(
                                                bold_txt(12.0, if is_custom { theme.gold } else { theme.sub }, "Reset defaults")
                                                    .id("ctrl-reset-default")
                                                    .hover(|s| s.text_color(theme.ink))
                                                    .whitespace_nowrap()
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.pad_bench.remap_slot = None;
                                                        this.pad_bench.last_event = "Restored default XInput bindings".into();
                                                        this.dispatch(EngineAction::ResetAccountPadBindings(idx), cx);
                                                    })),
                                            ),
                                    ),
                            )
                            .child(txt(12.0, if remap_slot.is_some() { theme.ice_hi } else { theme.sub }, subtitle)),
                    )
                    .child(
                        div()
                            .flex()
                            .when(stack_columns, |d| d.flex_col().gap(px(4.0)))
                            .when(!stack_columns, |d| d.gap(px(18.0)))
                            .child(
                                vstack(4.0).flex_1().min_w_0().children(left_slots.into_iter().map(|slot| {
                                    let code = padsin[slot];
                                    render_pad_binding_row(idx, slot, code, is_ds, is_ffxi_code_lit(code, live_mask, lt_val, rt_val), remap_slot == Some(slot), theme, cx)
                                })),
                            )
                            .child(
                                vstack(4.0)
                                    .flex_1()
                                    .min_w_0()
                                    .children(right_slots.into_iter().map(|slot| {
                                        let code = padsin[slot];
                                        render_pad_binding_row(idx, slot, code, is_ds, is_ffxi_code_lit(code, live_mask, lt_val, rt_val), remap_slot == Some(slot), theme, cx)
                                    }))
                                    .child(
                                        hbetween(8.0)
                                            .h(px(34.0))
                                            .px(px(10.0))
                                            .rounded(px(7.0))
                                            .child(txt(12.5, theme.sub, "Sticks & D-pad").whitespace_nowrap())
                                            .child(
                                                hstack(6.0)
                                                    .font_family(SkylineTheme::FONT_MONO)
                                                    .text_size(px(11.0))
                                                    .whitespace_nowrap()
                                                    .child(div().text_color(if ls_moved { theme.ice_hi } else { theme.sub }).child("L-Stick"))
                                                    .child(div().text_color(theme.faint).child("·"))
                                                    .child(div().text_color(if rs_moved { theme.ice_hi } else { theme.sub }).child("R-Stick"))
                                                    .child(div().text_color(theme.faint).child("·"))
                                                    .child(div().text_color(if dpad_lit { theme.ice_hi } else { theme.sub }).child("D-Pad")),
                                            ),
                                    ),
                            ),
                    ),
            )
            .child({
                let pad_col = |bits: &[(usize, &'static str)], cx: &mut Context<CrystalApp>| {
                    vstack(12.0).flex_1().children(bits.iter().map(|&(bit, label)| {
                        left_toggle_row(
                            SharedString::from(format!("set-pad-bit-{bit}")),
                            label,
                            "",
                            acc.pad_flags[bit],
                            theme,
                            cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::TogglePadModeBit { idx, bit }, cx)),
                        )
                    }))
                };
                card(18.0, 14.0, theme)
                    .child(bold_txt(14.5, theme.ink, "Game options"))
                    .child(
                        div()
                            .flex()
                            .when(stack_columns, |d| d.flex_col().gap(px(12.0)))
                            .when(!stack_columns, |d| d.gap(px(24.0)))
                            .child(pad_col(&[(0, "Use a controller in FFXI"), (2, "Slider / triggers"), (5, "XInput mode")], cx))
                            .child(
                                pad_col(&[(1, "Vibration (force feedback)"), (3, "POV hat (D-pad)")], cx).child(left_toggle_row(
                                    "set-pad-unfocused-block",
                                    "Block unfocused input",
                                    "",
                                    acc.block_unfocused_pad,
                                    theme,
                                    cx.listener(move |this, _, _, cx| this.dispatch(EngineAction::ToggleAccountPadBlock(idx), cx)),
                                )),
                            ),
                    )
            })
        })
}

fn render_system_pane(
    snap: &AppSnapshot,
    prereq_confirm: Option<PrereqComponent>,
    companion_arg_edit: Option<&(std::path::PathBuf, String)>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> impl IntoElement {
    let health = &snap.system_health;
    let prereq_job = snap.prereq_job.as_ref();
    let any_prereq_active = prereq_job.is_some_and(|j| j.active);
    let tool_job = snap.tool_install_job.as_ref();
    let tool_busy = tool_job.is_some_and(|j| j.active);
    let ashita_busy = tool_job.is_some_and(|j| j.active && j.tool_name == "Ashita v4");
    let windower_busy = tool_job.is_some_and(|j| j.active && j.tool_name == "Windower 4");
    let privacy_mode = snap.settings.privacy_mode;
    let primary_inst = snap
        .accounts
        .get(snap.selected_account)
        .and_then(|a| snap.installations.iter().find(|i| i.id == a.install_id))
        .or_else(|| snap.installations.iter().find(|i| !i.patch_locked))
        .or_else(|| snap.installations.first());
    let ffxi_dir_display = primary_inst
        .map(|i| redact_user_path(&i.ffxi_dir, privacy_mode))
        .filter(|s| !s.trim().is_empty());
    let windower_path_display = snap
        .windower_resolved_path
        .as_deref()
        .map(|p| redact_user_path(p, privacy_mode));
    let ashita_path_display = snap
        .ashita_resolved_path
        .as_deref()
        .map(|p| redact_user_path(p, privacy_mode));
    let (status_text, action_kind) = match &snap.release_update {
        ReleaseUpdateState::Idle => (format!("Running v{} · Ed25519 signed release channel.", env!("CARGO_PKG_VERSION")), 0u8),
        ReleaseUpdateState::Checking => ("Checking GitHub release channel…".into(), 1),
        ReleaseUpdateState::Unpublished => (format!("Running v{} · No update published yet.", env!("CARGO_PKG_VERSION")), 0),
        ReleaseUpdateState::UpToDate => (format!("Up to date (v{}).", env!("CARGO_PKG_VERSION")), 0),
        ReleaseUpdateState::Available(rel) => (format!("Signed release v{} ready to download ({}).", rel.version, rel.filename), 2),
        ReleaseUpdateState::Downloading { version } => (format!("Downloading and SHA-256 verifying v{version}…"), 1),
        ReleaseUpdateState::Downloaded { version, path, .. } => (
            format!(
                "Verified v{version} ready to install ({}).",
                redact_user_path(&path.to_string_lossy(), privacy_mode)
            ),
            3,
        ),
        ReleaseUpdateState::Applying { version } => (format!("Applying v{version} and restarting Crystal Launcher…"), 4),
        ReleaseUpdateState::Failed(err) => (
            format!("Update check note: {}", redact_sensitive_text(err, snap)),
            0,
        ),
    };
    let (auto_check, auto_dl) = (snap.settings.auto_check_updates, snap.settings.auto_install_updates);

    vstack(14.0)
        .child(pane_title("System", theme))
        .child(
            card(16.0, 14.0, theme)
                .child(left_toggle_row("sys-theme", "Vellum Light Theme", "Switch between Obsidian Dark and aged Ivalice Vellum parchment.", snap.settings.light_theme, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleTheme, cx))))
                .child(left_toggle_row("sys-lookbar", "Item and wiki search", "Show the BG Wiki / FFXIAH quick lookup bar on Home.", snap.settings.show_lookbar, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleShowLookbar, cx))))
                .child(left_toggle_row("sys-controller-nav", "Controller UI navigation", "Use LB/RB, D-Pad, A and X to browse and launch when Crystal is focused.", snap.settings.controller_navigation, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleControllerNavigation, cx))))
                .when(cfg!(windows), |c| {
                    c.child(left_toggle_row("sys-start-win", "Start with Windows", "Launch Crystal automatically when signing in to Windows.", snap.settings.start_with_windows, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleStartWithWindows, cx))))
                        .child(left_toggle_row("sys-close-tray", "Minimize to system tray on close", "Keep Crystal running quietly in the taskbar tray when clicking X.", snap.settings.close_to_tray, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleCloseToTray, cx))))
                }),
        )
        .child(
            card(16.0, 12.0, theme)
                .child(left_toggle_row("sys-launch-companions", "Launch companion programs with FFXI", "Start helper tools automatically when launching an account (skips duplicates).", snap.settings.launch_companions, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleLaunchCompanions, cx))))
                .children(snap.settings.companion_programs.iter().enumerate().map(|(i, prog)| {
                    let (p_toggle, p_remove, p_edit, p_save) = (prog.path.clone(), prog.path.clone(), prog.path.clone(), prog.path.clone());
                    let saved_args = prog.arguments.clone();
                    let is_editing = companion_arg_edit.is_some_and(|(p, _)| p == &prog.path);
                    let display_args = if is_editing { companion_arg_edit.map(|(_, s)| s.as_str()).unwrap_or("") } else { prog.arguments.as_str() };
                    let label = prog.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| prog.path.to_string_lossy().into_owned());
                    vstack(8.0)
                        .pt(px(10.0))
                        .border_t_1()
                        .border_color(theme.hairline)
                        .child(
                            hbetween(10.0)
                                .child(
                                    vstack(1.0)
                                        .flex_1()
                                        .min_w_0()
                                        .child(txt(13.0, if prog.enabled { theme.ink } else { theme.sub }, label).font_weight(FontWeight::MEDIUM).overflow_hidden())
                                        .child(mono_txt(11.0, theme.faint, redact_user_path(&prog.path.to_string_lossy(), privacy_mode)).overflow_hidden()),
                                )
                                .child(
                                    hstack(6.0)
                                        .child(action_btn(SharedString::from(format!("comp-toggle-{i}")), if prog.enabled { "Enabled" } else { "Paused" }, prog.enabled, theme, cx.listener(move |this, _, _, cx| {
                                            this.dispatch(EngineAction::ToggleCompanionProgram(p_toggle.clone()), cx);
                                        })))
                                        .child(action_btn(SharedString::from(format!("comp-remove-{i}")), "Remove", false, theme, cx.listener(move |this, _, _, cx| {
                                            if this.companion_arg_edit.as_ref().is_some_and(|(p, _)| p == &p_remove) {
                                                this.companion_arg_edit = None;
                                            }
                                            this.dispatch(EngineAction::RemoveCompanionProgram(p_remove.clone()), cx);
                                        }))),
                                ),
                        )
                        .child(
                            hstack(8.0)
                                .child(txt(11.5, theme.sub, "Arguments"))
                                .child(
                                    hstack(0.0)
                                        .id(SharedString::from(format!("comp-args-{i}")))
                                        .flex_1()
                                        .min_w_0()
                                        .h(px(30.0))
                                        .px(px(10.0))
                                        .rounded(px(7.0))
                                        .border_1()
                                        .border_color(if is_editing { theme.ice } else { theme.hairline })
                                        .bg(theme.field)
                                        .overflow_hidden()
                                        .cursor_text()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.clear_transient_inputs();
                                            this.companion_arg_edit = Some((p_edit.clone(), saved_args.clone()));
                                            cx.notify();
                                        }))
                                        .child(mono_txt(
                                            11.5,
                                            if display_args.is_empty() { theme.faint } else { theme.ink },
                                            if is_editing { format!("{display_args}|") } else if display_args.is_empty() { "Optional flags, e.g. --minimized".into() } else { display_args.to_string() },
                                        )),
                                )
                                .when(is_editing, |row| {
                                    row.child(action_btn(SharedString::from(format!("comp-args-save-{i}")), "Save", true, theme, cx.listener(move |this, _, _, cx| {
                                        let arguments = this.companion_arg_edit.take().map(|(_, s)| s).unwrap_or_default();
                                        this.dispatch(EngineAction::SaveCompanionArguments { path: p_save.clone(), arguments }, cx);
                                    })))
                                    .child(action_btn(SharedString::from(format!("comp-args-cancel-{i}")), "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                        this.companion_arg_edit = None;
                                        cx.notify();
                                    })))
                                }),
                        )
                }))
                .child(hstack(0.0).child(action_btn("sys-add-companion", "Add companion program…", false, theme, cx.listener(|_, _, _, cx| {
                    spawn_path_picker(true, false, "Select companion program", cx, |app, p, cx| {
                        app.dispatch(EngineAction::AddCompanionProgram(p), cx);
                    });
                })))),
        )
        .child(
            card(16.0, 14.0, theme)
                .child(left_toggle_row("sys-close-instant", "Close games instantly", "Ends the game at once, like Windower's terminate.", snap.settings.close_games_instantly, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleCloseGamesInstantly, cx))))
                .child(left_toggle_row(
                    "sys-hotkeys",
                    "Global multibox hotkeys",
                    if cfg!(target_os = "windows") {
                        "Native Win32 RegisterHotKey shortcuts for switching boxes and Eco toggles."
                    } else {
                        "Global controller chords (Linux evdev) for switching boxes and Eco toggles."
                    },
                    snap.settings.global_hotkeys,
                    theme,
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleGlobalHotkeys, cx)),
                )),
        )
        .child(
            card(16.0, 12.0, theme)
                .child(
                    hbetween(12.0)
                        .child(card_heading(
                            "Game installation",
                            "Point Crystal at an existing FINAL FANTASY XI or PlayOnline folder, or re-scan automatically.",
                            theme,
                        ))
                        .child(action_btn(
                            "sys-rescan-game-dir",
                            "Re-scan",
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)),
                        )),
                )
                .child(render_tool_path_row(
                    "sys-ffxi-game-dir",
                    "FINAL FANTASY XI folder",
                    ffxi_dir_display.as_deref(),
                    false,
                    theme,
                    cx.listener(|_, _, _, cx| {
                        spawn_path_picker(
                            false,
                            true,
                            "Select FINAL FANTASY XI or PlayOnline folder",
                            cx,
                            |app, p, cx| {
                                app.dispatch(EngineAction::SetCustomGameDir(p), cx);
                            },
                        );
                    }),
                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)),
                )),
        )
        .child(
            card(16.0, 14.0, theme)
                .child(card_heading("Fast launch & PlayOnline session", "Speed up launches locally with zero early network traffic, or keep PlayOnline signed in for near-instant Play.", theme))
                .child(left_toggle_row("sys-warm-standby", "Warm standby", "Pre-loads PlayOnline and startup game files locally before Play — zero network traffic.", snap.settings.warm_standby, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleWarmStandby, cx))))
                .child(left_toggle_row("sys-pre-sign-in", "Pre-sign in to PlayOnline", "Default for retail accounts — override per account in each account's settings (turn off for shared accounts).", snap.settings.pre_sign_in, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::TogglePreSignIn, cx))))
                .child(left_toggle_row("sys-keep-signed-in", "Keep signed in after closing FFXI", "Stays signed into PlayOnline after a clean game exit so relaunching is instant.", snap.settings.keep_signed_in, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ToggleKeepSignedIn, cx)))),
        )
        .child(
            card(16.0, 12.0, theme)
                .child(
                    hbetween(12.0)
                        .child(card_heading("Launch tools", "Auto-discovers Windower 4 and Ashita v4, or downloads them directly from their official sites.", theme))
                        .child(action_btn("sys-detect-again", "Detect again", false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::DiscoverInstalls, cx)))),
                )
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(status_badge("Windower 4", snap.windower_detected, theme))
                        .when(cfg!(not(target_os = "windows")) && (snap.windower_exe_available || snap.windower_detected), |r| {
                            r.child(status_badge(".NET 4.8", snap.windower_linux_deps_ready, theme))
                        })
                        .child(status_badge("Ashita v4", snap.ashita_detected, theme)),
                )
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(action_btn(
                            "sys-download-windower",
                            if windower_busy { "Cancel Windower task" } else if snap.windower_exe_available { "Re-download Windower 4" } else { "Download Windower 4" },
                            !snap.windower_detected && !snap.windower_exe_available && !tool_busy,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                if windower_busy {
                                    this.dispatch(EngineAction::CancelToolInstall, cx);
                                } else if !tool_busy {
                                    this.dispatch(EngineAction::InstallWindower4, cx);
                                }
                            }),
                        ))
                        .when(cfg!(not(target_os = "windows")) && !snap.windower_linux_deps_ready && !tool_busy, |r| {
                            r.child(action_btn("sys-install-windower-deps", "Install Linux deps (.NET 4.8)", snap.windower_exe_available && !snap.windower_detected, theme, cx.listener(|this, _, _, cx| {
                                this.dispatch(EngineAction::InstallWindowerLinuxDeps, cx);
                            })))
                        })
                        .when(snap.windower_exe_available && !tool_busy, |r| {
                            r.child(action_btn(
                                "sys-run-windower",
                                if snap.windower_detected { "Open Windower 4" } else { "Run Windower updater" },
                                !snap.windower_detected && snap.windower_linux_deps_ready,
                                theme,
                                cx.listener(|this, _, _, cx| this.dispatch(EngineAction::RunWindowerSetup, cx)),
                            ))
                        })
                        .child(action_btn("sys-open-windower", "Windower.net ↗", false, theme, |_, _, cx| open_url_in_browser(WINDOWER_OFFICIAL_URL, cx))),
                )
                .child(
                    hstack(8.0)
                        .flex_wrap()
                        .child(action_btn(
                            "sys-install-ashita",
                            if ashita_busy { "Cancel Ashita download" } else if snap.ashita_detected { "Update Ashita v4" } else { "Install Ashita v4" },
                            !snap.ashita_detected && !tool_busy,
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                if ashita_busy {
                                    this.dispatch(EngineAction::CancelToolInstall, cx);
                                } else if !tool_busy {
                                    this.dispatch(EngineAction::InstallAshitaV4, cx);
                                }
                            }),
                        ))
                        .child(action_btn("sys-open-ashita", "Ashita GitHub ↗", false, theme, |_, _, cx| open_url_in_browser(ASHITA_OFFICIAL_URL, cx))),
                )
                .child(
                    vstack(8.0)
                        .pt(px(6.0))
                        .border_t_1()
                        .border_color(theme.hairline)
                        .child(render_tool_path_row(
                            "sys-windower-path",
                            "Windower 4 path",
                            windower_path_display.as_deref(),
                            snap.settings.windower_path.is_some(),
                            theme,
                            cx.listener(|_, _, _, cx| {
                                spawn_path_picker(true, true, "Select Windower 4 folder or Hook.dll", cx, |app, p, cx| {
                                    app.dispatch(EngineAction::SetWindowerPath(Some(p.to_string_lossy().into_owned())), cx);
                                });
                            }),
                            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetWindowerPath(None), cx)),
                        ))
                        .child(render_tool_path_row(
                            "sys-ashita-path",
                            "Ashita v4 path",
                            ashita_path_display.as_deref(),
                            snap.settings.ashita_path.is_some(),
                            theme,
                            cx.listener(|_, _, _, cx| {
                                spawn_path_picker(true, true, "Select Ashita v4 folder or Ashita.dll", cx, |app, p, cx| {
                                    app.dispatch(EngineAction::SetAshitaPath(Some(p.to_string_lossy().into_owned())), cx);
                                });
                            }),
                            cx.listener(|this, _, _, cx| this.dispatch(EngineAction::SetAshitaPath(None), cx)),
                        )),
                )
                .when_some(tool_job, |c, job| {
                    let accent = if job.active { theme.ice } else if job.succeeded { theme.ok } else { theme.warn };
                    c.child(
                        vstack(6.0)
                            .p(px(10.0))
                            .rounded(px(8.0))
                            .border_1()
                            .border_color(accent.opacity(0.35))
                            .bg(theme.field)
                            .child(
                                hbetween(8.0)
                                    .child(bold_txt(12.5, accent, job.step.clone()))
                                    .when(job.active, |r| r.child(mono_txt(11.5, theme.sub, format!("{}%", job.percent)))),
                            )
                            .when(job.active, |b| b.child(progress_bar(job.percent, 4.0, theme.ice, theme.line)))
                            .child(txt(11.5, theme.sub, redact_sensitive_text(&job.detail, snap))),
                    )
                })
                .child(div().h(px(1.0)).w_full().bg(theme.hairline))
                .child(
                    vstack(8.0)
                        .child(
                            hstack(10.0)
                                .flex_wrap()
                                .child({
                                    let pol_detected = snap.playonline_import_detected;
                                    action_btn(
                                        "import-playonline-btn",
                                        if pol_detected { "Import from PlayOnline" } else { "Import from PlayOnline (login_w.bin)…" },
                                        pol_detected && snap.accounts.is_empty(),
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            if pol_detected {
                                                this.dispatch(EngineAction::ImportFromPlayOnline { path: None, region: None }, cx);
                                            } else {
                                                this.prompt_import_playonline(cx);
                                            }
                                        }),
                                    )
                                })
                                .when(snap.playonline_import_detected, |r| {
                                    r.child(action_btn("import-playonline-browse-btn", "Browse login_w.bin…", false, theme, cx.listener(|this, _, _, cx| {
                                        this.prompt_import_playonline(cx);
                                    })))
                                })
                                .when(snap.forest_detected, |r| {
                                    r.child(action_btn("import-forest-btn", "Import from Forest", false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ImportFromForest, cx);
                                    })))
                                }),
                        )
                        .child(txt(11.5, theme.faint, "Reads PlayOnline Viewer's login_w.bin read-only (never modifies PlayOnline files). Square Enix passwords aren't stored by PlayOnline — enter yours in the account drawer after importing.")),
                )
                .child(txt(11.5, theme.faint, "Official sources: github.com/AshitaXI/Ashita-v4beta & windower.net. Independent third-party tools not affiliated with Crystal Launcher.")),
        )
        .when(cfg!(target_os = "windows"), |el| {
            el.child(
                hbetween(12.0)
                    .pt(px(4.0))
                    .child(bold_txt(13.0, theme.sub, "Windows components"))
                    .child(action_btn("sys-recheck-health", "Re-check", false, theme, cx.listener(|this, _, _, cx| {
                        this.dispatch(EngineAction::RecheckSystemHealth, cx);
                    }))),
            )
            .children(
                [
                    (PrereqComponent::DirectPlay, &health.directplay),
                    (PrereqComponent::DirectX9, &health.directx9),
                    (PrereqComponent::VcRedistX86, &health.vcredist_x86),
                ]
                .into_iter()
                .map(|(comp, h)| {
                    component_card(comp, h, prereq_confirm == Some(comp), prereq_job.filter(|j| j.component == comp), any_prereq_active, theme, cx)
                }),
            )
        })
        .when(cfg!(not(target_os = "windows")), |el| {
            let prefix_raw = primary_inst
                .and_then(|i| i.wine_prefix.as_deref())
                .map(str::to_string)
                .or_else(|| {
                    snap.installer_status
                        .linux_prefix
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                });
            let prefix_display = prefix_raw
                .as_deref()
                .map(|p| redact_user_path(p, privacy_mode));
            let has_custom_prefix = primary_inst.and_then(|i| i.wine_prefix.as_ref()).is_some();
            let proton_display = primary_inst
                .and_then(|i| i.proton_path.as_deref())
                .map(|p| redact_user_path(p, privacy_mode))
                .unwrap_or_else(|| "Auto-detected (Proton-GE / Valve Proton / system Wine)".into());
            let has_custom_proton = primary_inst.and_then(|i| i.proton_path.as_ref()).is_some();
            let inst_id_browse = primary_inst.map(|i| i.id.clone());
            let inst_id_clear = primary_inst.map(|i| i.id.clone());
            let comp_note = match snap.linux_compositor {
                Some(comp) => format!(
                    "Session: {} ({}) · Wine/Proton prefix and runner overrides for multibox launching.",
                    comp.label(),
                    if comp.is_wayland() { "Wayland" } else { "X11" }
                ),
                None => "Wine / Proton prefix and runner overrides for Linux multibox launching.".into(),
            };
            el.child(
                card(16.0, 12.0, theme)
                    .child(
                        hbetween(12.0)
                            .child(card_heading("Linux Wine / Proton runtime", comp_note, theme))
                            .child(action_btn(
                                "sys-recheck-linux-runtime",
                                "Re-check",
                                false,
                                theme,
                                cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::DiscoverInstalls, cx);
                                }),
                            )),
                    )
                    .child(render_tool_path_row(
                        "sys-linux-prefix",
                        "Wine / Proton prefix",
                        prefix_display.as_deref(),
                        has_custom_prefix,
                        theme,
                        cx.listener(|_, _, _, cx| {
                            spawn_path_picker(
                                false,
                                true,
                                "Select Wine or Proton prefix folder",
                                cx,
                                |app, p, cx| {
                                    app.dispatch(
                                        EngineAction::SetInstallPrefixDir(Some(
                                            p.to_string_lossy().into_owned(),
                                        )),
                                        cx,
                                    );
                                },
                            );
                        }),
                        cx.listener(|this, _, _, cx| {
                            this.dispatch(EngineAction::SetInstallPrefixDir(None), cx);
                        }),
                    ))
                    .when(primary_inst.is_some(), |c| {
                        c.child(render_tool_path_row(
                            "sys-linux-proton",
                            "Proton / Wine runner",
                            Some(proton_display.as_str()),
                            has_custom_proton,
                            theme,
                            cx.listener(move |_, _, _, cx| {
                                if let Some(iid) = inst_id_browse.clone() {
                                    spawn_path_picker(
                                        true,
                                        true,
                                        "Select Proton directory or wine executable",
                                        cx,
                                        move |app, p, cx| {
                                            app.dispatch(
                                                EngineAction::SetInstallProtonPath {
                                                    install_id: iid.clone(),
                                                    path: Some(p.to_string_lossy().into_owned()),
                                                },
                                                cx,
                                            );
                                        },
                                    );
                                }
                            }),
                            cx.listener(move |this, _, _, cx| {
                                if let Some(iid) = inst_id_clear.clone() {
                                    this.dispatch(
                                        EngineAction::SetInstallProtonPath {
                                            install_id: iid,
                                            path: None,
                                        },
                                        cx,
                                    );
                                }
                            }),
                        ))
                    }),
            )
        })
        .when_some(snap.game_compat.as_ref().cloned(), |el, rep| {
            let ok = rep.all_ok();
            let badge_col = if ok { theme.ok } else { theme.warn };
            let checks = [
                ("polcore.dll", rep.polcore_ok),
                ("FFXiMain", rep.ffximain_ok),
                ("D3D8 Eco", rep.d3d8_eco_ok),
                ("Auto-Login", rep.auto_login_ok),
            ];
            el.child(
                card(16.0, 10.0, theme)
                    .child(
                        hbetween(12.0)
                            .child(
                                hstack(10.0)
                                    .child(bold_txt(14.0, theme.ink, "Game compatibility"))
                                    .child(txt(12.0, theme.sub, rep.install_name))
                                    .child(
                                        bold_txt(11.0, badge_col, if ok { "Ready" } else { "Check" })
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(999.0))
                                            .border_1()
                                            .border_color(badge_col.opacity(0.45))
                                            .bg(badge_col.opacity(0.10)),
                                    ),
                            )
                            .child(mono_txt(11.0, theme.faint, format!("Checked {}", rep.checked_at))),
                    )
                    .child(
                        hstack(14.0).flex_wrap().children(checks.into_iter().map(|(label, passed)| {
                            let col = if passed { theme.ok } else { theme.warn };
                            let text = if label == "Auto-Login" {
                                format!("Auto-Login ({}/7)", rep.menus_found)
                            } else {
                                label.to_string()
                            };
                            hstack(5.0)
                                .child(icon(if passed { "icons/check.svg" } else { "icons/alert.svg" }, 12.0, 12.0, col))
                                .child(mono_txt(11.5, if passed { theme.ink2 } else { theme.warn }, text))
                        })),
                    )
                    .child(txt(12.0, theme.sub, rep.detail)),
            )
        })
        .child(
            card(16.0, 14.0, theme)
                .child(
                    hbetween(16.0)
                        .child(card_heading("Crystal Launcher updates", status_text, theme))
                        .child(
                            hstack(8.0)
                                .when_some(snap.vault_error.as_ref(), |r, _| {
                                    r.child(action_btn("sys-unlock-vault", "Unlock keyring", false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::UnlockVault, cx);
                                    })))
                                })
                                .when(action_kind == 2, |r| {
                                    r.child(action_btn("sys-dl-release", "Download update", true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::DownloadLauncherUpdate, cx);
                                    })))
                                })
                                .when(action_kind == 3, |r| {
                                    r.child(action_btn("sys-apply-release", "Install & Restart", true, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::ApplyLauncherUpdate, cx);
                                    })))
                                    .child(action_btn("sys-open-updates", "Updates folder", false, theme, cx.listener(|this, _, _, cx| {
                                        this.dispatch(EngineAction::OpenUpdatesFolder, cx);
                                    })))
                                })
                                .child(action_btn(
                                    "sys-check-release",
                                    match action_kind {
                                        1 => "Checking…",
                                        4 => "Applying…",
                                        _ => "Check for updates",
                                    },
                                    false,
                                    theme,
                                    cx.listener(|this, _, _, cx| this.dispatch(EngineAction::CheckLauncherUpdate, cx)),
                                )),
                        ),
                )
                .child(div().h(px(1.0)).w_full().bg(theme.hairline))
                .child(left_toggle_row("sys-auto-check-updates", "Check for updates on startup", "Query the signed GitHub release channel automatically when Crystal opens.", auto_check, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetAutoCheckUpdates(!auto_check), cx);
                })))
                .child(left_toggle_row("sys-auto-dl-updates", "Download signed updates automatically", "Verify and stage new releases in the background; never restarts while you play.", auto_dl, theme, cx.listener(move |this, _, _, cx| {
                    this.dispatch(EngineAction::SetAutoInstallUpdates(!auto_dl), cx);
                }))),
        )
        .child(
            card(16.0, 0.0, theme)
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(16.0))
                .child(card_heading("Logs", "Game logs, launch history and the host log. Exports automatically strip account names and PlayOnline IDs.", theme))
                .child(
                    hstack(8.0)
                        .child(action_btn("sys-open-logs", "Open logs folder", false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::OpenLogsFolder, cx))))
                        .child(action_btn("sys-export-logs", "Export logs", false, theme, cx.listener(|this, _, _, cx| this.dispatch(EngineAction::ExportLogs, cx)))),
                ),
        )
        .child(
            vstack(3.0)
                .pt(px(6.0))
                .pb(px(16.0))
                .child(bold_txt(13.5, theme.ink, "Crystal Launcher"))
                .child(txt(12.0, theme.faint, format!("Version {} · 64-bit native UI + 32-bit LAA host · Zero HKLM writes.", env!("CARGO_PKG_VERSION"))))
                .child(txt(11.5, theme.faint, "Independent launcher. Not affiliated with or endorsed by Square Enix.")),
        )
}

fn stepped_slider(
    id_prefix: &'static str,
    range: std::ops::RangeInclusive<u32>,
    current: u32,
    cell_w: f32,
    theme: SkylineTheme,
    on_select: impl Fn(u32, &mut CrystalApp, &mut Context<CrystalApp>) + Copy + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    hstack(0.0).children(range.map(|step| {
        div()
            .id(SharedString::from(format!("{id_prefix}-{step}")))
            .w(px(cell_w))
            .h(px(24.0))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .relative()
            .on_click(cx.listener(move |this, _, _, cx| on_select(step, this, cx)))
            .child(div().w_full().h(px(3.5)).rounded(px(2.0)).bg(if step <= current { theme.ice } else { theme.line }))
            .when(step == current, |cell| {
                cell.child(div().absolute().w(px(11.0)).h(px(11.0)).rounded(px(5.5)).bg(theme.ice_hi).border_1().border_color(theme.ice))
            })
    }))
}

#[allow(clippy::too_many_arguments)]
fn dword_toggle(
    id: &'static str,
    title: &'static str,
    desc: &'static str,
    idx: usize,
    key: &'static str,
    on: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    toggle_row(id, title, desc, on, theme, cx.listener(move |this, _, _, cx| {
        this.dispatch(EngineAction::SetAccountDword { idx, key: key.into(), value: u32::from(!on) }, cx);
    }))
}

#[allow(clippy::too_many_arguments)]
fn dword_left_toggle(
    id: &'static str,
    title: &'static str,
    desc: &'static str,
    idx: usize,
    key: &'static str,
    on: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    left_toggle_row(id, title, desc, on, theme, cx.listener(move |this, _, _, cx| {
        this.dispatch(EngineAction::SetAccountDword { idx, key: key.into(), value: u32::from(!on) }, cx);
    }))
}

#[allow(clippy::too_many_arguments)]
fn dropdown_setting_row(
    id: &'static str,
    title: &str,
    desc: &str,
    current_value: &str,
    open: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    hbetween(16.0)
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(txt(13.5, theme.ink, title.to_string()).font_weight(FontWeight::MEDIUM))
                .child(txt(12.0, theme.sub, desc.to_string())),
        )
        .child(
            hbetween(8.0)
                .id(id)
                .w(px(250.0))
                .flex_shrink_0()
                .h(px(36.0))
                .px(px(12.0))
                .rounded(px(8.0))
                .border_1()
                .border_color(if open { theme.ice } else { theme.line })
                .bg(theme.field)
                .hover(move |s| s.bg(theme.fill2))
                .cursor_pointer()
                .on_click(on_click)
                .child(txt(12.5, theme.ink, current_value.to_string()).flex_1().min_w_0().overflow_hidden())
                .child(icon("icons/chevron-down.svg", 12.0, 12.0, theme.sub)),
        )
}

fn dropdown_list_box<I: IntoIterator<Item = Stateful<Div>>>(items: I, theme: SkylineTheme) -> Div {
    div().flex().justify_end().child(
        vstack(1.0)
            .w(px(250.0))
            .p(px(5.0))
            .rounded(px(9.0))
            .border_1()
            .border_color(theme.line)
            .bg(theme.bg)
            .children(items),
    )
}

fn dropdown_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    hbetween(8.0)
        .id(id)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(6.0))
        .bg(if active { theme.fill2 } else { hsla(0.0, 0.0, 0.0, 0.0) })
        .hover(move |s| s.bg(theme.fill2))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            txt(12.5, if active { theme.ice_hi } else { theme.ink }, label.into())
                .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
        )
        .when(active, |r| r.child(txt(11.5, theme.ice, "✓")))
}

#[allow(clippy::too_many_arguments)]
fn dword_dropdown(
    title: &'static str,
    desc: &'static str,
    key: &'static str,
    cur_val: u32,
    options: &[(u32, &'static str)],
    dd: SettingsDropdown,
    open_dd: Option<SettingsDropdown>,
    idx: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let cur_label = options.iter().find(|(v, _)| *v == cur_val).or_else(|| options.first()).map(|(_, l)| *l).unwrap_or("Default");
    let open = open_dd == Some(dd);
    vstack(8.0)
        .child(dropdown_setting_row(key, title, desc, cur_label, open, theme, cx.listener(move |this, _, _, cx| toggle_dd(this, dd, cx))))
        .when(open, |el| {
            el.child(dropdown_list_box(
                options.iter().map(|&(value, label)| {
                    dropdown_item(SharedString::from(format!("dw-{key}-{value}")), label, cur_val == value, theme, cx.listener(move |this, _, _, cx| {
                        this.settings_dropdown = None;
                        this.dispatch(EngineAction::SetAccountDword { idx, key: key.into(), value }, cx);
                    }))
                }),
                theme,
            ))
        })
}

fn render_analog_trigger_row(
    id_prefix: &'static str,
    label: &'static str,
    val: f32,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let pct = (val.clamp(0.0, 1.0) * 100.0).round() as u32;
    let is_lt = id_prefix == "lt";
    vstack(5.0)
        .child(
            hbetween(4.0)
                .font_family(SkylineTheme::FONT_MONO)
                .text_size(px(11.5))
                .text_color(rgb(0xC5D0DF))
                .child(label)
                .child(format!("{pct}%")),
        )
        .child(
            div()
                .relative()
                .w_full()
                .h(px(10.0))
                .rounded(px(5.0))
                .bg(rgba(0xFFFFFF18))
                .border_1()
                .border_color(rgba(0xFFFFFF1C))
                .overflow_hidden()
                .child(div().h_full().w(relative(val.clamp(0.0, 1.0))).bg(rgb(0x62C2FA)))
                .child(
                    div()
                        .absolute()
                        .inset_0()
                        .flex()
                        .children([0.0_f32, 0.25, 0.50, 0.75, 1.0].into_iter().enumerate().map(|(i, target)| {
                            div()
                                .id(SharedString::from(format!("pad-trig-{id_prefix}-{i}")))
                                .flex_1()
                                .h_full()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.pad_bench.remap_slot.is_some() {
                                        this.commit_pad_remap_bit(if is_lt { PAD_LT } else { PAD_RT }, cx);
                                        return;
                                    }
                                    if is_lt { this.pad_bench.sim_lt = target; } else { this.pad_bench.sim_rt = target; }
                                    this.pad_bench.last_event = format!("{label}: {}%", (target * 100.0).round() as u32);
                                    cx.notify();
                                }))
                        })),
                ),
        )
}

fn is_ffxi_code_lit(code: i32, live_mask: u32, lt_val: f32, rt_val: f32) -> bool {
    match code {
        9 => (live_mask & PAD_LT) != 0 || lt_val > 0.12,
        12 => (live_mask & PAD_RT) != 0 || rt_val > 0.12,
        _ => ffxi_code_to_pad_bit(code).is_some_and(|bit| (live_mask & bit) != 0),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pad_binding_row(
    idx: usize,
    slot: usize,
    code: i32,
    is_ds: bool,
    active: bool,
    listening: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    let action_name = ffxi_slot_label(slot);
    let (badge_label, color_hex) = format_ffxi_code_for_family(code, is_ds);
    let unbound = code < 0;

    hbetween(8.0)
        .id(SharedString::from(format!("ctrl-bind-slot-{slot}")))
        .h(px(34.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(if listening { theme.ice } else if active { theme.ice.opacity(0.45) } else { transparent_black() })
        .bg(if listening { theme.badge } else if active { theme.ice.opacity(0.08) } else { transparent_black() })
        .hover(move |s| if listening { s } else { s.bg(theme.field).border_color(theme.hairline) })
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            if this.pad_bench.remap_slot == Some(slot) {
                this.pad_bench.remap_slot = None;
                this.pad_bench.last_event = "Cancelled button remapping".into();
            } else {
                this.pad_bench.remap_slot = Some(slot);
                this.pad_bench.last_event = format!("Press a button (or click one above) to bind {action_name}");
            }
            cx.notify();
        }))
        .child(
            txt(13.0, if listening || active { theme.ice_hi } else if unbound { theme.sub } else { theme.ink }, action_name)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_weight(if listening || active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL }),
        )
        .child(if listening {
            hstack(6.0)
                .flex_shrink_0()
                .child(mono_txt(11.0, theme.ice_hi, "Press button…").font_weight(FontWeight::SEMIBOLD).whitespace_nowrap())
                .when(!unbound, |row| {
                    row.child(
                        bold_txt(10.5, theme.sub, "Unbind")
                            .id(SharedString::from(format!("ctrl-unbind-slot-{slot}")))
                            .px(px(6.5))
                            .py(px(2.0))
                            .rounded(px(4.5))
                            .border_1()
                            .border_color(theme.line)
                            .bg(theme.field)
                            .hover(|s| s.border_color(theme.danger).text_color(theme.danger))
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.pad_bench.remap_slot = None;
                                this.pad_bench.last_event = format!("Unbound {action_name}");
                                this.dispatch(EngineAction::SetAccountPadButton { idx, slot, code: -1 }, cx);
                            })),
                    )
                })
        } else if let Some(hex) = color_hex {
            face_btn(badge_label, active, rgb(hex).into(), theme)
        } else {
            mono_txt(11.0, if active { theme.ice_hi } else if unbound { theme.faint } else { theme.ink2 }, if unbound { "—" } else { badge_label })
                .flex_shrink_0()
                .px(px(8.0))
                .py(px(2.5))
                .rounded(px(5.0))
                .border_1()
                .border_color(if active { theme.ice } else if unbound { theme.hairline } else { theme.line })
                .bg(if active { theme.badge } else if unbound { transparent_black() } else { theme.field })
                .font_weight(if unbound { FontWeight::NORMAL } else { FontWeight::SEMIBOLD })
                .whitespace_nowrap()
        })
}

fn render_tool_path_row(
    id_prefix: &'static str,
    label: &'static str,
    resolved: Option<&str>,
    is_custom: bool,
    theme: SkylineTheme,
    on_browse: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_clear: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    hbetween(10.0)
        .child(
            vstack(1.5)
                .flex_1()
                .min_w_0()
                .child(bold_txt(12.0, theme.ink2, label))
                .child(
                    mono_txt(11.0, if resolved.is_some() { theme.sub } else { theme.faint }, resolved.unwrap_or("Not detected — click Browse… or Install above").to_string())
                        .overflow_hidden()
                        .whitespace_nowrap(),
                ),
        )
        .child(
            hstack(6.0)
                .flex_shrink_0()
                .child(action_btn(SharedString::from(format!("{id_prefix}-browse")), "Browse…", false, theme, on_browse))
                .when(is_custom, |row| row.child(action_btn(SharedString::from(format!("{id_prefix}-auto")), "Auto", false, theme, on_clear))),
        )
}

fn face_btn(label: &'static str, active: bool, accent: Hsla, theme: SkylineTheme) -> Div {
    let idle_fg: Hsla = if theme.light {
        match label {
            "Y" => rgb(0x946200).into(),
            "A" => rgb(0x2A7A1F).into(),
            "B" => rgb(0xB82E24).into(),
            "X" => rgb(0x1E5EB8).into(),
            "△" => rgb(0x197A60).into(),
            "×" => rgb(0x285CA6).into(),
            "□" => rgb(0x9E387E).into(),
            "○" => rgb(0xB83B26).into(),
            _ => accent,
        }
    } else {
        accent
    };
    div()
        .w(px(24.0))
        .h(px(24.0))
        .rounded(px(12.0))
        .border_1()
        .border_color(if active { accent } else { theme.line })
        .bg(if active { accent } else { theme.bg })
        .flex()
        .items_center()
        .justify_center()
        .font_family(SkylineTheme::FONT_MONO)
        .text_size(px(11.0))
        .font_weight(FontWeight::BOLD)
        .text_color(if active { rgb(0x0D1318).into() } else { idle_fg })
        .child(label)
}

/// Windows component status card with pre-flight confirmation and progress.
fn component_card(
    component: PrereqComponent,
    comp: &ComponentHealth,
    confirm_open: bool,
    job: Option<&PrereqJobProgress>,
    any_job_active: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let accent = if comp.installed { theme.ok } else { theme.warn };
    let is_job_active = job.is_some_and(|j| j.active);
    let (comp_slug, short_action) = match component {
        PrereqComponent::DirectPlay => ("directplay", "Enable"),
        PrereqComponent::DirectX9 => ("directx9", "Install"),
        PrereqComponent::VcRedistX86 => ("vcredist", "Install"),
    };
    let plan = prereq_plan(component);

    card(16.0, 12.0, theme)
        .border_color(if confirm_open { theme.ice.opacity(0.45) } else { theme.hairline })
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(14.0))
                .child(
                    div()
                        .w(px(36.0))
                        .h(px(36.0))
                        .flex_shrink_0()
                        .rounded(px(18.0))
                        .border_1()
                        .border_color(accent.opacity(0.45))
                        .bg(accent.opacity(0.12))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(if comp.installed { "icons/check.svg" } else { "icons/alert.svg" }, 15.0, 15.0, accent)),
                )
                .child(
                    vstack(4.0)
                        .flex_1()
                        .min_w_0()
                        .child(
                            hstack(10.0)
                                .child(bold_txt(14.0, theme.ink, comp.name))
                                .child(
                                    mono_txt(10.5, accent, if comp.installed { "Installed" } else { "Missing" })
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(6.0))
                                        .bg(accent.opacity(0.16))
                                        .font_weight(FontWeight::SEMIBOLD),
                                ),
                        )
                        .child(txt(12.0, theme.sub, comp.detail.clone())),
                )
                .when(!comp.installed && !is_job_active, |r| {
                    r.child(
                        hstack(8.0)
                            .when(component == PrereqComponent::DirectPlay, |b| {
                                b.child(action_btn("prereq-directplay-winfeatures", "Windows Features…", false, theme, cx.listener(|this, _, _, cx| {
                                    this.dispatch(EngineAction::OpenWindowsFeatures, cx);
                                })))
                            })
                            .child(action_btn(
                                SharedString::from(format!("prereq-open-{comp_slug}")),
                                if confirm_open { "Hide steps" } else { short_action },
                                !confirm_open && !any_job_active,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    if !any_job_active {
                                        this.prereq_confirm = (this.prereq_confirm != Some(component)).then_some(component);
                                        cx.notify();
                                    }
                                }),
                            )),
                    )
                }),
        )
        .when(confirm_open && !is_job_active, |c| {
            c.child(
                vstack(8.0)
                    .p(px(12.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(theme.ice.opacity(0.35))
                    .bg(theme.field)
                    .child(bold_txt(12.5, theme.ink, format!("Before running — {}", plan.title)))
                    .children(plan.steps.iter().map(|step| txt(12.0, theme.ink2, format!("• {step}"))))
                    .when_some(plan.download_note, |b, note| b.child(txt(11.5, theme.sub, format!("Download: {note}"))))
                    .child(
                        mono_txt(11.0, theme.ink2, plan.command_preview)
                            .px(px(10.0))
                            .py(px(6.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(theme.hairline)
                            .bg(theme.bg),
                    )
                    .child(
                        hstack(8.0)
                            .pt(px(2.0))
                            .justify_end()
                            .child(action_btn(SharedString::from(format!("prereq-cancel-plan-{comp_slug}")), "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                this.prereq_confirm = None;
                                cx.notify();
                            })))
                            .child(action_btn(SharedString::from(format!("prereq-confirm-{comp_slug}")), component.action_label(), true, theme, cx.listener(move |this, _, _, cx| {
                                this.prereq_confirm = None;
                                this.dispatch(EngineAction::InstallPrereq(component), cx);
                            }))),
                    ),
            )
        })
        .when_some(job, |c, j| {
            let j_accent = if j.active { theme.ice } else if j.error.is_some() || j.restart_required { theme.warn } else { theme.ok };
            let body_msg = j.error.as_deref().unwrap_or(j.detail.as_str()).to_string();
            c.child(
                vstack(6.0)
                    .p(px(10.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(j_accent.opacity(0.35))
                    .bg(theme.field)
                    .child(
                        hbetween(8.0)
                            .child(bold_txt(12.5, j_accent, j.stage.clone()))
                            .when(j.active, |r| {
                                r.child(
                                    hstack(8.0)
                                        .child(mono_txt(11.5, theme.sub, format!("{}%", j.percent)))
                                        .child(action_btn(SharedString::from(format!("prereq-cancel-job-{comp_slug}")), "Cancel", false, theme, cx.listener(|this, _, _, cx| {
                                            this.dispatch(EngineAction::CancelPrereqJob, cx);
                                        }))),
                                )
                            }),
                    )
                    .when(j.active, |b| b.child(progress_bar(j.percent, 4.0, theme.ice, theme.line)))
                    .child(txt(11.5, theme.sub, body_msg)),
            )
        })
}

fn status_badge(name: &'static str, ok: bool, theme: SkylineTheme) -> Div {
    let accent = if ok { theme.ok } else { theme.faint };
    div()
        .px(px(10.0))
        .py(px(4.0))
        .rounded(px(6.0))
        .bg(if ok {
            theme.ok.opacity(0.14)
        } else {
            theme.field
        })
        .border_1()
        .border_color(if ok {
            theme.ok.opacity(0.35)
        } else {
            theme.hairline
        })
        .text_size(px(12.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(accent)
        .child(format!("{name} · {}", if ok { "Found" } else { "Not found" }))
}

fn pane_title(title: &'static str, theme: SkylineTheme) -> Div {
    div()
        .text_size(px(18.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink)
        .child(title)
}

fn empty_account_settings_card(
    title: &'static str,
    desc: &'static str,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    div()
        .p(px(18.0))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.fill)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .child(card_heading(title, desc, theme))
        .child(action_btn(
            "settings-empty-add-acc",
            "+ Add account",
            true,
            theme,
            cx.listener(|this, _, _, cx| {
                this.dispatch(EngineAction::AddStarterRetailAccount, cx);
                this.open_selected_sheet(cx);
            }),
        ))
}

fn card_heading(title: &'static str, desc: impl Into<SharedString>, theme: SkylineTheme) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(2.0))
        .child(
            div()
                .text_size(px(14.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.ink)
                .child(title),
        )
        .child(
            div()
                .text_size(px(12.0))
                .text_color(theme.sub)
                .child(desc.into()),
        )
}
