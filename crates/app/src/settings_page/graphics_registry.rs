use super::scope_bar::{
    conflict_amber_row, dgvoodoo_res_conflict_badge, domain_section_header, is_dword_overridden,
    menu_scale_conflict_badge, reg_key_tag, resolution_conflict_badge, row_override_chip,
    window_mode_conflict_badge,
};
use super::{
    dropdown_list_box, dword_dropdown, dword_left_toggle, stepped_slider, toggle_dd,
    DwordDropdown, DwordScope, DwordToggle, SettingsDropdown,
};
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, card, card_heading, dropdown_trigger, hairline, hbetween, hstack, menu_check_item,
    mono_txt, txt, vstack,
};
use crate::CrystalApp;
use crystal_core::{t, AccountView, AppSnapshot, EngineAction};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

fn decode_gamma_step(raw_opt: Option<u32>) -> u32 {
    match raw_opt {
        None | Some(0) => 5,
        Some(v) if v <= 10 => v,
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

fn sync_windower_btn(
    id: &'static str,
    account_idx: usize,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Stateful<Div> {
    action_btn(
        id,
        t("Sync to Windower"),
        false,
        theme,
        cx.listener(move |this, _, _, cx| {
            this.dispatch(
                EngineAction::SyncCrystalDisplayToWindowerProfile { account_idx },
                cx,
            );
        }),
    )
    .py(px(3.5))
    .px(px(9.0))
    .flex_shrink_0()
    .whitespace_nowrap()
}

/// Renders Domain A (`FFXI REGISTRY`) — Display & Image Quality virtual registry cards.
pub(super) fn render_registry_graphics_cards(
    snap: &AppSnapshot,
    acc: Option<&AccountView>,
    scope_global: bool,
    open_dd: Option<SettingsDropdown>,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let scoped_acc = acc.filter(|_| !scope_global);
    let scope = match scoped_acc {
        Some(a) => DwordScope::Account(a),
        None => DwordScope::Global(&snap.default_ffxi_dwords),
    };
    let acc_idx = scoped_acc.map(|a| a.index);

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
        (t("Auto (match display)"), None),
        ("1280 × 720", Some((1280, 720))),
        ("1920 × 1080", Some((1920, 1080))),
        ("2560 × 1440", Some((2560, 1440))),
    ];
    let win_modes = [
        (3u32, t("Borderless fullscreen")),
        (2, t("Borderless windowed")),
        (1, t("Windowed")),
        (0, t("Fullscreen")),
    ];
    let bg_presets = [
        (1024u32, "1024 × 1024"),
        (2048, "2048 × 2048"),
        (4096, t("4096 × 4096 · recommended")),
    ];
    let mip_presets = [
        (6u32, t("Level 6 (best)")),
        (5, t("Level 5")),
        (4, t("Level 4")),
        (3, t("Level 3")),
        (2, t("Level 2")),
        (1, t("Level 1")),
        (0, t("Off")),
    ];
    let tex_presets = [(2u32, t("Uncompressed (best)")), (1, t("High")), (0, t("Low"))];
    let map_presets = [(1u32, t("Uncompressed (sharper)")), (0, t("Compressed"))];
    let env_presets = [(0u32, t("Off")), (1, t("Normal")), (2, t("Smooth"))];

    let cur_wm = scope.read("0034", 3);
    let cur_res = (scope.read("0001", 1920), scope.read("0002", 1080));
    let cur_menu_res = match (scope.read("0037", 0), scope.read("0038", 0)) {
        (mw, mh) if mw > 0 && mh > 0 => Some((mw, mh)),
        _ => None,
    };
    let bg_res = scope.read("0003", 2048);
    let mip = scope.read("0000", 6);
    let tex = scope.read("0018", 2);
    let map_comp = scope.read("0019", 1);
    let env = scope.read("0011", 2);
    let bump = scope.read("0017", 1) != 0;
    let gamma_step = decode_gamma_step(scope.read_opt("0028"));
    let gamma_val = (gamma_step as f32 - 5.0) * 0.2;
    let gfx_stab = scope.read("0040", 0) != 0;
    let keep_aspect = scope.read("0044", 1) != 0;

    let wm_label = win_modes
        .iter()
        .find(|(m, _)| *m == cur_wm)
        .map(|(_, l)| *l)
        .unwrap_or_else(|| t("Borderless fullscreen"));
    let res_label = format!("{} × {}", cur_res.0, cur_res.1);
    let menu_label = menu_res_presets
        .iter()
        .find(|(_, sz)| *sz == cur_menu_res)
        .map(|(l, _)| l.to_string())
        .unwrap_or_else(|| match cur_menu_res {
            Some((w, h)) => format!("{w} × {h}"),
            None => t("Auto (match display)").into(),
        });

    // Live conflict diagnostics: exact in Account mode, or summarized across accounts in Global mode.
    let (wm_conflict, res_conflict, dg_conflict, menu_conflict) =
        resolve_display_conflicts(snap, acc, scope_global);

    let wm_override = scoped_acc.map(|a| (a.index, is_dword_overridden(a, &["0034"])));
    let res_override = scoped_acc.map(|a| (a.index, is_dword_overridden(a, &["0001", "0002"])));
    let menu_override = scoped_acc.map(|a| (a.index, is_dword_overridden(a, &["0037", "0038"])));
    let gamma_override = scoped_acc.map(|a| (a.index, is_dword_overridden(a, &["0028"])));

    vstack(14.0)
        .child(domain_section_header(
            "FFXI REGISTRY",
            theme.gold,
            "Virtualized HKLM\\…\\FinalFantasyXI keys injected in memory — zero Windows registry writes",
            theme,
        ))
        .child(
            card(16.0, 14.0, theme)
                .child(card_heading(
                    t("Display"),
                    t("The game window and how large the interface is drawn."),
                    theme,
                ))
                // Window mode [0034]
                .child(
                    vstack(8.0)
                        .child(display_dropdown_row(
                            DisplayDropdownRowSpec {
                                id: "set-dd-wm",
                                title: t("Window mode"),
                                reg_code: "0034",
                                desc: t("How the game window sits on your desktop."),
                                current_value: wm_label,
                                open: open_dd == Some(SettingsDropdown::WindowMode),
                                override_meta: wm_override
                                    .map(|(i, ov)| (i, ov, &["0034"][..], "0034")),
                            },
                            theme,
                            cx.listener(|this, _, _, cx| {
                                toggle_dd(this, SettingsDropdown::WindowMode, cx)
                            }),
                            cx,
                        ))
                        .when_some(wm_conflict, |col, (msg, sync_idx)| {
                            let btn = sync_idx.map(|i| {
                                sync_windower_btn("sync-win-mode-btn", i, theme, cx)
                            });
                            col.child(conflict_amber_row(msg, btn, theme))
                        })
                        .when(open_dd == Some(SettingsDropdown::WindowMode), |c| {
                            c.child(dropdown_list_box(
                                win_modes.into_iter().map(|(mode, label)| {
                                    menu_check_item(
                                        SharedString::from(format!("set-wm-{mode}")),
                                        label,
                                        cur_wm == mode,
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            this.settings_dropdown = None;
                                            let action = match acc_idx {
                                                Some(idx) => {
                                                    EngineAction::SetAccountWindowMode { idx, mode }
                                                }
                                                None => EngineAction::SetGlobalDword {
                                                    key: "0034".into(),
                                                    value: mode,
                                                },
                                            };
                                            this.dispatch(action, cx);
                                        }),
                                    )
                                }),
                                theme,
                            ))
                        }),
                )
                .child(hairline(theme))
                // Window resolution [0001/0002]
                .child(
                    vstack(8.0)
                        .child(display_dropdown_row(
                            DisplayDropdownRowSpec {
                                id: "set-dd-res",
                                title: t("Window resolution"),
                                reg_code: "0001/0002",
                                desc: t("The size the game renders at."),
                                current_value: &res_label,
                                open: open_dd == Some(SettingsDropdown::Resolution),
                                override_meta: res_override
                                    .map(|(i, ov)| (i, ov, &["0001", "0002"][..], "0001")),
                            },
                            theme,
                            cx.listener(|this, _, _, cx| {
                                toggle_dd(this, SettingsDropdown::Resolution, cx)
                            }),
                            cx,
                        ))
                        .when_some(res_conflict, |col, (msg, sync_idx)| {
                            let btn = sync_idx.map(|i| {
                                sync_windower_btn("sync-win-res-btn", i, theme, cx)
                            });
                            col.child(conflict_amber_row(msg, btn, theme))
                        })
                        .when_some(dg_conflict, |col, msg| {
                            col.child(conflict_amber_row(msg, None, theme))
                        })
                        .when(open_dd == Some(SettingsDropdown::Resolution), |c| {
                            c.child(dropdown_list_box(
                                res_presets.into_iter().enumerate().map(
                                    |(i, (label, width, height))| {
                                        menu_check_item(
                                            SharedString::from(format!("set-res-{i}")),
                                            label,
                                            cur_res == (width, height),
                                            theme,
                                            cx.listener(move |this, _, _, cx| {
                                                this.settings_dropdown = None;
                                                let action = match acc_idx {
                                                    Some(idx) => {
                                                        EngineAction::SetAccountResolution {
                                                            idx,
                                                            width,
                                                            height,
                                                        }
                                                    }
                                                    None => EngineAction::SetGlobalDwords(vec![
                                                        ("0001".into(), width),
                                                        ("0002".into(), height),
                                                    ]),
                                                };
                                                this.dispatch(action, cx);
                                            }),
                                        )
                                    },
                                ),
                                theme,
                            ))
                        }),
                )
                .child(hairline(theme))
                // Menu resolution [0037/0038]
                .child(
                    vstack(8.0)
                        .child(display_dropdown_row(
                            DisplayDropdownRowSpec {
                                id: "set-dd-mres",
                                title: t("Menu resolution"),
                                reg_code: "0037/0038",
                                desc: t("The size menus are laid out at (Vanilla & Ashita UI scale)."),
                                current_value: &menu_label,
                                open: open_dd == Some(SettingsDropdown::MenuResolution),
                                override_meta: menu_override
                                    .map(|(i, ov)| (i, ov, &["0037", "0038"][..], "0037")),
                            },
                            theme,
                            cx.listener(|this, _, _, cx| {
                                toggle_dd(this, SettingsDropdown::MenuResolution, cx)
                            }),
                            cx,
                        ))
                        .when_some(menu_conflict, |col, msg| {
                            col.child(conflict_amber_row(msg, None, theme))
                        })
                        .when(open_dd == Some(SettingsDropdown::MenuResolution), |c| {
                            c.child(dropdown_list_box(
                                menu_res_presets.into_iter().enumerate().map(|(i, (label, size))| {
                                    menu_check_item(
                                        SharedString::from(format!("set-mres-{i}")),
                                        label,
                                        cur_menu_res == size,
                                        theme,
                                        cx.listener(move |this, _, _, cx| {
                                            this.settings_dropdown = None;
                                            match acc_idx {
                                                Some(idx) => {
                                                    this.dispatch(
                                                        EngineAction::SetAccountMenuResolution {
                                                            idx,
                                                            size,
                                                        },
                                                        cx,
                                                    );
                                                }
                                                None => {
                                                    let (mw, mh) = size.unwrap_or((0, 0));
                                                    this.dispatch(
                                                        EngineAction::SetGlobalDwords(vec![
                                                            ("0037".into(), mw),
                                                            ("0038".into(), mh),
                                                        ]),
                                                        cx,
                                                    );
                                                }
                                            }
                                        }),
                                    )
                                }),
                                theme,
                            ))
                        }),
                ),
        )
        .child(
            card(16.0, 14.0, theme)
                .child(card_heading(
                    t("Image quality"),
                    t("Texture, scenery, brightness, and aspect settings. Higher settings use more video memory."),
                    theme,
                ))
                .child(dword_dropdown(
                    DwordDropdown {
                        title: t("Background resolution"),
                        reg_code: "0003/0004",
                        desc: t("Detail of the surrounding scenery. 4096 suits most modern graphics cards."),
                        key: "0003",
                        reset_keys: &["0003", "0004"],
                        cur_val: bg_res,
                        options: &bg_presets,
                        dd: SettingsDropdown::BgResolution,
                        open_dd,
                        scope,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_dropdown(
                    DwordDropdown {
                        title: t("Mip mapping"),
                        reg_code: "0000",
                        desc: t("Smooths textures in the distance to reduce shimmering."),
                        key: "0000",
                        reset_keys: &["0000"],
                        cur_val: mip,
                        options: &mip_presets,
                        dd: SettingsDropdown::MipMapping,
                        open_dd,
                        scope,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_dropdown(
                    DwordDropdown {
                        title: t("Texture compression"),
                        reg_code: "0018",
                        desc: t("Uncompressed textures are the sharpest."),
                        key: "0018",
                        reset_keys: &["0018"],
                        cur_val: tex,
                        options: &tex_presets,
                        dd: SettingsDropdown::TextureComp,
                        open_dd,
                        scope,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_dropdown(
                    DwordDropdown {
                        title: t("Map compression"),
                        reg_code: "0019",
                        desc: t("Uncompressed maps are easier to read."),
                        key: "0019",
                        reset_keys: &["0019"],
                        cur_val: map_comp,
                        options: &map_presets,
                        dd: SettingsDropdown::MapComp,
                        open_dd,
                        scope,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_dropdown(
                    DwordDropdown {
                        title: t("Environment animation"),
                        reg_code: "0011",
                        desc: t("Moving water, foliage and other scenery."),
                        key: "0011",
                        reset_keys: &["0011"],
                        cur_val: env,
                        options: &env_presets,
                        dd: SettingsDropdown::EnvAnim,
                        open_dd,
                        scope,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_left_toggle(
                    DwordToggle {
                        id: "set-bump-map",
                        title: t("Bump mapping"),
                        reg_code: "0017",
                        desc: t("Adds surface depth and lighting detail to terrain and stone."),
                        scope,
                        key: "0017",
                        on: bump,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(
                    hbetween(16.0)
                        .child(
                            vstack(2.0)
                                .flex_1()
                                .min_w_0()
                                .child(
                                    hstack(6.0)
                                        .flex_wrap()
                                        .child(
                                            txt(13.5, theme.ink, t("Gamma"))
                                                .font_weight(FontWeight::MEDIUM),
                                        )
                                        .child(reg_key_tag("0028", theme))
                                        .when_some(gamma_override, |row, (i, is_custom)| {
                                            row.child(row_override_chip(
                                                is_custom,
                                                "0028",
                                                theme,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.dispatch(
                                                        EngineAction::ClearAccountDwordOverride {
                                                            idx: i,
                                                            keys: vec!["0028".into()],
                                                        },
                                                        cx,
                                                    );
                                                }),
                                            ))
                                        }),
                                )
                                .child(txt(
                                    12.0,
                                    theme.sub,
                                    t("Overall brightness. Click the value to reset to +0.00."),
                                )),
                        )
                        .child(
                            hstack(10.0)
                                .flex_shrink_0()
                                .child(stepped_slider(
                                    "gamma-step",
                                    0..=10,
                                    gamma_step,
                                    16.0,
                                    theme,
                                    move |step, this, cx| {
                                        let action = match acc_idx {
                                            Some(idx) => EngineAction::SetAccountDword {
                                                idx,
                                                key: "0028".into(),
                                                value: encode_gamma_step(step),
                                            },
                                            None => EngineAction::SetGlobalDword {
                                                key: "0028".into(),
                                                value: encode_gamma_step(step),
                                            },
                                        };
                                        this.dispatch(action, cx);
                                    },
                                    cx,
                                ))
                                .child(
                                    mono_txt(12.5, theme.ink, format!("{gamma_val:+.2}"))
                                        .id("gamma-reset-val")
                                        .w(px(46.0))
                                        .py(px(3.0))
                                        .rounded(px(5.0))
                                        .text_center()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .hover(move |s| s.bg(theme.fill2).text_color(theme.ice))
                                        .active(|s| s.opacity(0.80))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let action = match acc_idx {
                                                Some(idx) => EngineAction::SetAccountDword {
                                                    idx,
                                                    key: "0028".into(),
                                                    value: 0,
                                                },
                                                None => EngineAction::SetGlobalDword {
                                                    key: "0028".into(),
                                                    value: 0,
                                                },
                                            };
                                            this.dispatch(action, cx);
                                        })),
                                ),
                        ),
                )
                .child(hairline(theme))
                .child(dword_left_toggle(
                    DwordToggle {
                        id: "set-gfx-stab",
                        title: t("Graphics stabilization"),
                        reg_code: "0040",
                        desc: t("A compatibility option for drivers that flicker or stutter. Usually off."),
                        scope,
                        key: "0040",
                        on: gfx_stab,
                    },
                    theme,
                    cx,
                ))
                .child(hairline(theme))
                .child(dword_left_toggle(
                    DwordToggle {
                        id: "set-keep-aspect",
                        title: t("Keep aspect ratio"),
                        reg_code: "0044",
                        desc: t("Preserves image proportions in fullscreen and windowed modes. Usually on."),
                        scope,
                        key: "0044",
                        on: keep_aspect,
                    },
                    theme,
                    cx,
                )),
        )
}

struct DisplayDropdownRowSpec<'a> {
    id: &'static str,
    title: &'a str,
    reg_code: &'static str,
    desc: &'a str,
    current_value: &'a str,
    open: bool,
    override_meta: Option<(usize, bool, &'static [&'static str], &'static str)>,
}

fn display_dropdown_row(
    spec: DisplayDropdownRowSpec<'_>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let DisplayDropdownRowSpec {
        id,
        title,
        reg_code,
        desc,
        current_value,
        open,
        override_meta,
    } = spec;
    hbetween(16.0)
        .child(
            vstack(2.0)
                .flex_1()
                .min_w_0()
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .child(
                            txt(13.5, theme.ink, title.to_string())
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(reg_key_tag(reg_code, theme))
                        .when_some(override_meta, |row, (idx, is_custom, keys, reset_id)| {
                            row.child(row_override_chip(
                                is_custom,
                                reset_id,
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.dispatch(
                                        EngineAction::ClearAccountDwordOverride {
                                            idx,
                                            keys: keys.iter().map(|&k| k.to_string()).collect(),
                                        },
                                        cx,
                                    );
                                }),
                            ))
                        }),
                )
                .child(txt(12.0, theme.sub, desc.to_string())),
        )
        .child(
            dropdown_trigger(id, current_value.to_string(), open, 36.0, theme, on_click)
                .w(px(292.0))
                .flex_shrink_0(),
        )
}

type DisplayConflicts = (
    Option<(String, Option<usize>)>,
    Option<(String, Option<usize>)>,
    Option<String>,
    Option<String>,
);

fn resolve_display_conflicts(
    snap: &AppSnapshot,
    acc: Option<&AccountView>,
    scope_global: bool,
) -> DisplayConflicts {
    let privacy_on = snap.settings.privacy_mode;
    if !scope_global
        && let Some(a) = acc
    {
        let wm = window_mode_conflict_badge(&a.overrides, privacy_on).map(|m| (m, Some(a.index)));
        let res = resolution_conflict_badge(&a.overrides, privacy_on)
            .map(|(m, sync)| (m, sync.then_some(a.index)));
        let dg = dgvoodoo_res_conflict_badge(&a.overrides);
        let menu = menu_scale_conflict_badge(&a.overrides, privacy_on);
        return (wm, res, dg, menu);
    }

    // In Global mode, surface single-account exact conflicts or multi-account summary counts.
    let wm_hits: Vec<&AccountView> = snap
        .accounts
        .iter()
        .filter(|a| a.overrides.windower_overrides_mode.is_some())
        .collect();
    let wm = match wm_hits.as_slice() {
        [] => None,
        [only] => window_mode_conflict_badge(&only.overrides, privacy_on).map(|m| {
            let label = if snap.accounts.len() > 1 {
                format!("{}: {m}", only.display_name)
            } else {
                m
            };
            (label, Some(only.index))
        }),
        many => Some((
            format!(
                "Overridden by Windower profile on {} accounts — select an account above to sync",
                many.len()
            ),
            None,
        )),
    };

    let res_hits: Vec<&AccountView> = snap
        .accounts
        .iter()
        .filter(|a| {
            a.overrides.saved_window_size_override.is_some()
                || a.overrides.windower_overrides_res.is_some()
        })
        .collect();
    let res = match res_hits.as_slice() {
        [] => None,
        [only] => resolution_conflict_badge(&only.overrides, privacy_on).map(|(m, sync)| {
            let label = if snap.accounts.len() > 1 {
                format!("{}: {m}", only.display_name)
            } else {
                m
            };
            (label, sync.then_some(only.index))
        }),
        many => {
            let saved_n = many
                .iter()
                .filter(|a| a.overrides.saved_window_size_override.is_some())
                .count();
            let msg = if saved_n == many.len() {
                format!(
                    "Overridden by Windows layout on {} accounts — \"Start at saved size\" is ON",
                    many.len()
                )
            } else {
                format!(
                    "Overridden on {} accounts (Windower / saved window size) — select an account above to inspect or sync",
                    many.len()
                )
            };
            Some((msg, None))
        }
    };

    let dg = snap
        .accounts
        .iter()
        .find_map(|a| dgvoodoo_res_conflict_badge(&a.overrides));

    let menu_hits: Vec<&AccountView> = snap
        .accounts
        .iter()
        .filter(|a| a.overrides.windower_controls_menu_scale.is_some())
        .collect();
    let menu = match menu_hits.as_slice() {
        [] => None,
        [only] => menu_scale_conflict_badge(&only.overrides, privacy_on),
        many => Some(format!(
            "Controlled by Windower UI Scale on {} accounts — 0037/0038 ignored",
            many.len()
        )),
    };

    (wm, res, dg, menu)
}
