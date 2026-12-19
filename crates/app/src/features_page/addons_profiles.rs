use super::addons::{AddonsInputField, AddonsUiState};
use crate::sanitize::display_profile_name;
use crate::theme::SkylineTheme;
use crate::widgets::{
    action_btn, bold_txt, card, flat_toggle_row, hairline, hbetween, hstack, icon, icon_btn,
    inline_confirm_bar, mono_txt, pill_badge, pill_toggle, sanitize_ui_text, text_input_box, txt,
    vstack, TextInput,
};
use crate::CrystalApp;
use crystal_core::locale::fmt;
use crystal_core::{
    t, AppSnapshot, EngineAction, HookManagerInventory, WindowerProfileSummary,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

const CONSOLE_KEY_PRESETS: [&str; 4] = ["Insert", "F11", "F12", "~"];
const UI_SCALE_PRESETS: [(f32, &str); 4] = [(1.0, "1.0×"), (1.25, "1.25×"), (1.5, "1.5×"), (2.0, "2.0×")];

impl AddonsUiState {
    pub fn toggle_profiles_drawer(&mut self, hm: &HookManagerInventory) {
        self.profiles_open = !self.profiles_open;
        self.confirm_delete_profile = None;
        if self.profiles_open {
            self.profile_creating_new = false;
            self.sync_profile_draft(hm);
        } else if self.active_input == Some(AddonsInputField::ProfileName) {
            self.active_input = None;
        }
    }

    pub(super) fn select_profile(&mut self, prof: &WindowerProfileSummary) {
        self.profile_creating_new = false;
        self.profile_selected_name = (!prof.is_default()).then(|| prof.name.clone());
        self.profile_draft = prof.clone();
        self.confirm_delete_profile = None;
        if self.active_input == Some(AddonsInputField::ProfileName) { self.active_input = None; }
    }

    pub(super) fn select_default_profile(&mut self, hm: &HookManagerInventory) {
        self.profile_creating_new = false;
        self.profile_selected_name = None;
        self.profile_draft = default_windower_profile(&hm.windower_profiles);
        self.confirm_delete_profile = None;
        if self.active_input == Some(AddonsInputField::ProfileName) { self.active_input = None; }
    }

    pub(super) fn start_new_profile(&mut self, hm: &HookManagerInventory) {
        let mut base = default_windower_profile(&hm.windower_profiles);
        base.name.clear();
        self.profile_creating_new = true;
        self.profile_selected_name = None;
        self.profile_draft = base;
        self.confirm_delete_profile = None;
        self.active_input = Some(AddonsInputField::ProfileName);
    }

    fn sync_profile_draft(&mut self, hm: &HookManagerInventory) {
        if let Some(ref wanted) = self.profile_selected_name
            && let Some(found) = hm.windower_profiles.iter().find(|p| !p.is_default() && p.name.eq_ignore_ascii_case(wanted))
        {
            self.profile_draft = found.clone();
            return;
        }
        self.profile_selected_name = None;
        self.profile_draft = default_windower_profile(&hm.windower_profiles);
    }
}

fn default_windower_profile(profiles: &[WindowerProfileSummary]) -> WindowerProfileSummary {
    profiles.iter().find(|p| p.is_default()).cloned().unwrap_or_default()
}

/// Returns the previous profile name to remove when saving an edited non-Default Windower profile
/// under a different (case-insensitive) name so renaming never leaves an orphaned duplicate.
fn renamed_profile_previous_name(
    is_default: bool,
    creating_new: bool,
    selected_name: Option<&str>,
    new_name: &str,
) -> Option<String> {
    if is_default || creating_new {
        return None;
    }
    let orig = selected_name?.trim();
    let next = new_name.trim();
    if orig.is_empty() || next.is_empty() || orig.eq_ignore_ascii_case(next) {
        return None;
    }
    Some(orig.to_string())
}

pub(super) fn render_windower_profiles_panel(
    snap: &AppSnapshot,
    ui: &AddonsUiState,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> Div {
    let privacy_on = snap.settings.privacy_mode;
    let hm = &snap.hook_manager;
    let draft = &ui.profile_draft;
    let is_default = !ui.profile_creating_new && ui.profile_selected_name.is_none();
    let show_name = ui.profile_creating_new || ui.profile_selected_name.is_some();
    let clean_name = sanitize_ui_text(&draft.name, 64, false);
    let can_save = is_default || !draft.name.trim().is_empty();
    let selected_named = if ui.profile_creating_new { None } else { ui.profile_selected_name.as_deref() };
    let confirming_del = selected_named.is_some_and(|sel| {
        ui.confirm_delete_profile.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(sel))
    });
    let custom_ckey = !draft.console_key.trim().is_empty()
        && !CONSOLE_KEY_PRESETS.iter().any(|k| k.eq_ignore_ascii_case(draft.console_key.trim()));

    card(16.0, 12.0, theme)
        .border_color(theme.ice.opacity(0.32))
        .child(
            hbetween(10.0)
                .child(hstack(7.0).child(icon("icons/sliders.svg", 14.0, 14.0, theme.ice)).child(bold_txt(13.5, theme.ink, t("Profile settings"))))
                .child(icon_btn("addons-prof-close", "icons/win-close.svg", (12.0, 12.0), (24.0, 24.0), theme.sub, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.profiles_open = false;
                    this.addons_ui.confirm_delete_profile = None;
                    if this.addons_ui.active_input == Some(AddonsInputField::ProfileName) { this.addons_ui.active_input = None; }
                    cx.notify();
                }))),
        )
        .child(
            hstack(6.0)
                .flex_wrap()
                .children(hm.windower_profiles.iter().enumerate().map(|(i, prof)| {
                    let is_def = prof.is_default();
                    let label = if is_def {
                        t("Default profile").to_string()
                    } else {
                        display_profile_name(&prof.name, privacy_on)
                    };
                    let active = !ui.profile_creating_new
                        && ((is_def && ui.profile_selected_name.is_none())
                            || (!is_def && ui.profile_selected_name.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(&prof.name))));
                    let p_clone = prof.clone();
                    pill_toggle(SharedString::from(format!("addons-prof-pill-{i}")), label, active, theme, cx.listener(move |this, _, _, cx| {
                        this.addons_ui.select_profile(&p_clone);
                        cx.notify();
                    }))
                    .whitespace_nowrap()
                }))
                .child(
                    pill_toggle("addons-prof-new", t("+ New profile"), ui.profile_creating_new, theme, cx.listener(|this, _, _, cx| {
                        let snap = this.engine.snapshot();
                        this.addons_ui.start_new_profile(&snap.hook_manager);
                        cx.notify();
                    }))
                    .whitespace_nowrap(),
                ),
        )
        .child(hairline(theme))
        .when(show_name, |col| {
            col.child(
                vstack(5.0)
                    .child(bold_txt(12.0, theme.sub, t("Profile name")))
                    .child(text_input_box(
                        "addons-prof-name-input",
                        TextInput {
                            placeholder: t("Profile name…"),
                            value: &clean_name,
                            secret: privacy_on,
                            focused: ui.active_input == Some(AddonsInputField::ProfileName),
                            height: 34.0,
                        },
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.addons_ui.ashita_ini_menu_open = false;
                            this.addons_ui.confirm_delete_profile = None;
                            this.addons_ui.active_input = Some(AddonsInputField::ProfileName);
                            cx.notify();
                        }),
                    )),
            )
        })
        .child(
            hbetween(10.0)
                .flex_wrap()
                .child(bold_txt(12.5, theme.sub, t("Console key")).whitespace_nowrap())
                .child(
                    hstack(6.0)
                        .flex_wrap()
                        .when(custom_ckey, |row| {
                            row.child(pill_badge(sanitize_ui_text(draft.console_key.trim(), 24, false), theme.ice, true))
                        })
                        .children(CONSOLE_KEY_PRESETS.into_iter().enumerate().map(|(i, key)| {
                            let active = draft.console_key.eq_ignore_ascii_case(key);
                            pill_toggle(SharedString::from(format!("addons-prof-ckey-{i}")), key, active, theme, cx.listener(move |this, _, _, cx| {
                                this.addons_ui.profile_draft.console_key = key.to_string();
                                cx.notify();
                            }))
                            .whitespace_nowrap()
                        })),
                ),
        )
        .child(
            hbetween(10.0)
                .flex_wrap()
                .child(
                    hstack(8.0)
                        .child(bold_txt(12.5, theme.sub, t("UI scale")).whitespace_nowrap())
                        .child(mono_txt(11.5, theme.ice_hi, fmt::hook_ui_scale_pct(draft.ui_scale)).whitespace_nowrap()),
                )
                .child(hstack(6.0).flex_wrap().children(UI_SCALE_PRESETS.into_iter().enumerate().map(|(i, (scale, lbl))| {
                    let active = (draft.ui_scale - scale).abs() < 0.01;
                    pill_toggle(SharedString::from(format!("addons-prof-scale-{i}")), lbl, active, theme, cx.listener(move |this, _, _, cx| {
                        this.addons_ui.profile_draft.ui_scale = scale;
                        cx.notify();
                    }))
                    .whitespace_nowrap()
                }))),
        )
        .child(
            vstack(0.0)
                .border_t_1()
                .border_color(theme.hairline)
                .child(flat_toggle_row("addons-prof-gamepad", "Always enable gamepad", "", draft.always_enable_gamepad, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.profile_draft.always_enable_gamepad = !this.addons_ui.profile_draft.always_enable_gamepad;
                    cx.notify();
                })))
                .child(flat_toggle_row("addons-prof-winkey", "Allow Windows key", "", draft.allow_win_key, theme, cx.listener(|this, _, _, cx| {
                    this.addons_ui.profile_draft.allow_win_key = !this.addons_ui.profile_draft.allow_win_key;
                    cx.notify();
                }))),
        )
        .child(
            hbetween(10.0)
                .flex_wrap()
                .child(
                    action_btn("addons-prof-save", t("Save profile"), can_save, theme, cx.listener(move |this, _, _, cx| {
                        if !is_default && this.addons_ui.profile_draft.name.trim().is_empty() {
                            this.addons_ui.active_input = Some(AddonsInputField::ProfileName);
                            cx.notify();
                            return;
                        }
                        let mut profile = this.addons_ui.profile_draft.clone();
                        profile.name = if is_default { String::new() } else { profile.name.trim().to_string() };
                        let rename_from = renamed_profile_previous_name(
                            is_default,
                            this.addons_ui.profile_creating_new,
                            this.addons_ui.profile_selected_name.as_deref(),
                            &profile.name,
                        );
                        this.addons_ui.confirm_delete_profile = None;
                        this.addons_ui.dismissed_notice = None;
                        this.dispatch(
                            EngineAction::SaveWindowerProfile {
                                profile: profile.clone(),
                                rename_from,
                            },
                            cx,
                        );
                        if !matches!(this.engine.snapshot().hook_manager.status_notice, Some((false, _))) {
                            this.addons_ui.profile_creating_new = false;
                            this.addons_ui.profile_selected_name = (!profile.name.is_empty()).then(|| profile.name.clone());
                            this.addons_ui.profile_draft = profile;
                            this.addons_ui.active_input = None;
                            cx.notify();
                        }
                    }))
                    .whitespace_nowrap()
                    .when(!can_save, |btn| btn.opacity(0.55).cursor_default()),
                )
                .child(render_delete_action(selected_named, is_default, confirming_del, privacy_on, theme, cx)),
        )
}

fn render_delete_action(
    selected_named: Option<&str>,
    is_default: bool,
    confirming_del: bool,
    privacy_on: bool,
    theme: SkylineTheme,
    cx: &mut Context<CrystalApp>,
) -> AnyElement {
    if let Some(sel_name) = selected_named {
        let sel_owned = sel_name.to_string();
        let sel_clean = display_profile_name(sel_name, privacy_on);
        if confirming_del {
            inline_confirm_bar(
                "addons-prof-del",
                fmt::hook_delete_profile_confirm(&sel_clean),
                "Delete",
                theme,
                cx.listener(move |this, _, _, cx| {
                    this.addons_ui.confirm_delete_profile = None;
                    this.addons_ui.dismissed_notice = None;
                    this.dispatch(EngineAction::DeleteWindowerProfile { name: sel_owned.clone() }, cx);
                    let fresh = this.engine.snapshot();
                    if !matches!(fresh.hook_manager.status_notice, Some((false, _))) {
                        this.addons_ui.select_default_profile(&fresh.hook_manager);
                        cx.notify();
                    }
                }),
                cx.listener(|this, _, _, cx| {
                    this.addons_ui.confirm_delete_profile = None;
                    cx.notify();
                }),
            )
            .into_any_element()
        } else {
            action_btn("addons-prof-del-ask", t("Delete profile"), false, theme, cx.listener(move |this, _, _, cx| {
                this.addons_ui.confirm_delete_profile = Some(sel_owned.clone());
                cx.notify();
            }))
            .whitespace_nowrap()
            .into_any_element()
        }
    } else if is_default {
        txt(12.5, theme.faint, t("Delete profile"))
            .px(px(12.0))
            .py(px(6.0))
            .rounded(px(8.0))
            .border_1()
            .border_color(theme.hairline)
            .bg(theme.field)
            .opacity(0.55)
            .whitespace_nowrap()
            .into_any_element()
    } else {
        action_btn("addons-prof-new-cancel", t("Cancel"), false, theme, cx.listener(|this, _, _, cx| {
            let snap = this.engine.snapshot();
            this.addons_ui.select_default_profile(&snap.hook_manager);
            cx.notify();
        }))
        .whitespace_nowrap()
        .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn renamed_windower_profile_returns_origin_only_on_non_default_rename() {
        // Real rename of an existing non-Default profile returns the original name.
        assert_eq!(
            renamed_profile_previous_name(false, false, Some("Main"), "Raid").as_deref(),
            Some("Main")
        );
        // Case-only edit updates in place; never delete the profile just saved.
        assert_eq!(
            renamed_profile_previous_name(false, false, Some("main"), "Main"),
            None
        );
        // Unchanged name, default profile, and newly created profiles never trigger deletion.
        assert_eq!(
            renamed_profile_previous_name(false, false, Some("Main"), "Main"),
            None
        );
        assert_eq!(
            renamed_profile_previous_name(true, false, Some("Main"), "Raid"),
            None
        );
        assert_eq!(
            renamed_profile_previous_name(false, true, Some("Main"), "Raid"),
            None
        );
        assert_eq!(
            renamed_profile_previous_name(false, false, None, "Raid"),
            None
        );
    }
}
