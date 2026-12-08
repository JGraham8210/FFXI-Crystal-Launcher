use crate::theme::SkylineTheme;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

#[inline]
pub fn vstack(gap: f32) -> Div {
    div().flex().flex_col().gap(px(gap))
}

#[inline]
pub fn hstack(gap: f32) -> Div {
    div().flex().items_center().gap(px(gap))
}

#[inline]
pub fn hbetween(gap: f32) -> Div {
    div().flex().items_center().justify_between().gap(px(gap))
}

#[inline]
pub fn card(pad: f32, gap: f32, theme: SkylineTheme) -> Div {
    vstack(gap)
        .p(px(pad))
        .rounded(px(10.0))
        .border_1()
        .border_color(theme.hairline)
        .bg(theme.fill)
}

#[inline]
pub fn txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div().text_size(px(size)).text_color(color).child(content.into())
}

#[inline]
pub fn bold_txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(size))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(content.into())
}

#[inline]
pub fn mono_txt(size: f32, color: Hsla, content: impl Into<SharedString>) -> Div {
    div()
        .font_family(SkylineTheme::FONT_MONO)
        .text_size(px(size))
        .text_color(color)
        .child(content.into())
}

#[inline]
pub fn progress_bar(percent: u8, height: f32, fill: Hsla, track: Hsla) -> Div {
    div()
        .w_full()
        .h(px(height))
        .rounded(px(height * 0.5))
        .bg(track)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative((percent.min(100) as f32) / 100.0))
                .bg(fill),
        )
}

/// Dimmed backdrop and centered modal dialog with outside-click dismissal.
pub fn modal_shell(
    id_prefix: &'static str,
    width: f32,
    theme: SkylineTheme,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    body: Div,
) -> Stateful<Div> {
    div()
        .id(SharedString::from(format!("{id_prefix}-backdrop")))
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.62))
        .flex()
        .items_center()
        .justify_center()
        .on_click(on_close)
        .child(
            body.id(SharedString::from(format!("{id_prefix}-dialog")))
                .w(px(width))
                .p(px(20.0))
                .rounded(px(14.0))
                .border_1()
                .border_color(theme.line)
                .bg(theme.rail)
                .shadow_lg()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation()),
        )
}

/// Async native OS file/folder picker (with Linux `zenity`/`kdialog` fallback when
/// `xdg-desktop-portal` FileChooser is absent on minimal Wayland/X11 compositors).
pub fn spawn_path_picker(
    files: bool,
    directories: bool,
    prompt: &'static str,
    cx: &mut Context<crate::CrystalApp>,
    on_pick: impl FnOnce(&mut crate::CrystalApp, std::path::PathBuf, &mut Context<crate::CrystalApp>)
        + 'static,
) {
    // On Linux, `gpui_linux` maps `prompt` to `ashpd`'s `accept_label` (the OK button caption),
    // so keep it a short verb there and use the full `prompt` as the dialog title on fallbacks.
    let accept_prompt = if cfg!(target_os = "windows") {
        prompt
    } else {
        "Select"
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
                .spawn(async move { linux_fallback_path_dialog(files, directories, prompt) })
                .await;
            match fallback {
                Ok(Some(path)) => {
                    let _ = this.update(cx, |app, cx| on_pick(app, path, cx));
                }
                Ok(None) => {}
                Err(fb_err) => {
                    let _ = this.update(cx, |app, cx| {
                        app.push_ui_warn(
                            "system",
                            format!(
                                "File picker unavailable ({portal_err}; {fb_err}). Install xdg-desktop-portal-gtk, xdg-desktop-portal-kde, zenity, or kdialog."
                            ),
                        );
                        cx.notify();
                    });
                }
            }
        }
        #[cfg(target_os = "windows")]
        Ok(Err(err)) => {
            let _ = this.update(cx, |app, cx| {
                app.push_ui_warn("system", format!("Could not open file picker: {err}"));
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
        Ok(_) => return Ok(None), // User cancelled dialog.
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
        Err(e) => Err(format!("zenity/kdialog not found: {e}")),
    }
}

/// Returns `true` for Unicode Bidirectional override/isolate controls that can visually spoof
/// filenames, URLs, or PlayOnline handles (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E/F`, `U+061C`).
#[inline]
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Strips Unicode BiDi override/isolate codepoints and C0/C1 control characters from untrusted
/// remote or external strings (RSS headlines, FFXIAH item names, PlayOnline mail, errors) and
/// bounds length to `max_chars`.
pub fn sanitize_ui_text(raw: &str, max_chars: usize, allow_newlines: bool) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut prev_cr = false;
    for ch in raw.chars() {
        if ch == '\r' {
            prev_cr = true;
            let mapped = if allow_newlines { '\n' } else { ' ' };
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(mapped);
            count += 1;
            continue;
        }
        if ch == '\n' {
            if prev_cr {
                prev_cr = false;
                continue;
            }
            let mapped = if allow_newlines { '\n' } else { ' ' };
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(mapped);
            count += 1;
            continue;
        }
        prev_cr = false;
        if ch == '\t' {
            if count >= max_chars {
                out.push('…');
                return out;
            }
            out.push(' ');
            count += 1;
            continue;
        }
        if is_bidi_control(ch) || ch.is_control() {
            continue;
        }
        if count >= max_chars {
            out.push('…');
            return out;
        }
        out.push(ch);
        count += 1;
    }
    out
}

fn replace_ascii_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_string();
    }
    if !needle.is_ascii() {
        return haystack.replace(needle, replacement);
    }
    let h_low = haystack.to_ascii_lowercase();
    let n_low = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = h_low[cursor..].find(&n_low) {
        let start = cursor + rel;
        let end = start + needle.len();
        if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
            out.push_str(&haystack[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            let step = haystack[cursor..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(1);
            out.push_str(&haystack[cursor..cursor + step]);
            cursor += step;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn mask_known_user_dir_prefix(s: &str, prefix: &str, sep: char) -> String {
    let p_low = prefix.to_ascii_lowercase();
    let mut current = s.to_string();
    loop {
        let c_low = current.to_ascii_lowercase();
        let mut replaced = false;
        let mut search_from = 0usize;
        while let Some(rel) = c_low[search_from..].find(&p_low) {
            let start = search_from + rel;
            let user_start = start + prefix.len();
            if !current.is_char_boundary(start) || !current.is_char_boundary(user_start) {
                search_from = user_start.min(current.len());
                continue;
            }
            let rest = &current[user_start..];
            let seg_len = rest
                .find([sep, '/', '\\', ' ', '"', '\'', ')'])
                .unwrap_or(rest.len());
            let seg = &rest[..seg_len];
            if !seg.is_empty() && seg != "<user>" && seg != "Public" && seg != "Default" {
                let mut next = String::with_capacity(current.len());
                next.push_str(&current[..user_start]);
                next.push_str("<user>");
                next.push_str(&rest[seg_len..]);
                current = next;
                replaced = true;
                break;
            }
            search_from = user_start + seg_len.max(1);
            if search_from >= current.len() {
                break;
            }
        }
        if !replaced {
            break;
        }
    }
    current
}

fn redact_user_path_inner(
    raw: &str,
    privacy_mode: bool,
    home: Option<&str>,
    userprofile: Option<&str>,
    username: Option<&str>,
) -> String {
    let mut out = sanitize_ui_text(raw, 512, false);
    if !privacy_mode || out.is_empty() {
        return out;
    }
    for base in [home, userprofile].into_iter().flatten() {
        let trimmed = base.trim().trim_end_matches(['/', '\\']);
        if trimmed.len() >= 3 {
            out = replace_ascii_ci(&out, trimmed, "~");
            let slash = trimmed.replace('\\', "/");
            if slash != trimmed {
                out = replace_ascii_ci(&out, &slash, "~");
            }
            let backslash = trimmed.replace('/', "\\");
            if backslash != trimmed {
                out = replace_ascii_ci(&out, &backslash, "~");
            }
        }
    }
    for (prefix, sep) in [
        ("/home/", '/'),
        ("/Users/", '/'),
        ("/run/media/", '/'),
        ("/media/", '/'),
        (":\\Users\\", '\\'),
        (":/Users/", '/'),
    ] {
        out = mask_known_user_dir_prefix(&out, prefix, sep);
    }
    if let Some(u) = username.map(str::trim).filter(|u| u.len() >= 2) {
        out = replace_ascii_ci(&out, &format!("/{u}/"), "/<user>/");
        out = replace_ascii_ci(&out, &format!("\\{u}\\"), "\\<user>\\");
    }
    out
}

/// Redacts OS user home directories (`$HOME`, `%USERPROFILE%`, `C:\Users\<Name>`, `/home/<user>`)
/// when `privacy_mode` is enabled, and strips BiDi/control characters unconditionally.
pub fn redact_user_path(raw: &str, privacy_mode: bool) -> String {
    if !privacy_mode {
        return sanitize_ui_text(raw, 512, false);
    }
    let home = std::env::var("HOME").ok();
    let userprofile = std::env::var("USERPROFILE").ok();
    let username = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("USERNAME").ok());
    redact_user_path_inner(
        raw,
        true,
        home.as_deref(),
        userprofile.as_deref(),
        username.as_deref(),
    )
}

/// Redacts account raw names, account IDs, PlayOnline IDs, private-server hosts, and OS user
/// paths from dynamic status/log/error strings when `snap.settings.privacy_mode` is enabled.
pub fn redact_sensitive_text(raw: &str, snap: &crystal_core::AppSnapshot) -> String {
    let mut out = sanitize_ui_text(raw, 1024, false);
    if !snap.settings.privacy_mode || out.is_empty() {
        return out;
    }
    for acc in &snap.accounts {
        let pol = acc.pol_id.trim();
        if !pol.is_empty() {
            out = replace_ascii_ci(&out, pol, "••••••••");
        }
        let raw_name = acc.raw_name.trim();
        if !raw_name.is_empty() && !raw_name.eq_ignore_ascii_case(&acc.display_name) {
            out = replace_ascii_ci(&out, raw_name, &acc.display_name);
        }
        let id = acc.id.trim();
        if id.len() >= 3 && !matches!(id, "main" | "alt-1" | "lsb-1") {
            out = replace_ascii_ci(&out, id, &acc.display_name);
        }
        match &acc.target {
            crystal_ipc::ServerTarget::LandSandBoat { host, .. } => {
                let h = host.trim();
                if h.len() >= 3 && h != "127.0.0.1" && !h.eq_ignore_ascii_case("localhost") {
                    out = replace_ascii_ci(&out, h, "<private-host>");
                }
            }
            crystal_ipc::ServerTarget::ExternalBootloader { exe_path, .. } => {
                let p = exe_path.trim();
                if p.len() >= 3 {
                    out = replace_ascii_ci(&out, p, "<bootloader>");
                }
            }
            crystal_ipc::ServerTarget::Retail { .. } => {}
        }
    }
    redact_user_path(&out, true)
}

/// Monochrome SVG icon with explicit color (required by GPUI `svg()`).
pub fn icon(path: &'static str, w: f32, h: f32, color: Hsla) -> Svg {
    svg().path(path).w(px(w)).h(px(h)).text_color(color)
}

pub fn icon_btn(
    id: impl Into<ElementId>,
    path: &'static str,
    icon_size: (f32, f32),
    btn_size: (f32, f32),
    color: Hsla,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(btn_size.0))
        .h(px(btn_size.1))
        .rounded(px(7.0))
        .flex()
        .items_center()
        .justify_center()
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
        .child(icon(path, icon_size.0, icon_size.1, color))
}

pub fn checkbox(
    id: impl Into<ElementId>,
    size_px: f32,
    radius_px: f32,
    checked: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(size_px))
        .h(px(size_px))
        .rounded(px(radius_px))
        .border_1()
        .border_color(if checked { theme.ice } else { theme.line })
        .bg(if checked { theme.ice } else { theme.field })
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .on_click(on_click)
        .when(checked, |el| {
            el.child(icon("icons/check.svg", 12.0, 12.0, theme.ice_ink))
        })
}

pub fn toggle_row(
    id: impl Into<ElementId>,
    title: &'static str,
    desc: &'static str,
    on: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(16.0))
        .py(px(14.0))
        .border_b_1()
        .border_color(theme.hairline)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.ink)
                        .child(title),
                )
                .when(!desc.is_empty(), |el| {
                    el.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme.sub)
                            .child(desc),
                    )
                }),
        )
        .child(toggle_switch(on, theme))
}

pub fn flat_toggle_row(
    id: impl Into<ElementId>,
    title: &'static str,
    desc: &'static str,
    on: bool,
    indent: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .pl(if indent { px(18.0) } else { px(0.0) })
        .py(px(14.0))
        .border_b_1()
        .border_color(theme.hairline)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .cursor_pointer()
        .on_click(on_click)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.ink)
                        .child(title),
                )
                .when(!desc.is_empty(), |el| {
                    el.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme.sub)
                            .child(desc),
                    )
                }),
        )
        .child(toggle_switch(on, theme))
}

pub fn left_toggle_row(
    id: impl Into<ElementId>,
    title: &'static str,
    desc: &'static str,
    on: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_start()
        .gap(px(14.0))
        .cursor_pointer()
        .on_click(on_click)
        .child(div().pt(px(1.0)).child(toggle_switch(on, theme)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.ink)
                        .child(title),
                )
                .when(!desc.is_empty(), |el| {
                    el.child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.sub)
                            .child(desc),
                    )
                }),
        )
}

pub fn toggle_switch(on: bool, theme: SkylineTheme) -> Div {
    let off_track = if theme.light {
        theme.line
    } else {
        rgb(0x282E3B).into()
    };
    let off_knob = if theme.light {
        rgb(0xFFFFFF).into()
    } else {
        rgb(0xB8B2A6).into()
    };
    div()
        .w(px(38.0))
        .h(px(22.0))
        .flex_shrink_0()
        .rounded(px(11.0))
        .p(px(2.5))
        .bg(if on { theme.ice } else { off_track })
        .flex()
        .items_center()
        .when(on, |el| el.justify_end())
        .child(
            div()
                .w(px(17.0))
                .h(px(17.0))
                .rounded(px(8.5))
                .bg(if on { theme.ice_ink } else { off_knob }),
        )
}

pub fn subnav_item(
    id: impl Into<ElementId>,
    icon_path: &'static str,
    title: &'static str,
    subtitle: Option<String>,
    active: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .px(px(14.0))
        .py(if subtitle.is_some() { px(12.0) } else { px(11.0) })
        .rounded(px(10.0))
        .bg(if active {
            theme.fill
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .hover(move |s| s.bg(theme.fill))
        .cursor_pointer()
        .on_click(on_click)
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(icon(
            icon_path,
            16.0,
            16.0,
            if active { theme.ice } else { theme.sub },
        ))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(1.5))
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if active { theme.ink } else { theme.ink2 })
                        .child(title),
                )
                .when_some(subtitle, |el, sub| {
                    el.child(
                        div()
                            .text_size(px(12.0))
                            .text_color(theme.sub)
                            .child(sub),
                    )
                }),
        )
}

pub fn action_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    primary: bool,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(12.0))
        .py(px(6.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if primary { theme.ice } else { theme.line })
        .bg(if primary { theme.ice } else { theme.fill })
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(if primary { theme.ice_ink } else { theme.ink })
        .hover(move |s| s.bg(if primary { theme.ice_hi } else { theme.fill2 }))
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
}

pub fn danger_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    theme: SkylineTheme,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(14.0))
        .py(px(7.0))
        .rounded(px(8.0))
        .bg(theme.danger)
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ice_ink)
        .hover(|s| s.opacity(0.9))
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
}

/// FFXI job and craft emblems for per-account portraits.
pub const PORTRAIT_EMBLEMS: &[(&str, &str, u16)] = &[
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

#[cfg(test)]
mod tests {
    use super::*;

    #[core::prelude::v1::test]
    fn sanitize_ui_text_strips_bidi_and_control_chars_and_bounds_length() {
        let spoof = "Update\u{202E}gpj.exe\u{202C}\x07\r\nLine2\u{2066}iso";
        assert_eq!(sanitize_ui_text(spoof, 100, false), "Updategpj.exe Line2iso");
        assert_eq!(sanitize_ui_text(spoof, 100, true), "Updategpj.exe\nLine2iso");
        assert_eq!(sanitize_ui_text("abcdefgh", 5, false), "abcde…");
    }

    #[core::prelude::v1::test]
    fn redact_user_path_masks_unix_and_windows_homes_when_privacy_enabled() {
        let linux_p = "/home/alice/Games/ffxi-retail-us/drive_c";
        assert_eq!(
            redact_user_path_inner(linux_p, false, Some("/home/alice"), None, Some("alice")),
            linux_p
        );
        assert_eq!(
            redact_user_path_inner(linux_p, true, Some("/home/alice"), None, Some("alice")),
            "~/Games/ffxi-retail-us/drive_c"
        );
        let win_p = r"C:\Users\RealName\AppData\Roaming\CrystalLauncher";
        assert_eq!(
            redact_user_path_inner(win_p, true, None, Some(r"C:\Users\RealName"), Some("RealName")),
            r"~\AppData\Roaming\CrystalLauncher"
        );
        let win_slash = "D:/Users/Streamer/Games/PlayOnline";
        assert_eq!(
            redact_user_path_inner(win_slash, true, None, None, None),
            "D:/Users/<user>/Games/PlayOnline"
        );
        let media = "/run/media/streamer/NVMe/FFXI";
        assert_eq!(
            redact_user_path_inner(media, true, None, None, None),
            "/run/media/<user>/NVMe/FFXI"
        );
    }
}
