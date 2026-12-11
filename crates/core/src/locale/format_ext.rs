//! SOV-aware parameterized UI formatters for Features, Downloads, Settings & Controller Bench.
//! Re-exported cleanly from `crate::locale::fmt`.

use super::{is_japanese, status, t};
use std::fmt::Display;

// ─── Features: Windows, Hotkeys, Backups, Clients & Activity ─────────────────

pub fn display_label(num: usize) -> String {
    if is_japanese() { format!("ディスプレイ {num}") } else { format!("Display {num}") }
}

pub fn display_with_output(num: usize, out: &str) -> String {
    if is_japanese() { format!("ディスプレイ {num} · {out}") } else { format!("Display {num} · {out}") }
}

pub fn display_paren_output(num: usize, out: &str) -> String {
    if is_japanese() { format!("ディスプレイ {num} ({out})") } else { format!("Display {num} ({out})") }
}

pub fn display_menu_item(
    num: usize,
    out: Option<&str>,
    pw: u32,
    ph: u32,
    scale_pct: u16,
    primary: bool,
) -> String {
    let out_part = out.map(|o| format!(" ({o})")).unwrap_or_default();
    let scale_part = if scale_pct != 100 { format!(" ({scale_pct}%)") } else { String::new() };
    if is_japanese() {
        let suffix = if primary { " · メイン" } else { "" };
        format!("ディスプレイ {num}{out_part} · {pw}×{ph}{scale_part}{suffix}")
    } else {
        let suffix = if primary { " · primary" } else { "" };
        format!("Display {num}{out_part} · {pw}×{ph}{scale_part}{suffix}")
    }
}

pub fn compositor_displays(comp_label: &str, count: usize) -> String {
    if is_japanese() {
        format!("{comp_label} · ディスプレイ {count}台")
    } else {
        format!("{comp_label} · {count} display{}", if count == 1 { "" } else { "s" })
    }
}

pub fn monitors_attached(count: usize) -> String {
    if is_japanese() { format!("{count}台接続中") } else { format!("{count} attached") }
}

pub fn arrange_count(count: usize) -> String {
    if is_japanese() { format!("{count}窓を整列") } else { format!("Arrange {count}") }
}

pub fn account_with_slot(name: &str, slot: u8) -> String {
    if is_japanese() { format!("{name} · スロット {slot}") } else { format!("{name} · slot {slot}") }
}

pub fn wayland_compositor_hint(comp_label: &str) -> String {
    if is_japanese() {
        format!("ウィンドウをドラッグしてモニター間を移動、端をドラッグしてサイズ変更できます（Altキーでスナップ無効・{comp_label} ネイティブ配置）。")
    } else {
        format!("Drag a window onto any monitor to move it, or drag an edge to float & resize. Alt turns snapping off. Uses native {comp_label} placement.")
    }
}

pub fn wayland_size_only_hint(comp_label: &str) -> String {
    if is_japanese() {
        format!("端をドラッグしてサイズを変更できます。{comp_label} の仕様上アプリからの位置移動が制限されているため、ゲームウィンドウを直接ドラッグして配置してください。")
    } else {
        format!("Drag an edge to resize. {comp_label} restricts apps from moving windows across monitors — drag the game window directly to place it.")
    }
}

pub fn remembered_count(count: usize) -> String {
    if is_japanese() { format!("{count}件の位置を記憶") } else { format!("{count} remembered") }
}

pub fn hotkeys_set_count(count: usize) -> String {
    if is_japanese() { format!("{count}件設定済み") } else { format!("{count} set") }
}

pub fn conflicts_badge(count: usize) -> String {
    if is_japanese() {
        format!("競合 {count}件")
    } else if count == 1 {
        "1 conflict".into()
    } else {
        format!("{count} conflicts")
    }
}

pub fn last_backup(timestamp: &str) -> String {
    if is_japanese() { format!("最終 {timestamp}") } else { format!("Last {timestamp}") }
}

pub fn clients_eco_summary(eco_count: usize, fg_cap: Option<u16>, peek_label: &str) -> String {
    if is_japanese() {
        if eco_count > 0 {
            match fg_cap {
                Some(fg) => format!("{eco_count}枠が省電力/0-GPU · 上限 {fg} fps"),
                None => format!("{eco_count}枠が省電力/0-GPU · {}", t(peek_label)),
            }
        } else {
            match fg_cap {
                Some(fg) => format!("上限 {fg} fps"),
                None => "通常稼働".into(),
            }
        }
    } else if eco_count > 0 {
        match fg_cap {
            Some(fg) => format!("{eco_count} in Eco / 0-GPU · {fg} fps cap"),
            None => format!("{eco_count} in Eco / 0-GPU · {peek_label}"),
        }
    } else {
        match fg_cap {
            Some(fg) => format!("{fg} fps cap"),
            None => "Full power".into(),
        }
    }
}

pub fn activity_nav_summary(playtime_on: bool, discord_on: bool) -> String {
    if is_japanese() {
        format!(
            "記録 {}, Discord {}",
            if playtime_on { "オン" } else { "オフ" },
            if discord_on { "オン" } else { "オフ" }
        )
    } else {
        format!(
            "Play time {}, Discord {}",
            if playtime_on { "on" } else { "off" },
            if discord_on { "on" } else { "off" }
        )
    }
}

pub fn backups_keep_count(count: impl Display) -> String {
    if is_japanese() { format!("{count}世代を保持") } else { format!("{count} backups") }
}

pub fn backup_row_meta(kind: &str, file_count: usize, size_label: &str) -> String {
    if is_japanese() {
        format!("{} · FFXI · {file_count}ファイル · {size_label}", status::translate_backup_kind(kind))
    } else {
        format!("{kind} · FFXI · {file_count} file(s) · {size_label}")
    }
}

pub fn snapshot_meta(timestamp: &str, key_count: usize) -> String {
    if is_japanese() { format!("{timestamp} · 設定 {key_count}項目") } else { format!("{timestamp} · {key_count} keys") }
}

pub fn snapshot_account_label(name: &str) -> String {
    if is_japanese() { format!("アカウント: {name}") } else { format!("Account: {name}") }
}

pub fn hook_update_banner_available(
    name: &str,
    summary: &str,
    any_session_busy: bool,
    tool_busy: bool,
) -> String {
    if is_japanese() {
        if any_session_busy {
            format!("{name}: {summary}（起動中の FFXI を終了すると適用できます）")
        } else if tool_busy {
            format!("{name}: {summary}（ツール処理の完了待ち）")
        } else {
            format!("{name} の更新準備完了: {summary}")
        }
    } else if any_session_busy {
        format!("{name}: {summary} (close active FFXI sessions to apply)")
    } else if tool_busy {
        format!("{name}: {summary} (waiting for tool task)")
    } else {
        format!("{name} update ready: {summary}")
    }
}

pub fn missing_hook_profile(is_windower: bool, name: &str) -> String {
    if is_japanese() {
        if is_windower {
            format!("Windower プロファイル「{name}」が見つかりません")
        } else {
            format!("Ashita ブート設定「{name}」が見つかりません")
        }
    } else if is_windower {
        format!("Windower profile '{name}' missing")
    } else {
        format!("Ashita boot file '{name}' missing")
    }
}

pub fn sessions_count(count: u32, last: Option<&str>) -> String {
    if is_japanese() {
        match last {
            Some(l) => format!("起動 {count}回 · 最終 {l}"),
            None => format!("起動 {count}回"),
        }
    } else {
        match last {
            Some(l) => format!("{count} session(s) · last {l}"),
            None => format!("{count} session(s)"),
        }
    }
}

pub fn playtime_long(hrs: u64, mins: u64) -> String {
    if is_japanese() {
        if hrs > 0 { format!("{hrs}時間 {mins}分") } else { format!("{mins}分") }
    } else if hrs > 0 {
        format!("{hrs} hr {mins} min")
    } else {
        format!("{mins} min")
    }
}

pub fn pool_badge_label(mib: u16, verified: bool, suffix: &str) -> String {
    let size = if verified && mib == 1024 {
        "1 GiB".to_string()
    } else {
        format!("{mib} MiB")
    };
    if !is_japanese() {
        return format!("{size} {suffix}");
    }
    let ja_suf = match suffix {
        "pool" => "プール",
        "verified" => "適用済",
        "pool fallback" | "fallback" => "フォールバック",
        other => t(other),
    };
    format!("{size} {ja_suf}")
}

// ─── Downloads ───────────────────────────────────────────────────────────────

pub fn official_installer_header(region_label: &str, step: &str) -> String {
    if is_japanese() {
        format!("公式 {} インストーラー · {}", t(region_label), status::translate_job_step(step))
    } else {
        format!("Official {region_label} Installer · {step}")
    }
}

pub fn parts_progress(done: usize, total: usize) -> String {
    if is_japanese() { format!("{done} / {total} 分割ファイル") } else { format!("{done} / {total} part(s)") }
}

pub fn part_label(num: usize) -> String {
    if is_japanese() { format!("パート {num}") } else { format!("Part {num}") }
}

pub fn all_parts_ready(count: usize, bytes_str: &str) -> String {
    if is_japanese() {
        format!("全 {count} ファイル準備完了 ({bytes_str})。")
    } else {
        format!("All {count} parts ready ({bytes_str}).")
    }
}

pub fn parts_saved_resume(done: usize, total: usize, bytes_str: &str) -> String {
    if is_japanese() {
        format!("{done} / {total} ファイル保存済み ({bytes_str}) —「再開」で続行できます。")
    } else {
        format!("{done} / {total} part(s) saved ({bytes_str}) — click Resume to continue.")
    }
}

pub fn step2_ready_exe(exe_name: &str) -> String {
    if is_japanese() {
        format!("準備完了: {exe_name} — 手順 3 へ進んでください。")
    } else {
        format!("Ready: {exe_name} — proceed to Step 3.")
    }
}

pub fn step3_dxvk_prefix(prefix_display: &str) -> String {
    if is_japanese() {
        format!("DXVK プレフィックス {prefix_display} 内で FFXISetup.exe を実行します。")
    } else {
        format!("Runs FFXISetup.exe inside DXVK prefix {prefix_display}.")
    }
}

pub fn checked_files_summary(
    ok_or_checked: usize,
    missing: usize,
    diff: usize,
    completed: bool,
) -> String {
    if is_japanese() {
        if completed {
            format!("確認 {ok_or_checked} · 不足 {missing} · 差分 {diff}")
        } else {
            format!("正常 {ok_or_checked} · 不足 {missing} · 差分 {diff}")
        }
    } else if completed {
        format!("{ok_or_checked} checked · {missing} missing · {diff} diff")
    } else {
        format!("{ok_or_checked} ok · {missing} missing · {diff} diff")
    }
}

pub fn last_result_at(completed_at: &str) -> String {
    if is_japanese() { format!("前回の結果 ({completed_at})") } else { format!("Last result ({completed_at})") }
}

// ─── Settings, Graphics, System, Tools & Controller Bench ────────────────────

pub fn virtual_profile(name: &str) -> String {
    if is_japanese() { format!("仮想プロファイル · {name}") } else { format!("Virtual profile · {name}") }
}

pub fn graphics_wrapper_for(install_name: &str) -> String {
    if is_japanese() { format!("グラフィックラッパー ({install_name})") } else { format!("Graphics wrapper ({install_name})") }
}

pub fn preset_label(name: &str) -> String {
    if is_japanese() { format!("プリセット: {}", t(name)) } else { format!("Preset: {name}") }
}

pub fn update_to_tag(tag: &str) -> String {
    if is_japanese() { format!("{tag} に更新") } else { format!("Update to {tag}") }
}

pub fn install_xiris_tag(tag: &str) -> String {
    if is_japanese() { format!("XIris {tag} を導入") } else { format!("Install XIris {tag}") }
}

pub fn xiris_status_available(installed_ver: &str, tag: &str) -> String {
    if is_japanese() {
        format!("導入済み ({installed_ver}) · 更新あり: {tag}")
    } else {
        format!("Installed {installed_ver} · Update available: {tag}")
    }
}

pub fn xiris_status_up_to_date(version: &str) -> String {
    if is_japanese() {
        format!("導入済み ({version}) · 最新 (KraturLabs/XIris)")
    } else {
        format!("Installed {version} · Up to date with KraturLabs/XIris")
    }
}

pub fn xiris_status_checking(installed_ver: &str) -> String {
    if is_japanese() {
        format!("導入済み ({installed_ver}) · GitHub リリースを確認中…")
    } else {
        format!("Installed {installed_ver} · Checking GitHub releases…")
    }
}

pub fn xiris_status_failed(installed_ver: &str, err: &str) -> String {
    if is_japanese() {
        format!("導入済み ({installed_ver}) · 更新確認失敗: {err}")
    } else {
        format!("Installed {installed_ver} · Update check failed: {err}")
    }
}

pub fn xiris_status_idle(installed_ver: &str) -> String {
    if is_japanese() {
        format!("導入済み ({installed_ver}) · 起動時に GitHub リリースを自動確認")
    } else {
        format!("Installed {installed_ver} · Auto-checks GitHub releases on launch")
    }
}

pub fn xiris_status_manual_detected(path: &str) -> String {
    if is_japanese() {
        format!("既存の XIris を検出 ({path}) · 取り込むか最新版を導入できます。")
    } else {
        format!("Existing XIris found in {path} · Import it into Crystal or install latest.")
    }
}

pub fn xiris_addons_joined(parts_joined: &str) -> String {
    if is_japanese() {
        format!("{parts_joined} · XIris と連動して自動更新")
    } else {
        format!("{parts_joined} · auto-updates with XIris")
    }
}

pub fn asset_pool_override_note(override_count: usize) -> String {
    if is_japanese() {
        if override_count == 0 {
            "次回起動時から反映されます。アカウントごとの個別設定はアカウント編集ドロワーで行えます。".into()
        } else {
            format!("次回起動時から反映されます。現在 {override_count}件のアカウントで個別設定が優先されています。")
        }
    } else if override_count == 1 {
        "Takes effect on next launch. 1 account overrides this in its profile.".into()
    } else if override_count > 1 {
        format!("Takes effect on next launch. {override_count} accounts override this in their profiles.")
    } else {
        "Takes effect on next launch. Per-account overrides can be set in each account drawer.".into()
    }
}

pub fn presign_overridden_off(names: &str) -> String {
    if is_japanese() {
        format!("個別設定でオフ: {names} — 再度有効にするまで事前サインインしません。")
    } else {
        format!("Overridden off on: {names} — won't pre-sign in until re-enabled.")
    }
}

pub fn linux_session_runtime_note(comp_label: &str, proto: &str) -> String {
    if is_japanese() {
        format!("セッション: {comp_label} ({proto}) · Wine / Proton 設定。")
    } else {
        format!("Session: {comp_label} ({proto}) · Wine and Proton settings.")
    }
}

pub fn checked_at(time: &str) -> String {
    if is_japanese() { format!("{time} 確認") } else { format!("Checked {time}") }
}

pub fn auto_login_count(found: u8) -> String {
    if is_japanese() { format!("自動ログイン ({found}/7)") } else { format!("Auto-Login ({found}/7)") }
}

pub fn about_version_line(version: &str) -> String {
    if is_japanese() {
        format!("バージョン {version}")
    } else {
        format!("Version {version}")
    }
}

pub fn tool_found_badge(name: &str, ok: bool) -> String {
    if is_japanese() {
        format!("{name} · {}", if ok { "検出済み" } else { "未検出" })
    } else {
        format!("{name} · {}", if ok { "Found" } else { "Not found" })
    }
}

pub fn before_running_plan(title: &str) -> String {
    if is_japanese() { format!("実行前の確認 — {}", t(title)) } else { format!("Before running — {title}") }
}

pub fn download_note_line(note: &str) -> String {
    if is_japanese() { format!("ダウンロード元: {}", t(note)) } else { format!("Download: {note}") }
}

pub fn hook_strip_busy_detail(summary: &str, any_session_busy: bool) -> String {
    if is_japanese() {
        if any_session_busy {
            format!("{summary} · 起動中の FFXI を終了すると適用できます")
        } else {
            format!("{summary} · 実行中のツール処理の完了を待っています")
        }
    } else if any_session_busy {
        format!("{summary} · Close active FFXI sessions to apply")
    } else {
        format!("{summary} · Waiting for active tool task to finish")
    }
}

pub fn sys_release_idle(version: &str) -> String {
    if is_japanese() { format!("v{version} を使用中。") } else { format!("Running v{version}.") }
}

pub fn sys_release_unpublished(version: &str) -> String {
    if is_japanese() { format!("v{version} を使用中 · 公開済みの更新はまだありません。") } else { format!("Running v{version} · No update published yet.") }
}

pub fn sys_release_up_to_date(version: &str) -> String {
    if is_japanese() { format!("最新バージョンです (v{version})。") } else { format!("Up to date (v{version}).") }
}

pub fn sys_release_ready_download(version: &str, filename: &str) -> String {
    if is_japanese() { format!("v{version} をダウンロードできます ({filename})。") } else { format!("v{version} ready to download ({filename}).") }
}

pub fn sys_release_downloading(version: &str) -> String {
    if is_japanese() { format!("v{version} をダウンロード中…") } else { format!("Downloading v{version}…") }
}

pub fn sys_release_ready_install(version: &str, path: &str) -> String {
    if is_japanese() { format!("v{version} をインストールできます ({path})。") } else { format!("v{version} ready to install ({path}).") }
}

pub fn sys_release_applying(version: &str) -> String {
    if is_japanese() { format!("v{version} を適用して Crystal Launcher を再起動しています…") } else { format!("Applying v{version} and restarting Crystal Launcher…") }
}

pub fn sys_release_failed(err: &str) -> String {
    if is_japanese() { format!("更新確認メモ: {err}") } else { format!("Update check note: {err}") }
}

pub fn mapped_button(action: &str, btn: &str) -> String {
    if is_japanese() { format!("「{}」を {btn} に割り当てました", t(action)) } else { format!("Mapped {action} → {btn}") }
}

pub fn unbound_action(action: &str) -> String {
    if is_japanese() { format!("「{}」の割り当てを解除しました", t(action)) } else { format!("Unbound {action}") }
}

pub fn pressed_button(btn: &str) -> String {
    if is_japanese() { format!("{} を入力しました", t(btn)) } else { format!("Pressed {btn}") }
}

pub fn hardware_input(btns: &str) -> String {
    if is_japanese() { format!("ハードウェア入力: {btns}") } else { format!("Hardware: {btns}") }
}

pub fn listening_for_slot(action: &str) -> String {
    if is_japanese() {
        format!("「{}」の入力待ち — コントローラーのボタンを押すか上の図をクリックしてください（Esc: 中止 / Backspace: 解除）。", t(action))
    } else {
        format!("Listening for {action} — press any controller button, click one above, or press Esc / Backspace.")
    }
}

pub fn press_to_bind(action: &str) -> String {
    if is_japanese() {
        format!("ボタンを押すか上の図をクリックして「{}」を割り当て", t(action))
    } else {
        format!("Press a button (or click one above) to bind {action}")
    }
}

pub fn controller_slot_title(kind: &str, slot_num: u32) -> String {
    if is_japanese() { format!("{}（スロット {slot_num}）", t(kind)) } else { format!("{kind} (Slot {slot_num})") }
}

pub fn switched_to_pad_slot(label: &str, slot_num: u32) -> String {
    if is_japanese() { format!("{}（スロット {slot_num}）に切り替えました", t(label)) } else { format!("Switched to {label} (Slot {slot_num})") }
}

pub fn inputs_count(count: u32) -> String {
    if is_japanese() { format!("· 入力数: {count}") } else { format!("· Inputs: {count}") }
}

pub fn pad_number(num: u32) -> String {
    if is_japanese() { format!("パッド {num}") } else { format!("Pad {num}") }
}

pub fn trigger_pct(label: &str, pct: u32) -> String {
    if is_japanese() { format!("{}: {pct}%", t(label)) } else { format!("{label}: {pct}%") }
}

pub fn stick_coords(left: bool, x: f32, y: f32) -> String {
    if is_japanese() {
        if left { format!("左スティック ({x:+.2}, {y:+.2})") } else { format!("右スティック ({x:+.2}, {y:+.2})") }
    } else if left {
        format!("Left Stick ({x:+.2}, {y:+.2})")
    } else {
        format!("Right Stick ({x:+.2}, {y:+.2})")
    }
}

// ─── Windower 4 & Ashita v4 Addon, Plugin & Profile Manager ──────────────────

pub fn hook_manager_nav_summary(
    w_enabled: usize,
    a_enabled: usize,
    w_detected: bool,
    a_detected: bool,
) -> String {
    if is_japanese() {
        match (w_detected, a_detected) {
            (true, true) => format!("Windower {w_enabled}件 · Ashita {a_enabled}件 有効"),
            (true, false) => format!("Windower {w_enabled}件 有効"),
            (false, true) => format!("Ashita {a_enabled}件 有効"),
            (false, false) => "未設定".into(),
        }
    } else {
        match (w_detected, a_detected) {
            (true, true) => format!("{w_enabled} Windower · {a_enabled} Ashita active"),
            (true, false) => format!("{w_enabled} Windower active"),
            (false, true) => format!("{a_enabled} Ashita active"),
            (false, false) => "Not configured".into(),
        }
    }
}

pub fn hook_counts_summary(enabled: usize, installed: usize, total: usize) -> String {
    if is_japanese() {
        format!("有効 {enabled} · 導入済 {installed} · 全 {total}件")
    } else {
        format!("{enabled} enabled · {installed} installed · {total} total")
    }
}

pub fn hook_installed_enabled_summary(enabled: usize, installed: usize) -> String {
    if is_japanese() {
        format!("有効 {enabled} · 導入済 {installed}")
    } else {
        format!("{enabled} enabled · {installed} installed")
    }
}

pub fn hook_tab_count(label: &str, count: usize) -> String {
    if is_japanese() { format!("{} ({count})", t(label)) } else { format!("{label} ({count})") }
}

pub fn hook_author_by(author: &str) -> String {
    if is_japanese() { format!("作者: {author}") } else { format!("by {author}") }
}

pub fn hook_script_badge(script_name: &str) -> String {
    if is_japanese() {
        format!("起動スクリプト: scripts/{script_name}")
    } else {
        format!("Script: scripts/{script_name}")
    }
}

pub fn hook_boot_ini_badge(ini_name: &str) -> String {
    if is_japanese() {
        format!("ブート設定: config/boot/{ini_name}")
    } else {
        format!("Boot: config/boot/{ini_name}")
    }
}

pub fn hook_ui_scale_pct(scale: f32) -> String {
    let pct = (scale * 100.0).round() as i32;
    format!("{pct}% ({scale:.2}×)")
}

pub fn hook_uninstall_confirm(name: &str, has_data: bool) -> String {
    if is_japanese() {
        if has_data {
            format!("「{name}」を削除しますか？（data/ は保持されます）")
        } else {
            format!("「{name}」を削除しますか？")
        }
    } else if has_data {
        format!("Uninstall '{name}'? (data/ is kept)")
    } else {
        format!("Uninstall '{name}'?")
    }
}

pub fn hook_delete_profile_confirm(name: &str) -> String {
    if is_japanese() {
        format!("プロファイル「{name}」を削除しますか？")
    } else {
        format!("Delete profile '{name}'?")
    }
}

pub fn github_update_all_count(count: usize) -> String {
    if is_japanese() {
        format!("すべて更新 ({count})")
    } else {
        format!("Update all ({count})")
    }
}

pub fn github_paused_caps_warning(caps_joined: &str) -> String {
    if is_japanese() {
        format!("更新を一時停止しました: 新しいコミットで「{caps_joined}」が追加されています。更新前に差分を確認してください。")
    } else {
        format!("Update paused: new commit adds {caps_joined}. Review the diff before updating.")
    }
}

pub fn github_no_candidates_msg(skip_v3: usize, skip_gs: usize, skip_w5: usize) -> String {
    let mut skipped = Vec::new();
    if is_japanese() {
        if skip_v3 > 0 { skipped.push(format!("Ashita v3 {skip_v3}件")); }
        if skip_gs > 0 { skipped.push(format!("GearSwap 設定 {skip_gs}件")); }
        if skip_w5 > 0 { skipped.push(format!("Windower 5 {skip_w5}件")); }
        if skipped.is_empty() {
            "対応する Windower 4 または Ashita v4 のアドオンが見つかりませんでした。".into()
        } else {
            format!("対応する Windower 4 / Ashita v4 のアドオンが見つかりませんでした（除外: {}）。", skipped.join("・"))
        }
    } else {
        if skip_v3 > 0 { skipped.push(format!("{skip_v3} Ashita v3")); }
        if skip_gs > 0 { skipped.push(format!("{skip_gs} GearSwap")); }
        if skip_w5 > 0 { skipped.push(format!("{skip_w5} Windower 5")); }
        if skipped.is_empty() {
            "No compatible Windower 4 or Ashita v4 addons found in this repository.".into()
        } else {
            format!("No compatible Windower 4 or Ashita v4 addons found (skipped {}).", skipped.join(", "))
        }
    }
}
