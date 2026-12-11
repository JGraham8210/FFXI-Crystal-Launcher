//! SOV-aware parameterized UI formatters for `crates/app` and `crates/core`.

use super::{is_japanese, phrase, t};
use crate::sky::VanaWeekday;
use std::fmt::Display;

// ─── Vana'diel Sky & Hero ────────────────────────────────────────────────────

pub fn local_greeting() -> &'static str {
    phrase("Welcome back to Vana'diel.", "お帰りなさい、ヴァナ・ディールへ。")
}

pub fn vana_weekday(weekday: VanaWeekday) -> &'static str {
    if !is_japanese() {
        return weekday.name();
    }
    match weekday {
        VanaWeekday::Firesday => "火曜日",
        VanaWeekday::Earthsday => "土曜日",
        VanaWeekday::Watersday => "水曜日",
        VanaWeekday::Windsday => "風曜日",
        VanaWeekday::Iceday => "氷曜日",
        VanaWeekday::Lightningsday => "雷曜日",
        VanaWeekday::Lightsday => "光曜日",
        VanaWeekday::Darksday => "闇曜日",
    }
}

pub fn vana_moon_phase(moon_name: &str, moon_percent: u8) -> String {
    if !is_japanese() {
        return format!("{moon_name} {moon_percent}%");
    }
    let ja = match moon_name {
        "Full moon" => "満月",
        "Waning gibbous" if moon_percent >= 80 => "十六夜",
        "Waning gibbous" => "居待月",
        "Last quarter" => "下弦の月",
        "Waning crescent" => "二十六夜",
        "New moon" => "新月",
        "Waxing crescent" => "三日月",
        "First quarter" => "上弦の月",
        "Waxing gibbous" => "十三夜",
        other => t(other),
    };
    format!("{ja} {moon_percent}%")
}

pub fn job_emblem_label(code: &str) -> &'static str {
    if !is_japanese() {
        return match code {
            "WAR" => "Warrior",
            "MNK" => "Monk",
            "WHM" => "White",
            "BLM" => "Black",
            "RDM" => "Red",
            "THF" => "Thief",
            "PLD" => "Paladin",
            "DRK" => "Dark",
            "BST" => "Beastmaster",
            "BRD" => "Bard",
            "RNG" => "Ranger",
            "SAM" => "Samurai",
            "NIN" => "Ninja",
            "DRG" => "Dragoon",
            "SMN" => "Summoner",
            "BLU" => "Blue",
            "COR" => "Corsair",
            "PUP" => "Puppetmaster",
            "DNC" => "Dancer",
            "SCH" => "Scholar",
            "GEO" => "Geomancer",
            "RUN" => "Rune",
            "CRF" => "Crafter",
            _ => "Job",
        };
    }
    match code {
        "WAR" => "戦士",
        "MNK" => "モンク",
        "WHM" => "白魔道士",
        "BLM" => "黒魔道士",
        "RDM" => "赤魔道士",
        "THF" => "シーフ",
        "PLD" => "ナイト",
        "DRK" => "暗黒騎士",
        "BST" => "獣使い",
        "BRD" => "吟遊詩人",
        "RNG" => "狩人",
        "SAM" => "侍",
        "NIN" => "忍者",
        "DRG" => "竜騎士",
        "SMN" => "召喚士",
        "BLU" => "青魔道士",
        "COR" => "コルセア",
        "PUP" => "からくり士",
        "DNC" => "踊り子",
        "SCH" => "学者",
        "GEO" => "風水士",
        "RUN" => "魔導剣士",
        "CRF" => "合成・倉庫",
        _ => "ジョブ",
    }
}

// ─── Account Rail & Row ──────────────────────────────────────────────────────

pub fn updating_pct(pct: u8) -> String {
    if is_japanese() { format!("更新中 · {pct}%") } else { format!("Updating · {pct}%") }
}

pub fn play_count(count: usize) -> String {
    if is_japanese() { format!("プレイ ({count})") } else { format!("Play {count}") }
}

pub fn update_and_play_count(count: usize) -> String {
    if is_japanese() { format!("更新してプレイ ({count})") } else { format!("Update & Play {count}") }
}

pub fn shut_down_count(count: usize) -> String {
    if is_japanese() { format!("終了 ({count})") } else { format!("Shut down {count}") }
}

pub fn picked_of_total(picked: usize, total: usize) -> String {
    if is_japanese() { format!("{picked} / {total} 選択中") } else { format!("{picked} of {total} picked") }
}

pub fn relaunching_in(name: &str, secs: u64) -> String {
    if is_japanese() { format!("{name} を {secs}秒後に再起動…") } else { format!("Relaunching {name} in {secs}s…") }
}

pub fn account_crashed(name: &str) -> String {
    if is_japanese() { format!("{name} が異常終了") } else { format!("{name} crashed") }
}

pub fn account_crashed_relaunching(name: &str, secs: u64) -> String {
    if is_japanese() {
        format!("{name} が異常終了 · {secs}秒後に再起動中…")
    } else {
        format!("{name} crashed · relaunching in {secs}s…")
    }
}

pub fn account_crashed_period(name: &str) -> String {
    if is_japanese() { format!("{name} が異常終了しました。") } else { format!("{name} crashed.") }
}

pub fn signing_in_account(name: &str) -> String {
    if is_japanese() { format!("サインイン中 · {name}…") } else { format!("Signing in · {name}…") }
}

pub fn signing_in_accounts(count: usize) -> String {
    if is_japanese() { format!("{count}件にサインイン中…") } else { format!("Signing in · {count} accounts…") }
}

pub fn signed_in_instant_play(count: usize) -> String {
    if is_japanese() { format!("{count}件サインイン済 · 即時起動") } else { format!("{count} signed in · instant play") }
}

pub fn running_live_status(
    in_game: bool,
    running_count: usize,
    zero_gpu_count: usize,
    single_name: Option<&str>,
) -> String {
    if is_japanese() {
        let verb = if in_game { "プレイ中" } else { "起動中" };
        if zero_gpu_count > 0 {
            format!("{verb} · {running_count}枠稼働（0-GPU {zero_gpu_count}）")
        } else if running_count == 1 {
            format!("{verb} · {}", single_name.unwrap_or("1枠"))
        } else {
            format!("{verb} · {running_count}枠稼働中")
        }
    } else {
        let verb = if in_game { "Playing" } else { "Starting" };
        if zero_gpu_count > 0 {
            format!("{verb} · {running_count} live ({zero_gpu_count} 0-GPU)")
        } else if running_count == 1 {
            format!("{verb} · {}", single_name.unwrap_or("1 box"))
        } else {
            format!("{verb} · {running_count} live")
        }
    }
}

pub fn since_clock(clock: &str) -> String {
    if is_japanese() { format!("{clock}〜") } else { format!("since {clock}") }
}

pub fn since_clock_muted(clock: &str) -> String {
    if is_japanese() { format!("{clock}〜 · 消音") } else { format!("since {clock} · muted") }
}

// ─── Home, Logs, Modals & FFXIAH ─────────────────────────────────────────────

pub fn live_entries_captured(count: usize) -> String {
    if is_japanese() {
        format!("{count} 件のログ")
    } else {
        format!("{count} log entries")
    }
}

pub fn gil_amount(formatted_gil: &str) -> String {
    if is_japanese() { format!("{formatted_gil} ギル") } else { format!("{formatted_gil} gil") }
}

pub fn in_stock(count: impl Display) -> String {
    if is_japanese() { format!("在庫 {count}") } else { format!("{count} in stock") }
}

pub fn view_matches(count: usize) -> String {
    if is_japanese() { format!("{count}件の結果を表示") } else { format!("View {count} matches") }
}

pub fn no_ffxiah_matches(query: &str) -> String {
    if is_japanese() {
        format!("「{query}」に一致する FFXIAH アイテムはありません")
    } else {
        format!("No FFXIAH matches for '{query}'")
    }
}

pub fn searching_ffxiah(server: &str) -> String {
    if is_japanese() { format!("{server} の FFXIAH を検索中…") } else { format!("Searching FFXIAH on {server}…") }
}

pub fn showing_top_matches(count: usize) -> String {
    if is_japanese() { format!("上位 {count}件を表示しています。") } else { format!("Showing top {count} matches.") }
}

pub fn keyring_locked(err: &str) -> String {
    if is_japanese() { format!("キーリングがロックされています: {err}") } else { format!("Keyring locked: {err}") }
}

pub fn release_available(version: &str) -> String {
    if is_japanese() {
        format!("Crystal Launcher v{version} が利用可能です。")
    } else {
        format!("Crystal Launcher v{version} is available.")
    }
}

pub fn release_downloading(version: &str) -> String {
    if is_japanese() {
        format!("Crystal Launcher v{version} をダウンロード中…")
    } else {
        format!("Downloading Crystal Launcher v{version}…")
    }
}

pub fn release_verified(version: &str) -> String {
    if is_japanese() {
        format!("Crystal Launcher v{version} の更新準備が整いました。")
    } else {
        format!("Crystal Launcher v{version} is ready to install.")
    }
}

pub fn release_applying(version: &str) -> String {
    if is_japanese() {
        format!("Crystal Launcher v{version} を適用して再起動しています…")
    } else {
        format!("Applying Crystal Launcher v{version} and restarting…")
    }
}

pub fn accounts_configured(count: usize) -> String {
    if is_japanese() { format!("{count}件のアカウントを設定済み") } else { format!("{count} account(s) configured") }
}

pub fn components_ready(ready: usize, total: usize) -> String {
    if is_japanese() { format!("{ready} / {total} 準備完了") } else { format!("{ready} of {total} ready") }
}

pub fn checking_files_pct(pct: u8) -> String {
    if is_japanese() { format!("ファイル確認中 · {pct}%") } else { format!("Checking files · {pct}%") }
}

pub fn files_need_attention(count: usize) -> String {
    if is_japanese() { format!("{count}個のファイルに確認が必要です") } else { format!("{count} files need attention") }
}

pub fn playing_active(count: usize) -> String {
    if is_japanese() { format!("プレイ中 · {count}枠稼働中") } else { format!("Playing · {count} active") }
}

pub fn accounts_signed_in(count: usize) -> String {
    if is_japanese() { format!("{count}件サインイン中") } else { format!("{count} account(s) signed in") }
}

pub fn installs_and_accounts(installs: usize, accounts: usize) -> String {
    if is_japanese() {
        format!("インストール先 {installs}件 · アカウント {accounts}件")
    } else {
        format!("{installs} installation(s) configured · {accounts} account(s)")
    }
}

pub fn close_running_and_bg(running: usize) -> String {
    if is_japanese() {
        format!(
            "{running}枠の FFXI が起動中で、バックグラウンドのダウンロードまたはセットアップも進行中です。ゲームを終了するか、ランチャーを開いたままにするか選択してください。"
        )
    } else {
        format!(
            "{running} FFXI session(s) are running and a background download or setup task is still in progress. Choose whether to close games or keep the launcher open."
        )
    }
}

pub fn close_running_only(running: usize) -> String {
    if is_japanese() {
        format!(
            "{running}枠の FFXI が現在起動中です。このまま閉じるとゲームは起動したまま残ります。先にすべてのゲームを安全に終了することもできます。"
        )
    } else {
        format!(
            "{running} FFXI session(s) are currently running. Closing now leaves games unmanaged, or you can shut them down cleanly first."
        )
    }
}

pub fn delete_confirm(name: &str) -> String {
    if is_japanese() { format!("「{name}」を削除しますか？") } else { format!("Delete {name}?") }
}

pub fn page_of(page: usize, total: usize) -> String {
    if is_japanese() { format!("{page} / {total} ページ") } else { format!("Page {page} of {total}") }
}

pub fn page_slash(page: usize, total: usize) -> String {
    if is_japanese() { format!("{page} / {total} ページ") } else { format!("Page {page} / {total}") }
}

// ─── Account Sheet ───────────────────────────────────────────────────────────

pub fn slot_label(slot: u8) -> String {
    if is_japanese() { format!("スロット {slot}") } else { format!("Slot {slot}") }
}

pub fn default_with_val(val: &str) -> String {
    if is_japanese() { format!("既定 ({})", t(val)) } else { format!("Default ({val})") }
}

pub fn playtime_hm(hours: u64, mins: u64) -> String {
    if is_japanese() { format!("プレイ時間 {hours}時間{mins}分") } else { format!("{hours}h {mins}m played") }
}

pub fn playtime_m(mins: u64) -> String {
    if is_japanese() { format!("プレイ時間 {mins}分") } else { format!("{mins}m played") }
}

pub fn last_played(date: &str, playtime: &str) -> String {
    if is_japanese() { format!("最終プレイ {date} · {playtime}") } else { format!("Last played {date} · {playtime}") }
}

pub fn patch_locked_name(name: &str) -> String {
    if is_japanese() { format!("{name} · パッチ保護") } else { format!("{name} · Patch-Locked") }
}

pub fn path_label(dir: &str) -> String {
    if is_japanese() { format!("パス: {dir}") } else { format!("Path: {dir}") }
}

pub fn secs_short(secs: u64) -> String {
    if is_japanese() { format!("{secs}秒") } else { format!("{secs}s") }
}

pub fn region_mismatch_warning(install_name: &str, inst_region: &str, draft_region: &str) -> String {
    if is_japanese() {
        format!(
            "選択中のインストール先「{install_name}」は{}版ですが、アカウント地域が{}になっています。地域が一致しないとプレイオンラインにログインできません。",
            t(inst_region),
            t(draft_region)
        )
    } else {
        format!(
            "Selected install '{install_name}' is {inst_region}, but account region is {draft_region}. Mismatched regions fail PlayOnline login."
        )
    }
}

pub fn switch_region_to(region_label: &str) -> String {
    if is_japanese() { format!("地域を{}に変更", t(region_label)) } else { format!("Switch region to {region_label}") }
}

pub fn use_alt_install(install_name: &str) -> String {
    if is_japanese() { format!("「{install_name}」を使用") } else { format!("Use {install_name}") }
}

// ─── Friends, Presence & Mailbox ─────────────────────────────────────────────

pub fn friends_signed_in_bar(count: usize, updated_at: &str) -> String {
    if is_japanese() {
        format!("プレイオンライン接続中 · フレンド {count}人 · {updated_at} 更新")
    } else {
        format!("Signed in to PlayOnline · {count} friends · Updated {updated_at}")
    }
}

pub fn friends_in_game_bar(count: usize, updated_at: &str) -> String {
    if is_japanese() {
        format!("FFXI プレイ中 · フレンド {count}人 · {updated_at} 更新")
    } else {
        format!("FFXI session active · {count} friends · Updated {updated_at}")
    }
}

pub fn auto_away_after(mins: impl Display) -> String {
    if is_japanese() { format!("{mins}分後に自動離席") } else { format!("Auto-Away after {mins} min") }
}

pub fn block_friend_confirm(handle: &str) -> String {
    if is_japanese() {
        format!("プレイオンラインで {handle} をブロックしますか？")
    } else {
        format!("Block {handle} on PlayOnline?")
    }
}

pub fn remove_friend_confirm(handle: &str) -> String {
    if is_japanese() {
        format!("{handle} をプレイオンラインのフレンドから削除しますか？")
    } else {
        format!("Remove {handle} from your PlayOnline friends?")
    }
}

pub fn no_messages_with(handle: &str) -> String {
    if is_japanese() {
        format!("{handle} とのプレイオンラインメッセージはまだありません。")
    } else {
        format!("No PlayOnline messages with {handle} yet.")
    }
}

pub fn mail_bytes_with_subj(subj_b: usize, max_s: usize, body_b: usize, max_b: usize) -> String {
    if is_japanese() {
        format!("件名 {subj_b}/{max_s} B · 本文 {body_b}/{max_b} B")
    } else {
        format!("Subj {subj_b}/{max_s} B · {body_b}/{max_b} B")
    }
}

pub fn messages_count(count: usize) -> String {
    if is_japanese() { format!("{count}件のメッセージ") } else { format!("{count} messages") }
}

pub fn mail_peer_to(peer: &str) -> String {
    if is_japanese() { format!("宛先: {peer}") } else { format!("To {peer}") }
}

pub fn mail_peer_from(peer: &str) -> String {
    if is_japanese() { format!("差出人: {peer}") } else { format!("From {peer}") }
}

pub fn no_messages_in_folder(folder_label: &str) -> String {
    if is_japanese() { format!("{}にメッセージはありません。", t(folder_label)) } else { format!("No messages in {folder_label}.") }
}
